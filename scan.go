package main

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/charmbracelet/bubbles/spinner"
	tea "github.com/charmbracelet/bubbletea"
	"github.com/charmbracelet/huh"
	"github.com/charmbracelet/lipgloss"
	"github.com/spf13/cobra"

	"github.com/mcpscanner/cli/internal/clientconfig"
	"github.com/mcpscanner/cli/internal/report"
	"github.com/mcpscanner/cli/internal/scanner"
	"github.com/mcpscanner/cli/internal/urlguard"
)

type scanFlags struct {
	format        string
	output        string
	timeout       int
	token         string
	noProgress    bool
	interactive   bool
	allowInternal bool
	configFile    string
	local         bool
	projects      []string
	failOn        string
	verbose       bool
}

type exitError struct {
	code int
}

func (e *exitError) Error() string {
	return fmt.Sprintf("findings reached the configured severity threshold (exit code %d)", e.code)
}

func newScanCmd() *cobra.Command {
	f := &scanFlags{}

	cmd := &cobra.Command{
		Use:   "scan [url]",
		Short: "Scan an MCP server for security vulnerabilities",
		Long:  "Scan an MCP server via HTTP/SSE for security vulnerabilities.\nProvide the server URL as argument, or use --interactive to enter it interactively.",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			return runScan(f, args)
		},
	}

	cmd.Flags().StringVarP(&f.format, "format", "f", "text", "Output format: text, json, html")
	cmd.Flags().StringVarP(&f.output, "output", "o", "", "Write report to file (default: stdout)")
	cmd.Flags().IntVarP(&f.timeout, "timeout", "t", 60, "HTTP timeout in seconds")
	cmd.Flags().StringVar(&f.token, "token", "", "Auth token for scanning (sent as Bearer token)")
	cmd.Flags().BoolVar(&f.noProgress, "no-progress", false, "Disable live progress display")
	cmd.Flags().BoolVarP(&f.interactive, "interactive", "i", false, "Interactive mode: prompt for URL and options")
	cmd.Flags().BoolVar(&f.allowInternal, "allow-internal", false, "Allow scanning internal/private IP addresses")
	cmd.Flags().StringVarP(&f.configFile, "config", "c", "", "Scan MCP server config file (mcpServers JSON format)")
	cmd.Flags().BoolVar(&f.local, "local", false, "Scan local MCP client configs without executing servers or using the network")
	cmd.Flags().StringArrayVar(&f.projects, "project", nil, "Also scan project configs in this directory (repeatable, requires --local)")
	cmd.Flags().StringVar(&f.failOn, "fail-on", "", "Exit with code 2 at this severity: critical, high, medium, low")
	cmd.Flags().BoolVarP(&f.verbose, "verbose", "v", false, "Show descriptions and remediation for all findings")

	return cmd
}

func runScan(f *scanFlags, args []string) error {
	if err := validateFailOn(f.failOn); err != nil {
		return err
	}
	if f.local {
		if len(args) > 0 || f.configFile != "" || f.interactive {
			return fmt.Errorf("--local cannot be combined with a URL, --config, or --interactive")
		}
		if f.token != "" || f.allowInternal {
			return fmt.Errorf("--local cannot be combined with --token or --allow-internal")
		}
		if err := report.ValidateLocalFormat(f.format); err != nil {
			return err
		}
		return executeLocalScan(f)
	}
	if len(f.projects) > 0 {
		return fmt.Errorf("--project requires --local")
	}
	if err := report.ValidateFormat(f.format, f.configFile != ""); err != nil {
		return err
	}
	if f.configFile != "" {
		return executeConfigScan(f)
	}

	var serverURL string

	if f.interactive {
		var err error
		serverURL, err = runInteractive(f)
		if err != nil {
			return err
		}
	} else if len(args) > 0 {
		serverURL = args[0]
	} else {
		return fmt.Errorf("provide a server URL, --config file, or use --interactive")
	}

	if serverURL == "" {
		return fmt.Errorf("server URL is required")
	}

	return executeScan(f, serverURL)
}

func executeLocalScan(f *scanFlags) error {
	home, err := os.UserHomeDir()
	if err != nil {
		return fmt.Errorf("cannot determine home directory: %w", err)
	}
	result := scanner.New().ScanLocal(clientconfig.Env{
		GOOS: runtime.GOOS, Home: home, Getenv: os.Getenv,
	}, f.projects)
	if err := writeLocalReport(f, result, home); err != nil {
		return err
	}
	return thresholdError(f.failOn, result.SeverityCounts)
}

func writeLocalReport(f *scanFlags, result *scanner.LocalScanResult, home string) error {
	w, closeOutput, err := outputWriter(f.output)
	if err != nil {
		return err
	}
	defer closeOutput()
	if f.format == "json" {
		err = (&report.JSONReporter{}).ReportLocal(result, w)
	} else {
		err = (&report.LocalTextReporter{Verbose: f.verbose, Home: home}).ReportLocal(result, w)
	}
	if err != nil {
		return fmt.Errorf("report generation failed: %w", err)
	}
	if f.output != "" {
		fmt.Fprintf(os.Stderr, "Report written to %s\n", f.output)
	}
	return nil
}

func outputWriter(name string) (io.Writer, func(), error) {
	if name == "" {
		return os.Stdout, func() {}, nil
	}
	file, err := os.Create(name)
	if err != nil {
		return nil, nil, fmt.Errorf("cannot create output file: %w", err)
	}
	return file, func() { _ = file.Close() }, nil
}

func validateFailOn(value string) error {
	switch value {
	case "", "critical", "high", "medium", "low":
		return nil
	default:
		return fmt.Errorf("invalid --fail-on value %q; use critical, high, medium, or low", value)
	}
}

func thresholdError(threshold string, counts scanner.SeverityCounts) error {
	reached := false
	switch threshold {
	case "critical":
		reached = counts.Critical > 0
	case "high":
		reached = counts.Critical+counts.High > 0
	case "medium":
		reached = counts.Critical+counts.High+counts.Medium > 0
	case "low":
		reached = counts.Critical+counts.High+counts.Medium+counts.Low > 0
	}
	if reached {
		return &exitError{code: 2}
	}
	return nil
}

func executeConfigScan(f *scanFlags) error {
	data, err := os.ReadFile(f.configFile)
	if err != nil {
		return fmt.Errorf("cannot read config file: %w", err)
	}

	var config scanner.MCPConfig
	if err := json.Unmarshal(data, &config); err != nil {
		return fmt.Errorf("invalid JSON in config file: %w", err)
	}

	if len(config.MCPServers) == 0 {
		return fmt.Errorf("no mcpServers found in config file")
	}

	s := scanner.New()
	s.OnProgress = func(phase, detail string) {
		if !f.noProgress {
			fmt.Fprintf(os.Stderr, "  %s: %s\n", phase, detail)
		}
	}

	result := s.ScanConfig(config)

	var w io.Writer = os.Stdout
	if f.output != "" {
		file, err := os.Create(f.output)
		if err != nil {
			return fmt.Errorf("cannot create output file: %w", err)
		}
		defer file.Close()
		w = file
	}

	reporter := report.GetConfig(f.format)
	if err := reporter.ReportConfig(result, w); err != nil {
		return fmt.Errorf("report generation failed: %w", err)
	}

	if f.output != "" {
		fmt.Fprintf(os.Stderr, "Report written to %s\n", f.output)
	}

	return thresholdError(f.failOn, result.SeverityCounts)
}

func runInteractive(f *scanFlags) (string, error) {
	var serverURL string
	var format string
	var timeout int
	var token string
	var allowInternal bool

	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().
				Title("MCP Server URL").
				Description("Enter the URL of the MCP server to scan").
				Placeholder("https://mcp-server.example.com/mcp").
				Value(&serverURL).
				Validate(func(s string) error {
					if s == "" {
						return fmt.Errorf("URL is required")
					}
					if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
						return fmt.Errorf("URL must start with http:// or https://")
					}
					return nil
				}),

			huh.NewSelect[string]().
				Title("Output Format").
				Options(
					huh.NewOption("Text (terminal)", "text"),
					huh.NewOption("JSON", "json"),
					huh.NewOption("HTML report", "html"),
				).
				Value(&format),

			huh.NewSelect[int]().
				Title("Timeout").
				Options(
					huh.NewOption("30 seconds", 30),
					huh.NewOption("60 seconds (default)", 60),
					huh.NewOption("120 seconds", 120),
				).
				Value(&timeout),

			huh.NewInput().
				Title("Auth Token (optional)").
				Description("Bearer token to send with requests").
				Placeholder("leave empty for no auth").
				Value(&token),

			huh.NewConfirm().
				Title("Allow scanning internal/private IPs?").
				Value(&allowInternal),
		),
	)

	if err := form.Run(); err != nil {
		return "", err
	}

	f.format = format
	f.timeout = timeout
	f.token = token
	f.allowInternal = allowInternal

	return serverURL, nil
}

func executeScan(f *scanFlags, serverURL string) error {
	s := scanner.New()
	s.Timeout = f.timeout
	s.URLGuard = &urlguard.Validator{
		AllowPrivateNetworks: f.allowInternal,
		ResolveHostnames:     true,
	}
	if f.token != "" {
		if strings.HasPrefix(f.token, "Bearer ") {
			s.Token = f.token
		} else {
			s.Token = "Bearer " + f.token
		}
	}

	var result *scanner.ScanResult
	var scanErr error

	if f.noProgress {
		result, scanErr = s.ScanHTTP(serverURL)
	} else {
		result, scanErr = runWithProgress(s, serverURL)
	}

	if scanErr != nil {
		return fmt.Errorf("scan failed: %w", scanErr)
	}

	var w io.Writer = os.Stdout
	if f.output != "" {
		file, err := os.Create(f.output)
		if err != nil {
			return fmt.Errorf("cannot create output file: %w", err)
		}
		defer file.Close()
		w = file
	}

	reporter := report.Get(f.format)
	if err := reporter.Report(result, w); err != nil {
		return fmt.Errorf("report generation failed: %w", err)
	}

	if f.output != "" {
		fmt.Fprintf(os.Stderr, "Report written to %s\n", f.output)
	}

	return nil
}

type progressModel struct {
	spinner  spinner.Model
	phase    string
	detail   string
	done     bool
	result   *scanner.ScanResult
	scanErr  error
	scanFunc func(progress chan<- [2]string) (*scanner.ScanResult, error)
}

type scanDoneMsg struct {
	result *scanner.ScanResult
	err    error
}

type progressMsg [2]string

func (m progressModel) Init() tea.Cmd {
	return tea.Batch(
		m.spinner.Tick,
		m.startScan(),
	)
}

func (m progressModel) startScan() tea.Cmd {
	return func() tea.Msg {
		ch := make(chan [2]string, 32)
		done := make(chan scanDoneMsg, 1)

		go func() {
			result, err := m.scanFunc(ch)
			close(ch)
			done <- scanDoneMsg{result, err}
		}()

		go func() {
			for p := range ch {
				tea.Println() // no-op to trigger update cycle — can't send directly
				_ = p
			}
		}()

		msg := <-done
		return msg
	}
}

func (m progressModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case scanDoneMsg:
		m.done = true
		m.result = msg.result
		m.scanErr = msg.err
		return m, tea.Quit
	case progressMsg:
		m.phase = msg[0]
		m.detail = msg[1]
		return m, nil
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spinner, cmd = m.spinner.Update(msg)
		return m, cmd
	case tea.KeyMsg:
		if msg.String() == "ctrl+c" {
			return m, tea.Quit
		}
	}
	return m, nil
}

var (
	stylePhase  = lipgloss.NewStyle().Foreground(lipgloss.Color("12")).Bold(true)
	styleDetail = lipgloss.NewStyle().Foreground(lipgloss.Color("245"))
)

func (m progressModel) View() string {
	if m.done {
		return ""
	}
	phase := m.phase
	if phase == "" {
		phase = "Initializing"
	}
	detail := m.detail
	if detail != "" {
		detail = " " + styleDetail.Render(detail)
	}
	return fmt.Sprintf("\n  %s %s%s\n", m.spinner.View(), stylePhase.Render(phase), detail)
}

func runWithProgress(s *scanner.Scanner, serverURL string) (*scanner.ScanResult, error) {
	progressCh := make(chan [2]string, 32)

	s.OnProgress = func(phase, detail string) {
		select {
		case progressCh <- [2]string{phase, detail}:
		default:
		}
	}

	sp := spinner.New()
	sp.Spinner = spinner.Dot
	sp.Style = lipgloss.NewStyle().Foreground(lipgloss.Color("205"))

	model := progressModel{
		spinner: sp,
		phase:   "Connecting",
		detail:  serverURL,
		scanFunc: func(progress chan<- [2]string) (*scanner.ScanResult, error) {
			return s.ScanHTTP(serverURL)
		},
	}

	p := tea.NewProgram(model, tea.WithOutput(os.Stderr))

	go func() {
		ticker := time.NewTicker(100 * time.Millisecond)
		defer ticker.Stop()
		for range ticker.C {
			select {
			case update, ok := <-progressCh:
				if !ok {
					return
				}
				p.Send(progressMsg(update))
			default:
			}
		}
	}()

	finalModel, err := p.Run()
	if err != nil {
		return nil, err
	}

	fm := finalModel.(progressModel)
	if fm.scanErr != nil {
		return nil, fm.scanErr
	}
	return fm.result, nil
}
