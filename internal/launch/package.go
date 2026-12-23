package launch

import (
	"regexp"
	"strings"
)

type PackageRef struct {
	Ecosystem string `json:"ecosystem"`
	Name      string `json:"name"`
	Version   string `json:"version"`
	Pinned    bool   `json:"pinned"`
}

var exactVersion = regexp.MustCompile(`^\d+(?:\.\d+)*(?:[-+][0-9A-Za-z.-]+)?$`)
var environmentAssignment = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*=`)

func ResolvePackage(command string, args []string) *PackageRef {
	command, args = unwrap(command, args)
	base := executableName(command)

	switch base {
	case "npx", "bunx":
		return npmPackage(args)
	case "pnpm", "yarn":
		if len(args) > 0 && args[0] == "dlx" {
			return npmPackage(args[1:])
		}
	case "npm":
		if len(args) > 0 && args[0] == "exec" {
			return npmPackage(args[1:])
		}
	case "uvx":
		return pythonPackage(args)
	case "uv":
		if len(args) > 1 && args[0] == "tool" && args[1] == "run" {
			return pythonPackage(args[2:])
		}
	case "pipx":
		if len(args) > 0 && args[0] == "run" {
			return pythonPackage(args[1:])
		}
	case "docker", "podman":
		if len(args) > 0 && args[0] == "run" {
			return containerPackage(args[1:])
		}
	}
	return nil
}

func unwrap(command string, args []string) (string, []string) {
	for {
		base := executableName(command)
		switch {
		case base == "sudo" || base == "env":
			for base == "env" && len(args) > 0 && (environmentAssignment.MatchString(args[0]) || strings.HasPrefix(args[0], "-")) {
				args = args[1:]
			}
			if len(args) == 0 {
				return command, args
			}
			command, args = args[0], args[1:]
		case base == "cmd" && len(args) > 1 && strings.EqualFold(args[0], "/c"):
			command, args = args[1], args[2:]
		default:
			for len(args) > 0 && environmentAssignment.MatchString(args[0]) {
				args = args[1:]
			}
			return command, args
		}
	}
}

func executableName(command string) string {
	command = strings.ReplaceAll(strings.TrimSpace(command), "\\", "/")
	if i := strings.LastIndex(command, "/"); i >= 0 {
		command = command[i+1:]
	}
	command = strings.ToLower(command)
	command = strings.TrimSuffix(command, ".exe")
	command = strings.TrimSuffix(command, ".cmd")
	return command
}

func npmPackage(args []string) *PackageRef {
	name := firstPackage(args, map[string]bool{"-p": true, "--package": true})
	if name == "" {
		return nil
	}
	return splitPackage("npm", name)
}

func pythonPackage(args []string) *PackageRef {
	name := firstPackage(args, map[string]bool{"--from": true})
	if name == "" {
		return nil
	}
	return splitPackage("pypi", name)
}

func firstPackage(args []string, valuedOptions map[string]bool) string {
	for i := 0; i < len(args); i++ {
		arg := args[i]
		if valuedOptions[arg] {
			i++
			continue
		}
		if strings.HasPrefix(arg, "--package=") || strings.HasPrefix(arg, "--from=") {
			return arg[strings.Index(arg, "=")+1:]
		}
		if strings.HasPrefix(arg, "-") || arg == "" {
			continue
		}
		return arg
	}
	return ""
}

func splitPackage(ecosystem, value string) *PackageRef {
	ref := &PackageRef{Ecosystem: ecosystem, Name: value}
	if ecosystem == "pypi" {
		if i := strings.Index(value, "=="); i > 0 {
			ref.Name, ref.Version = value[:i], value[i+2:]
		} else if i := strings.LastIndex(value, "@"); i > 0 {
			ref.Name, ref.Version = value[:i], value[i+1:]
		}
	} else {
		start := 0
		if strings.HasPrefix(value, "@") {
			start = strings.Index(value, "/") + 1
		}
		if i := strings.LastIndex(value[start:], "@"); i >= 0 {
			i += start
			ref.Name, ref.Version = value[:i], value[i+1:]
		}
	}
	ref.Pinned = ref.Version != "" && exactVersion.MatchString(ref.Version)
	return ref
}

func containerPackage(args []string) *PackageRef {
	valueOptions := map[string]bool{
		"-e": true, "--env": true, "-p": true, "--publish": true, "-v": true,
		"--volume": true, "--name": true, "--network": true, "--workdir": true,
	}
	name := firstPackage(args, valueOptions)
	if name == "" {
		return nil
	}
	ref := &PackageRef{Ecosystem: "docker", Name: name}
	if i := strings.LastIndex(name, "@"); i > 0 {
		ref.Name, ref.Version = name[:i], name[i+1:]
		ref.Pinned = strings.HasPrefix(ref.Version, "sha256:") && len(ref.Version) > 7
	} else if i := strings.LastIndex(name, ":"); i > strings.LastIndex(name, "/") {
		ref.Name, ref.Version = name[:i], name[i+1:]
	}
	return ref
}
