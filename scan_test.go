package main

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"testing"
)

func TestExecuteScanNoProgressIsSilent(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"jsonrpc":"2.0","id":1,"result":{"tools":[]}}`)
	}))
	defer srv.Close()

	readErr, writeErr, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	originalStderr := os.Stderr
	os.Stderr = writeErr
	defer func() { os.Stderr = originalStderr }()

	scanErr := executeScan(&scanFlags{
		format:        "json",
		noProgress:    true,
		allowInternal: true,
	}, srv.URL)
	os.Stderr = originalStderr
	if err := writeErr.Close(); err != nil {
		t.Fatal(err)
	}
	output, err := io.ReadAll(readErr)
	readErr.Close()
	if err != nil {
		t.Fatal(err)
	}
	if scanErr != nil {
		t.Fatal(scanErr)
	}
	if len(output) != 0 {
		t.Errorf("expected no progress output, got %q", output)
	}
}
