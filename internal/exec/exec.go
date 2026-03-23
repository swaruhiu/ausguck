// Package exec handles real binary discovery and process replacement.
//
// The primary function is Exec, which uses syscall.Exec to replace the current
// process with the real tool binary. This keeps the process tree clean: no
// Ausguck wrapper process persists after the real binary starts.
//
// RealPaths is a map loaded from ~/.ausguck/real_paths.json, which is written
// by `ausguck install`. It records the absolute path of each real binary so
// that shims can find them without searching $PATH at runtime.
package exec

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/swaruhiu/ausguck/internal/config"
)

// RealPaths maps a tool name (e.g. "git") to the absolute path of its real
// binary (e.g. "/usr/bin/git"). It is serialised as JSON in
// ~/.ausguck/real_paths.json and written by `ausguck install`.
type RealPaths map[string]string

// LoadRealPaths reads and parses ~/.ausguck/real_paths.json.
// Returns a descriptive error if the file is missing (directing the user to
// run `ausguck install`) or if the JSON is malformed.
func LoadRealPaths() (RealPaths, error) {
	data, err := os.ReadFile(config.RealPathsFile())
	if err != nil {
		return nil, fmt.Errorf("real_paths.json not found — run 'ausguck install' first: %w", err)
	}

	var rp RealPaths
	if err := json.Unmarshal(data, &rp); err != nil {
		return nil, fmt.Errorf("parse real_paths.json: %w", err)
	}

	return rp, nil
}

// Lookup returns the absolute path of the real binary for tool.
// Returns an error if the tool was not recorded during installation,
// directing the user to re-run `ausguck install`.
func (rp RealPaths) Lookup(tool string) (string, error) {
	path, ok := rp[tool]
	if !ok {
		return "", fmt.Errorf("no real path recorded for tool %q — re-run 'ausguck install'", tool)
	}

	return path, nil
}

// Exec replaces the current process with the real binary.
// Uses syscall.Exec so the real tool inherits stdin/stdout/stderr
// and the process tree looks clean (no wrapper process).
func Exec(realPath string, argv []string) error {
	env := os.Environ()
	return syscall.Exec(realPath, argv, env)
}

// Run spawns the real binary as a child process (used when we need
// to capture output, e.g. for analysis). Inherits stdio.
func Run(realPath string, argv []string) error {
	cmd := exec.Command(realPath, argv[1:]...)
	cmd.Stdin = os.Stdin
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// FindReal locates the real binary for a tool by searching PATH,
// explicitly skipping the ausguck shims directory.
func FindReal(tool string) (string, error) {
	shimsDir := config.ShimsDir()

	origPath := os.Getenv("PATH")
	filteredPath := filterPath(origPath, shimsDir)

	// Temporarily override PATH so exec.LookPath skips shims
	os.Setenv("PATH", filteredPath)
	defer os.Setenv("PATH", origPath)

	realPath, err := exec.LookPath(tool)
	if err != nil {
		return "", fmt.Errorf("cannot find real binary for %q: %w", tool, err)
	}
	return realPath, nil
}

// filterPath returns a copy of pathEnv (a colon-separated PATH string) with
// all entries equal to exclude removed. Used to prevent shim-directory loops
// when searching for real binaries via exec.LookPath.
func filterPath(pathEnv, exclude string) string {
	var kept []string
	for _, dir := range filepath.SplitList(pathEnv) {
		if dir != exclude {
			kept = append(kept, dir)
		}
	}
	return strings.Join(kept, string(filepath.ListSeparator))
}
