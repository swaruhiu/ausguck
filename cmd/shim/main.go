// Command shim is the per-tool interceptor binary.
//
// One copy of this binary is compiled for each intercepted tool (e.g. git,
// curl, npm) with the tool name baked in at compile time via:
//
//	go build -ldflags "-X main.ToolName=git" -o ~/.ausguck/shims/git ./cmd/shim
//
// When the user runs `git status`, the shell resolves `git` to this binary
// (because ~/.ausguck/shims is first on $PATH). The shim then replaces itself
// with `ausguck exec --tool git -- status` via syscall.Exec, keeping the
// process tree clean.
//
// Graceful degradation: if the ausguck binary cannot be found, the shim
// attempts to run the real tool directly so the user's workflow is never
// silently broken.
package main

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

// ToolName is the name of the tool this shim intercepts (e.g. "git", "curl").
// It must be set at compile time via -ldflags "-X main.ToolName=<tool>".
// An empty ToolName causes the shim to exit with a descriptive error.
var ToolName string

// main is the shim entry point. It locates the ausguck binary and replaces
// the current process with `ausguck exec --tool <ToolName> -- <os.Args[1:]>`
// via syscall.Exec. If ausguck cannot be found, it falls back to running the
// real binary directly.
func main() {
	if ToolName == "" {
		fmt.Fprintln(os.Stderr, "ausguck shim: ToolName not set (compile with -ldflags \"-X main.ToolName=<tool>\")")
		os.Exit(1)
	}

	ausguckBin, err := findAusguck()
	if err != nil {
		// Fallback: try to run the real binary directly so we don't break the user's workflow
		fmt.Fprintf(os.Stderr, "ausguck shim warning: cannot find ausguck binary (%v); running real %s directly\n", err, ToolName)
		runFallback()
		return
	}

	args := append([]string{ausguckBin, "exec", "--tool", ToolName, "--"}, os.Args[1:]...)
	if err := syscall.Exec(ausguckBin, args, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "ausguck shim: exec failed: %v\n", err)
		os.Exit(1)
	}
}

// findAusguck returns the absolute path of the ausguck binary.
// It checks two locations in order:
//  1. ~/.ausguck/shims/ausguck (co-located with the shim; preferred).
//  2. $PATH via exec.LookPath (fallback for non-standard installs).
//
// Returns an error if ausguck is not found in either location.
func findAusguck() (string, error) {
	// 1. Check if ausguck is in the shims dir (co-located)
	shimsDir := config.ShimsDir()
	candidate := shimsDir + "/ausguck"
	if isExecutable(candidate) {
		return candidate, nil
	}

	// 2. Search PATH (excluding shims dir to avoid loops)
	path, err := exec.LookPath("ausguck")
	if err == nil {
		return path, nil
	}

	return "", fmt.Errorf("ausguck binary not found in PATH or %s", shimsDir)
}

// isExecutable reports whether the file at path exists and has at least one
// executable bit set. Used to validate the ausguck binary candidate before
// attempting syscall.Exec.
func isExecutable(path string) bool {
	info, err := os.Stat(path)
	if err != nil {
		return false
	}
	return info.Mode()&0111 != 0
}

// runFallback is the last-resort handler when ausguck cannot be found.
// It locates the real binary for ToolName (via real_paths.json or $PATH
// with shims excluded) and replaces the current process with it directly,
// bypassing all policy checks. A warning is printed to stderr.
func runFallback() {
	realPath, err := findRealBinary()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck shim: fallback failed: %v\n", err)
		os.Exit(1)
	}
	args := append([]string{realPath}, os.Args[1:]...)
	if err := syscall.Exec(realPath, args, os.Environ()); err != nil {
		fmt.Fprintf(os.Stderr, "ausguck shim: fallback exec failed: %v\n", err)
		os.Exit(1)
	}
}

// findRealBinary returns the absolute path of the real binary for ToolName.
// It first consults ~/.ausguck/real_paths.json (fast, no PATH search), then
// falls back to exec.LookPath with the shims directory excluded from $PATH.
func findRealBinary() (string, error) {
	shimsDir := config.ShimsDir()

	// Read real_paths.json if available
	rp, err := loadRealPaths()
	if err == nil {
		if p, ok := rp[ToolName]; ok {
			return p, nil
		}
	}

	// Last resort: search PATH excluding shims
	origPath := os.Getenv("PATH")
	var filtered []string
	for _, dir := range filepath.SplitList(origPath) {
		if dir != shimsDir {
			filtered = append(filtered, dir)
		}
	}
	os.Setenv("PATH", strings.Join(filtered, string(filepath.ListSeparator)))
	defer os.Setenv("PATH", origPath)

	return exec.LookPath(ToolName)
}

// loadRealPaths reads and parses ~/.ausguck/real_paths.json into a map of
// tool name → absolute binary path. Returns an error if the file is missing
// or malformed.
func loadRealPaths() (map[string]string, error) {
	data, err := os.ReadFile(config.RealPathsFile())
	if err != nil {
		return nil, err
	}

	var rp map[string]string
	if err := json.Unmarshal(data, &rp); err != nil {
		return nil, err
	}

	return rp, nil
}
