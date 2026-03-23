// Package context captures the runtime context of an intercepted command.
// The ExecContext struct is the primary data carrier that flows through
// the entire Ausguck pipeline: capture → policy → logging → ui.
package context

import (
	"fmt"
	"os"
	"os/user"
	"runtime"
	"strconv"
	"strings"
	"time"
)

// ExecContext holds all observable facts about a single intercepted command
// invocation. It is populated once by Capture and then treated as read-only
// by all downstream consumers (policy, logging, ui).
type ExecContext struct {
	// Timestamp is the UTC time at which the shim intercepted the command.
	Timestamp time.Time `json:"ts"`

	// Tool is the logical name of the intercepted tool (e.g. "git", "curl").
	// This is the shim name, not the resolved binary path.
	Tool string `json:"tool"`

	// Argv is the full argument vector passed to the real binary, with
	// argv[0] set to the real binary path (matching POSIX convention).
	Argv []string `json:"argv"`

	// Cwd is the working directory at the time of invocation.
	Cwd string `json:"cwd"`

	// User is the OS username of the process owner.
	User string `json:"user"`

	// ParentName is a best-effort name of the parent process (e.g. "zsh",
	// "cursor"). On unsupported platforms it falls back to the numeric PID.
	ParentName string `json:"parent"`

	// TraceID is an optional correlation identifier injected via the
	// AUSGUCK_TRACE_ID environment variable. Intended for IDE integrations
	// that want to correlate Ausguck events with their own session IDs.
	TraceID string `json:"trace_id,omitempty"`
}

// Capture collects the runtime context for a command invocation.
// It reads the working directory, current user, parent process name, and
// optional trace ID from the environment. The returned error is always nil
// in the current implementation; the signature allows future fallible
// collection steps without breaking callers.
func Capture(tool string, argv []string) (*ExecContext, error) {
	cwd, err := os.Getwd()
	if err != nil {
		cwd = "unknown"
	}

	username := currentUser()
	parent := parentProcessName()
	traceID := os.Getenv("AUSGUCK_TRACE_ID")

	return &ExecContext{
		Timestamp:  time.Now().UTC(),
		Tool:       tool,
		Argv:       argv,
		Cwd:        cwd,
		User:       username,
		ParentName: parent,
		TraceID:    traceID,
	}, nil
}

// currentUser returns the OS username of the current process.
// Falls back to the USER environment variable if the OS lookup fails.
func currentUser() string {
	u, err := user.Current()
	if err != nil {
		return os.Getenv("USER")
	}

	return u.Username
}

// parentProcessName returns a human-readable name for the parent process.
// On Linux it reads /proc/<ppid>/comm; on macOS it reads /proc/<ppid>/status
// (best-effort — macOS does not expose /proc by default, so this often falls
// back to the numeric PID). On other platforms the PID is returned directly.
func parentProcessName() string {
	ppid := os.Getppid()
	if ppid <= 0 {
		return "unknown"
	}

	switch runtime.GOOS {
	case "darwin", "linux":
		return readProcName(ppid)
	default:
		return fmt.Sprintf("pid:%d", ppid)
	}
}

// readProcName attempts to resolve a process name from the /proc filesystem.
// It tries /proc/<pid>/comm first (Linux), then /proc/<pid>/status (fallback).
// Returns the numeric PID as a string if neither source is readable.
func readProcName(pid int) string {
	// /proc/<pid>/comm on Linux
	commPath := fmt.Sprintf("/proc/%d/comm", pid)
	if data, err := os.ReadFile(commPath); err == nil {
		return strings.TrimSpace(string(data))
	}

	// macOS
	if data, err := os.ReadFile(fmt.Sprintf("/proc/%d/status", pid)); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "Name:") {
				return strings.TrimSpace(strings.TrimPrefix(line, "Name:"))
			}
		}
	}

	return strconv.Itoa(pid)
}
