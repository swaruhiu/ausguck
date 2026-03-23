// Command ausguck is the main Ausguck binary.
//
// It exposes three subcommands:
//
//	ausguck exec --tool <name> -- [args...]  hot path called by every shim
//	ausguck check <command-string>           evaluate a raw command against policy
//	ausguck install                          install PATH shims
//	ausguck setup-shell                      append shims dir to shell rc file
//	ausguck version                          print version and exit
//
// The exec subcommand is performance-sensitive: it is invoked on every
// intercepted tool call, so it avoids unnecessary allocations and exits via
// syscall.Exec (process replacement) rather than returning.
package main

import (
	"fmt"
	"os"
	"strings"

	"github.com/swaruhiu/ausguck/internal/config"
	execctx "github.com/swaruhiu/ausguck/internal/context"
	"github.com/swaruhiu/ausguck/internal/exec"
	"github.com/swaruhiu/ausguck/internal/logging"
	"github.com/swaruhiu/ausguck/internal/policy"
	"github.com/swaruhiu/ausguck/internal/shim"
	"github.com/swaruhiu/ausguck/internal/ui"
)

// version is the current Ausguck release. Bump this on every tagged release.
const version = "0.1.0"

// main is the CLI entry point. It dispatches to a subcommand handler based
// on os.Args[1] and exits non-zero on any unrecognised subcommand.
func main() {
	if len(os.Args) < 2 {
		printUsage()
		os.Exit(1)
	}

	switch os.Args[1] {
	case "exec":
		cmdExec(os.Args[2:])
	case "check":
		cmdCheck(os.Args[2:])
	case "install":
		cmdInstall()
	case "setup-shell":
		cmdSetupShell()
	case "version", "--version", "-v":
		fmt.Printf("ausguck %s\n", version)
	case "help", "--help", "-h":
		printUsage()
	default:
		fmt.Fprintf(os.Stderr, "ausguck: unknown command %q\n\n", os.Args[1])
		printUsage()
		os.Exit(1)
	}
}

// cmdExec is the hot path invoked by every shim binary.
// It loads config and real_paths.json, captures execution context, runs the
// policy pipeline, writes an audit log entry, and then either blocks,
// prompts for approval, or replaces itself with the real binary via
// syscall.Exec.
//
// Failures in non-critical steps (config load, context capture, logging) are
// printed as warnings but never prevent execution. Only hard failures (missing
// real_paths.json, missing binary path, blocked policy, denied approval) cause
// a non-zero exit.
//
// Usage: ausguck exec --tool <name> -- <args...>
func cmdExec(args []string) {
	toolName, toolArgs, err := parseExecArgs(args)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck exec: %v\n", err)
		os.Exit(1)
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck: warning: could not load config: %v\n", err)
		cfg = config.DefaultConfig()
	}

	realPaths, err := exec.LoadRealPaths()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck: %v\n", err)
		os.Exit(1)
	}

	realPath, err := realPaths.Lookup(toolName)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck: %v\n", err)
		os.Exit(1)
	}

	argv := append([]string{realPath}, toolArgs...)

	ctx, err := execctx.Capture(toolName, argv)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck: warning: could not capture context: %v\n", err)
	}

	res := policy.Evaluate(ctx, cfg)

	// Always log (best-effort — never block execution due to log failure)
	if logErr := logging.Write(ctx, res); logErr != nil {
		fmt.Fprintf(os.Stderr, "ausguck: warning: audit log failed: %v\n", logErr)
	}

	switch res.Decision {
	case policy.Block:
		ui.PrintBlocked(ctx, res)
		os.Exit(1)

	case policy.Approve:
		approved, err := ui.PromptApproval(ctx, res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ausguck: approval prompt failed: %v\n", err)
			os.Exit(1)
		}

		if !approved {
			fmt.Fprintln(os.Stderr, "ausguck: command cancelled.")
			os.Exit(1)
		}

		fallthrough

	case policy.Allow:
		if err := exec.Exec(realPath, argv); err != nil {
			fmt.Fprintf(os.Stderr, "ausguck: exec failed: %v\n", err)
			os.Exit(1)
		}
	}
}

// cmdCheck evaluates a raw command string against the policy engine.
// It is designed to be called from a shell preexec hook, allowing Ausguck
// to monitor commands (like rm) that are not shimmed via PATH.
//
// Exit codes:
//
//	0 — command is allowed
//	1 — command was blocked or approval was denied
//
// Usage: ausguck check "rm -rf /tmp/important"
func cmdCheck(args []string) {
	if len(args) == 0 {
		fmt.Fprintln(os.Stderr, "ausguck check: requires a command string")
		os.Exit(1)
	}

	cmdStr := strings.Join(args, " ")
	fields := strings.Fields(cmdStr)
	if len(fields) == 0 {
		return // empty command, allow
	}

	toolName := fields[0]

	// If a shim exists for this tool, it will handle policy evaluation
	// via cmdExec — skip here to avoid double prompting.
	if shim.HasShim(toolName) {
		return
	}

	cfg, err := config.Load()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck: warning: could not load config: %v\n", err)
		cfg = config.DefaultConfig()
	}

	ctx, err := execctx.Capture(toolName, fields)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck: warning: could not capture context: %v\n", err)
	}

	res := policy.Evaluate(ctx, cfg)

	if logErr := logging.Write(ctx, res); logErr != nil {
		fmt.Fprintf(os.Stderr, "ausguck: warning: audit log failed: %v\n", logErr)
	}

	switch res.Decision {
	case policy.Block:
		ui.PrintBlocked(ctx, res)
		os.Exit(1)

	case policy.Approve:
		approved, err := ui.PromptApproval(ctx, res)
		if err != nil {
			fmt.Fprintf(os.Stderr, "ausguck: approval prompt failed: %v\n", err)
			os.Exit(1)
		}
		if !approved {
			fmt.Fprintln(os.Stderr, "ausguck: command cancelled.")
			os.Exit(1)
		}

	case policy.Allow:
		// silent pass-through
	}
}

// parseExecArgs parses the argument slice passed to cmdExec.
// Expected format: --tool <name> -- [args...]
// Returns the tool name and the remaining args to pass to the real binary.
func parseExecArgs(args []string) (tool string, toolArgs []string, err error) {
	// Expected: --tool <name> -- <args...>
	i := 0
	for i < len(args) {
		switch args[i] {
		case "--tool":
			if i+1 >= len(args) {
				return "", nil, fmt.Errorf("--tool requires an argument")
			}

			tool = args[i+1]
			i += 2
		case "--":
			toolArgs = args[i+1:]
			i = len(args)
		default:
			return "", nil, fmt.Errorf("unexpected argument: %q", args[i])
		}
	}

	if tool == "" {
		return "", nil, fmt.Errorf("--tool is required")
	}

	return tool, toolArgs, nil
}

// cmdInstall is the handler for `ausguck install`.
// It delegates to shim.Install, passing the path of the currently running
// ausguck binary so the installer can locate the cmd/shim source tree.
func cmdInstall() {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck install: cannot determine executable path: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("Ausguck installer")
	fmt.Println("─────────────────")
	fmt.Println("Detecting tools...")

	if err := shim.Install(exe); err != nil {
		fmt.Fprintf(os.Stderr, "ausguck install: %v\n", err)
		os.Exit(1)
	}
}

// cmdSetupShell is the handler for `ausguck setup-shell`.
// It automatically appends the Ausguck PATH export and (for zsh) shell hook
// to the user's shell rc file.
func cmdSetupShell() {
	shell := shim.DetectShell()
	rcFile := shim.ShellRCFile(shell)
	shimsDir := config.ShimsDir()

	// Check if already configured
	content, err := os.ReadFile(rcFile)
	if err != nil && !os.IsNotExist(err) {
		fmt.Fprintf(os.Stderr, "ausguck setup-shell: cannot read %s: %v\n", rcFile, err)
		os.Exit(1)
	}

	if strings.Contains(string(content), shim.Marker) {
		fmt.Printf("Ausguck is already configured in %s\n", rcFile)
		return
	}

	snippet := "\n" + shim.ShellSnippet(shimsDir, shell)

	// Append to rc file
	f, err := os.OpenFile(rcFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0644)
	if err != nil {
		fmt.Fprintf(os.Stderr, "ausguck setup-shell: cannot open %s: %v\n", rcFile, err)
		os.Exit(1)
	}
	if _, err := f.WriteString(snippet); err != nil {
		f.Close()
		fmt.Fprintf(os.Stderr, "ausguck setup-shell: cannot write to %s: %v\n", rcFile, err)
		os.Exit(1)
	}

	if err := f.Close(); err != nil {
		fmt.Fprintf(os.Stderr, "ausguck setup-shell: cannot write to %s: %v\n", rcFile, err)
		os.Exit(1)
	}

	fmt.Printf("✓ Ausguck configuration appended to %s\n", rcFile)
	fmt.Println("\nReload your shell to activate:")
	fmt.Printf("  source %s\n", rcFile)
}

// printUsage writes a short usage summary to stdout.
func printUsage() {
	fmt.Print(`ausguck - local execution safety layer for AI-assisted development

Usage:
  ausguck exec --tool <name> -- [args...]   intercept and evaluate a command
  ausguck check <command-string>            evaluate a raw command (for shell hooks)
  ausguck install                           install PATH shims
  ausguck setup-shell                       add shims dir to shell rc file
  ausguck version                           print version

`)
}
