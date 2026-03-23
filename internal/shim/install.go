// Package shim implements the Ausguck shim installer.
//
// The installer performs three steps:
//  1. Detects the real binary path for each tool in DefaultTools by searching
//     $PATH with the shims directory excluded (to avoid resolving to itself).
//  2. Writes the tool→path map to ~/.ausguck/real_paths.json.
//  3. Compiles a per-tool shim binary from cmd/shim with the tool name baked
//     in via -ldflags, and places it in ~/.ausguck/shims/<tool>.
//
// Distribution note: during development, shims are compiled at install time
// (requires Go on the target machine). For distribution, the plan is to
// embed pre-built shim binaries inside the ausguck binary via go:embed and
// extract them at install time. The Install function's write-to-disk step
// is the only part that changes; all other logic remains identical.
package shim

import (
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"

	"github.com/swaruhiu/ausguck/internal/config"
)

// DefaultTools is the ordered list of tool names that Ausguck installs shims
// for by default. Tools absent from the system are silently skipped during
// installation. Add entries here to intercept additional tools.
var DefaultTools = []string{
	"curl", "wget",
	"git",
	"npm", "pnpm", "yarn",
	"pip", "pip3", "poetry",
	"brew",
	"apt", "apt-get",
}

// Install is the entry point for `ausguck install`. It:
//  1. Creates ~/.ausguck/shims/ and ~/.ausguck/logs/.
//  2. Detects real binary paths for all DefaultTools.
//  3. Writes ~/.ausguck/real_paths.json.
//  4. Compiles a shim binary for each detected tool.
//  5. Prints PATH activation instructions.
//
// ausguckBin is the absolute path to the currently running ausguck binary,
// used to locate the cmd/shim source tree for compilation.
func Install(ausguckBin string) error {
	shimsDir := config.ShimsDir()
	if err := os.MkdirAll(shimsDir, 0755); err != nil {
		return fmt.Errorf("create shims dir: %w", err)
	}

	if err := os.MkdirAll(config.LogsDir(), 0700); err != nil {
		return fmt.Errorf("create logs dir: %w", err)
	}

	realPaths, err := detectRealPaths()
	if err != nil {
		return err
	}

	if err := writeRealPaths(realPaths); err != nil {
		return err
	}

	shimSrc := findShimSource(ausguckBin)
	if shimSrc == "" {
		return fmt.Errorf("cannot locate cmd/shim source — ensure you are running from the ausguck source tree")
	}

	installed := 0
	for tool := range realPaths {
		shimPath := filepath.Join(shimsDir, tool)
		if err := compileShim(shimSrc, shimPath, tool); err != nil {
			fmt.Fprintf(os.Stderr, "  warning: could not compile shim for %s: %v\n", tool, err)
			continue
		}
		fmt.Printf("  ✓ %s → %s\n", tool, realPaths[tool])
		installed++
	}

	fmt.Printf("\nInstalled %d shims to %s\n", installed, shimsDir)
	printPathInstructions(shimsDir)
	return nil
}

// detectRealPaths searches $PATH (with the shims directory excluded) for each
// tool in DefaultTools and returns a map of tool name → absolute binary path.
// Tools not found on the system are silently omitted.
// Returns an error only if no tools at all are found.
func detectRealPaths() (map[string]string, error) {
	shimsDir := config.ShimsDir()
	origPath := os.Getenv("PATH")

	// Filter shims dir out of PATH so we find the real binaries
	var filteredDirs []string
	for _, dir := range filepath.SplitList(origPath) {
		if dir != shimsDir {
			filteredDirs = append(filteredDirs, dir)
		}
	}
	filteredPath := strings.Join(filteredDirs, string(filepath.ListSeparator))

	os.Setenv("PATH", filteredPath)
	defer os.Setenv("PATH", origPath)

	realPaths := make(map[string]string)
	for _, tool := range DefaultTools {
		path, err := exec.LookPath(tool)
		if err != nil {
			// Tool not installed on this system — skip silently
			continue
		}
		realPaths[tool] = path
	}

	if len(realPaths) == 0 {
		return nil, fmt.Errorf("no supported tools found on PATH")
	}
	return realPaths, nil
}

// writeRealPaths serialises realPaths as indented JSON and writes it to
// ~/.ausguck/real_paths.json with mode 0600.
func writeRealPaths(realPaths map[string]string) error {
	data, err := json.MarshalIndent(realPaths, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal real_paths: %w", err)
	}
	if err := os.MkdirAll(config.AusguckDir(), 0755); err != nil {
		return fmt.Errorf("create ausguck dir: %w", err)
	}
	if err := os.WriteFile(config.RealPathsFile(), data, 0600); err != nil {
		return fmt.Errorf("write real_paths.json: %w", err)
	}
	return nil
}

// compileShim compiles cmd/shim into outputPath with the tool name baked in
// via -ldflags "-X main.ToolName=<toolName>". The resulting binary is a
// self-contained interceptor for that specific tool.
func compileShim(shimSrc, outputPath, toolName string) error {
	ldflags := fmt.Sprintf("-X main.ToolName=%s", toolName)
	cmd := exec.Command("go", "build",
		"-ldflags", ldflags,
		"-o", outputPath,
		shimSrc,
	)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

// findShimSource locates the cmd/shim Go package directory so that
// compileShim can pass it to `go build`. It tries two locations in order:
//  1. Relative to the running ausguck binary (works for installed binaries
//     built with `make install` from the source tree).
//  2. Relative to the current working directory (works for `go run`).
//
// Returns an empty string if neither location is found, which causes Install
// to return a descriptive error.
func findShimSource(ausguckBin string) string {
	// Try relative to ausguck binary location (works for installed binary)
	if ausguckBin != "" {
		candidate := filepath.Join(filepath.Dir(ausguckBin), "..", "cmd", "shim")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}

	// Try current working directory (works when running via `go run`)
	cwd, err := os.Getwd()
	if err == nil {
		candidate := filepath.Join(cwd, "cmd", "shim")
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}

	return ""
}

// Marker is the comment prefix written at the start of the shell snippet.
// Used by cmdSetupShell to detect whether Ausguck is already configured in
// the user's rc file, avoiding duplicate entries.
const Marker = "# Ausguck PATH shims"

// HasShim reports whether a compiled shim binary exists for the named tool
// in ~/.ausguck/shims/. Used by cmdCheck to skip policy evaluation for
// commands that will be intercepted by the shim anyway.
func HasShim(tool string) bool {
	shimPath := filepath.Join(config.ShimsDir(), tool)
	_, err := os.Stat(shimPath)
	return err == nil
}

// ZshHookSnippet is the zsh shell hook that monitors non-shimmed commands
// (e.g. rm) by intercepting the accept-line widget.
const ZshHookSnippet = `# Ausguck shell hook - monitors non-shimmed commands (e.g. rm)
ausguck-accept-line() {
    local cmd="$BUFFER"
    if [[ -n "$cmd" ]] && command -v ausguck &>/dev/null; then
        ausguck check "$cmd" || { zle reset-prompt; return 1; }
    fi
    zle .accept-line
}
zle -N accept-line ausguck-accept-line
`

// ShellSnippet returns the complete shell configuration snippet for the given
// shell and shims directory. It includes the PATH export and, for zsh, the
// accept-line hook. The returned string is ready to append to a shell rc file.
func ShellSnippet(shimsDir, shell string) string {
	var b strings.Builder
	b.WriteString(Marker + " - must be last\n")
	fmt.Fprintf(&b, `export PATH="%s:$PATH"`+"\n", shimsDir)
	if shell == "zsh" {
		b.WriteString("\n")
		b.WriteString(ZshHookSnippet)
	}
	return b.String()
}

// printPathInstructions prints the shell rc snippet the user must add to
// activate Ausguck, tailored to their detected shell and OS.
func printPathInstructions(shimsDir string) {
	shell := DetectShell()
	rcFile := ShellRCFile(shell)

	snippet := ShellSnippet(shimsDir, shell)

	fmt.Println()
	fmt.Println("─────────────────────────────────────────────")
	fmt.Println("To activate Ausguck, add the following to your shell config.")
	fmt.Println()
	fmt.Printf("  Add these lines to %s:\n\n", rcFile)

	// Indent each line of the snippet for display
	for _, line := range strings.Split(strings.TrimRight(snippet, "\n"), "\n") {
		fmt.Printf("    %s\n", line)
	}

	fmt.Println()
	fmt.Printf("  Then reload your shell:\n\n")
	fmt.Printf("    source %s\n", rcFile)
	fmt.Println()
	fmt.Println("  Or run 'ausguck setup-shell' to do this automatically.")
	fmt.Println("─────────────────────────────────────────────")
}

// DetectShell returns the base name of the user's current shell by reading
// the SHELL environment variable. Defaults to "zsh" if unset.
func DetectShell() string {
	shell := os.Getenv("SHELL")
	if shell == "" {
		return "zsh"
	}
	return filepath.Base(shell)
}

// ShellRCFile returns the conventional rc file path for the given shell name
// on the current OS. Used by printPathInstructions to tell the user exactly
// which file to edit.
func ShellRCFile(shell string) string {
	home := config.HomeDir()
	switch shell {
	case "zsh":
		return filepath.Join(home, ".zshrc")
	case "bash":
		if runtime.GOOS == "darwin" {
			return filepath.Join(home, ".bash_profile")
		}
		return filepath.Join(home, ".bashrc")
	case "fish":
		return filepath.Join(home, ".config", "fish", "config.fish")
	default:
		return filepath.Join(home, ".profile")
	}
}
