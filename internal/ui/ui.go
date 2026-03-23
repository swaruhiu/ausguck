// Package ui renders Ausguck's terminal output.
//
// It provides two public entry points:
//   - PrintBlocked: prints the impact card and a BLOCKED banner; used when
//     policy.Decision is Block.
//   - PromptApproval: prints the impact card and reads a y/N response from
//     /dev/tty; used when policy.Decision is Approve.
//
// All output is written to os.Stderr so that it does not interfere with the
// stdout of the real tool (which may be piped or redirected by the caller).
// ANSI colour codes are used unconditionally; a future improvement would be
// to detect NO_COLOR or non-TTY stderr and suppress them.
package ui

import (
	"fmt"
	"os"
	"strings"

	execctx "github.com/swaruhiu/ausguck/internal/context"
	"github.com/swaruhiu/ausguck/internal/policy"
)

// ANSI escape codes used for terminal colouring.
const (
	colorReset  = "\033[0m"
	colorRed    = "\033[31m"
	colorYellow = "\033[33m"
	colorGreen  = "\033[32m"
	colorBold   = "\033[1m"
)

// PrintImpactCard writes a formatted summary of the intercepted command to
// stderr. The card includes the tool name, full command, risk level, reasons,
// network targets, and sensitive paths. The border colour reflects the risk
// level (green / yellow / red).
//
// PrintImpactCard is called by both PrintBlocked and PromptApproval.
func PrintImpactCard(ctx *execctx.ExecContext, res *policy.Result) {
	fmt.Fprintln(os.Stderr)

	fmt.Fprintf(
		os.Stderr,
		"%s%s── Ausguck ──────────────────────────────────%s\n",
		colorBold,
		riskColor(res.Risk),
		colorReset,
	)

	fmt.Fprintf(
		os.Stderr,
		"%s Tool:%s    %s\n",
		colorBold, colorReset,
		ctx.Tool,
	)

	fmt.Fprintf(
		os.Stderr,
		"%s Command:%s %s\n",
		colorBold, colorReset,
		strings.Join(ctx.Argv, " "),
	)

	fmt.Fprintf(
		os.Stderr,
		"%s Risk:%s    %s%s%s\n",
		colorBold, colorReset,
		riskColor(res.Risk), res.Risk.String(), colorReset,
	)

	if len(res.Reasons) > 0 {
		fmt.Fprintf(os.Stderr, "%s Reasons:%s\n", colorBold, colorReset)
		for _, r := range res.Reasons {
			fmt.Fprintf(os.Stderr, "   • %s\n", r)
		}
	}

	if len(res.NetworkTargets) > 0 {
		fmt.Fprintf(os.Stderr, "%s Network:%s  %s\n", colorBold, colorReset, strings.Join(res.NetworkTargets, ", "))
	}

	if len(res.SensitivePaths) > 0 {
		fmt.Fprintf(os.Stderr, "%s Paths:%s    %s\n", colorBold, colorReset, strings.Join(res.SensitivePaths, ", "))
	}

	fmt.Fprintf(os.Stderr, "%s─────────────────────────────────────────────%s\n", riskColor(res.Risk), colorReset)
}

// PrintBlocked prints the impact card followed by a red BLOCKED banner.
// It does not exit; the caller is responsible for calling os.Exit(1).
func PrintBlocked(ctx *execctx.ExecContext, res *policy.Result) {
	PrintImpactCard(ctx, res)
	fmt.Fprintf(
		os.Stderr,
		"%s%s BLOCKED%s — command will not run.\n\n",
		colorBold, colorRed, colorReset,
	)
}

// PromptApproval shows the impact card and asks for y/N.
// It reads from /dev/tty directly so it works even when stdin is piped.
// Returns true if the user approved.
func PromptApproval(
	ctx *execctx.ExecContext,
	res *policy.Result,
) (bool, error) {
	PrintImpactCard(ctx, res)

	fmt.Fprintf(
		os.Stderr,
		"%sProceed?%s [y/N] ",
		colorBold, colorReset,
	)

	tty, err := os.Open("/dev/tty")
	if err != nil {
		return false, fmt.Errorf("cannot open /dev/tty for approval prompt: %w", err)
	}
	defer tty.Close()

	var response string
	buf := make([]byte, 64)
	n, _ := tty.Read(buf)
	response = strings.TrimSpace(strings.ToLower(string(buf[:n])))

	fmt.Fprintln(os.Stderr)
	return response == "y" || response == "yes", nil
}

// riskColor returns the ANSI colour code appropriate for the given risk level:
// green for Low, yellow for Med, red for High.
func riskColor(r policy.Risk) string {
	switch r {
	case policy.High:
		return colorRed
	case policy.Med:
		return colorYellow
	default:
		return colorGreen
	}
}
