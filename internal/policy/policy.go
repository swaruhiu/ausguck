// Package policy implements Ausguck's risk evaluation pipeline.
//
// The entry point is Evaluate, which accepts an ExecContext and a Config and
// returns a Result containing a Decision (Allow / Approve / Block), a Risk
// level (Low / Med / High), and the human-readable reasons that led to the
// decision.
//
// Evaluation is a sequential pipeline of focused check functions. Each check
// calls escalate(), which only raises the decision/risk level — never lowers
// it — so the strictest matching rule always wins.
//
// To add a new check:
//  1. Write a func checkXxx(ctx *execctx.ExecContext, res *Result) function.
//  2. Call escalate(res, <decision>, <risk>, "reason") inside it.
//  3. Add the call to Evaluate in the appropriate position.
package policy

import (
	"fmt"
	"net/url"
	"strings"

	"github.com/swaruhiu/ausguck/internal/config"
	execctx "github.com/swaruhiu/ausguck/internal/context"
)

// Decision represents the outcome of policy evaluation for a single command.
// Values are ordered by severity: Allow < Approve < Block.
// The escalate helper relies on this ordering.
type Decision int

const (
	// Allow means the command may proceed without user interaction.
	Allow Decision = iota
	// Approve means the command requires explicit user confirmation before
	// the real binary is executed.
	Approve
	// Block means the command is denied outright; the real binary is never
	// executed and Ausguck exits non-zero.
	Block
)

// String returns the lowercase string representation of a Decision,
// suitable for use in log records and UI output.
func (d Decision) String() string {
	switch d {
	case Allow:
		return "allow"
	case Approve:
		return "approve"
	case Block:
		return "block"
	default:
		return "unknown"
	}
}

// Risk represents the assessed danger level of a command.
// Values are ordered by severity: Low < Med < High.
type Risk int

const (
	// Low indicates the command matches no known dangerous patterns.
	Low Risk = iota
	// Med indicates the command warrants caution (e.g. unknown domain,
	// any git push).
	Med
	// High indicates the command is potentially destructive or escalates
	// privilege (e.g. pipe-to-shell, sudo, sensitive path write).
	High
)

// String returns the lowercase string representation of a Risk level,
// suitable for use in log records and UI output.
func (r Risk) String() string {
	switch r {
	case Low:
		return "low"
	case Med:
		return "medium"
	case High:
		return "high"
	default:
		return "unknown"
	}
}

// Result is the output of Evaluate. It is passed to the logging and ui
// packages after policy evaluation completes.
type Result struct {
	// Decision is the final policy outcome for the command.
	Decision Decision

	// Risk is the highest risk level triggered by any check.
	Risk Risk

	// Reasons is the ordered list of human-readable explanations for why
	// the decision was made. Displayed in the impact card.
	Reasons []string

	// NetworkTargets contains the hostnames extracted from curl/wget URL
	// arguments. Used for display and domain-list matching.
	NetworkTargets []string

	// SensitivePaths contains the argument values that matched a sensitive
	// path prefix (e.g. ~/.ssh/, /etc/). Used for display.
	SensitivePaths []string
}

// addReason appends a human-readable explanation to the result.
// It is intentionally unexported; only check functions inside this package
// should add reasons.
func (r *Result) addReason(s string) {
	r.Reasons = append(r.Reasons, s)
}

// Evaluate runs the full policy pipeline against the execution context
// and returns a Result.
// The pipeline executes checks in this order:
//  1. Pipe-to-shell detection (curl/wget → bash/sh/zsh)
//  2. sudo usage
//  3. Sensitive path writes (~/.ssh, /etc)
//  4. git push (with protected-branch detection)
//  5. Network target domain allow/deny lists
//  6. User-defined block patterns (from config)
//  7. User-defined approval patterns (from config)
//
// The result starts at Allow/Low and can only be escalated, never downgraded.
func Evaluate(
	ctx *execctx.ExecContext,
	cfg *config.Config,
) *Result {
	res := &Result{
		Decision: Allow,
		Risk:     Low,
	}

	fullCmd := strings.Join(ctx.Argv, " ")

	checkPipeToShell(ctx, res)
	checkSudo(ctx, res)
	checkSensitivePaths(ctx, res)
	checkGitPush(ctx, res)
	checkNetworkTargets(ctx, cfg, res)
	checkUserBlockPatterns(fullCmd, cfg, res)
	checkUserApprovalPatterns(fullCmd, cfg, res)

	return res
}

// checkPipeToShell blocks curl or wget commands whose argument list contains
// a pipe-to-shell pattern (e.g. "| bash", "|sh"). This is the highest-risk
// pattern Ausguck guards against.
func checkPipeToShell(ctx *execctx.ExecContext, res *Result) {
	argv := ctx.Argv
	tool := ctx.Tool

	if tool != "curl" && tool != "wget" {
		return
	}

	joined := strings.Join(argv, " ")
	shellKeywords := []string{"| bash", "| sh", "| zsh", "|bash", "|sh", "|zsh"}
	for _, kw := range shellKeywords {
		if strings.Contains(joined, kw) {
			res.Decision = Block
			res.Risk = High
			res.addReason(fmt.Sprintf("pipe-to-shell detected (%s): executing remote scripts is dangerous", kw))
			return
		}
	}
}

// checkSudo escalates to Approve/High when "sudo" appears as any argument
// or as the tool name itself (i.e. when the sudo shim is installed).
func checkSudo(ctx *execctx.ExecContext, res *Result) {
	for _, arg := range ctx.Argv {
		if arg == "sudo" {
			escalate(res, Approve, High, "sudo usage requires approval")
			return
		}
	}

	if ctx.Tool == "sudo" {
		escalate(res, Approve, High, "sudo usage requires approval")
	}
}

// checkSensitivePaths escalates to Approve/High when any argument references
// a sensitive filesystem location such as ~/.ssh or /etc.
func checkSensitivePaths(ctx *execctx.ExecContext, res *Result) {
	sensitivePrefixes := []string{
		"~/.ssh", "/etc/", "/etc\\",
		"$HOME/.ssh", "${HOME}/.ssh",
	}

	for _, arg := range ctx.Argv {
		for _, prefix := range sensitivePrefixes {
			if strings.HasPrefix(arg, prefix) || strings.Contains(arg, "/.ssh/") {
				res.SensitivePaths = append(res.SensitivePaths, arg)
				escalate(res, Approve, High, fmt.Sprintf("touches sensitive path: %s", arg))
			}
		}
	}
}

// checkGitPush escalates git push commands to Approve. Pushes to known
// protected branch names (main, master, production, prod, release) are
// escalated to High risk; all other pushes are escalated to Med.
func checkGitPush(ctx *execctx.ExecContext, res *Result) {
	if ctx.Tool != "git" {
		return
	}

	argv := ctx.Argv
	hasPush := false
	for _, a := range argv {
		if a == "push" {
			hasPush = true
			break
		}
	}

	if !hasPush {
		return
	}

	protectedBranches := []string{
		"main", "master", "production", "prod", "release", "develop",
	}
	for _, branch := range protectedBranches {
		for _, arg := range argv {
			if arg == branch ||
				strings.HasSuffix(arg, "/"+branch) ||
				strings.HasSuffix(arg, ":"+branch) {
				escalate(res, Approve, High, fmt.Sprintf("git push to protected branch (%s)", branch))
				return
			}
		}
	}

	escalate(res, Approve, Med, "git push requires approval")
}

// checkNetworkTargets parses HTTP/HTTPS URLs from curl/wget arguments,
// records the hostnames in res.NetworkTargets, and applies domain allow/deny
// lists from the config. A denied domain causes an immediate Block; a host
// absent from a non-empty allow list causes Approve.
func checkNetworkTargets(
	ctx *execctx.ExecContext,
	cfg *config.Config,
	res *Result,
) {
	if ctx.Tool != "curl" && ctx.Tool != "wget" {
		return
	}

	for _, arg := range ctx.Argv {
		if !strings.HasPrefix(arg, "http://") &&
			!strings.HasPrefix(arg, "https://") {
			continue
		}

		u, err := url.Parse(arg)
		if err != nil {
			continue
		}
		host := u.Hostname()
		res.NetworkTargets = append(res.NetworkTargets, host)

		if isDenied(host, cfg.Policy.DenyDomains) {
			res.Decision = Block
			res.Risk = High
			res.addReason(fmt.Sprintf("domain %s is on the deny list", host))
			continue
		}

		if len(cfg.Policy.AllowDomains) > 0 &&
			!isAllowed(host, cfg.Policy.AllowDomains) {
			escalate(res, Approve, Med, fmt.Sprintf("domain %s is not on the allow list", host))
		}
	}
}

// checkUserBlockPatterns applies the user-defined block_patterns from config
// against the full command string (all argv joined with spaces).
// Matching is simple substring containment.
func checkUserBlockPatterns(cmd string, cfg *config.Config, res *Result) {
	for _, pattern := range cfg.Policy.BlockPatterns {
		if strings.Contains(cmd, pattern) {
			res.Decision = Block
			res.Risk = High
			res.addReason(fmt.Sprintf("matches block pattern: %s", pattern))
		}
	}
}

// checkUserApprovalPatterns applies the user-defined approval_patterns from
// config against the full command string. Matching is simple substring
// containment.
func checkUserApprovalPatterns(
	cmd string,
	cfg *config.Config,
	res *Result,
) {
	for _, pattern := range cfg.Policy.ApprovalPatterns {
		if strings.Contains(cmd, pattern) {
			escalate(res, Approve, Med, fmt.Sprintf("matches approval pattern: %s", pattern))
		}
	}
}

// escalate raises res.Decision to d and res.Risk to r if they are currently
// lower, then appends reason to res.Reasons. It never lowers an existing
// decision or risk level, ensuring the strictest rule always wins.
func escalate(res *Result, d Decision, r Risk, reason string) {
	if d > res.Decision {
		res.Decision = d
	}

	if r > res.Risk {
		res.Risk = r
	}

	res.addReason(reason)
}

// isDenied reports whether host matches any entry in denyList.
// Matching is case-insensitive and supports exact hostname or
// subdomain suffix (e.g. "evil.com" matches "sub.evil.com").
func isDenied(host string, denyList []string) bool {
	for _, d := range denyList {
		if strings.EqualFold(host, d) ||
			strings.HasSuffix(host, "."+strings.ToLower(d)) {
			return true
		}
	}
	return false
}

// isAllowed reports whether host matches any entry in allowList.
// Matching follows the same rules as isDenied.
func isAllowed(host string, allowList []string) bool {
	for _, a := range allowList {
		if strings.EqualFold(host, a) ||
			strings.HasSuffix(host, "."+strings.ToLower(a)) {
			return true
		}
	}
	return false
}
