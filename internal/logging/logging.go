// Package logging implements Ausguck's tamper-evident audit trail.
//
// Every intercepted command is recorded as a JSON object appended to
// ~/.ausguck/logs/audit.jsonl. Records are linked in a hash chain: each
// record includes the SHA-256 hash of the previous record, so any
// modification to a historical entry breaks the chain and is detectable.
//
// Write is safe for concurrent use; a package-level mutex serialises all
// appends so the chain remains consistent even if multiple Ausguck processes
// run simultaneously (e.g. parallel shell sessions).
package logging

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"github.com/swaruhiu/ausguck/internal/config"
	execctx "github.com/swaruhiu/ausguck/internal/context"
	"github.com/swaruhiu/ausguck/internal/policy"
)

// Record is a single audit log entry. It mirrors the fields of ExecContext
// and policy.Result, plus the hash-chain fields that make the log
// tamper-evident. One Record is written per intercepted command invocation.
type Record struct {
	// Ts is the UTC timestamp of the interception.
	Ts time.Time `json:"ts"`
	// Tool is the logical name of the intercepted tool (e.g. "git").
	Tool string `json:"tool"`
	// Argv is the full argument vector including argv[0] (real binary path).
	Argv []string `json:"argv"`
	// Cwd is the working directory at the time of invocation.
	Cwd string `json:"cwd"`
	// Parent is the best-effort name of the parent process.
	Parent string `json:"parent"`
	// User is the OS username of the process owner.
	User string `json:"user"`
	// TraceID is the optional AUSGUCK_TRACE_ID value; omitted when empty.
	TraceID string `json:"trace_id,omitempty"`
	// Decision is the policy outcome: "allow", "approve", or "block".
	Decision string `json:"decision"`
	// Risk is the assessed risk level: "low", "medium", or "high".
	Risk string `json:"risk"`
	// Reasons lists the human-readable explanations for the decision.
	Reasons []string `json:"reasons"`
	// NetworkTargets lists hostnames extracted from curl/wget URL arguments.
	NetworkTargets []string `json:"network_targets,omitempty"`
	// SensitivePaths lists arguments that matched a sensitive path prefix.
	SensitivePaths []string `json:"sensitive_paths,omitempty"`
	// PrevHash is the Hash field of the immediately preceding log record,
	// or an empty string for the first record.
	PrevHash string `json:"prev_hash"`
	// Hash is SHA-256(PrevHash + canonical JSON of this record with Hash="").
	// Recomputing this field and comparing it to the stored value detects
	// tampering with any record in the chain.
	Hash string `json:"hash"`
}

// mu serialises writes within a single process. For cross-process safety,
// Write also acquires an exclusive file lock (flock) on the audit log.
var mu sync.Mutex

// Write appends a new Record to the audit log for the given execution context
// and policy result. It acquires mu before reading the previous hash and
// writing the new record, ensuring chain integrity under concurrency.
//
// Callers should treat a non-nil error as advisory: the command pipeline
// should not be blocked solely because logging failed.
func Write(ctx *execctx.ExecContext, res *policy.Result) error {
	logFile := config.AuditLogFile()

	if err := os.MkdirAll(filepath.Dir(logFile), 0700); err != nil {
		return fmt.Errorf("create log dir: %w", err)
	}

	// Open the log file first to get a file descriptor for locking
	f, err := os.OpenFile(logFile, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0600)
	if err != nil {
		return fmt.Errorf("open log file: %w", err)
	}
	defer f.Close()

	// Acquire exclusive lock (blocks until available)
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		return fmt.Errorf("acquire file lock: %w", err)
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)

	mu.Lock()
	defer mu.Unlock()

	prevHash := readLastHash(logFile)

	rec := Record{
		Ts:             ctx.Timestamp,
		Tool:           ctx.Tool,
		Argv:           ctx.Argv,
		Cwd:            ctx.Cwd,
		Parent:         ctx.ParentName,
		User:           ctx.User,
		TraceID:        ctx.TraceID,
		Decision:       res.Decision.String(),
		Risk:           res.Risk.String(),
		Reasons:        res.Reasons,
		NetworkTargets: res.NetworkTargets,
		SensitivePaths: res.SensitivePaths,
		PrevHash:       prevHash,
	}

	rec.Hash = computeHash(prevHash, rec)

	line, err := json.Marshal(rec)
	if err != nil {
		return fmt.Errorf("marshal log record: %w", err)
	}

	_, err = fmt.Fprintf(f, "%s\n", line)
	return err
}

// readLastHash scans the tail of the audit log and returns the Hash field
// of the most recent valid record. Returns an empty string if the log does
// not exist or contains no valid records (i.e. the next write starts a new
// chain).
//
// Optimized to read only the last 8KB of the file in the common case, avoiding
// full file reads on large logs.
func readLastHash(logFile string) string {
	f, err := os.Open(logFile)
	if err != nil {
		return ""
	}
	defer f.Close()

	stat, err := f.Stat()
	if err != nil {
		return ""
	}

	// Read last 8KB (should contain last record in typical cases)
	const tailSize = 8192
	readSize := stat.Size()
	if readSize > tailSize {
		readSize = tailSize
	}

	offset := stat.Size() - readSize
	if offset < 0 {
		offset = 0
	}

	buf := make([]byte, readSize)
	_, err = f.ReadAt(buf, offset)
	if err != nil {
		return ""
	}

	// Skip to first complete line if we didn't start at file beginning
	if offset > 0 {
		if idx := findFirstNewline(buf); idx >= 0 {
			buf = buf[idx+1:]
		}
	}

	lines := splitLines(buf)
	for i := len(lines) - 1; i >= 0; i-- {
		line := lines[i]
		if len(line) == 0 {
			continue
		}
		var rec Record
		if err := json.Unmarshal([]byte(line), &rec); err == nil &&
			rec.Hash != "" {
			return rec.Hash
		}
	}
	return ""
}

// findFirstNewline returns the index of the first newline in buf, or -1.
func findFirstNewline(buf []byte) int {
	for i, b := range buf {
		if b == '\n' {
			return i
		}
	}
	return -1
}

// splitLines splits a byte slice on newline characters and returns the
// resulting string segments. It handles files that do or do not end with a
// trailing newline.
func splitLines(data []byte) []string {
	var lines []string
	start := 0
	for i, b := range data {
		if b == '\n' {
			lines = append(lines, string(data[start:i]))
			start = i + 1
		}
	}

	if start < len(data) {
		lines = append(lines, string(data[start:]))
	}
	return lines
}

// computeHash computes the chain hash for rec.
// The hash is SHA-256(prevHash || canonical_json(rec_with_hash_cleared)).
// The Hash field of rec is zeroed before marshalling to ensure the hash is
// computed over the record content only, not over a previous hash value.
func computeHash(prevHash string, rec Record) string {
	rec.Hash = ""
	canonical, _ := json.Marshal(rec)
	h := sha256.New()
	h.Write([]byte(prevHash))
	h.Write(canonical)
	return fmt.Sprintf("%x", h.Sum(nil))
}
