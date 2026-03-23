// Package config handles loading and accessing Ausguck's runtime configuration.
// It provides helpers for resolving well-known paths under ~/.ausguck/ and
// unmarshalling the optional ~/.ausguck/config.yaml policy file.
package config

import (
	"os"
	"path/filepath"

	"gopkg.in/yaml.v3"
)

// Policy holds the user-configurable policy lists read from config.yaml.
// All matching is performed by the policy package; this struct is a pure
// data carrier.
//
// YAML keys:
//
//	policy:
//	  block_patterns:    ["rm -rf /"]
//	  approval_patterns: ["sudo"]
//	  allow_patterns:    []
//	  allow_domains:     ["registry.npmjs.org"]
//	  deny_domains:      ["evil.example.com"]
type Policy struct {
	// BlockPatterns are substring patterns matched against the full command string.
	// Any match causes an immediate Block decision regardless of other checks.
	BlockPatterns []string `yaml:"block_patterns"`

	// ApprovalPatterns are substring patterns that escalate a command to Approve
	// if no higher-priority rule has already blocked it.
	ApprovalPatterns []string `yaml:"approval_patterns"`

	// AllowPatterns are reserved for future use (explicit allow overrides).
	AllowPatterns []string `yaml:"allow_patterns"`

	// AllowDomains is an allowlist of hostnames for curl/wget targets.
	// When non-empty, any URL whose host is not in this list triggers Approve.
	AllowDomains []string `yaml:"allow_domains"`

	// DenyDomains is a blocklist of hostnames. Matching URLs are always blocked.
	DenyDomains []string `yaml:"deny_domains"`
}

// Config is the top-level configuration structure unmarshalled from
// ~/.ausguck/config.yaml. It is passed through the exec pipeline so that
// policy evaluation can apply user-defined rules.
type Config struct {
	Policy Policy `yaml:"policy"`
}

// DefaultConfig returns a Config with sensible baseline policy rules.
// It is used when no config file exists or when the file cannot be read.
// These defaults complement the hardcoded heuristic checks in the policy
// package (pipe-to-shell, sudo, sensitive paths, git push, network targets)
// by adding approval prompts for common destructive or privileged commands.
func DefaultConfig() *Config {
	return &Config{
		Policy: Policy{
			BlockPatterns: []string{
				"rm -rf /",
				"rm -rf /*",
				"mkfs.",
			},
			ApprovalPatterns: []string{
				"sudo",
				"rm ",
				"chmod ",
				"chown ",
				"dd ",
				"> /dev/",
			},
		},
	}
}

// Load reads and parses ~/.ausguck/config.yaml.
// If the file does not exist, a default (empty) config is returned without
// error so that Ausguck works out-of-the-box without any configuration.
func Load() (*Config, error) {
	path := filepath.Join(HomeDir(), ".ausguck", "config.yaml")

	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return DefaultConfig(), nil
		}
		return nil, err
	}

	var cfg Config
	if err := yaml.Unmarshal(data, &cfg); err != nil {
		return nil, err
	}

	return &cfg, nil
}

// HomeDir returns the current user's home directory.
// Falls back to the HOME environment variable if os.UserHomeDir fails.
func HomeDir() string {
	home, err := os.UserHomeDir()
	if err != nil {
		return os.Getenv("HOME")
	}

	return home
}

// AusguckDir returns the path to Ausguck's data directory (~/.ausguck).
func AusguckDir() string {
	return filepath.Join(HomeDir(), ".ausguck")
}

// ShimsDir returns the directory where compiled shim binaries are installed
// (~/.ausguck/shims). This directory must appear before real tool directories
// in $PATH for interception to work.
func ShimsDir() string {
	return filepath.Join(AusguckDir(), "shims")
}

// RealPathsFile returns the path to the JSON file that maps tool names to
// their real binary paths (~/.ausguck/real_paths.json).
// Written by `ausguck install`; read by `ausguck exec` on every invocation.
func RealPathsFile() string {
	return filepath.Join(AusguckDir(), "real_paths.json")
}

// LogsDir returns the directory where audit logs are stored
// (~/.ausguck/logs).
func LogsDir() string {
	return filepath.Join(AusguckDir(), "logs")
}

// AuditLogFile returns the full path to the append-only JSONL audit log
// (~/.ausguck/logs/audit.jsonl).
func AuditLogFile() string {
	return filepath.Join(LogsDir(), "audit.jsonl")
}
