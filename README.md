# 🛡️ Ausguck

A local execution safety layer for AI-assisted development. Ausguck intercepts shell commands (git, curl, npm, etc.) via PATH shims, evaluates them against a configurable policy, and blocks or prompts for approval before execution.

## 🏗️ Tech Stack

- **Language**: Go 1.25
- **Config**: YAML via `gopkg.in/yaml.v3`
- **Two binaries**: `cmd/ausguck` (CLI + policy engine) and `cmd/shim` (per-tool interceptor compiled with `-ldflags`)
- **No runtime dependencies** beyond the Go stdlib and yaml parser

## 📁 Key Directories

| Path                | Purpose                                                                             |
| ------------------- | ----------------------------------------------------------------------------------- |
| `cmd/ausguck/`      | Main CLI entrypoint — `exec`, `install`, `setup-shell` commands                     |
| `cmd/shim/`         | Shim binary template; compiled once per tool with tool name baked in via `-ldflags` |
| `internal/config/`  | Config loading (`~/.ausguck/config.yaml`) and path helpers                          |
| `internal/context/` | Captures execution context (tool, argv, cwd, user, parent process)                  |
| `internal/policy/`  | Policy evaluation pipeline — produces `Allow`/`Approve`/`Block` decisions           |
| `internal/exec/`    | Real binary lookup and `syscall.Exec` replacement                                   |
| `internal/logging/` | Append-only hash-chained audit log at `~/.ausguck/logs/audit.jsonl`                 |
| `internal/shim/`    | Shim installation: detects real binaries, writes `real_paths.json`, compiles shims  |
| `internal/ui/`      | Terminal impact card + interactive approval prompt via `/dev/tty`                   |

## ⚙️ Runtime Files (`~/.ausguck/`)

| File               | Purpose                                                           |
| ------------------ | ----------------------------------------------------------------- |
| `config.yaml`      | User policy (block/approval/allow patterns, domain lists)         |
| `real_paths.json`  | Map of tool name → real binary path, written by `ausguck install` |
| `shims/`           | Compiled shim binaries + the `ausguck` binary itself              |
| `logs/audit.jsonl` | Hash-chained audit log (one JSON record per intercepted command)  |

## 🔨 Build & Test

```sh
make build          # compile ausguck → ./build/ausguck
make install        # build + install to ~/.ausguck/shims/ + compile all shims
make test           # go test ./...
make vet            # go vet ./...
make shims          # recompile shim binaries only (requires ausguck installed)
make clean          # remove ./build/
```

After install, add shims to PATH:

```sh
export PATH="$HOME/.ausguck/shims:$PATH"   # add to ~/.zshrc or ~/.bashrc
```
