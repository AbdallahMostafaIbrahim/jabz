# Jabz: a Linux process manager you can watch, undo and drive with rules

Jabz is a process manager for Linux in the spirit of Process Lasso on Windows. A small
privileged daemon (`jabzd`) samples every process once a second and keeps its recent history;
the `jabz` command and a desktop app talk to it over a Unix socket. Before any action runs,
Jabz shows what it will affect (children left behind, protected processes, a systemd unit that
would restart it, memory freed). Reversible actions (renice, ionice, CPU affinity, freeze)
come with an undo. Rules written in TOML watch for a condition held for some time and respond
in graduated steps (notify, lower the priority, pause, then terminate) that are undone when
the condition clears, and every rule can be dry-run and backtested against recorded history
first. Every manual and automatic action lands in one audit log. Signals go through pidfds,
so a recycled PID is never hit.

## Deliverables

| Phase | File |
|---|---|
| I | [Survey document (PDF)](deliverables/phase1/Jabz-Survey.pdf) |
| I | [Survey presentation (PPTX)](deliverables/phase1/Jabz-Phase1-Survey.pptx) |
| II | [Final report (PDF)](deliverables/phase2/Jabz-Final-Report.pdf) |
| II | [Final presentation (PPTX)](deliverables/phase2/Jabz-Final-Presentation.pptx) |
| II | [Video demo (MP4)](deliverables/phase2/Jabz-Demo.mp4) |
| II | Stand-alone executables: [static tarball](deliverables/release/jabz-0.1.0-x86_64-linux.tar.gz), [core .deb](deliverables/release/jabz_0.1.0_amd64.deb), [GUI .deb](deliverables/release/jabz-gui_0.1.0_amd64.deb) ([checksums](deliverables/release/SHA256SUMS)) |
| II | Source code and build/run instructions: this repository, below |

## Screenshots

![Jabz process list on Ubuntu 24.04](screenshots/processes.png)

| | |
|---|---|
| ![Impact preview before terminating a process](screenshots/impact-preview.png) | ![Activity timeline](screenshots/activity.png) |
| Impact preview before terminating a process | Activity: every action, including refusals and dry runs |

## Quick start

### Install the packages (Ubuntu 24.04, x86_64)

The packages are in [`deliverables/release/`](deliverables/release/):

```bash
sudo apt install ./deliverables/release/jabz_0.1.0_amd64.deb          # jabzd service + jabz CLI
sudo apt install ./deliverables/release/jabz-gui_0.1.0_amd64.deb      # optional desktop app (needs the jabz package)
sudo usermod -aG jabz-admin "$USER"              # optional: manage every user's processes; log in again
jabz status
```

The `jabz` package installs `/usr/bin/jabzd` and `/usr/bin/jabz`, the `jabzd.service` system unit
(enabled and started), a `systemd --user` unit, the `jabz-admin` group and three example rules
in `/etc/jabz/rules.d` (dry-run). `sudo apt purge jabz` stops the daemon and removes everything,
including the database.

No package manager? The stand-alone tarball has statically linked binaries (no library
dependencies, any x86_64 Linux >= 5.3) and an installer:

```bash
tar xf deliverables/release/jabz-0.1.0-x86_64-linux.tar.gz && cd jabz-0.1.0-x86_64-linux
sudo ./install.sh          # /usr/local/bin + jabzd.service; --uninstall to remove
./install.sh --user        # or: no root, user mode, your own processes only
```

### Build from source

Requirements: Ubuntu 24.04 (or any Linux >= 5.3 with cgroups v2), Rust stable. On Windows,
everything runs inside WSL through `scripts/wsl.sh` (e.g. `scripts/wsl.sh cargo test --workspace`).

```bash
cargo build --release
target/release/jabzd --user &          # unprivileged daemon for your own processes
target/release/jabz status
```

Packages: `scripts/package.sh` builds every artifact into `dist/`:

| Artifact | Contents |
|---|---|
| `jabz_<ver>_amd64.deb` | jabzd, jabz, systemd units, sysusers group, example rules (conffiles) |
| `jabz-gui_<ver>_amd64.deb`, `jabz-gui_<ver>_amd64.AppImage` | the desktop app (Tauri 2) |
| `jabz-<ver>-x86_64-linux.tar.gz` | statically linked jabzd + jabz, units, rules, `install.sh` |

`scripts/package.sh --no-gui` skips the desktop app. The desktop app needs Node 22, the Tauri CLI
and the WebKitGTK development packages:

```bash
sudo apt-get install -y libwebkit2gtk-4.1-dev build-essential curl wget file libxdo-dev   libssl-dev libayatana-appindicator3-dev librsvg2-dev pkg-config
cargo install tauri-cli --version "^2" --locked
cd apps/gui && npm ci && cargo tauri build      # or: cargo tauri dev (start jabzd --user first)
```

Tests: `cargo test --workspace` (unit, integration, robustness; the heavy stress tests are
`#[ignore]`d and run with `cargo test --release -p jabzd --test stress -- --include-ignored`).

## Using it

```console
$ jabz ps -n 5 --sort mem          # processes, sorted by memory
$ jabz tree 1234                   # the subtree rooted at PID 1234
$ jabz watch                       # refreshing top-like view
$ jabz kill 1234 --escalate 5s     # shows the impact, asks y/N; TERM, then KILL after 5 s
$ jabz freeze 1234 --thaw-after 2m # SIGSTOP now, SIGCONT automatically in 2 minutes
$ jabz renice 1234 10              # prints an undo token
$ jabz undo --last                 # puts the nice value back
$ jabz audit -n 20                 # who did what, including refusals and rule actions
$ jabz --json ps | jq length       # every command has JSON output
```

A rule (`/etc/jabz/rules.d/memory-hog.toml`, shipped in dry-run mode):

```toml
[[rule]]
name = "memory hog"
enabled = true
dry_run = true                    # report and audit only, change nothing
match = { user = "*", cgroup = "/user.slice/*", exclude_protected = true }
when = { metric = "rss", op = ">", value = "4GiB", for = "30s" }
cooldown = "10m"
actions = [
  { after = "0s",  do = "notify", message = "{name} (PID {pid}) is using a lot of memory: {reason}" },
  { after = "0s",  do = "renice", nice = 10 },
  { after = "60s", do = "freeze", thaw_after = "2m" },
  { after = "5m",  do = "signal", signal = "TERM", escalate_after = "10s" },
]
undo_when_clear = true            # memory back below 4 GiB: renice and freeze are undone
```

```console
$ jabz rules check memory-hog.toml             # validate locally, with line:column errors
$ jabz rules backtest "memory hog" --range 24h # what it would have done yesterday
$ jabz rules list
```

The full usage guide, rule format and permissions model are in the final report (section 5).

## How it works

```mermaid
flowchart LR
  CLI["jabz"] --> S
  GUI["Jabz app"] --> S
  S(["/run/jabz/jabzd.sock<br/>NDJSON, SO_PEERCRED"]) --> D["jabzd<br/>sampler · rules · timers · audit"]
  D --> K["/proc, pidfd_send_signal,<br/>setpriority, ioprio_set, sched_setaffinity"]
  D --> DB[("SQLite<br/>history 24 h, audit 30 d")]
```

* One daemon, unprivileged clients. Authorization uses the kernel-reported peer credentials:
  normal users may act only on their own processes; root and `jabz-admin` members on anyone's.
* Processes are named by `(pid, start_time)` and acted on through pidfds, so a reused PID is
  refused rather than hit.
* Threads and channels, no async runtime; a slow client never delays sampling.

Details, diagrams and the security model are in the final report (sections 3, 4 and 7).

## Repository layout

```
crates/
  jabz-core/     library: /proc parsers, sampler, ProcId + pidfd, tree, history ring,
                 protection + impact preview, actions, rules (model, evaluator, backtest),
                 wire protocol types
  jabzd/         the daemon: threads, socket server, authorization, audit + history (SQLite),
                 undo tokens, auto-thaw timers, rules engine
  jabz-client/   blocking client library (CLI and GUI)
  jabz-cli/      the `jabz` command
apps/gui/        Tauri 2 + React desktop app
packaging/       systemd units, sysusers, example rules, Debian scripts, tarball installer
scripts/         package.sh (build release artifacts into dist/), wsl.sh (run in WSL from Windows)
deliverables/    survey, final report, presentations, video demo, release binaries
```

## Team

CSCE 3401 (Operating Systems), Fall 2026.

- Abdallah Ibrahim (900232544)
- John Hany (900232149)
- Ahmed Elzahaby (900231455)

Roles are listed on the cover of each report.

## License

MIT OR Apache-2.0.
