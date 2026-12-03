#!/usr/bin/env bash
# Run a command in the repo inside Linux with the cargo env loaded.
#
#   scripts/wsl.sh cargo test --workspace
#
# From Git Bash on Windows it re-runs itself inside the WSL distro
# ($JABZ_WSL_DISTRO, default Ubuntu-24.04) as $JABZ_WSL_USER (default jabz).
# Inside Linux it just sets up the environment and runs the command.
#
# CARGO_TARGET_DIR defaults to $HOME/jabz-target when the repo lives on a
# Windows drive (/mnt/*), because building on drvfs is slow.
set -euo pipefail

if [ "$#" -eq 0 ]; then
  echo "usage: scripts/wsl.sh <command> [args...]" >&2
  exit 2
fi

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd "$script_dir/.." && pwd)"

case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*)
    distro="${JABZ_WSL_DISTRO:-Ubuntu-24.04}"
    user="${JABZ_WSL_USER:-jabz}"
    wsl="${JABZ_WSL_EXE:-/c/Windows/System32/wsl.exe}"
    win_root="$(cygpath -m "$repo_root")"          # C:/Users/...
    drive="$(printf '%s' "${win_root:0:1}" | tr '[:upper:]' '[:lower:]')"
    linux_root="/mnt/${drive}${win_root:2}"
    cmd="cd $(printf '%q' "$linux_root") && exec bash scripts/wsl.sh"
    for arg in "$@"; do
      cmd+=" $(printf '%q' "$arg")"
    done
    MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*' exec "$wsl" -d "$distro" -u "$user" -e bash -c "$cmd"
    ;;
esac

# Linux side.
if [ -f "$HOME/.cargo/env" ]; then
  # shellcheck disable=SC1091
  . "$HOME/.cargo/env"
fi
case "$repo_root" in
  /mnt/*) export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/jabz-target}" ;;
esac
cd "$repo_root"
exec "$@"
