#!/usr/bin/env bash
# Builds every Jabz release artifact into dist/:
#
#   dist/jabz_<ver>_amd64.deb                 jabzd + jabz, systemd units, jabz-admin group, example rules
#   dist/jabz-gui_<ver>_amd64.deb             the Tauri desktop app (Depends: jabz)
#   dist/jabz-gui_<ver>_amd64.AppImage        the same app, portable
#   dist/jabz-<ver>-x86_64-linux.tar.gz       static jabzd + jabz (musl, else glibc crt-static) + install.sh
#   dist/SHA256SUMS
#
#   scripts/package.sh                # everything
#   scripts/package.sh --no-gui       # skip the Tauri build (slow, needs WebKitGTK dev packages)
#   scripts/package.sh --no-tarball
#
# From Git Bash on Windows it re-runs itself in WSL through scripts/wsl.sh.
# Needs: cargo, dpkg-deb; for the tarball the x86_64-unknown-linux-musl target
# and musl-tools (falls back to the glibc build if musl fails); for the GUI
# node/npm, cargo-tauri and the Tauri system dependencies (see README.md).
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repo="$(cd "$script_dir/.." && pwd)"

case "$(uname -s)" in
  MINGW* | MSYS* | CYGWIN*) exec "$script_dir/wsl.sh" bash scripts/package.sh "$@" ;;
esac

gui=1
tarball=1
for arg in "$@"; do
  case "$arg" in
    --no-gui) gui=0 ;;
    --no-tarball) tarball=0 ;;
    -h | --help) sed -n '2,16p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "package.sh: unknown option $arg" >&2; exit 2 ;;
  esac
done

[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
case "$repo" in
  /mnt/*) export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$HOME/jabz-target}" ;;
esac
target_dir="${CARGO_TARGET_DIR:-$repo/target}"
cd "$repo"

version="$(sed -n '/^\[workspace.package\]/,/^\[/s/^version *= *"\(.*\)"/\1/p' Cargo.toml)"
[ -n "$version" ] || { echo "cannot read the workspace version" >&2; exit 1; }
dist="$repo/dist"
# Staging happens on a Linux filesystem: dpkg-deb needs real permissions,
# which /mnt/c (drvfs) does not have.
stage="$target_dir/package"
rm -rf "$stage"
mkdir -p "$dist" "$stage"
log() { printf '\n==> %s\n' "$*"; }

# ---------------------------------------------------------------- binaries
log "release build (glibc) of jabzd and jabz $version"
cargo build --release -p jabzd -p jabz-cli
gnu_bin="$target_dir/release"

# Files shared by the .deb and the tarball.
stage_common() { # $1 = root
  local root="$1"
  install -d "$root/usr/lib/systemd/system" "$root/usr/lib/systemd/user" \
    "$root/usr/lib/sysusers.d" "$root/etc/jabz/rules.d" "$root/usr/share/doc/jabz"
  install -m 0644 packaging/jabzd.service "$root/usr/lib/systemd/system/jabzd.service"
  install -m 0644 packaging/jabzd-user.service "$root/usr/lib/systemd/user/jabzd.service"
  install -m 0644 packaging/jabz-admin.sysusers.conf "$root/usr/lib/sysusers.d/jabz.conf"
  install -m 0644 packaging/rules.d/*.toml "$root/etc/jabz/rules.d/"
}

# -------------------------------------------------------------------- .deb
log "jabz_${version}_amd64.deb"
root="$stage/jabz"
install -d "$root/DEBIAN" "$root/usr/bin"
install -m 0755 -s "$gnu_bin/jabzd" "$gnu_bin/jabz" "$root/usr/bin/"
stage_common "$root"
install -m 0644 README.md "$root/usr/share/doc/jabz/README.md"
cat >"$root/usr/share/doc/jabz/copyright" <<'EOF'
Jabz (Linux process manager)
License: MIT OR Apache-2.0
Bundled: SQLite (public domain) via rusqlite.
EOF
for s in postinst prerm postrm; do
  install -m 0755 "packaging/deb/$s" "$root/DEBIAN/$s"
done
(cd "$root" && find etc -type f | sed 's#^#/#' | sort) >"$root/DEBIAN/conffiles"
# Minimum glibc the binaries need: the highest GLIBC_x.y version of a strong
# (non-weak) symbol; std references newer functions weakly and copes without them.
glibc="$(objdump -T "$root/usr/bin/jabzd" "$root/usr/bin/jabz" 2>/dev/null | grep -v ' w  ' |
  grep -o 'GLIBC_[0-9.]*' | sed 's/GLIBC_//' | sort -uV | tail -1)"
size_kb="$(du -sk --exclude=DEBIAN "$root" | cut -f1)"
cat >"$root/DEBIAN/control" <<EOF
Package: jabz
Version: $version
Architecture: amd64
Maintainer: Jabz team <jabz@example.org>
Section: admin
Priority: optional
Installed-Size: $size_kb
Depends: libc6 (>= ${glibc:-2.34}), systemd
Recommends: systemd-sysv
Homepage: https://github.com/AbdallahMostafaIbrahim/linux-process-manager
Description: process manager you can watch, undo and drive with rules
 Jabz is a Linux process manager in the spirit of Process Lasso. The jabzd
 daemon samples /proc every second, keeps 10 minutes of per-process history
 in memory and 24 hours in SQLite, and performs actions (signal, renice,
 ionice, affinity, freeze with automatic thaw, kill tree) through pidfds so
 a reused PID is never hit. Every action shows its impact first, reversible
 ones return an undo token, and everything lands in one audit log.
 .
 Rules in /etc/jabz/rules.d match processes, wait for a condition to hold
 (CPU, memory, I/O, threads, file descriptors) and run graduated actions
 that are undone when the condition clears. Rules can be dry-run and
 backtested against recorded history.
 .
 This package contains the daemon (jabzd), the command-line client (jabz),
 the systemd units and the jabz-admin group definition.
EOF
dpkg-deb --root-owner-group -Zxz --build "$root" "$dist/jabz_${version}_amd64.deb" >/dev/null
dpkg-deb -I "$dist/jabz_${version}_amd64.deb" | sed -n '/Package:/,/Depends:/p'

# ----------------------------------------------------------------- tarball
if [ "$tarball" = 1 ]; then
  # Preferred: musl (fully static, no libc dependency at all). Fallback:
  # glibc linked statically (crt-static; fine here because Jabz reads
  # /etc/passwd itself and never goes through NSS). Last resort: the
  # dynamically linked glibc build.
  musl=x86_64-unknown-linux-musl
  gnu=x86_64-unknown-linux-gnu
  if [ "${JABZ_NO_MUSL:-0}" != 1 ] &&
    rustup target list --installed 2>/dev/null | grep -qx "$musl" &&
    command -v musl-gcc >/dev/null 2>&1 &&
    { log "static build ($musl)"; cargo build --release --target "$musl" -p jabzd -p jabz-cli; }; then
    tar_bin="$target_dir/$musl/release"
    static_note="statically linked against musl libc; runs on any x86_64 Linux >= 5.3"
  elif log "static build ($gnu, crt-static; musl target or musl-gcc unavailable)" &&
    RUSTFLAGS="-C target-feature=+crt-static" \
      cargo build --release --target "$gnu" -p jabzd -p jabz-cli; then
    tar_bin="$target_dir/$gnu/release"
    static_note="statically linked against glibc (crt-static); runs on any x86_64 Linux >= 5.3"
  else
    echo "static builds failed; packaging the dynamically linked build" >&2
    tar_bin="$gnu_bin"
    static_note="dynamically linked against glibc >= ${glibc:-2.34}"
  fi
  name="jabz-${version}-x86_64-linux"
  t="$stage/$name"
  install -d "$t/bin" "$t/systemd" "$t/rules.d"
  install -m 0755 -s "$tar_bin/jabzd" "$tar_bin/jabz" "$t/bin/"
  install -m 0644 packaging/jabzd.service packaging/jabzd-user.service \
    packaging/jabz-admin.sysusers.conf "$t/systemd/"
  install -m 0644 packaging/rules.d/*.toml "$t/rules.d/"
  install -m 0755 packaging/tarball/install.sh "$t/install.sh"
  install -m 0644 README.md "$t/"
  cat >"$t/BUILD-INFO" <<EOF
Jabz $version for x86_64 Linux
Binaries: $static_note
Built: $(date -u +%Y-%m-%dT%H:%M:%SZ) from $(git -c safe.directory="$repo" -C "$repo" rev-parse --short HEAD 2>/dev/null || echo unknown)
Install: sudo ./install.sh   (or ./install.sh --user; ./install.sh --help)
EOF
  file "$t/bin/jabzd" | sed "s#$t/##"
  tar -C "$stage" --owner=0 --group=0 --numeric-owner -czf "$dist/$name.tar.gz" "$name"
fi

# --------------------------------------------------------------------- GUI
if [ "$gui" = 1 ]; then
  log "GUI (Tauri)"
  # tauri-build cannot write its generated files onto /mnt/c, and node_modules
  # in a Windows checkout holds Windows binaries: build from a Linux copy.
  src="${JABZ_GUI_SRC:-$HOME/jabz-gui-src}"
  gui_target="${JABZ_GUI_TARGET:-$HOME/jabz-gui-target}"
  # The GUI has its own Cargo workspace and lock file; a separate CARGO_HOME
  # (if one was set up, see apps/gui/README.md) keeps its registry cache apart.
  gui_cargo_home="${JABZ_GUI_CARGO_HOME:-}"
  if [ -z "$gui_cargo_home" ] && [ -d "$HOME/jabz-gui-cargo" ]; then
    gui_cargo_home="$HOME/jabz-gui-cargo"
  fi
  mkdir -p "$src"
  rsync -a --delete --exclude node_modules --exclude target --exclude .git \
    --exclude dist --exclude 'src-tauri/gen' "$repo/" "$src/"
  (
    cd "$src/apps/gui"
    npm ci --no-audit --no-fund --prefer-offline
    # linuxdeploy (AppImage) is itself an AppImage; without FUSE (WSL,
    # containers) it must extract itself. NO_STRIP: its bundled strip is too
    # old for current toolchains' debug sections.
    env ${gui_cargo_home:+CARGO_HOME="$gui_cargo_home"} CARGO_TARGET_DIR="$gui_target"       APPIMAGE_EXTRACT_AND_RUN=1 NO_STRIP=true cargo tauri build
  )
  bundle="$gui_target/release/bundle"
  tauri_deb="$(ls -t "$bundle"/deb/*.deb | head -1)"
  # Tauri names the package after productName ("jabz"), which would clash with
  # the daemon package. Repackage as jabz-gui and depend on the daemon.
  g="$stage/jabz-gui"
  dpkg-deb -R "$tauri_deb" "$g"
  sed -i \
    -e 's/^Package: .*/Package: jabz-gui/' \
    -e "s/^Maintainer: .*/Maintainer: Jabz team <jabz@example.org>/" \
    -e "s/^Depends: \(.*\)/Depends: \1, jabz (>= $version)/" \
    "$g/DEBIAN/control"
  grep -q '^Homepage:' "$g/DEBIAN/control" ||
    sed -i '/^Priority:/a Homepage: https://github.com/AbdallahMostafaIbrahim/linux-process-manager' "$g/DEBIAN/control"
  dpkg-deb --root-owner-group -Zxz --build "$g" "$dist/jabz-gui_${version}_amd64.deb" >/dev/null
  dpkg-deb -I "$dist/jabz-gui_${version}_amd64.deb" | sed -n '/Package:/,/Depends:/p'
  appimage="$(ls -t "$bundle"/appimage/*.AppImage | head -1)"
  # cp, not install -m: drvfs (/mnt/c) refuses chmod.
  cp "$appimage" "$dist/jabz-gui_${version}_amd64.AppImage"
  chmod 0755 "$dist/jabz-gui_${version}_amd64.AppImage" 2>/dev/null || true
fi

# ------------------------------------------------------------------ checks
log "artifacts"
cd "$dist"
rm -f SHA256SUMS
shopt -s nullglob
sha256sum -- *.deb *.tar.gz *.AppImage >SHA256SUMS
ls -l "$dist"
