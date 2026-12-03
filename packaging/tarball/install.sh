#!/bin/sh
# Installs Jabz from the stand-alone tarball (no package manager needed).
#
#   sudo ./install.sh                 # binaries to /usr/local/bin, start jabzd
#   sudo ./install.sh --prefix /opt/jabz
#   sudo ./install.sh --no-start      # install only
#   sudo ./install.sh --uninstall     # stop jabzd and remove what this installed
#   ./install.sh --user               # no root: jabz + jabzd in ~/.local/bin and a
#                                     # systemd --user unit (own processes only)
set -eu

here="$(cd "$(dirname "$0")" && pwd)"
prefix=/usr/local
start=1
action=install
mode=system

while [ $# -gt 0 ]; do
  case "$1" in
    --prefix) prefix="$2"; shift 2 ;;
    --prefix=*) prefix="${1#--prefix=}"; shift ;;
    --no-start) start=0; shift ;;
    --uninstall) action=uninstall; shift ;;
    --user) mode=user; shift ;;
    -h|--help) sed -n '2,10p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install.sh: unknown option $1" >&2; exit 2 ;;
  esac
done

have_systemd() { [ -d /run/systemd/system ]; }

# ---------------------------------------------------------------- user mode
if [ "$mode" = user ]; then
  bindir="${HOME}/.local/bin"
  unitdir="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"
  if [ "$action" = uninstall ]; then
    systemctl --user disable --now jabzd.service 2>/dev/null || true
    rm -f "$bindir/jabz" "$bindir/jabzd" "$unitdir/jabzd.service"
    systemctl --user daemon-reload 2>/dev/null || true
    echo "Removed the user-mode install (rules in ~/.config/jabz and history in ~/.local/state/jabz are kept)."
    exit 0
  fi
  mkdir -p "$bindir" "$unitdir" "${XDG_CONFIG_HOME:-$HOME/.config}/jabz/rules.d"
  install -m 0755 "$here/bin/jabz" "$here/bin/jabzd" "$bindir/"
  sed "s#/usr/bin/jabzd#$bindir/jabzd#" "$here/systemd/jabzd-user.service" >"$unitdir/jabzd.service"
  if [ "$start" = 1 ]; then
    systemctl --user daemon-reload && systemctl --user enable --now jabzd.service
  fi
  echo "Installed jabz and jabzd to $bindir (user mode; make sure it is on PATH)."
  exit 0
fi

# -------------------------------------------------------------- system mode
if [ "$(id -u)" -ne 0 ]; then
  echo "install.sh: system install needs root (sudo ./install.sh), or use --user" >&2
  exit 1
fi

unit=/etc/systemd/system/jabzd.service
user_unit=/etc/systemd/user/jabzd.service
sysusers=/etc/sysusers.d/jabz.conf

if [ "$action" = uninstall ]; then
  if have_systemd; then
    systemctl disable --now jabzd.service 2>/dev/null || true
  fi
  rm -f "$prefix/bin/jabz" "$prefix/bin/jabzd" "$unit" "$user_unit" "$sysusers"
  have_systemd && systemctl daemon-reload || true
  echo "Removed Jabz. Kept: /etc/jabz (rules), /var/lib/jabz (history and audit log),"
  echo "the jabz-admin group. Delete them by hand if you no longer need them."
  exit 0
fi

install -d -m 0755 "$prefix/bin"
install -m 0755 "$here/bin/jabz" "$here/bin/jabzd" "$prefix/bin/"

# systemd units, pointed at the chosen prefix.
install -d -m 0755 /etc/systemd/system /etc/systemd/user
sed "s#/usr/bin/jabzd#$prefix/bin/jabzd#" "$here/systemd/jabzd.service" >"$unit"
sed "s#/usr/bin/jabzd#$prefix/bin/jabzd#" "$here/systemd/jabzd-user.service" >"$user_unit"
chmod 0644 "$unit" "$user_unit"

# The jabz-admin group.
install -d -m 0755 /etc/sysusers.d
install -m 0644 "$here/systemd/jabz-admin.sysusers.conf" "$sysusers"
if command -v systemd-sysusers >/dev/null 2>&1; then
  systemd-sysusers "$sysusers" || true
fi
getent group jabz-admin >/dev/null 2>&1 || groupadd --system jabz-admin

# Example rules (dry-run); never overwrite edited ones.
install -d -m 0755 /etc/jabz/rules.d
for f in "$here"/rules.d/*.toml; do
  dest="/etc/jabz/rules.d/$(basename "$f")"
  [ -e "$dest" ] || install -m 0644 "$f" "$dest"
done

if have_systemd; then
  systemctl daemon-reload
  if [ "$start" = 1 ]; then
    systemctl enable jabzd.service >/dev/null 2>&1
    systemctl restart jabzd.service
  fi
fi

cat <<EOF
Installed jabz and jabzd to $prefix/bin and the jabzd system service.
  jabz status
  sudo usermod -aG jabz-admin "\$SUDO_USER"   # then log in again to manage every user's processes
EOF
