#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Build and install AudioGuard.
#
#   sudo ./packaging/install.sh [--prefix /usr/local] [--no-gui] [--apparmor]
#
# Installs programs, the desktop entry and documentation, and records every
# installed path in /var/lib/audioguard/install-manifest for uninstall.sh.
# It does NOT enable any lockdown, install udev rules, start services or
# change audio configuration. Lockdown is always a separate, explicit step.
set -eu

PREFIX=/usr/local
GUI=1
APPARMOR=0
while [ $# -gt 0 ]; do
    case "$1" in
        --prefix) PREFIX="$2"; shift 2 ;;
        --no-gui) GUI=0; shift ;;
        --apparmor) APPARMOR=1; shift ;;
        -h|--help) sed -n '3,10p' "$0"; exit 0 ;;
        *) echo "unknown option $1" >&2; exit 2 ;;
    esac
done

HERE=$(cd "$(dirname "$0")/.." && pwd)
MANIFEST_DIR=/var/lib/audioguard
MANIFEST=$MANIFEST_DIR/install-manifest

if [ "$(id -u)" -ne 0 ]; then
    echo "install.sh: run as root (sudo) to install into $PREFIX" >&2
    exit 1
fi

# Build as the invoking user when run via sudo, so target/ is not root-owned.
BUILD_USER=${SUDO_USER:-root}
PKGS="-p audioguard-cli -p audioguard-priv"
[ "$GUI" = 1 ] && PKGS="$PKGS -p audioguard-gui"
echo "Building ($PKGS) as $BUILD_USER ..."
if [ "$BUILD_USER" != root ]; then
    su "$BUILD_USER" -c "cd '$HERE' && cargo build --release --locked $PKGS"
else
    (cd "$HERE" && cargo build --release --locked $PKGS)
fi

mkdir -p "$MANIFEST_DIR"
chmod 700 "$MANIFEST_DIR"
: > "$MANIFEST"   # written as files are installed, so a failed install can still be undone

inst() { # mode src dst
    install -D -m "$1" "$2" "$3"
    echo "$3" >> "$MANIFEST"
    echo "  installed $3"
}

inst 0755 "$HERE/target/release/audioguard" "$PREFIX/bin/audioguard"
inst 0755 "$HERE/target/release/audioguard-priv" "$PREFIX/bin/audioguard-priv"
inst 0755 "$HERE/packaging/audioguard-isolated" "$PREFIX/bin/audioguard-isolated"
if [ "$GUI" = 1 ]; then
    inst 0755 "$HERE/target/release/audioguard-gui" "$PREFIX/bin/audioguard-gui"
    inst 0644 "$HERE/packaging/audioguard.desktop" "$PREFIX/share/applications/audioguard.desktop"
fi
for d in "$HERE"/docs/*.md "$HERE/README.md"; do
    inst 0644 "$d" "$PREFIX/share/doc/audioguard/$(basename "$d")"
done
if [ "$APPARMOR" = 1 ]; then
    if [ -d /etc/apparmor.d ]; then
        inst 0644 "$HERE/packaging/apparmor/audioguard" /etc/apparmor.d/audioguard
        if command -v apparmor_parser >/dev/null 2>&1; then
            apparmor_parser -r /etc/apparmor.d/audioguard && echo "  loaded AppArmor profile (complain mode)"
        fi
    else
        echo "  /etc/apparmor.d not found; AppArmor profile not installed"
    fi
fi
echo
echo "Installed. Nothing has been locked down. Next steps:"
echo "  audioguard status              # read-only inspection"
echo "  audioguard selftest            # prove the sandbox works on this kernel"
echo "  audioguard lockdown plan       # see what lockdown would change"
