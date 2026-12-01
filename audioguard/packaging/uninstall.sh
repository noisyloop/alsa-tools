#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Remove everything install.sh installed (from its manifest).
# Refuses to run while an AudioGuard lockdown is active unless --force is
# given, so that audio capture is not left locked without the tool to undo it.
set -eu
FORCE=0
[ "${1:-}" = "--force" ] && FORCE=1
MANIFEST=/var/lib/audioguard/install-manifest
if [ "$(id -u)" -ne 0 ]; then
    echo "uninstall.sh: run as root (sudo)" >&2
    exit 1
fi
if [ "$FORCE" = 0 ]; then
    for r in /etc/udev/rules.d/71-audioguard-capture-lock.rules /etc/udev/rules.d/71-audioguard-codec-lock.rules; do
        if [ -e "$r" ]; then
            echo "uninstall.sh: $r is installed. Run 'audioguard restore' first (or pass --force)." >&2
            exit 1
        fi
    done
fi
if [ ! -f "$MANIFEST" ]; then
    echo "uninstall.sh: no install manifest at $MANIFEST; nothing to do." >&2
    exit 0
fi
# Unload the AppArmor profile while its file still exists.
if [ -f /etc/apparmor.d/audioguard ] && command -v apparmor_parser >/dev/null 2>&1; then
    apparmor_parser -R /etc/apparmor.d/audioguard 2>/dev/null || true
fi
while IFS= read -r f; do
    case "$f" in
        /*) ;;
        *) echo "  skipping suspicious manifest entry: $f"; continue ;;
    esac
    if [ -e "$f" ] || [ -L "$f" ]; then
        rm -f -- "$f" && echo "  removed $f"
    fi
done < "$MANIFEST"
rm -f "$MANIFEST"
rmdir /var/lib/audioguard 2>/dev/null || true
echo
echo "Uninstalled. Per-user data (event log, baseline) remains in ~/.local/state/audioguard;"
echo "delete it with: rm -r ~/.local/state/audioguard"
echo "Any user-level playback-only policy should be removed with 'audioguard restore' BEFORE uninstalling."
