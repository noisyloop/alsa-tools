#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# End-to-end test of audioguard-priv on REAL character-device nodes.
# DANGER: creates/removes nodes in /dev/snd and a udev rule. Run ONLY in a
# disposable container or VM, as root, with AUDIOGUARD_DISPOSABLE=1.
set -eu
[ "${AUDIOGUARD_DISPOSABLE:-}" = 1 ] || { echo "refusing: set AUDIOGUARD_DISPOSABLE=1 in a disposable VM/container" >&2; exit 2; }
[ "$(id -u)" = 0 ] || { echo "run as root" >&2; exit 2; }
PRIV=${1:-./target/debug/audioguard-priv}
TUSER=$(getent passwd 1000 | cut -d: -f1)
[ -n "$TUSER" ] || { useradd -u 1000 -m agtest; TUSER=agtest; }
[ -e /dev/snd/pcmC9D0c ] && { echo "test nodes already exist" >&2; exit 2; }
mkdir -p /dev/snd /etc/udev/rules.d
mknod /dev/snd/pcmC9D0c c 116 9; mknod /dev/snd/pcmC9D0p c 116 8
chgrp audio /dev/snd/pcmC9D0[cp] 2>/dev/null || true
chmod 0660 /dev/snd/pcmC9D0[cp]
setfacl -m "u:1000:rw" /dev/snd/pcmC9D0c /dev/snd/pcmC9D0p
before=$(stat -c '%a %u %g' /dev/snd/pcmC9D0c; getfacl -cp /dev/snd/pcmC9D0c)
cleanup() { rm -f /dev/snd/pcmC9D0c /dev/snd/pcmC9D0p; }
trap cleanup EXIT

"$PRIV" lock-capture
[ "$(stat -c '%a %u %g' /dev/snd/pcmC9D0c)" = "600 0 0" ] || { echo "FAIL: not root-only"; exit 1; }
getfacl -cp /dev/snd/pcmC9D0c | grep -q '^user:[^:]' && { echo "FAIL: ACL left"; exit 1; }
if su "$TUSER" -s /bin/sh -c 'head -c0 /dev/snd/pcmC9D0c' 2>/dev/null; then echo "FAIL: user could open capture node"; exit 1; fi
getfacl -cp /dev/snd/pcmC9D0p | grep -q '^user:[^:]' || { echo "FAIL: playback node was changed"; exit 1; }
echo "PASS: locked; kernel refuses uid 1000; playback node untouched"

"$PRIV" unlock-capture
after=$(stat -c '%a %u %g' /dev/snd/pcmC9D0c; getfacl -cp /dev/snd/pcmC9D0c)
[ "$before" = "$after" ] || { echo "FAIL: not restored exactly"; echo "$before"; echo "$after"; exit 1; }
[ ! -e /etc/udev/rules.d/71-audioguard-capture-lock.rules ] || { echo "FAIL: rule left"; exit 1; }
echo "PASS: restored exactly (mode, owner, group, ACL); rule removed"
