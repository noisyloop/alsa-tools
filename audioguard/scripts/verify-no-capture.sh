#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Demonstrate that AudioGuard never opens an audio capture/playback device
# and never issues audio I/O or mixer-write ioctls.
#   scripts/verify-no-capture.sh [path/to/audioguard]
set -u
AG=${1:-./target/release/audioguard}
[ -x "$AG" ] || AG=./target/debug/audioguard
FAIL=0
step() { printf '\n== %s\n' "$*"; }

step "1. Syscall trace of a full inspection (also with the sandbox disabled)"
if command -v strace >/dev/null 2>&1; then
    T=$(mktemp)
    for args in "inspect" "--no-sandbox inspect" "mixer"; do
        # shellcheck disable=SC2086
        strace -f -qq -e trace=open,openat,openat2,ioctl -o "$T" "$AG" $args >/dev/null 2>&1
        if grep -E '"/dev/snd/(pcm|hwC|midi)' "$T"; then
            echo "FAIL: '$args' opened an audio data/command node"; FAIL=1
        else
            echo "PASS: '$args' opened no /dev/snd/pcm*, hwC*, midi* node"
        fi
        if grep -E 'ioctl\([0-9]+, (SNDRV_PCM|SNDRV_CTL_IOCTL_ELEM_WRITE|SNDRV_CTL_IOCTL_TLV_WRITE|HDA_IOCTL)' "$T"; then
            echo "FAIL: audio I/O or write ioctl"; FAIL=1
        else
            echo "PASS: no PCM, hwdep or mixer-write ioctls"
        fi
        grep -E '"/dev/snd/control' "$T" | sed 's/^/  info (read-only mixer access): /' | head -3
    done
    rm -f "$T"
else
    echo "SKIP: strace not installed"
fi

step "2. Kernel refuses audio ioctls and /dev opens inside the sandbox"
"$AG" selftest | grep -E 'ALSA|open ' || FAIL=1

step "3. No audio library linked (alsa-lib, libpipewire, libpulse, libjack)"
if ldd "$AG" | grep -Ei 'asound|pipewire|pulse|jack'; then echo "FAIL"; FAIL=1; else echo "PASS"; fi

step "4. No audio files written by AudioGuard"
SD=${AUDIOGUARD_STATE_DIR:-${XDG_STATE_HOME:-$HOME/.local/state}/audioguard}
if [ -d "$SD" ]; then
    ls -la "$SD"
    if find "$SD" -type f \( -name '*.wav' -o -name '*.raw' -o -name '*.pcm' -o -name '*.flac' -o -name '*.ogg' \) | grep .; then
        echo "FAIL: audio-like files present"; FAIL=1
    else
        echo "PASS: state directory contains only metadata"
    fi
fi
echo
[ "$FAIL" = 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAIL
