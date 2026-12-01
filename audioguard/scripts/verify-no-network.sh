#!/bin/sh
# SPDX-License-Identifier: GPL-2.0-or-later
# Demonstrate that AudioGuard does not use the network.
#   scripts/verify-no-network.sh [path/to/audioguard]
# Each step is independent evidence; all must pass.
set -u
AG=${1:-./target/release/audioguard}
[ -x "$AG" ] || AG=./target/debug/audioguard
FAIL=0
step() { printf '\n== %s\n' "$*"; }
ok() { echo "PASS: $*"; }
bad() { echo "FAIL: $*"; FAIL=1; }

step "1. Kernel sandbox self-test (seccomp + Landlock refuse forbidden operations)"
if "$AG" selftest; then ok "all forbidden operations refused"; else bad "selftest"; fi

step "2. Socket inventory of a running AudioGuard process"
if "$AG" netcheck; then ok "no network sockets"; else bad "netcheck"; fi

step "3. Syscall trace: no non-UNIX socket, connect, bind, listen or send"
if command -v strace >/dev/null 2>&1; then
    T=$(mktemp)
    for args in "inspect" "status" "--no-sandbox inspect"; do
        # shellcheck disable=SC2086
        strace -f -qq -e trace=socket,connect,bind,listen,sendto,sendmsg,accept,accept4 -o "$T" "$AG" $args >/dev/null 2>&1
        if grep -E 'AF_INET|AF_INET6|AF_PACKET|listen\(|bind\(' "$T" >/dev/null; then
            bad "network syscalls during '$args':"; grep -E 'AF_INET|AF_PACKET|listen|bind' "$T"
        else
            ok "'$args': $(wc -l < "$T") traced socket-family calls, none to the network"
        fi
    done
    rm -f "$T"
else
    echo "SKIP: strace not installed"
fi

step "4. Run inside an empty network namespace (only loopback)"
if unshare --map-current-user -n true 2>/dev/null || unshare -rn true 2>/dev/null; then
    ./packaging/audioguard-isolated "$AG" netcheck | grep -E 'interfaces|VERDICT'
else
    echo "SKIP: unprivileged user namespaces disabled"
fi

step "5. Binary does not link networking or TLS libraries"
if command -v ldd >/dev/null 2>&1; then
    if ldd "$AG" | grep -Ei 'ssl|crypto|curl|gnutls|nss|resolv' ; then bad "networking library linked"; else ok "$(ldd "$AG" | wc -l) shared libraries, none network-related"; fi
fi
if command -v nm >/dev/null 2>&1; then
    # Expected imports: socket() and listen() (the self-test probes that prove
    # the kernel refuses them), getsockopt (netcheck) and sendmsg/socketpair
    # (Rust std::process::Command passes a pidfd over a local socketpair when
    # spawning pw-dump/sudo). Step 3 traces what actually happens at runtime.
    if nm -D --undefined-only "$AG" 2>/dev/null | grep -wE 'getaddrinfo|gethostbyname|getnameinfo|connect|sendto|bind|accept|accept4' ; then
        bad "binary imports network functions"
    else
        ok "no getaddrinfo/connect/sendto/bind/accept imports (socket/listen are used only by the self-test probes: $(nm -D --undefined-only "$AG" | grep -wcE 'socket|listen') found)"
    fi
fi

step "6. Nothing listening (while a GUI or CLI instance is running, check with ss)"
if command -v ss >/dev/null 2>&1; then
    if ss -lpn 2>/dev/null | grep -i audioguard; then bad "audioguard has a listening socket"; else ok "no listening socket owned by audioguard"; fi
fi

echo
[ "$FAIL" = 0 ] && echo "ALL CHECKS PASSED" || echo "SOME CHECKS FAILED"
exit $FAIL
