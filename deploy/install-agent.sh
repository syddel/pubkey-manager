#!/usr/bin/env bash
# Install (or upgrade) pubkey-agent on this machine.
#
# Put these files in one directory, then run this script from anywhere:
#     pubkey-agent            the binary
#     pubkey-agent.service    the systemd unit
#     pubkey-agent-directory/ config directory (config.toml, server.crt, ...); its contents
#                             are copied to /etc/pubkey-agent/
#
# Usage:  sudo ./install-agent.sh [--overwrite-config] [DIRECTORY_WITH_THE_FILES]
#
# Safe to re-run to upgrade: the running agent is stopped while the binary is
# replaced, and an existing /etc/pubkey-agent/config.toml is kept unless you pass
# --overwrite-config.
#
# (DESTDIR=/some/dir installs into that directory and skips systemd; used for testing.)

set -euo pipefail

OVERWRITE=0
SRC=""
for arg in "$@"; do
    case "$arg" in
        --overwrite-config) OVERWRITE=1 ;;
        -h|--help) sed -n '2,14p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        -*) echo "unknown option: $arg (try --help)" >&2; exit 2 ;;
        *)  SRC="$arg" ;;
    esac
done
SRC=$(cd "${SRC:-$(dirname "${BASH_SOURCE[0]}")}" && pwd)
DESTDIR="${DESTDIR:-}"

if [[ $EUID -ne 0 ]]; then
    echo "Not root; re-running with sudo..."
    exec sudo DESTDIR="$DESTDIR" "$0" "$@"
fi

say()  { printf '\033[1m==> %s\033[0m\n' "$*"; }
warn() { printf '\033[33mwarning: %s\033[0m\n' "$*" >&2; }
die()  { printf '\033[31merror: %s\033[0m\n' "$*" >&2; exit 1; }

BIN="$SRC/pubkey-agent"
UNIT="$SRC/pubkey-agent.service"
CONFSRC="$SRC/pubkey-agent-directory"
for f in "$BIN" "$UNIT"; do
    [[ -f $f ]] || die "missing $f"
done
[[ -d $CONFSRC ]] || die "missing directory $CONFSRC"

# Can this binary run here? (catches a wrong-architecture copy early). The agent prints
# usage and exits 2 for an unknown flag; bash reports 126/127 when it cannot execute at all.
if [[ -z $DESTDIR ]]; then
    rc=0; "$BIN" --help >/dev/null 2>&1 || rc=$?
    [[ $rc -ne 126 && $rc -ne 127 ]] || die "$BIN cannot run on this machine (wrong architecture or libc?)"
fi

# --- Validate the config directory before touching the system --------------------------
say "Checking pubkey-agent-directory"
[[ -f $CONFSRC/config.toml ]] || die "pubkey-agent-directory has no config.toml"
if find "$CONFSRC" -type l | grep -q .; then
    die "pubkey-agent-directory must not contain symlinks"
fi

# --- Stop a running agent so the binary can be replaced --------------------------------
have_systemd=0
if [[ -z $DESTDIR ]] && command -v systemctl >/dev/null 2>&1 && [[ -d /run/systemd/system ]]; then
    have_systemd=1
fi
if (( have_systemd )) && systemctl is-active --quiet pubkey-agent.service; then
    say "Stopping the running agent"
    systemctl stop pubkey-agent.service
fi

# --- Install ---------------------------------------------------------------------------
say "Installing binary and systemd unit"
install -d -m 0755 "$DESTDIR/usr/local/bin" "$DESTDIR/etc/systemd/system"
install -m 0755 "$BIN"  "$DESTDIR/usr/local/bin/pubkey-agent"
install -m 0644 "$UNIT" "$DESTDIR/etc/systemd/system/pubkey-agent.service"   # units must not be executable

say "Installing configuration into /etc/pubkey-agent"
CONF="$DESTDIR/etc/pubkey-agent"
install -d -m 0700 "$CONF"
shopt -s dotglob nullglob
for f in "$CONFSRC"/*; do
    name=$(basename "$f")
    if [[ -e $CONF/$name && $OVERWRITE -eq 0 ]]; then
        echo "    keeping existing $name (use --overwrite-config to replace)"
    else
        cp -a --no-preserve=ownership "$f" "$CONF/$name"
        echo "    installed $name"
    fi
done
chown -R root:root "$CONF" 2>/dev/null || true
chmod 0700 "$CONF"
find "$CONF" -type f -exec chmod 0600 {} +      # config holds the enrolment token

if grep -q 'CHANGE-ME' "$CONF/config.toml" 2>/dev/null; then
    warn "/etc/pubkey-agent/config.toml still contains CHANGE-ME placeholders; edit it, then: systemctl restart pubkey-agent"
fi

# --- Start -----------------------------------------------------------------------------
if (( have_systemd )); then
    say "Enabling and starting the service"
    systemctl daemon-reload
    systemctl enable pubkey-agent.service
    # --no-block: the unit first waits (up to 120 s) for the server to be reachable, which would
    # otherwise make this script appear to hang when the server cannot be reached yet.
    systemctl start --no-block pubkey-agent.service
    sleep 3
    systemctl --no-pager --lines=8 status pubkey-agent.service || true
    if systemctl show -p ActiveState --value pubkey-agent.service | grep -q activating; then
        warn "the agent is still waiting for the server to become reachable (up to 120 s); check:  journalctl -u pubkey-agent -f"
    fi
    echo
    echo "Follow the log with:  journalctl -u pubkey-agent -f"
else
    warn "systemd not used (DESTDIR set or systemd not running): service not started"
fi
say "Done"
