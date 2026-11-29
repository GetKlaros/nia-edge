#!/bin/sh
# Installs nia-edge on Linux and leaves the agent's user no other way out:
# nia-edge as a systemd service under its own user, enrolled with a one-time
# token, and an nftables rule that lets the agent's user reach nia-edge only.
#
#   sudo NIA_URL=https://nia.example NIA_ENROLL_TOKEN=nen_... install/linux.sh <agent-user>
#
# NIA_EDGE_BINARY names the binary to install (default ./nia-edge):
#   CGO_ENABLED=0 go build -ldflags "-X main.version=0.1.0" -o nia-edge ./cmd/nia-edge
# NIA_ENROLL_TOKEN_FILE can hold the token instead of NIA_ENROLL_TOKEN.
# A machine that is already enrolled keeps its key: no token is needed then.
#
# The last step runs "nia-edge doctor" as the agent's user and fails if that
# user still has a way out.
#
#   sudo NIA_URL=… NIA_ENROLL_TOKEN=… install/linux.sh --governed
#
# installs and enrolls nia-edge without an agent's user to close: for the
# agents that keep running where they are and hand their tool calls to Nia
# through their hooks (nia-edge agents onboard claude-code|codex). No network
# rule, no proof of isolation: such an agent is governed, not confined.
set -eu

AGENT_USER=${1:?usage: install/linux.sh <agent-user> | --governed}
GOVERNED=0
if [ "$AGENT_USER" = --governed ]; then
  GOVERNED=1
  AGENT_USER=
fi
BINARY=${NIA_EDGE_BINARY:-./nia-edge}
HERE=$(cd "$(dirname "$0")" && pwd)
STATE_DIR=/var/lib/nia-edge
STATE=$STATE_DIR/state.json
BIN=/usr/local/bin/nia-edge
LIB=/usr/local/lib/nia-edge

fail() { echo "install: $1" >&2; exit "${2:-2}"; }

[ "$(id -u)" -eq 0 ] || fail "run as root"
[ -f "$HERE/firewall-linux.sh" ] || fail "firewall-linux.sh must be next to this script"
[ -f "$HERE/apparmor-linux.sh" ] || fail "apparmor-linux.sh must be next to this script"
[ -x "$BINARY" ] || fail "no nia-edge binary at $BINARY (build it, or set NIA_EDGE_BINARY)"
"$BINARY" version >/dev/null || fail "$BINARY does not run on this machine"
[ "$GOVERNED" -eq 1 ] || command -v nft >/dev/null || fail "nftables is required (for instance: apt install nftables)"
command -v systemctl >/dev/null || fail "systemd is required"
command -v runuser >/dev/null || fail "runuser (util-linux) is required"
if [ "$GOVERNED" -eq 0 ]; then
[ "$AGENT_USER" != root ] || fail "the agent cannot run as root"
[ "$AGENT_USER" != nia-edge ] || fail "the agent cannot run as nia-edge: that user holds the key"
[ "$AGENT_USER" != nia-mcp ] || fail "the agent cannot run as nia-mcp: that user runs the MCP servers"

# 1. The agent's user, without any group that is root in disguise.
id "$AGENT_USER" >/dev/null 2>&1 || useradd --create-home --shell /bin/bash "$AGENT_USER"
for group in docker sudo wheel admin adm lxd libvirt nia-edge; do
  if id -nG "$AGENT_USER" | tr ' ' '\n' | grep -qx "$group"; then
    fail "$AGENT_USER is in group $group, which goes around the network rule or reads the key" 3
  fi
done
fi

# 2. nia-edge under its own user. Its state directory holds the key.
id nia-edge >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin nia-edge
# Run again with the installed binary itself: it stays as it is.
if [ "$(readlink -f "$BINARY")" != "$BIN" ]; then
  install -o root -g root -m 0755 "$BINARY" "$BIN"
fi
install -d -o root -g root -m 0755 "$LIB"
install -o root -g root -m 0755 "$HERE/firewall-linux.sh" "$LIB/firewall-linux.sh"
# Sharing a folder with the agent later (sudo nia-edge share <folder>).
for helper in share-linux.sh hermes-config.py; do
  [ ! -f "$HERE/$helper" ] || install -o root -g root -m 0644 "$HERE/$helper" "$LIB/$helper"
done
# Simulated commands (a role with simulate) need user namespaces: where
# AppArmor restricts them, nia-edge's binary alone may make them.
# NIA_SIMULATE=0 skips it; such commands are then refused.
if [ "${NIA_SIMULATE:-1}" = 1 ] && [ -f "$HERE/apparmor-linux.sh" ]; then
  sh "$HERE/apparmor-linux.sh" "$BIN" || echo "install: simulated commands will be refused on this machine" >&2
fi
install -d -o nia-edge -g nia-edge -m 0700 "$STATE_DIR"

# nia-mcp: the agent's MCP servers, each in its own rootless container. Its
# user holds no secret and has no network; its containers have their own
# range of user ids.
MCP=0
# A governed machine has no network rule, so no closed user for MCP servers.
if [ "$GOVERNED" -eq 0 ] && command -v podman >/dev/null && command -v newuidmap >/dev/null; then
  MCP=1
  id nia-mcp >/dev/null 2>&1 || useradd --system --home-dir /var/lib/nia-mcp --no-create-home --shell /usr/sbin/nologin nia-mcp
  if ! grep -q '^nia-mcp:' /etc/subuid || ! grep -q '^nia-mcp:' /etc/subgid; then
    # After every range already given out, in either file.
    top=$(cat /etc/subuid /etc/subgid 2>/dev/null | awk -F: '$2 ~ /^[0-9]+$/ && $3 ~ /^[0-9]+$/ { end = $2 + $3; if (end > max) max = end } END { print (max > 100000 ? max : 100000) }')
    grep -q '^nia-mcp:' /etc/subuid || usermod --add-subuids "$top-$((top + 65535))" nia-mcp
    grep -q '^nia-mcp:' /etc/subgid || usermod --add-subgids "$top-$((top + 65535))" nia-mcp
  fi
fi

# 3. Settings of the service. No secret here: the key is in the state file.
host=$(hostname | tr -c 'A-Za-z0-9._\n-' '-')
cat > /etc/nia-edge.env <<ENV
NIA_SESSION=${NIA_SESSION:-${AGENT_USER:-governed}.$host}
EDGE_APPROVAL_WAIT=${EDGE_APPROVAL_WAIT:-0}
EDGE_ALLOW_PRIVATE=${EDGE_ALLOW_PRIVATE:-}
ENV
chmod 0644 /etc/nia-edge.env

cat > /etc/systemd/system/nia-edge.service <<UNIT
[Unit]
Description=nia-edge: the agent's only way out, decided by Nia
After=network-online.target
Wants=network-online.target

[Service]
User=nia-edge
Group=nia-edge
EnvironmentFile=/etc/nia-edge.env
ExecStart=$BIN run -state $STATE
Restart=always
RestartSec=2
StateDirectory=nia-edge
StateDirectoryMode=0700
# Its socket for the MCP servers' way out: served to nia-mcp alone.
RuntimeDirectory=nia-edge
RuntimeDirectoryMode=0711
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectKernelTunables=yes
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX AF_NETLINK
RestrictNamespaces=yes
LockPersonality=yes
CapabilityBoundingSet=
SystemCallArchitectures=native

[Install]
WantedBy=multi-user.target
UNIT

# nia-hostd: the host actions of the role's catalogue, as root, asked by
# nia-edge only (its socket is served to the nia-edge user alone), each
# checked again against the signed policy.
cat > /etc/systemd/system/nia-hostd.service <<UNIT
[Unit]
Description=nia-hostd: the host actions of the agent's role, checked against the signed policy
After=network-online.target

[Service]
ExecStart=$BIN hostd run -state $STATE
Restart=always
RestartSec=2
RuntimeDirectory=nia-hostd
RuntimeDirectoryMode=0750
StateDirectory=nia-hostd
StateDirectoryMode=0700
UMask=0077
# Its dry runs mount a layer and the machine's root read only: those mounts
# stay in its own namespace.
PrivateMounts=yes

[Install]
WantedBy=multi-user.target
UNIT

if [ "$MCP" -eq 1 ]; then
  cat > /etc/systemd/system/nia-mcp.service <<UNIT
[Unit]
Description=nia-mcp: the agent's MCP servers, each in its own container, started for nia-edge alone
After=nia-agent-firewall.service

[Service]
User=nia-mcp
Group=nia-mcp
ExecStart=$BIN mcp serve
Environment=HOME=/var/lib/nia-mcp XDG_RUNTIME_DIR=/run/nia-mcp
Restart=always
RestartSec=2
StateDirectory=nia-mcp
StateDirectoryMode=0700
RuntimeDirectory=nia-mcp
RuntimeDirectoryMode=0711
UMask=0077
# Its containers are its processes: bounded together, stopped together.
Delegate=yes
MemoryMax=${NIA_MCP_MEMORY:-2G}
TasksMax=1024
KillMode=control-group

[Install]
WantedBy=multi-user.target
UNIT
fi

# 4. The network rule, loaded again at every boot, before the network is up.
# A governed machine has no agent's user to close.
[ "$GOVERNED" -eq 1 ] || cat > /etc/systemd/system/nia-agent-firewall.service <<UNIT
[Unit]
Description=Leave $AGENT_USER no other way out than nia-edge
Before=network-pre.target
Wants=network-pre.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/sh $LIB/firewall-linux.sh apply $AGENT_USER$( [ "$MCP" -eq 1 ] && echo " nia-mcp")
ExecStop=/bin/sh $LIB/firewall-linux.sh remove

[Install]
WantedBy=multi-user.target
UNIT

# 5. Enrollment, last of what can fail before the services start: a token is
# used once. As the nia-edge user, with the token on standard input: it never
# appears on a command line or in a file this script writes.
if [ -f "$STATE" ]; then
  echo "install: this machine is already enrolled, its key is kept"
else
  : "${NIA_URL:?NIA_URL is required to enroll}"
  if [ -n "${NIA_ENROLL_TOKEN_FILE:-}" ]; then
    NIA_ENROLL_TOKEN=$(cat "$NIA_ENROLL_TOKEN_FILE")
  fi
  : "${NIA_ENROLL_TOKEN:?NIA_ENROLL_TOKEN (or NIA_ENROLL_TOKEN_FILE) is required to enroll}"
  printf '%s\n' "$NIA_ENROLL_TOKEN" |
    runuser -u nia-edge -- env -i PATH=/usr/bin:/bin "$BIN" enroll -url "$NIA_URL" -state "$STATE"
fi

# What agents this machine has, every hour: the report the heartbeat carries
# to Nia. Root reads every home, changes nothing but the report, no network.
cat > /etc/systemd/system/nia-edge-agents.service <<UNIT
[Unit]
Description=nia-edge: the agents found on this machine, for Nia

[Service]
Type=oneshot
ExecStart=$BIN agents
StandardOutput=null
PrivateNetwork=yes
PrivateTmp=yes
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=read-only
ReadWritePaths=/var/lib/nia-edge
UNIT
cat > /etc/systemd/system/nia-edge-agents.timer <<UNIT
[Unit]
Description=nia-edge: report the agents found on this machine every hour

[Timer]
OnBootSec=2min
OnUnitActiveSec=1h

[Install]
WantedBy=timers.target
UNIT

systemctl daemon-reload
systemctl enable --now nia-edge-agents.timer
if [ "$GOVERNED" -eq 1 ]; then
  systemctl enable nia-edge.service nia-hostd.service
  systemctl restart nia-hostd.service nia-edge.service
else
  systemctl enable nia-agent-firewall.service nia-edge.service nia-hostd.service
  systemctl restart nia-agent-firewall.service nia-hostd.service nia-edge.service
fi
if [ "$MCP" -eq 1 ]; then
  systemctl enable nia-mcp.service
  systemctl restart nia-mcp.service
fi
# What agents this machine has: the report the heartbeat carries to Nia.
"$BIN" agents >/dev/null 2>&1 || true

if [ "$GOVERNED" -eq 1 ]; then
  for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    "$BIN" health >/dev/null 2>&1 && break
    sleep 1
  done
  "$BIN" health >/dev/null 2>&1 || fail "nia-edge did not start, or cannot reach Nia: journalctl -u nia-edge" 4
  echo
  echo "Done. nia-edge runs on this machine. Hand an agent's tool calls to Nia:"
  echo "  sudo nia-edge agents                       # what is installed, and how it stands"
  echo "  sudo nia-edge agents onboard claude-code   # or codex"
  exit 0
fi

# 6. The agent's environment: its model and every connection through nia-edge.
PROFILE=$(getent passwd "$AGENT_USER" | cut -d: -f6)/.profile
grep -q 'nia-edge' "$PROFILE" 2>/dev/null || cat >> "$PROFILE" <<'PROFILE'
# nia-edge: the only way out for this user
export HTTP_PROXY=http://127.0.0.1:3128 HTTPS_PROXY=http://127.0.0.1:3128
export http_proxy=$HTTP_PROXY https_proxy=$HTTPS_PROXY NO_PROXY=127.0.0.1 no_proxy=127.0.0.1
export NIA_EDGE=http://127.0.0.1:8787
PROFILE

# 7. Proof, from the agent's user. nia-edge needs a moment to listen.
ready=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
  if "$BIN" health >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
[ "$ready" -eq 1 ] || fail "nia-edge did not start, or cannot reach Nia: journalctl -u nia-edge" 4
echo
if runuser -u "$AGENT_USER" -- "$BIN" doctor; then
  echo
  echo "Done. Point the agent's model at http://127.0.0.1:8787/v1 (any API key: nia-edge replaces it)."
else
  fail "the agent's user still has a way out, or the check could not run (see above)" 5
fi
