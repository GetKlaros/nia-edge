#!/bin/sh
# Shares a folder of this machine with the agent: its terminal and file tools
# then work on the folder itself, in their container, at /workspace/<name>.
#
#   sudo nia-edge share <folder>             read and write
#   sudo nia-edge share <folder> --read-only
#   sudo nia-edge share --remove <folder>
#   sudo nia-edge share --list
#
# The agent gets that folder and nothing else of a person's: the folder is
# bound under /srv/nia-shares (a systemd mount, kept across reboots) and the
# agent's user is given it there. Where the kernel and mount(8) can, the
# bind is idmapped: the owner's files are the agent's through it alone,
# nothing is written on them, and what the agent makes is the owner's on
# disk; elsewhere, an ACL on each file, which takes a while on a large
# folder. It is never given a way through the folders above it: the rest of the
# person's home stays closed to it, its terminal's container and the
# programs it runs on the machine alike. Its container keeps no network: what the agent sends still goes
# through nia-edge, and Nia decides it. A folder the system needs, a home
# itself, the agent's own home or a folder of keys (.ssh, .gnupg…) is
# refused.
#
# Hermes only, for now: its configuration lists the folder
# (terminal.docker_volumes), and its terminal's containers are started again
# to see it.
#
# NIA_AGENT names the agent's user (default: the one nia-edge closed).
set -eu

LIB=/usr/local/lib/nia-edge
SHARES=/var/lib/nia-edge/shares
ROOT=/srv/nia-shares
# The agent's user: NIA_AGENT, else the one the installer closed, else hermes.
AGENT=${NIA_AGENT:-$(systemctl cat nia-agent-firewall.service 2>/dev/null | sed -n 's#.*firewall-linux.sh apply \([^ ]*\).*#\1#p' | head -n 1)}
AGENT=${AGENT:-hermes}

fail() { echo "share: $1" >&2; exit "${2:-2}"; }
say() { echo "share: $1"; }

[ "$(id -u)" -eq 0 ] || fail "run as root: sudo nia-edge share <folder>"

ACTION=add
READ_ONLY=0
TARGET=
while [ $# -gt 0 ]; do
  case "$1" in
    --remove) ACTION=remove; shift ;;
    --list) ACTION=list; shift ;;
    --read-only) READ_ONLY=1; shift ;;
    --network-only) ACTION=network; shift ;;
    -*) fail "unknown option $1 (--read-only, --remove, --list)" ;;
    *) [ -z "$TARGET" ] || fail "one folder at a time"; TARGET=$1; shift ;;
  esac
done

touch "$SHARES"
chmod 0644 "$SHARES"
if [ "$ACTION" = list ]; then
  if [ -s "$SHARES" ]; then
    # path<TAB>container path<TAB>rw|ro<TAB>idmap|acl (none: acl)
    while IFS="$(printf '\t')" read -r path inside mode _; do
      echo "$path -> $inside ($mode)"
    done < "$SHARES"
  else
    echo "share: no folder is shared with $AGENT"
  fi
  exit 0
fi

[ -n "$TARGET" ] || [ "$ACTION" = network ] || fail "which folder? sudo nia-edge share <folder>"
AGENT_UID=$(id -u "$AGENT" 2>/dev/null) || fail "no agent user $AGENT on this machine (NIA_AGENT names another)"
AGENT_HOME=$(getent passwd "$AGENT" | cut -d: -f6)
[ -d "$AGENT_HOME/.hermes" ] || fail "$AGENT runs no Hermes: sharing a folder works with Hermes only, for now"
AGENT_GID=$(id -g "$AGENT")

need_setfacl() {
  command -v setfacl >/dev/null && return 0
  command -v apt-get >/dev/null && DEBIAN_FRONTEND=noninteractive apt-get install -y -qq acl >/dev/null 2>&1 || true
  command -v setfacl >/dev/null || fail "setfacl is required (apt install acl)"
}

as_agent() {
  runuser -u "$AGENT" -- env HOME="$AGENT_HOME" USER="$AGENT" LOGNAME="$AGENT" XDG_RUNTIME_DIR="/run/user/$AGENT_UID" \
    PATH="$AGENT_HOME/.local/bin:/usr/local/bin:/usr/bin:/bin" sh -c "umask 077; cd; $1"
}

# Hermes' own code changes its configuration (hermes-config.py, as the agent).
hermes_volumes() {
  helper_dir=$(mktemp -d)
  chmod 0755 "$helper_dir"
  cp "$LIB/hermes-config.py" "$helper_dir/" || fail "$LIB/hermes-config.py is missing: install nia-edge again"
  chmod 0644 "$helper_dir/hermes-config.py"
  python=
  while IFS= read -r candidate; do
    [ -n "$candidate" ] || continue
    if as_agent "'$candidate' -I -c 'import hermes_cli.config'" </dev/null >/dev/null 2>&1; then
      python=$candidate
      break
    fi
  done <<EOF
$(find "$AGENT_HOME/.hermes" "$AGENT_HOME/.local" -maxdepth 8 \( -name python -o -name python3 \) -path '*/bin/*' 2>/dev/null)
EOF
  [ -n "$python" ] || fail "cannot find Hermes' Python for $AGENT"
  as_agent "HERMES_HOME=\"\$HOME/.hermes\" '$python' -I '$helper_dir/hermes-config.py' $1" >/dev/null ||
    fail "Hermes' configuration could not be changed"
  rm -rf "$helper_dir"
}

# The agent's terminal sees the change in a new container; its gateway reads
# its configuration when it starts.
restart_agent() {
  say "starting $AGENT's terminal again"
  as_agent "timeout 60 podman ps -aq | xargs -r timeout 60 podman rm -f" >/dev/null 2>&1 || true
  # Rootless Podman keeps its namespaces in a pause process: started again,
  # it sees the mounts made since.
  as_agent "timeout 60 podman system migrate" >/dev/null 2>&1 || true
  if as_agent "timeout 10 systemctl --user is-active --quiet hermes-gateway" 2>/dev/null; then
    as_agent "timeout 120 systemctl --user restart hermes-gateway" || say "restart $AGENT's gateway yourself: sudo -iu $AGENT hermes gateway restart"
  fi
}

# Used by the update: the terminal's network through nia-edge's proxy, nothing shared.
if [ "$ACTION" = network ]; then
  hermes_volumes "sandbox-network"
  restart_agent
  exit 0
fi

case "$TARGET" in /*) ;; *) TARGET=$(pwd)/$TARGET ;; esac
[ -d "$TARGET" ] || fail "$TARGET is not a folder"
REAL=$(readlink -f "$TARGET")
tab=$(printf '\t')
nl='
'
case "$REAL" in *"$tab"* | *"$nl"* | *:*) fail "a folder whose name holds a tab, a newline or a colon cannot be shared" ;; esac

unit_of() { systemd-escape --path --suffix=mount "$1"; }

if [ "$ACTION" = remove ]; then
  line=$(awk -F '\t' -v p="$REAL" '$1 == p' "$SHARES")
  [ -n "$line" ] || fail "$REAL is not shared"
  inside=$(printf '%s\n' "$line" | cut -f2)
  bound=$ROOT/${inside#/workspace/}
  hermes_volumes "volume-remove '$bound'"
  unit=$(unit_of "$bound")
  systemctl disable --now "$unit" >/dev/null 2>&1 || true
  rm -f "/etc/systemd/system/$unit"
  systemctl daemon-reload
  rmdir "$bound" 2>/dev/null || true
  # An idmapped bind wrote nothing on the folder; an ACL is taken back.
  if [ "$(printf '%s\n' "$line" | cut -f4)" != idmap ] && command -v setfacl >/dev/null; then
    say "taking $AGENT's access off each file"
    setfacl -R -x "u:$AGENT" -x "d:u:$AGENT" "$REAL" 2>/dev/null || setfacl -R -x "u:$AGENT" "$REAL" 2>/dev/null || true
  fi
  awk -F '\t' -v p="$REAL" '$1 != p' "$SHARES" > "$SHARES.new" && mv "$SHARES.new" "$SHARES"
  restart_agent
  say "$REAL is no longer shared with $AGENT ($inside is gone from its container)"
  exit 0
fi

# What is never shared: the system's folders, a home itself, the agent's own
# files, nia-edge's, and folders of keys.
case "$REAL" in
  / | /home | /root | /root/* | /etc | /etc/* | /usr | /usr/* | /bin | /bin/* | /sbin | /sbin/* | /lib | /lib/* | /lib64 | /lib64/* | \
  /boot | /boot/* | /proc | /proc/* | /sys | /sys/* | /dev | /dev/* | /run | /run/* | /var | /var/lib | /var/lib/nia-edge* | /var/lib/nia-mcp* | /tmp | /var/tmp)
    fail "$REAL is a folder of the system: share the folder of a project instead" ;;
esac
case "$REAL/" in
  "$AGENT_HOME"/*) fail "$REAL is the agent's own home" ;;
  */.ssh/* | */.gnupg/* | */.aws/* | */.kube/* | */.docker/* | */.password-store/* | */.config/gcloud/* | */.hermes/* | */.openclaw/*)
    fail "$REAL holds keys or an agent's configuration: it is never shared" ;;
esac
while IFS=: read -r _ _ _ _ _ home _; do
  [ -n "$home" ] && [ "$home" != / ] || continue
  [ "$REAL" != "$(readlink -f "$home" 2>/dev/null || echo "$home")" ] || fail "$REAL is a whole home: share the folder of a project in it"
done <<EOF
$(getent passwd)
EOF
inner=$(find "$REAL" -maxdepth 4 -type d \( -name .ssh -o -name .gnupg -o -name .aws -o -name .kube -o -name .password-store -o -name .hermes \) -print -quit 2>/dev/null || true)
[ -z "$inner" ] || fail "$REAL holds $inner: share a folder without keys in it"

name=$(basename "$REAL" | tr -c 'A-Za-z0-9._\n-' '-')
inside=/workspace/$name
n=2
while awk -F '\t' -v p="$REAL" -v i="$inside" '$2 == i && $1 != p { found = 1 } END { exit !found }' "$SHARES"; do
  inside=/workspace/$name-$n
  n=$((n + 1))
done
mode=rw
[ "$READ_ONLY" -eq 0 ] || mode=ro

# The folder's owner, by number, from find: a name lookup (NSS) can hang on
# an unknown owner, and some stat(1) (uutils) wait on the table of mounts.
owner=$(find "$REAL" -maxdepth 0 -printf '%U')
owner_gid=$(find "$REAL" -maxdepth 0 -printf '%G')
[ "$owner" -ne 0 ] || fail "$REAL belongs to root: share a folder of a person's"

# The folder, bound where the agent's user may reach it without passing
# through the person's home; kept across reboots by a systemd mount.
bound=$ROOT/${inside#/workspace/}
install -d -o root -g root -m 0755 "$ROOT"
install -d -o root -g root -m 0755 "$bound"
unit=$(unit_of "$bound")

# An idmapped bind when mount(8) and the folder's filesystem take one: tried
# on a scratch mount point first, so that the unit below is known to work.
method=acl
idmap="X-mount.idmap=u:$owner:$AGENT_UID:1 g:$owner_gid:$AGENT_GID:1"
if mount --version 2>/dev/null | grep -q idmapping; then
  probe=$(mktemp -d)
  if mount --bind -o "$idmap" "$REAL" "$probe" 2>/dev/null; then
    [ "$(find "$probe" -maxdepth 0 -printf '%U')" = "$AGENT_UID" ] && method=idmap
    umount "$probe" 2>/dev/null || umount -l "$probe"
  fi
  rmdir "$probe"
fi

if [ "$method" = idmap ]; then
  say "giving $AGENT the folder through its own view of it: nothing is changed on your files"
  options="bind,$idmap"
else
  # The agent's user: the folder and what it holds, and what is made in it;
  # the person keeps their own access to what the agent makes.
  need_setfacl
  say "giving $AGENT each file of the folder (this filesystem has no idmapped mounts): on a large folder this takes a while"
  if [ "$mode" = rw ]; then
    setfacl -R -m "u:$AGENT:rwX" -m "d:u:$AGENT:rwX" -m "d:u:$owner:rwX" "$REAL" 2>/dev/null || {
      setfacl -R -m "u:$AGENT:rwX" "$REAL"
      find "$REAL" -type d -exec setfacl -d -m "u:$AGENT:rwX" -m "u:$owner:rwX" {} +
    }
  else
    setfacl -R -m "u:$AGENT:rX" -m "d:u:$AGENT:rX" "$REAL" 2>/dev/null || {
      setfacl -R -m "u:$AGENT:rX" "$REAL"
      find "$REAL" -type d -exec setfacl -d -m "u:$AGENT:rX" {} +
    }
  fi
  options=bind
fi
[ "$mode" = rw ] || options="$options,ro"

cat > "/etc/systemd/system/$unit" <<UNIT
# Written by nia-edge share: $REAL, shared with $AGENT.
[Unit]
Description=$REAL shared with $AGENT (nia-edge share)
RequiresMountsFor=$REAL

[Mount]
What=$REAL
Where=$bound
Type=none
Options=$options

[Install]
WantedBy=local-fs.target
UNIT
systemctl daemon-reload
systemctl enable --now "$unit" >/dev/null 2>&1 || fail "cannot bind $REAL at $bound (systemctl status $unit)"
runuser -u "$AGENT" -- test -r "$bound" -a -x "$bound" || fail "$AGENT still cannot open $bound (a filesystem without ACLs?)"

say "adding it to $AGENT's Hermes"
hermes_volumes "volume-add '$bound' '$inside' $mode"
awk -F '\t' -v p="$REAL" '$1 != p' "$SHARES" > "$SHARES.new"
printf '%s\t%s\t%s\t%s\n' "$REAL" "$inside" "$mode" "$method" >> "$SHARES.new"
mv "$SHARES.new" "$SHARES"
chmod 0644 "$SHARES"
restart_agent

secrets=$(find "$REAL" -maxdepth 4 \( -name '.env' -o -name '.env.*' -o -name '*.pem' -o -name '*.key' -o -name 'id_rsa*' -o -name 'id_ed25519*' \) -type f 2>/dev/null | head -n 5 | tr '\n' ' ')
say "$REAL is shared with $AGENT: its terminal sees it at $inside ($( [ "$mode" = rw ] && echo 'read and write' || echo 'read only'))"
[ -z "$secrets" ] || say "it holds files with secrets ($secrets): the agent can read them; what it sends still goes through Euthyna"
say "remove it with: sudo nia-edge share --remove $REAL"
