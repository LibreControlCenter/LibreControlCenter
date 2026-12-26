#!/bin/sh
# Home Assistant add-on: the sites live in a git repository this add-on
# clones; every change made through the API is a commit there, pushed back.
# With `demo` on (the default) it serves the made-up demo site with simulated
# devices from /data/demo instead and never dials anything; switch it off and
# set `repo` for the real network.
# Its two SSH keys are made here on first start and never leave /data: one
# for the devices (add its public half to access.ssh_keys), one for git
# (a deploy key with write access on the repository).
set -eu
OPT=/data/options.json
opt() { jq -r ".$1 // empty" "$OPT"; }

mkdir -p /data/ssh
chmod 700 /data/ssh
for k in devices git; do
	[ -f "/data/ssh/$k" ] || ssh-keygen -q -t ed25519 -N '' -C "lcc-$k" -f "/data/ssh/$k"
	echo "lcc: $k key: $(cat "/data/ssh/$k.pub")"
done
KNOWN=/data/ssh/known_hosts

if [ "$(opt demo)" = true ]; then
	echo "lcc: demo mode, simulated devices; switch 'demo' off and set 'repo' for the real network"
	exec lcc serve /data/demo --demo --ingress --listen 0.0.0.0:8740
fi
export GIT_SSH_COMMAND="ssh -i /data/ssh/git -o UserKnownHostsFile=$KNOWN -o StrictHostKeyChecking=accept-new"

REPO=/data/repo
if [ -n "$(opt repo)" ]; then
	if [ ! -d "$REPO/.git" ]; then
		timeout 300 git clone -q -c core.symlinks=false --branch "$(opt branch)" "$(opt repo)" "$REPO" \
			|| { echo "lcc: cloning $(opt repo) failed; is the git key a deploy key with write access?"; sleep 60; exit 1; }
	else
		timeout 30 git -C "$REPO" pull -q --ff-only || echo "lcc: git pull failed, serving the local copy"
	fi
	git -C "$REPO" config user.name LibreControlCenter
	git -C "$REPO" config user.email lcc@homeassistant
fi
SITES="$REPO/$(opt sites_folder)"
[ -d "$SITES" ] || { echo "lcc: no sites in $SITES (set repo and sites_folder)"; sleep 60; exit 1; }

VAULT=""
if [ -n "$(opt vault_password)" ]; then
	(umask 077; opt vault_password > /data/vault-pass)
	VAULT=/data/vault-pass
fi
set -- serve "$SITES" --ingress --listen 0.0.0.0:8740 --ssh-key /data/ssh/devices \
	--data /data/history "--ssh-arg=-oUserKnownHostsFile=$KNOWN" --ssh-arg=-oStrictHostKeyChecking=accept-new
[ "$(opt git_push)" = true ] && set -- "$@" --git-push
rm -f /data/api-token
if [ -n "$(opt api_token)" ]; then
	(umask 077; opt api_token > /data/api-token)
	role=$(opt api_token_role)
	set -- "$@" --token-file /data/api-token --token-role "${role:-home}"
fi
if [ -n "$VAULT" ]; then
	exec lcc --vault-password-file "$VAULT" "$@"
fi
exec lcc "$@"
