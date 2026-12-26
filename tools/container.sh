#!/usr/bin/env bash
# Builds the container that runs without Home Assistant and starts it the way
# deploy/compose.yaml does: read-only, without rights, an empty volume. Does
# somebody get in with the password it says, and can they make a site?
#
#   tools/container.sh [folder with the source]
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"
name=lcc-alone-$$
trap 'podman rm -f "$name" >/dev/null 2>&1 || true; podman volume rm -f "$name" >/dev/null 2>&1 || true' EXIT
before=$(podman images -q lcc-alone)
podman build -q --format docker -f deploy/Dockerfile -t lcc-alone . >/dev/null
[ -z "$before" ] || [ "$before" = "$(podman images -q lcc-alone)" ] || podman rmi "$before" >/dev/null 2>&1 || true
podman run -d --name "$name" -v "$name:/data" --read-only --tmpfs /tmp --cap-drop ALL \
  --security-opt no-new-privileges lcc-alone start /data --name lcc.example.com >/dev/null

password=
for _ in $(seq 60); do
  password=$(podman logs "$name" 2>&1 | sed -n 's/^First account: admin, password //p')
  [ -z "$password" ] || break
  [ "$(podman inspect -f '{{.State.Running}}' "$name")" = true ] || { podman logs "$name"; exit 1; }
  sleep 1
done
podman exec -i -e "PASSWORD=$password" "$name" python3 - <<'PY'
import json, os, ssl, subprocess, sys, time, urllib.request

def ask(path, body=None, token=None):
    q = urllib.request.Request("https://127.0.0.1:8740/api/" + path, None if body is None else json.dumps(body).encode(),
                               {"content-type": "application/json"} | ({"authorization": f"Bearer {token}"} if token else {}))
    with urllib.request.urlopen(q, timeout=20, context=ssl._create_unverified_context()) as r:
        return json.load(r)

end = time.time() + 60
while True:
    try:
        ask("health")
        break
    except OSError:
        if time.time() > end:
            sys.exit("it does not answer")
        time.sleep(0.5)
token = ask("login", {"name": "admin", "password": os.environ["PASSWORD"]})["token"]
assert ask("sites", token=token) == [], "there is a site already"
assert ask("sites", {"id": "office", "password": "correct horse", "ssid": "Office", "country": "GB"}, token)["ssid"] == "Office"
assert ask("sites/office", token=token)["name"] == "office"
assert os.getuid() == 8740 and open("/data/sites/office/secrets.yml").read().startswith("$ANSIBLE_VAULT")
for cmd in (["ssh", "-V"], ["ansible-playbook", "--version"], ["ansible-doc", "-t", "module", "community.openwrt.uci"], ["ssh-keyscan", "-h"]):
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=180, env=os.environ | {"ANSIBLE_HOME": "/tmp/ansible"})
    if r.returncode and cmd[0] != "ssh-keyscan":
        sys.exit(f"{' '.join(cmd)}: {r.stderr[-400:]}")
from importlib.metadata import version
pinned = dict(line.split("==") for line in open("/src/requirements.txt").read().split() if "==" in line)
if bad := [f"{n} is {version(n)}, tested was {v}" for n, v in pinned.items() if version(n) != v]:
    sys.exit("\n".join(bad))
PY
podman restart -t 10 "$name" >/dev/null
podman healthcheck run "$name" >/dev/null 2>&1 || { sleep 8; podman healthcheck run "$name" >/dev/null; } || { podman logs --tail 20 "$name"; echo "it is not healthy after a restart"; exit 1; }
echo "the container starts from nothing, lets its first account in, and is there again after a restart"
