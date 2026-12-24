#!/usr/bin/env bash
# Builds the add-on's image and starts it as Home Assistant would, with the
# made-up site: does everything it needs lie in it? One for another kind of
# processor runs emulated, which takes a few times as long.
#
#   tools/image.sh [folder with the source [amd64|aarch64]]
set -euo pipefail
cd "${1:-$(dirname "$0")/..}"
name=lcc-gate-$$
data=$(mktemp -d)
trap 'podman rm -f "$name" >/dev/null 2>&1 || true; podman unshare rm -rf "$data"' EXIT
arch=${2:-$(uname -m)}
[ "$arch" = x86_64 ] && arch=amd64
platform=linux/${arch/aarch64/arm64}
tag=lcc-gate-$arch
from=$(sed -n "s/^  $arch: //p" addon/build.yaml)
before=$(podman images -q "$tag")
podman build -q --platform "$platform" --build-arg "BUILD_FROM=$from" -f addon/Dockerfile -t "$tag" . >/dev/null
[ -z "$before" ] || [ "$before" = "$(podman images -q "$tag")" ] || podman rmi "$before" >/dev/null 2>&1 || true
echo '{"demo": true, "repo": "", "branch": "main", "sites_folder": "sites", "vault_password": "", "git_push": true}' >"$data/options.json"
podman run -d --name "$name" -v "$data:/data:Z" --platform "$platform" "$tag" >/dev/null

# From inside, because it only listens to Home Assistant.
podman exec -i "$name" python3 - <<'PY'
import subprocess, sys, time, urllib.error, urllib.request

def get(path):
    try:
        with urllib.request.urlopen("http://127.0.0.1:8740/" + path, timeout=20) as r:
            return r.status, r.read()
    except urllib.error.HTTPError as e:
        return e.code, e.read()
    except OSError:
        return 0, b""

end = time.time() + 240
while not get("next/")[0] and time.time() < end:
    time.sleep(0.5)
bad = []
for path, want, words in (("next/", 200, b"importmap"), ("next/app.js", 200, b"import"), ("vendor/preact.module.js", 200, b""), ("api/sites", 401, b"")):
    status, body = get(path)
    if status != want or words not in body:
        bad.append(f"{path}: {status}, not {want}")
for cmd in (["lcc", "--help"], ["ssh", "-V"], ["git", "--version"], ["jq", "--version"], ["ansible-playbook", "--version"]):
    try:
        if subprocess.run(cmd, capture_output=True, timeout=180).returncode:
            bad.append(f"{cmd[0]} does not work")
    except OSError:
        bad.append(f"{cmd[0]} is missing")
pinned = dict(line.split("==") for line in open("/src/requirements.txt").read().split() if "==" in line)
from importlib.metadata import version
bad += [f"{n} is {version(n)}, tested was {v}" for n, v in pinned.items() if version(n) != v]
sys.exit("\n".join(bad) or None)
PY
echo "the image for $arch starts and has everything in it"
