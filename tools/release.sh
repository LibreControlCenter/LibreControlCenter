#!/usr/bin/env bash
# What a release consists of, put together in dist/<version>: the package, the
# versions it was tested with, the images, a list of everything in it, the
# notes, and one signature over all of that. It publishes nothing.
#
#   tools/release.sh
#
# Only for a commit that has passed tools/gate.sh, after `addon/build.sh push`,
# which says which images these are. The key is LCC_SIGN_KEY, else
# ~/.config/lcc/release_ed25519; its public half is docs/release-key.
set -euo pipefail
cd "$(dirname "$0")/.."
PYTHON=${PYTHON:-$([ -x ~/venvs/lcc/bin/python ] && echo ~/venvs/lcc/bin/python || echo python3)}
key=${LCC_SIGN_KEY:-$HOME/.config/lcc/release_ed25519}
version=$(sed -n 's/^__version__ = "\(.*\)"$/\1/p' src/lcc/__init__.py)
[ -z "$(git status --porcelain)" ] || { echo "there are changes that are not committed"; exit 1; }
tools/gate.sh --passed
grep -qE "^## ${version//./\\.} \([0-9]{4}-[0-9]{2}-[0-9]{2}\)$" CHANGELOG.md || { echo "CHANGELOG.md has no $version with the day of its release"; exit 1; }
images=${XDG_STATE_HOME:-$HOME/.local/state}/lcc-gate/images-$version
[ -s "$images" ] || { echo "the images are not there yet: addon/build.sh push"; exit 1; }
grep -qF "$(cut -d' ' -f1,2 "$key.pub")" docs/release-key || { echo "$key is not the key in docs/release-key"; exit 1; }

out=dist/$version
rm -rf "$out"
mkdir -p "$out"
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) uv build -q --out-dir "$out" .
rm -f "$out/.gitignore"
cp requirements.txt requirements-build.txt requirements.yml "$out/"
cp "$images" "$out/images.txt"
apk=$(mktemp)
trap 'rm -f "$apk"' EXIT
# Of both, the add-on's and the one that runs by itself.
for i in "$(grep -- -amd64@ "$images")" "$(grep -E '/librecontrolcenter@' "$images")"; do
  podman run --rm --platform linux/amd64 --entrypoint apk "$i" list -I 2>/dev/null
done | sort -u >"$apk"
"$PYTHON" tools/sbom.py "$version" --apk "$apk" >"$out/sbom.json"
"$PYTHON" tools/watch.py --sbom "$out/sbom.json" || { echo "either update it (podman build --no-cache takes the newest packages), or say in tools/watch-known why it does not concern us"; exit 1; }
awk -v v="## $version " 'index($0, v) == 1 {on = 1; next} /^## / {on = 0} on' CHANGELOG.md >"$out/notes.md"
(cd "$out" && sha256sum -- * >../SHA256SUMS && mv ../SHA256SUMS . && ssh-keygen -q -Y sign -f "$key" -n lcc-release SHA256SUMS)
ssh-keygen -Y verify -f docs/release-key -I release@librecontrolcenter -n lcc-release -s "$out/SHA256SUMS.sig" <"$out/SHA256SUMS"
echo "$out is ready:"
ls "$out"
