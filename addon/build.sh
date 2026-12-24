#!/usr/bin/env bash
# Builds the add-on's image and the one that runs without Home Assistant
# (deploy/Dockerfile) with podman for both arches, tagged with config.yaml's
# version, from the repository root. `push` also pushes them to ghcr.io, logging in with gh's token (needs write:packages). The Home
# Assistant host only pulls; never build it there (a locally built image goes
# into every backup). Only a commit that has passed tools/gate.sh is pushed.
#
#   addon/build.sh [push]
set -euo pipefail
cd "$(dirname "$0")/.."
clean() { [ -z "$(git status --porcelain)" ] || { echo "there are changes that are not committed, so nobody tested them"; exit 1; }; }
if [ "${1:-}" = push ]; then
  clean
  tools/gate.sh
  # The gate takes a while. What is built has to be what has passed.
  clean
  tools/gate.sh --passed
fi
# From the commit and not from the folder: then the layers are the very ones the
# gate has built and tried, and nothing is built a second time.
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
git archive HEAD | tar x -C "$work"
cd "$work"
version=$(sed -n 's/^version: "\(.*\)"$/\1/p' addon/config.yaml)
image=$(sed -n 's/^image: \(.*\)-{arch}$/\1/p' addon/config.yaml)
for arch in aarch64:arm64 amd64:amd64; do
  a=${arch%%:*}
  from=$(sed -n "s/^  $a: //p" addon/build.yaml)
  podman build --platform "linux/${arch#*:}" --build-arg "BUILD_FROM=$from" -f addon/Dockerfile \
    --label "io.hass.version=$version" --label io.hass.type=addon --label "io.hass.arch=$a" \
    --label org.opencontainers.image.source=https://github.com/LibreControlCenter/LibreControlCenter \
    -t "$image-$a:$version" .
  podman build --platform "linux/${arch#*:}" --format docker -f deploy/Dockerfile \
    --label "org.opencontainers.image.version=$version" \
    --label org.opencontainers.image.source=https://github.com/LibreControlCenter/LibreControlCenter \
    -t "$image-alone-$a:$version" .
done
if [ "${1:-}" = push ]; then
  gh auth token | podman login ghcr.io -u "$(gh api user -q .login)" --password-stdin
  # Under a name nobody can give to another one, for tools/release.sh.
  list=${XDG_STATE_HOME:-$HOME/.local/state}/lcc-gate/images-$version
  : >"$list.new"
  for a in aarch64 amd64; do
    podman push --digestfile "$work/digest" "$image-$a:$version"
    echo "$image-$a@$(cat "$work/digest")" >>"$list.new"
  done
  # One name for both kinds of machine: whoever pulls it gets the right one.
  podman manifest rm "$image:$version" 2>/dev/null || true
  podman manifest create "$image:$version" "containers-storage:$image-alone-aarch64:$version" "containers-storage:$image-alone-amd64:$version"
  podman manifest push --all --format v2s2 --digestfile "$work/digest" "$image:$version" "docker://$image:$version"
  echo "$image@$(cat "$work/digest")" >>"$list.new"
  mv "$list.new" "$list"
fi
