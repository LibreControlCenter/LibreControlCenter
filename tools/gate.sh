#!/usr/bin/env bash
# Everything a version has to pass before it may be released: the tests, the
# crawl over every control, the image, and the failures on a virtual router.
# It looks at the last commit, in a folder of its own, so work can go on. What
# passed is remembered, each part for exactly the files it goes by: after a fix
# only the parts it can have changed run again. `addon/build.sh push` asks here.
# Of the tests on the virtual router each is remembered by itself, for exactly the
# code it was about: when only a test or a helper of theirs is mended, the others
# do not run again (tests/lab/conftest.py). To have all of them again, delete the
# routers-* files beside the logs.
#
#   tools/gate.sh [part ...]      parts: tests crawl image lab
#   tools/gate.sh --passed        only says whether all of them have passed
#
# LCC_PART=3/8 runs the third of eight parts of the tests; that is not remembered as passed.
# PYTHON names the Python with the test packages, WORKERS how many routers run at once.
set -euo pipefail
cd "$(dirname "$0")/.."
PARTS=(tests crawl image lab)
PYTHON=${PYTHON:-$([ -x ~/venvs/lcc/bin/python ] && echo ~/venvs/lcc/bin/python || echo python3)}
# With virtualisation a router costs little; without it four keep the machine busy.
WORKERS=${WORKERS:-$([ -w /dev/kvm ] && echo 12 || echo 4)}
of() {
  local not
  case $1 in
    tests) not='tests/(lab/|crawl\.py|test_crawl\.py)' ;;
    crawl) not='(tests/lab|addon|deploy|docs|tools|src/lcc/files)/|CHANGELOG' ;;
    image) not='(tests|docs|examples|tools/page)/|CHANGELOG' ;;
    lab) not='(src/lcc/web|addon|deploy|docs|tools)/|CHANGELOG|tests/[^/]*\.(py|mjs)$' ;;
    code) not='(src/lcc/web|addon|deploy|docs|tools|tests)/|CHANGELOG' ;;      # what the routers get to see
    *) echo "no such part: $1" >&2; return 2 ;;
  esac
  { git ls-tree -r HEAD -- src addon deploy docs examples tests tools pyproject.toml README.md LICENSE CHANGELOG.md requirements.txt requirements-build.txt requirements.yml | grep -vP "\t($not)"
    [ "$1" = code ] || git ls-tree HEAD -- tests/conftest.py tools/gate.sh; } | sha256sum | cut -c1-16
}
store=${XDG_STATE_HOME:-$HOME/.local/state}/lcc-gate
declare -A at
for p in "${PARTS[@]}"; do at[$p]=$store/$p-$(of "$p"); done
missing() { for p in "${PARTS[@]}"; do [ -f "${at[$p]}" ] || echo "$p"; done; }

if [ "${1:-}" = --passed ]; then
  left=$(missing | xargs)
  [ -z "$left" ] || { echo "has not passed yet: $left"; exit 1; }
  exit 0
fi
[ -z "$(git status --porcelain)" ] || echo "note: what is not committed is not looked at"
mapfile -t todo < <(if [ $# -gt 0 ]; then printf '%s\n' "$@"; else missing; fi)
[ ${#todo[@]} -gt 0 ] || { echo "passed already, for the files each part goes by"; exit 0; }

mkdir -p "$store"
work=$(mktemp -d "${TMPDIR:-/tmp}/lcc-gate.XXXXXX")
trap 'kill $(jobs -p) 2>/dev/null || true; rm -rf "$work"' EXIT
git archive HEAD | tar x -C "$work"
export LCC_GATE=1 PYTHONPATH=$work/src PYTHONDONTWRITEBYTECODE=1

check() { (cd "$work" && "$PYTHON" -m pytest -q -rfEs -p no:cacheprovider "$@"); }
part() {
  case $1 in
    tests)
      (cd "$work/tools/page" && npm ci --silent --no-audit --no-fund) || return 1
      check -n 5 --ignore tests/lab --ignore tests/test_crawl.py tests ;;
    crawl) check -n 4 tests/test_crawl.py ;;
    image) "$work/tools/image.sh" "$work" amd64 && "$work/tools/image.sh" "$work" aarch64 && "$work/tools/container.sh" "$work" ;;
    lab)
      local each rc=0
      each=$store/routers-$(of code)
      [ ! -s "$each" ] || echo "$(sort -u "$each" | wc -l) passed before"
      LCC_LAB=1 LCC_LAB_PASSED=$each check -n "$WORKERS" --dist loadgroup --durations=0 --durations-min=5 tests/lab || rc=$?
      # 5: there was nothing left to run.
      [ $rc = 0 ] || { [ $rc = 5 ] && [ -s "$each" ]; } ;;
    *) echo "no such part: $1"; return 2 ;;
  esac
}
run() {
  local start=$SECONDS
  local passed=${at[$1]:?no such part: $1}
  rm -f "$passed"
  if part "$1" >"$passed.log" 2>&1; then
    [ -n "${LCC_PART:-}" ] || touch "$passed"
    echo "$1: passed in $((SECONDS - start)) s$(sed -n 's/^\([0-9]* passed before\)$/, \1 for the same code/p' "$passed.log" | head -1)"
  else
    grep -E "^(FAILED|ERROR|SKIPPED)" "$passed.log" | cut -c1-300 | head -30 || true
    grep -E "^E  " "$passed.log" | head -20 || true
    echo "$1: FAILED after $((SECONDS - start)) s, see $passed.log"
    return 1
  fi
}

# The quick ones side by side, then the routers, which measure time and want
# the machine for themselves.
ok=0 pids=()
for p in "${todo[@]}"; do [ "$p" = lab ] || { run "$p" & pids+=($!); }; done
for i in "${pids[@]}"; do wait "$i" || ok=1; done
if [[ " ${todo[*]} " = *" lab "* ]]; then
  [ $ok = 0 ] || { echo "lab: not started, the others have to pass first"; exit 1; }
  run lab || ok=1
fi
exit $ok
