#!/bin/sh
# Installs the Ansible collection that requirements.yml names: from Galaxy, or from
# GitHub if Galaxy does not answer. Either has to be the very file that was tested.
#
#   tools/collection.sh [requirements.yml] [folder]
#
# ANSIBLE_GALAXY names the program, if it is not on the path.
set -eu
list=${1:-$(dirname "$0")/../requirements.yml}
galaxy=${ANSIBLE_GALAXY:-ansible-galaxy}
pin() { sed -n "s/.*$1//p" "$list" | tr -d '"'; }
version=$(pin 'version: ')
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
fetch() {
	n=0
	until wget -q -T 20 -O "$work/$1" "$2"; do
		n=$((n + 1))
		[ $n -lt "$4" ] || return 1
		sleep 5
	done
	echo "$3  $work/$1" | sha256sum -c - >/dev/null || { echo "$2 is not the file that was tested" >&2; exit 1; }
}
from=$work/community-openwrt-$version.tar.gz
if ! fetch "${from##*/}" "https://galaxy.ansible.com/api/v3/plugin/ansible/content/published/collections/artifacts/${from##*/}" "$(pin '# sha256 ')" 3; then
	echo "Galaxy does not answer, taking it from GitHub"
	fetch source.tar.gz "https://github.com/ansible-collections/community.openwrt/archive/$(pin '# commit ').tar.gz" "$(pin '# archive ')" 4
	mkdir "$work/source"
	tar xzf "$work/source.tar.gz" -C "$work/source" --strip-components=1
	"$galaxy" collection build --output-path "$work/built" "$work/source" >/dev/null
	from=$work/built/${from##*/}
fi
"$galaxy" collection install --force ${2:+-p "$2"} "$from"
