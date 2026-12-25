#!/bin/sh
# Managed by LibreControlCenter.
# credentials.sh         put the list to use
# credentials.sh take    a new list from the controller, on stdin
# credentials.sh watch   once a minute, for the ones that run out
LIST=/etc/lcc/credentials
umask 077
[ -f "$LIST" ] || : > "$LIST"
use() { flock /var/run/lcc-credentials.lock ucode /etc/lcc/credentials.uc; [ ! -f /etc/lcc/moves.uc ] || ucode /etc/lcc/moves.uc; }
case "$1" in
take)  cat > "$LIST.new" && mv "$LIST.new" "$LIST" || { rm -f "$LIST.new"; exit 1; }      # no space left: the old list stays
       use && echo done ;;
watch) while sleep 60; do use; done ;;
*)     use ;;
esac
