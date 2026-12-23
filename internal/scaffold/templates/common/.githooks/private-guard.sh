#!/bin/sh
# Runs the maintainer's private-text guard when it is installed, with the arguments given to this script.
# The guard checks text against a private list that is kept outside the repository, and it never prints the text it matched.
# A contributor who does not have it is not blocked: the script exits 0 when the guard is absent.
# Set PRIVATE_GUARD to the guard's path to use another copy.
guard="${PRIVATE_GUARD:-$HOME/.claude/hooks/private-guard.py}"
[ -f "$guard" ] || exit 0
exec python3 -I "$guard" "$@"
