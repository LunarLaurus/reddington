#!/bin/sh
# The open-function loop of the Reddington x86 worker. Sourced by entrypoint.sh; also usable on its own for a test.
#
# One cycle: ask the coordinator whether the project has open work (GET /bands), then walk the project's pinned open list
# (.reddington/open.toml in the checkout), starting where the last cycle stopped, and for each function the coordinator still
# offers (GET /packet answers 200; a function the trusted verifier confirmed answers 404) run reddington-worker once: it claims
# a lease for that function, generates candidates, scores them with the pinned gate command and submits the signed rows.
#
# Variables (the first six are required; REDDINGTON_CONTRIBUTOR_ID and the submission key are not needed when the project requires
# contributor keys: the server assigns the id and the contributor key signs):
#   REDDINGTON_SERVER_URL, REDDINGTON_PROJECT_ID (the id the coordinator registered the project under), REDDINGTON_CONTRIBUTOR_ID,
#   TREE (the checkout), DATA (the volume: compiler, target), REDDINGTON_SUBMISSION_KEY (read by the worker from the environment)
# Optional:
#   REDDINGTON_GENERATOR       flags (the default) or seeds; "author" needs an agent and is not used here.
#                              permute and the solve kinds are for ROM projects: a func-bytes project refuses them
#   REDDINGTON_FUNCTION_BATCH  most functions to work on per cycle (default 20)
#   WORKER_BIN, CURL_BIN       the programs to run (default reddington-worker and curl); a test points them at stubs

open_list_names() {
    # The names of the entries of a function list: lines of the form  name = "ww_0042932b"
    sed -n 's/^name = "\([A-Za-z0-9._-]*\)"[[:space:]]*$/\1/p' "$1"
}

open_list_source() {
    # The source path the list gives the entry named $2, or nothing.
    awk -v want="$2" '
        /^\[\[function\]\]/ { hit = 0; next }
        $0 == "name = \"" want "\"" { hit = 1; next }
        hit && /^source = "/ { s = $0; sub(/^source = "/, "", s); sub(/"[ 	]*$/, "", s); print s; exit }
    ' "$1"
}

open_source_present() {
    # True when the function's source is a plain relative path inside the checkout and, for the flags generator, a regular
    # file there: flags edits the file's header, so a function with no source cannot be worked on by it, and a claim on it
    # would leave it claimed with nothing tried. The seeds generator writes the whole file, so the file need not exist yet.
    src=$(open_list_source "$list" "$1")
    case "$src" in
        ''|/*|*..*|*\*) return 1 ;;
    esac
    [ "$generator" = seeds ] || [ -f "$TREE/$src" ]
}

open_has_work() {
    "${CURL_BIN:-curl}" -fsS -o /dev/null "$REDDINGTON_SERVER_URL/bands?project=$REDDINGTON_PROJECT_ID"
}

open_function_offered() {
    "${CURL_BIN:-curl}" -fsS -o /dev/null "$REDDINGTON_SERVER_URL/packet?project=$REDDINGTON_PROJECT_ID&function=$1"
}

run_open_cycle() {
    list="$TREE/.reddington/open.toml"
    [ -f "$list" ] || { echo "open-loop: $list does not exist" >&2; return 2; }
    batch="${REDDINGTON_FUNCTION_BATCH:-20}"
    case "$batch" in ''|*[!0-9]*|0) echo "open-loop: REDDINGTON_FUNCTION_BATCH must be a positive whole number" >&2; return 2 ;; esac
    generator="${REDDINGTON_GENERATOR:-flags}"
    case "$generator" in
        flags|seeds) ;;
        author) echo "open-loop: the author generator needs an agent; use flags or seeds" >&2; return 2 ;;
        *) echo "open-loop: the generator $generator is not usable for a func-bytes project (use flags or seeds)" >&2; return 2 ;;
    esac

    if ! open_has_work; then
        echo "open-loop: the coordinator offers no open work for $REDDINGTON_PROJECT_ID (or is unreachable)"
        return 0
    fi

    # A config that names a symbol map (work.symbols) is worked with it: the file comes from the checkout, whose pin the
    # entrypoint has already checked, and the worker passes the config's pin to the gate. Named but missing is a stop.
    config_file="${PROJECT_CONFIG:-$TREE/.reddington/config.toml}"
    symbols_name=""
    if [ -f "$config_file" ]; then
        symbols_name=$(sed -n 's/^symbols[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' "$config_file" | head -n 1)
    fi
    symbols_file=""
    if [ -n "$symbols_name" ]; then
        symbols_file="$TREE/.reddington/$symbols_name"
        [ -f "$symbols_file" ] || { echo "open-loop: error: the config names the symbol map .reddington/$symbols_name but the project tree has no such file" >&2; return 64; }
    fi

    names=$(open_list_names "$list")
    total=$(printf '%s\n' "$names" | grep -c . || true)
    [ "$total" -gt 0 ] || { echo "open-loop: $list names no function" >&2; return 2; }

    cursor_file="$DATA/open-cursor"
    cursor=0
    if [ -f "$cursor_file" ]; then
        cursor=$(cat "$cursor_file" 2>/dev/null || echo 0)
        case "$cursor" in ''|*[!0-9]*) cursor=0 ;; esac
    fi
    cursor=$((cursor % total))

    worked=0
    seen=0
    index=0
    # Walk the whole list once, beginning at the cursor, and stop after a batch of offered functions.
    while [ "$seen" -lt "$total" ] && [ "$worked" -lt "$batch" ]; do
        position=$(( (cursor + seen) % total + 1 ))
        name=$(printf '%s\n' "$names" | sed -n "${position}p")
        seen=$((seen + 1))
        index=$position
        [ -n "$name" ] || continue
        open_source_present "$name" || { echo "open-loop: skipping $name: its source file is not in the checkout (or its path leaves it)" >&2; continue; }
        open_function_offered "$name" || continue
        worked=$((worked + 1))
        echo "open-loop: working on $name ($worked of at most $batch)"
        # The submission key stays in the environment, never on the command line.
        "${WORKER_BIN:-reddington-worker}" \
            --config "${PROJECT_CONFIG:-$TREE/.reddington/config.toml}" --tree "$TREE" \
            --server "$REDDINGTON_SERVER_URL" --project-id "$REDDINGTON_PROJECT_ID" ${REDDINGTON_CONTRIBUTOR_ID:+--contributor "$REDDINGTON_CONTRIBUTOR_ID"} \
            --function "$name" --target "$DATA/target" --toolchain-dir "${COMPILER_DIR:-$DATA/compiler}" \
            --functions "$list" ${symbols_file:+--symbols "$symbols_file"} --open --generator "$generator" \
            || echo "open-loop: the worker failed for $name (status $?)" >&2
    done
    echo "$((index % total))" > "$cursor_file"
    echo "open-loop: cycle done: $worked function(s) worked, next start at $((index % total))"
}
