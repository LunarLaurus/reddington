#!/bin/sh
# Contributor-key check of the Reddington x86 worker container. Sourced by entrypoint.sh; also usable on its own for a test.
#
# A project whose server sets require_contributor_keys wants every request signed by a key the server's operator approved. The
# container has no OS keyring, so the key and its server-assigned id live in a key file (REDDINGTON_CONTRIBUTOR_KEY_FILE,
# default $DATA/contributor.key, mode 0600) made once by `reddington-worker connect`. This check asks the worker whether the
# project needs one and whether it is in place, before the loop claims anything.
#
# Variables: DATA, PROJECT_CONFIG, REDDINGTON_SERVER_URL (required); REDDINGTON_PROJECT_ID, REDDINGTON_CONTRIBUTOR_KEY_FILE,
# WORKER_BIN (optional; a test points WORKER_BIN at a stub).

check_contributor_key() {
    REDDINGTON_CONTRIBUTOR_KEY_FILE="${REDDINGTON_CONTRIBUTOR_KEY_FILE:-$DATA/contributor.key}"
    export REDDINGTON_CONTRIBUTOR_KEY_FILE
    status=0
    # No key material is on this command line: the worker reads the key file named by the environment.
    "${WORKER_BIN:-reddington-worker}" preflight \
        --config "$PROJECT_CONFIG" --server "$REDDINGTON_SERVER_URL" ${REDDINGTON_PROJECT_ID:+--project-id "$REDDINGTON_PROJECT_ID"} \
        || status=$?
    CONTRIBUTOR_KEYED=
    case "$status" in
        0) return 0 ;;
        10) CONTRIBUTOR_KEYED=1; return 0 ;; # required and in place: the project key and a contributor name are not needed
        64)
            echo "entrypoint: error: this project requires a contributor key and $REDDINGTON_CONTRIBUTOR_KEY_FILE has none." >&2
            echo "entrypoint: run once, with the data volume mounted: reddington-worker connect --server $REDDINGTON_SERVER_URL --project <registered project id> --label <name>" >&2
            echo "entrypoint: then ask the server's operator to run: reddington-server approve <the code it printed>" >&2
            exit 64
            ;;
        *)
            echo "entrypoint: warning: could not check whether the project requires a contributor key (status $status); going on" >&2
            return 0
            ;;
    esac
}

# require_worker_credentials asks for what the loop signs with. A keyed start (CONTRIBUTOR_KEYED=1) needs neither the project's
# submission key nor a contributor name, and the project key is removed from the environment so nothing downstream can use it.
# Any other start needs both, as before: the key may come from REDDINGTON_SUBMISSION_KEY_FILE (a Docker secret), and is read
# into the environment only here.
require_worker_credentials() {
    if [ -n "${CONTRIBUTOR_KEYED:-}" ]; then
        unset REDDINGTON_SUBMISSION_KEY REDDINGTON_SUBMISSION_KEY_FILE
        return 0
    fi
    if [ -z "${REDDINGTON_SUBMISSION_KEY:-}" ] && [ -n "${REDDINGTON_SUBMISSION_KEY_FILE:-}" ]; then
        [ -r "$REDDINGTON_SUBMISSION_KEY_FILE" ] || { echo "entrypoint: error: REDDINGTON_SUBMISSION_KEY_FILE is not a readable file" >&2; exit 64; }
        REDDINGTON_SUBMISSION_KEY=$(cat "$REDDINGTON_SUBMISSION_KEY_FILE")
        export REDDINGTON_SUBMISSION_KEY
    fi
    missing=""
    for name in REDDINGTON_CONTRIBUTOR_ID REDDINGTON_SUBMISSION_KEY; do
        eval "value=\${$name:-}"
        [ -n "$value" ] || missing="$missing $name"
    done
    if [ -n "$missing" ]; then
        echo "entrypoint: error: required variable(s) not set:$missing (see docs/DEPLOYMENT-X86.md)" >&2
        exit 64
    fi
}
