#!/bin/sh
# The loop of entrypoint.sh. Sourced by it, and by test-loop.sh.
#
# run_loop calls run_once (defined by the caller) again and again. With sleep_seconds at 0 it runs one cycle and exits with its
# status. With a sleep it waits and goes on, except after a status of 64: that is a wrong setting or a pinned file that is
# missing or changed (the same status the start-up checks use), and waiting would only repeat it, so the container stops.
# sleep_seconds is set by the caller.
# shellcheck disable=SC2154
run_loop() {
    while :; do
        status=0
        run_once || status=$?
        echo "entrypoint: worker exited with status $status"
        [ "$sleep_seconds" -gt 0 ] || exit "$status"
        if [ "$status" -eq 64 ]; then
            echo "entrypoint: status 64 is a setting or a pin that is wrong; stopping instead of repeating it" >&2
            exit 64
        fi
        sleep "$sleep_seconds" &
        wait $! || true
    done
}
