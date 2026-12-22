#!/bin/sh
# Is this host idle enough to start a long job? Reads the aggregate "cpu" line of /proc/stat twice, WINDOW seconds apart, and
# compares the idle share of the ticks in between with a threshold. Exit 0: idle enough. Exit 1: busy. Exit 2: bad arguments or
# an unreadable /proc/stat.
#
# Usage: scripts/worker-x86/idle-check.sh [-w WINDOW_SECONDS] [-t MIN_IDLE_PERCENT]     (defaults: 10 seconds, 70 percent)
# Idle counts the idle and iowait ticks. Test hooks: IDLE_CHECK_STAT (the stat file) and IDLE_CHECK_SLEEP (the sleep program).
set -eu

window=10
threshold=70
while [ $# -gt 0 ]; do
    case "$1" in
        -w) [ $# -ge 2 ] || { echo "idle-check: -w needs a value" >&2; exit 2; }; window="$2"; shift 2 ;;
        -t) [ $# -ge 2 ] || { echo "idle-check: -t needs a value" >&2; exit 2; }; threshold="$2"; shift 2 ;;
        *) echo "usage: idle-check.sh [-w WINDOW_SECONDS] [-t MIN_IDLE_PERCENT]" >&2; exit 2 ;;
    esac
done
case "$window" in ''|*[!0-9]*|0) echo "idle-check: the window must be a whole number of seconds above 0" >&2; exit 2 ;; esac
case "$threshold" in ''|*[!0-9]*) echo "idle-check: the threshold must be a whole number of percent" >&2; exit 2 ;; esac
[ "$threshold" -le 100 ] || { echo "idle-check: the threshold must be 0 to 100" >&2; exit 2; }

stat="${IDLE_CHECK_STAT:-/proc/stat}"
[ -r "$stat" ] || { echo "idle-check: cannot read $stat" >&2; exit 2; }

# "idle total" of the aggregate cpu line: user nice system idle iowait irq softirq steal.
sample() {
    awk '$1 == "cpu" { idle = $5 + $6; total = 0; for (i = 2; i <= 9; i++) total += $i; print idle, total; exit }' "$stat"
}

before=$(sample)
[ -n "$before" ] || { echo "idle-check: no aggregate cpu line in $stat" >&2; exit 2; }
"${IDLE_CHECK_SLEEP:-sleep}" "$window"
after=$(sample)
[ -n "$after" ] || { echo "idle-check: no aggregate cpu line in $stat" >&2; exit 2; }

# shellcheck disable=SC2086
set -- $before $after
idle_delta=$(($3 - $1))
total_delta=$(($4 - $2))
if [ "$total_delta" -le 0 ]; then
    echo "idle-check: no cpu time passed in the window, so nothing can be said" >&2
    exit 2
fi
percent=$(awk -v i="$idle_delta" -v t="$total_delta" 'BEGIN { printf "%.1f", 100 * i / t }')
enough=$(awk -v p="$percent" -v m="$threshold" 'BEGIN { print (p >= m) ? 1 : 0 }')
if [ "$enough" -eq 1 ]; then
    echo "idle-check: ${percent}% idle over ${window}s (needs ${threshold}%): OK"
    exit 0
fi
echo "idle-check: ${percent}% idle over ${window}s (needs ${threshold}%): BUSY"
exit 1
