#!/bin/sh
# Linux acceptance with a temporary database and an inert journal marker.
# --system-service installs a boot unit on a disposable host with no existing
# Omamori system service, then uninstalls that unit when the check finishes.
set -eu
binary=${1:?give the path to the built omamori binary}
mode=${2:-foreground}
case "$mode" in
	foreground|--system-service) ;;
	*) echo "unknown smoke mode: $mode" >&2; exit 2 ;;
esac
umask 077
work=$(mktemp -d)
collector_pid=''
installed_system=false
cleanup() {
	if [ "$installed_system" = true ]; then
		sudo -n "$binary" siem uninstall --scope system 2>/dev/null || :
	fi
	if [ -n "$collector_pid" ]; then
		kill "$collector_pid" 2>/dev/null || :
		wait "$collector_pid" 2>/dev/null || :
	fi
	rm -rf "$work"
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

export OMAMORI_DB_DRIVER=sqlite OMAMORI_DB_DSN="$work/events.sqlite"
mkdir -m 0700 "$OMAMORI_DB_DSN.ai-watch"
printf '%s\n' '{"enabled":false,"provider":"ollama","model":"auto","minimum_level":"medium","max_per_hour":12,"max_output_tokens":384,"desktop":false,"revision":1}' >"$OMAMORI_DB_DSN.ai-watch/settings.json"
marker="omamori-journal-ci-$(cat /proc/sys/kernel/random/uuid)"
"$binary" siem discover
if [ "$mode" = --system-service ]; then
	test "$(systemctl show omamori-siem.service --property=LoadState --value)" = not-found
	test ! -e /opt/omamori-siem/bin/omamori
	installed_system=true
	# Set the restrictive mask after sudo as well. The service runs as the
	# invoking account, which still needs search access to the managed binary.
	sudo -n sh -c 'umask 077; exec "$@"' sh "$binary" siem install --scope system --db "$OMAMORI_DB_DSN"
	systemctl is-enabled --quiet omamori-siem.service
else
	"$binary" siem collect >"$work/collector.log" 2>&1 &
	collector_pid=$!
fi
# A root-emitted message belongs to the system journal even with SplitMode=uid.
# The credential-shaped string is the published AWS example from the sanitizer tests.
sudo -n /usr/bin/logger --tag omamori-ci -- "$marker AKIAIOSFODNN7EXAMPLE"
attempt=0
while [ "$attempt" -lt 60 ]; do
	attempt=$((attempt+1))
	if [ "$installed_system" = true ]; then
		systemctl is-active --quiet omamori-siem.service || {
			systemctl status --no-pager omamori-siem.service >&2
			exit 1
		}
	elif ! kill -0 "$collector_pid" 2>/dev/null; then
		cat "$work/collector.log" >&2
		exit 1
	fi
	if [ -f "$OMAMORI_DB_DSN" ] && "$binary" store search --source journal --text "$marker" >"$work/matches.json"; then
		if python3 - "$work/matches.json" "$marker" <<'PY'
import json, sys
rows = json.load(open(sys.argv[1], encoding="utf-8")) or []
for row in rows:
    message = row["fields"].get("message", "")
    if message.startswith(sys.argv[2] + " ") and "[SECRET:" in message and "AKIAIOSFODNN7EXAMPLE" not in message:
        sys.exit(0 if row["source"] == "journal" and row["time"] and row["ref"].startswith("journal:") else 1)
sys.exit(1)
PY
		then
			"$binary" siem events >"$work/events.txt"
			grep -q '^# Native host events' "$work/events.txt"
			echo 'Verified a real journald observation with a native timestamp, source reference and sanitized message.'
			exit 0
		fi
	fi
	sleep 1
done
if [ "$installed_system" = true ]; then
	systemctl status --no-pager omamori-siem.service >&2
else
	cat "$work/collector.log" >&2
fi
echo 'Native system-journal marker did not reach the temporary evidence store.' >&2
exit 1
