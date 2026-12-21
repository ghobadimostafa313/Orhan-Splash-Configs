#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
UNITS_DIR="${SCRIPT_DIR}/../systemd"
TIMER_UNIT="fragment-ads-feed-update.timer"
DEFAULT_INTERVAL="5min"
FEEDS_FILE="/etc/x-ui/ads-feeds.json"
FEED_HELPER="${SCRIPT_DIR}/xray_ads.py"
[[ -f "${UNITS_DIR}/fragment-ads-feed-update.service" ]] \
    || UNITS_DIR="/usr/local/lib/fragment-ads/systemd"
[[ -f "${FEED_HELPER}" ]] || FEED_HELPER="/usr/local/lib/fragment-ads/xray_ads.py"
TIMER_SETUP_STARTED=0

cleanup() {
    local status=$?
    if (( status != 0 && TIMER_SETUP_STARTED == 1 )); then
        systemctl disable --now "${TIMER_UNIT}" >/dev/null 2>&1 \
            || printf 'ERROR: could not disable the feed timer after setup failed.\n' >&2
    fi
}
trap cleanup EXIT

[[ "${EUID}" -eq 0 ]] || { printf 'Run this utility as root (sudo).\n' >&2; exit 1; }
[[ -x /usr/local/sbin/fragment-ads-update-feed ]] \
    || { printf 'Run install.sh before enabling the optional timer.\n' >&2; exit 1; }
[[ -f "${FEED_HELPER}" ]] \
    || { printf 'ERROR: the feed catalog helper is missing.\n' >&2; exit 1; }
[[ -f "${UNITS_DIR}/fragment-ads-feed-update.service" && -f "${UNITS_DIR}/fragment-ads-feed-update.timer" ]] \
    || { printf 'Timer unit files are missing.\n' >&2; exit 1; }
if ! feed_count="$(python3 "${FEED_HELPER}" feed-count --catalog "${FEEDS_FILE}")"; then
    systemctl disable --now "${TIMER_UNIT}" >/dev/null 2>&1 || true
    printf 'ERROR: the protected feed catalog could not be validated; the timer was disabled.\n' >&2
    exit 1
fi
if [[ ! "${feed_count}" =~ ^[1-9][0-9]*$ ]]; then
    systemctl disable --now "${TIMER_UNIT}" >/dev/null 2>&1 \
        || { printf 'ERROR: no feeds are configured and the existing timer could not be disabled.\n' >&2; exit 1; }
    printf 'ERROR: add and validate at least one feed before enabling scheduled updates.\n' >&2
    exit 1
fi
if ! command -v systemd-analyze >/dev/null; then
    printf 'ERROR: systemd-analyze is required to validate the feed timer schedule.\n' >&2
    exit 1
fi
if ! systemd-analyze timespan "${DEFAULT_INTERVAL}" >/dev/null 2>&1; then
    printf 'ERROR: systemd rejected the five-minute feed timer interval.\n' >&2
    exit 1
fi
if systemctl is-active --quiet "${TIMER_UNIT}"; then
    if ! systemctl stop "${TIMER_UNIT}"; then
        printf 'ERROR: could not stop the old feed timer before applying its schedule.\n' >&2
        exit 1
    fi
fi
install -o root -g root -m 0644 \
    "${UNITS_DIR}/fragment-ads-feed-update.service" \
    /etc/systemd/system/fragment-ads-feed-update.service
install -o root -g root -m 0644 \
    "${UNITS_DIR}/fragment-ads-feed-update.timer" \
    /etc/systemd/system/fragment-ads-feed-update.timer
if ! systemctl daemon-reload; then
    printf 'ERROR: systemd daemon-reload failed; the feed timer was not enabled.\n' >&2
    exit 1
fi
TIMER_SETUP_STARTED=1
if ! systemctl enable --now "${TIMER_UNIT}"; then
    printf 'ERROR: could not enable and start the feed timer.\n' >&2
    exit 1
fi
if ! systemctl is-active --quiet "${TIMER_UNIT}"; then
    printf 'ERROR: feed timer is not active after enable --now.\n' >&2
    exit 1
fi
timer_listing=""
next_trigger=""
for attempt in {1..10}; do
    timer_listing="$(systemctl list-timers --all --no-legend --no-pager "${TIMER_UNIT}")" \
        || { printf 'ERROR: could not read the feed timer next trigger.\n' >&2; exit 1; }
    if next_trigger="$(awk -v unit="${TIMER_UNIT}" '
        {
            for (field = 1; field <= NF; field++) {
                if ($field == unit && $1 != "-") {
                    print
                    found = 1
                    exit
                }
            }
        }
        END { if (!found) exit 1 }
    ' <<<"${timer_listing}")"; then
        break
    fi
    if (( attempt < 10 )); then sleep 0.5; fi
done
if [[ -z "${next_trigger}" ]]; then
    printf 'ERROR: feed timer is active but has no scheduled next trigger.\n' >&2
    printf '%s\n' "${timer_listing}" >&2
    exit 1
fi
printf 'Feed timer is active (every five minutes); next trigger: %s\n' "${next_trigger}"
printf 'systemd fetches and validates every configured feed from the protected catalog.\n'
printf 'A valid changed feed replaces the managed ads outbounds shown in Sanaei /panel/outbound. An unchanged feed alone does not trigger a config update or restart; separate Xray-template changes may still apply.\n'
printf 'Disable with: systemctl disable --now fragment-ads-feed-update.timer\n'
