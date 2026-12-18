#!/usr/bin/env bash
set -Eeuo pipefail

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
UNITS_DIR="${SCRIPT_DIR}/../systemd"
[[ -f "${UNITS_DIR}/fragment-ads-feed-update.service" ]] \
    || UNITS_DIR="/usr/local/lib/fragment-ads/systemd"
[[ "${EUID}" -eq 0 ]] || { printf 'Run this utility as root (sudo).\n' >&2; exit 1; }
[[ -x /usr/local/sbin/fragment-ads-update-feed ]] \
    || { printf 'Run install.sh before enabling the optional timer.\n' >&2; exit 1; }
[[ -f "${UNITS_DIR}/fragment-ads-feed-update.service" && -f "${UNITS_DIR}/fragment-ads-feed-update.timer" ]] \
    || { printf 'Timer unit files are missing.\n' >&2; exit 1; }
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
if ! systemctl enable --now fragment-ads-feed-update.timer; then
    printf 'ERROR: could not enable and start the feed timer.\n' >&2
    exit 1
fi
if ! systemctl is-active --quiet fragment-ads-feed-update.timer; then
    printf 'ERROR: feed timer is not active after enable --now.\n' >&2
    exit 1
fi
printf 'Feed timer is active (systemd cron-equivalent; every five minutes).\n'
printf 'systemd fetches the saved source URL and validates the feed.\n'
printf 'A valid changed feed replaces the managed ads outbounds shown in Sanaei /panel/outbound. An unchanged feed alone does not trigger a config update or restart; separate Xray-template changes may still apply.\n'
printf 'Disable with: systemctl disable --now fragment-ads-feed-update.timer\n'
