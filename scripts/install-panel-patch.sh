#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
BUILT_BINARY="${ROOT_DIR}/build/patched-x-ui"
PANEL_BINARY="/usr/local/x-ui/x-ui"
SERVICE="x-ui"
BACKUP_DIR="/etc/x-ui/backups"
TEMP_BINARY=""
WAS_ACTIVE=0

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
    [[ -z "${TEMP_BINARY}" || ! -e "${TEMP_BINARY}" ]] || rm -f -- "${TEMP_BINARY}"
}
trap cleanup EXIT

[[ "${EUID}" -eq 0 ]] || die "Run the panel patch installer as root."
[[ "$(uname -s)" == Linux ]] || die "This installer supports Linux Sanaei hosts only."
command -v flock >/dev/null || die "flock is required."
exec 9>/run/lock/fragment-ads-panel-patch.lock
flock -n 9 || die "Another Sanaei panel patch operation is already running."
[[ -f "${BUILT_BINARY}" && ! -L "${BUILT_BINARY}" ]] \
    || die "Build the pinned panel first with scripts/build-panel.sh."
[[ -f "${PANEL_BINARY}" && ! -L "${PANEL_BINARY}" ]] \
    || die "The Sanaei panel binary is missing or unsafe."
[[ "$(stat -c '%u' "${PANEL_BINARY}")" == 0 ]] \
    || die "The Sanaei panel binary must be root-owned."
[[ -f /etc/systemd/system/x-ui.service || -f /usr/lib/systemd/system/x-ui.service \
    || -f /lib/systemd/system/x-ui.service ]] \
    || die "The Sanaei systemd service unit could not be verified."

current_version="$("${PANEL_BINARY}" -v 2>/dev/null)" \
    || die "Could not read the installed Sanaei version."
[[ "${current_version}" == "3.4.2" ]] \
    || die "This patch only supports Sanaei 3.4.2; the installed version was not changed."
[[ "$("${BUILT_BINARY}" -v 2>/dev/null)" == "3.4.2" ]] \
    || die "The built panel is not the pinned Sanaei 3.4.2 binary."

install -d -o root -g root -m 0700 "${BACKUP_DIR}"
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP="${BACKUP_DIR}/x-ui-before-feeds-${stamp}-$$.bin"
install -o root -g root -m 0600 "${PANEL_BINARY}" "${BACKUP}"

if systemctl is-active --quiet "${SERVICE}"; then
    WAS_ACTIVE=1
    if ! systemctl stop "${SERVICE}" && systemctl is-active --quiet "${SERVICE}"; then
        die "Could not stop Sanaei safely; the installed binary was not changed."
    fi
    systemctl is-active --quiet "${SERVICE}" \
        && die "Sanaei remained active; the installed binary was not changed."
fi

TEMP_BINARY="${PANEL_BINARY}.new.$$"
install -o root -g root -m 0755 "${BUILT_BINARY}" "${TEMP_BINARY}"
mv -f -- "${TEMP_BINARY}" "${PANEL_BINARY}"
TEMP_BINARY=""

restore_previous() {
    if systemctl is-active --quiet "${SERVICE}"; then
        systemctl stop "${SERVICE}" || return 1
        systemctl is-active --quiet "${SERVICE}" && return 1
    fi
    TEMP_BINARY="${PANEL_BINARY}.restore.$$"
    install -o root -g root -m 0755 "${BACKUP}" "${TEMP_BINARY}" || return 1
    mv -f -- "${TEMP_BINARY}" "${PANEL_BINARY}" || return 1
    TEMP_BINARY=""
    if (( WAS_ACTIVE == 1 )); then
        systemctl start "${SERVICE}" || return 1
        for _ in {1..30}; do
            systemctl is-active --quiet "${SERVICE}" && return 0
            sleep 1
        done
        return 1
    fi
    return 0
}

if (( WAS_ACTIVE == 1 )); then
    if ! systemctl start "${SERVICE}"; then
        restore_previous \
            || die "The patched panel failed and automatic rollback was incomplete; inspect the saved binary at ${BACKUP}."
        die "The patched panel failed to start; the previous Sanaei binary was restored."
    fi
    active=0
    for _ in {1..30}; do
        if systemctl is-active --quiet "${SERVICE}"; then active=1; break; fi
        sleep 1
    done
    if (( active == 0 )); then
        restore_previous \
            || die "The patched panel did not become active and automatic rollback was incomplete; inspect ${BACKUP}."
        die "The patched panel did not become active; the previous Sanaei binary was restored."
    fi
fi

printf 'Sanaei 3.4.2 Feeds integration installed.\n'
printf 'Previous binary backup: %s\n' "${BACKUP}"
