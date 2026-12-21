#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
HELPER="${SCRIPT_DIR}/xray_ads.py"
[[ -f "${HELPER}" ]] || HELPER="/usr/local/lib/fragment-ads/xray_ads.py"
ADMIN_HELPER="${SCRIPT_DIR}/admin_backend.py"
[[ -f "${ADMIN_HELPER}" ]] || ADMIN_HELPER="/usr/local/lib/fragment-ads/admin_backend.py"
DB="/etc/x-ui/x-ui.db"
FEEDS_FILE="/etc/x-ui/ads-feeds.json"
ASSET_DIR="/opt/xui-egress"
FEED_FILE="${ASSET_DIR}/feed.json"
SERVICE="x-ui"
ARCH="$(uname -m)"
case "${ARCH}" in
    x86_64) XRAY_ARCH="amd64" ;;
    aarch64|arm64) XRAY_ARCH="arm64" ;;
    *) printf 'ERROR: Unsupported CPU architecture: %s\n' "${ARCH}" >&2; exit 1 ;;
esac
XRAY="/usr/local/x-ui/bin/xray-linux-${XRAY_ARCH}"
TMP_DIR=""
BACKUP_DIR=""
BACKUP_DB=""
BACKUP_FEED=""
SERVICE_WAS_ACTIVE=0
SERVICE_STOPPED=0
DB_APPLIED=0
FEED_REPLACED=0
SUCCESS=0

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

BOOTSTRAP_TEMPLATE=0
if [[ "${1:-}" == "--bootstrap-default-template" && "$#" -eq 1 ]]; then
    BOOTSTRAP_TEMPLATE=1
elif [[ "$#" -ne 0 ]]; then
    die "Unsupported option."
fi
TEMPLATE_FALLBACK="/usr/local/lib/fragment-ads/sanaei-v3.4.2-xray-template.json"
TEMPLATE_ARGS=()
INSPECT_ARGS=()
INSERT_ARGS=()
if (( BOOTSTRAP_TEMPLATE == 1 )); then
    [[ -f "${TEMPLATE_FALLBACK}" && ! -L "${TEMPLATE_FALLBACK}" ]] \
        || die "The verified Sanaei default template is missing."
    TEMPLATE_ARGS=(--template-fallback "${TEMPLATE_FALLBACK}")
    INSPECT_ARGS=(
        --allow-missing-template
        --credentials /etc/x-ui/panel-credentials.env
        --template-fallback "${TEMPLATE_FALLBACK}"
    )
fi

restore_feed() {
    local stage
    stage="$(mktemp "${ASSET_DIR}/.feed-restore.XXXXXX")"
    if [[ -s "${BACKUP_FEED}" ]]; then
        install -o root -g root -m 0600 "${BACKUP_FEED}" "${stage}"
        mv -f -- "${stage}" "${FEED_FILE}"
    else
        rm -f -- "${stage}" "${FEED_FILE}"
    fi
}

cleanup() {
    local status=$?
    if (( status != 0 && SUCCESS == 0 )); then
        if (( DB_APPLIED == 1 || FEED_REPLACED == 1 )); then
            systemctl stop "${SERVICE}" >/dev/null 2>&1 || true
            if ! systemctl is-active --quiet "${SERVICE}"; then
                if (( DB_APPLIED == 1 )) && [[ -s "${BACKUP_DB}" ]]; then
                    rm -f -- "${DB}-wal" "${DB}-shm"
                    install -o root -g root -m 0600 "${BACKUP_DB}" "${DB}"
                fi
                if (( FEED_REPLACED == 1 )); then
                    restore_feed
                fi
                if (( SERVICE_WAS_ACTIVE == 1 )); then
                    systemctl start "${SERVICE}" >/dev/null 2>&1 || true
                fi
                printf 'The previous feed and Xray template were restored; inspect systemctl status x-ui.\n' >&2
            else
                printf 'Could not stop x-ui safely; no rollback files were restored.\n' >&2
            fi
        elif (( SERVICE_STOPPED == 1 && SERVICE_WAS_ACTIVE == 1 )); then
            systemctl start "${SERVICE}" >/dev/null 2>&1 || true
        fi
    fi
    [[ -z "${TMP_DIR}" || ! -d "${TMP_DIR}" ]] || rm -rf -- "${TMP_DIR}"
    if [[ -f "${ADMIN_HELPER}" ]]; then
        if (( SUCCESS == 1 && status == 0 )); then
            python3 "${ADMIN_HELPER}" --record-sync success \
                || printf 'Could not record the successful sync in the Sanaei dashboard.\n' >&2
        else
            python3 "${ADMIN_HELPER}" --record-sync failed \
                || printf 'Could not record the failed sync in the Sanaei dashboard.\n' >&2
        fi
    fi
}
trap cleanup EXIT

[[ "${EUID}" -eq 0 ]] || die "Run this utility as root (sudo)."
[[ -x "${HELPER}" && -x "${XRAY}" && ! -L "${XRAY}" && -s "${DB}" && ! -L "${DB}" ]] \
    || die "This is not a complete supported Sanaei installation."
[[ -d /run/systemd/system ]] || die "A running systemd installation is required."
[[ -d "${ASSET_DIR}" && ! -L "${ASSET_DIR}" ]] \
    || die "The managed Xray asset directory is missing or unsafe."
[[ -s "${ASSET_DIR}/ads_geosite.dat" && ! -L "${ASSET_DIR}/ads_geosite.dat" \
    && -s "${ASSET_DIR}/ads_geoip.dat" && ! -L "${ASSET_DIR}/ads_geoip.dat" ]] \
    || die "Verified Chocolate4U geodata is missing; run scripts/update-geodata.sh."
[[ ! -L "${FEED_FILE}" && ( ! -e "${FEED_FILE}" || -f "${FEED_FILE}" ) ]] \
    || die "The saved feed path is not a regular file."
[[ -s "${FEEDS_FILE}" && ! -L "${FEEDS_FILE}" && -f "${FEEDS_FILE}" ]] \
    || die "The saved feed catalog is missing or unsafe."
[[ "$(stat -c '%u' "${DB}")" == 0 && "$(stat -c '%a' "${DB}")" == 600 \
    && "$(stat -c '%h' "${DB}")" == 1 ]] \
    || die "The Sanaei database must be root-owned and mode 0600; rerun install.sh to secure it."
if [[ -f "${FEED_FILE}" ]]; then
    [[ "$(stat -c '%u' "${FEED_FILE}")" == 0 && "$(stat -c '%a' "${FEED_FILE}")" == 600 \
        && "$(stat -c '%h' "${FEED_FILE}")" == 1 ]] \
        || die "The saved feed must be root-owned and mode 0600."
fi
command -v flock >/dev/null || die "flock is required."
exec 9>/run/lock/fragment-ads-feed.lock
flock -n 9 || die "Another feed update is already running."
unit_file="$(systemctl show -p FragmentPath --value "${SERVICE}" 2>/dev/null || true)"
[[ -n "${unit_file}" && -f "${unit_file}" && ! -L "${unit_file}" ]] \
    || die "The Sanaei service unit could not be verified."
inspect_result="$(python3 "${HELPER}" inspect-existing \
    --root /usr/local/x-ui --db "${DB}" --unit "${unit_file}" --xray "${XRAY}" \
    "${INSPECT_ARGS[@]}")"
if [[ "${inspect_result}" == "Resumable partial Fragment Ads installation detected." ]]; then
    INSERT_ARGS=(--insert-if-missing)
fi
TMP_DIR="$(mktemp -d /etc/x-ui/.feed-update.XXXXXX)"
install -d -o root -g root -m 0700 /etc/x-ui/backups
[[ -x "$(command -v systemctl || true)" ]] || die "systemctl is required."
if systemctl is-active --quiet "${SERVICE}"; then
    SERVICE_WAS_ACTIVE=1
fi

python3 "${HELPER}" prepare \
    --db "${DB}" --feeds-file "${FEEDS_FILE}" \
    --output "${TMP_DIR}/candidate.json" \
    --feed-output "${TMP_DIR}/feed.json" \
    "${TEMPLATE_ARGS[@]}"
if ! XRAY_LOCATION_ASSET="${ASSET_DIR}" "${XRAY}" run -test \
    -c "${TMP_DIR}/candidate.json" >"${TMP_DIR}/xray-test.log" 2>&1; then
    die "Xray rejected the candidate configuration; the current feed and database are unchanged."
fi

payload_changed=1
if [[ -s "${FEED_FILE}" ]] && cmp -s -- "${TMP_DIR}/feed.json" "${FEED_FILE}"; then
    payload_changed=0
fi
template_changed="$(python3 "${HELPER}" template-changed \
    --db "${DB}" --candidate "${TMP_DIR}/candidate.json" \
    "${TEMPLATE_ARGS[@]}")"
[[ "${template_changed}" == changed || "${template_changed}" == unchanged ]] \
    || die "Could not compare the candidate Xray template."
if (( payload_changed == 0 )) && [[ "${template_changed}" == unchanged ]]; then
    SUCCESS=1
    printf 'The validated feed and Xray template are unchanged; no restart was needed.\n'
    exit 0
fi

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/etc/x-ui/backups/feed-${stamp}-$$"
install -d -o root -g root -m 0700 "${BACKUP_DIR}"
BACKUP_DB="$(python3 "${HELPER}" backup-db --db "${DB}" \
    --backup-dir "${BACKUP_DIR}" \
    --template-output "${BACKUP_DIR}/xrayTemplateConfig.json" \
    "${TEMPLATE_ARGS[@]}")"
[[ -s "${BACKUP_DB}" && -s "${BACKUP_DIR}/xrayTemplateConfig.json" ]] \
    || die "Could not create the required database and template backup."
BACKUP_FEED="${BACKUP_DIR}/feed.json"
if [[ -f "${FEED_FILE}" ]]; then
    install -o root -g root -m 0600 "${FEED_FILE}" "${BACKUP_FEED}"
fi
install -o root -g root -m 0600 "${FEEDS_FILE}" "${BACKUP_DIR}/ads-feeds.json"

if (( SERVICE_WAS_ACTIVE == 1 )); then
    if ! systemctl stop "${SERVICE}" && systemctl is-active --quiet "${SERVICE}"; then
        die "Could not stop x-ui safely; no settings were changed."
    fi
    systemctl is-active --quiet "${SERVICE}" && die "x-ui did not stop safely; no settings were changed."
    SERVICE_STOPPED=1
fi

if [[ "${template_changed}" == changed ]]; then
    DB_APPLIED=1
    python3 "${HELPER}" apply --db "${DB}" --candidate "${TMP_DIR}/candidate.json" \
        "${TEMPLATE_ARGS[@]}" "${INSERT_ARGS[@]}"
fi
stage_feed="$(mktemp "${ASSET_DIR}/.feed-install.XXXXXX")"
install -o root -g root -m 0600 "${TMP_DIR}/feed.json" "${stage_feed}"
FEED_REPLACED=1
mv -f -- "${stage_feed}" "${FEED_FILE}"

if (( SERVICE_WAS_ACTIVE == 1 )); then
    systemctl start "${SERVICE}" || die "x-ui failed to restart with the updated ads feed."
    SERVICE_STOPPED=0
    systemctl is-active --quiet "${SERVICE}" || die "x-ui is not active after the feed update."
    [[ -s /usr/local/x-ui/bin/config.json ]] \
        || die "Sanaei did not generate a runtime Xray configuration."
    if ! XRAY_LOCATION_ASSET="${ASSET_DIR}" "${XRAY}" run -test \
        -c /usr/local/x-ui/bin/config.json >"${TMP_DIR}/runtime-test.log" 2>&1; then
        die "Xray rejected the generated runtime configuration; the update will be rolled back."
    fi
fi

SUCCESS=1
printf 'Validated ads feed synchronized to Sanaei.\n'
if (( SERVICE_WAS_ACTIVE == 0 )); then
    printf 'x-ui was inactive and remains stopped; the candidate was validated without restarting it.\n'
fi
printf 'Root-only feed, UUIDs, database and backups are stored under /opt/xui-egress and /etc/x-ui.\n'
