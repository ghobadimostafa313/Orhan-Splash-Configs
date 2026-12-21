#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
HELPER="${SCRIPT_DIR}/xray_ads.py"
[[ -f "${HELPER}" ]] || HELPER="/usr/local/lib/fragment-ads/xray_ads.py"
ASSET_DIR="/opt/xui-egress"
SERVICE="x-ui"
case "$(uname -m)" in
    x86_64) XRAY_ARCH="amd64" ;;
    aarch64|arm64) XRAY_ARCH="arm64" ;;
    *) printf 'ERROR: Unsupported CPU architecture: %s\n' "$(uname -m)" >&2; exit 1 ;;
esac
XRAY="/usr/local/x-ui/bin/xray-linux-${XRAY_ARCH}"
TMP_DIR=""
BACKUP_DIR=""
SERVICE_WAS_ACTIVE=0
UPDATED=0
STOPPED=0
SUCCESS=0

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
    local status=$?
    if (( status != 0 && SUCCESS == 0 && UPDATED == 1 )); then
        systemctl stop "${SERVICE}" >/dev/null 2>&1 || true
        if ! systemctl is-active --quiet "${SERVICE}"; then
            for name in ads_geosite.dat ads_geoip.dat; do
                if [[ -s "${BACKUP_DIR}/${name}" ]]; then
                    restore_stage="$(mktemp "${ASSET_DIR}/.${name}.restore.XXXXXX")"
                    install -o root -g root -m 0644 "${BACKUP_DIR}/${name}" "${restore_stage}"
                    mv -f -- "${restore_stage}" "${ASSET_DIR}/${name}"
                fi
            done
            if (( SERVICE_WAS_ACTIVE == 1 )); then
                systemctl start "${SERVICE}" >/dev/null 2>&1 || true
            fi
            printf 'Previous geodata was restored; inspect systemctl status x-ui.\n' >&2
        else
            printf 'Could not stop x-ui safely; previous geodata was not restored.\n' >&2
        fi
    elif (( status != 0 && STOPPED == 1 && SERVICE_WAS_ACTIVE == 1 )); then
        systemctl start "${SERVICE}" >/dev/null 2>&1 || true
    fi
    [[ -z "${TMP_DIR}" || ! -d "${TMP_DIR}" ]] || rm -rf -- "${TMP_DIR}"
}
trap cleanup EXIT

[[ "${EUID}" -eq 0 ]] || die "Run this utility as root (sudo)."
[[ -x "${HELPER}" && -x "${XRAY}" && ! -L "${XRAY}" \
    && -s /usr/local/x-ui/bin/config.json && ! -L /usr/local/x-ui/bin/config.json ]] \
    || die "This is not a complete supported Sanaei installation."
[[ -d /run/systemd/system && -d "${ASSET_DIR}" && ! -L "${ASSET_DIR}" ]] \
    || die "A running systemd installation and managed asset directory are required."
for name in ads_geosite.dat ads_geoip.dat; do
    [[ -s "${ASSET_DIR}/${name}" && ! -L "${ASSET_DIR}/${name}" ]] \
        || die "Current verified geodata is missing or unsafe."
done
for name in geoip.dat geosite.dat; do
    [[ -s "${ASSET_DIR}/${name}" && ! -L "${ASSET_DIR}/${name}" ]] \
        || die "Sanaei base geodata is missing or unsafe."
done
command -v flock >/dev/null || die "flock is required."
exec 9>/run/lock/fragment-ads-geodata.lock
flock -n 9 || die "Another geodata update is already running."
unit_file="$(systemctl show -p FragmentPath --value "${SERVICE}" 2>/dev/null || true)"
[[ -n "${unit_file}" && -f "${unit_file}" && ! -L "${unit_file}" ]] \
    || die "The Sanaei service unit could not be verified."
python3 "${HELPER}" inspect-existing \
    --root /usr/local/x-ui --db /etc/x-ui/x-ui.db --unit "${unit_file}" --xray "${XRAY}"
TMP_DIR="$(mktemp -d "${ASSET_DIR}/.geodata-stage.XXXXXX")"
install -d -o root -g root -m 0700 /etc/x-ui/backups
stamp="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/etc/x-ui/backups/geodata-${stamp}-$$"
install -d -o root -g root -m 0700 "${BACKUP_DIR}"
cp -p -- "${ASSET_DIR}/geoip.dat" "${TMP_DIR}/geoip.dat"
cp -p -- "${ASSET_DIR}/geosite.dat" "${TMP_DIR}/geosite.dat"
python3 "${HELPER}" refresh-geodata --output-dir "${TMP_DIR}"
if ! XRAY_LOCATION_ASSET="${TMP_DIR}" "${XRAY}" run -test \
    -c /usr/local/x-ui/bin/config.json >"${TMP_DIR}/xray-test.log" 2>&1; then
    die "Xray rejected the verified geodata; current files were not changed."
fi
for name in ads_geosite.dat ads_geoip.dat; do
    install -o root -g root -m 0600 "${ASSET_DIR}/${name}" "${BACKUP_DIR}/${name}"
done
if systemctl is-active --quiet "${SERVICE}"; then
    SERVICE_WAS_ACTIVE=1
    if ! systemctl stop "${SERVICE}" && systemctl is-active --quiet "${SERVICE}"; then
        die "Could not stop x-ui for the geodata update."
    fi
    systemctl is-active --quiet "${SERVICE}" && die "x-ui did not stop safely; no geodata was changed."
    STOPPED=1
fi

UPDATED=1
for name in ads_geosite.dat ads_geoip.dat; do
    stage="$(mktemp "${ASSET_DIR}/.${name}.install.XXXXXX")"
    install -o root -g root -m 0644 "${TMP_DIR}/${name}" "${stage}"
    mv -f -- "${stage}" "${ASSET_DIR}/${name}"
done
UPDATED=1
if (( SERVICE_WAS_ACTIVE == 1 )); then
    systemctl start "${SERVICE}" || die "x-ui failed to restart with the updated geodata."
    STOPPED=0
    systemctl is-active --quiet "${SERVICE}" || die "x-ui is not active after the geodata update."
    if ! XRAY_LOCATION_ASSET="${ASSET_DIR}" "${XRAY}" run -test \
        -c /usr/local/x-ui/bin/config.json >"${TMP_DIR}/runtime-test.log" 2>&1; then
        die "Xray rejected the runtime configuration after the geodata update."
    fi
fi
SUCCESS=1
printf 'Verified Chocolate4U geodata updated manually; previous files are backed up in %s.\n' "${BACKUP_DIR}"
