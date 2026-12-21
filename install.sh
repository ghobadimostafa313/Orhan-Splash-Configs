#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
HELPER="${SCRIPT_DIR}/scripts/xray_ads.py"
ADMIN_HELPER="${SCRIPT_DIR}/scripts/admin_backend.py"
SERVICE="x-ui"
SANAEI_RELEASE="v3.4.2"
DB="/etc/x-ui/x-ui.db"
ASSET_DIR="/opt/xui-egress"
DEFAULT_TEMPLATE="${SCRIPT_DIR}/assets/sanaei-v3.4.2-xray-template.json"
DROPIN="/etc/systemd/system/x-ui.service.d/20-egress-assets.conf"
TMP_DIR=""
STAGE_DIR=""
EXISTING=0
RESUME_PARTIAL=0
SERVICE_WAS_ACTIVE=0
GEO_UPDATED=0
SERVICE_STOPPED=0
DROPIN_CREATED=0
GEO_BACKUP_DIR=""
TIMER_SETUP_ATTEMPTED=0

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

ensure_private_db() {
    [[ -f "${DB}" && ! -L "${DB}" ]] || die "The Sanaei database is missing or unsafe."
    local owner mode backup_dir backup_path backup_db_path
    local -a template_args=()
    if (( RESUME_PARTIAL == 1 || EXISTING == 0 )); then
        template_args=(--template-fallback "${DEFAULT_TEMPLATE}")
    fi
    owner="$(stat -c '%u' "${DB}")"
    mode="$(stat -c '%a' "${DB}")"
    if [[ "${owner}" != 0 || "${mode}" != 600 ]]; then
        backup_dir="/etc/x-ui/backups"
        install -d -o root -g root -m 0700 "${backup_dir}"
        backup_path="${backup_dir}/x-ui-permissions-$(date -u +%Y%m%dT%H%M%SZ)-$$.json"
        backup_db_path="$(python3 "${HELPER}" backup-db --db "${DB}" \
            --backup-dir "${backup_dir}" --template-output "${backup_path}" \
            "${template_args[@]}")"
        [[ -s "${backup_db_path}" && -s "${backup_path}" ]] \
            || die "Could not back up the Sanaei database before securing its permissions."
        chown root:root "${DB}"
        chmod 0600 "${DB}"
    fi
}

cleanup() {
    local status=$?
    if (( status != 0 && TIMER_SETUP_ATTEMPTED == 1 )); then
        systemctl disable --now fragment-ads-feed-update.timer \
            >/dev/null 2>&1 || printf 'Could not disable the feed timer after setup failed.\n' >&2
    fi
    if (( status != 0 && DROPIN_CREATED == 1 && GEO_UPDATED == 0 )); then
        rm -f -- "${DROPIN}"
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    if (( status != 0 && GEO_UPDATED == 1 )); then
        systemctl stop "${SERVICE}" >/dev/null 2>&1 || true
        if ! systemctl is-active --quiet "${SERVICE}"; then
            for name in ads_geosite.dat ads_geoip.dat; do
                if [[ -s "${GEO_BACKUP_DIR}/${name}" ]]; then
                    restore_stage="$(mktemp "${ASSET_DIR}/.${name}.restore.XXXXXX")"
                    install -o root -g root -m 0644 "${GEO_BACKUP_DIR}/${name}" "${restore_stage}"
                    mv -f -- "${restore_stage}" "${ASSET_DIR}/${name}"
                else
                    rm -f -- "${ASSET_DIR}/${name}"
                fi
            done
            if (( DROPIN_CREATED == 1 )); then
                rm -f -- "${DROPIN}"
                systemctl daemon-reload >/dev/null 2>&1 || true
            fi
            if (( SERVICE_WAS_ACTIVE == 1 )); then
                systemctl start "${SERVICE}" >/dev/null 2>&1 || true
            fi
            printf 'Previous geodata and service settings were restored.\n' >&2
        else
            printf 'Could not stop x-ui safely; previous geodata was not restored.\n' >&2
        fi
    elif (( status != 0 && SERVICE_STOPPED == 1 && SERVICE_WAS_ACTIVE == 1 )); then
        systemctl start "${SERVICE}" >/dev/null 2>&1 || true
    fi
    [[ -z "${TMP_DIR}" || ! -d "${TMP_DIR}" ]] || rm -rf -- "${TMP_DIR}"
    [[ -z "${STAGE_DIR}" || ! -d "${STAGE_DIR}" ]] || rm -rf -- "${STAGE_DIR}"
}
trap cleanup EXIT

[[ "${EUID}" -eq 0 ]] || die "Run this installer as root (sudo)."
[[ -f "${HELPER}" ]] || die "The installer helper is missing; clone the complete repository."
[[ -f "${ADMIN_HELPER}" ]] || die "The admin helper is missing; clone the complete repository."
[[ -f /etc/os-release ]] || die "Cannot identify the operating system."
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu ]] || die "Only Ubuntu is supported."
[[ -d /run/systemd/system ]] || die "A running systemd installation is required."
command -v flock >/dev/null || die "flock is required."
exec 8>/run/lock/fragment-ads-clean-reinstall.lock
flock -n 8 || die "A clean-removal operation is already running."
exec 9>/run/lock/fragment-ads-install.lock
flock -n 9 || die "Another installer operation is already running."

case "$(uname -m)" in
    x86_64) RELEASE_ARCH="amd64" ;;
    aarch64|arm64) RELEASE_ARCH="arm64" ;;
    *) die "Only x86_64 and ARM64 Ubuntu servers are supported." ;;
esac

if systemctl cat fragment-ads-feed-update.timer >/dev/null 2>&1; then
    systemctl disable --now fragment-ads-feed-update.timer \
        || die "Could not stop the existing feed timer before validating the saved feed."
fi

for path in /usr/local/x-ui /usr/bin/x-ui \
    /etc/systemd/system/x-ui.service /usr/lib/systemd/system/x-ui.service \
    /lib/systemd/system/x-ui.service; do
    if [[ -e "${path}" || -L "${path}" ]]; then EXISTING=1; fi
done
if [[ -e /etc/x-ui || -L /etc/x-ui ]]; then
    if [[ ! -d /etc/x-ui || -L /etc/x-ui ]] \
        || [[ -n "$(find /etc/x-ui -mindepth 1 -maxdepth 1 -print -quit 2>/dev/null)" ]]; then
        EXISTING=1
    fi
fi
if systemctl cat "${SERVICE}" >/dev/null 2>&1 || systemctl is-active --quiet "${SERVICE}"; then
    EXISTING=1
fi
if (( EXISTING == 0 )) && [[ -e "${ASSET_DIR}" || -L "${ASSET_DIR}" ]]; then
    die "The managed Xray asset directory already exists without a Sanaei installation; refusing to overwrite it."
fi
[[ ! -L /etc/systemd/system/x-ui.service.d ]] \
    || die "The x-ui service drop-in directory is a symbolic link."

if (( EXISTING == 1 )); then
    command -v python3 >/dev/null || die "Python 3 is required to validate the existing installation."
    python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
        || die "Python 3.10 or newer is required."
    [[ -d /etc/x-ui && ! -L /etc/x-ui && -d /usr/local/x-ui ]] \
        || die "An incomplete existing installation was found; refusing to overwrite it."
    [[ -f "${DEFAULT_TEMPLATE}" && ! -L "${DEFAULT_TEMPLATE}" ]] \
        || die "The bundled Sanaei default template is missing."
    unit_file="$(systemctl show -p FragmentPath --value "${SERVICE}" 2>/dev/null || true)"
    [[ -n "${unit_file}" && -f "${unit_file}" ]] \
        || die "The existing x-ui service unit could not be verified."
    XRAY="/usr/local/x-ui/bin/xray-linux-${RELEASE_ARCH}"
    inspect_result="$(python3 "${HELPER}" inspect-existing \
        --root /usr/local/x-ui --db "${DB}" --unit "${unit_file}" --xray "${XRAY}" \
        --allow-missing-template --credentials /etc/x-ui/panel-credentials.env \
        --template-fallback "${DEFAULT_TEMPLATE}")" \
        || die "The existing Sanaei installation is incompatible or unsafe."
    if [[ "${inspect_result}" == "Resumable partial Fragment Ads installation detected." ]]; then
        RESUME_PARTIAL=1
    fi
    ensure_private_db
    if systemctl is-active --quiet "${SERVICE}"; then SERVICE_WAS_ACTIVE=1; fi
    if (( RESUME_PARTIAL == 1 )); then
        printf 'Partial Fragment Ads installation detected; resuming without reinstalling Sanaei.\n'
    else
        printf 'Compatible Sanaei installation detected; panel installation and upgrade are skipped.\n'
    fi
else
    command -v apt-get >/dev/null || die "apt-get is required."
    export DEBIAN_FRONTEND=noninteractive
    apt-get update
    apt-get install -y --no-install-recommends ca-certificates curl jq python3 tar
    python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
        || die "Python 3.10 or newer is required."
    python3 "${HELPER}" verify-default-template --file "${DEFAULT_TEMPLATE}"
    TMP_DIR="$(mktemp -d)"
    STAGE_DIR="$(mktemp -d /usr/local/.xui-stage.XXXXXX)"
    release_json="${TMP_DIR}/release.json"
    curl --fail --silent --show-error --location --retry 3 \
        --max-time 60 \
        "https://api.github.com/repos/MHSanaei/3x-ui/releases/tags/${SANAEI_RELEASE}" \
        -o "${release_json}"
    release_tag="$(jq -er --arg expected "${SANAEI_RELEASE}" \
        '.tag_name | select(. == $expected)' "${release_json}")" \
        || die "The pinned official Sanaei release could not be verified."
    archive_name="x-ui-linux-${RELEASE_ARCH}.tar.gz"
    release_url="$(jq -er --arg name "${archive_name}" \
        '.assets[] | select(.name == $name) | .browser_download_url' "${release_json}")" \
        || die "The official release has no asset for this architecture."
    release_digest="$(jq -er --arg name "${archive_name}" \
        '.assets[] | select(.name == $name) | .digest | select(type == "string" and test("^sha256:[0-9a-f]{64}$")) | ltrimstr("sha256:")' \
        "${release_json}")" \
        || die "The pinned Sanaei release has no valid GitHub SHA-256 asset digest."
    expected_url="https://github.com/MHSanaei/3x-ui/releases/download/${release_tag}/${archive_name}"
    [[ "${release_url}" == "${expected_url}" ]] || die "The release asset URL was unexpected."
    curl --fail --silent --show-error --location --retry 3 --max-time 180 \
        "${release_url}" -o "${TMP_DIR}/${archive_name}"
    python3 "${HELPER}" verify-release \
        --file "${TMP_DIR}/${archive_name}" \
        --sha256 "${release_digest}" --name "${archive_name}"
    python3 "${HELPER}" extract-release \
        --archive "${TMP_DIR}/${archive_name}" \
        --destination "${STAGE_DIR}" --arch "${RELEASE_ARCH}"

    install -d -o root -g root -m 0700 /etc/x-ui
    install -d -o root -g root -m 0700 /etc/x-ui/backups
    install -d -o root -g root -m 0755 "${ASSET_DIR}"
    install -o root -g root -m 0644 "${STAGE_DIR}/x-ui/bin/geoip.dat" "${ASSET_DIR}/geoip.dat"
    install -o root -g root -m 0644 "${STAGE_DIR}/x-ui/bin/geosite.dat" "${ASSET_DIR}/geosite.dat"
    mv -- "${STAGE_DIR}/x-ui" /usr/local/x-ui
    STAGE_DIR=""
    chmod 0755 /usr/local/x-ui/x-ui /usr/local/x-ui/x-ui.sh \
        "/usr/local/x-ui/bin/xray-linux-${RELEASE_ARCH}"
    install -o root -g root -m 0755 /usr/local/x-ui/x-ui.sh /usr/bin/x-ui
    install -o root -g root -m 0644 /usr/local/x-ui/x-ui.service.debian \
        /etc/systemd/system/x-ui.service
    install -d -o root -g root -m 0755 /etc/systemd/system/x-ui.service.d
    systemctl daemon-reload
    systemctl enable "${SERVICE}"
    XRAY="/usr/local/x-ui/bin/xray-linux-${RELEASE_ARCH}"
fi

[[ ! -L "${ASSET_DIR}" ]] || die "The managed asset path is a symbolic link."
install -d -o root -g root -m 0755 "${ASSET_DIR}"
for name in geoip.dat geosite.dat; do
    [[ ! -L "${ASSET_DIR}/${name}" ]] || die "A base geodata path is a symbolic link."
    [[ ! -e "${ASSET_DIR}/${name}" || -f "${ASSET_DIR}/${name}" ]] \
        || die "A base geodata path is not a regular file."
    if [[ ! -s "${ASSET_DIR}/${name}" ]]; then
        [[ -s "/usr/local/x-ui/bin/${name}" ]] || die "Sanaei base geodata is missing."
        install -o root -g root -m 0644 "/usr/local/x-ui/bin/${name}" "${ASSET_DIR}/${name}"
    fi
done
if [[ -e "${DROPIN}" ]]; then
    [[ -f "${DROPIN}" && ! -L "${DROPIN}" ]] || die "The Xray asset service drop-in is unsafe."
    grep -Fxq 'Environment="XRAY_LOCATION_ASSET=/opt/xui-egress"' "${DROPIN}" \
        || die "The existing Xray asset drop-in has unrelated settings."
else
    install -d -o root -g root -m 0755 "$(dirname -- "${DROPIN}")"
    cat >"${DROPIN}" <<'EOF'
[Service]
Environment="XRAY_LOCATION_ASSET=/opt/xui-egress"
EOF
    chmod 0644 "${DROPIN}"
    systemctl daemon-reload
    DROPIN_CREATED=1
fi

if (( EXISTING == 0 )); then
    TMP_DIR="${TMP_DIR:-$(mktemp -d)}"
    python3 "${HELPER}" panel-credentials --output "${TMP_DIR}/panel-credentials.env"
    install -o root -g root -m 0600 "${TMP_DIR}/panel-credentials.env" /etc/x-ui/panel-credentials.env
    systemctl start "${SERVICE}" || die "The newly installed Sanaei service failed to start."
    for _ in $(seq 1 60); do
        [[ -s "${DB}" ]] && break
        sleep 1
    done
    [[ -s "${DB}" ]] || die "Sanaei did not initialize its database."
    ensure_private_db
    install -d -o root -g root -m 0700 /etc/x-ui/backups
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    initial_template_backup="/etc/x-ui/backups/xrayTemplateConfig-initial-${stamp}.json"
    initial_db_backup="$(python3 "${HELPER}" backup-db --db "${DB}" \
        --backup-dir /etc/x-ui/backups --template-output "${initial_template_backup}" \
        --template-fallback "${DEFAULT_TEMPLATE}")"
    [[ -s "${initial_db_backup}" && -s "${initial_template_backup}" ]] \
        || die "Could not back up the initial Sanaei database before changing panel credentials."
    # Generated credentials contain only shell-safe random characters.
    # shellcheck disable=SC1091
    source "${TMP_DIR}/panel-credentials.env"
    if ! /usr/local/x-ui/x-ui setting -username "${XUI_USERNAME}" \
        -password "${XUI_PASSWORD}" >/dev/null 2>&1; then
        die "Could not set the generated Sanaei panel credentials."
    fi
    systemctl is-active --quiet "${SERVICE}" || die "The Sanaei service stopped during initialization."
fi

if (( RESUME_PARTIAL == 1 )); then
    install -d -o root -g root -m 0700 /etc/x-ui/backups
    stamp="$(date -u +%Y%m%dT%H%M%SZ)"
    initial_template_backup="/etc/x-ui/backups/xrayTemplateConfig-resume-${stamp}.json"
    initial_db_backup="$(python3 "${HELPER}" backup-db --db "${DB}" \
        --backup-dir /etc/x-ui/backups --template-output "${initial_template_backup}" \
        --template-fallback "${DEFAULT_TEMPLATE}")"
    [[ -s "${initial_db_backup}" && -s "${initial_template_backup}" ]] \
        || die "Could not back up the partial Sanaei database before resuming setup."
    # shellcheck disable=SC1091
    source /etc/x-ui/panel-credentials.env
    if ! /usr/local/x-ui/x-ui setting -username "${XUI_USERNAME}" \
        -password "${XUI_PASSWORD}" >/dev/null 2>&1; then
        die "Could not restore the generated Sanaei panel credentials."
    fi
fi

install -d -o root -g root -m 0700 /etc/x-ui
FEEDS_FILE="/etc/x-ui/ads-feeds.json"
LEGACY_FEED_FILE="/etc/x-ui/ads-feed.url"
if [[ -e "${FEEDS_FILE}" || -L "${FEEDS_FILE}" ]]; then
    [[ -f "${FEEDS_FILE}" && ! -L "${FEEDS_FILE}" && -s "${FEEDS_FILE}" ]] \
        || die "The saved feed catalog is missing or unsafe."
elif [[ -e "${LEGACY_FEED_FILE}" || -L "${LEGACY_FEED_FILE}" ]]; then
    [[ -f "${LEGACY_FEED_FILE}" && ! -L "${LEGACY_FEED_FILE}" ]] \
        || die "The legacy feed URL path is unsafe."
    python3 "${HELPER}" initialize-feed-catalog \
        --url-file "${LEGACY_FEED_FILE}" --output "${FEEDS_FILE}"
else
    python3 "${HELPER}" initialize-empty-feed-catalog --output "${FEEDS_FILE}"
fi
FEED_COUNT="$(python3 "${HELPER}" feed-count --catalog "${FEEDS_FILE}")" \
    || die "The protected feed catalog could not be validated."
[[ "${FEED_COUNT}" =~ ^[0-9]+$ ]] || die "The protected feed catalog count is invalid."

TMP_DIR="${TMP_DIR:-$(mktemp -d)}"
GEO_STAGE="${TMP_DIR}/geodata"
install -d -o root -g root -m 0700 "${GEO_STAGE}"
cp -p -- "${ASSET_DIR}/geoip.dat" "${GEO_STAGE}/geoip.dat"
cp -p -- "${ASSET_DIR}/geosite.dat" "${GEO_STAGE}/geosite.dat"
python3 "${HELPER}" refresh-geodata --output-dir "${GEO_STAGE}"
GEO_BACKUP_DIR="/etc/x-ui/backups/installer-geodata-$(date -u +%Y%m%dT%H%M%SZ)-$$"
install -d -o root -g root -m 0700 /etc/x-ui/backups "${GEO_BACKUP_DIR}"
for name in ads_geosite.dat ads_geoip.dat; do
    if [[ -e "${ASSET_DIR}/${name}" ]]; then
        [[ -f "${ASSET_DIR}/${name}" && ! -L "${ASSET_DIR}/${name}" ]] \
            || die "A managed geodata path is unsafe."
        cp -p -- "${ASSET_DIR}/${name}" "${GEO_BACKUP_DIR}/${name}"
    fi
done
if [[ -s /usr/local/x-ui/bin/config.json ]] \
    && ! XRAY_LOCATION_ASSET="${GEO_STAGE}" "${XRAY}" run -test \
        -c /usr/local/x-ui/bin/config.json >"${TMP_DIR}/xray-test.log" 2>&1; then
    die "Xray rejected verified geodata; current managed files were not changed."
fi
if systemctl is-active --quiet "${SERVICE}"; then
    SERVICE_WAS_ACTIVE=1
    if ! systemctl stop "${SERVICE}" && systemctl is-active --quiet "${SERVICE}"; then
        die "Could not stop x-ui for geodata replacement."
    fi
    systemctl is-active --quiet "${SERVICE}" && die "x-ui did not stop safely; no geodata was changed."
    SERVICE_STOPPED=1
fi
GEO_UPDATED=1
for name in ads_geosite.dat ads_geoip.dat; do
    stage="$(mktemp "${ASSET_DIR}/.${name}.install.XXXXXX")"
    install -o root -g root -m 0644 "${GEO_STAGE}/${name}" "${stage}"
    mv -f -- "${stage}" "${ASSET_DIR}/${name}"
done
if (( SERVICE_WAS_ACTIVE == 1 )); then
    systemctl start "${SERVICE}" || die "x-ui failed to restart with verified geodata."
    SERVICE_STOPPED=0
    systemctl is-active --quiet "${SERVICE}" || die "x-ui is not active after geodata replacement."
    if ! XRAY_LOCATION_ASSET="${ASSET_DIR}" "${XRAY}" run -test \
        -c /usr/local/x-ui/bin/config.json >"${TMP_DIR}/runtime-test.log" 2>&1; then
        die "Xray rejected the runtime configuration after geodata replacement."
    fi
fi

install -d -o root -g root -m 0755 /usr/local/lib/fragment-ads
install -d -o root -g root -m 0755 /usr/local/lib/fragment-ads/systemd
install -d -o root -g root -m 0700 /var/lib/fragment-ads
install -o root -g root -m 0755 "${HELPER}" /usr/local/lib/fragment-ads/xray_ads.py
install -o root -g root -m 0755 "${ADMIN_HELPER}" /usr/local/lib/fragment-ads/admin_backend.py
install -o root -g root -m 0644 "${DEFAULT_TEMPLATE}" \
    /usr/local/lib/fragment-ads/sanaei-v3.4.2-xray-template.json
install -o root -g root -m 0755 "${SCRIPT_DIR}/scripts/update-feed.sh" \
    /usr/local/sbin/fragment-ads-update-feed
install -o root -g root -m 0755 "${SCRIPT_DIR}/scripts/update-geodata.sh" \
    /usr/local/sbin/fragment-ads-update-geodata
install -o root -g root -m 0755 "${SCRIPT_DIR}/scripts/enable-feed-timer.sh" \
    /usr/local/sbin/fragment-ads-enable-feed-timer
install -o root -g root -m 0644 "${SCRIPT_DIR}/systemd/fragment-ads-feed-update.service" \
    /usr/local/lib/fragment-ads/systemd/fragment-ads-feed-update.service
install -o root -g root -m 0644 "${SCRIPT_DIR}/systemd/fragment-ads-feed-update.timer" \
    /usr/local/lib/fragment-ads/systemd/fragment-ads-feed-update.timer
install -o root -g root -m 0644 "${SCRIPT_DIR}/systemd/fragment-ads-feed-update.service" \
    /etc/systemd/system/fragment-ads-feed-update.service
install -o root -g root -m 0644 "${SCRIPT_DIR}/systemd/fragment-ads-feed-update.timer" \
    /etc/systemd/system/fragment-ads-feed-update.timer
systemctl daemon-reload || die "systemd could not load the feed manager units."

if (( FEED_COUNT > 0 )); then
    bash /usr/local/sbin/fragment-ads-update-feed
elif (( EXISTING == 0 || RESUME_PARTIAL == 1 )); then
    bash /usr/local/sbin/fragment-ads-update-feed --bootstrap-default-template
fi
if [[ -f "${LEGACY_FEED_FILE}" && ! -L "${LEGACY_FEED_FILE}" ]]; then
    rm -f -- "${LEGACY_FEED_FILE}"
fi
if (( FEED_COUNT > 0 )); then
    TIMER_SETUP_ATTEMPTED=1
    /usr/local/sbin/fragment-ads-enable-feed-timer
else
    printf 'No feeds are configured; scheduled updates remain disabled until a valid feed is added.\n'
fi

if (( EXISTING == 0 || RESUME_PARTIAL == 1 )); then
    panel_settings="$(/usr/local/x-ui/x-ui setting -show true 2>/dev/null)" \
        || die "Could not read the newly initialized panel settings."
    panel_port="$(awk -F': ' '$1 == "port" { print $2; exit }' <<<"${panel_settings}")"
    panel_path="$(awk -F': ' '$1 == "webBasePath" { print $2; exit }' <<<"${panel_settings}")"
    [[ "${panel_port}" =~ ^[1-9][0-9]{0,4}$ ]] \
        && (( panel_port <= 65535 )) \
        || die "Could not determine the panel's configured port."
    [[ -n "${panel_path}" ]] || panel_path="/"
    [[ "${panel_path}" == /* ]] || panel_path="/${panel_path}"
    [[ "${panel_path}" == */ ]] || panel_path+="/"
    panel_scheme="http"
    if grep -Fxq 'Panel is secure with SSL' <<<"${panel_settings}"; then
        panel_scheme="https"
    fi
    panel_host=""
    for ip_service in https://api4.ipify.org https://ipv4.icanhazip.com; do
        candidate_ip="$(curl -4 --fail --silent --max-time 5 "${ip_service}" 2>/dev/null || true)"
        if [[ "${candidate_ip}" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
            panel_host="${candidate_ip}"
            break
        fi
    done
    if [[ -z "${panel_host}" ]]; then
        panel_host="$(hostname -I 2>/dev/null \
            | awk '{for (i = 1; i <= NF; i++) if ($i ~ /^[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+$/) {print $i; exit}}')"
    fi
    if (( FEED_COUNT > 0 )); then
        printf 'Sanaei %s setup and ads-only routing are configured.\n' "${SANAEI_RELEASE}"
    else
        printf 'Sanaei %s setup is complete with an empty feed catalog.\n' "${SANAEI_RELEASE}"
    fi
    if [[ -n "${panel_host}" ]]; then
        printf 'Panel URL: %s://%s:%s%s\n' \
            "${panel_scheme}" "${panel_host}" "${panel_port}" "${panel_path}"
    else
        printf 'Panel URL: unable to detect server IP; port %s, path %s\n' \
            "${panel_port}" "${panel_path}"
    fi
    printf 'Panel username: %s\n' "${XUI_USERNAME}"
    printf 'Panel password: %s\n' "${XUI_PASSWORD}"
    printf 'Credentials are also stored root-only in /etc/x-ui/panel-credentials.env.\n'
else
    printf 'Ads routing was configured without reinstalling or upgrading Sanaei.\n'
    printf 'Existing panel credentials were not changed.\n'
fi
printf 'Feed and parsed VLESS UUIDs are root-only; non-ad traffic remains direct.\n'
