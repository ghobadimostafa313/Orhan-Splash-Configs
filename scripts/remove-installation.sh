#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

BACKUP_DIR=""
REMOVAL_STARTED=0
FILES_REMOVED=0
STATES_CAPTURED=0
XUI_UNIT_PRESENT=0
FEED_TIMER_PRESENT=0
XUI_WAS_ACTIVE=0
XUI_WAS_ENABLED=0
TIMER_WAS_ACTIVE=0
TIMER_WAS_ENABLED=0

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
    local status=$?
    if (( status != 0 && REMOVAL_STARTED == 1 )); then
        printf 'The recovery backup is preserved at %s\n' "${BACKUP_DIR}" >&2
        printf 'Do not delete it; it contains the previous Sanaei and feed-manager files.\n' >&2
    fi
    if (( status != 0 && STATES_CAPTURED == 1 && FILES_REMOVED == 0 )); then
        local restore_failed=0
        if (( XUI_UNIT_PRESENT == 1 )); then
            if (( XUI_WAS_ENABLED == 1 )); then
                systemctl enable x-ui.service >/dev/null 2>&1 || restore_failed=1
            else
                systemctl disable x-ui.service >/dev/null 2>&1 || restore_failed=1
            fi
            if (( XUI_WAS_ACTIVE == 1 )); then
                systemctl start x-ui.service >/dev/null 2>&1 || restore_failed=1
            else
                systemctl stop x-ui.service >/dev/null 2>&1 || restore_failed=1
            fi
        fi
        if (( FEED_TIMER_PRESENT == 1 )); then
            if (( TIMER_WAS_ENABLED == 1 )); then
                systemctl enable fragment-ads-feed-update.timer >/dev/null 2>&1 || restore_failed=1
            else
                systemctl disable fragment-ads-feed-update.timer >/dev/null 2>&1 || restore_failed=1
            fi
            if (( TIMER_WAS_ACTIVE == 1 )); then
                systemctl start fragment-ads-feed-update.timer >/dev/null 2>&1 || restore_failed=1
            else
                systemctl stop fragment-ads-feed-update.timer >/dev/null 2>&1 || restore_failed=1
            fi
        fi
        if (( restore_failed == 1 )); then
            printf 'Could not restore the original service state; inspect the backup before proceeding.\n' >&2
        fi
    fi
}
trap cleanup EXIT

[[ "${EUID}" -eq 0 ]] || die "Run the removal utility with sudo."
[[ -d /run/systemd/system ]] || die "A running systemd installation is required."
[[ -f /etc/os-release ]] || die "Cannot identify the operating system."
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu ]] || die "Only Ubuntu is supported."
[[ -t 0 ]] || die "Run this command from an interactive SSH terminal with a PTY."
[[ -d /root && ! -L /root ]] || die "The root recovery directory is missing or unsafe."

for command_name in bash cmp find findmnt flock grep install readlink sha256sum \
    stat systemctl tar; do
    command -v "${command_name}" >/dev/null || die "${command_name} is required."
done
exec 8>/run/lock/fragment-ads-clean-reinstall.lock
flock -n 8 || die "Another install or clean-reinstall operation is running."
exec 9>/run/lock/fragment-ads-install.lock
flock -n 9 || die "Another Sanaei or feed-manager installation is running."
exec 7>/run/lock/fragment-ads-feed.lock
flock -n 7 || die "A feed update is running; retry after it finishes."
systemctl show -p Version --value >/dev/null 2>&1 \
    || die "systemd could not be queried; no application files were removed."

for path in \
    /etc/systemd/system/x-ui.service.d \
    /etc/systemd/system/fragment-ads-feed-update.timer.d; do
    if [[ -e "${path}" || -L "${path}" ]]; then
        [[ -d "${path}" && ! -L "${path}" ]] || die "${path} is not a real directory."
    fi
done

if [[ -e /etc/x-ui || -L /etc/x-ui ]]; then
    [[ -d /etc/x-ui && ! -L /etc/x-ui ]] || die "/etc/x-ui is not a real directory."
fi
if [[ -e /usr/local/x-ui || -L /usr/local/x-ui ]]; then
    [[ -d /usr/local/x-ui && ! -L /usr/local/x-ui ]] \
        || die "/usr/local/x-ui is not a real directory."
fi
for path in /opt/xui-egress /usr/local/lib/fragment-ads /var/lib/fragment-ads; do
    if [[ -e "${path}" || -L "${path}" ]]; then
        [[ -d "${path}" && ! -L "${path}" ]] || die "${path} is not a real directory."
    fi
done
for path in \
    /usr/bin/x-ui \
    /etc/systemd/system/x-ui.service \
    /etc/systemd/system/x-ui.service.d/20-egress-assets.conf \
    /etc/systemd/system/fragment-ads-feed-update.service \
    /etc/systemd/system/fragment-ads-feed-update.timer \
    /etc/systemd/system/fragment-ads-feed-update.timer.d/override.conf; do
    if [[ -e "${path}" || -L "${path}" ]]; then
        [[ -f "${path}" && ! -L "${path}" ]] || die "${path} is not a regular file."
    fi
done

xui_fragment="$(systemctl show -p FragmentPath --value x-ui.service 2>/dev/null || true)"
if [[ -n "${xui_fragment}" && "${xui_fragment}" != not-found \
    && "${xui_fragment}" != /etc/systemd/system/x-ui.service ]]; then
    die "x-ui.service is not the expected Sanaei unit; no files were removed."
fi
if [[ -e /etc/systemd/system/x-ui.service || -L /etc/systemd/system/x-ui.service ]]; then
    [[ "${xui_fragment}" == /etc/systemd/system/x-ui.service ]] \
        || die "x-ui.service could not be verified; no files were removed."
    grep -Fq '/usr/local/x-ui' /etc/systemd/system/x-ui.service \
        || die "The x-ui service unit is not the expected Sanaei unit."
    XUI_UNIT_PRESENT=1
elif systemctl is-active --quiet x-ui.service || systemctl is-enabled --quiet x-ui.service; then
    die "x-ui.service is active or enabled from an unknown unit path."
fi

timer_fragment="$(systemctl show -p FragmentPath --value fragment-ads-feed-update.timer 2>/dev/null || true)"
if [[ -n "${timer_fragment}" && "${timer_fragment}" != not-found \
    && "${timer_fragment}" != /etc/systemd/system/fragment-ads-feed-update.timer ]]; then
    die "The feed timer is not the expected project unit."
fi
if [[ -e /etc/systemd/system/fragment-ads-feed-update.timer \
    || -L /etc/systemd/system/fragment-ads-feed-update.timer ]]; then
    [[ "${timer_fragment}" == /etc/systemd/system/fragment-ads-feed-update.timer ]] \
        || die "The feed timer could not be verified."
    FEED_TIMER_PRESENT=1
elif systemctl is-active --quiet fragment-ads-feed-update.timer \
    || systemctl is-enabled --quiet fragment-ads-feed-update.timer; then
    die "The feed timer is active or enabled from an unknown unit path."
fi

for link_path in \
    /etc/systemd/system/multi-user.target.wants/x-ui.service \
    /etc/systemd/system/timers.target.wants/fragment-ads-feed-update.timer; do
    if [[ -e "${link_path}" || -L "${link_path}" ]]; then
        [[ -L "${link_path}" ]] || die "${link_path} is not a systemd enablement symlink."
        link_target="$(readlink -- "${link_path}")"
        case "${link_path}:${link_target}" in
            /etc/systemd/system/multi-user.target.wants/x-ui.service:../x-ui.service|\
            /etc/systemd/system/multi-user.target.wants/x-ui.service:/etc/systemd/system/x-ui.service|\
            /etc/systemd/system/timers.target.wants/fragment-ads-feed-update.timer:../fragment-ads-feed-update.timer|\
            /etc/systemd/system/timers.target.wants/fragment-ads-feed-update.timer:/etc/systemd/system/fragment-ads-feed-update.timer)
                ;;
            *) die "Unexpected systemd enablement link: ${link_path}" ;;
        esac
    fi
done
if [[ -e /usr/bin/x-ui ]]; then
    [[ -f /usr/local/x-ui/x-ui.sh && ! -L /usr/local/x-ui/x-ui.sh ]] \
        && cmp -s /usr/bin/x-ui /usr/local/x-ui/x-ui.sh \
        || die "/usr/bin/x-ui does not match the installed Sanaei launcher."
fi
if [[ -e /etc/systemd/system/x-ui.service.d/20-egress-assets.conf ]]; then
    cmp -s /etc/systemd/system/x-ui.service.d/20-egress-assets.conf \
        <(printf '[Service]\nEnvironment="XRAY_LOCATION_ASSET=/opt/xui-egress"\n') \
        || die "The managed Xray drop-in contains unexpected settings."
fi

identified=0
for path in /etc/x-ui /usr/local/x-ui /etc/systemd/system/x-ui.service \
    /opt/xui-egress /usr/local/lib/fragment-ads; do
    if [[ -e "${path}" ]]; then identified=1; fi
done
(( identified == 1 )) || die "No recognized Sanaei or Fragment Ads installation was found."

mount_targets="$(findmnt -rn -o TARGET)" \
    || die "Mount points could not be checked; no application files were removed."
while IFS= read -r mount_target; do
    for managed_dir in /etc/x-ui /usr/local/x-ui /opt/xui-egress \
        /usr/local/lib/fragment-ads /var/lib/fragment-ads; do
        if [[ "${mount_target}" == "${managed_dir}" \
            || "${mount_target}" == "${managed_dir}/"* ]]; then
            die "A managed application path contains a mount point: ${mount_target}"
        fi
    done
done <<<"${mount_targets}"

printf '%s\n' \
    'This will remove Sanaei, its database/config/users, and the Fragment Ads add-on.' \
    'A root-only archive will be created and verified outside /etc/x-ui before removal.' \
    'After cleanup, run the separate bootstrap installer to install Sanaei with an empty feed catalog.' \
    'Any unrecognized unit or path causes the operation to stop before deletion.'
read -r -p 'Type REMOVE-SANAEI-AND-FEEDS to continue: ' confirmation
[[ "${confirmation}" == REMOVE-SANAEI-AND-FEEDS ]] \
    || die "Confirmation did not match; no application files were removed."

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_DIR="/root/fragment-ads-recovery-${stamp}-$$"
[[ ! -e "${BACKUP_DIR}" && ! -L "${BACKUP_DIR}" ]] \
    || die "The recovery backup path already exists."
install -d -o root -g root -m 0700 "${BACKUP_DIR}"

STATES_CAPTURED=1
if systemctl is-active --quiet x-ui.service; then XUI_WAS_ACTIVE=1; fi
if systemctl is-enabled --quiet x-ui.service; then XUI_WAS_ENABLED=1; fi
if systemctl is-active --quiet fragment-ads-feed-update.timer; then TIMER_WAS_ACTIVE=1; fi
if systemctl is-enabled --quiet fragment-ads-feed-update.timer; then TIMER_WAS_ENABLED=1; fi
if (( FEED_TIMER_PRESENT == 1 )); then
    systemctl stop fragment-ads-feed-update.timer \
        || die "Could not stop the feed timer before backing up the files."
fi
if (( XUI_UNIT_PRESENT == 1 )); then
    systemctl stop x-ui.service \
        || die "Could not stop Sanaei before backing up its database."
fi
if systemctl is-active --quiet fragment-ads-feed-update.timer \
    || systemctl is-active --quiet x-ui.service; then
    die "A project service remained active; the backup was not created."
fi
{
    printf 'created_utc=%s\n' "${stamp}"
    printf 'xui_active=%s\nxui_enabled=%s\n' "${XUI_WAS_ACTIVE}" "${XUI_WAS_ENABLED}"
    printf 'feed_timer_active=%s\nfeed_timer_enabled=%s\n' \
        "${TIMER_WAS_ACTIVE}" "${TIMER_WAS_ENABLED}"
} >"${BACKUP_DIR}/state.txt"
chmod 0600 "${BACKUP_DIR}/state.txt"

backup_paths=()
for path in \
    etc/x-ui \
    usr/local/x-ui \
    usr/bin/x-ui \
    etc/systemd/system/x-ui.service \
    etc/systemd/system/x-ui.service.d/20-egress-assets.conf \
    etc/systemd/system/multi-user.target.wants/x-ui.service \
    etc/systemd/system/fragment-ads-feed-update.service \
    etc/systemd/system/fragment-ads-feed-update.timer \
    etc/systemd/system/fragment-ads-feed-update.timer.d/override.conf \
    etc/systemd/system/timers.target.wants/fragment-ads-feed-update.timer \
    opt/xui-egress \
    usr/local/lib/fragment-ads \
    usr/local/sbin/fragment-ads-update-feed \
    usr/local/sbin/fragment-ads-update-geodata \
    usr/local/sbin/fragment-ads-enable-feed-timer \
    var/lib/fragment-ads; do
    if [[ -e "/${path}" || -L "/${path}" ]]; then
        backup_paths+=("${path}")
    fi
done
(( ${#backup_paths[@]} > 0 )) || die "No recognized files are available to back up."
tar -C / -cpf "${BACKUP_DIR}/server-files.tar" -- "${backup_paths[@]}" \
    || die "The recovery archive could not be created; no application files were removed."
sha256sum "${BACKUP_DIR}/server-files.tar" >"${BACKUP_DIR}/server-files.tar.sha256"
sha256sum --check "${BACKUP_DIR}/server-files.tar.sha256" >/dev/null \
    || die "The recovery archive checksum did not verify; no application files were removed."
tar -tf "${BACKUP_DIR}/server-files.tar" >/dev/null \
    || die "The recovery archive could not be listed; no application files were removed."
tar -C / -df "${BACKUP_DIR}/server-files.tar" \
    || die "The recovery archive does not match the stopped installation; no application files were removed."

REMOVAL_STARTED=1
if (( FEED_TIMER_PRESENT == 1 )); then
    systemctl disable --now fragment-ads-feed-update.timer \
        || die "Could not stop the feed timer; recovery archive: ${BACKUP_DIR}"
fi
if (( XUI_UNIT_PRESENT == 1 )); then
    systemctl disable --now x-ui.service \
        || die "Could not stop Sanaei; recovery archive: ${BACKUP_DIR}"
fi
if systemctl is-active --quiet fragment-ads-feed-update.timer; then
    die "The feed timer remained active; no application files were removed."
fi
if systemctl is-active --quiet x-ui.service; then
    die "Sanaei remained active; no application files were removed."
fi

FILES_REMOVED=1
rm -rf -- /etc/x-ui
rm -rf -- /usr/local/x-ui
rm -rf -- /opt/xui-egress
rm -rf -- /usr/local/lib/fragment-ads
rm -rf -- /var/lib/fragment-ads
rm -f -- /usr/bin/x-ui
rm -f -- /etc/systemd/system/x-ui.service
rm -f -- /etc/systemd/system/x-ui.service.d/20-egress-assets.conf
rm -f -- /etc/systemd/system/multi-user.target.wants/x-ui.service
rm -f -- /etc/systemd/system/fragment-ads-feed-update.service
rm -f -- /etc/systemd/system/fragment-ads-feed-update.timer
rm -f -- /etc/systemd/system/fragment-ads-feed-update.timer.d/override.conf
rm -f -- /etc/systemd/system/timers.target.wants/fragment-ads-feed-update.timer
[[ ! -d /etc/systemd/system/x-ui.service.d ]] \
    || rmdir --ignore-fail-on-non-empty /etc/systemd/system/x-ui.service.d
[[ ! -d /etc/systemd/system/fragment-ads-feed-update.timer.d ]] \
    || rmdir --ignore-fail-on-non-empty /etc/systemd/system/fragment-ads-feed-update.timer.d
systemctl daemon-reload || die "systemd could not reload after removing the verified units."

printf 'Cleanup completed. The verified recovery backup is at %s\n' "${BACKUP_DIR}"
printf 'Run the separate bootstrap installer to reinstall Sanaei; its feed catalog starts empty and its timer stays disabled.\n'
