#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

SOURCE_REF="main"
ARCHIVE_URL="https://codeload.github.com/ghobadimostafa313/Orhan-Splash-Configs/tar.gz/${SOURCE_REF}"
TMP_DIR=""
REMOVE_INSTALLATION=0

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

if [[ "$#" -eq 1 && "$1" == "--remove-installation" ]]; then
    REMOVE_INSTALLATION=1
elif [[ "$#" -ne 0 ]]; then
    die "Unsupported option."
fi

cleanup() {
    [[ -z "${TMP_DIR}" || ! -d "${TMP_DIR}" ]] || rm -rf -- "${TMP_DIR}"
}
trap cleanup EXIT

[[ "${EUID}" -eq 0 ]] || die "Run the one-command installer with sudo."
[[ -f /etc/os-release ]] || die "Cannot identify the operating system."
# shellcheck disable=SC1091
source /etc/os-release
[[ "${ID:-}" == ubuntu ]] || die "Only Ubuntu is supported."
[[ -d /run/systemd/system ]] || die "A running systemd installation is required."
command -v apt-get >/dev/null || die "apt-get is required."

case "$(uname -m)" in
    x86_64|aarch64|arm64) ;;
    *) die "Only x86_64 and ARM64 Ubuntu servers are supported." ;;
esac

export DEBIAN_FRONTEND=noninteractive
apt-get update || die "Could not update Ubuntu package indexes."
bootstrap_packages=(ca-certificates curl python3)
if (( REMOVE_INSTALLATION == 0 )); then
    bootstrap_packages+=(git golang-go nodejs npm build-essential)
fi
apt-get install -y --no-install-recommends "${bootstrap_packages[@]}" \
    || die "Could not install the bootstrap prerequisites."
python3 -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' \
    || die "Python 3.10 or newer is required."

TMP_DIR="$(mktemp -d /tmp/fragment-ads-bootstrap.XXXXXX)"
ARCHIVE="${TMP_DIR}/source.tar.gz"
STAGE_DIR="${TMP_DIR}/source"
mkdir -m 0700 -- "${STAGE_DIR}"
curl --proto '=https' --proto-redir '=https' --tlsv1.2 \
    --fail --silent --show-error --location --retry 3 \
    --connect-timeout 15 --max-time 180 \
    --output "${ARCHIVE}" "${ARCHIVE_URL}" \
    || die "Could not download the Fragment Ads installer from GitHub."
python3 - "${ARCHIVE}" "${STAGE_DIR}" <<'PY'
import os
import sys
import tarfile
from pathlib import Path

archive_path, destination_path = sys.argv[1:]
destination = Path(destination_path).resolve()
seen = set()
total_size = 0
root_name = None

try:
    with tarfile.open(archive_path, "r:gz") as archive:
        members = archive.getmembers()
        if not members or len(members) > 10000:
            raise ValueError("archive is empty or contains too many entries")
        for member in members:
            name = member.name.rstrip("/") if member.isdir() else member.name
            parts = name.split("/")
            if (
                not name
                or name.startswith("/")
                or any(part in {"", ".", ".."} for part in parts)
                or not (member.isdir() or member.isfile())
            ):
                raise ValueError("archive contains an unsafe path or file type")
            if root_name is None:
                root_name = parts[0]
            elif parts[0] != root_name:
                raise ValueError("archive contains more than one top-level directory")
            if len(parts) == 1:
                if not member.isdir():
                    raise ValueError("archive root is not a directory")
                continue
            relative_parts = parts[1:]
            relative = "/".join(relative_parts)
            if relative in seen:
                raise ValueError("archive contains duplicate paths")
            seen.add(relative)
            total_size += member.size
            if total_size > 256 * 1024 * 1024:
                raise ValueError("archive exceeds the extraction size limit")

            target = destination.joinpath(*relative_parts)
            resolved = target.resolve()
            if os.path.commonpath((str(destination), str(resolved))) != str(destination):
                raise ValueError("archive path escapes the extraction directory")
            if member.isdir():
                target.mkdir(parents=True, exist_ok=True, mode=0o755)
                continue
            target.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
            source = archive.extractfile(member)
            if source is None:
                raise ValueError("archive file could not be read")
            with source, target.open("xb") as output:
                while True:
                    chunk = source.read(1024 * 1024)
                    if not chunk:
                        break
                    output.write(chunk)
            target.chmod(0o755 if member.mode & 0o111 else 0o644)
except (OSError, tarfile.TarError, ValueError) as error:
    raise SystemExit(f"ERROR: GitHub source archive is invalid: {error}")
PY

for required in \
    install.sh \
    scripts/remove-installation.sh \
    scripts/build-panel.sh \
    scripts/compat-typescript-loader.mjs \
    scripts/ensure-npm.sh \
    scripts/install-panel-patch.sh \
    scripts/patch-panel-api-build.py \
    scripts/admin_backend.py \
    scripts/xray_ads.py \
    scripts/enable-feed-timer.sh \
    scripts/update-feed.sh \
    scripts/update-geodata.sh \
    assets/sanaei-v3.4.2-xray-template.json \
    systemd/fragment-ads-feed-update.service \
    systemd/fragment-ads-feed-update.timer; do
    [[ -f "${STAGE_DIR}/${required}" && ! -L "${STAGE_DIR}/${required}" ]] \
        || die "The downloaded source archive is incomplete."
done

if (( REMOVE_INSTALLATION == 1 )); then
    bash "${STAGE_DIR}/scripts/remove-installation.sh"
else
    bash "${STAGE_DIR}/scripts/ensure-npm.sh"
    bash "${STAGE_DIR}/scripts/build-panel.sh"
    bash "${STAGE_DIR}/install.sh"
    bash "${STAGE_DIR}/scripts/install-panel-patch.sh"
fi
