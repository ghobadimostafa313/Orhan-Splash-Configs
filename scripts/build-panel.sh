#!/usr/bin/env bash
set -Eeuo pipefail
umask 077

ROOT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)"
UPSTREAM_URL="https://github.com/MHSanaei/3x-ui.git"
UPSTREAM_TAG="v3.4.2"
UPSTREAM_COMMIT="f3a57d4c57fbcae94414138de42b7ef11dc513c8"
PATCH_FILE="${ROOT_DIR}/patches/sanaei-v3.4.2.patch"
WORK_DIR=""
OUTPUT="${ROOT_DIR}/build/patched-x-ui"

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

cleanup() {
    [[ -z "${WORK_DIR}" || ! -d "${WORK_DIR}" ]] || rm -rf -- "${WORK_DIR}"
}
trap cleanup EXIT

[[ "$(uname -s)" == Linux ]] || die "Build the patched panel on Linux for the target server architecture."
[[ -f "${PATCH_FILE}" ]] || die "The version-pinned Sanaei patch is missing."
for command_name in git go node npm gcc; do
    command -v "${command_name}" >/dev/null || die "${command_name} is required to build the pinned Sanaei panel."
done
node_major="$(node -p 'process.versions.node.split(".")[0]')"
[[ "${node_major}" =~ ^[0-9]+$ ]] && (( node_major >= 22 )) \
    || die "Node.js 22 or newer is required."
bash "${ROOT_DIR}/scripts/ensure-npm.sh" --check

WORK_DIR="$(mktemp -d "${TMPDIR:-/tmp}/fragment-ads-panel.XXXXXX")"
SOURCE_DIR="${WORK_DIR}/3x-ui"
git -C "${WORK_DIR}" init --quiet "${SOURCE_DIR}"
git -C "${SOURCE_DIR}" remote add origin "${UPSTREAM_URL}"
git -C "${SOURCE_DIR}" fetch --quiet --depth 1 origin "refs/tags/${UPSTREAM_TAG}"
git -C "${SOURCE_DIR}" checkout --quiet --detach FETCH_HEAD
[[ "$(git -C "${SOURCE_DIR}" rev-parse HEAD)" == "${UPSTREAM_COMMIT}" ]] \
    || die "The Sanaei tag no longer matches the pinned source commit."
git -C "${SOURCE_DIR}" apply --check "${PATCH_FILE}" \
    || die "The pinned patch does not apply cleanly to Sanaei ${UPSTREAM_TAG}."
git -C "${SOURCE_DIR}" apply "${PATCH_FILE}"

(
    cd "${SOURCE_DIR}"
    go test ./internal/web/controller
)

install -m 0644 "${ROOT_DIR}/scripts/compat-typescript-loader.mjs" \
    "${SOURCE_DIR}/frontend/scripts/compat-typescript-loader.mjs"
python3 "${ROOT_DIR}/scripts/patch-panel-api-build.py" \
    "${SOURCE_DIR}/frontend/package.json"

install -d "${SOURCE_DIR}/frontend/src/assets/fonts"
install -m 0644 "${ROOT_DIR}/assets/fonts/Gabarito-Variable.ttf" \
    "${SOURCE_DIR}/frontend/src/assets/fonts/Gabarito-Variable.ttf"
install -m 0644 "${ROOT_DIR}/assets/fonts/Vazirmatn-Variable.ttf" \
    "${SOURCE_DIR}/frontend/src/assets/fonts/Vazirmatn-Variable.ttf"

(
    cd "${SOURCE_DIR}/frontend"
    npm ci --no-audit --no-fund
    npm run build
)

install -d "${ROOT_DIR}/build"
(
    cd "${SOURCE_DIR}"
    CGO_ENABLED=1 go build -trimpath -ldflags "-s -w" -o "${OUTPUT}" main.go
)
[[ "$("${OUTPUT}" -v 2>/dev/null)" == "3.4.2" ]] \
    || die "The patched binary did not report the pinned Sanaei version."
chmod 0755 "${OUTPUT}"
printf 'Patched Sanaei binary built at %s\n' "${OUTPUT}"
