#!/usr/bin/env bash
set -Eeuo pipefail

MIN_NPM_MAJOR=10

die() { printf 'ERROR: %s\n' "$*" >&2; exit 1; }

read_npm_version() {
    local version
    version="$(npm --version 2>/dev/null)" || die "npm is required to build the panel."
    [[ "${version}" =~ ^([0-9]+)\. ]] \
        || die "Could not parse the installed npm version: ${version}"
    printf '%s\n' "${version}"
}

check_npm_version() {
    local version major
    version="$(read_npm_version)"
    major="${version%%.*}"
    (( major >= MIN_NPM_MAJOR )) \
        || die "npm ${MIN_NPM_MAJOR} or newer is required; found ${version}."
    printf 'npm %s is ready.\n' "${version}"
}

if [[ "$#" -eq 1 && "$1" == "--check" ]]; then
    check_npm_version
    exit 0
fi
[[ "$#" -eq 0 ]] || die "Usage: ensure-npm.sh [--check]"

version="$(read_npm_version)"
major="${version%%.*}"
if (( major < MIN_NPM_MAJOR )); then
    printf 'Updating npm %s to npm@%s for the Sanaei frontend build.\n' \
        "${version}" "${MIN_NPM_MAJOR}"
    npm install --global --prefix /usr/local --no-audit --no-fund \
        "npm@${MIN_NPM_MAJOR}" \
        || die "Could not install the required npm version."
    hash -r
fi

check_npm_version
