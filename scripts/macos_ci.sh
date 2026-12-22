#!/usr/bin/env bash
# Run the macOS CI gate on this host.
#
# There is no LAN macOS runner. This script runs the same cargo steps as the
# Linux snapshot workflow (format, Clippy, tests, release build) for the host
# target and writes a private log. It does not push to Gitea. Windows MSVC
# stays in scripts/win_ci_loop.sh. The Linux runner stays in scripts/linux_ci_loop.sh.
#
# Project defaults: scripts/ci.env (override with CI_ENV_FILE).
# Example: scripts/macos_ci.sh
set -Eeuo pipefail

readonly SCRIPT_NAME="$(basename "$0")"
readonly SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
readonly PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/.." && pwd -P)"
readonly MANIFEST_PATH="${PROJECT_ROOT}/Cargo.toml"

# shellcheck disable=SC1091
. "${SCRIPT_DIR}/ci_log.sh"

if [[ -d "${HOME}/.cargo/bin" && ":${PATH}:" != *":${HOME}/.cargo/bin:"* ]]; then
    export PATH="${HOME}/.cargo/bin:${PATH}"
fi

LOG_FILE=""

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME}

Run format, Clippy, tests, and a release build on this host.
--help does not create a log file.

Options:
  -h, --help    Print this help message.

Environment:
  CI_ENV_FILE        Env file to load (default: scripts/ci.env if present).
  MACOS_CI_LOG_FILE  Log path (default:
                     /tmp/proxlet-macos-ci-<UTC yyyymmddThhmmssZ>-<pid>.log).
                     An existing file is not truncated; a sibling path is used.

Exit codes:
  0  Every step succeeded.
  1  A step or the setup failed.

Example:
  scripts/macos_ci.sh
EOF
}

# Purpose: print one macOS CI progress line to stdout and append it to LOG_FILE when set.
# Args: $@ message words.
# Stdout: "[macos_ci] " plus the message.
# Exits: none unless appending to LOG_FILE fails under set -e.
# Example: log "log file: /tmp/proxlet-macos-ci-20261223T000000Z-1.log"
log() {
    printf '[macos_ci] %s\n' "$*"
    if [[ -n "${LOG_FILE}" ]]; then
        printf '[macos_ci] %s\n' "$*" >> "${LOG_FILE}"
    fi
}

# Purpose: print a macOS CI error to stderr, append it when LOG_FILE is set, and exit 1.
# Args: $@ error message words.
# Stdout: none. Stderr: "[macos_ci] error: " plus the message.
# Exits: 1. A failed log append does not replace this exit.
# Example: die "required command not found: cargo"
die() {
    printf '[macos_ci] error: %s\n' "$*" >&2
    if [[ -n "${LOG_FILE}" ]]; then
        printf '[macos_ci] error: %s\n' "$*" >> "${LOG_FILE}" || true
    fi
    exit 1
}

# Purpose: report a failed command from the ERR trap and exit with that command's status.
# Args: $1 line number from LINENO.
# Stdout: none. Stderr: the command-failed line.
# Exits: the failing command's status. Clears the ERR trap first so a log append cannot re-enter.
# Example: trap 'on_error "${LINENO}"' ERR
on_error() {
    local exit_code="$?"
    local line_number="$1"
    trap - ERR

    printf '[macos_ci] error: command failed near line %s (exit %s)\n' \
        "${line_number}" "${exit_code}" >&2
    if [[ -n "${LOG_FILE}" ]]; then
        printf '[macos_ci] error: command failed near line %s (exit %s)\n' \
            "${line_number}" "${exit_code}" >> "${LOG_FILE}" || true
    fi
    exit "${exit_code}"
}

trap 'on_error "${LINENO}"' ERR

# Purpose: exit 1 when a required executable is not on PATH.
# Args: $1 command name.
# Stdout: none.
# Exits: 1 when the command is missing.
# Example: require_command cargo
require_command() {
    command -v "$1" >/dev/null 2>&1 || die "required command not found: $1"
}

# Purpose: run one cargo invocation and append its transcript to LOG_FILE.
# Args: $@ arguments passed to cargo, including a leading subcommand.
# Stdout: the cargo transcript.
# Exits: cargo's status. The ERR trap exits when pipefail is set and cargo fails.
# Example: run_cargo fmt --manifest-path "${MANIFEST_PATH}" --check
run_cargo() {
    log "cargo $*"
    set -o pipefail
    cargo "$@" 2>&1 | tee -a "${LOG_FILE}"
    set +o pipefail
}

# Purpose: parse arguments, open a per-process log, and run the host macOS CI gate.
# Args: $@ script arguments (--help only).
# Stdout: progress lines and the merged cargo transcripts.
# Exits: 0 on success, the failing cargo status on a step failure, 1 on usage or setup errors.
# Example: main
main() {
    local preferred_log claimed_log

    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            -h | --help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument '$1'; use --help to see supported options"
                ;;
        esac
    done

    umask 077
    load_ci_env "${SCRIPT_DIR}" || die "failed to load CI env"
    preferred_log="${MACOS_CI_LOG_FILE:-/tmp/proxlet-macos-ci-$(date -u '+%Y%m%dT%H%M%SZ')-$$.log}"
    claimed_log="$(claim_log_file "${preferred_log}")" || die "failed to create log file"
    LOG_FILE="${claimed_log}"
    log "log file: ${LOG_FILE}"

    require_command cargo
    require_command tee
    [[ -f "${MANIFEST_PATH}" ]] || die "missing manifest: ${MANIFEST_PATH}"
    if [[ "$(uname -s)" != "Darwin" ]]; then
        die "macos CI runs on Darwin (this host is $(uname -s))"
    fi

    log "project root: ${PROJECT_ROOT}"
    run_cargo fmt --manifest-path "${MANIFEST_PATH}" --check
    run_cargo clippy --manifest-path "${MANIFEST_PATH}" --locked --all-targets --all-features -- -D warnings
    run_cargo test --manifest-path "${MANIFEST_PATH}" --locked
    run_cargo build --manifest-path "${MANIFEST_PATH}" --locked --release
    log "macOS CI succeeded. Logs: ${LOG_FILE}"
}

main "$@"
