#!/usr/bin/env bash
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

BUILD_MODE="debug"
TARGET=""
LOG_FILE=""

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME} [OPTIONS]

Build the proxlet binary for local development or a selected Rust target.
--help does not create a log file. Any other invocation writes a private log.

Options:
  --release          Build an optimized release binary.
  --target <TRIPLE>  Build for a Rust target triple.
  -h, --help         Print this help message.

Environment:
  CARGO_TARGET_DIR      Override Cargo output directory.
  CI_ENV_FILE           Env file to load (default: scripts/ci.env if present).
  LOCAL_BUILD_LOG_FILE  Build log path (default:
                        /tmp/proxlet-local-build-<UTC yyyymmddThhmmssZ>-<pid>.log).
                        An existing file is not truncated; a sibling path is used.

Examples:
  scripts/local_build.sh
  scripts/local_build.sh --release
  scripts/local_build.sh --release --target x86_64-unknown-linux-musl

  # target:
  # x86_64-unknown-linux-musl
  # x86_64-pc-windows-msvc
  # aarch64-apple-darwin

EOF
}

# Purpose: print one local_build progress line to stdout and append it to LOG_FILE when set.
# Args: $@ message words.
# Stdout: "[local_build] " plus the message.
# Exits: none unless appending to LOG_FILE fails under set -e.
# Example: log "build mode: debug"
log() {
    printf "[local_build] %s\n" "$*"
    if [[ -n "${LOG_FILE}" ]]; then
        printf "[local_build] %s\n" "$*" >> "${LOG_FILE}"
    fi
}

# Purpose: print a local_build error to stderr, append it when LOG_FILE is set, and exit 1.
# Args: $@ error message words.
# Stdout: none. Stderr: "[local_build] error: " plus the message.
# Exits: 1. A failed log append does not replace this exit.
# Example: die "required command not found: cargo"
die() {
    printf "[local_build] error: %s\n" "$*" >&2
    if [[ -n "${LOG_FILE}" ]]; then
        printf "[local_build] error: %s\n" "$*" >> "${LOG_FILE}" || true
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

    printf "[local_build] error: command failed near line %s (exit %s)\n" \
        "${line_number}" "${exit_code}" >&2
    if [[ -n "${LOG_FILE}" ]]; then
        printf "[local_build] error: command failed near line %s (exit %s)\n" \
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

# Purpose: parse local_build arguments into BUILD_MODE and TARGET.
# Args: $@ script arguments.
# Stdout: usage text when --help is passed, then exit 0.
# Exits: 1 on an unknown argument or a missing --target value.
# Example: parse_args --release --target x86_64-unknown-linux-musl
parse_args() {
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --release)
                BUILD_MODE="release"
                shift
                ;;
            --target)
                [[ "$#" -ge 2 ]] || die "--target requires a Rust target triple"
                TARGET="$2"
                shift 2
                ;;
            -h | --help)
                usage
                exit 0
                ;;
            *)
                die "unknown argument '$1'; use --help to see supported options"
                ;;
        esac
    done
}

# Purpose: parse arguments, open a per-process build log, and run cargo build.
# Args: $@ script arguments (--release, --target, --help).
# Stdout: progress lines and the merged cargo transcript.
# Exits: 0 on success, cargo's status on build failure, 1 on usage or setup errors.
# Example: main --release
main() {
    local preferred_log claimed_log
    local -a cargo_args

    parse_args "$@"
    umask 077
    load_ci_env "${SCRIPT_DIR}" || die "failed to load CI env"

    preferred_log="${LOCAL_BUILD_LOG_FILE:-/tmp/proxlet-local-build-$(date -u '+%Y%m%dT%H%M%SZ')-$$.log}"
    claimed_log="$(claim_log_file "${preferred_log}")" || die "failed to create log file"
    LOG_FILE="${claimed_log}"
    log "log file: ${LOG_FILE}"

    require_command cargo
    require_command tee
    [[ -f "${MANIFEST_PATH}" ]] || die "missing manifest: ${MANIFEST_PATH}"

    cargo_args=(
        build
        --manifest-path "${MANIFEST_PATH}"
        --locked
    )

    if [[ "${BUILD_MODE}" == "release" ]]; then
        cargo_args+=(--release)
    fi
    if [[ -n "${TARGET}" ]]; then
        cargo_args+=(--target "${TARGET}")
    fi

    log "project root: ${PROJECT_ROOT}"
    log "build mode: ${BUILD_MODE}"
    [[ -z "${TARGET}" ]] || log "target: ${TARGET}"
    set -o pipefail
    cargo "${cargo_args[@]}" 2>&1 | tee -a "${LOG_FILE}"
    set +o pipefail
    log "build completed successfully"
}

main "$@"
