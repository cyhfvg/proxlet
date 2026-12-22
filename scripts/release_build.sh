#!/usr/bin/env bash
# Build proxlet release binaries for macOS, Linux, or Windows.
#
# This does not publish a GitHub release. Tag publishing stays in
# .github/workflows/release.yml. On a host that cannot link Windows MSVC,
# --platform windows exits and names scripts/win_ci_loop.sh.
#
# Project defaults: scripts/ci.env (override with CI_ENV_FILE).
# Example: scripts/release_build.sh --platform macos --platform linux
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

PLATFORMS=()
LOG_FILE=""

usage() {
    cat <<EOF
Usage: ${SCRIPT_NAME} [--platform macos|linux|windows]...

Build locked release binaries. With no --platform, the host platform is used
(Darwin -> macos, Linux -> linux, Windows -> windows).
--help does not create a log file. One invocation writes one private log.

Options:
  --platform <NAME>  macos, linux, or windows. Repeat to build more than one.
  -h, --help         Print this help message.

Platforms:
  macos    Host release build. The host must be Darwin.
  linux    --target x86_64-unknown-linux-musl.
  windows  --target x86_64-pc-windows-msvc, and only on a Windows host.
           Otherwise run scripts/win_ci_loop.sh.

Environment:
  CI_ENV_FILE       Env file to load (default: scripts/ci.env if present).
  RELEASE_LOG_FILE  Log path (default:
                    /tmp/proxlet-release-<UTC yyyymmddThhmmssZ>-<pid>.log).
                    An existing file is not truncated; a sibling path is used.

Examples:
  scripts/release_build.sh
  scripts/release_build.sh --platform macos --platform linux
EOF
}

# Purpose: print one release_build progress line to stdout and append it to LOG_FILE when set.
# Args: $@ message words.
# Stdout: "[release] " plus the message.
# Exits: none unless appending to LOG_FILE fails under set -e.
# Example: log "platform: macos (host release)"
log() {
    printf '[release] %s\n' "$*"
    if [[ -n "${LOG_FILE}" ]]; then
        printf '[release] %s\n' "$*" >> "${LOG_FILE}"
    fi
}

# Purpose: print a release_build error to stderr, append it when LOG_FILE is set, and exit 1.
# Args: $@ error message words.
# Stdout: none. Stderr: "[release] error: " plus the message.
# Exits: 1. A failed log append does not replace this exit.
# Example: die "unknown platform 'plan9'"
die() {
    printf '[release] error: %s\n' "$*" >&2
    if [[ -n "${LOG_FILE}" ]]; then
        printf '[release] error: %s\n' "$*" >> "${LOG_FILE}" || true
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

    printf '[release] error: command failed near line %s (exit %s)\n' \
        "${line_number}" "${exit_code}" >&2
    if [[ -n "${LOG_FILE}" ]]; then
        printf '[release] error: command failed near line %s (exit %s)\n' \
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

# Purpose: append one platform name after rejecting anything outside macos, linux, and windows.
# Args: $1 platform name.
# Stdout: none.
# Exits: 1 on an unknown platform.
# Example: add_platform linux
add_platform() {
    case "$1" in
        macos | linux | windows)
            PLATFORMS+=("$1")
            ;;
        *)
            die "unknown platform '$1'; use macos, linux, or windows"
            ;;
    esac
}

# Purpose: parse release_build arguments into PLATFORMS.
# Args: $@ script arguments.
# Stdout: usage text when --help is passed, then exit 0.
# Exits: 1 on an unknown argument, a missing --platform value, or a bad platform.
# Example: parse_args --platform macos --platform linux
parse_args() {
    while [[ "$#" -gt 0 ]]; do
        case "$1" in
            --platform)
                [[ "$#" -ge 2 ]] || die "--platform requires macos, linux, or windows"
                add_platform "$2"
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

# Purpose: choose the host platform when the user did not pass --platform.
# Args: none. Reads uname and PLATFORMS.
# Stdout: none.
# Exits: 1 when the host is not Darwin, Linux, or Windows and PLATFORMS is empty.
# Example: default_platform
default_platform() {
    if [[ "${#PLATFORMS[@]}" -gt 0 ]]; then
        return 0
    fi
    case "$(uname -s)" in
        Darwin)
            PLATFORMS+=(macos)
            ;;
        Linux)
            PLATFORMS+=(linux)
            ;;
        MINGW* | MSYS* | CYGWIN* | Windows_NT)
            PLATFORMS+=(windows)
            ;;
        *)
            die "unsupported host $(uname -s); pass --platform macos, linux, or windows"
            ;;
    esac
}

# Purpose: cargo-build one release platform and append its transcript to LOG_FILE.
# Args: $1 platform name (macos, linux, or windows).
# Stdout: the cargo transcript.
# Exits: 1 when the platform cannot be linked on this host. Cargo failures exit via the ERR trap.
# Example: build_platform linux
build_platform() {
    local platform="$1"

    case "${platform}" in
        macos)
            if [[ "$(uname -s)" != "Darwin" ]]; then
                die "macos release must be built on Darwin (this host is $(uname -s))"
            fi
            log "platform: macos (host release)"
            set -o pipefail
            cargo build --manifest-path "${MANIFEST_PATH}" --locked --release 2>&1 | tee -a "${LOG_FILE}"
            set +o pipefail
            ;;
        linux)
            log "platform: linux (x86_64-unknown-linux-musl)"
            set -o pipefail
            cargo build --manifest-path "${MANIFEST_PATH}" --locked --release \
                --target x86_64-unknown-linux-musl 2>&1 | tee -a "${LOG_FILE}"
            set +o pipefail
            ;;
        windows)
            case "$(uname -s)" in
                MINGW* | MSYS* | CYGWIN* | Windows_NT)
                    log "platform: windows (x86_64-pc-windows-msvc)"
                    set -o pipefail
                    cargo build --manifest-path "${MANIFEST_PATH}" --locked --release \
                        --target x86_64-pc-windows-msvc 2>&1 | tee -a "${LOG_FILE}"
                    set +o pipefail
                    ;;
                *)
                    die "windows release needs MSVC link.exe. Run scripts/win_ci_loop.sh from this host instead"
                    ;;
            esac
            ;;
        *)
            die "unknown platform: ${platform}"
            ;;
    esac
}

# Purpose: parse arguments, open a per-process log, and build the selected release platforms.
# Args: $@ script arguments (--platform, --help).
# Stdout: progress lines and the merged cargo transcripts.
# Exits: 0 on success, cargo's status on build failure, 1 on usage or an unsupported host/platform.
# Example: main --platform macos
main() {
    local preferred_log claimed_log platform

    parse_args "$@"
    default_platform
    umask 077
    load_ci_env "${SCRIPT_DIR}" || die "failed to load CI env"

    preferred_log="${RELEASE_LOG_FILE:-/tmp/proxlet-release-$(date -u '+%Y%m%dT%H%M%SZ')-$$.log}"
    claimed_log="$(claim_log_file "${preferred_log}")" || die "failed to create log file"
    LOG_FILE="${claimed_log}"
    log "log file: ${LOG_FILE}"

    require_command cargo
    require_command tee
    require_command uname
    [[ -f "${MANIFEST_PATH}" ]] || die "missing manifest: ${MANIFEST_PATH}"

    log "project root: ${PROJECT_ROOT}"
    for platform in "${PLATFORMS[@]}"; do
        build_platform "${platform}"
    done
    log "release build succeeded. Logs: ${LOG_FILE}"
}

main "$@"
