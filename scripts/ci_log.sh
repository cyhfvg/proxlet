# Shared by the proxlet CI and release scripts. Source this file; do not execute it.
# Bash 3.2 safe: no namerefs, and callers must not use `local var="$(...)"`.

# Purpose: load project CI defaults from CI_ENV_FILE or scripts/ci.env.
# Args: $1 directory that contains ci.env (normally the scripts directory).
# Stdout: none. Stderr: a missing explicit CI_ENV_FILE.
# Exits: 1 when CI_ENV_FILE is set but is not a file. A missing default ci.env is ignored.
# Example: load_ci_env "${SCRIPT_DIR}" || die "failed to load CI env"
load_ci_env() {
    local script_dir="$1"
    local env_file

    if [[ -n "${CI_ENV_FILE:-}" ]]; then
        env_file="${CI_ENV_FILE}"
        if [[ ! -f "${env_file}" ]]; then
            printf 'ci_log: CI_ENV_FILE not found: %s\n' "${env_file}" >&2
            return 1
        fi
    else
        env_file="${script_dir}/ci.env"
        [[ -f "${env_file}" ]] || return 0
    fi
    # shellcheck disable=SC1090
    . "${env_file}"
}

# Purpose: create a mode-0600 log file without truncating an existing path.
# Args: $1 preferred path. A taken path, including one another process just created,
#   gets -<n> before the final extension.
# Stdout: the path this process created. Stderr: a note when the preferred path was taken.
# Exits: 1 when the path is empty, contains a newline, or 1000 siblings are taken.
# Example: LOG_FILE="$(claim_log_file "/tmp/proxlet-win-ci-$(date -u '+%Y%m%dT%H%M%SZ')-$$.log")" || die "failed to create log file"
claim_log_file() {
    local preferred="$1"
    local dir stem ext candidate n

    if [[ -z "${preferred}" ]]; then
        printf 'ci_log: log path is empty\n' >&2
        return 1
    fi
    case "${preferred}" in
        *$'\n'*|*$'\r'*)
            printf 'ci_log: log path must be a single line\n' >&2
            return 1
            ;;
    esac

    dir="$(dirname -- "${preferred}")"
    mkdir -p -- "${dir}" || return 1
    if [[ "$(basename -- "${preferred}")" == *.* ]]; then
        ext=".${preferred##*.}"
        stem="${preferred%.*}"
    else
        ext=""
        stem="${preferred}"
    fi

    candidate="${preferred}"
    n=0
    while true; do
        if [[ "${n}" -gt 0 ]]; then
            candidate="${stem}-${n}${ext}"
        fi
        # noclobber stays inside the subshell so the caller keeps its own shell options.
        # trap - ERR: callers use set -E, and a failed exclusive create must not run on_error.
        # The create is atomic: the loser does not truncate the winner's file.
        if (trap - ERR; set -o noclobber; : > "${candidate}") 2>/dev/null; then
            chmod 600 "${candidate}" || return 1
            if [[ "${n}" -gt 0 ]]; then
                printf 'ci_log: %s exists; using %s\n' "${preferred}" "${candidate}" >&2
            fi
            printf '%s\n' "${candidate}"
            return 0
        fi
        n=$((n + 1))
        if [[ "${n}" -gt 1000 ]]; then
            printf 'ci_log: could not claim a log path near %s\n' "${preferred}" >&2
            return 1
        fi
    done
}
