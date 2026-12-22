# CI and release scripts

Last updated: 2026-12-23

Local scripts that build proxlet or wait for a LAN Gitea run. GitHub tag
publishing stays in [`.github/workflows/release.yml`](../.github/workflows/release.yml).

## Log files

Each process owns one log. The default path is

`/tmp/proxlet-<role>-<UTC yyyymmddThhmmssZ>-<pid>.log`

`scripts/ci.env` holds those defaults. A variable that is already exported
wins. `CI_ENV_FILE` selects a different file.

`scripts/ci_log.sh` creates the file with mode `0600`. If that path already
exists, including when two processes were given the same path, the loser
does not truncate it. The loser writes a sibling path (`<name>-<n>.log`) and
prints that path. `--help` does not create a file.

## Scripts

| Script | What it does |
| --- | --- |
| `scripts/local_build.sh` | Host or `--target` debug/release build. |
| `scripts/macos_ci.sh` | Host macOS gate: `fmt`, Clippy, tests, release build. Darwin only. |
| `scripts/linux_ci_loop.sh` | Push `ci/snapshot-linux` and wait for the Linux Gitea workflow. |
| `scripts/win_ci_loop.sh` | Push `ci/snapshot` and wait for the Windows Gitea workflow. |
| `scripts/release_build.sh` | Locked release build for `macos`, `linux` (`x86_64-unknown-linux-musl`), and, on Windows only, `windows`. |

macOS cannot link `x86_64-pc-windows-msvc`. `scripts/release_build.sh --platform windows` on Darwin or Linux exits and points at `scripts/win_ci_loop.sh`.

Gitea loops need `GITEA_URL`, `GITEA_USER`, and `GITEA_TOKEN`. The token stays
in the environment. Do not put it in a remote URL or in this repository.

The Windows workflow builds without requiring `sccache`. If the runner has
`sccache` on `PATH`, the job prints its stats. A missing wrapper does not fail
Clippy or the release build.

The Gitea wait loops keep an empty in-progress `conclusion` as its own field.
A missing conclusion does not shift the run URL into the phase column.

The snapshot branch and the cache directory are still shared by every process
of that platform (`~/.cache/proxlet-win-ci`, `~/.cache/proxlet-linux-ci`).
Parallel loops against the same branch can overwrite each other's git snapshot.
Logs no longer share a file. Run one loop per platform at a time when the
result has to match one tree.
