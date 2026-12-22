//! Daemon log and pid file opens that refuse to follow a symlink.

use std::fs::{File, OpenOptions};
use std::io;
use std::path::Path;

use anyhow::{Context, Result, bail};

/// Open a daemon log or pid file without following a symlink.
///
/// # Parameters
///
/// * `path` - Destination path supplied by `--log-file` or `--pid-file`.
/// * `append` - When `true`, append to an existing regular file. When `false`,
///   truncate it.
///
/// # Returns
///
/// Returns the opened regular file.
///
/// # Errors
///
/// Returns an error when the path is a symlink or not a regular file, or when
/// the file cannot be opened.
///
/// # Examples
///
/// ```ignore
/// let file = open_daemon_output(Path::new("proxlet.log"), true)?;
/// ```
pub(super) fn open_daemon_output(path: &Path, append: bool) -> Result<File> {
    match std::fs::symlink_metadata(path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            bail!("{} is not a regular file", path.display());
        }
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| format!("could not stat {}", path.display()));
        }
    }
    let mut options = OpenOptions::new();
    options.create(true);
    if append {
        options.append(true);
    } else {
        options.write(true).truncate(true);
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NOFOLLOW);
    }
    let file = options.open(path)?;
    if !file.metadata()?.is_file() {
        bail!("{} is not a regular file", path.display());
    }
    Ok(file)
}
