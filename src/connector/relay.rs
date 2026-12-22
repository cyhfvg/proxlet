//! Bidirectional tunnel copy, with an optional idle timeout.

use std::io;
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

use super::BoxStream;

/// Relay bytes bidirectionally between a client stream and a remote stream.
///
/// # Parameters
///
/// * `client` - Client-side stream.
/// * `remote` - Remote target or upstream stream.
///
/// # Returns
///
/// Returns `Ok(())` after both directions finish copying. Buffered writes
/// accepted before `relay` are flushed first so a later `copy_bidirectional`
/// cannot leave them stranded in user space.
///
/// # Errors
///
/// Returns I/O errors from either stream.
pub async fn relay(client: BoxStream, remote: BoxStream) -> io::Result<()> {
    relay_with_idle(client, remote, None).await
}

/// Relay bytes bidirectionally and close the tunnel after an idle period.
///
/// # Parameters
///
/// * `client` - Client-side stream.
/// * `remote` - Remote target or upstream stream.
/// * `idle` - Idle deadline. `None` copies until both sides finish.
///
/// # Returns
///
/// Returns `Ok(())` after both directions finish copying.
///
/// # Errors
///
/// Returns I/O errors from either stream, or `TimedOut` when neither side
/// transfers bytes for `idle`, including a write that cannot finish.
///
/// # Examples
///
/// ```ignore
/// relay_with_idle(client, remote, connector.idle_timeout()).await?;
/// ```
pub async fn relay_with_idle(
    mut client: BoxStream,
    mut remote: BoxStream,
    idle: Option<Duration>,
) -> io::Result<()> {
    client.flush().await?;
    remote.flush().await?;
    match idle {
        None => tokio::io::copy_bidirectional(&mut client, &mut remote)
            .await
            .map(|_| ()),
        Some(idle) => copy_bidirectional_idle(&mut client, &mut remote, idle).await,
    }
}

/// Copy in both directions until EOF or an idle deadline.
///
/// # Parameters
///
/// * `left` - First stream.
/// * `right` - Second stream.
/// * `idle` - Maximum silence between successful reads or writes.
///
/// # Returns
///
/// Returns `Ok(())` after both directions finish.
///
/// # Errors
///
/// Returns I/O errors, or `TimedOut` when no byte moves for `idle`.
async fn copy_bidirectional_idle<L, R>(
    left: &mut L,
    right: &mut R,
    idle: Duration,
) -> io::Result<()>
where
    L: AsyncRead + AsyncWrite + Unpin,
    R: AsyncRead + AsyncWrite + Unpin,
{
    let mut left_buf = [0_u8; 8192];
    let mut right_buf = [0_u8; 8192];
    let mut left_read_done = false;
    let mut right_read_done = false;
    let mut left_shutdown = false;
    let mut right_shutdown = false;
    loop {
        if left_read_done && right_read_done {
            return Ok(());
        }
        tokio::select! {
            result = left.read(&mut left_buf), if !left_read_done => {
                let read = result?;
                if read == 0 {
                    left_read_done = true;
                    if !right_shutdown {
                        idle_shutdown(right, idle).await?;
                        right_shutdown = true;
                    }
                } else {
                    idle_write(right, &left_buf[..read], idle).await?;
                }
            }
            result = right.read(&mut right_buf), if !right_read_done => {
                let read = result?;
                if read == 0 {
                    right_read_done = true;
                    if !left_shutdown {
                        idle_shutdown(left, idle).await?;
                        left_shutdown = true;
                    }
                } else {
                    idle_write(left, &right_buf[..read], idle).await?;
                }
            }
            _ = tokio::time::sleep(idle) => {
                return Err(idle_timeout_error());
            }
        }
    }
}

/// Write and flush `bytes`, failing when the peer stops reading for `idle`.
///
/// # Parameters
///
/// * `stream` - Destination stream.
/// * `bytes` - Bytes to write.
/// * `idle` - Maximum time allowed for the write and flush.
///
/// # Returns
///
/// Returns `Ok(())` after the bytes are flushed.
///
/// # Errors
///
/// Returns I/O errors, or `TimedOut` when no write or flush progress happens
/// for `idle`. A partial write resets the deadline.
async fn idle_write<W>(stream: &mut W, mut bytes: &[u8], idle: Duration) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    while !bytes.is_empty() {
        let written = tokio::time::timeout(idle, stream.write(bytes))
            .await
            .map_err(|_| idle_timeout_error())??;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "tunnel write returned zero",
            ));
        }
        bytes = &bytes[written..];
    }
    tokio::time::timeout(idle, stream.flush())
        .await
        .map_err(|_| idle_timeout_error())?
}

/// Shut down `stream`, failing when the shutdown does not finish in `idle`.
///
/// # Parameters
///
/// * `stream` - Stream to shut down.
/// * `idle` - Maximum time allowed for the shutdown.
///
/// # Returns
///
/// Returns `Ok(())` after shutdown completes.
///
/// # Errors
///
/// Returns I/O errors, or `TimedOut` when shutdown does not finish in `idle`.
async fn idle_shutdown<W>(stream: &mut W, idle: Duration) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    tokio::time::timeout(idle, stream.shutdown())
        .await
        .map_err(|_| idle_timeout_error())?
}

/// Build the idle-timeout I/O error.
///
/// # Parameters
///
/// This function takes no parameters.
///
/// # Returns
///
/// Returns a `TimedOut` error for a silent tunnel.
///
/// # Errors
///
/// This function does not return errors.
fn idle_timeout_error() -> io::Error {
    io::Error::new(io::ErrorKind::TimedOut, "tunnel idle timeout")
}
