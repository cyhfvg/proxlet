//! Bidirectional tunnel copy, with an optional idle timeout.

use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::Instant;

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
        Some(idle) => copy_bidirectional_idle(client, remote, idle).await,
    }
}

/// Copy in both directions until EOF or an idle deadline.
///
/// Each direction runs as its own copy so a slow write cannot stall the
/// reverse path. Shared activity time resets the idle deadline.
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
async fn copy_bidirectional_idle(
    left: BoxStream,
    right: BoxStream,
    idle: Duration,
) -> io::Result<()> {
    let (left_read, left_write) = tokio::io::split(left);
    let (right_read, right_write) = tokio::io::split(right);
    let activity = Arc::new(Mutex::new(Instant::now()));
    let forward = copy_one_way(left_read, right_write, Arc::clone(&activity));
    let reverse = copy_one_way(right_read, left_write, Arc::clone(&activity));
    tokio::select! {
        result = async { tokio::try_join!(forward, reverse) } => {
            result?;
            Ok(())
        }
        () = wait_for_idle(activity, idle) => Err(idle_timeout_error()),
    }
}

/// Copy one direction until EOF, recording relay activity.
///
/// # Parameters
///
/// * `reader` - Source half.
/// * `writer` - Destination half.
/// * `activity` - Shared timestamp of the last successful read or write.
///
/// # Returns
///
/// Returns `Ok(())` after EOF is copied and the destination is shut down.
///
/// # Errors
///
/// Returns I/O errors from the source or destination, or `WriteZero` when a
/// write accepts no bytes.
async fn copy_one_way<R, W>(
    mut reader: R,
    mut writer: W,
    activity: Arc<Mutex<Instant>>,
) -> io::Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let mut buf = [0_u8; 8192];
    loop {
        let read = reader.read(&mut buf).await?;
        touch_activity(&activity);
        if read == 0 {
            writer.shutdown().await?;
            touch_activity(&activity);
            return Ok(());
        }
        write_all_progress(&mut writer, &buf[..read], &activity).await?;
        writer.flush().await?;
        touch_activity(&activity);
    }
}

/// Write `bytes`, recording activity after every partial write.
///
/// # Parameters
///
/// * `writer` - Destination half.
/// * `bytes` - Bytes to write.
/// * `activity` - Shared timestamp of the last successful read or write.
///
/// # Returns
///
/// Returns `Ok(())` after every byte is accepted.
///
/// # Errors
///
/// Returns I/O errors from the destination, or `WriteZero` when a write
/// accepts no bytes.
async fn write_all_progress<W>(
    writer: &mut W,
    mut bytes: &[u8],
    activity: &Mutex<Instant>,
) -> io::Result<()>
where
    W: AsyncWrite + Unpin,
{
    while !bytes.is_empty() {
        let written = writer.write(bytes).await?;
        if written == 0 {
            return Err(io::Error::new(
                io::ErrorKind::WriteZero,
                "tunnel write returned zero",
            ));
        }
        touch_activity(activity);
        bytes = &bytes[written..];
    }
    Ok(())
}

/// Wait until the tunnel has been silent for `idle`.
///
/// # Parameters
///
/// * `activity` - Shared timestamp of the last successful read or write.
/// * `idle` - Maximum silence allowed.
///
/// # Returns
///
/// Returns after the idle deadline passes with no newer activity.
///
/// # Errors
///
/// This function does not return errors.
async fn wait_for_idle(activity: Arc<Mutex<Instant>>, idle: Duration) {
    loop {
        let last = *activity.lock().expect("idle activity clock");
        tokio::time::sleep_until(last + idle).await;
        let latest = *activity.lock().expect("idle activity clock");
        if latest == last {
            return;
        }
    }
}

/// Record that the tunnel just moved bytes.
///
/// # Parameters
///
/// * `activity` - Shared timestamp of the last successful read or write.
///
/// # Returns
///
/// This function does not return a value.
///
/// # Errors
///
/// This function does not return errors.
fn touch_activity(activity: &Mutex<Instant>) {
    *activity.lock().expect("idle activity clock") = Instant::now();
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

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, duplex};

    /// Copy both directions through an idle-timed relay.
    ///
    /// # Parameters
    ///
    /// This function takes no parameters.
    ///
    /// # Returns
    ///
    /// This function does not return a value.
    ///
    /// # Errors
    ///
    /// Panics when the relay drops or rewrites tunnel bytes.
    #[tokio::test]
    async fn idle_relay_copies_both_directions() {
        let (mut client, proxy_client) = duplex(1024);
        let (proxy_remote, mut server) = duplex(1024);
        let relay = tokio::spawn(relay_with_idle(
            Box::new(proxy_client),
            Box::new(proxy_remote),
            Some(Duration::from_secs(2)),
        ));
        client.write_all(b"ping").await.unwrap();
        let mut buf = [0_u8; 4];
        server.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
        server.write_all(b"pong").await.unwrap();
        client.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
        drop(client);
        drop(server);
        relay.await.unwrap().unwrap();
    }

    /// Fail an idle relay when both peers stay silent.
    ///
    /// # Parameters
    ///
    /// This function takes no parameters.
    ///
    /// # Returns
    ///
    /// This function does not return a value.
    ///
    /// # Errors
    ///
    /// Panics when a silent tunnel does not time out.
    #[tokio::test]
    async fn idle_relay_times_out_when_silent() {
        let (_client, proxy_client) = duplex(64);
        let (proxy_remote, _server) = duplex(64);
        let error = relay_with_idle(
            Box::new(proxy_client),
            Box::new(proxy_remote),
            Some(Duration::from_millis(50)),
        )
        .await
        .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::TimedOut);
    }

    /// Keep reverse traffic moving while the forward write is blocked.
    ///
    /// # Parameters
    ///
    /// This function takes no parameters.
    ///
    /// # Returns
    ///
    /// This function does not return a value.
    ///
    /// # Errors
    ///
    /// Panics when reverse bytes stall behind a blocked forward write.
    #[tokio::test]
    async fn slow_write_does_not_block_reverse_traffic() {
        let (client, proxy_client) = duplex(64);
        let (proxy_remote, server) = duplex(64);
        let (mut client_read, mut client_write) = tokio::io::split(client);
        let (mut server_read, mut server_write) = tokio::io::split(server);
        let relay = tokio::spawn(relay_with_idle(
            Box::new(proxy_client),
            Box::new(proxy_remote),
            Some(Duration::from_secs(5)),
        ));
        let writer = tokio::spawn(async move { client_write.write_all(&[7_u8; 4096]).await });
        server_write.write_all(b"pong").await.unwrap();
        let mut buf = [0_u8; 4];
        tokio::time::timeout(Duration::from_secs(1), client_read.read_exact(&mut buf))
            .await
            .expect("reverse traffic stalled behind a blocked write")
            .unwrap();
        assert_eq!(&buf, b"pong");
        let mut sink = vec![0_u8; 4096];
        server_read.read_exact(&mut sink).await.unwrap();
        writer.await.unwrap().unwrap();
        drop(client_read);
        drop(server_read);
        drop(server_write);
        tokio::time::timeout(Duration::from_secs(1), relay)
            .await
            .expect("relay did not finish")
            .unwrap()
            .unwrap();
    }
}
