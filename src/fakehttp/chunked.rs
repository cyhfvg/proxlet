//! HTTP/1.1 chunked body adapter for fakehttp streams.

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::connector::BoxStream;

const MAX_CHUNK_SIZE_LINE: usize = 64;
/// Largest accepted declared chunk size. Must exceed one maximum-size
/// encrypted frame (header + payload + tag) so relayed frames always fit.
const MAX_CHUNK_BYTES: usize = 512 * 1024;
const READ_CHUNK_SIZE: usize = 8192;

/// Wrap a stream so reads and writes operate on HTTP chunk payload bytes.
pub(super) fn chunked_body_stream(stream: BoxStream) -> BoxStream {
    Box::new(ChunkedBodyStream::new(stream))
}

enum ReadState {
    SizeLine(Vec<u8>),
    Data(usize),
    DataCrlf(usize),
    /// Consuming the final CRLF that terminates the zero-length chunk.
    FinalCrlf(usize),
    Done,
}
struct ChunkedBodyStream {
    inner: BoxStream,
    read_state: ReadState,
    write_out: Vec<u8>,
    write_out_start: usize,
    shutdown_chunk_queued: bool,
    /// Write bytes already queued but not yet reported as consumed.
    write_inflight: Option<usize>,
    /// Bytes already read from `inner` and not yet consumed by chunk parsing.
    read_ahead: Vec<u8>,
    read_ahead_start: usize,
}

impl ChunkedBodyStream {
    fn new(inner: BoxStream) -> Self {
        Self {
            inner,
            read_state: ReadState::SizeLine(Vec::with_capacity(16)),
            write_out: Vec::with_capacity(READ_CHUNK_SIZE + 16),
            write_out_start: 0,
            shutdown_chunk_queued: false,
            write_inflight: None,
            read_ahead: Vec::with_capacity(READ_CHUNK_SIZE),
            read_ahead_start: 0,
        }
    }

    /// Return how many read-ahead bytes are still unread.
    ///
    /// # Parameters
    ///
    /// * `self` - Chunked stream.
    ///
    /// # Returns
    ///
    /// Returns the unread read-ahead length.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    fn pending_read_ahead(&self) -> usize {
        self.read_ahead.len() - self.read_ahead_start
    }

    /// Consume up to `max` read-ahead bytes.
    ///
    /// # Parameters
    ///
    /// * `self` - Chunked stream.
    /// * `max` - Maximum bytes to take.
    ///
    /// # Returns
    ///
    /// Returns the consumed bytes.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    fn take_read_ahead(&mut self, max: usize) -> Vec<u8> {
        let available = self.pending_read_ahead().min(max);
        let start = self.read_ahead_start;
        let taken = self.read_ahead[start..start + available].to_vec();
        self.read_ahead_start += available;
        if self.read_ahead_start >= self.read_ahead.len() {
            self.read_ahead.clear();
            self.read_ahead_start = 0;
        }
        taken
    }

    fn pending_write_out(&self) -> usize {
        self.write_out.len() - self.write_out_start
    }

    fn compact_write_out(&mut self) {
        if self.write_out_start == 0 {
            return;
        }
        if self.write_out_start >= self.write_out.len() {
            self.write_out.clear();
            self.write_out_start = 0;
        }
    }

    fn poll_write_pending_once(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        if self.write_out_start >= self.write_out.len() {
            self.compact_write_out();
            return Poll::Ready(Ok(()));
        }

        let this = self.as_mut().get_mut();
        let pending = &this.write_out[this.write_out_start..];
        let written = match Pin::new(&mut this.inner).poll_write(context, pending) {
            Poll::Ready(Ok(0)) => {
                return Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::WriteZero,
                    "chunked body stream write returned zero",
                )));
            }
            Poll::Ready(Ok(written)) => written,
            Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
            Poll::Pending => return Poll::Pending,
        };
        self.write_out_start += written;
        self.compact_write_out();
        Poll::Ready(Ok(()))
    }

    fn poll_flush_pending(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<io::Result<()>> {
        while self.write_out_start < self.write_out.len() {
            match self.as_mut().poll_write_pending_once(context) {
                Poll::Ready(Ok(())) => {}
                other => return other,
            }
        }
        Poll::Ready(Ok(()))
    }

    fn queue_chunk(&mut self, bytes: &[u8]) -> usize {
        let count = bytes.len().min(READ_CHUNK_SIZE);
        // Format the size line into a stack buffer to keep the hot path free
        // of a `format!` allocation per chunk.
        let mut size_line = [0_u8; 20];
        let size_text = Self::format_chunk_size(count, &mut size_line);
        self.write_out.extend_from_slice(size_text);
        self.write_out.extend_from_slice(b"\r\n");
        self.write_out.extend_from_slice(&bytes[..count]);
        self.write_out.extend_from_slice(b"\r\n");
        count
    }

    fn queue_shutdown_chunk(&mut self) {
        if !self.shutdown_chunk_queued {
            self.write_out.extend_from_slice(b"0\r\n\r\n");
            self.shutdown_chunk_queued = true;
        }
    }

    fn poll_read_byte(
        &mut self,
        context: &mut Context<'_>,
        description: &'static str,
    ) -> Poll<io::Result<u8>> {
        if self.pending_read_ahead() == 0 {
            match self.poll_fill_read_ahead(context, description) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }
        Poll::Ready(Ok(self.take_read_ahead(1)[0]))
    }

    /// Fill `read_ahead` from the inner stream.
    ///
    /// # Parameters
    ///
    /// * `self` - Chunked stream with an empty read-ahead buffer.
    /// * `context` - Async task context.
    /// * `description` - EOF error text when the inner stream ends.
    ///
    /// # Returns
    ///
    /// Returns ready after at least one byte is buffered.
    ///
    /// # Errors
    ///
    /// Returns inner-stream errors, or unexpected EOF with `description`.
    fn poll_fill_read_ahead(
        &mut self,
        context: &mut Context<'_>,
        description: &'static str,
    ) -> Poll<io::Result<()>> {
        let mut scratch = [0_u8; READ_CHUNK_SIZE];
        let mut read_buffer = ReadBuf::new(&mut scratch);
        match Pin::new(&mut self.inner).poll_read(context, &mut read_buffer) {
            Poll::Ready(Ok(())) if read_buffer.filled().is_empty() => Poll::Ready(Err(
                io::Error::new(io::ErrorKind::UnexpectedEof, description),
            )),
            Poll::Ready(Ok(())) => {
                self.read_ahead.clear();
                self.read_ahead_start = 0;
                self.read_ahead.extend_from_slice(read_buffer.filled());
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            Poll::Pending => Poll::Pending,
        }
    }

    /// Parse a fakehttp chunk-size line that uses only ASCII hex digits.
    ///
    /// # Parameters
    ///
    /// * `line` - Size line without the trailing CRLF. Chunk extensions after
    ///   `;` are ignored.
    ///
    /// # Returns
    ///
    /// Returns the chunk payload length.
    ///
    /// # Errors
    ///
    /// Returns an error when the line is not UTF-8, the size is empty or not
    /// hex digits, or the size exceeds [`MAX_CHUNK_BYTES`].
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let size = ChunkedBodyStream::parse_chunk_size(b"1a")?;
    /// ```
    fn parse_chunk_size(line: &[u8]) -> io::Result<usize> {
        let text = std::str::from_utf8(line).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "chunk size line is not utf-8")
        })?;
        let size = text.split_once(';').map_or(text, |(size, _)| size).trim();
        if size.is_empty() || !size.bytes().all(|byte| byte.is_ascii_hexdigit()) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid chunk size",
            ));
        }
        let size = usize::from_str_radix(size, 16)
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "invalid chunk size"))?;
        if size > MAX_CHUNK_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "chunk size exceeds the accepted limit",
            ));
        }
        Ok(size)
    }

    /// Format a chunk size as uppercase hexadecimal text in a stack buffer.
    ///
    /// # Parameters
    ///
    /// * `size` - Chunk payload size in bytes.
    /// * `buffer` - Scratch buffer for the formatted digits.
    ///
    /// # Returns
    /// Returns the formatted hexadecimal digit slice.
    ///
    /// # Errors
    /// This function does not return errors.
    fn format_chunk_size(size: usize, buffer: &mut [u8; 20]) -> &mut [u8] {
        const HEX: &[u8; 16] = b"0123456789ABCDEF";
        let mut start = buffer.len();
        let mut value = size;
        loop {
            start -= 1;
            buffer[start] = HEX[value % 16];
            value /= 16;
            if value == 0 {
                break;
            }
        }
        &mut buffer[start..]
    }
}

impl AsyncRead for ChunkedBodyStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let filled_before = buffer.filled().len();
        loop {
            let state = std::mem::replace(&mut self.read_state, ReadState::Done);
            match state {
                ReadState::SizeLine(mut line) => {
                    let byte = match self
                        .as_mut()
                        .get_mut()
                        .poll_read_byte(context, "chunked body ended while reading chunk size")
                    {
                        Poll::Ready(Ok(byte)) => byte,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.read_state = ReadState::SizeLine(line);
                            return Poll::Pending;
                        }
                    };

                    line.push(byte);
                    if line.len() > MAX_CHUNK_SIZE_LINE {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "chunk size line is too long",
                        )));
                    }
                    if line.ends_with(b"\r\n") {
                        line.truncate(line.len() - 2);
                        let size = Self::parse_chunk_size(&line)?;
                        self.read_state = if size == 0 {
                            // The zero-length chunk is followed by a final
                            // CRLF; consume it so the inner stream reaches a
                            // clean boundary before EOF.
                            ReadState::FinalCrlf(0)
                        } else {
                            ReadState::Data(size)
                        };
                    } else {
                        self.read_state = ReadState::SizeLine(line);
                    }
                }
                ReadState::Data(mut remaining) => {
                    if remaining == 0 {
                        self.read_state = ReadState::DataCrlf(0);
                        continue;
                    }
                    if buffer.remaining() == 0 {
                        self.read_state = ReadState::Data(remaining);
                        return Poll::Ready(Ok(()));
                    }

                    if self.pending_read_ahead() > 0 {
                        let take = remaining
                            .min(buffer.remaining())
                            .min(self.pending_read_ahead());
                        let chunk = self.take_read_ahead(take);
                        remaining -= chunk.len();
                        buffer.put_slice(&chunk);
                        self.read_state = ReadState::Data(remaining);
                        if buffer.filled().len() > filled_before {
                            return Poll::Ready(Ok(()));
                        }
                        continue;
                    }
                    let mut scratch = [0_u8; READ_CHUNK_SIZE];
                    let count = remaining.min(buffer.remaining()).min(scratch.len());
                    let mut read_buffer = ReadBuf::new(&mut scratch[..count]);
                    match Pin::new(&mut self.inner).poll_read(context, &mut read_buffer) {
                        Poll::Ready(Ok(())) if read_buffer.filled().is_empty() => {
                            return Poll::Ready(Err(io::Error::new(
                                io::ErrorKind::UnexpectedEof,
                                "chunked body ended while reading chunk data",
                            )));
                        }
                        Poll::Ready(Ok(())) => {
                            let filled = read_buffer.filled();
                            remaining -= filled.len();
                            buffer.put_slice(filled);
                            self.read_state = ReadState::Data(remaining);
                            if buffer.filled().len() > filled_before {
                                return Poll::Ready(Ok(()));
                            }
                        }
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.read_state = ReadState::Data(remaining);
                            return Poll::Pending;
                        }
                    }
                }
                ReadState::DataCrlf(mut offset) => {
                    let byte = match self
                        .as_mut()
                        .get_mut()
                        .poll_read_byte(context, "chunked body ended while reading chunk delimiter")
                    {
                        Poll::Ready(Ok(byte)) => byte,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.read_state = ReadState::DataCrlf(offset);
                            return Poll::Pending;
                        }
                    };
                    let expected = if offset == 0 { b'\r' } else { b'\n' };
                    if byte != expected {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid chunk delimiter",
                        )));
                    }
                    offset += 1;
                    if offset == 2 {
                        self.read_state = ReadState::SizeLine(Vec::with_capacity(16));
                    } else {
                        self.read_state = ReadState::DataCrlf(offset);
                    }
                }
                ReadState::FinalCrlf(mut offset) => {
                    let byte = match self
                        .as_mut()
                        .get_mut()
                        .poll_read_byte(context, "chunked body ended before the final CRLF")
                    {
                        Poll::Ready(Ok(byte)) => byte,
                        Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                        Poll::Pending => {
                            self.read_state = ReadState::FinalCrlf(offset);
                            return Poll::Pending;
                        }
                    };
                    let expected = if offset == 0 { b'\r' } else { b'\n' };
                    if byte != expected {
                        return Poll::Ready(Err(io::Error::new(
                            io::ErrorKind::InvalidData,
                            "invalid final chunk delimiter",
                        )));
                    }
                    offset += 1;
                    if offset == 2 {
                        self.read_state = ReadState::Done;
                    } else {
                        self.read_state = ReadState::FinalCrlf(offset);
                    }
                }
                ReadState::Done => {
                    self.read_state = ReadState::Done;
                    return Poll::Ready(Ok(()));
                }
            }
        }
    }
}

impl AsyncWrite for ChunkedBodyStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        bytes: &[u8],
    ) -> Poll<io::Result<usize>> {
        if bytes.is_empty() {
            return Poll::Ready(Ok(0));
        }
        // A previous write was accepted into the user-space queue but the inner
        // write only partially completed; finish it before claiming more bytes.
        if let Some(accepted) = self.write_inflight.take() {
            match self.as_mut().poll_flush_pending(context) {
                Poll::Ready(Ok(())) => return Poll::Ready(Ok(accepted)),
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => {
                    self.write_inflight = Some(accepted);
                    return Poll::Pending;
                }
            }
        }
        if self.pending_write_out() > 0 {
            match self.as_mut().poll_flush_pending(context) {
                Poll::Ready(Ok(())) => {}
                Poll::Ready(Err(error)) => return Poll::Ready(Err(error)),
                Poll::Pending => return Poll::Pending,
            }
        }

        let accepted = self.queue_chunk(bytes);
        match self.as_mut().poll_write_pending_once(context) {
            Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
            // A short write leaves the chunk queued. Do not report the bytes
            // as accepted until that queue is drained.
            Poll::Pending => {
                self.write_inflight = Some(accepted);
                Poll::Pending
            }
            Poll::Ready(Ok(())) => match self.as_mut().poll_flush_pending(context) {
                Poll::Ready(Ok(())) => Poll::Ready(Ok(accepted)),
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Pending => {
                    self.write_inflight = Some(accepted);
                    Poll::Pending
                }
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush_pending(context) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_flush(context),
            other => other,
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        // Always queue the terminator first: shutdown must complete in two
        // phases (flush queued data, then emit the zero chunk) so the peer
        // never sees a close without the terminating chunk.
        self.queue_shutdown_chunk();
        match self.as_mut().poll_flush_pending(context) {
            Poll::Ready(Ok(())) => Pin::new(&mut self.inner).poll_shutdown(context),
            other => other,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[tokio::test]
    async fn chunked_body_stream_round_trips_payloads() {
        let (left, right) = tokio::io::duplex(4096);
        let mut left = chunked_body_stream(Box::new(left));
        let mut right = chunked_body_stream(Box::new(right));

        left.write_all(b"hello").await.expect("left write");
        left.flush().await.expect("left flush");
        let mut input = [0_u8; 5];
        right.read_exact(&mut input).await.expect("right read");
        assert_eq!(&input, b"hello");

        right.write_all(b"world").await.expect("right write");
        right.flush().await.expect("right flush");
        let mut output = [0_u8; 5];
        left.read_exact(&mut output).await.expect("left read");
        assert_eq!(&output, b"world");
    }
}
