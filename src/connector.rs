//! Upstream connection management for direct and chained proxy traffic.
//!
//! The connector hides direct TCP dialing, HTTP/HTTPS CONNECT, SOCKS5,
//! fakehttp, and SSH upstream setup behind one async `connect` operation.

use std::any::Any;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::task::JoinSet;
use tokio_rustls::TlsConnector;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use url::Url;

use crate::fakehttp;

mod protocol;
mod relay;
mod socks;
mod ssh;
mod upstream;

use protocol::establish_http_tunnel;
use socks::open_socks5;
use ssh::{SshSessions, cached_private_key, open_ssh_channel};
use upstream::{SshAuthenticationMethod, Upstream, add_ca_certificates, parse_upstream};

pub use relay::{relay, relay_with_idle};

/// Async stream requirements shared by all proxlet transport implementations.
pub trait AsyncStream: AsyncRead + AsyncWrite + Unpin + Send + Any {}

impl<T> AsyncStream for T where T: AsyncRead + AsyncWrite + Unpin + Send + Any {}

/// Boxed async stream used when the concrete transport type is selected at runtime.
pub type BoxStream = Box<dyn AsyncStream>;

#[derive(Clone, Debug, Eq, PartialEq)]
/// A network endpoint resolved as host and port.
pub struct Target {
    /// Hostname or IP address.
    pub host: String,
    /// TCP port.
    pub port: u16,
}

impl Target {
    /// Build a target from host and port components.
    ///
    /// # Parameters
    ///
    /// * `host` - Hostname or IP address. A bracketed IPv6 literal such as
    ///   `[::1]` is stored without brackets.
    /// * `port` - TCP port.
    ///
    /// # Returns
    ///
    /// Returns a new [`Target`].
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let target = Target::new("[::1]", 443);
    /// assert_eq!(target.host, "::1");
    /// ```
    pub fn new(host: impl Into<String>, port: u16) -> Self {
        Self {
            host: canonical_host(&host.into()).into_owned(),
            port,
        }
    }

    /// Format the endpoint as an HTTP authority.
    ///
    /// # Parameters
    ///
    /// * `self` - Target to format.
    ///
    /// # Returns
    ///
    /// Returns `host:port`, with IPv6 hosts wrapped in brackets.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    pub fn authority(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Reject text that would break out of an HTTP header line.
    ///
    /// # Parameters
    ///
    /// * `value` - Host or authority that may be spliced into an HTTP request.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when the text contains no control characters.
    ///
    /// # Errors
    ///
    /// Returns an error when the text contains CR, LF, NUL, or another control
    /// character. The error does not include `value`.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// Target::reject_control_chars("example.com")?;
    /// ```
    pub(crate) fn reject_control_chars(value: &str) -> Result<()> {
        if value.chars().any(char::is_control) {
            bail!("host contains a control character");
        }
        Ok(())
    }
}

#[derive(Clone)]
/// Connection factory for direct traffic or a configured upstream proxy chain.
pub struct Connector {
    upstream: Option<Upstream>,
    tls: Arc<ClientConfig>,
    ssh_sessions: Arc<SshSessions>,
    fakehttp_max_frame_size: usize,
    connect_timeout: Duration,
    idle_timeout: Option<Duration>,
}

impl Connector {
    /// Create a connector with the default fakehttp frame size.
    ///
    /// # Parameters
    ///
    /// * `url` - Optional upstream proxy URL.
    /// * `upstream_ca` - Optional CA bundle for HTTPS upstream verification.
    ///
    /// # Returns
    ///
    /// Returns a configured [`Connector`].
    ///
    /// # Errors
    ///
    /// Returns an error when the upstream URL is unsupported, credentials cannot
    /// be decoded, SSH options are invalid, or the CA bundle cannot be loaded.
    pub fn new(url: Option<Url>, upstream_ca: Option<&Path>) -> Result<Self> {
        Self::with_fakehttp_max_frame_size(url, upstream_ca, fakehttp::DEFAULT_MAX_FRAME_SIZE)
    }

    /// Create a connector with an explicit fakehttp frame size.
    ///
    /// # Parameters
    ///
    /// * `url` - Optional upstream proxy URL.
    /// * `upstream_ca` - Optional CA bundle for HTTPS upstream verification.
    /// * `fakehttp_max_frame_size` - Maximum fakehttp payload frame size in bytes.
    ///
    /// # Returns
    ///
    /// Returns a configured [`Connector`].
    ///
    /// # Errors
    ///
    /// Returns an error when upstream parsing or CA loading fails.
    pub fn with_fakehttp_max_frame_size(
        url: Option<Url>,
        upstream_ca: Option<&Path>,
        fakehttp_max_frame_size: usize,
    ) -> Result<Self> {
        let upstream = url.map(parse_upstream).transpose()?;
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(path) = upstream_ca {
            add_ca_certificates(&mut roots, path)?;
        }
        let tls = ClientConfig::builder()
            .with_root_certificates(roots)
            .with_no_client_auth();
        Ok(Self {
            upstream,
            tls: Arc::new(tls),
            ssh_sessions: Arc::new(SshSessions::new()),
            fakehttp_max_frame_size,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            idle_timeout: None,
        })
    }

    /// Load an SSH private key before the listener accepts clients.
    ///
    /// # Returns
    ///
    /// Returns `Ok(())` when no SSH private key is configured or the key is cached.
    ///
    /// # Errors
    ///
    /// Returns an error when the configured SSH private key cannot be loaded.
    ///
    /// # Examples
    ///
    /// ```text
    /// connector.preload().await?;
    /// ```
    pub async fn preload(&self) -> Result<()> {
        let Some(Upstream::Ssh(endpoint)) = &self.upstream else {
            return Ok(());
        };
        let SshAuthenticationMethod::PrivateKey { path, passphrase } = &endpoint.auth.method else {
            return Ok(());
        };
        let mut state = self.ssh_sessions.inner.lock().await;
        cached_private_key(&mut state, path, passphrase.as_deref()).await?;
        Ok(())
    }

    /// Replace the DNS, TCP dial, and handshake deadline.
    ///
    /// # Parameters
    ///
    /// * `self` - Connector to update.
    /// * `timeout` - Per-attempt deadline. This is not an idle timeout for an
    ///   established tunnel.
    ///
    /// # Returns
    ///
    /// Returns the connector with the timeout replaced.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let connector = Connector::new(None, None)?
    ///     .with_connect_timeout(Duration::from_secs(5));
    /// ```
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Self {
        self.connect_timeout = timeout;
        self
    }

    /// Return the configured DNS, dial, and handshake deadline.
    ///
    /// # Returns
    ///
    /// Returns the per-attempt timeout. Established tunnels are not affected.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let timeout = connector.connect_timeout();
    /// ```
    pub fn connect_timeout(&self) -> Duration {
        self.connect_timeout
    }

    /// Replace the idle timeout applied to established tunnels.
    ///
    /// # Parameters
    ///
    /// * `self` - Connector to update.
    /// * `timeout` - Idle deadline. `None` leaves tunnels unbounded.
    ///
    /// # Returns
    ///
    /// Returns the connector with the idle timeout replaced.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let connector = Connector::new(None, None)?
    ///     .with_idle_timeout(Some(Duration::from_secs(60)));
    /// ```
    pub fn with_idle_timeout(mut self, timeout: Option<Duration>) -> Self {
        self.idle_timeout = timeout;
        self
    }

    /// Return the idle timeout applied to established tunnels.
    ///
    /// # Returns
    ///
    /// Returns the idle deadline, or `None` when tunnels are not idle-timed out.
    ///
    /// # Errors
    ///
    /// This function does not return errors.
    ///
    /// # Examples
    ///
    /// ```ignore
    /// let timeout = connector.idle_timeout();
    /// ```
    pub fn idle_timeout(&self) -> Option<Duration> {
        self.idle_timeout
    }

    /// Connect to a target through the configured upstream path.
    ///
    /// # Parameters
    ///
    /// * `self` - Connector configuration and TLS client state.
    /// * `target` - Final destination requested by the client.
    ///
    /// # Returns
    ///
    /// Returns an established bidirectional stream to `target`.
    ///
    /// # Errors
    ///
    /// Returns an error when TCP dialing, TLS negotiation, proxy handshakes,
    /// fakehttp negotiation, or SSH forwarding fails.
    pub async fn connect(&self, target: &Target) -> Result<BoxStream> {
        let timeout = self.connect_timeout;
        match &self.upstream {
            None => Ok(Box::new(connect_tcp(target, timeout).await?)),
            Some(Upstream::Http(endpoint)) => {
                let mut stream: BoxStream = Box::new(connect_tcp(&endpoint.target, timeout).await?);
                establish_http_tunnel(&mut stream, target, endpoint.credentials.as_ref(), timeout)
                    .await?;
                Ok(stream)
            }
            Some(Upstream::Https(endpoint)) => {
                let tcp = connect_tcp(&endpoint.target, timeout).await?;
                let mut stream = self.tls_connect(tcp, &endpoint.target.host).await?;
                establish_http_tunnel(&mut stream, target, endpoint.credentials.as_ref(), timeout)
                    .await?;
                Ok(stream)
            }
            Some(Upstream::Socks5 {
                endpoint,
                remote_dns,
            }) => open_socks5(endpoint, *remote_dns, target, timeout).await,
            Some(Upstream::Ssh(endpoint)) => {
                open_ssh_channel(&self.ssh_sessions, endpoint, target, timeout).await
            }
            Some(Upstream::FakeHttp {
                endpoint,
                aes_secret,
            }) => {
                let stream: BoxStream = Box::new(connect_tcp(&endpoint.target, timeout).await?);
                fakehttp::connect(
                    stream,
                    &endpoint.target,
                    target,
                    aes_secret.as_deref(),
                    self.fakehttp_max_frame_size,
                    timeout,
                )
                .await
            }
        }
    }

    /// Dial a plain HTTP upstream without sending CONNECT.
    ///
    /// # Parameters
    /// * `self` - Connector configuration.
    ///
    /// # Returns
    /// Returns `Ok(None)` when the upstream is not `http://`. Otherwise returns
    /// the connected stream and an optional `Basic` authorization value.
    ///
    /// # Errors
    ///
    /// Returns an error when the upstream TCP dial fails.
    ///
    /// # Examples
    ///
    /// ```text
    /// let opened = connector.open_plain_http_upstream().await?;
    /// ```
    pub async fn open_plain_http_upstream(&self) -> Result<Option<(BoxStream, Option<String>)>> {
        let Some(Upstream::Http(endpoint)) = &self.upstream else {
            return Ok(None);
        };
        let stream: BoxStream =
            Box::new(connect_tcp(&endpoint.target, self.connect_timeout).await?);
        let authorization = endpoint
            .credentials
            .as_ref()
            .map(protocol::proxy_authorization_value);
        Ok(Some((stream, authorization)))
    }

    /// Wrap a TCP stream in TLS for HTTPS upstream proxying.
    ///
    /// # Parameters
    ///
    /// * `self` - Connector containing the client TLS configuration.
    /// * `stream` - Connected TCP stream to the HTTPS proxy.
    /// * `host` - DNS name used for TLS verification.
    ///
    /// # Returns
    ///
    /// Returns a boxed TLS stream.
    ///
    /// # Errors
    ///
    /// Returns an error when the server name is invalid or the TLS handshake
    /// fails.
    async fn tls_connect(&self, stream: TcpStream, host: &str) -> Result<BoxStream> {
        let name = ServerName::try_from(host.to_owned())
            .with_context(|| format!("invalid TLS server name {host}"))?;
        let stream = with_timeout(
            self.connect_timeout,
            "TLS handshake",
            TlsConnector::from(self.tls.clone()).connect(name, stream),
        )
        .await
        .with_context(|| {
            format!("TLS handshake with {host} failed; pass --proxy-ca for a private upstream CA")
        })?;
        Ok(Box::new(stream))
    }
}

/// Strip brackets from an IPv6 literal so DNS and socket APIs can use it.
///
/// # Parameters
///
/// * `host` - Hostname, IPv4 address, IPv6 address, or bracketed IPv6 literal.
///
/// # Returns
///
/// Returns the inner IPv6 text when `host` is a bracketed IPv6 address.
/// Other values are returned unchanged.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// assert_eq!(canonical_host("[::1]"), "::1");
/// assert_eq!(canonical_host("example.com"), "example.com");
/// ```
pub(crate) fn canonical_host(host: &str) -> std::borrow::Cow<'_, str> {
    let Some(inner) = host
        .strip_prefix('[')
        .and_then(|value| value.strip_suffix(']'))
    else {
        return std::borrow::Cow::Borrowed(host);
    };
    if inner.parse::<std::net::Ipv6Addr>().is_ok() {
        std::borrow::Cow::Owned(inner.to_owned())
    } else {
        std::borrow::Cow::Borrowed(host)
    }
}

/// Parse a TCP port that contains only ASCII digits.
///
/// # Parameters
///
/// * `value` - Port text from an authority or URL.
///
/// # Returns
///
/// Returns the port number.
///
/// # Errors
///
/// Returns an error when `value` is empty, contains a non-digit, or does not
/// fit in [`u16`].
///
/// # Examples
///
/// ```ignore
/// assert_eq!(parse_port("443")?, 443);
/// ```
pub(crate) fn parse_port(value: &str) -> Result<u16> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid port");
    }
    value.parse().map_err(|_| anyhow::anyhow!("invalid port"))
}

/// Parse an HTTP status code that is exactly three ASCII digits.
///
/// # Parameters
///
/// * `value` - Status-code field from an HTTP status line.
///
/// # Returns
///
/// Returns the numeric status code.
///
/// # Errors
///
/// Returns an error when `value` is not three ASCII digits.
///
/// # Examples
///
/// ```ignore
/// assert_eq!(parse_status_code("200")?, 200);
/// ```
pub(crate) fn parse_status_code(value: &str) -> Result<u16> {
    if value.len() != 3 || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid HTTP status code");
    }
    value
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid HTTP status code"))
}

/// Parse a decimal integer that contains only ASCII digits.
///
/// # Parameters
///
/// * `value` - Text that must be one or more ASCII digits.
///
/// # Returns
///
/// Returns the parsed integer.
///
/// # Errors
///
/// Returns an error when `value` is empty, contains a non-digit such as `+`,
/// or does not fit in [`u64`].
///
/// # Examples
///
/// ```ignore
/// assert_eq!(parse_digit_u64("5")?, 5);
/// ```
pub(crate) fn parse_digit_u64(value: &str) -> Result<u64> {
    if value.is_empty() || !value.bytes().all(|byte| byte.is_ascii_digit()) {
        bail!("invalid decimal integer");
    }
    value
        .parse()
        .map_err(|_| anyhow::anyhow!("invalid decimal integer"))
}

/// Default deadline for one DNS lookup, one TCP address, or one handshake phase.
pub(crate) const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// Run `fut` and fail when it does not finish within `timeout`.
///
/// # Parameters
///
/// * `timeout` - Deadline for this attempt only.
/// * `what` - Lowercase label included in the timeout error.
/// * `fut` - Operation to bound. Dropping it does not cancel work that the
///   future already spawned.
///
/// # Returns
///
/// Returns the successful value of `fut`.
///
/// # Errors
///
/// Returns `fut`'s error, or `{what} timed out` when the deadline fires.
///
/// # Examples
///
/// ```ignore
/// let stream = with_timeout(timeout, "TCP connect", TcpStream::connect(addr)).await?;
/// ```
pub(crate) async fn with_timeout<T, E>(
    timeout: Duration,
    what: &str,
    fut: impl Future<Output = std::result::Result<T, E>>,
) -> Result<T>
where
    E: Into<anyhow::Error>,
{
    match tokio::time::timeout(timeout, fut).await {
        Ok(Ok(value)) => Ok(value),
        Ok(Err(error)) => Err(error.into()),
        Err(_) => bail!("{what} timed out"),
    }
}

/// Open a direct TCP connection to a target.
///
/// # Parameters
///
/// * `target` - Destination host and port.
/// * `timeout` - Deadline used once for DNS and again for each resolved address.
///
/// # Returns
///
/// Returns an established [`TcpStream`].
///
/// # Errors
///
/// Returns an error when DNS resolution or every TCP attempt fails.
///
/// # Examples
///
/// ```ignore
/// let stream = connect_tcp(&target, Duration::from_secs(10)).await?;
/// ```
async fn connect_tcp(target: &Target, timeout: Duration) -> Result<TcpStream> {
    let addrs = with_timeout(
        timeout,
        "DNS lookup",
        tokio::net::lookup_host((target.host.as_str(), target.port)),
    )
    .await
    .with_context(|| format!("could not resolve {}", target.host))?;
    let addrs: Vec<SocketAddr> = addrs.collect();
    if addrs.is_empty() {
        bail!("could not resolve {}", target.host);
    }
    connect_socket_addrs(addrs, timeout)
        .await
        .with_context(|| format!("could not connect to {}", target.authority()))
}

/// Delay before a second address is dialed while the first is still connecting.
///
/// This is the RFC 8305 "Connection Attempt Delay". It is not the
/// `--connect-timeout` deadline. Each attempt still gets a full `timeout`.
const HAPPY_EYEBALLS_DELAY: Duration = Duration::from_millis(250);

/// Dial addresses without letting one slow family block the other.
///
/// # Parameters
///
/// * `addrs` - Candidate socket addresses. The first address keeps its
///   preference; the other family is interleaved after it.
/// * `timeout` - Deadline for each attempt, measured from when that attempt
///   starts. A timed-out attempt does not consume the next deadline.
///
/// # Returns
///
/// Returns the first established stream with `TCP_NODELAY` enabled.
///
/// # Errors
///
/// Returns the last dial error, or an error when `addrs` is empty.
///
/// # Examples
///
/// ```ignore
/// let stream = connect_socket_addrs([first, second], Duration::from_secs(10)).await?;
/// ```
async fn connect_socket_addrs(
    addrs: impl IntoIterator<Item = SocketAddr>,
    timeout: Duration,
) -> Result<TcpStream> {
    connect_socket_addrs_with(addrs, timeout, TcpStream::connect).await
}

/// Dial `addrs` with `dial`, starting the next address after
/// [`HAPPY_EYEBALLS_DELAY`] or as soon as the current attempt fails.
///
/// # Parameters
///
/// * `addrs` - Candidate socket addresses in caller order.
/// * `timeout` - Per-attempt deadline from the moment that attempt is started.
/// * `dial` - Connect function. `TcpStream::connect` is the production dialer.
///   Tests pass a dialer that stalls one address.
///
/// # Returns
///
/// Returns the first established stream with `TCP_NODELAY` enabled. Later
/// attempts are aborted.
///
/// # Errors
///
/// Returns the last dial error, a task failure, or an error when `addrs` is
/// empty. `TCP_NODELAY` failure fails the whole dial.
///
/// # Examples
///
/// ```ignore
/// let stream = connect_socket_addrs_with(addrs, timeout, TcpStream::connect).await?;
/// ```
async fn connect_socket_addrs_with<F, Fut>(
    addrs: impl IntoIterator<Item = SocketAddr>,
    timeout: Duration,
    dial: F,
) -> Result<TcpStream>
where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let addrs = stagger_families(addrs.into_iter().collect());
    if addrs.is_empty() {
        bail!("no address to dial");
    }
    let mut inflight: JoinSet<Result<TcpStream>> = JoinSet::new();
    let mut last_error = None;
    let mut next = 1;
    start_dial(&mut inflight, addrs[0], timeout, &dial);
    loop {
        if inflight.is_empty() {
            break;
        }
        let start_another = next < addrs.len() && inflight.len() == 1;
        tokio::select! {
            biased;
            joined = inflight.join_next() => {
                match joined {
                    Some(Ok(Ok(stream))) => {
                        enable_tcp_nodelay(&stream)?;
                        inflight.abort_all();
                        return Ok(stream);
                    }
                    Some(Ok(Err(error))) => {
                        last_error = Some(error);
                        if next < addrs.len() {
                            start_dial(&mut inflight, addrs[next], timeout, &dial);
                            next += 1;
                        }
                    }
                    Some(Err(error)) => {
                        last_error = Some(anyhow::anyhow!("connect task failed: {error}"));
                        if next < addrs.len() {
                            start_dial(&mut inflight, addrs[next], timeout, &dial);
                            next += 1;
                        }
                    }
                    None => break,
                }
            }
            _ = tokio::time::sleep(HAPPY_EYEBALLS_DELAY), if start_another => {
                start_dial(&mut inflight, addrs[next], timeout, &dial);
                next += 1;
            }
        }
    }
    match last_error {
        Some(error) => Err(error),
        None => bail!("no address to dial"),
    }
}

/// Put the other address family immediately after the preferred first address.
///
/// # Parameters
///
/// * `addrs` - Addresses in DNS order. The family of `addrs[0]` is preferred.
///
/// # Returns
///
/// Returns one list. After the first address, families alternate, starting
/// with the other family. A single-family list is unchanged.
///
/// # Errors
///
/// This function does not return errors.
///
/// # Examples
///
/// ```ignore
/// let ordered = stagger_families(vec![ipv6, ipv6_next, ipv4]);
/// ```
fn stagger_families(addrs: Vec<SocketAddr>) -> Vec<SocketAddr> {
    if addrs.len() < 2 {
        return addrs;
    }
    let prefer_v6 = addrs[0].is_ipv6();
    let mut preferred = Vec::new();
    let mut other = Vec::new();
    for addr in addrs {
        if addr.is_ipv6() == prefer_v6 {
            preferred.push(addr);
        } else {
            other.push(addr);
        }
    }
    let mut ordered = Vec::with_capacity(preferred.len() + other.len());
    let mut preferred = preferred.into_iter();
    let mut other = other.into_iter();
    if let Some(first) = preferred.next() {
        ordered.push(first);
    }
    loop {
        let mut pushed = false;
        if let Some(addr) = other.next() {
            ordered.push(addr);
            pushed = true;
        }
        if let Some(addr) = preferred.next() {
            ordered.push(addr);
            pushed = true;
        }
        if !pushed {
            break;
        }
    }
    ordered
}

/// Spawn one dial. The per-attempt deadline starts when the task starts.
///
/// # Parameters
///
/// * `inflight` - Set that owns the attempt.
/// * `addr` - Address to pass to `dial`.
/// * `timeout` - Deadline for this attempt only.
/// * `dial` - Connect function used for this address.
///
/// # Returns
///
/// This function does not return a value. The result is taken from `inflight`.
///
/// # Errors
///
/// Dial errors and timeouts are stored in the join set. This function itself
/// does not return them.
///
/// # Examples
///
/// ```ignore
/// start_dial(&mut inflight, addr, timeout, &dial);
/// ```
fn start_dial<F, Fut>(
    inflight: &mut JoinSet<Result<TcpStream>>,
    addr: SocketAddr,
    timeout: Duration,
    dial: &F,
) where
    F: Fn(SocketAddr) -> Fut,
    Fut: Future<Output = io::Result<TcpStream>> + Send + 'static,
{
    let attempt = dial(addr);
    inflight.spawn(async move {
        match tokio::time::timeout(timeout, attempt).await {
            Ok(Ok(stream)) => Ok(stream),
            Ok(Err(error)) => Err(anyhow::Error::from(error)),
            Err(_) => Err(anyhow::anyhow!("connect to {addr} timed out")),
        }
    });
}

/// Disable Nagle on an established TCP socket.
///
/// # Parameters
///
/// * `stream` - Connected TCP socket.
///
/// # Returns
///
/// Returns `Ok(())` after `TCP_NODELAY` is enabled.
///
/// # Errors
///
/// Returns an error when the socket rejects the option.
///
/// # Examples
///
/// ```text
/// enable_tcp_nodelay(&stream)?;
/// ```
pub(crate) fn enable_tcp_nodelay(stream: &TcpStream) -> Result<()> {
    stream
        .set_nodelay(true)
        .context("could not enable TCP_NODELAY")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn new_connector_defaults_to_ten_seconds() {
        let connector = Connector::new(None, None).expect("connector");
        assert_eq!(connector.connect_timeout(), Duration::from_secs(10));
    }

    #[tokio::test]
    async fn preload_opens_a_missing_ssh_private_key() {
        let url = Url::parse("ssh://user@127.0.0.1:22?key=/no/such/proxlet-key").expect("URL");
        let connector = Connector::new(Some(url), None).expect("connector");
        let error = connector.preload().await.expect_err("missing key");
        let text = format!("{error:#}");
        assert!(
            text.contains("could not load SSH private key /no/such/proxlet-key"),
            "{text}"
        );
    }

    #[test]
    fn dial_order_interleaves_the_other_address_family() {
        use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 1);
        let v6_next = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 3);
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 2);
        assert_eq!(
            stagger_families(vec![v6, v6_next, v4]),
            vec![v6, v4, v6_next]
        );
    }

    #[test]
    fn canonical_host_strips_ipv6_brackets() {
        assert_eq!(canonical_host("[::1]"), "::1");
        assert_eq!(canonical_host("::1"), "::1");
        assert_eq!(canonical_host("example.com"), "example.com");
        assert_eq!(Target::new("[::1]", 443).host, "::1");
        assert_eq!(Target::new("[::1]", 443).authority(), "[::1]:443");
    }

    #[test]
    fn parse_port_and_status_reject_a_leading_plus() {
        assert_eq!(parse_port("443").expect("port"), 443);
        assert!(parse_port("+80").is_err());
        assert_eq!(parse_status_code("200").expect("status"), 200);
        assert!(parse_status_code("+200").is_err());
        assert!(parse_status_code("20").is_err());
    }

    #[tokio::test]
    async fn connect_falls_through_a_timed_out_address() {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("listener");
        let local = listener.local_addr().expect("local address");
        let accept = tokio::spawn(async move {
            listener.accept().await.expect("accept");
        });
        let started = std::time::Instant::now();
        // The first address is not contacted. The dialer stalls that exact
        // socket address so the test does not depend on an external blackhole
        // and cannot stall the listener if it happens to use the same port.
        let stalled = SocketAddr::from(([127, 0, 0, 1], 9));
        let stream = connect_socket_addrs_with(
            [stalled, local],
            Duration::from_secs(5),
            move |addr| async move {
                if addr == stalled {
                    std::future::pending::<io::Result<TcpStream>>().await
                } else {
                    TcpStream::connect(addr).await
                }
            },
        )
        .await
        .expect("second address");
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "slow address blocked the next dial for {:?}",
            started.elapsed()
        );
        assert_eq!(stream.peer_addr().expect("peer"), local);
        assert!(stream.nodelay().expect("nodelay"));
        accept.await.expect("accept task");
    }
}
