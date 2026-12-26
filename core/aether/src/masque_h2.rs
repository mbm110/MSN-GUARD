use std::net::IpAddr;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::time::{Duration, Instant};

use boring::pkey::PKey;
use boring::ssl::{SslConnector, SslMethod};
use boring::x509::X509;
use bytes::Bytes;
use http::Method;
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};

use crate::consts;
use crate::error::{AetherError, Result};

#[derive(Debug, thiserror::Error)]
pub enum H2Error {
    #[error("h2 verify timeout")]
    VerifyTimeout,
    #[error("h2 connect-ip status {0}")]
    Refused(u16),
}
use crate::fragment::{FragmentConfig, FragmentingStream};
use crate::masque::{self, Capsule, CapsuleParser};
use crate::quic::{AssignedAddr, Control, Internals};
use crate::tls;

/// ALPN: HTTP/2, then HTTP/1.1, as Chrome offers them; the edge picks HTTP/2, which the
/// tunnel speaks.
const H2_ALPN: &[u8] = b"\x02h2\x08http/1.1";

/// The largest DATA frame we let the edge send us. The h2 default is the RFC
/// minimum of 16 KiB, so a fast stream pays four times the frame headers and
/// four times the wakeups it needs to.
const H2_MAX_FRAME_SIZE: u32 = 64 * 1024;

/// How much a single write to the edge may carry. Every capsule sent on its own
/// costs a DATA frame, a TLS record and a TCP segment, which for a 1280-byte
/// packet is mostly overhead, so packets already queued behind one another are
/// gathered up to this much and sent together.
const H2_SEND_BATCH_BYTES: usize = 32 * 1024;

/// How long the tunnel waits, on a clean shutdown, for the send task to put the
/// closing frame on the wire.
const SENDER_CLOSE_GRACE: Duration = Duration::from_millis(250);

/// Whether a handshake that failed with `message` was turned down for its
/// ECHConfigList, which BoringSSL reports as ECH_REJECTED once the handshake that
/// turned it down is over. Only then does it hand out the retry configs the server
/// sent, if any; asked after any other failure, it hands out a placeholder.
fn rejected_ech(message: &str) -> bool {
    message.contains("ECH_REJECTED")
}

struct AbortOnDrop(tokio::task::AbortHandle);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// Everything the send task accepts besides the packets on the outbound queue.
enum SenderMsg {
    /// A capsule that is already framed, used by the data-plane probes.
    Capsule(Bytes),
    /// End the request stream and stop.
    Finish,
}

/// HTTP/2 flow control decides how much data the edge may have in flight toward
/// us before it has to stop and wait for an acknowledgement, which puts a hard
/// ceiling of window / round-trip-time on a download. The h2 crate defaults to
/// the RFC minimum of 64 KiB on both the stream and the connection, and 64 KiB
/// over a 130 ms round trip is about 500 KB/s however fast the line underneath
/// really is. QUIC and WireGuard never run into this because their windows are
/// megabytes wide; this is what puts HTTP/2 on the same footing.
fn h2_builder() -> h2::client::Builder {
    let mut builder = h2::client::Builder::new();
    builder
        .initial_window_size(crate::sysprofile::h2_stream_window_bytes())
        .initial_connection_window_size(crate::sysprofile::h2_connection_window_bytes())
        .max_frame_size(H2_MAX_FRAME_SIZE);
    builder
}

pub struct H2TunnelConfig {
    pub peer: SocketAddr,
    pub sni: String,
    pub authority: String,
    pub path: String,
    pub cert_pem: Vec<u8>,
    pub key_pem: Vec<u8>,
    pub local_ipv4: Ipv4Addr,
    pub quiet: bool,
    pub pin_endpoint: bool,
    pub expected_pins: &'static [crate::consts::Pin],
    /// The ECHConfigList the handshake offers: the session's, see `tls::session_ech`, or
    /// none, as on the inner hop of masque-in-masque, which rides inside the outer one.
    pub ech_config_list: Option<Vec<u8>>,
    /// The socket's own byte counts for this connection, when the caller wants
    /// them: the keepalive's proof is then a line in the log that says how many
    /// bytes left and how many came back around the PING, instead of a claim.
    pub wire: Option<std::sync::Arc<crate::fragment::WireStats>>,
    /// A race candidate is ready when the connect request is accepted — the
    /// handshake, the pin and the 200 — without waiting for a probe round-trip.
    pub accept_on_connect: bool,
    /// The TLS fingerprint snapshot this tunnel uses: a race candidate carries
    /// the one snapshot of its round, so the h2 candidates send the same
    /// ClientHello shape as the h3 ones; `None` reads the options fresh.
    pub fingerprint: Option<tls::Fingerprint>,
}

fn log_or_debug(quiet: bool, msg: String) {
    if quiet {
        log::debug!("{msg}");
    } else {
        log::info!("{msg}");
    }
}

const DATA_PROBE_RESEND: Duration = Duration::from_millis(700);

fn data_probe(local: Ipv4Addr) -> Bytes {
    Bytes::from(masque::encode_datagram_capsule(
        &masque::build_dns_probe_packet(local),
    ))
}

fn h2_keepalive_interval() -> Duration {
    let secs = crate::settings::var("AETHER_MASQUE_H2_KEEPALIVE_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(15);
    Duration::from_secs(secs)
}

fn h2_keepalive_timeout() -> Duration {
    let secs = crate::settings::var("AETHER_MASQUE_H2_KEEPALIVE_TIMEOUT_SECS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .filter(|&v| v > 0)
        .map(|v| v.min(86_400))
        .unwrap_or(20);
    Duration::from_secs(secs)
}

pub fn enabled() -> bool {
    match crate::settings::var("AETHER_MASQUE_HTTP2") {
        Ok(v) => {
            let v = v.trim().to_lowercase();
            v == "1" || v == "true" || v == "h2" || v == "yes" || v == "on"
        }
        Err(_) => false,
    }
}

pub fn h2_peer(quic_peer: SocketAddr) -> SocketAddr {
    if let Ok(v) = crate::settings::var("AETHER_MASQUE_H2_PEER") {
        if let Ok(addr) = v.trim().parse::<SocketAddr>() {
            return addr;
        }
    }
    quic_peer
}

fn build_tls(cfg: &H2TunnelConfig) -> Result<boring::ssl::ConnectConfiguration> {
    let mut builder =
        SslConnector::builder(SslMethod::tls()).map_err(|e| AetherError::Tls(e.to_string()))?;

    // The core's TLS fingerprint, with what the TLS options change of it: the
    // snapshot the round pinned, or the options read fresh here.
    let fingerprint = cfg
        .fingerprint
        .clone()
        .unwrap_or_else(tls::Fingerprint::configured);
    fingerprint.apply(&mut builder, H2_ALPN)?;

    let cert = X509::from_pem(&cfg.cert_pem).map_err(|e| AetherError::Tls(e.to_string()))?;
    let key =
        PKey::private_key_from_pem(&cfg.key_pem).map_err(|e| AetherError::Tls(e.to_string()))?;
    builder
        .set_certificate(&cert)
        .map_err(|e| AetherError::Tls(e.to_string()))?;
    builder
        .set_private_key(&key)
        .map_err(|e| AetherError::Tls(e.to_string()))?;

    tls::install_verification(&mut builder, cfg.pin_endpoint, cfg.expected_pins)?;

    let connector = builder.build();
    let mut config = connector
        .configure()
        .map_err(|e| AetherError::Tls(e.to_string()))?;

    config.set_verify_hostname(false);
    config.set_use_server_name_indication(true);
    fingerprint.prepare(&mut config, H2_ALPN)?;

    Ok(config)
}

fn build_connect_request(cfg: &H2TunnelConfig) -> Result<http::Request<()>> {
    let authority = format!("{}:443", cfg.authority);
    let uri = format!("https://{}", authority);
    http::Request::builder()
        .method(Method::CONNECT)
        .uri(uri)
        .header("cf-connect-proto", consts::CF_CONNECT_PROTOCOL)
        .header("pq-enabled", "false")
        .header("user-agent", "")
        .body(())
        .map_err(|e| AetherError::Masque(format!("build request: {e}")))
}

pub async fn dial(peer: std::net::SocketAddr) -> Result<TcpStream> {
    match crate::upstream::configured() {
        Some(proxy) if !crate::routing::is_private(peer.ip()) => proxy.connect(peer).await,
        _ => crate::egress::tcp_connect(peer)
            .await
            .map_err(AetherError::Io),
    }
}

/// Opens the TLS connection the HTTP/2 carrier runs on: dials the peer and shakes
/// hands, offering the ECHConfigList of `cfg` when it has one. A server that turns that
/// config down hands back the one it holds now; the handshake is made once more with
/// it, and later handshakes of the session offer it as well, on either carrier.
async fn connect_tls(
    cfg: &H2TunnelConfig,
    fragment: FragmentConfig,
) -> Result<tokio_boring::SslStream<FragmentingStream<TcpStream>>> {
    let mut ech = cfg.ech_config_list.clone();
    let mut retried = false;
    loop {
        let mut tls_config = build_tls(cfg)?;
        if let Some(list) = &ech {
            // BoringSSL takes a key it offers nothing from, and the name would go in the clear.
            tls::ensure_offerable(list)?;
            tls_config
                .set_ech_config_list(list)
                .map_err(|e| AetherError::Tls(format!("h2 ech config: {e}")))?;
        }
        let tcp = dial(cfg.peer).await?;
        let _ = tcp.set_nodelay(true);
        // A counted stream where the caller asked for the socket's own numbers,
        // so a keepalive can be dated on the wire and not only in the state machine.
        let stream = match cfg.wire.clone() {
            Some(stats) => FragmentingStream::counting(tcp, fragment, stats),
            None => FragmentingStream::new(tcp, fragment),
        };
        match tokio_boring::connect(tls_config, &cfg.sni, stream).await {
            Ok(tls) => {
                if ech.is_some() {
                    // Nothing goes over a handshake that went without the key it was given.
                    if !tls.ssl().ech_accepted() {
                        return Err(AetherError::Ech("the handshake went without ECH".into()));
                    }
                    log_or_debug(cfg.quiet, "[h2] ech accepted".to_string());
                }
                return Ok(tls);
            }
            Err(e) => {
                let message = e.to_string();
                let retry = if !retried && ech.is_some() && rejected_ech(&message) {
                    e.ssl()
                        .and_then(|ssl| ssl.get_ech_retry_configs())
                        .filter(|configs| !configs.is_empty())
                        .and_then(tls::usable_retry)
                } else {
                    None
                };
                let Some(retry) = retry else {
                    return Err(AetherError::Tls(format!("h2 tls handshake: {message}")));
                };
                log_or_debug(
                    cfg.quiet,
                    format!(
                        "[h2] ech_required: retrying the handshake with the server's retry_configs ({} bytes)",
                        retry.len()
                    ),
                );
                tls::adopt_ech_retry(&retry);
                ech = Some(retry);
                retried = true;
            }
        }
    }
}

struct ConnectIp {
    response: http::Response<h2::RecvStream>,
    send_stream: h2::SendStream<Bytes>,
    ping_pong: h2::PingPong,
    _driver: AbortOnDrop,
}

const CONNECT_IP_TRIES: usize = 4;

async fn connect_ip(cfg: &H2TunnelConfig, fragment: FragmentConfig) -> Result<ConnectIp> {
    let mut tries = 1;
    loop {
        match try_connect_ip(cfg, fragment).await {
            Err(e) if tries < CONNECT_IP_TRIES && from_a_server_without_masque(&e) => {
                tries += 1;
                log::debug!(
                    "[h2] {} answered from a server without masque ({e}); connecting again, try {tries}",
                    cfg.peer
                );
            }
            outcome => return outcome,
        }
    }
}

fn from_a_server_without_masque(error: &AetherError) -> bool {
    match error {
        AetherError::MasqueH2(H2Error::Refused(status)) => *status == 400,
        AetherError::Tls(reason) => reason.contains("CERTIFICATE_VERIFY_FAILED"),
        _ => false,
    }
}

async fn try_connect_ip(cfg: &H2TunnelConfig, fragment: FragmentConfig) -> Result<ConnectIp> {
    let tls = connect_tls(cfg, fragment).await?;
    log_or_debug(
        cfg.quiet,
        format!(
            "[h2] tls established; alpn={}",
            String::from_utf8_lossy(tls.ssl().selected_alpn_protocol().unwrap_or(b""))
        ),
    );

    let (h2, mut connection) = h2_builder()
        .handshake(tls)
        .await
        .map_err(|e| AetherError::Masque(format!("h2 handshake: {e}")))?;

    // Worth saying out loud: this is the ceiling on a download, at
    // window / round-trip-time, and it is the first thing to look at when the
    // HTTP/2 carrier is slower than the line underneath it.
    log_or_debug(
        cfg.quiet,
        format!(
            "[h2] flow control: stream window {}KB, connection window {}KB, max frame {}KB",
            crate::sysprofile::h2_stream_window_bytes() / 1024,
            crate::sysprofile::h2_connection_window_bytes() / 1024,
            H2_MAX_FRAME_SIZE / 1024,
        ),
    );

    let ping_pong = connection
        .ping_pong()
        .ok_or_else(|| AetherError::Masque("h2 connection does not support ping".into()))?;

    let driver = tokio::spawn(async move {
        if let Err(e) = connection.await {
            log::debug!("[h2] connection driver ended: {e}");
        }
    });
    let _driver = AbortOnDrop(driver.abort_handle());

    let mut h2 = h2
        .ready()
        .await
        .map_err(|e| AetherError::Masque(format!("h2 ready: {e}")))?;

    let (response, send_stream) = h2
        .send_request(build_connect_request(cfg)?, false)
        .map_err(|e| AetherError::Masque(format!("send_request: {e}")))?;
    log_or_debug(
        cfg.quiet,
        format!("[h2] connect-ip request sent to {}", cfg.authority),
    );

    let response = response
        .await
        .map_err(|e| AetherError::Masque(format!("await response: {e}")))?;
    let status = response.status();
    log_or_debug(
        cfg.quiet,
        format!("[h2] connect-ip status: {}", status.as_u16()),
    );
    if !status.is_success() {
        return Err(H2Error::Refused(status.as_u16()).into());
    }

    Ok(ConnectIp {
        response,
        send_stream,
        ping_pong,
        _driver,
    })
}

/// How long a name's proof can take: the handshake and data check the scan
/// already allows (`per_probe`), then the keepalive's own due and the window it
/// has to answer in. Every number is the engine's, none is new.
pub fn prove_timeout(per_probe: Duration) -> Duration {
    per_probe + h2_keepalive_interval() + h2_keepalive_timeout()
}

pub async fn verify_h2(cfg: &H2TunnelConfig, timeout: Duration) -> Result<Duration> {
    verify_h2_inner(cfg, timeout, false).await
}

/// The same check, and then the keepalive a name has to survive to be worth
/// keeping: the tunnel stays up to the keepalive interval's due, the edge answers
/// that PING inside its own timeout, and a datagram still comes back afterwards.
///
/// This is the proof the live tunnel's own keepalive makes (`run`), taken here so
/// a name can be judged against one gateway without a live tunnel of its own.
pub async fn prove_h2(cfg: &H2TunnelConfig, timeout: Duration) -> Result<Duration> {
    verify_h2_inner(cfg, timeout, true).await
}

async fn verify_h2_inner(cfg: &H2TunnelConfig, timeout: Duration, prove: bool) -> Result<Duration> {
    let start = Instant::now();
    let data_check = masque::data_check_enabled();

    let attempt = async {
        let ConnectIp {
            response,
            mut send_stream,
            mut ping_pong,
            _driver,
        } = connect_ip(cfg, FragmentConfig::from_env()).await?;

        if !data_check {
            return Ok(());
        }

        let mut recv_body = response.into_body();
        let mut capsules = CapsuleParser::new();
        send_capsule(&mut send_stream, data_probe(cfg.local_ipv4)).await?;

        let mut probe_successes: u32 = 0;
        let mut resend = tokio::time::interval(DATA_PROBE_RESEND);
        resend.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
        resend.tick().await;

        loop {
            tokio::select! {
                biased;

                data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)) => {
                    match data {
                        Some(Ok(chunk)) => {
                            let _ = recv_body.flow_control().release_capacity(chunk.len());
                            capsules.push(&chunk);
                            loop {
                                match capsules.next_capsule() {
                                    Ok(Some(Capsule::Datagram(_))) => {
                                        probe_successes += 1;
                                        if probe_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                            if !prove {
                                                return Ok(());
                                            }
                                            return survive_a_keepalive(
                                                cfg, &mut ping_pong, &mut send_stream, &mut recv_body,
                                                &mut capsules,
                                            )
                                            .await;
                                        }
                                        send_capsule(&mut send_stream, data_probe(cfg.local_ipv4)).await?;
                                        resend.reset();
                                    }
                                    Ok(Some(_)) => continue,
                                    Ok(None) => break,
                                    Err(_) => break,
                                }
                            }
                        }
                        Some(Err(e)) => {
                            return Err(AetherError::Masque(format!("h2 body: {e}")));
                        }
                        None => {
                            return Err(AetherError::Masque("h2 stream closed before data".into()));
                        }
                    }
                }

                _ = resend.tick() => {
                    send_capsule(&mut send_stream, data_probe(cfg.local_ipv4)).await?;
                }
            }
        }
    };

    match tokio::time::timeout(timeout, attempt).await {
        Ok(Ok(())) => Ok(start.elapsed()),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(H2Error::VerifyTimeout.into()),
    }
}

/// What crossed the socket since `before`, as a phrase the log can carry.
///
/// A connection whose stream was never asked to count says exactly that, rather
/// than reporting two zeroes as if the wire had been watched and stayed empty.
fn wire_since(
    wire: &Option<std::sync::Arc<crate::fragment::WireStats>>,
    before: Option<(u64, u64)>,
) -> String {
    match (wire.as_ref(), before) {
        (Some(stats), Some(before)) => {
            let (out, down) = stats.totals();
            format!(
                "{} byte(s) left the socket and {} came back",
                out.saturating_sub(before.0),
                down.saturating_sub(before.1)
            )
        }
        _ => "socket byte counts were not taken on this connection".to_string(),
    }
}

/// The keepalive half of a proof: wait out the interval's due, require the PING
/// to be answered inside the timeout, and then require a datagram to come back —
/// the same evidence the live tunnel's own keepalive accepts, taken on the same
/// frames, from the same clocks.
async fn survive_a_keepalive(
    cfg: &H2TunnelConfig,
    ping_pong: &mut h2::PingPong,
    send_stream: &mut h2::SendStream<Bytes>,
    recv_body: &mut h2::RecvStream,
    capsules: &mut CapsuleParser,
) -> Result<()> {
    let period = h2_keepalive_interval();
    let answer_window = h2_keepalive_timeout();
    tokio::time::sleep_until(tokio::time::Instant::from_std(Instant::now() + period)).await;
    // The socket's own counts, taken before the frame is queued, so the line after
    // this one can say what left and what came back instead of guessing.
    let wire = cfg.wire.clone();
    let before = wire.as_ref().map(|w| w.totals());
    ping_pong
        .send_ping(h2::Ping::opaque())
        .map_err(|e| AetherError::Masque(format!("h2 keepalive: {e}")))?;
    let sent_at = Instant::now();
    log::info!(
        "[h2] proof keepalive PING queued to {} — waiting {:?} for the edge's ACK",
        cfg.peer,
        answer_window
    );
    let deadline = tokio::time::Instant::from_std(Instant::now() + answer_window);
    tokio::select! {
        pong = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)) => {
            pong.map_err(|e| AetherError::Masque(format!("h2 keepalive: {e}")))?;
            log::info!(
                "[h2] proof keepalive PONG from {} after {:?}: {} since the PING was queued",
                cfg.peer,
                sent_at.elapsed(),
                wire_since(&wire, before)
            );
        }
        data = std::future::poll_fn(|cx| recv_body.poll_data(cx)) => {
            // The live tunnel does not treat a missing ACK as a dead session when
            // payload still crosses (`run`, the `capsules_since_ping` arm); the
            // proof reads the same evidence from the same stream, so a name it
            // passes and a name the tunnel keeps are the same name.
            match data {
                Some(Ok(chunk)) => {
                    let _ = recv_body.flow_control().release_capacity(chunk.len());
                    capsules.push(&chunk);
                    log::warn!(
                        "[h2] proof keepalive PING to {} was not answered, but {} byte(s) came back through the tunnel — the session is carrying, not silent",
                        cfg.peer,
                        chunk.len()
                    );
                }
                Some(Err(e)) => {
                    return Err(AetherError::Masque(format!("h2 keepalive: {e}")));
                }
                None => {
                    return Err(AetherError::Masque(
                        "h2 keepalive: the stream closed while the ACK was owed".into(),
                    ));
                }
            }
        }
        _ = tokio::time::sleep_until(deadline) => {
            log::warn!(
                "[h2] proof keepalive PING to {} went unanswered for {:?}: {} in that window",
                cfg.peer,
                sent_at.elapsed(),
                wire_since(&wire, before)
            );
            return Err(AetherError::Masque("h2 keepalive timeout".into()));
        }
    }
    send_capsule(send_stream, data_probe(cfg.local_ipv4)).await?;
    loop {
        tokio::select! {
            data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)) => {
                match data {
                    Some(Ok(chunk)) => {
                        let _ = recv_body.flow_control().release_capacity(chunk.len());
                        capsules.push(&chunk);
                        loop {
                            match capsules.next_capsule() {
                                Ok(Some(Capsule::Datagram(_))) => return Ok(()),
                                Ok(Some(_)) => continue,
                                Ok(None) => break,
                                Err(_) => break,
                            }
                        }
                    }
                    _ => {
                        return Err(AetherError::Masque(
                            "h2 stream closed after the keepalive".into(),
                        ));
                    }
                }
            }
            _ = tokio::time::sleep_until(deadline) => {
                return Err(AetherError::Masque("no traffic back after the answer".into()));
            }
        }
    }
}

async fn sleep_until_deadline(deadline: Option<Instant>) {
    match deadline {
        Some(at) => tokio::time::sleep_until(tokio::time::Instant::from_std(at)).await,
        None => std::future::pending().await,
    }
}

pub async fn run(
    cfg: H2TunnelConfig,
    internals: Internals,
    addr_tx: Option<mpsc::Sender<AssignedAddr>>,
    ready_tx: Option<oneshot::Sender<()>>,
) -> Result<()> {
    let (outbound_rx, inbound_tx, mut ctrl_rx) = internals.into_parts();
    let quiet = cfg.quiet;
    let data_check = masque::data_check_enabled() && !cfg.accept_on_connect;
    let mut ready_tx = ready_tx;
    let mut ready_fired = false;
    let mut validate_successes: u32 = 0;

    log_or_debug(quiet, format!("[h2] connecting tcp to {}", cfg.peer));

    let frag_cfg = FragmentConfig::from_env();
    if frag_cfg.enabled {
        log_or_debug(
            quiet,
            format!(
                "[h2] fragmenting client hello: size={}..{} delay={}..{}ms",
                frag_cfg.size_min, frag_cfg.size_max, frag_cfg.delay_min_ms, frag_cfg.delay_max_ms
            ),
        );
    }

    let ConnectIp {
        response,
        send_stream,
        mut ping_pong,
        _driver,
    } = connect_ip(&cfg, frag_cfg).await?;

    let mut recv_body = response.into_body();
    let mut capsules = CapsuleParser::new();

    // Sending gets a task of its own. Kept in the receive loop, a send that has
    // to wait for the edge's window to open would stop poll_data from being
    // polled as well, so a busy upload would stall the download alongside it.
    let (sender_tx, sender_rx) = mpsc::channel::<SenderMsg>(16);
    let (outcome_tx, mut sender_outcome) = oneshot::channel::<Result<()>>();
    let sender_task = tokio::spawn(async move {
        let _ = outcome_tx.send(pump_outbound(send_stream, outbound_rx, sender_rx).await);
    });
    let _sender_guard = AbortOnDrop(sender_task.abort_handle());

    let mut validate_deadline: Option<Instant> = None;
    if data_check {
        if sender_tx
            .send(SenderMsg::Capsule(data_probe(cfg.local_ipv4)))
            .await
            .is_err()
        {
            log::debug!("[h2] initial data-plane probe: the send path is gone");
        }
        validate_deadline = Some(Instant::now() + masque::validation_timeout());
        log_or_debug(
            quiet,
            "[h2] validating data-plane (end-to-end probe) before exposing socks5".to_string(),
        );
    } else if !ready_fired {
        ready_fired = true;
        if let Some(tx) = ready_tx.take() {
            let _ = tx.send(());
        }
    }

    let mut probe_interval = tokio::time::interval(DATA_PROBE_RESEND);
    probe_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);

    let keepalive_period = h2_keepalive_interval();
    // The tick this interval fires on creation is not the keepalive a name has to
    // answer: a tunnel that answers a PING the instant it comes up can still go
    // silent a whole period later — the field log's stall landed one keepalive
    // after ready, not on the first one. The ping that counts is the one due a
    // full period AFTER the tunnel is up, so the due is stamped when it is, and a
    // tunnel that was already up before this point is stamped here.
    let mut keepalive_due: Option<Instant> = if ready_fired {
        Some(Instant::now() + keepalive_period)
    } else {
        None
    };
    let mut awaiting_pong = false;
    let mut pong_deadline: Option<Instant> = None;
    let keepalive_timeout = h2_keepalive_timeout();
    // The keepalive's own record, so the log answers "did it go, and did the edge
    // answer?" instead of only saying "stalled" twenty seconds later.
    let mut ping_sent_at: Option<Instant> = None;
    // The socket's own counts when the PING was queued, so the answer and the
    // silence both come with the bytes that left and came back around it.
    let mut ping_wire_before: Option<(u64, u64)> = None;
    let wire = cfg.wire.clone();
    // Capsules that came back through the tunnel while the PING was waiting for
    // its ACK. An HTTP/2 PING ACK is the edge's courtesy; payload coming back is
    // the tunnel itself working. Silence on the PING with data still flowing is
    // not a dead tunnel, and must not be treated as one.
    let mut capsules_since_ping: u64 = 0;

    loop {
        if data_check && !ready_fired {
            if let Some(dl) = validate_deadline {
                if Instant::now() >= dl {
                    log::warn!(
                        "[h2] data-plane validation timed out; edge accepts control but drops traffic"
                    );
                    close_sender(&sender_tx, &mut sender_outcome).await;
                    return Err(AetherError::Masque(
                        "h2 data-plane validation timeout (handshake ok, no traffic)".into(),
                    ));
                }
            }
        }

        if let Some(dl) = pong_deadline {
            if Instant::now() >= dl {
                let waited = ping_sent_at
                    .map(|at| at.elapsed())
                    .unwrap_or(keepalive_timeout);
                if capsules_since_ping > 0 {
                    // The PING went out, no ACK came back, and payload still
                    // crossed the tunnel in that window: the session is alive.
                    // A missing ACK on a carrying tunnel is not a stall, and the
                    // next due asks again.
                    log::warn!(
                        "[h2] keepalive PING to {} went out {:?} ago, no PONG came back, but {} capsule(s) crossed the tunnel in that window; session is alive, asking again on the next due",
                        cfg.peer,
                        waited,
                        capsules_since_ping
                    );
                    awaiting_pong = false;
                    pong_deadline = None;
                    ping_sent_at = None;
                    capsules_since_ping = 0;
                } else {
                    log::warn!(
                        "[h2] keepalive PING to {} went out {:?} ago and nothing came back — no PONG, no payload; {} since it was queued; the edge is silent, closing",
                        cfg.peer,
                        waited,
                        wire_since(&wire, ping_wire_before)
                    );
                    crate::sni::keepalive_lost();
                    close_sender(&sender_tx, &mut sender_outcome).await;
                    return Err(AetherError::Masque("h2 keepalive timeout".into()));
                }
            }
        }

        tokio::select! {
            biased;

            _ = sleep_until_deadline(keepalive_due), if ready_fired && !awaiting_pong => {
                match ping_pong.send_ping(h2::Ping::opaque()) {
                    Ok(()) => {
                        awaiting_pong = true;
                        let sent = Instant::now();
                        ping_wire_before = wire.as_ref().map(|w| w.totals());
                        pong_deadline = Some(sent + keepalive_timeout);
                        keepalive_due = Some(sent + keepalive_period);
                        ping_sent_at = Some(sent);
                        capsules_since_ping = 0;
                        // The frame is queued on the live h2 connection here,
                        // and the connection's own driver task (spawned with the
                        // handshake) is what writes it to the TLS stream. Saying
                        // "sent" and the window makes the round trip readable in
                        // the log: this line, then the PONG line, or the timeout
                        // line below.
                        log::info!(
                            "[h2] keepalive PING sent to {} — waiting {:?} for the edge's ACK",
                            cfg.peer,
                            keepalive_timeout
                        );
                    }
                    Err(e) => log::warn!("[h2] keepalive PING could not be queued: {e}"),
                }
            }

            pong = std::future::poll_fn(|cx| ping_pong.poll_pong(cx)), if awaiting_pong => {
                match pong {
                    Ok(_) => {
                        awaiting_pong = false;
                        pong_deadline = None;
                        let answered_after = ping_sent_at.take().map(|at| at.elapsed());
                        capsules_since_ping = 0;
                        log::info!(
                            "[h2] keepalive PONG from {} after {:?}: {} since the PING was queued — the edge read the PING",
                            cfg.peer,
                            answered_after.unwrap_or_default(),
                            wire_since(&wire, ping_wire_before)
                        );
                        crate::sni::keepalive_answered();
                    }
                    Err(e) => {
                        log::warn!("[h2] keepalive ping failed: {e}");
                        close_sender(&sender_tx, &mut sender_outcome).await;
                        return Err(AetherError::Masque(format!("h2 keepalive: {e}")));
                    }
                }
            }

            _ = probe_interval.tick(), if data_check && !ready_fired => {
                if sender_tx.try_send(SenderMsg::Capsule(data_probe(cfg.local_ipv4))).is_err() {
                    log::trace!("[h2] data-plane probe resend was dropped");
                }
            }

            _ = sleep_until_deadline(pong_deadline) => {}

            ctrl = ctrl_rx.recv() => {
                match ctrl {
                    Some(Control::Close) | None => {
                        close_sender(&sender_tx, &mut sender_outcome).await;
                        log_or_debug(quiet, "[h2] closing tunnel".to_string());
                        return Ok(());
                    }
                    Some(Control::Migrate) => {}
                }
            }

            outcome = &mut sender_outcome => {
                return match outcome {
                    Ok(Ok(())) => {
                        log_or_debug(quiet, "[h2] send path closed".to_string());
                        Ok(())
                    }
                    Ok(Err(e)) => {
                        log::debug!("[h2] send: {e}");
                        Err(e)
                    }
                    Err(_) => Err(AetherError::Masque("h2 send task stopped".into())),
                };
            }

            data = futures::future::poll_fn(|cx| recv_body.poll_data(cx)) => {
                match data {
                    Some(Ok(chunk)) => {
                        let _ = recv_body.flow_control().release_capacity(chunk.len());
                        capsules.push(&chunk);
                        let got_data = drain_capsules(&mut capsules, &inbound_tx, &addr_tx);
                        if got_data && awaiting_pong {
                            // Payload while the PING waits for its ACK: the
                            // evidence the timeout branch reads before it calls
                            // the session stalled.
                            capsules_since_ping += 1;
                        }
                        if got_data && ready_fired {
                            crate::sni::returned();
                        }
                        if got_data && !ready_fired {
                            validate_successes += 1;
                            log::debug!(
                                "[h2] data-plane round-trip {}/{} confirmed",
                                validate_successes, masque::DATA_PROBE_REQUIRED_SUCCESSES
                            );
                            if validate_successes >= masque::DATA_PROBE_REQUIRED_SUCCESSES {
                                ready_fired = true;
                                validate_deadline = None;
                                // Ready is when the keepalive clock starts.
                                keepalive_due = Some(Instant::now() + keepalive_period);
                                if let Some(tx) = ready_tx.take() {
                                    let _ = tx.send(());
                                }
                                log_or_debug(quiet, "[h2] tunnel validated (end-to-end data confirmed); exposing socks5".to_string());
                            } else {
                                if sender_tx
                                    .try_send(SenderMsg::Capsule(data_probe(cfg.local_ipv4)))
                                    .is_err()
                                {
                                    log::trace!("[h2] follow-up data-plane probe was dropped");
                                }
                            }
                        }
                    }
                    Some(Err(e)) => {
                        log::warn!("[h2] recv body error: {e}");
                        return Err(AetherError::Masque(format!("h2 body: {e}")));
                    }
                    None => {
                        log_or_debug(quiet, "[h2] server closed stream".to_string());
                        return Ok(());
                    }
                }
            }
        }
    }
}

/// Ends the request stream and waits briefly for the send task to get the
/// closing frame out before the connection is torn down.
async fn close_sender(
    sender_tx: &mpsc::Sender<SenderMsg>,
    outcome: &mut oneshot::Receiver<Result<()>>,
) {
    if sender_tx.send(SenderMsg::Finish).await.is_ok() {
        let _ = tokio::time::timeout(SENDER_CLOSE_GRACE, outcome).await;
    }
}

/// Owns the request stream and is the only thing that writes to it, so capsules
/// cannot interleave and a wait for send capacity costs nothing but upload.
async fn pump_outbound(
    mut send: h2::SendStream<Bytes>,
    mut outbound_rx: mpsc::Receiver<Vec<u8>>,
    mut control_rx: mpsc::Receiver<SenderMsg>,
) -> Result<()> {
    let mut batch: Vec<u8> = Vec::with_capacity(H2_SEND_BATCH_BYTES);

    loop {
        tokio::select! {
            biased;

            msg = control_rx.recv() => {
                match msg {
                    Some(SenderMsg::Capsule(framed)) => send_capsule(&mut send, framed).await?,
                    Some(SenderMsg::Finish) | None => {
                        let _ = send.send_data(Bytes::new(), true);
                        return Ok(());
                    }
                }
            }

            packet = outbound_rx.recv() => {
                let Some(packet) = packet else {
                    let _ = send.send_data(Bytes::new(), true);
                    return Ok(());
                };

                masque::append_datagram_capsule(&mut batch, &packet);

                // Anything already queued behind this packet rides along, so a
                // burst costs one frame rather than one frame per packet.
                while batch.len() < H2_SEND_BATCH_BYTES {
                    match outbound_rx.try_recv() {
                        Ok(next) => masque::append_datagram_capsule(&mut batch, &next),
                        Err(_) => break,
                    }
                }

                let framed = Bytes::copy_from_slice(&batch);
                batch.clear();
                send_capsule(&mut send, framed).await?;
            }
        }
    }
}

async fn send_capsule(send: &mut h2::SendStream<Bytes>, data: Bytes) -> Result<()> {
    let len = data.len();
    if len == 0 {
        return Ok(());
    }

    send.reserve_capacity(len);
    while send.capacity() < len {
        match futures::future::poll_fn(|cx| send.poll_capacity(cx)).await {
            Some(Ok(_)) => {}
            Some(Err(e)) => return Err(AetherError::Masque(format!("h2 capacity: {e}"))),
            None => return Err(AetherError::Masque("h2 stream closed".into())),
        }
    }

    send.send_data(data, false)
        .map_err(|e| AetherError::Masque(format!("h2 send_data: {e}")))?;
    Ok(())
}

fn drain_capsules(
    capsules: &mut CapsuleParser,
    inbound_tx: &mpsc::Sender<Vec<u8>>,
    addr_tx: &Option<mpsc::Sender<AssignedAddr>>,
) -> bool {
    let mut delivered = false;
    loop {
        match capsules.next_capsule() {
            Ok(Some(Capsule::Datagram(payload))) => {
                let pkt = match masque::strip_datagram_context(&payload) {
                    Some(inner) => inner,
                    None => {
                        log::trace!("[h2] discarding a datagram that is not an ip packet");
                        continue;
                    }
                };
                delivered = true;
                match inbound_tx.try_send(pkt) {
                    Ok(()) => {}
                    Err(mpsc::error::TrySendError::Full(_)) => {
                        log::trace!("[h2] inbound queue full, dropping datagram");
                    }
                    Err(mpsc::error::TrySendError::Closed(_)) => return delivered,
                }
            }
            Ok(Some(Capsule::AddressAssign(addrs))) => {
                for a in addrs {
                    if let Some(ip) = bytes_to_ip(a.ip_version, &a.address) {
                        log::info!("[h2] edge assigned {}/{}", ip, a.prefix_len);
                        if let Some(tx) = addr_tx {
                            let _ = tx.try_send(AssignedAddr {
                                ip,
                                prefix: a.prefix_len,
                            });
                        }
                    }
                }
            }
            Ok(Some(Capsule::RouteAdvertisement(routes))) => {
                log::info!("[h2] received {} route advertisements", routes.len());
            }
            Ok(Some(_)) => {}
            Ok(None) => break,
            Err(e) => {
                log::trace!("[h2] capsule parse: {e}");
                break;
            }
        }
    }
    delivered
}

fn bytes_to_ip(version: u8, bytes: &[u8]) -> Option<IpAddr> {
    match version {
        4 if bytes.len() == 4 => Some(IpAddr::V4([bytes[0], bytes[1], bytes[2], bytes[3]].into())),
        6 if bytes.len() == 16 => {
            let mut b = [0u8; 16];
            b.copy_from_slice(bytes);
            Some(IpAddr::V6(b.into()))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_handshake_turned_down_for_its_ech_config_is_made_again() {
        assert!(rejected_ech("TLS handshake failed [ECH_REJECTED]"));
        assert!(!rejected_ech("TLS handshake failed [WRONG_VERSION_NUMBER]"));
        assert!(!rejected_ech("unknown BoringSSL error"));
        assert!(!rejected_ech("the SSL session has been shut down"));
    }
}
