//! Local PostgreSQL broker primitives.
//!
//! The broker accepts only loopback clients by default and bounds every client-controlled startup
//! length before allocation. TLS termination and proxy transport layer on top of these primitives.
#![deny(clippy::unwrap_used, clippy::expect_used, clippy::panic)]
#![forbid(unsafe_code)]
use std::net::{IpAddr, SocketAddr};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::{server::TlsStream, TlsAcceptor};

use pw_errs::{Error, Result};

/// A PostgreSQL v3 startup packet cannot exceed this limit before the session is rejected.
pub const MAX_STARTUP_PACKET_BYTES: usize = 8 * 1024;
const SSL_REQUEST_CODE: u32 = 80_877_103;
const GSSENC_REQUEST_CODE: u32 = 80_877_104;
const CANCEL_REQUEST_CODE: u32 = 80_877_102;
const PROTOCOL_V3_CODE: u32 = 196_608;

#[derive(Debug, Eq, PartialEq)]
pub enum StartupPacket {
    SslRequest,
    GssEncRequest,
    CancelRequest { process_id: u32, secret_key: u32 },
    Startup { user: String, database: String },
}

/// Outcome of processing the first PostgreSQL startup packet at the local broker boundary.
#[derive(Debug, Eq, PartialEq)]
pub enum InitialNegotiation {
    /// Caller must immediately upgrade the same stream to local TLS.
    UpgradeToTls,
    /// The client sent a PostgreSQL v3 StartupMessage.
    Startup { user: String, database: String },
    /// Caller must route a cancellation request through its authenticated session path.
    Cancel { process_id: u32, secret_key: u32 },
}

/// Process SSL/GSSENC negotiation without allowing a GSSENC downgrade.
///
/// PostgreSQL clients expect one response byte. `S` selects TLS, while `N` makes the
/// unsupported GSSENC choice explicit before this broker closes the connection.
pub async fn negotiate_initial<RW: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut RW,
) -> Result<InitialNegotiation> {
    match read_startup_packet(stream).await? {
        StartupPacket::SslRequest => {
            stream
                .write_all(b"S")
                .await
                .map_err(|e| Error::unavailable(format!("postgres SSL response: {e}")))?;
            Ok(InitialNegotiation::UpgradeToTls)
        }
        StartupPacket::GssEncRequest => {
            stream
                .write_all(b"N")
                .await
                .map_err(|e| Error::unavailable(format!("postgres GSSENC response: {e}")))?;
            Err(Error::bad_parameter(
                "PostgreSQL GSSENC is unsupported; use TLS",
            ))
        }
        StartupPacket::CancelRequest {
            process_id,
            secret_key,
        } => Ok(InitialNegotiation::Cancel {
            process_id,
            secret_key,
        }),
        StartupPacket::Startup { user, database } => {
            Ok(InitialNegotiation::Startup { user, database })
        }
    }
}

/// Upgrade a broker stream only after it has replied `S` to an SSLRequest.
///
/// The caller supplies the ephemeral localhost server configuration; this helper has no
/// plaintext fallback and returns an error if the TLS handshake cannot complete.
pub async fn accept_local_tls<S>(acceptor: &TlsAcceptor, stream: S) -> Result<TlsStream<S>>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    acceptor
        .accept(stream)
        .await
        .map_err(|e| Error::access_denied(format!("local PostgreSQL TLS handshake: {e}")))
}
/// Bind a local broker endpoint. Non-loopback addresses require an explicit operator decision.
pub async fn bind_local(addr: SocketAddr, allow_non_loopback: bool) -> Result<TcpListener> {
    if !allow_non_loopback && !addr.ip().is_loopback() {
        return Err(Error::access_denied(
            "database broker requires a loopback listen address",
        ));
    }
    TcpListener::bind(addr)
        .await
        .map_err(|e| Error::unavailable(format!("database broker listen: {e}")))
}

/// Return the conventional loopback target selected for a broker without exposing a wildcard port.
pub fn default_listen_addr(ipv6: bool) -> SocketAddr {
    let ip = if ipv6 {
        IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)
    } else {
        IpAddr::V4(std::net::Ipv4Addr::LOCALHOST)
    };
    SocketAddr::new(ip, 0)
}

/// Incrementally read exactly one bounded PostgreSQL startup packet.
pub async fn read_startup_packet<R: AsyncRead + Unpin>(reader: &mut R) -> Result<StartupPacket> {
    let declared = reader
        .read_u32()
        .await
        .map_err(|e| Error::bad_parameter(format!("postgres startup length: {e}")))?
        as usize;
    if !(8..=MAX_STARTUP_PACKET_BYTES).contains(&declared) {
        return Err(Error::bad_parameter(
            "invalid postgres startup packet length",
        ));
    }
    let mut body = vec![0; declared - 4];
    reader
        .read_exact(&mut body)
        .await
        .map_err(|e| Error::bad_parameter(format!("truncated postgres startup packet: {e}")))?;
    let code = u32::from_be_bytes(
        body[..4]
            .try_into()
            .map_err(|_| Error::bad_parameter("invalid postgres startup packet"))?,
    );
    match code {
        SSL_REQUEST_CODE if declared == 8 => Ok(StartupPacket::SslRequest),
        GSSENC_REQUEST_CODE if declared == 8 => Ok(StartupPacket::GssEncRequest),
        CANCEL_REQUEST_CODE if declared == 16 => Ok(StartupPacket::CancelRequest {
            process_id: u32::from_be_bytes(
                body[4..8]
                    .try_into()
                    .map_err(|_| Error::bad_parameter("invalid postgres cancellation packet"))?,
            ),
            secret_key: u32::from_be_bytes(
                body[8..12]
                    .try_into()
                    .map_err(|_| Error::bad_parameter("invalid postgres cancellation packet"))?,
            ),
        }),
        PROTOCOL_V3_CODE => parse_startup_parameters(&body[4..]),
        _ => Err(Error::bad_parameter(
            "unsupported postgres startup protocol",
        )),
    }
}

fn parse_startup_parameters(bytes: &[u8]) -> Result<StartupPacket> {
    if bytes.last() != Some(&0) {
        return Err(Error::bad_parameter(
            "postgres startup parameters lack terminator",
        ));
    }
    let fields: Vec<&[u8]> = bytes[..bytes.len() - 1].split(|byte| *byte == 0).collect();
    let (pairs, remainder) = fields.as_chunks::<2>();
    if !remainder.is_empty() {
        return Err(Error::bad_parameter(
            "postgres startup parameters are malformed",
        ));
    }
    let mut user = None;
    let mut database = None;
    for pair in pairs {
        let key = std::str::from_utf8(pair[0])
            .map_err(|_| Error::bad_parameter("postgres startup parameter is not UTF-8"))?;
        let value = std::str::from_utf8(pair[1])
            .map_err(|_| Error::bad_parameter("postgres startup parameter is not UTF-8"))?;
        if value.is_empty()
            || value.len() > 255
            || value.bytes().any(|byte| byte.is_ascii_control())
        {
            return Err(Error::bad_parameter("invalid postgres startup parameter"));
        }
        match key {
            "user" => user = Some(value.to_owned()),
            "database" => database = Some(value.to_owned()),
            _ => {}
        }
    }
    let user = user.ok_or_else(|| Error::bad_parameter("postgres startup user is required"))?;
    let database = database.unwrap_or_else(|| user.clone());
    Ok(StartupPacket::Startup { user, database })
}

#[cfg(test)]
mod tests {
    use super::*;
    use pw_test_support::TestResult;
    use tokio::io::AsyncWriteExt;

    #[tokio::test]
    async fn rejects_non_loopback_without_operator_override() -> TestResult {
        let wildcard = "0.0.0.0:0".parse()?;
        assert!(matches!(
            bind_local(wildcard, false).await,
            Err(Error::AccessDenied(_))
        ));
        let listener = bind_local(default_listen_addr(false), false).await?;
        assert!(listener.local_addr()?.ip().is_loopback());
        Ok(())
    }

    #[tokio::test]
    async fn parses_bounded_v3_startup_and_control_packets() -> TestResult {
        let (mut writer, mut reader) = tokio::io::duplex(128);
        writer.write_all(&16_u32.to_be_bytes()).await?;
        writer.write_all(&CANCEL_REQUEST_CODE.to_be_bytes()).await?;
        writer.write_all(&42_u32.to_be_bytes()).await?;
        writer.write_all(&99_u32.to_be_bytes()).await?;
        assert_eq!(
            read_startup_packet(&mut reader).await?,
            StartupPacket::CancelRequest {
                process_id: 42,
                secret_key: 99
            }
        );

        let (mut writer, mut reader) = tokio::io::duplex(128);
        writer.write_all(&8_u32.to_be_bytes()).await?;
        writer.write_all(&GSSENC_REQUEST_CODE.to_be_bytes()).await?;
        assert_eq!(
            read_startup_packet(&mut reader).await?,
            StartupPacket::GssEncRequest
        );
        Ok(())
    }

    #[tokio::test]
    async fn rejects_oversized_and_ambiguous_startup() -> TestResult {
        let (mut writer, mut reader) = tokio::io::duplex(16);
        writer
            .write_all(&((MAX_STARTUP_PACKET_BYTES + 1) as u32).to_be_bytes())
            .await?;
        assert!(matches!(
            read_startup_packet(&mut reader).await,
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[test]
    fn startup_parameter_pairs_cover_empty_even_and_odd_field_counts() -> TestResult {
        assert!(matches!(
            parse_startup_parameters(&[]),
            Err(Error::BadParameter(_))
        ));
        assert_eq!(
            parse_startup_parameters(b"user\0alice\0")?,
            StartupPacket::Startup {
                user: "alice".to_owned(),
                database: "alice".to_owned(),
            }
        );
        assert!(matches!(
            parse_startup_parameters(b"user\0alice\0orphan\0"),
            Err(Error::BadParameter(_))
        ));
        Ok(())
    }

    #[tokio::test]
    async fn ssl_is_selected_and_gssenc_is_explicitly_rejected() -> TestResult {
        let (mut client, mut server) = tokio::io::duplex(32);
        let server_task = tokio::spawn(async move { negotiate_initial(&mut server).await });
        client.write_all(&8_u32.to_be_bytes()).await?;
        client.write_all(&SSL_REQUEST_CODE.to_be_bytes()).await?;
        let mut response = [0; 1];
        client.read_exact(&mut response).await?;
        assert_eq!(response, [b'S']);
        assert_eq!(server_task.await??, InitialNegotiation::UpgradeToTls);

        let (mut client, mut server) = tokio::io::duplex(32);
        let server_task = tokio::spawn(async move { negotiate_initial(&mut server).await });
        client.write_all(&8_u32.to_be_bytes()).await?;
        client.write_all(&GSSENC_REQUEST_CODE.to_be_bytes()).await?;
        let mut response = [0; 1];
        client.read_exact(&mut response).await?;
        assert_eq!(response, [b'N']);
        assert!(matches!(server_task.await?, Err(Error::BadParameter(_))));
        Ok(())
    }
}
