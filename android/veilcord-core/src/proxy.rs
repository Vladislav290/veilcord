//! Local dual-protocol proxy (HTTP CONNECT + SOCKS5) listening on 127.0.0.1.
//!
//! Android WebView uses `androidx.webkit.ProxyController` with `http://127.0.0.1:<port>`,
//! which sends HTTP CONNECT requests for HTTPS and WSS connections. Supporting SOCKS5
//! on the same port also allows standard SOCKS5 clients/tests to tunnel over Tor.
//! All hostnames are resolved remotely by Arti over Tor, preventing local DNS leaks.

use std::future::Future;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use crate::filter::should_block_connection;

/// Trait abstracting the outbound Tor stream dialer so the proxy can be unit-tested
/// without bootstrapping a live Tor circuit.
pub trait StreamDialer: Send + Sync + 'static {
    type Stream: AsyncRead + AsyncWrite + Unpin + Send + 'static;

    fn connect(
        &self,
        host: String,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + '_>>;
}

/// Starts the local proxy on `127.0.0.1:0` (OS-assigned free port) and returns the bound port.
pub async fn start_local_proxy<D: StreamDialer>(
    dialer: Arc<D>,
    privacy_guard: Arc<AtomicBool>,
    mut shutdown_rx: watch::Receiver<bool>,
) -> std::io::Result<u16> {
    let listener = TcpListener::bind(SocketAddr::from((Ipv4Addr::LOCALHOST, 0))).await?;
    let port = listener.local_addr()?.port();

    tokio::spawn(async move {
        loop {
            tokio::select! {
                _ = shutdown_rx.changed() => {
                    if *shutdown_rx.borrow() {
                        break;
                    }
                }
                accept_res = listener.accept() => {
                    match accept_res {
                        Ok((stream, _addr)) => {
                            let dialer = Arc::clone(&dialer);
                            let pg = Arc::clone(&privacy_guard);
                            tokio::spawn(async move {
                                let _ = handle_client(stream, dialer, pg).await;
                            });
                        }
                        Err(_) => {
                            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
                        }
                    }
                }
            }
        }
    });

    Ok(port)
}

async fn handle_client<D: StreamDialer>(
    stream: TcpStream,
    dialer: Arc<D>,
    privacy_guard: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut peek_buf = [0u8; 1];
    let n = stream.peek(&mut peek_buf).await?;
    if n == 0 {
        return Ok(());
    }

    if peek_buf[0] == 0x05 {
        handle_socks5(stream, dialer, privacy_guard).await
    } else {
        handle_http_proxy(stream, dialer, privacy_guard).await
    }
}

/// Parses an HTTP CONNECT authority like `discord.com:443` or `[::1]:443`.
pub fn parse_connect_target(target: &str) -> Option<(String, u16)> {
    let target = target.trim();
    if let Some(rest) = target.strip_prefix('[') {
        let end = rest.find(']')?;
        let host = &rest[..end];
        let port_str = rest[end + 1..].strip_prefix(':')?;
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    } else {
        let (host, port_str) = target.rsplit_once(':')?;
        if host.is_empty() {
            return None;
        }
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port))
    }
}

/// Parses a plain HTTP proxy URL like `http://example.com:8080/path?q=1`.
pub fn parse_http_url(url: &str) -> Option<(String, u16, String)> {
    let rest = url.strip_prefix("http://")?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], rest[idx..].to_string()),
        None => (rest, "/".to_string()),
    };
    if let Some((host, port_str)) = authority.rsplit_once(':') {
        let port = port_str.parse::<u16>().ok()?;
        Some((host.to_string(), port, path))
    } else if !authority.is_empty() {
        Some((authority.to_string(), 80, path))
    } else {
        None
    }
}

async fn handle_http_proxy<D: StreamDialer>(
    stream: TcpStream,
    dialer: Arc<D>,
    privacy_guard: Arc<AtomicBool>,
) -> std::io::Result<()> {
    let mut reader = BufReader::new(stream);
    let mut request_line = String::new();
    let n = reader.read_line(&mut request_line).await?;
    if n == 0 {
        return Ok(());
    }

    let mut parts = request_line.split_whitespace();
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("HTTP/1.1");

    // Read remaining headers until blank line
    let mut headers = Vec::new();
    loop {
        let mut line = String::new();
        let read = reader.read_line(&mut line).await?;
        if read == 0 || line == "\r\n" || line == "\n" {
            break;
        }
        headers.push(line);
        if headers.len() > 128 {
            break;
        }
    }

    let pg = privacy_guard.load(Ordering::Relaxed);

    if method.eq_ignore_ascii_case("CONNECT") {
        let Some((host, port)) = parse_connect_target(target) else {
            let mut s = reader.into_inner();
            let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
            return Ok(());
        };

        if let Some(_reason) = should_block_connection(&host, None, true, pg) {
            let mut s = reader.into_inner();
            let _ = s.write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n").await;
            return Ok(());
        }

        let mut client = reader.into_inner();
        match dialer.connect(host, port).await {
            Ok(mut upstream) => {
                client
                    .write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")
                    .await?;
                let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
            }
            Err(_) => {
                let _ = client
                    .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                    .await;
            }
        }
        return Ok(());
    }

    // Plain HTTP proxy request (e.g., http://...)
    let Some((host, port, path)) = parse_http_url(target) else {
        let mut s = reader.into_inner();
        let _ = s.write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n").await;
        return Ok(());
    };

    if let Some(_reason) = should_block_connection(&host, Some(&path), true, pg) {
        let mut s = reader.into_inner();
        let _ = s.write_all(b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n").await;
        return Ok(());
    }

    let buffered = reader.buffer().to_vec();
    let mut client = reader.into_inner();
    match dialer.connect(host, port).await {
        Ok(mut upstream) => {
            let mut req = format!("{method} {path} {version}\r\n");
            for h in headers {
                if !h.to_ascii_lowercase().starts_with("proxy-connection:") {
                    req.push_str(&h);
                }
            }
            req.push_str("\r\n");
            upstream.write_all(req.as_bytes()).await?;
            if !buffered.is_empty() {
                upstream.write_all(&buffered).await?;
            }
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(_) => {
            let _ = client
                .write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    }

    Ok(())
}

async fn handle_socks5<D: StreamDialer>(
    mut client: TcpStream,
    dialer: Arc<D>,
    privacy_guard: Arc<AtomicBool>,
) -> std::io::Result<()> {
    // 1. Greeting: VER(1) NMETHODS(1) METHODS(NMETHODS)
    let mut header = [0u8; 2];
    client.read_exact(&mut header).await?;
    if header[0] != 0x05 {
        return Ok(());
    }
    let nmethods = header[1] as usize;
    let mut methods = vec![0u8; nmethods];
    client.read_exact(&mut methods).await?;

    // Reply: NO AUTHENTICATION REQUIRED (0x00)
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER(1) CMD(1) RSV(1) ATYP(1) DST.ADDR DST.PORT(2)
    let mut req = [0u8; 4];
    client.read_exact(&mut req).await?;
    if req[0] != 0x05 || req[1] != 0x01 {
        // Only CONNECT (0x01) is supported (UDP ASSOCIATE is intentionally rejected to prevent UDP leaks)
        client
            .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    let host = match req[3] {
        0x01 => {
            let mut ip = [0u8; 4];
            client.read_exact(&mut ip).await?;
            Ipv4Addr::from(ip).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            client.read_exact(&mut len).await?;
            let mut domain = vec![0u8; len[0] as usize];
            client.read_exact(&mut domain).await?;
            String::from_utf8_lossy(&domain).to_string()
        }
        0x04 => {
            let mut ip = [0u8; 16];
            client.read_exact(&mut ip).await?;
            Ipv6Addr::from(ip).to_string()
        }
        _ => {
            client
                .write_all(&[0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            return Ok(());
        }
    };

    let mut port_buf = [0u8; 2];
    client.read_exact(&mut port_buf).await?;
    let port = u16::from_be_bytes(port_buf);

    let pg = privacy_guard.load(Ordering::Relaxed);
    if should_block_connection(&host, None, true, pg).is_some() {
        // 0x02 = connection not allowed by ruleset
        client
            .write_all(&[0x05, 0x02, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await?;
        return Ok(());
    }

    match dialer.connect(host, port).await {
        Ok(mut upstream) => {
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
            let _ = tokio::io::copy_bidirectional(&mut client, &mut upstream).await;
        }
        Err(_) => {
            client
                .write_all(&[0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await?;
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::DuplexStream;

    struct EchoDialer;

    impl StreamDialer for EchoDialer {
        type Stream = DuplexStream;

        fn connect(
            &self,
            host: String,
            port: u16,
        ) -> Pin<Box<dyn Future<Output = Result<Self::Stream, String>> + Send + '_>> {
            Box::pin(async move {
                let (client_side, mut server_side) = tokio::io::duplex(1024);
                tokio::spawn(async move {
                    let banner = format!("CONNECTED:{host}:{port}");
                    let _ = server_side.write_all(banner.as_bytes()).await;
                    let _ = server_side.shutdown().await;
                });
                Ok(client_side)
            })
        }
    }

    #[test]
    fn parses_connect_and_http_targets() {
        assert_eq!(
            parse_connect_target("discord.com:443"),
            Some(("discord.com".into(), 443))
        );
        assert_eq!(
            parse_connect_target("[2606:4700::1]:443"),
            Some(("2606:4700::1".into(), 443))
        );
        assert_eq!(
            parse_http_url("http://discord.com/api/v9/science"),
            Some(("discord.com".into(), 80, "/api/v9/science".into()))
        );
    }

    #[tokio::test]
    async fn http_connect_routes_and_blocks_webrtc() {
        let (tx, rx) = watch::channel(false);
        let pg = Arc::new(AtomicBool::new(true));
        let port = start_local_proxy(Arc::new(EchoDialer), pg, rx)
            .await
            .expect("bind proxy");

        // 1. Allowed host
        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s.write_all(b"CONNECT discord.com:443 HTTP/1.1\r\nHost: discord.com:443\r\n\r\n")
            .await
            .unwrap();
        let mut buf = vec![0u8; 256];
        let n = s.read(&mut buf).await.unwrap();
        let resp = String::from_utf8_lossy(&buf[..n]);
        assert!(resp.contains("200 Connection Established"), "got: {resp}");

        // 2. Blocked WebRTC host
        let mut s2 = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s2.write_all(
            b"CONNECT us-west.discord.media:443 HTTP/1.1\r\nHost: us-west.discord.media:443\r\n\r\n",
        )
        .await
        .unwrap();
        let n2 = s2.read(&mut buf).await.unwrap();
        let resp2 = String::from_utf8_lossy(&buf[..n2]);
        assert!(resp2.contains("403 Forbidden"), "got: {resp2}");

        let _ = tx.send(true);
    }

    #[tokio::test]
    async fn socks5_routes_and_rejects_udp_associate() {
        let (tx, rx) = watch::channel(false);
        let pg = Arc::new(AtomicBool::new(true));
        let port = start_local_proxy(Arc::new(EchoDialer), pg, rx)
            .await
            .expect("bind proxy");

        let mut s = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        // Greeting
        s.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        let mut rep = [0u8; 2];
        s.read_exact(&mut rep).await.unwrap();
        assert_eq!(rep, [0x05, 0x00]);

        // CONNECT discord.com:443
        let domain = b"discord.com";
        let mut req = vec![0x05, 0x01, 0x00, 0x03, domain.len() as u8];
        req.extend_from_slice(domain);
        req.extend_from_slice(&443u16.to_be_bytes());
        s.write_all(&req).await.unwrap();

        let mut conn_rep = [0u8; 10];
        s.read_exact(&mut conn_rep).await.unwrap();
        assert_eq!(conn_rep[1], 0x00);

        let mut data = String::new();
        s.read_to_string(&mut data).await.unwrap();
        assert_eq!(data, "CONNECTED:discord.com:443");

        // UDP ASSOCIATE (0x03) must be rejected with 0x07
        let mut s2 = TcpStream::connect((Ipv4Addr::LOCALHOST, port))
            .await
            .unwrap();
        s2.write_all(&[0x05, 0x01, 0x00]).await.unwrap();
        s2.read_exact(&mut rep).await.unwrap();
        s2.write_all(&[0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
            .await
            .unwrap();
        s2.read_exact(&mut conn_rep).await.unwrap();
        assert_eq!(conn_rep[1], 0x07);

        let _ = tx.send(true);
    }
}
