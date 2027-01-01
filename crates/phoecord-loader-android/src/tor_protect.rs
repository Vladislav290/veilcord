//! Connections of the Tor client itself, marked before they connect so that Android sends them
//! over the underlying network instead of back into this app's VPN. Only these sockets are
//! exempted; the rest of the app stays inside the VPN.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::os::fd::AsRawFd;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tor_rtcompat::{NetStreamProvider, PreferredRuntime, StreamOps};

pub type Protect = Arc<dyn Fn(i32) -> bool + Send + Sync>;

#[derive(Clone)]
pub struct ProtectedTcp {
    inner: PreferredRuntime,
    protect: Protect,
}

impl ProtectedTcp {
    pub fn new(inner: PreferredRuntime, protect: Protect) -> Self {
        Self { inner, protect }
    }
}

pub struct ProtectedStream(tokio::net::TcpStream);

type Fut<'a, T> = Pin<Box<dyn Future<Output = io::Result<T>> + Send + 'a>>;

impl NetStreamProvider for ProtectedTcp {
    type Stream = ProtectedStream;
    type Listener = <PreferredRuntime as NetStreamProvider>::Listener;
    type ConnectOptions = <PreferredRuntime as NetStreamProvider>::ConnectOptions;
    type ListenOptions = <PreferredRuntime as NetStreamProvider>::ListenOptions;

    fn connect<'a, 'b, 'c, 'd>(
        &'a self,
        addr: &'b SocketAddr,
        _options: &'c Self::ConnectOptions,
    ) -> Fut<'d, Self::Stream>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(async move {
            let socket = match addr {
                SocketAddr::V4(_) => tokio::net::TcpSocket::new_v4()?,
                SocketAddr::V6(_) => tokio::net::TcpSocket::new_v6()?,
            };
            if !(self.protect)(socket.as_raw_fd()) {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "Android did not exempt the Tor connection from the VPN",
                ));
            }
            let stream = socket.connect(*addr).await?;
            let _ = stream.set_nodelay(true);
            Ok(ProtectedStream(stream))
        })
    }

    fn listen<'a, 'b, 'c, 'd>(
        &'a self,
        addr: &'b SocketAddr,
        options: &'c Self::ListenOptions,
    ) -> Fut<'d, Self::Listener>
    where
        'a: 'd,
        'b: 'd,
        'c: 'd,
        Self: 'd,
    {
        Box::pin(self.inner.listen(addr, options))
    }
}

impl futures::AsyncRead for ProtectedStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        let mut read = tokio::io::ReadBuf::new(buf);
        match tokio::io::AsyncRead::poll_read(Pin::new(&mut self.0), cx, &mut read) {
            Poll::Ready(Ok(())) => Poll::Ready(Ok(read.filled().len())),
            other => other.map(|result| result.map(|()| 0)),
        }
    }
}

impl futures::AsyncWrite for ProtectedStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        tokio::io::AsyncWrite::poll_write(Pin::new(&mut self.0), cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_flush(Pin::new(&mut self.0), cx)
    }

    fn poll_close(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        tokio::io::AsyncWrite::poll_shutdown(Pin::new(&mut self.0), cx)
    }
}

impl StreamOps for ProtectedStream {}
