use std::io::{self, Write};
use std::net::{SocketAddr, TcpStream};
use std::num::NonZeroU16;
use std::sync::mpsc::{self, Receiver};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use rustls::{ServerConnection, StreamOwned};

use crate::feeds::ServingView;
use crate::http::wire::{WireRequest, WireResponse, serve_secure};
use crate::listener_socket;
use crate::tcp_accept::{AcceptLoop, AcceptStop, ConnectionWorkers};

use super::{HttpsReader, IdentitySnapshot};

const MAX_IN_FLIGHT: usize = 32;
const IO_TIMEOUT: Duration = Duration::from_secs(2);

pub struct HttpsLoopback {
    pub address: SocketAddr,
    stop: Option<AcceptStop>,
    stopped: Mutex<Option<Receiver<()>>>,
    worker: Option<JoinHandle<()>>,
}

impl HttpsLoopback {
    pub fn bind(
        reader: HttpsReader,
        handle: impl Fn(&WireRequest, &IdentitySnapshot, Option<&ServingView>) -> WireResponse
        + Send
        + Sync
        + 'static,
    ) -> io::Result<Self> {
        Self::bind_with_reuse_port(None, reader, handle)
    }

    /// Opt in to a shared HTTPS port on Linux when a port is supplied.
    pub fn bind_with_reuse_port(
        shared_port: Option<NonZeroU16>,
        reader: HttpsReader,
        handle: impl Fn(&WireRequest, &IdentitySnapshot, Option<&ServingView>) -> WireResponse
        + Send
        + Sync
        + 'static,
    ) -> io::Result<Self> {
        let listener = listener_socket::loopback_tcp(shared_port)?;
        listener.set_nonblocking(true)?;
        let address = listener.local_addr()?;
        let (accept, stop) = AcceptLoop::new(MAX_IN_FLIGHT)?;
        let (closed, stopped) = mpsc::channel();
        let worker = thread::Builder::new()
            .name("traffic-router-https".into())
            .spawn(move || {
                let serve = |(socket, pinned)| {
                    let _ = reader.serve_connection(socket, pinned, &handle);
                };
                thread::scope(|scope| {
                    let workers = ConnectionWorkers::new();
                    while !accept.stopped() {
                        if !accept.has_capacity() {
                            if accept.wait(None, None).is_err() {
                                break;
                            }
                            continue;
                        }
                        match listener.accept() {
                            Ok((socket, _)) => {
                                let slot = accept.reserve().expect("single accept thread");
                                let pinned = reader.load().identities.clone();
                                workers.dispatch(scope, (socket, pinned), slot, &serve);
                            }
                            Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                                if accept.wait(Some(&listener), None).is_err() {
                                    break;
                                }
                            }
                            Err(error)
                                if matches!(
                                    error.kind(),
                                    io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                                ) => {}
                            Err(_) => {
                                if accept.wait_to_retry().is_err() {
                                    break;
                                }
                            }
                        }
                    }
                    drop(listener);
                    let _ = closed.send(());
                });
            })?;
        Ok(Self {
            address,
            stop: Some(stop),
            stopped: Mutex::new(Some(stopped)),
            worker: Some(worker),
        })
    }

    pub fn begin_stop(&mut self) {
        if let Some(stop) = self.stop.take() {
            stop.stop();
        }
    }

    pub fn stop_accepting(&mut self) {
        self.begin_stop();
        if let Some(stopped) = self
            .stopped
            .get_mut()
            .expect("HTTPS closure lock poisoned")
            .take()
        {
            let _ = stopped.recv();
        }
    }

    pub fn shutdown(mut self) -> thread::Result<()> {
        self.stop_accepting();
        self.worker.take().expect("server thread owned").join()
    }
}

impl Drop for HttpsLoopback {
    fn drop(&mut self) {
        self.begin_stop();
    }
}

impl HttpsReader {
    /// A listener captures the identity set on acceptance. Each HTTP request
    /// can still observe the latest published routing and health view.
    pub fn serve_connection(
        &self,
        socket: TcpStream,
        pinned: Arc<IdentitySnapshot>,
        handle: impl Fn(&WireRequest, &IdentitySnapshot, Option<&ServingView>) -> WireResponse,
    ) -> io::Result<()> {
        let peer = socket.peer_addr()?.ip();
        if !socket.local_addr()?.ip().is_loopback() || !peer.is_loopback() {
            return Err(io::Error::new(
                io::ErrorKind::PermissionDenied,
                "HTTPS lab connection must use loopback",
            ));
        }
        socket.set_read_timeout(Some(IO_TIMEOUT))?;
        socket.set_write_timeout(Some(IO_TIMEOUT))?;
        let connection =
            ServerConnection::new(Arc::clone(&pinned.server)).map_err(io::Error::other)?;
        let mut stream = StreamOwned::new(connection, socket);
        // Finish the handshake before accepting application input. A complete
        // response must be followed by close_notify on an orderly TLS close.
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock)?;
        }
        // A client can hold the first request until its TLS Finished is
        // acknowledged. Promptly ACK it before waiting for HTTP input.
        #[cfg(target_os = "linux")]
        let _ = rustix::net::sockopt::set_tcp_quickack(&stream.sock, true);
        serve_secure(
            &mut stream,
            peer,
            |stream, timeout| stream.sock.set_read_timeout(Some(timeout)),
            |request| {
                let view = self.load();
                handle(request, &pinned, view.routing.as_deref())
            },
        )?;
        stream.conn.send_close_notify();
        stream.flush()
    }
}
