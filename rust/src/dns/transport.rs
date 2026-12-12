//! UDP datagrams and one-query length-prefixed TCP connections.

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::listener_socket;
use crate::tcp_accept::{AcceptLoop, AcceptStop, ConnectionWorkers};

use super::wire::{self, DnsRejection, Resolver, Transport};

const SERVER_POLL: Duration = Duration::from_millis(20);
const FRAME_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_TCP_CONNECTIONS: usize = 32;

/// Owns both listener threads. TCP and UDP use the same local address.
pub struct DnsServer {
    address: SocketAddr,
    stopped: Arc<AtomicBool>,
    closed: Mutex<Option<Receiver<()>>>,
    tcp_stop: Option<AcceptStop>,
    tcp: Option<JoinHandle<io::Result<()>>>,
    udp: Option<JoinHandle<io::Result<()>>>,
}

impl DnsServer {
    pub fn start(address: SocketAddr, resolver: Arc<dyn Resolver>) -> io::Result<Self> {
        Self::start_inner(address, resolver, false)
    }

    /// Share the DNS address with other opted-in listeners on Linux.
    pub fn start_reusing_port(
        address: SocketAddr,
        resolver: Arc<dyn Resolver>,
    ) -> io::Result<Self> {
        Self::start_inner(address, resolver, true)
    }

    fn start_inner(
        address: SocketAddr,
        resolver: Arc<dyn Resolver>,
        reuse_port: bool,
    ) -> io::Result<Self> {
        let tcp = listener_socket::tcp(address, reuse_port)?;
        let address = tcp.local_addr()?;
        let udp = listener_socket::udp(address, reuse_port)?;
        tcp.set_nonblocking(true)?;
        udp.set_read_timeout(Some(SERVER_POLL))?;

        let (accept, tcp_stop) = AcceptLoop::new(MAX_TCP_CONNECTIONS)?;
        let mut server = Self {
            address,
            stopped: Arc::new(AtomicBool::new(false)),
            closed: Mutex::new(None),
            tcp_stop: Some(tcp_stop),
            tcp: None,
            udp: None,
        };
        let (closed, closing) = mpsc::channel();
        let tcp_closed = closed.clone();
        let tcp_resolver = Arc::clone(&resolver);
        server.tcp = Some(
            thread::Builder::new()
                .name("dns-tcp".into())
                .spawn(move || serve_tcp(tcp, &*tcp_resolver, accept, tcp_closed))?,
        );
        let stopped = Arc::clone(&server.stopped);
        server.udp = Some(
            thread::Builder::new()
                .name("dns-udp".into())
                .spawn(move || {
                    let result = serve_udp(udp, &*resolver, &stopped);
                    let _ = closed.send(());
                    result
                })?,
        );
        server.closed = Mutex::new(Some(closing));
        Ok(server)
    }

    pub fn local_addr(&self) -> SocketAddr {
        self.address
    }

    pub fn shutdown(mut self) -> io::Result<()> {
        self.stop()
    }

    pub fn begin_stop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(stop) = self.tcp_stop.take() {
            stop.stop();
        }
    }

    pub fn stop_accepting(&mut self) {
        self.begin_stop();
        if let Some(closed) = self
            .closed
            .get_mut()
            .expect("DNS closure lock poisoned")
            .take()
        {
            let _ = closed.recv();
            let _ = closed.recv();
        }
    }

    fn stop(&mut self) -> io::Result<()> {
        self.stop_accepting();
        let tcp = stop_thread(self.tcp.take());
        let udp = stop_thread(self.udp.take());
        tcp.and(udp)
    }
}

impl Drop for DnsServer {
    fn drop(&mut self) {
        let _ = self.stop();
    }
}

fn stop_thread(handle: Option<JoinHandle<io::Result<()>>>) -> io::Result<()> {
    let Some(handle) = handle else {
        return Ok(());
    };
    handle
        .join()
        .map_err(|_| io::Error::other("DNS listener panicked"))?
}

fn serve_udp(socket: UdpSocket, resolver: &dyn Resolver, stopped: &AtomicBool) -> io::Result<()> {
    let mut packet = [0; wire::UDP_REQUEST_LIMIT + 1];
    while !stopped.load(Ordering::Acquire) {
        match socket.recv_from(&mut packet) {
            Ok((length, peer)) => {
                if let Some(reply) =
                    wire::respond(resolver, &packet[..length], peer.ip(), Transport::Udp)
                {
                    // Individual client/datagram errors don't stop the listener.
                    let _ = socket.send_to(&reply, peer);
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::WouldBlock
                        | io::ErrorKind::TimedOut
                        | io::ErrorKind::Interrupted
                ) => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

fn serve_tcp(
    listener: TcpListener,
    resolver: &dyn Resolver,
    accept: AcceptLoop,
    closed: Sender<()>,
) -> io::Result<()> {
    let serve = |(stream, peer)| {
        let _ = serve_tcp_frame(stream, peer, resolver);
    };
    thread::scope(|scope| {
        let workers = ConnectionWorkers::new();
        let result = loop {
            if accept.stopped() {
                break Ok(());
            }
            match listener.accept() {
                Ok((stream, peer)) => {
                    if let Some(slot) = accept.reserve() {
                        workers.dispatch(scope, (stream, peer), slot, &serve);
                    } else {
                        wire::reject(
                            resolver,
                            Transport::Tcp,
                            DnsRejection::Capacity,
                            resolver.observes_wire().then(Instant::now),
                        );
                    }
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    if let Err(error) = accept.wait(Some(&listener), None) {
                        break Err(error);
                    }
                }
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::ConnectionAborted
                    ) => {}
                Err(error) => break Err(error),
            }
        };
        // Close before the scope waits for accepted connections.
        drop(listener);
        let _ = closed.send(());
        result
    })
}

fn serve_tcp_frame(
    mut stream: TcpStream,
    peer: SocketAddr,
    resolver: &dyn Resolver,
) -> io::Result<()> {
    let start = Instant::now();
    let started = resolver.observes_wire().then_some(start);
    let packet = match read_frame(&mut stream, start + FRAME_TIMEOUT) {
        Ok(packet) => packet,
        Err(error) => {
            let reason = match error.kind() {
                io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => DnsRejection::Timeout,
                _ => DnsRejection::IncompleteFrame,
            };
            wire::reject(resolver, Transport::Tcp, reason, started);
            return Err(error);
        }
    };
    if let Some(reply) =
        wire::respond_started(resolver, &packet, peer.ip(), Transport::Tcp, started)
    {
        let length =
            u16::try_from(reply.len()).map_err(|_| io::Error::other("oversized DNS frame"))?;
        stream.set_write_timeout(Some(FRAME_TIMEOUT))?;
        stream.write_all(&length.to_be_bytes())?;
        stream.write_all(&reply)?;
    }
    // The pinned Java connection handles exactly one request before closing.
    Ok(())
}

fn read_frame(stream: &mut TcpStream, deadline: Instant) -> io::Result<Vec<u8>> {
    let mut length = [0; 2];
    read_until(stream, &mut length, deadline)?;
    let mut packet = vec![0; usize::from(u16::from_be_bytes(length))];
    read_until(stream, &mut packet, deadline)?;
    Ok(packet)
}

fn read_until(stream: &mut TcpStream, mut buffer: &mut [u8], deadline: Instant) -> io::Result<()> {
    while !buffer.is_empty() {
        let now = Instant::now();
        if now >= deadline {
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "DNS frame deadline expired",
            ));
        }
        stream.set_read_timeout(Some(deadline - now))?;
        match stream.read(buffer) {
            Ok(0) => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "short DNS frame",
                ));
            }
            Ok(read) => buffer = &mut buffer[read..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
