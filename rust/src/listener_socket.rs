use std::io;
use std::net::{Ipv4Addr, SocketAddr, TcpListener, UdpSocket};
use std::num::NonZeroU16;

pub(crate) fn loopback_tcp(shared_port: Option<NonZeroU16>) -> io::Result<TcpListener> {
    let address = SocketAddr::from((Ipv4Addr::LOCALHOST, shared_port.map_or(0, NonZeroU16::get)));
    tcp(address, shared_port.is_some())
}

pub(crate) fn tcp(address: SocketAddr, reuse_port: bool) -> io::Result<TcpListener> {
    if !reuse_port {
        return TcpListener::bind(address);
    }
    let socket = bind_shared(address, rustix::net::SocketType::STREAM)?;
    rustix::net::listen(&socket, 128)?;
    Ok(TcpListener::from(socket))
}

pub(crate) fn udp(address: SocketAddr, reuse_port: bool) -> io::Result<UdpSocket> {
    if !reuse_port {
        return UdpSocket::bind(address);
    }
    let socket = bind_shared(address, rustix::net::SocketType::DGRAM)?;
    Ok(UdpSocket::from(socket))
}

#[cfg(target_os = "linux")]
fn bind_shared(
    address: SocketAddr,
    socket_type: rustix::net::SocketType,
) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::net::{AddressFamily, SocketFlags, SocketType, bind, socket_with, sockopt};

    let family = match address {
        SocketAddr::V4(_) => AddressFamily::INET,
        SocketAddr::V6(_) => AddressFamily::INET6,
    };
    let socket = socket_with(family, socket_type, SocketFlags::CLOEXEC, None)?;
    if socket_type == SocketType::STREAM {
        sockopt::set_socket_reuseaddr(&socket, true)?;
    }
    sockopt::set_socket_reuseport(&socket, true)?;
    bind(&socket, &address)?;
    Ok(socket)
}

#[cfg(not(target_os = "linux"))]
fn bind_shared(_: SocketAddr, _: rustix::net::SocketType) -> io::Result<std::os::fd::OwnedFd> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "shared listener ports require Linux SO_REUSEPORT",
    ))
}

#[cfg(all(test, target_os = "linux"))]
mod tests {
    use super::*;

    #[test]
    fn tcp_and_udp_share_a_port_only_when_both_binders_opt_in() {
        let first_tcp = tcp((Ipv4Addr::LOCALHOST, 0).into(), true).unwrap();
        let address = first_tcp.local_addr().unwrap();
        let second_tcp = tcp(address, true).unwrap();
        let first_udp = udp(address, true).unwrap();
        let second_udp = udp(address, true).unwrap();
        assert_eq!(second_tcp.local_addr().unwrap(), address);
        assert_eq!(first_udp.local_addr().unwrap(), address);
        assert_eq!(second_udp.local_addr().unwrap(), address);
        assert_eq!(
            tcp(address, false).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
        assert_eq!(
            udp(address, false).unwrap_err().kind(),
            io::ErrorKind::AddrInUse
        );
    }
}
