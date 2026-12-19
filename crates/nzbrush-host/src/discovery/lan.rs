use super::{Advertisement, Duration, Instant, Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use socket2::{Domain, Socket, Type};
use std::io;

pub(super) fn subnet(ip: Ipv4Addr) -> Option<Ipv4Addr> {
    if_addrs::get_if_addrs()
        .ok()?
        .into_iter()
        .find_map(|iface| {
            if !iface.is_oper_up() || iface.is_loopback() || iface.is_p2p() {
                return None;
            }
            match iface.addr {
                if_addrs::IfAddr::V4(v) if v.ip == ip && (8..=30).contains(&v.prefixlen) => {
                    Some(v.netmask)
                }
                _ => None,
            }
        })
}

fn permitted(ad: &Advertisement, peer: SocketAddrV4) -> bool {
    let ip = *peer.ip();
    let mask = u32::from(ad.mask);
    let host = u32::from(ip) & !mask;
    ip.is_private()
        && ip != ad.interface
        && peer.port() >= 1024
        && host != 0
        && host != !mask
        && u32::from(ip) & mask == u32::from(ad.interface) & mask
        && nzbrush_api::auth::is_local_client(ip.into(), &ad.ranges)
}

pub(super) struct Listener {
    socket: UdpSocket,
    next: Instant,
}
impl Listener {
    pub fn open(ad: &Advertisement, group: SocketAddrV4) -> io::Result<Self> {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        socket.set_reuse_address(true)?;
        #[cfg(any(target_vendor = "apple", target_os = "freebsd"))]
        socket.set_reuse_port(true)?;
        #[cfg(target_os = "linux")]
        socket.set_multicast_all_v4(false)?;
        let mut bind = group;
        if cfg!(windows) {
            bind.set_ip(Ipv4Addr::UNSPECIFIED);
        }
        socket.bind(&bind.into())?;
        socket.join_multicast_v4(group.ip(), &ad.interface)?;
        socket.set_multicast_if_v4(&ad.interface)?;
        socket.set_multicast_loop_v4(false)?;
        // mDNS uses link-local multicast (224.0.0.251) with TTL 255.
        socket.set_multicast_ttl_v4(if group.port() == 5353 { 255 } else { 1 })?;
        socket.set_nonblocking(true)?;
        Ok(Self {
            socket: socket.into(),
            next: Instant::now(),
        })
    }

    pub fn announce(&self, group: SocketAddrV4, data: &[u8]) {
        let _ = self.socket.send_to(data, group);
    }

    /// Bounded work per tick, no per-peer allocations or backlog of responses.
    pub fn poll(
        &mut self,
        ad: &Advertisement,
        now: Instant,
        mut respond: impl FnMut(SocketAddrV4, &[u8]) -> bool,
    ) {
        let mut packet = [0; 1501];
        for _ in 0..8 {
            let Ok((len, SocketAddr::V4(peer))) = self.socket.recv_from(&mut packet) else {
                break;
            };
            if now >= self.next
                && len <= 1500
                && permitted(ad, peer)
                && respond(peer, &packet[..len])
            {
                self.next = now + Duration::from_secs(1);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn require_directly_attached_hosts_and_configured_ranges() {
        let mut ad = super::super::tests::example();
        let allowed = |a: &Advertisement, ip: &str| permitted(a, ip.parse().unwrap());
        assert!(allowed(&ad, "10.2.3.8:5353"));
        for addr in [
            "10.2.3.0:5353",
            "10.2.3.255:5353",
            "10.2.3.4:5353",
            "10.2.3.8:53",
            "10.2.4.8:5353",
            "203.0.113.10:5353",
        ] {
            assert!(!allowed(&ad, addr));
        }
        ad.ranges = vec!["10.2.3.4".into()];
        assert!(!allowed(&ad, "10.2.3.8:5353"));
    }
}
