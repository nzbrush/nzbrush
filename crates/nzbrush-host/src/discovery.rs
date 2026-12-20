//! Opt-in LAN discovery restricted to the selected private interface.
mod lan;
mod mdns;
mod ssdp;
use nzbrush_core::config::{validate_host_whitelist_entry, Config, HttpsConfig, HttpsMode};
use nzbrush_engine::engine::NzbEngine;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::time::Duration;
use tokio::time::Instant;
use uuid::Uuid;

const GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(239, 255, 255, 250), 1900);
const SERVICE: &str = "urn:nzbrush:service:WebUI:1";

#[derive(Debug, PartialEq)]
struct Advertisement {
    interface: Ipv4Addr,
    location: String,
    seconds: u32,
    ranges: Vec<String>,
    mask: Ipv4Addr,
    allow_local_name: bool,
}

fn advertisement(
    cfg: &Config,
    addr: SocketAddr,
    https: &HttpsConfig,
    base: &str,
    mask: Ipv4Addr,
) -> Option<Advertisement> {
    let SocketAddr::V4(bound) = addr else {
        return None;
    };
    let ip = *bound.ip();
    if !cfg.enable_broadcast
        || !ip.is_private()
        || bound.port() == 0
        || !nzbrush_api::auth::is_local_client(ip.into(), &cfg.local_ranges)
        || !(1..=600).contains(&cfg.ssdp_broadcast_interval)
    {
        return None;
    }
    let (scheme, host, port) = if https.mode == HttpsMode::Off {
        ("http", ip.to_string(), bound.port())
    } else {
        ("https", https.domain.trim().to_string(), https.port)
    };
    // Only advertise the frozen listener path. Never include credentials, query
    // strings, forwarding headers, or arbitrary URLs from the mutable config.
    if port == 0
        || validate_host_whitelist_entry(&host).is_err()
        || host.contains(':')
        || (!cfg.host_whitelist.is_empty()
            && !cfg.host_whitelist.iter().any(|s| {
                s.trim()
                    .trim_end_matches('.')
                    .eq_ignore_ascii_case(host.trim_end_matches('.'))
            }))
        || !base
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"/._-".contains(&b))
        || base.split('/').any(|s| matches!(s, "." | ".."))
        || base.len() > 512
    {
        return None;
    }
    Some(Advertisement {
        interface: ip,
        location: format!("{scheme}://{host}:{port}{base}/"),
        seconds: cfg.ssdp_broadcast_interval,
        ranges: cfg.local_ranges.clone(),
        mask,
        allow_local_name: cfg.host_whitelist.is_empty(),
    })
}

fn multicast(ip: Ipv4Addr, packet: &str) -> std::io::Result<()> {
    let socket = UdpSocket::bind((ip, 0))?;
    socket.set_nonblocking(true)?;
    socket2::SockRef::from(&socket).set_multicast_if_v4(&ip)?;
    socket.set_multicast_ttl_v4(1)?;
    socket.set_multicast_loop_v4(false)?;
    socket.send_to(packet.as_bytes(), GROUP)?;
    Ok(())
}

struct Publisher<F: Fn(Ipv4Addr, &str) -> std::io::Result<()>> {
    send: F,
    id: Uuid,
    current: Option<Advertisement>,
    next: Instant,
    warned: bool,
}

impl<F: Fn(Ipv4Addr, &str) -> std::io::Result<()>> Publisher<F> {
    fn new(send: F) -> Self {
        Self {
            send,
            id: Uuid::new_v4(),
            current: None,
            next: Instant::now(),
            warned: false,
        }
    }
    async fn serve(&mut self, engine: &NzbEngine, addr: SocketAddr) {
        let mut seen = None;
        let mut search = None;
        let mut bonjour = None;
        let mut refresh = Instant::now();
        loop {
            let revision = engine.config_revision();
            if seen != Some(revision) || (self.current.is_some() && Instant::now() >= refresh) {
                seen = Some(revision);
                let mut next = None;
                if let Some(cfg) = engine.discovery_snapshot(addr) {
                    let SocketAddr::V4(local) = addr else {
                        unreachable!()
                    };
                    let mask = tokio::task::spawn_blocking(move || lan::subnet(*local.ip()))
                        .await
                        .ok()
                        .flatten();
                    if revision != engine.config_revision() {
                        continue;
                    }
                    if let Some(mask) = mask {
                        next = advertisement(&cfg, addr, &cfg.https, &cfg.url_base, mask);
                    } else {
                        seen = None;
                    }
                }
                if self.current.as_ref() != next.as_ref() {
                    search = None;
                    bonjour = None;
                    self.update(next);
                }
                if let Some(ad) = self.current.as_ref() {
                    if bonjour.is_none() {
                        bonjour = mdns::Bonjour::open(ad, self.id);
                    }
                    if search.is_none() {
                        search = ssdp::Search::open(ad)
                            .map_err(|_| tracing::warn!("SSDP search listener unavailable"))
                            .ok();
                    }
                }
                refresh = Instant::now() + Duration::from_secs(30);
            }
            let now = Instant::now();
            self.tick(now);
            if let (Some(ad), Some(listener)) = (self.current.as_ref(), &mut search) {
                listener.tick(ad, self.id, now);
            }
            if let (Some(ad), Some(listener)) = (&self.current, &mut bonjour) {
                listener.tick(ad, now);
            }
            let ms = if self.current.is_some() { 100 } else { 1000 };
            tokio::time::sleep(Duration::from_millis(ms)).await;
        }
    }

    fn emit(&mut self, alive: bool) {
        let Some(ad) = &self.current else {
            return;
        };
        let mut packet = format!(
            "NOTIFY * HTTP/1.1\r\nHOST: {GROUP}\r\nNT: {SERVICE}\r\nUSN: uuid:{}::{SERVICE}\r\n",
            self.id
        );
        if alive {
            packet.push_str(&format!("NTS: ssdp:alive\r\nCACHE-CONTROL: max-age={}\r\nLOCATION: {}\r\nSERVER: NZBrush/1.0 UPnP/1.0 NZBrush/{}\r\n",ad.seconds*3,ad.location,env!("CARGO_PKG_VERSION")));
        } else {
            packet.push_str("NTS: ssdp:byebye\r\n");
        }
        packet.push_str("\r\n");
        let failed = (self.send)(ad.interface, &packet).is_err();
        if failed && !self.warned {
            tracing::warn!("Could not send local SSDP announcement");
        }
        self.warned = failed;
    }

    fn update(&mut self, ad: Option<Advertisement>) {
        if self.current != ad {
            self.emit(false);
            self.current = ad;
            self.next = Instant::now();
        }
    }
    fn tick(&mut self, now: Instant) {
        if now >= self.next {
            if let Some(ad) = &self.current {
                self.next = now + Duration::from_secs(ad.seconds.into());
                self.emit(true);
            }
        }
    }
}

impl<F: Fn(Ipv4Addr, &str) -> std::io::Result<()>> Drop for Publisher<F> {
    fn drop(&mut self) {
        self.emit(false);
    }
}

pub(super) async fn run(engine: &NzbEngine, addr: Option<SocketAddr>) {
    let Some(addr) = addr.filter(|a| matches!(a,SocketAddr::V4(v4) if v4.ip().is_private())) else {
        return std::future::pending().await;
    };
    Publisher::new(multicast).serve(engine, addr).await;
}

#[cfg(test)]
mod tests {
    use super::*;
    const MASK: Ipv4Addr = Ipv4Addr::new(255, 255, 255, 0);
    pub(super) fn example() -> Advertisement {
        Advertisement {
            interface: Ipv4Addr::new(10, 2, 3, 4),
            location: "http://10.2.3.4:8080/".into(),
            seconds: 15,
            ranges: vec![],
            mask: MASK,
            allow_local_name: true,
        }
    }
    #[test]
    fn interval_defaults_and_toml_bounds() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("test.toml");
        let dirs = "download_dir = 'tmp'\ncomplete_dir = 'done'\nadmin_dir = 'admin'\n";
        std::fs::write(&path, dirs).unwrap();
        let defaults = Config::load_toml(&path).unwrap();
        assert!(!defaults.enable_broadcast);
        assert_eq!(defaults.ssdp_broadcast_interval, 15);
        for value in [0, 1, 600, 601] {
            std::fs::write(&path, format!("{dirs}ssdp_broadcast_interval = {value}")).unwrap();
            assert_eq!(Config::load_toml(&path).is_ok(), (1..=600).contains(&value));
        }
    }

    #[test]
    fn private_address_real_port_and_listener_policy_are_required() {
        let mut cfg = Config::default();
        let ad = |cfg: &Config, addr: &str| {
            advertisement(cfg, addr.parse().unwrap(), &cfg.https, "/rush", MASK)
        };
        let local = "192.168.3.4:43210";
        assert!(ad(&cfg, local).is_none());
        cfg.enable_broadcast = true;
        cfg.api_key = "private_key".into();
        assert_eq!(
            ad(&cfg, local).unwrap().location,
            "http://192.168.3.4:43210/rush/"
        );
        for other in [
            "0.0.0.0:80",
            "127.0.0.1:8080",
            "[::1]:80",
            "192.168.3.4:0",
            "203.0.113.10:80",
            "169.254.1.2:80",
        ] {
            assert!(ad(&cfg, other).is_none());
        }
        cfg.local_ranges = vec!["10.0.0.0/8".into()];
        assert!(ad(&cfg, local).is_none());
        cfg.local_ranges.clear();
        cfg.host_whitelist = vec!["ui.example".into()];
        assert!(ad(&cfg, local).is_none());
        cfg.https.mode = HttpsMode::Manual;
        cfg.https.domain = "ui.example".into();
        cfg.https.port = 443;
        assert_eq!(
            ad(&cfg, local).unwrap().location,
            "https://ui.example:443/rush/"
        );
        assert!(advertisement(
            &cfg,
            local.parse().unwrap(),
            &cfg.https,
            "/x?apikey=private_key",
            MASK
        )
        .is_none());
    }

    #[test]
    fn mock_announcements_obey_interval_and_withdraw_on_disable_and_shutdown() {
        let packets = std::cell::RefCell::new(Vec::new());
        let mut publisher = Publisher::new(|ip, packet: &str| {
            assert_eq!(ip, Ipv4Addr::new(10, 2, 3, 4));
            packets.borrow_mut().push(packet.to_owned());
            Ok(())
        });
        let enabled = || Some(example());
        publisher.update(enabled());
        let now = publisher.next;

        publisher.tick(now);
        publisher.tick(now + Duration::from_secs(14));
        publisher.tick(now + Duration::from_secs(15));
        publisher.update(None);
        publisher.update(enabled());
        publisher.tick(publisher.next);

        drop(publisher);
        let packets = packets.into_inner();
        assert_eq!(packets.len(), 5);
        for (i, p) in packets.iter().enumerate() {
            assert!(p.contains("NT: urn:nzbrush:service:WebUI:1\r\n"));
            assert!(p.ends_with("\r\n\r\n"));
            if matches!(i, 2 | 4) {
                assert!(p.contains("ssdp:byebye") && !p.contains("LOCATION"));
            } else {
                assert!(p.contains("ssdp:alive") && p.contains("max-age=45"));
            }
        }
    }
}
