//! DNS-SD Web UI service for local Bonjour browsers. Never unicast to a
//! requester or resolve an external host on its behalf.
use super::{lan::Listener, Advertisement, Duration, Instant, Ipv4Addr, SocketAddrV4, Uuid};

const GROUP: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
const BROWSE: &str = "_services._dns-sd._udp.local";
const PTR: u16 = 12;
const A: u16 = 1;
const TXT: u16 = 16;
const SRV: u16 = 33;

fn name(s: &str) -> Vec<u8> {
    let mut out = Vec::new();
    for label in s.split('.') {
        out.push(label.len() as u8);
        out.extend_from_slice(label.as_bytes());
    }
    out.push(0);
    out
}

fn record(out: &mut Vec<u8>, key: &str, kind: u16, ttl: u32, data: &[u8]) {
    let class: u16 = if kind == PTR { 1 } else { 0x8001 };
    out.extend(name(key));
    out.extend(kind.to_be_bytes());
    out.extend(class.to_be_bytes());
    out.extend(ttl.to_be_bytes());
    out.extend((data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out[7] += 1;
}

struct Service {
    service: &'static str,
    instance: String,
    target: String,
    address: Option<Ipv4Addr>,
    port: u16,
    txt: Vec<u8>,
}

impl Service {
    fn new(ad: &Advertisement, id: Uuid) -> Option<Self> {
        let (scheme, endpoint) = ad.location.split_once("://")?;
        let (endpoint, path) = endpoint.split_once('/')?;
        let (domain, port) = endpoint.rsplit_once(':')?;
        let id = &id.simple().to_string()[..12];
        let (service, target, address) = match scheme {
            "http" if ad.allow_local_name => (
                "_http._tcp.local",
                format!("nzbrush-{id}.local"),
                Some(ad.interface),
            ),
            "https" if domain.parse::<Ipv4Addr>().is_err() => (
                "_https._tcp.local",
                domain.trim_end_matches('.').to_owned(),
                None,
            ),
            _ => return None,
        };
        let text = format!("path=/{path}");
        let mut txt = vec![u8::try_from(text.len()).ok()?];
        txt.extend(text.as_bytes());
        Some(Self {
            service,
            instance: format!("NZBrush-{id}.{service}"),
            target,
            address,
            port: port.parse().ok()?,
            txt,
        })
    }

    fn records(&self, ttl: u32, browse: bool) -> Vec<u8> {
        let mut out = vec![0, 0, 0x84, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        if browse {
            record(&mut out, BROWSE, PTR, ttl, &name(self.service));
            return out;
        }
        record(&mut out, self.service, PTR, ttl, &name(&self.instance));
        let mut srv = vec![0; 4];
        srv.extend(self.port.to_be_bytes());
        srv.extend(name(&self.target));
        record(&mut out, &self.instance, SRV, ttl, &srv);
        record(&mut out, &self.instance, TXT, ttl, &self.txt);
        if let Some(ip) = self.address {
            record(&mut out, &self.target, A, ttl, &ip.octets());
        }
        out
    }

    /// Accept a bounded number of native mDNS questions. Ignore responses,
    /// probes and malformed packets. Other services may already be known.
    fn query(&self, p: &[u8]) -> Option<bool> {
        if p.get(2..4)? != [0, 0] || p.get(8..10)? != [0; 2] {
            return None;
        }
        let count = u16::from_be_bytes([p[4], p[5]]);
        if !(1..=8).contains(&count) {
            return None;
        }
        let mut at = 12;
        let mut answer = None;
        for _ in 0..count {
            let q = question_name(p, &mut at)?;
            let kind = u16::from_be_bytes([*p.get(at)?, *p.get(at + 1)?]);
            let class = u16::from_be_bytes([*p.get(at + 2)?, *p.get(at + 3)?]) & 0x7fff;
            at += 4;
            if class != 1 {
                continue;
            }
            if q.eq_ignore_ascii_case(BROWSE) && matches!(kind, PTR | 255) {
                answer.get_or_insert(true);
            } else if (q.eq_ignore_ascii_case(self.service) && matches!(kind, PTR | 255))
                || (q.eq_ignore_ascii_case(&self.instance) && matches!(kind, SRV | TXT | 255))
                || (self.address.is_some()
                    && q.eq_ignore_ascii_case(&self.target)
                    && matches!(kind, A | 255))
            {
                answer = Some(false);
            }
        }
        // Skip known-answer RRs from browsers sharing this service type.
        for _ in 0..u16::from_be_bytes([p[6], p[7]]) {
            question_name(p, &mut at)?;
            let len = u16::from_be_bytes([*p.get(at + 8)?, *p.get(at + 9)?]);
            at += 10 + usize::from(len);
            p.get(..at)?;
        }
        answer
    }
}

fn question_name(p: &[u8], at: &mut usize) -> Option<String> {
    let mut pos = *at;
    let mut end = None;
    let mut name = String::new();
    // Backward compression pointers only, with a hard iteration limit.
    for _ in 0..32 {
        let len = *p.get(pos)?;
        if len & 0xc0 == 0xc0 {
            let to = usize::from(len & 63) * 256 + usize::from(*p.get(pos + 1)?);
            if !(12..pos).contains(&to) {
                return None;
            }
            end.get_or_insert(pos + 2);
            pos = to;
            continue;
        }
        pos += 1;
        if len == 0 {
            *at = end.unwrap_or(pos);
            return Some(name);
        }
        if len > 63 || name.len() + usize::from(len) > 253 {
            return None;
        }
        let label = std::str::from_utf8(p.get(pos..pos + usize::from(len))?).ok()?;
        if label.contains('.') {
            return None;
        }
        if !name.is_empty() {
            name.push('.');
        }
        name.push_str(label);
        pos += usize::from(len);
    }
    None
}

pub(super) struct Bonjour {
    service: Service,
    socket: Listener,
    announce: Instant,
    pending: Option<(Instant, bool)>,
}

impl Bonjour {
    pub fn open(ad: &Advertisement, id: Uuid) -> Option<Self> {
        let service = Service::new(ad, id)?;
        let socket = Listener::open(ad, GROUP)
            .map_err(|_| tracing::warn!("Bonjour listener unavailable"))
            .ok()?;
        Some(Self {
            service,
            socket,
            announce: Instant::now(),
            pending: None,
        })
    }
    pub fn tick(&mut self, ad: &Advertisement, now: Instant) {
        self.socket.poll(ad, now, |peer, p| {
            if peer.port() != GROUP.port() {
                return false;
            }
            if let Some(browse) = self.service.query(p) {
                self.pending = Some((now + Duration::from_millis(50), browse));
                return true;
            }
            false
        });
        if self.pending.is_some_and(|(due, _)| now >= due) {
            if let Some((_, browse)) = self.pending.take() {
                self.send(120, browse);
                if !browse {
                    self.announce = now + Duration::from_secs(90);
                }
            }
        } else if now >= self.announce {
            self.send(120, false);
            self.announce = now + Duration::from_secs(90);
        }
    }
    fn send(&self, ttl: u32, browse: bool) {
        self.socket
            .announce(GROUP, &self.service.records(ttl, browse));
    }
}

impl Drop for Bonjour {
    fn drop(&mut self) {
        self.send(0, false);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn request(key: &str) -> Vec<u8> {
        let mut q = vec![0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0];
        q.extend(name(key));
        q.extend([0, 12, 0, 1]);
        q
    }
    #[test]
    fn multicast_queries_and_withdrawal() {
        let ad = super::super::tests::example();
        let web = Service::new(&ad, Uuid::nil()).unwrap();
        let mut q = request("_http._tcp.local");
        assert_eq!(web.query(&q), Some(false));
        let mut known = q.clone();
        known[7] = 1;
        assert_eq!(web.query(&known), None);
        known[7] = 0; // record() increments ANCOUNT.
        record(
            &mut known,
            "_http._tcp.local",
            PTR,
            120,
            &name("NAS._http._tcp.local"),
        );
        assert_eq!(web.query(&known), Some(false));
        known[9] = 1;
        assert_eq!(web.query(&known), None);
        assert_eq!(web.query(&request(BROWSE)), Some(true));
        assert_eq!(web.query(&request("_ssh._tcp.local")), None);
        for len in 0..q.len() {
            assert!(web.query(&q[..len]).is_none());
        }
        q[5] = 2;
        q.extend([0xc0, 12, 0, 12, 0x80, 1]);
        assert_eq!(web.query(&q), Some(false));
        q[12] = 0xc0;
        assert!(web.query(&q).is_none());
        for ttl in [120, 0] {
            let packet = web.records(ttl, false);
            assert!(web.query(&packet).is_none());
            assert_eq!(packet[7], 4);
            assert!(packet.ends_with(&ad.interface.octets()));
            let mut at = 12;
            for kind in [PTR, SRV, TXT, A] {
                question_name(&packet, &mut at).unwrap();
                assert_eq!(packet[at..at + 2], kind.to_be_bytes());
                assert_eq!(packet[at + 4..at + 8], ttl.to_be_bytes());
                at += 10 + usize::from(u16::from_be_bytes([packet[at + 8], packet[at + 9]]));
            }
            assert_eq!(at, packet.len());
        }
    }
    #[test]
    fn respects_host_policy_and_tls_identity() {
        let mut ad = super::super::tests::example();
        ad.allow_local_name = false;
        assert!(Service::new(&ad, Uuid::nil()).is_none());
        ad.location = "https://example.org:443/rush/".into();
        let web = Service::new(&ad, Uuid::nil()).unwrap();
        assert!(web.address.is_none());
        assert_eq!(web.target, "example.org");
        assert_eq!(web.port, 443);
        assert_eq!(web.service, "_https._tcp.local");
        assert_eq!(&web.txt[1..], b"path=/rush/");
    }
}
