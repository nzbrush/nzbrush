use super::{lan::Listener, Advertisement, Instant, SocketAddrV4, UdpSocket, Uuid, GROUP, SERVICE};

fn search(packet: &[u8]) -> bool {
    let Ok(request) = std::str::from_utf8(packet) else {
        return false;
    };
    if !request.is_ascii() || !request.ends_with("\r\n\r\n") {
        return false;
    }
    let mut lines = request[..request.len() - 4].split("\r\n");
    if lines.next() != Some("M-SEARCH * HTTP/1.1") {
        return false;
    }
    let mut headers = 0;
    for line in lines {
        let Some((key, value)) = line.split_once(':') else {
            return false;
        };
        let value = value.trim();
        let flag = if key.eq_ignore_ascii_case("host") {
            if value != "239.255.255.250:1900" {
                return false;
            }
            1
        } else if key.eq_ignore_ascii_case("man") {
            if !value.eq_ignore_ascii_case("\"ssdp:discover\"") {
                return false;
            }
            2
        } else if key.eq_ignore_ascii_case("mx") {
            if !matches!(value.parse::<u32>(), Ok(1..)) {
                return false;
            }
            4
        } else if key.eq_ignore_ascii_case("st") {
            if !(value == SERVICE || value.eq_ignore_ascii_case("ssdp:all")) {
                return false;
            }
            8
        } else {
            continue;
        };
        if headers & flag != 0 {
            return false;
        }
        headers |= flag;
    }
    headers == 15
}

fn response(ad: &Advertisement, id: Uuid, packet: &[u8]) -> Option<String> {
    if !search(packet) {
        return None;
    }
    let msg = format!(
        concat!(
            "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age={}\r\nEXT:\r\nLOCATION: {}\r\n",
            "SERVER: NZBrush/1.0 UPnP/1.0 NZBrush/{}\r\nST: {}\r\nUSN: uuid:{}::{}\r\n\r\n"
        ),
        ad.seconds * 3,
        ad.location,
        env!("CARGO_PKG_VERSION"),
        SERVICE,
        id,
        SERVICE
    );
    (msg.len() <= packet.len() * 4).then_some(msg)
}

pub(super) struct Search {
    listener: Listener,
    tx: UdpSocket,
    pending: Option<(Instant, SocketAddrV4, String)>,
}
impl Search {
    pub fn open(ad: &Advertisement) -> std::io::Result<Self> {
        let listener = Listener::open(ad, GROUP)?;
        let tx = UdpSocket::bind((ad.interface, 0))?;
        tx.set_ttl(1)?;
        tx.set_nonblocking(true)?;
        Ok(Self {
            listener,
            tx,
            pending: None,
        })
    }
    pub fn tick(&mut self, ad: &Advertisement, id: Uuid, now: Instant) {
        if self.pending.as_ref().is_some_and(|(due, _, _)| now >= *due) {
            if let Some((_, to, msg)) = self.pending.take() {
                let _ = self.tx.send_to(msg.as_bytes(), to);
            }
        }
        self.listener.poll(ad, now, |peer, packet| {
            if let Some(msg) = response(ad, id, packet) {
                let delay =
                    std::time::Duration::from_millis((Uuid::new_v4().as_u128() % 500) as u64);
                self.pending = Some((now + delay, peer, msg));
                return true;
            }
            false
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn answers_only_valid_local_service_searches() {
        let ad = super::super::tests::example();
        let id = Uuid::nil();
        let request="M-SEARCH * HTTP/1.1\r\nHost: 239.255.255.250:1900\r\nMan: \"ssdp:discover\"\r\nMX: 1\r\nST: ssdp:all\r\n\r\n";
        for target in ["ssdp:all", SERVICE] {
            let msg = response(&ad, id, request.replace("ssdp:all", target).as_bytes()).unwrap();
            assert!(
                msg.starts_with("HTTP/1.1 200 OK\r\n")
                    && msg.contains(&ad.location)
                    && msg.contains(SERVICE)
            );
        }
        for bad in [
            request.replace("ssdp:all", "upnp:rootdevice"),
            request.replace("MX: 1", "MX: 0"),
            request.replace("ssdp:discover", "ssdp:alive"),
            request.replace("ST:", "ST: ssdp:all\r\nST:"),
            request.replace("M-SEARCH", "NOTIFY"),
        ] {
            assert!(response(&ad, id, bad.as_bytes()).is_none());
        }
    }
}
