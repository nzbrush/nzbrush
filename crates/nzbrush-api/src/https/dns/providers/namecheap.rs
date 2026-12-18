use super::*;
use quick_xml::{events::Event, Reader};
type Fields = BTreeMap<String, String>;
pub(super) async fn inspect(a: &Api<'_>) -> Result<()> {
    parse_hosts(&call(a, "getHosts", Fields::new()).await?, a.zone, false)?;
    Ok(())
}
async fn call(a: &Api<'_>, action: &str, mut data: Fields) -> Result<String> {
    let (sld, tld) = a.zone.split_once('.').context("Missing TLD")?;
    for (key, val) in [
        ("ApiUser", &a.keys["ApiUser"]),
        ("UserName", &a.keys["ApiUser"]),
        ("ApiKey", &a.keys["ApiKey"]),
        ("ClientIp", &a.keys["ClientIp"]),
    ] {
        data.insert(key.into(), val.clone());
    }
    data.insert("Command".into(), format!("namecheap.domains.dns.{action}"));
    data.insert("SLD".into(), sld.into());
    data.insert("TLD".into(), tld.into());
    Ok(send(
        a.req(Method::POST, "https://api.namecheap.com/xml.response")
            .form(&data),
    )
    .await?
    .text()
    .await?)
}
fn parse_hosts(xml: &str, zone: &str, writing: bool) -> Result<Vec<Fields>> {
    let mut reader = Reader::from_str(xml);
    let mut ok = false;
    let mut result = false;
    let mut closed = false;
    let mut rows = vec![];
    loop {
        match reader.read_event()? {
            Event::Start(e) | Event::Empty(e) => {
                let mut attrs = Fields::new();
                for item in e.attributes() {
                    let at = item?;
                    attrs.insert(
                        std::str::from_utf8(at.key.as_ref())?.to_owned(),
                        at.unescape_value()?.into_owned(),
                    );
                }
                let get = |name: &str| attrs.get(name).map(String::as_str).unwrap_or_default();
                match e.local_name().as_ref() {
                    b"ApiResponse" => ok = get("Status") == "OK",
                    b"DomainDNSSetHostsResult" if writing => result = get("IsSuccess") == "true",
                    b"DomainDNSGetHostsResult" if !writing => {
                        ensure!(
                            get("Domain").eq_ignore_ascii_case(zone)
                                && get("IsUsingOurDNS") == "true"
                                && matches!(get("EmailType"), "" | "MX"),
                            "Unsupported Namecheap zone"
                        );
                        result = true;
                    }
                    b"host" | b"Host" => {
                        ensure!(
                            matches!(get("Type"), "A" | "AAAA" | "CNAME" | "TXT" | "MX" | "NS")
                                && matches!(get("IsActive"), "" | "true" | "1")
                                && matches!(get("IsDDNSEnabled"), "" | "false" | "0")
                                && !get("TTL").is_empty()
                                && !get("Name").is_empty()
                                && !get("Address").is_empty()
                                && (get("Type") != "MX" || !get("MXPref").is_empty()),
                            "Unsupported Namecheap host"
                        );
                        rows.push(attrs);
                    }
                    b"CommandResponse" | b"Errors" | b"Warnings" | b"RequestedCommand"
                    | b"Server" | b"GMTTimeDifference" | b"ExecutionTime" => {}
                    _ => anyhow::bail!("Unexpected Namecheap response"),
                }
            }
            Event::End(e) if e.local_name().as_ref() == b"ApiResponse" => closed = true,
            Event::Eof => break,
            _ => {}
        }
    }
    ensure!(ok && result && closed, "Namecheap rejected operation");
    Ok(rows)
}
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let name = a.label(p)?;
    let old = parse_hosts(&call(a, "getHosts", Fields::new()).await?, a.zone, false)?;
    let mut rows = old.clone();
    let found = rows
        .iter()
        .position(|r| r["Type"] == "TXT" && r["Name"] == name && r["Address"] == p.value);
    if add {
        ensure!(
            found.is_none() && !rows.is_empty(),
            "Require existing Namecheap records"
        );
        rows.push(Fields::from([
            ("Name".into(), name.into()),
            ("Type".into(), "TXT".into()),
            ("Address".into(), p.value.clone()),
            ("TTL".into(), "60".into()),
        ]));
    } else if let Some(i) = found {
        rows.remove(i);
    } else {
        return Ok(());
    }
    ensure!(
        !rows.is_empty() && rows.len() <= 150,
        "Unsupported host count"
    );
    let mut data = Fields::new();
    for (i, row) in rows.iter().enumerate() {
        for (src, dst) in [
            ("Name", "HostName"),
            ("Type", "RecordType"),
            ("Address", "Address"),
            ("TTL", "TTL"),
            ("MXPref", "MXPref"),
        ] {
            if let Some(v) = row.get(src) {
                data.insert(format!("{dst}{}", i + 1), v.clone());
            }
        }
        if row["Type"] == "MX" {
            data.insert("EmailType".into(), "MX".into());
        }
    }
    // setHosts replaces the entire zone. Refuse a changed snapshot.
    ensure!(
        old == parse_hosts(&call(a, "getHosts", Fields::new()).await?, a.zone, false)?,
        "Concurrent DNS change"
    );
    parse_hosts(&call(a, "setHosts", data).await?, a.zone, true)?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_namecheap() {
    let orig = r#"<ApiResponse Status="OK">
        <DomainDNSGetHostsResult Domain="example.org" IsUsingOurDNS="true">
            <Host Type="A" Name="@" Address="192.0.2.1" TTL="1800"/>
        </DomainDNSGetHostsResult></ApiResponse>"#;
    let after = r#"<ApiResponse Status="OK">
        <DomainDNSGetHostsResult Domain="example.org" IsUsingOurDNS="true">
            <host Type="A" Name="@" Address="192.0.2.1" TTL="1800"/>
            <host Type="TXT" Name="_acme-challenge" Address="proof" TTL="60"/>
        </DomainDNSGetHostsResult></ApiResponse>"#;
    let ok =
        r#"<ApiResponse Status="OK"><DomainDNSSetHostsResult IsSuccess="true"/></ApiResponse>"#;
    let calls = super::tests::roundtrip("namecheap", &[orig, orig, ok, after, after, ok]).await;
    assert!(calls[2].body.contains("Address2=proof"));
    assert!(calls[5].body.contains("Address1=192.0.2.1") && !calls[5].body.contains("proof"));
}

#[cfg(test)]
#[test]
fn unsupported_or_incomplete_host_lists_are_never_replayed() {
    let xml = r#"<ApiResponse Status="OK">
        <DomainDNSGetHostsResult Domain="example.org" IsUsingOurDNS="true">
            <Host Type="A" Name="@" Address="192.0.2.1" TTL="1800"/>
        </DomainDNSGetHostsResult></ApiResponse>"#;
    for invalid in [
        xml.replace("Type=\"A\"", "Type=\"URL\""),
        xml.replace("</ApiResponse>", ""),
        xml.replace("Type=", "IsDDNSEnabled=\"true\" Type="),
    ] {
        assert!(parse_hosts(&invalid, "example.org", false).is_err());
    }
}
