use super::*;
// DuckDNS exposes a single TXT slot shared by all labels of a subdomain.
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let domain = a
        .zone
        .strip_suffix(".duckdns.org")
        .context("Invalid DuckDNS zone")?;
    ensure!(
        !domain.contains('.') && !domain.is_empty(),
        "Invalid DuckDNS subdomain"
    );
    let reply = json(
        a.req(Method::GET, "https://cloudflare-dns.com/dns-query")
            .header("accept", "application/dns-json")
            .query(&[("name", p.name.as_str()), ("type", "TXT")]),
    )
    .await?;
    ensure!(
        reply["TC"] == false && (reply["Status"] == 0 || reply["Status"] == 3),
        "TXT lookup failed"
    );
    if !add && reply["Answer"].as_array().is_none_or(Vec::is_empty) {
        return Ok(());
    }
    for row in reply["Answer"].as_array().into_iter().flatten() {
        ensure!(
            row["type"] == 16 && !add && (row["data"] == p.quoted() || row["data"] == p.value),
            "DuckDNS TXT slot in use"
        );
    }
    let mut req = a
        .req(Method::GET, "https://www.duckdns.org/update")
        .query(&[
            ("domains", domain),
            ("token", &a.keys["Token"]),
            ("txt", &p.value),
        ]);
    if !add {
        req = req.query(&[("clear", "true")]);
    }
    ensure!(
        send(req).await?.text().await?.trim() == "OK",
        "DuckDNS update failed"
    );
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_duckdns() {
    let calls = super::tests::roundtrip(
        "duckdns",
        &[
            r#"{"Status":0,"TC":false}"#,
            "OK",
            r#"{"Status":0,"TC":false,"Answer":[{"type":16,"data":"proof"}]}"#,
            "OK",
        ],
    )
    .await;
    assert!(calls[1].uri.contains("domains=host&") && calls[1].uri.contains("txt=proof"));
    assert!(calls[3].uri.contains("clear=true"));
}
