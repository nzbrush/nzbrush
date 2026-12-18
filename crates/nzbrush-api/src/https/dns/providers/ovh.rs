use super::*;
pub(super) fn request(a: &Api<'_>, m: Method, path: &str, body: &str) -> RequestBuilder {
    let host = match a.keys["Region (eu/ca/us)"].as_str() {
        "ca" => "ca.api.ovh.com",
        "us" => "api.us.ovhcloud.com",
        _ => "eu.api.ovh.com",
    };
    let url = format!("https://{host}/1.0/domain/zone/{}/{}", a.zone, path);
    let ts = now();
    let raw = format!(
        "{}+{}+{m}+{url}+{body}+{ts}",
        a.keys["ApplicationSecret"], a.keys["ConsumerKey"]
    );
    let sig = hex::encode(digest::digest(
        &digest::SHA1_FOR_LEGACY_USE_ONLY,
        raw.as_bytes(),
    ));
    a.req(m, &url)
        .header("X-Ovh-Application", &a.keys["ApplicationKey"])
        .header("X-Ovh-Consumer", &a.keys["ConsumerKey"])
        .header("X-Ovh-Timestamp", ts.to_string())
        .header("X-Ovh-Signature", format!("$1${sig}"))
        .header("content-type", "application/json")
        .body(body.to_owned())
}
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    if add {
        let body = json!({"fieldType":"TXT","subDomain":a.relative(p)?,"target":p.value,"ttl":60})
            .to_string();
        let r = json(request(a, Method::POST, "record", &body)).await?;
        p.record(&r["id"])?;
    } else {
        delete(request(a, Method::DELETE, &format!("record/{}", p.id), "")).await?;
    }
    if let Err(e) = send(request(a, Method::POST, "refresh", "")).await {
        if add {
            let _ = delete(request(a, Method::DELETE, &format!("record/{}", p.id), "")).await;
        }
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_ovh() {
    let calls = super::tests::roundtrip("ovh", &[r#"{"id":42}"#, "", "", ""]).await;
    assert!(calls[0].headers["x-ovh-signature"]
        .to_str()
        .unwrap()
        .starts_with("$1$"));
    assert!(calls[1].uri.ends_with("/refresh") && calls[3].uri.ends_with("/refresh"));
    assert!(calls[2].uri.ends_with("/record/42"));
}
