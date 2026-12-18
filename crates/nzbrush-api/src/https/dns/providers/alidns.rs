use super::*;
pub(super) async fn signed(a: &Api<'_>, extra: BTreeMap<&str, &str>) -> Result<Value> {
    let nonce = uuid::Uuid::new_v4().to_string();
    let date = jiff::Timestamp::now()
        .strftime("%Y-%m-%dT%H:%M:%SZ")
        .to_string();
    let mut fields = BTreeMap::from([
        ("Version", "2015-01-09"),
        ("Format", "JSON"),
        ("SignatureMethod", "HMAC-SHA1"),
        ("SignatureVersion", "1.0"),
        ("Timestamp", &date),
        ("SignatureNonce", &nonce),
        ("AccessKeyId", &a.keys["AccessKeyId"]),
    ]);
    fields.extend(extra);
    let q = query(&fields);
    let key = hmac::Key::new(
        hmac::HMAC_SHA1_FOR_LEGACY_USE_ONLY,
        format!("{}&", a.keys["AccessKeySecret"]).as_bytes(),
    );
    let sig = STANDARD.encode(hmac::sign(&key, format!("POST&%2F&{}", pct(&q)).as_bytes()));
    let res = a
        .req(Method::POST, "https://alidns.aliyuncs.com/")
        .header("content-type", "application/x-www-form-urlencoded")
        .body(format!("{q}&Signature={}", pct(&sig)))
        .send()
        .await?;
    let result: Value = res.json().await?;
    Ok(result)
}

pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let mut fields = BTreeMap::new();
    if add {
        fields.extend([
            ("Action", "AddDomainRecord"),
            ("DomainName", a.zone),
            ("RR", a.label(p)?),
            ("Type", "TXT"),
            ("Value", p.value.as_str()),
        ]);
    } else {
        fields.extend([
            ("Action", "DeleteDomainRecord"),
            ("RecordId", p.id.as_str()),
        ]);
    }
    let result = signed(a, fields).await?;
    if !add && result["Code"] == "InvalidRecordId.NotFound" {
        return Ok(());
    }
    ensure!(result.get("Code").is_none(), "AliDNS rejected change");
    if add {
        p.record(&result["RecordId"])
    } else {
        ensure!(result["RecordId"] == p.id, "Deletion not confirmed");
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_alidns() {
    let calls =
        super::tests::roundtrip("alidns", &[r#"{"RecordId":"42"}"#, r#"{"RecordId":"42"}"#]).await;
    assert!(calls[0].body.contains("Signature=") && calls[0].body.contains("RR=_acme-challenge"));
    assert!(
        calls[1].body.contains("Action=DeleteDomainRecord")
            && calls[1].body.contains("RecordId=42")
    );
}
