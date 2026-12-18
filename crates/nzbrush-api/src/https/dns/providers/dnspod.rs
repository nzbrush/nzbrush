use super::*;
pub(super) async fn signed(a: &Api<'_>, action: &str, body: Value) -> Result<Value> {
    let body = body.to_string();
    let ts = jiff::Timestamp::now();
    let date = ts.strftime("%Y-%m-%d").to_string();
    let stamp = ts.as_second().to_string();
    let host = "dnspod.tencentcloudapi.com";
    let mime = "application/json; charset=utf-8";
    let canonical = format!(
        "POST\n/\n\ncontent-type:{mime}\nhost:{host}\n\ncontent-type;host\n{}",
        hash(&body)
    );
    let scope = format!("{date}/dnspod/tc3_request");
    let raw = format!("TC3-HMAC-SHA256\n{stamp}\n{scope}\n{}", hash(&canonical));
    let day = mac(format!("TC3{}", a.keys["SecretKey"]).as_bytes(), &date);
    let sig = hex::encode(mac(&mac(&mac(&day, "dnspod"), "tc3_request"), &raw));
    let auth = format!(
        "TC3-HMAC-SHA256 Credential={}/{scope}, SignedHeaders=content-type;host, Signature={sig}",
        a.keys["SecretId"]
    );
    let r = json(
        a.req(Method::POST, &format!("https://{host}/"))
            .header("Authorization", auth)
            .header("Content-Type", mime)
            .header("X-TC-Action", action)
            .header("X-TC-Version", "2021-03-23")
            .header("X-TC-Timestamp", stamp)
            .body(body),
    )
    .await?;
    Ok(r)
}

pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let (action, body) = if add {
        (
            "CreateRecord",
            json!({"Domain":a.zone,"SubDomain":a.label(p)?,"RecordType":"TXT","RecordLine":"默认","Value":p.value}),
        )
    } else {
        (
            "DeleteRecord",
            json!({"Domain":a.zone,"RecordId":p.id.parse::<u64>()?}),
        )
    };
    let r = signed(a, action, body).await?;
    let res = &r["Response"];
    if !add && res["Error"]["Code"] == "ResourceNotFound.NoDataOfRecord" {
        return Ok(());
    }
    ensure!(
        res["RequestId"].is_string() && res.get("Error").is_none(),
        "DNSPod rejected change"
    );
    if add {
        p.record(&res["RecordId"])?;
    }
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_dnspod() {
    let calls = super::tests::roundtrip(
        "dnspod",
        &[
            r#"{"Response":{"RecordId":42,"RequestId":"ok"}}"#,
            r#"{"Response":{"RequestId":"ok"}}"#,
        ],
    )
    .await;
    assert_eq!(calls[0].headers["x-tc-action"], "CreateRecord");
    assert!(calls[0].headers["authorization"]
        .to_str()
        .unwrap()
        .contains("tc3_request"));
    assert!(calls[1].body.contains(r#""RecordId":42"#));
}
