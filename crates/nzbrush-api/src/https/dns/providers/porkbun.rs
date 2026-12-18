use super::*;
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let mut body = json!({"apikey":a.keys["apikey"],"secretapikey":a.keys["secretapikey"]});
    let path = if add {
        body["name"] = json!(a.relative(p)?);
        body["type"] = json!("TXT");
        body["content"] = json!(p.value);
        body["ttl"] = json!("600");
        format!("create/{}", a.zone)
    } else {
        format!("delete/{}/{}", a.zone, p.id)
    };
    let r = json(
        a.req(
            Method::POST,
            &format!("https://api.porkbun.com/api/json/v3/dns/{path}"),
        )
        .json(&body),
    )
    .await?;
    ensure!(r["status"] == "SUCCESS", "Porkbun rejected change");
    if add {
        p.record(&r["id"])?;
    }
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_porkbun() {
    let calls = super::tests::roundtrip(
        "porkbun",
        &[r#"{"status":"SUCCESS","id":42}"#, r#"{"status":"SUCCESS"}"#],
    )
    .await;
    assert!(calls[0].uri.ends_with("/create/example.org") && calls[0].body.contains("proof"));
    assert!(calls[1].uri.ends_with("/delete/example.org/42"));
}
