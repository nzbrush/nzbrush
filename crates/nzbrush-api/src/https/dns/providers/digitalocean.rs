use super::*;
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let url = format!("https://api.digitalocean.com/v2/domains/{}/records", a.zone);
    let token = &a.keys["Token"];
    if !add {
        return delete(
            a.req(Method::DELETE, &format!("{url}/{}", p.id))
                .bearer_auth(token),
        )
        .await;
    }
    let r = json(
        a.req(Method::POST, &url)
            .bearer_auth(token)
            .json(&json!({"type":"TXT","name":a.label(p)?,"data":p.value,"ttl":60})),
    )
    .await?;
    p.record(&r["domain_record"]["id"])
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_digitalocean() {
    let calls =
        super::tests::roundtrip("digitalocean", &[r#"{"domain_record":{"id":42}}"#, ""]).await;
    assert!(calls[0].body.contains("proof"));
    assert_eq!(calls[1].method, Method::DELETE);
    assert!(calls[1].uri.ends_with("/records/42"));
}
