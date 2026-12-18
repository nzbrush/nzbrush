use super::*;
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let root = format!("https://api.hetzner.cloud/v1/zones/{}/rrsets", a.zone);
    let name = a.label(p)?;
    let url = format!("{root}/{name}/TXT");
    let req = |method, url: &str| a.req(method, url).bearer_auth(&a.keys["Token"]);
    let existing = optional(req(Method::GET, &url)).await?;
    let value = p.quoted();
    let records = json!([{"value":value}]);
    let Some(set) = existing else {
        if add {
            send(
                req(Method::POST, &root)
                    .json(&json!({"name":name,"type":"TXT","ttl":60,"records":records})),
            )
            .await?;
        }
        return Ok(());
    };
    let rows = set["rrset"]["records"]
        .as_array()
        .context("Invalid RRSet")?;
    let found = rows.iter().any(|r| r["value"] == value);
    if add {
        ensure!(!found, "Proof already exists");
    } else if !found {
        return Ok(());
    } else if rows.len() == 1 {
        return delete(req(Method::DELETE, &url)).await;
    }
    let op = if add { "add_records" } else { "remove_records" };
    send(req(Method::POST, &format!("{url}/actions/{op}")).json(&json!({"records":records})))
        .await?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_hetzner() {
    let calls = super::tests::roundtrip(
        "hetzner",
        &[
            r#"{"rrset":{"records":[{"value":"other"}]}}"#,
            "{}",
            r#"{"rrset":{"records":[{"value":"other"},{"value":"\"proof\""}]}}"#,
            "{}",
        ],
    )
    .await;
    assert!(
        calls[1].uri.ends_with("/actions/add_records")
            && calls[3].uri.ends_with("/actions/remove_records")
    );
    assert!(!calls[3].body.contains("other"));
}
