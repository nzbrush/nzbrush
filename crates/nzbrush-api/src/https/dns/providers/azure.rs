use super::*;
pub(super) async fn authorize(a: &Api<'_>) -> Result<(String, String)> {
    let k = &a.keys;
    let auth = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        k["TenantId"]
    );
    let token = json(a.req(Method::POST, &auth).form(&[
        ("client_id", k["ClientId"].as_str()),
        ("client_secret", &k["ClientSecret"]),
        ("grant_type", "client_credentials"),
        ("scope", "https://management.azure.com/.default"),
    ]))
    .await?;
    let bearer = token["access_token"]
        .as_str()
        .context("Missing access token")?;
    let scope = format!(
        "https://management.azure.com/subscriptions/{}/resourceGroups/{}",
        k["SubscriptionId"], k["ResourceGroup"]
    );
    Ok((scope, bearer.to_owned()))
}

pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let (scope, token) = authorize(a).await?;
    let bearer = token.as_str();
    let url = format!(
        "{scope}/providers/Microsoft.Network/dnsZones/{}/TXT/{}?api-version=2018-05-01",
        a.zone,
        a.label(p)?
    );
    let req = |m| a.req(m, &url).bearer_auth(bearer);
    let old = optional(req(Method::GET)).await?;
    let mut props = if let Some(v) = &old {
        v["properties"].clone()
    } else {
        json!({"TTL":60,"TXTRecords":[]})
    };
    let rr = props["TXTRecords"]
        .as_array_mut()
        .context("Invalid Azure TXT set")?;
    let val = json!([p.value]);
    if add {
        ensure!(
            !rr.iter().any(|r| r["value"] == val),
            "Proof already exists"
        );
        rr.push(json!({"value":val}));
    } else if let Some(i) = rr.iter().position(|r| r["value"] == val) {
        rr.remove(i);
    } else {
        return Ok(());
    }
    let empty = rr.is_empty();
    let mut r = req(if empty { Method::DELETE } else { Method::PUT });
    if let Some(v) = old {
        r = r.header(
            "If-Match",
            v["etag"].as_str().context("Missing Azure etag")?,
        );
    } else {
        r = r.header("If-None-Match", "*");
    }
    if !empty {
        let obj = props.as_object_mut().context("Invalid properties")?;
        obj.remove("fqdn");
        obj.remove("provisioningState");
        r = r.json(&json!({"properties":props}));
    }
    send(r).await?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_azure() {
    let auth = r#"{"access_token":"abc"}"#;
    let set = r#"{"etag":"old","properties":{"TTL":60,"TXTRecords":[{"value":["proof"]},{"value":["other"]}]}}"#;
    let calls = super::tests::roundtrip("azure", &[auth, "404", "", auth, set, ""]).await;
    assert_eq!(calls[2].headers["if-none-match"], "*");
    assert_eq!(calls[5].headers["if-match"], "old");
    assert!(calls[5].body.contains("other") && !calls[5].body.contains("proof"));
}
