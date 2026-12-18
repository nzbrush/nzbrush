use super::*;
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let name = a.label(p)?;
    let url = format!(
        "https://api.godaddy.com/v1/domains/{}/records/TXT/{name}",
        a.zone
    );
    let req = |m| {
        a.req(m, &url).header(
            "Authorization",
            format!("sso-key {}:{}", a.keys["Key"], a.keys["Secret"]),
        )
    };
    let original = optional(req(Method::GET)).await?;
    let mut rows = original.clone().unwrap_or(json!([]));
    let records = rows.as_array_mut().context("Invalid GoDaddy record set")?;
    ensure!(
        records.len() + usize::from(add) < 100
            && records
                .iter()
                .all(|r| r["type"] == "TXT" && r["name"] == name && r["data"].is_string()),
        "Incomplete record set"
    );
    let found = records.iter().position(|r| r["data"] == p.value);
    if add {
        ensure!(found.is_none(), "Proof already exists");
        let ttl = records
            .first()
            .and_then(|r| r["ttl"].as_u64())
            .unwrap_or(600);
        records.push(json!({"type":"TXT","name":name,"data":p.value,"ttl":ttl}));
    } else if let Some(i) = found {
        records.remove(i);
    } else {
        return Ok(());
    }
    // No conditional update API. Recheck before replacing this owner.
    ensure!(
        optional(req(Method::GET)).await? == original,
        "Concurrent DNS change"
    );
    if records.is_empty() {
        delete(req(Method::DELETE)).await
    } else {
        send(req(Method::PUT).json(&rows)).await?;
        Ok(())
    }
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_godaddy() {
    let old = r#"[{"name":"_acme-challenge","type":"TXT","data":"other","ttl":900}]"#;
    let new = r#"[{"name":"_acme-challenge","type":"TXT","data":"other","ttl":900},{"name":"_acme-challenge","type":"TXT","data":"proof","ttl":900}]"#;
    let calls = super::tests::roundtrip("godaddy", &[old, old, "", new, new, ""]).await;
    assert!(calls[2].body.contains("proof"));
    assert!(calls[5].body.contains("other") && !calls[5].body.contains("proof"));
}
