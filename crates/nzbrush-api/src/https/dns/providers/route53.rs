use super::*;
const HOST: &str = "route53.amazonaws.com";
pub(super) fn signed(
    a: &Api<'_>,
    method: Method,
    path: &str,
    q: &str,
    body: &str,
) -> RequestBuilder {
    let ts = jiff::Timestamp::now()
        .strftime("%Y%m%dT%H%M%SZ")
        .to_string();
    let day = &ts[..8];
    let mut headers = BTreeMap::from([("host", HOST), ("x-amz-date", ts.as_str())]);
    if let Some(token) = a.keys.get("SessionToken").filter(|v| !v.is_empty()) {
        headers.insert("x-amz-security-token", token);
    }
    let names = headers.keys().copied().collect::<Vec<_>>().join(";");
    let lines = headers
        .iter()
        .map(|(k, v)| format!("{k}:{v}\n"))
        .collect::<String>();
    let canonical = format!("{method}\n{path}\n{q}\n{lines}\n{names}\n{}", hash(body));
    let scope = format!("{day}/us-east-1/route53/aws4_request");
    let raw = format!("AWS4-HMAC-SHA256\n{ts}\n{scope}\n{}", hash(&canonical));
    let mut key = format!("AWS4{}", a.keys["SecretAccessKey"]).into_bytes();
    for part in scope.split('/') {
        key = mac(&key, part);
    }
    let sig = hex::encode(mac(&key, &raw));
    let auth = format!(
        "AWS4-HMAC-SHA256 Credential={}/{scope}, SignedHeaders={names}, Signature={sig}",
        a.keys["AccessKeyId"]
    );
    let mut url = format!("https://{HOST}{path}");
    if !q.is_empty() {
        url.push('?');
        url.push_str(q);
    }
    let mut r = a.req(method, &url).header("Authorization", auth);
    for (k, v) in headers {
        r = r.header(k, v);
    }
    if body.is_empty() {
        r
    } else {
        r.header("Content-Type", "application/xml")
            .body(body.to_owned())
    }
}
#[derive(Deserialize)]
struct List {
    #[serde(rename = "ResourceRecordSets")]
    sets: Sets,
}
#[derive(Deserialize)]
struct Sets {
    #[serde(rename = "ResourceRecordSet", default)]
    items: Vec<Set>,
}
#[derive(Deserialize)]
struct Set {
    #[serde(rename = "Name")]
    name: String,
    #[serde(rename = "Type")]
    kind: String,
    #[serde(rename = "TTL")]
    ttl: Option<u32>,
    #[serde(rename = "ResourceRecords")]
    values: Option<Values>,
    #[serde(rename = "SetIdentifier")]
    policy: Option<String>,
    #[serde(rename = "HealthCheckId")]
    health: Option<String>,
}
#[derive(Deserialize)]
struct Values {
    #[serde(rename = "ResourceRecord")]
    rows: Vec<Row>,
}
#[derive(Deserialize)]
struct Row {
    #[serde(rename = "Value")]
    value: String,
}
fn change(action: &str, name: &str, ttl: u32, values: &[String]) -> String {
    let records = values
        .iter()
        .map(|v| {
            format!(
                "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                quick_xml::escape::escape(v)
            )
        })
        .collect::<String>();
    format!(
        "<Change><Action>{action}</Action>
        <ResourceRecordSet>
        <Name>{name}</Name><Type>TXT</Type><TTL>{ttl}</TTL>
        <ResourceRecords>{records}</ResourceRecords>
        </ResourceRecordSet></Change>"
    )
}
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let path = format!("/2013-04-01/hostedzone/{}/rrset", a.keys["HostedZoneId"]);
    let name = format!("{}.", p.name);
    let q = format!("maxitems=1&name={name}&type=TXT");
    let xml = send(signed(a, Method::GET, &path, &q, ""))
        .await?
        .text()
        .await?;
    let list: List = quick_xml::de::from_str(&xml)?;
    let mut changes = String::new();
    let mut ttl = 60;
    let mut rows = vec![];
    if let Some(old) = list
        .sets
        .items
        .into_iter()
        .find(|s| s.name.eq_ignore_ascii_case(&name) && s.kind == "TXT")
    {
        ensure!(
            old.policy.is_none() && old.health.is_none(),
            "Only simple TXT records are supported"
        );
        ttl = old.ttl.context("Missing TTL")?;
        rows = old
            .values
            .context("Missing TXT values")?
            .rows
            .into_iter()
            .map(|r| r.value)
            .collect();
        changes.push_str(&change("DELETE", &name, ttl, &rows));
    }
    let value = p.quoted();
    if add {
        ensure!(!rows.contains(&value), "Proof already exists");
        rows.push(value);
    } else if let Some(i) = rows.iter().position(|v| v == &value) {
        rows.remove(i);
    } else {
        return Ok(());
    }
    if !rows.is_empty() {
        changes.push_str(&change("CREATE", &name, ttl, &rows));
    }
    // Route 53 applies this batch atomically and rejects stale DELETE sets.
    let body = format!(
        r#"<ChangeResourceRecordSetsRequest xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><ChangeBatch><Changes>{changes}</Changes></ChangeBatch></ChangeResourceRecordSetsRequest>"#
    );
    send(signed(a, Method::POST, &path, "", &body)).await?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_route53() {
    let empty =
        r#"<ListResourceRecordSetsResponse><ResourceRecordSets/></ListResourceRecordSetsResponse>"#;
    let shared = r#"<ListResourceRecordSetsResponse>
        <ResourceRecordSets>
        <ResourceRecordSet>
        <Name>_acme-challenge.example.org.</Name><Type>TXT</Type><TTL>90</TTL>
        <ResourceRecords>
        <ResourceRecord><Value>"proof"</Value></ResourceRecord>
        <ResourceRecord><Value>"other"</Value></ResourceRecord>
        </ResourceRecords>
        </ResourceRecordSet>
        </ResourceRecordSets></ListResourceRecordSetsResponse>"#;
    let calls = super::tests::roundtrip("route53", &[empty, "", shared, ""]).await;
    assert!(calls[0].headers["authorization"]
        .to_str()
        .unwrap()
        .contains("/us-east-1/route53/aws4_request"));
    assert!(calls[3].body.contains("DELETE") && calls[3].body.contains("CREATE"));
    assert_eq!(calls[3].body.matches("other").count(), 2);
    assert_eq!(calls[3].body.matches("proof").count(), 1);
}
