use super::*;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use ring::{
    rand::SystemRandom,
    signature::{RsaKeyPair, RSA_PKCS1_SHA256},
};
pub(super) fn account(s: &str) -> Result<(String, RsaKeyPair)> {
    let v: Value = serde_json::from_str(s)?;
    ensure!(
        v["project_id"].as_str().is_some_and(valid_id),
        "Missing project"
    );
    let email = v["client_email"]
        .as_str()
        .context("Missing service account")?;
    let pem = v["private_key"].as_str().context("Missing key")?;
    let der = STANDARD.decode(
        pem.lines()
            .filter(|l| !l.starts_with("-----"))
            .collect::<String>(),
    )?;
    Ok((
        email.into(),
        RsaKeyPair::from_pkcs8(&der).map_err(|_| anyhow::anyhow!("Invalid RSA key"))?,
    ))
}
pub(super) async fn oauth(a: &Api<'_>) -> Result<String> {
    let (email, key) = account(&a.keys["ServiceAccountJSON"])?;
    let url = "https://oauth2.googleapis.com/token";
    let ts = now();
    let payload = json!({"iss":email,"scope":"https://www.googleapis.com/auth/ndev.clouddns.readwrite","aud":url,"iat":ts,"exp":ts+3600});
    let data = format!(
        "{}.{}",
        B64.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
        B64.encode(payload.to_string())
    );
    let mut sig = vec![0; key.public().modulus_len()];
    key.sign(
        &RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        data.as_bytes(),
        &mut sig,
    )
    .map_err(|_| anyhow::anyhow!("JWT signing failed"))?;
    let jwt = format!("{data}.{}", B64.encode(sig));
    let r = json(a.req(Method::POST, url).form(&[
        ("grant_type", "urn:ietf:params:oauth:grant-type:jwt-bearer"),
        ("assertion", &jwt),
    ]))
    .await?;
    Ok(r["access_token"]
        .as_str()
        .context("No access token")?
        .into())
}
pub(super) async fn update(a: &Api<'_>, p: &mut Proof, add: bool) -> Result<()> {
    let token = oauth(a).await?;
    change(a, p, add, &token).await
}
pub(super) async fn change(a: &Api<'_>, p: &Proof, add: bool, token: &str) -> Result<()> {
    let sa: Value = serde_json::from_str(&a.keys["ServiceAccountJSON"])?;
    let project = sa["project_id"].as_str().context("Missing project")?;
    ensure!(valid_id(project), "Invalid project");
    let base = format!(
        "https://dns.googleapis.com/dns/v1/projects/{project}/managedZones/{}",
        a.keys["ManagedZone"]
    );
    let name = format!("{}.", p.name);
    let old = optional(
        a.req(Method::GET, &format!("{base}/rrsets/{name}/TXT"))
            .bearer_auth(token),
    )
    .await?;
    let mut change = json!({});
    let mut set = old
        .clone()
        .unwrap_or_else(|| json!({"name":name,"type":"TXT","ttl":60,"rrdatas":[]}));
    let rows = set["rrdatas"]
        .as_array_mut()
        .context("Invalid Google TXT set")?;
    let val = json!(p.quoted());
    if add {
        ensure!(!rows.contains(&val), "Proof already exists");
        rows.push(val);
    } else if let Some(i) = rows.iter().position(|r| *r == val) {
        rows.remove(i);
    } else {
        return Ok(());
    }
    if !rows.is_empty() {
        change["additions"] = json!([set]);
    }
    if let Some(v) = old {
        change["deletions"] = json!([v]);
    }
    send(
        a.req(Method::POST, &format!("{base}/changes"))
            .bearer_auth(token)
            .json(&change),
    )
    .await?;
    Ok(())
}

#[cfg(test)]
#[tokio::test]
async fn roundtrip_google() {
    let calls = super::tests::roundtrip(
        "google",
        &[
            r#"{"ttl":100,"rrdatas":["other"]}"#,
            "{}",
            r#"{"ttl":100,"rrdatas":["other","\"proof\""]}"#,
            "{}",
        ],
    )
    .await;
    assert!(calls[0]
        .uri
        .ends_with("/rrsets/_acme-challenge.example.org./TXT"));
    let body: Value = serde_json::from_str(&calls[3].body).unwrap();
    assert_eq!(body["additions"][0]["rrdatas"], json!(["other"]));
    assert_eq!(body["deletions"][0]["rrdatas"].as_array().unwrap().len(), 2);
}

#[cfg(test)]
#[tokio::test]
#[ignore = "manual OAuth probe requires openssl"]
async fn service_account_oauth_probe() {
    nzbrush_engine::http_client::ensure_rustls_crypto_provider();
    let key = std::process::Command::new("openssl")
        .args([
            "genpkey",
            "-algorithm",
            "RSA",
            "-pkeyopt",
            "rsa_keygen_bits:2048",
        ])
        .output()
        .unwrap();
    assert!(key.status.success());
    let sa = json!({"project_id":"test","client_email":"test@example.invalid","private_key":String::from_utf8(key.stdout).unwrap()});
    let k = json!({"ServiceAccountJSON":sa.to_string(),"ManagedZone":"mock"});
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let a = Api {
        zone: "example.org",
        keys: parse("google", &k.to_string()).unwrap(),
        http: client().unwrap(),
        endpoint: Some(format!("http://{}", listener.local_addr().unwrap())),
    };
    let app = Router::new().fallback(|body: String| async move {
        let fields = url::form_urlencoded::parse(body.as_bytes()).collect::<BTreeMap<_, _>>();
        let parts = fields["assertion"].split('.').collect::<Vec<_>>();
        assert_eq!(parts.len(), 3);
        let claims: Value = serde_json::from_slice(&B64.decode(parts[1]).unwrap()).unwrap();
        assert_eq!(claims["aud"], "https://oauth2.googleapis.com/token");
        assert_eq!(B64.decode(parts[2]).unwrap().len(), 256);
        axum::Json(json!({"access_token":"mock"}))
    });
    let task = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    assert_eq!(oauth(&a).await.unwrap(), "mock");
    task.abort();
}
