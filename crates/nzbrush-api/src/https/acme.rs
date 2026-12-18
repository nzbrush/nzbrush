use super::*;
use instant_acme::{
    Account, AuthorizationStatus, ChallengeType, Identifier, LetsEncrypt, NewAccount, NewOrder,
    OrderStatus, RetryPolicy,
};
use nzbrush_core::config::Challenge;

// Only these fixed messages may cross the API, log and notification boundaries.
#[derive(Debug)]
pub(super) struct Stage(pub(super) &'static str);
impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}

pub(super) fn cache_key(c: &HttpsConfig) -> String {
    format!("sec:chain-{}-{}", c.staging, c.domain)
}
pub(super) async fn issue(state: &ApiState) -> Result<Certificate> {
    let c = &state.engine.startup_https;
    let storage = store(state)?;
    let directory = if c.staging {
        LetsEncrypt::Staging
    } else {
        LetsEncrypt::Production
    };
    let result = timeout(
        Duration::from_secs(if c.challenge == Challenge::Dns {
            660
        } else {
            360
        }),
        provision(state, &storage, directory.url(), Account::builder()?),
    )
    .await;
    state.aux.https.challenge.lock().take();
    if c.challenge == Challenge::Dns && dns::cleanup(&storage, c).await.is_err() {
        let _ = state
            .engine
            .record_warning("https", "Cloudflare ACME TXT cleanup pending");
    }
    let bundle = result.context(Stage("ACME order timed out"))??;
    let cert = bundle
        .parse(&c.domain)
        .context(Stage("ACME certificate verification failed"))?;
    ensure!(cert.renew_at > now(), "Certificate already due for renewal");
    storage.put_secret_at(&cache_key(c), &serde_json::to_string(&bundle)?)?;
    Ok(cert)
}
pub(super) async fn provision(
    state: &ApiState,
    storage: &SecretStore,
    directory: &str,
    builder: instant_acme::AccountBuilder,
) -> Result<Bundle> {
    let c = &state.engine.startup_https;
    let account_key = format!("sec:account-{}-{}", c.staging, c.email);

    let account = if let Some(value) = storage.get_secret(&account_key)? {
        builder
            .from_credentials(serde_json::from_str(&value)?)
            .await?
    } else {
        let mail = format!("mailto:{}", c.email);
        let contact = [mail.as_str()];
        let (account, creds) = builder
            .create(
                &NewAccount {
                    contact: if c.email.is_empty() { &[] } else { &contact },
                    terms_of_service_agreed: c.accept_terms,
                    only_return_existing: false,
                },
                directory.to_owned(),
                None,
            )
            .await?;
        storage.put_secret_at(&account_key, &serde_json::to_string(&creds)?)?;
        account
    };
    let ids = [Identifier::Dns(c.domain.clone())];
    let mut order = account
        .new_order(&NewOrder::new(&ids))
        .await
        .context(Stage("ACME order request failed"))?;
    let mut auths = order.authorizations();
    while let Some(auth) = auths.next().await {
        let mut auth = auth?;
        if auth.status == AuthorizationStatus::Valid {
            continue;
        }
        ensure!(
            auth.status == AuthorizationStatus::Pending,
            "Invalid ACME authorization"
        );
        let kind = match c.challenge {
            Challenge::Http => ChallengeType::Http01,
            Challenge::Dns => ChallengeType::Dns01,
        };
        let mut ch = auth.challenge(kind).context("Unavailable ACME challenge")?;
        ensure!(
            ch.identifier().to_string().eq_ignore_ascii_case(&c.domain),
            "Unexpected ACME identifier"
        );
        match c.challenge {
            Challenge::Http => {
                *state.aux.https.challenge.lock() =
                    Some((ch.token.clone(), ch.key_authorization().as_str().to_owned()));
            }
            Challenge::Dns => {
                dns::present(storage, c, &ch.key_authorization().dns_value())
                    .await
                    .context(Stage("DNS-01 challenge failed"))?;
            }
        }
        ch.set_ready().await?;
    }
    let retry = RetryPolicy::new().timeout(Duration::from_secs(120));
    ensure!(
        order
            .poll_ready(&retry)
            .await
            .context(Stage("ACME domain validation failed"))?
            == OrderStatus::Ready,
        "ACME validation failed"
    );
    let key = order.finalize().await?;
    let chain = order.poll_certificate(&retry).await?;
    Ok(Bundle { key, chain })
}
