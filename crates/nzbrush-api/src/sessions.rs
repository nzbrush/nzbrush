use crate::{ApiState, WebSession};
use nzbrush_core::{config::Config, error::Result};
use ring::hmac;

// Only the browser has the random key. Bind the lookup value to the current
// credentials so editing TOML offline also invalidates existing cookies.
pub(crate) fn verifier(cfg: &Config, sid: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, sid.as_bytes());
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"nzbrush/session/v1");
    ctx.update(&(cfg.web_username.len() as u64).to_be_bytes());
    ctx.update(cfg.web_username.as_bytes());
    ctx.update(cfg.web_password.as_bytes());
    hex::encode(ctx.sign().as_ref())
}

pub(crate) fn csrf(sid: &str) -> String {
    let key = hmac::Key::new(hmac::HMAC_SHA256, sid.as_bytes());
    let tag = hmac::sign(&key, b"nzbrush/csrf/v1");
    format!("csrf_{}", hex::encode(tag.as_ref()))
}

impl ApiState {
    // Serialize durable mutations without holding the hot session lookup lock
    // while SQLite waits for other writers.
    pub(crate) fn register_session(&self, session: WebSession, epoch: u64) -> Result<()> {
        let _writer = self.aux.session_writes.lock();
        if self.engine.auth_epoch() != epoch {
            return Err(nzbrush_core::error::NzbError::Cancelled);
        }
        self.engine.create_web_session(&session)?;
        let mut cache = self.sessions.lock();
        cache.retain(|_, s| session.created_at < s.expires_at);
        cache.insert(session.id.clone(), session);
        Ok(())
    }

    pub(crate) fn revoke_sessions(&self, key: Option<&str>) -> Result<usize> {
        let _writer = self.aux.session_writes.lock();
        self.engine.revoke_web_sessions(key)?;
        let mut sessions = self.sessions.lock();
        if let Some(id) = key {
            Ok(usize::from(sessions.remove(id).is_some()))
        } else {
            let n = sessions.len();
            sessions.clear();
            Ok(n)
        }
    }

    pub(crate) fn invalidate_web_logins(&self) {
        if self.revoke_sessions(None).is_err() {
            self.sessions.lock().clear();
            tracing::error!("Failed to clear persisted sessions after a credential change");
        }
    }
}

pub(crate) fn load(
    engine: &crate::NzbEngine,
    cfg: &Config,
) -> std::collections::HashMap<String, WebSession> {
    engine
        .active_web_sessions()
        .unwrap_or_else(|_| {
            tracing::error!("Could not load Web UI sessions; a new login is required");
            Vec::new()
        })
        .into_iter()
        .filter(|s| s.username == cfg.web_username && !cfg.web_password.is_empty())
        .map(|s| (s.id.clone(), s))
        .collect()
}
