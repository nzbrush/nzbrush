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
        if session.lifetime_days.is_some() {
            self.engine.create_web_session(&session)?;
        }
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

pub(crate) fn expiry(now: i64, days: Option<i64>) -> i64 {
    match days {
        Some(d) if d > 0 => now.saturating_add(d * 86400),
        _ => 253_402_300_799, // End of year 9999, still representable by JS dates.
    }
}

fn due(session: &WebSession, now: i64) -> bool {
    session.lifetime_days.is_some_and(|days| {
        days > 0 && now < session.expires_at && session.expires_at - now < days * 43200
    })
}

impl ApiState {
    fn renew_login(&self, key: &str) -> Result<bool> {
        let _writer = self.aux.session_writes.lock();
        let now = jiff::Timestamp::now().as_second();
        let next = {
            let cache = self.sessions.lock();
            let Some(s) = cache.get(key).filter(|s| due(s, now)) else {
                return Ok(false);
            };
            expiry(now, s.lifetime_days)
        };
        if !self.engine.renew_web_session(key, now, next)? {
            return Ok(false);
        }
        if let Some(s) = self.sessions.lock().get_mut(key) {
            s.expires_at = next;
            Ok(true)
        } else {
            Ok(false)
        }
    }
}

pub(crate) async fn renewal_days(
    state: &ApiState,
    cfg: &Config,
    sid: &str,
    bootstrap: bool,
) -> Option<i64> {
    let key = verifier(cfg, sid);
    let days = {
        let cache = state.sessions.lock();
        let s = cache.get(&key)?;
        let days = s.lifetime_days?;
        if days == 0 && bootstrap {
            return Some(0);
        }
        if !due(s, jiff::Timestamp::now().as_second()) {
            return None;
        }
        days
    };
    let state = state.clone();
    match tokio::task::spawn_blocking(move || state.renew_login(&key)).await {
        Ok(Ok(true)) => Some(days),
        Ok(Ok(false)) => None,
        _ => {
            tracing::warn!("Could not renew Web UI session");
            None
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn sliding_window_is_strict_and_never_resurrects_expired_sessions() {
        for days in [7, 15, 30] {
            let session = WebSession {
                id: String::new(),
                revoke_id: String::new(),
                username: String::new(),
                created_at: 0,
                last_seen: 0,
                expires_at: expiry(0, Some(days)),
                lifetime_days: Some(days),
                remote_ip: String::new(),
                user_agent: String::new(),
            };
            let half = days * 43200;
            assert!(!due(&session, half - 1));
            assert!(!due(&session, half));
            assert!(due(&session, half + 1));
            assert!(!due(&session, session.expires_at));
        }
    }
}
