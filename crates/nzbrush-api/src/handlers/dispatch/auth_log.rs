use crate::auth::ClientAccess;
use crate::format::format_api_response;
use axum::http::StatusCode;
use axum::response::Response;
use serde_json::json;
use std::collections::HashMap;
use std::sync::{Mutex, OnceLock};
use std::time::{Duration, Instant};

const AUTH_LOG_MAX_MODE_CHARS: usize = 64;
const AUTH_LOG_WINDOW: Duration = Duration::from_secs(60);
const AUTH_LOG_MAX_WARNS_PER_WINDOW: u32 = 5;
const AUTH_LOG_GLOBAL_MAX_WARNS_PER_WINDOW: u32 = 50;
const AUTH_LOG_MAX_TRACKED_IPS: usize = 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(in crate::handlers) enum AuthLogDecision {
    EmitWarn {
        per_ip_suppressed_prior: u64,
        global_suppressed_prior: u64,
    },
    EmitGlobalCapSummary {
        global_cap: u32,
        window_secs: u64,
    },
    Throttled {
        suppressed: u64,
    },
}

struct AuthLogBucket {
    window_start: Instant,
    emitted: u32,
    suppressed: u64,
}

pub(in crate::handlers) struct AuthLogThrottle {
    per_ip: HashMap<String, AuthLogBucket>,
    global_window_start: Instant,
    global_emitted: u32,
    global_suppressed: u64,
    pending_global_suppressed: u64,
    global_summary_emitted: bool,
}

impl AuthLogThrottle {
    pub(in crate::handlers) fn new(now: Instant) -> Self {
        Self {
            per_ip: HashMap::new(),
            global_window_start: now,
            global_emitted: 0,
            global_suppressed: 0,
            pending_global_suppressed: 0,
            global_summary_emitted: false,
        }
    }

    pub(in crate::handlers) fn check(&mut self, client_ip: &str, now: Instant) -> AuthLogDecision {
        // 1. Reset the global 60s window on expiration, carrying any prior suppressed count
        //    into the next emitted WARN so operators see what was throttled.
        if now.saturating_duration_since(self.global_window_start) >= AUTH_LOG_WINDOW {
            self.global_window_start = now;
            self.global_emitted = 0;
            self.global_summary_emitted = false;
            self.pending_global_suppressed = self
                .pending_global_suppressed
                .saturating_add(std::mem::take(&mut self.global_suppressed));
        }

        // 2. If this IP already exhausted its per-IP window budget, throttle immediately.
        if let Some(bucket) = self.per_ip.get_mut(client_ip) {
            if now.saturating_duration_since(bucket.window_start) < AUTH_LOG_WINDOW
                && bucket.emitted >= AUTH_LOG_MAX_WARNS_PER_WINDOW
            {
                bucket.suppressed = bucket.suppressed.saturating_add(1);
                return AuthLogDecision::Throttled {
                    suppressed: bucket.suppressed,
                };
            }
        }

        // 3. Per-IP allows emitting a WARN; enforce the global 60s WARN budget so rotating
        //    IP floods cannot drown `nzbrush.log` or `LogRing`.
        if self.global_emitted >= AUTH_LOG_GLOBAL_MAX_WARNS_PER_WINDOW {
            self.global_suppressed = self.global_suppressed.saturating_add(1);
            if !self.global_summary_emitted {
                self.global_summary_emitted = true;
                return AuthLogDecision::EmitGlobalCapSummary {
                    global_cap: AUTH_LOG_GLOBAL_MAX_WARNS_PER_WINDOW,
                    window_secs: AUTH_LOG_WINDOW.as_secs(),
                };
            }
            return AuthLogDecision::Throttled {
                suppressed: self.global_suppressed,
            };
        }

        // 4. Both per-IP and global budgets allow emitting a WARN.
        if !self.per_ip.contains_key(client_ip) && self.per_ip.len() >= AUTH_LOG_MAX_TRACKED_IPS {
            self.per_ip
                .retain(|_, b| now.saturating_duration_since(b.window_start) < AUTH_LOG_WINDOW);
            if self.per_ip.len() >= AUTH_LOG_MAX_TRACKED_IPS {
                if let Some(oldest_key) = self
                    .per_ip
                    .iter()
                    .min_by_key(|(_, b)| b.window_start)
                    .map(|(k, _)| k.clone())
                {
                    self.per_ip.remove(&oldest_key);
                }
            }
        }

        let per_ip_prior = match self.per_ip.get_mut(client_ip) {
            Some(bucket)
                if now.saturating_duration_since(bucket.window_start) < AUTH_LOG_WINDOW =>
            {
                bucket.emitted += 1;
                0
            }
            Some(bucket) => {
                let prior = bucket.suppressed;
                bucket.window_start = now;
                bucket.emitted = 1;
                bucket.suppressed = 0;
                prior
            }
            None => {
                self.per_ip.insert(
                    client_ip.to_string(),
                    AuthLogBucket {
                        window_start: now,
                        emitted: 1,
                        suppressed: 0,
                    },
                );
                0
            }
        };

        self.global_emitted += 1;
        let prior_global = std::mem::take(&mut self.pending_global_suppressed);
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior: per_ip_prior,
            global_suppressed_prior: prior_global,
        }
    }
}

static AUTH_LOG_THROTTLE: OnceLock<Mutex<AuthLogThrottle>> = OnceLock::new();

/// Sanitize and bound untrusted `mode` parameter values before logging so unauthenticated callers
/// cannot inject newlines, whitespace-delimited fields, or oversized strings into logs.
fn sanitize_api_log_mode(raw: &str) -> String {
    let trimmed = raw.trim();
    let mut out = String::with_capacity(trimmed.len().min(AUTH_LOG_MAX_MODE_CHARS + 3));
    let mut truncated = false;
    for (count, ch) in trimmed.chars().enumerate() {
        if count >= AUTH_LOG_MAX_MODE_CHARS {
            truncated = true;
            break;
        }
        if ch.is_control() || ch.is_whitespace() {
            out.push('_');
        } else {
            for lc in ch.to_lowercase() {
                out.push(lc);
            }
        }
    }
    if truncated {
        out.push_str("...");
    }
    out
}

/// Bounded per-IP and global throttle for unauthenticated API auth failure WARN logs.
fn check_auth_log_throttle(client_ip: &str, now: Instant) -> AuthLogDecision {
    let lock = AUTH_LOG_THROTTLE.get_or_init(|| Mutex::new(AuthLogThrottle::new(now)));
    let mut throttle = lock.lock().unwrap_or_else(|e| e.into_inner());
    throttle.check(client_ip, now)
}

fn is_noisy_polling_mode(mode: &str) -> bool {
    matches!(
        mode,
        "queue"
            | "qstatus"
            | "status"
            | "fullstatus"
            | "get_logs"
            | "history"
            | "warnings"
            | "server_stats"
            | "version"
    )
}

pub(super) fn emit_api_audit_log(enabled: bool, mode: &str, status: StatusCode, started: Instant) {
    if !enabled {
        return;
    }
    let duration_ms = started.elapsed().as_millis() as u64;
    let status_code = status.as_u16();
    let safe_mode = sanitize_api_log_mode(mode);
    if is_noisy_polling_mode(safe_mode.as_str()) {
        tracing::trace!(
            component = "api",
            mode = %safe_mode,
            status = status_code,
            duration_ms,
            "API request"
        );
    } else {
        tracing::debug!(
            component = "api",
            mode = %safe_mode,
            status = status_code,
            duration_ms,
            "API request"
        );
    }
}

fn record_api_warning(
    warnings: Option<&std::sync::Arc<nzbrush_engine::engine::NzbEngine>>,
    ip: std::net::IpAddr,
    code: StatusCode,
) {
    // Reuse the existing per-IP/global budget. Never pass caller-controlled
    // request parameters, headers or error strings into durable warnings.
    if let Some(engine) =
        warnings.filter(|_| code == StatusCode::UNAUTHORIZED || code == StatusCode::FORBIDDEN)
    {
        let engine = engine.clone();

        tokio::task::spawn_blocking(move || {
            let _ = engine.record_warning(
                "WARNING",
                &format!("API access denied for {ip} (HTTP {})", code.as_u16()),
            );
        });
    }
}
pub(super) fn auth_error_response(
    warnings: Option<&std::sync::Arc<nzbrush_engine::engine::NzbEngine>>,
    params: &HashMap<String, String>,
    client: &ClientAccess,
    code: StatusCode,
    err_msg: &str,
) -> Response {
    let mode = params
        .get("mode")
        .map(|s| sanitize_api_log_mode(s))
        .unwrap_or_default();
    let client_ip = client.effective_ip.to_string();
    match check_auth_log_throttle(&client_ip, Instant::now()) {
        AuthLogDecision::EmitWarn {
            per_ip_suppressed_prior,
            global_suppressed_prior,
        } => {
            record_api_warning(warnings, client.effective_ip, code);
            if global_suppressed_prior > 0 {
                tracing::warn!(
                    component = "api",
                    global_suppressed_prior,
                    window_secs = AUTH_LOG_WINDOW.as_secs(),
                    "Global API auth-failure WARN window reset after suppressing prior warnings"
                );
            }
            if per_ip_suppressed_prior > 0 {
                tracing::warn!(
                    component = "api",
                    client_ip = %client_ip,
                    mode = %mode,
                    status = code.as_u16(),
                    suppressed_prior = per_ip_suppressed_prior,
                    reason = %err_msg,
                    "API authentication or authorization rejected"
                );
            } else {
                tracing::warn!(
                    component = "api",
                    client_ip = %client_ip,
                    mode = %mode,
                    status = code.as_u16(),
                    reason = %err_msg,
                    "API authentication or authorization rejected"
                );
            }
        }
        AuthLogDecision::EmitGlobalCapSummary {
            global_cap,
            window_secs,
        } => {
            tracing::warn!(
                component = "api",
                client_ip = %client_ip,
                mode = %mode,
                status = code.as_u16(),
                global_cap,
                window_secs,
                reason = %err_msg,
                "API authentication failure warning budget reached; suppressing further warnings for this window"
            );
        }
        AuthLogDecision::Throttled { suppressed } => {
            tracing::debug!(
                component = "api",
                client_ip = %client_ip,
                mode = %mode,
                status = code.as_u16(),
                suppressed,
                reason = %err_msg,
                "API authentication or authorization rejected (throttled)"
            );
        }
    }
    let output_fmt = params.get("output").map(|s| s.as_str()).unwrap_or("json");
    let payload = match err_msg {
        "Configuration is locked" => json!({
            "status": false,
            "code": "config_locked",
            "error": err_msg,
        }),
        "External configuration modification denied" => json!({
            "status": false,
            "code": "forbidden",
            "error": err_msg,
        }),
        _ => json!({
            "status": false,
            "error": err_msg,
        }),
    };
    format_api_response(code, output_fmt, payload)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn rejected_api_warning_omits_caller_supplied_values() {
        let dir = tempfile::tempdir().unwrap();
        let cfg = nzbrush_core::config::Config::with_base_dir(dir.path());
        let engine = nzbrush_engine::engine::NzbEngine::new(cfg).unwrap();
        let ip = "192.0.2.105".parse().unwrap();
        record_api_warning(None, ip, StatusCode::UNAUTHORIZED);
        record_api_warning(Some(&engine), ip, StatusCode::METHOD_NOT_ALLOWED);
        record_api_warning(Some(&engine), ip, StatusCode::UNAUTHORIZED);
        tokio::time::timeout(Duration::from_secs(3), async {
            let polling = nzbrush_test_support::Poll::within(std::time::Duration::from_secs(30));
            while engine.list_warnings().unwrap().is_empty() {
                assert!(!polling.expired(), "condition did not settle");
                polling.retry().await;
            }
        })
        .await
        .unwrap();
        let items = engine.list_warnings().unwrap();
        assert_eq!(items.len(), 1);
        assert_eq!(
            items[0].text,
            "API access denied for 192.0.2.105 (HTTP 401)"
        );
    }
}
