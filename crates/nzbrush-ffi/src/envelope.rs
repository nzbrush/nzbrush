//! The JSON envelope every call answers with: `{"ok": true, "result": ...}` or
//! `{"ok": false, "error": "...", "code": "...", "args": {...}}`.

use serde_json::{json, Value};
use std::collections::BTreeMap;

/// A failed call. `code` is stable (listed in `include/nzbrush_ffi.h`); `message` is
/// English and meant for logs; `args` holds the code's arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FfiError {
    pub code: &'static str,
    pub message: String,
    pub args: BTreeMap<String, String>,
}

impl FfiError {
    pub(crate) fn new(code: &'static str, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            args: BTreeMap::new(),
        }
    }

    pub(crate) fn with_arg(mut self, key: &str, value: String) -> Self {
        self.args.insert(key.to_string(), value);
        self
    }
}

impl std::fmt::Display for FfiError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({})", self.message, self.code)
    }
}

impl std::error::Error for FfiError {}

/// Serialize a result as an envelope string.
pub fn envelope(result: Result<Value, FfiError>) -> String {
    let value = match result {
        Ok(result) => json!({ "ok": true, "result": result }),
        Err(e) => {
            let mut v = json!({ "ok": false, "error": e.message, "code": e.code });
            if !e.args.is_empty() {
                v["args"] = json!(e.args);
            }
            v
        }
    };
    value.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn envelopes_carry_result_or_error_code_and_args() {
        let ok: Value = serde_json::from_str(&envelope(Ok(json!({"a": 1})))).unwrap();
        assert_eq!(ok, json!({"ok": true, "result": {"a": 1}}));

        let plain: Value =
            serde_json::from_str(&envelope(Err(FfiError::new("runtime.stopped", "gone")))).unwrap();
        assert_eq!(
            plain,
            json!({"ok": false, "error": "gone", "code": "runtime.stopped"})
        );

        let err = FfiError::new("api.status", "locked").with_arg("status", "403".into());
        let with_args: Value = serde_json::from_str(&envelope(Err(err))).unwrap();
        assert_eq!(with_args["args"], json!({"status": "403"}));
    }
}
