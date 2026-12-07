//! Safe Rust API for hosts written in Rust.
//!
//! It runs the same runtime as the C functions and speaks the same JSON: requests are
//! `/api` parameter objects and events are the objects described in
//! `include/nzbrush_ffi.h`. [`EmbeddedRuntime::request`] returns the envelope string;
//! [`EmbeddedRuntime::request_value`] returns the result value directly.
//!
//! All methods block the calling thread: call them from a worker thread, never from a
//! UI thread or inside another async runtime. [`EmbeddedRuntime`] is `Send + Sync` and
//! requests may run concurrently; events have one cursor, so keep a single reader.

use crate::envelope::{envelope, FfiError};
use crate::runtime::Runtime;
use serde_json::Value;
use std::time::Duration;

/// An engine running in this process. Dropping it stops the engine and waits for it.
pub struct EmbeddedRuntime {
    runtime: Runtime,
}

impl EmbeddedRuntime {
    /// Start the engine from the configuration JSON accepted by `nzbrush_runtime_create`.
    /// Startup continues in the background; [`EmbeddedRuntime::wait_ready`] waits for it.
    pub fn create(config_json: &str) -> Result<Self, FfiError> {
        Runtime::create(config_json).map(|runtime| Self { runtime })
    }

    /// Wait until the engine runs; the result holds `http_addr` (null without HTTP).
    pub fn wait_ready(&self, timeout: Duration) -> Result<Value, FfiError> {
        self.runtime.wait_ready(timeout)
    }

    /// Run one request and return its envelope string.
    pub fn request(&self, request_json: &str) -> String {
        envelope(self.runtime.request(request_json))
    }

    /// Run one request and return its result.
    pub fn request_value(&self, request: &Value) -> Result<Value, FfiError> {
        self.runtime.request(&request.to_string())
    }

    /// The next event, or `None` when `timeout` passes without one. After the engine has
    /// stopped and the remaining events are read, fails with `runtime.closed`.
    pub fn next_event(&self, timeout: Duration) -> Result<Option<Value>, FfiError> {
        self.runtime.next_event(timeout)
    }

    /// Ask the engine to stop gracefully and return at once. Idempotent.
    pub fn shutdown(&self) {
        self.runtime.shutdown();
    }

    /// Stop the engine and wait until it has stopped.
    pub fn shutdown_and_wait(&self) {
        self.runtime.shutdown_and_join();
    }
}
