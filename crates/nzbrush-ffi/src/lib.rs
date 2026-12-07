//! Run NZBrush inside a native client.
//!
//! The C ABI declared in `include/nzbrush_ffi.h` and the Rust API in [`embedded`] start
//! the engine on its own thread (with the HTTP API and Web UI unless turned off), take
//! `/api` requests as JSON objects without going through HTTP, and stream lifecycle
//! events and notifications. Every call answers with the JSON envelope described in
//! [`envelope()`].
//!
//! No Rust panic crosses the C functions: a panicking call answers `core.panicked`.

pub mod embedded;
mod envelope;
mod runtime;

pub use embedded::EmbeddedRuntime;
pub use envelope::{envelope, FfiError};

use runtime::{Completion, Runtime};
use serde_json::Value;
use std::ffi::{c_char, c_void, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr::null_mut;
use std::time::Duration;

/// Opaque runtime handle passed across the C ABI.
pub struct NzbrushRuntime(Runtime);

/// Callback for `nzbrush_runtime_request_async`; it owns `response`.
pub type NzbrushRequestCallback = unsafe extern "C" fn(context: *mut c_void, response: *mut c_char);

fn into_c_string(s: String) -> *mut c_char {
    // serde_json escapes NUL, so envelopes never contain one.
    CString::new(s).map_or(null_mut(), CString::into_raw)
}

fn panicked() -> FfiError {
    FfiError::new("core.panicked", "internal error: the call panicked")
}

/// Run `f` and answer with its envelope; a panic answers `core.panicked`.
fn guarded(f: impl FnOnce() -> Result<Value, FfiError>) -> *mut c_char {
    let result = catch_unwind(AssertUnwindSafe(f)).unwrap_or_else(|_| Err(panicked()));
    into_c_string(envelope(result))
}

fn guarded_unit(f: impl FnOnce()) {
    let _ = catch_unwind(AssertUnwindSafe(f));
}

/// # Safety
///
/// `ptr` must be null or a NUL-terminated string valid for this call.
unsafe fn c_str<'a>(ptr: *const c_char, name: &str) -> Result<&'a str, FfiError> {
    if ptr.is_null() {
        return Err(FfiError::new(
            "request.invalid",
            format!("{name} must not be null"),
        ));
    }
    CStr::from_ptr(ptr)
        .to_str()
        .map_err(|_| FfiError::new("request.invalid", format!("{name} must be UTF-8")))
}

/// # Safety
///
/// `runtime` must be null or a live pointer returned by `nzbrush_runtime_create`.
unsafe fn runtime_ref<'a>(runtime: *mut NzbrushRuntime) -> Result<&'a Runtime, FfiError> {
    runtime
        .as_ref()
        .map(|r| &r.0)
        .ok_or_else(|| FfiError::new("request.invalid", "runtime must not be null"))
}

/// Start the engine from a UTF-8 JSON configuration. On failure returns null and, when
/// `error_out` is not null, stores an error envelope there.
///
/// # Safety
///
/// `config_json` must be null or a NUL-terminated string; `error_out` must be null or
/// valid for one pointer write.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_runtime_create(
    config_json: *const c_char,
    error_out: *mut *mut c_char,
) -> *mut NzbrushRuntime {
    if !error_out.is_null() {
        *error_out = null_mut();
    }
    let created = catch_unwind(AssertUnwindSafe(|| {
        Runtime::create(c_str(config_json, "config_json")?)
    }))
    .unwrap_or_else(|_| Err(panicked()));
    match created {
        Ok(runtime) => Box::into_raw(Box::new(NzbrushRuntime(runtime))),
        Err(e) => {
            if !error_out.is_null() {
                *error_out = into_c_string(envelope(Err(e)));
            }
            null_mut()
        }
    }
}

/// Wait up to `timeout_ms` for the engine to run.
///
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `nzbrush_runtime_create`.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_runtime_wait_ready(
    runtime: *mut NzbrushRuntime,
    timeout_ms: u64,
) -> *mut c_char {
    guarded(|| runtime_ref(runtime)?.wait_ready(Duration::from_millis(timeout_ms)))
}

/// Run one request and block until it has an answer.
///
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `nzbrush_runtime_create`;
/// `request_json` must be null or a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_runtime_request(
    runtime: *mut NzbrushRuntime,
    request_json: *const c_char,
) -> *mut c_char {
    guarded(|| runtime_ref(runtime)?.request(c_str(request_json, "request_json")?))
}

struct CallbackContext(*mut c_void);

// SAFETY: the caller of `nzbrush_runtime_request_async` guarantees that `context` may be
// used from any thread until the callback runs.
unsafe impl Send for CallbackContext {}

/// Run one request without blocking; `callback` gets the envelope exactly once.
///
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `nzbrush_runtime_create`;
/// `request_json` must be null or a NUL-terminated string; `context` must stay valid on
/// any thread until `callback` runs.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_runtime_request_async(
    runtime: *mut NzbrushRuntime,
    request_json: *const c_char,
    callback: Option<NzbrushRequestCallback>,
    context: *mut c_void,
) {
    let context = CallbackContext(context);
    let done = Completion::new(move |result| {
        let context = context;
        if let Some(callback) = callback {
            // SAFETY: the caller provided a callback valid for this context.
            unsafe { callback(context.0, into_c_string(envelope(result))) };
        }
    });
    guarded_unit(move || {
        let runtime = match runtime_ref(runtime) {
            Ok(r) => r,
            Err(e) => return done.finish(Err(e)),
        };
        match c_str(request_json, "request_json") {
            Ok(request) => runtime.request_async(request, done),
            Err(e) => done.finish(Err(e)),
        }
    });
}

/// Wait up to `timeout_ms` for the next event; the result is null on timeout.
///
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `nzbrush_runtime_create`.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_runtime_next_event(
    runtime: *mut NzbrushRuntime,
    timeout_ms: u64,
) -> *mut c_char {
    guarded(|| {
        let event = runtime_ref(runtime)?.next_event(Duration::from_millis(timeout_ms))?;
        Ok(event.unwrap_or(Value::Null))
    })
}

/// Ask the engine to stop gracefully and return at once.
///
/// # Safety
///
/// `runtime` must be null or a live pointer returned by `nzbrush_runtime_create`.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_runtime_shutdown(runtime: *mut NzbrushRuntime) {
    guarded_unit(|| {
        if let Ok(runtime) = runtime_ref(runtime) {
            runtime.shutdown();
        }
    });
}

/// Stop the engine, wait for it, and free the runtime.
///
/// # Safety
///
/// `runtime` must be null or a pointer returned by `nzbrush_runtime_create` that is not
/// used after this call.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_runtime_destroy(runtime: *mut NzbrushRuntime) {
    if runtime.is_null() {
        return;
    }
    let runtime = Box::from_raw(runtime);
    guarded_unit(|| runtime.0.shutdown_and_join());
    guarded_unit(move || drop(runtime));
}

/// Free a string returned by this library.
///
/// # Safety
///
/// `value` must be null or a string returned by this library, freed only once.
#[no_mangle]
pub unsafe extern "C" fn nzbrush_string_free(value: *mut c_char) {
    if !value.is_null() {
        guarded_unit(|| drop(CString::from_raw(value)));
    }
}

/// The library version, as a static NUL-terminated string (do not free).
#[no_mangle]
pub extern "C" fn nzbrush_version() -> *const c_char {
    concat!(env!("CARGO_PKG_VERSION"), "\0").as_ptr().cast()
}

#[cfg(test)]
mod tests;
