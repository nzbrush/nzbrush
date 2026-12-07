/*
 * nzbrush_ffi.h - run the NZBrush engine inside a native client.
 *
 * Link the static library built by `cargo build -p nzbrush-ffi --release`
 * (libnzbrush_ffi.a on macOS, nzbrush_ffi.lib on Windows).
 *
 * Strings
 *   Every string is UTF-8 and NUL-terminated. Strings returned as `char *` belong to
 *   the caller and must be freed with nzbrush_string_free(); nzbrush_version() returns a
 *   static string that must not be freed.
 *
 * Envelope
 *   Calls that return `char *` answer with a JSON envelope:
 *     {"ok": true,  "result": <value>}
 *     {"ok": false, "error": "<English message for logs>", "code": "<code>",
 *      "args": {"<name>": "<value>"}}            ("args" only when the code has some)
 *   Show users text keyed on "code"; "error" is for logs.
 *
 * Error codes
 *   config.invalid        the configuration JSON is malformed or has unknown keys
 *   runtime.start_failed  the engine could not start or stopped with an error
 *   runtime.not_ready     the engine did not finish starting in time
 *   runtime.stopped       the engine has stopped; create a new runtime
 *   runtime.closed        no events are left: the engine stopped and all were read
 *   request.invalid       a null or non-UTF-8 argument, or a malformed request
 *   api.status            the API answered with an error; args.status is the HTTP status
 *   core.panicked         internal error inside the library
 *
 * Configuration (nzbrush_runtime_create)
 *   {
 *     "data_dir":    "<path>",      required; holds nzbrush.toml unless config_path is set
 *     "config_path": "<path>",      optional configuration file
 *     "http":        true,          optional; also serve the HTTP API and Web UI
 *     "host":        "127.0.0.1",   optional; overrides the configured listen host
 *     "port":        8080,          optional; overrides the configured port (0 = any)
 *     "log_filter":  "info"         optional; log to stderr with this tracing filter
 *   }
 *   A missing configuration file starts from defaults under data_dir.
 *
 * Requests (nzbrush_runtime_request, nzbrush_runtime_request_async)
 *   A JSON object with the parameters of an /api call. "mode" is required; other
 *   values may be strings, numbers or booleans (true is sent as "1", false as "0");
 *   null values are skipped. An NZB upload goes in
 *     "file": {"name": "<file name>", "base64": "<content>"}
 *   for example {"mode": "addfile", "cat": "tv", "file": {...}}. The call is trusted:
 *   no API key is needed, but the configuration lock still applies. The "login" and
 *   "logout" modes are not available. The result is the API's JSON body.
 *
 * Events (nzbrush_runtime_next_event)
 *   {"kind": "started",    "http_addr": "127.0.0.1:8080" | null}
 *   {"kind": "notice",     "notice": {"event": "<event>", "title": "...", "message":
 *                           "...", "category": "..." | null, "nzo_id": "..." | null,
 *                           "timestamp": <unix seconds>}}
 *   {"kind": "lagged",     "dropped": <count of notices or events lost>}
 *   {"kind": "restarting"}
 *   {"kind": "stopping"}
 *   {"kind": "stopped",    "error": "<message>" | null}     always the last event
 *   "started" follows every start and restart. A slow reader loses the oldest events
 *   and then reads a "lagged" event. Unknown kinds may be added later; ignore them.
 *
 * Threads
 *   All functions may be called from any thread, and requests may run concurrently.
 *   Blocking functions (wait_ready, request, next_event, destroy) must not run on a UI
 *   thread. Events have one cursor: use a single reader thread. Run one runtime per
 *   process. Async callbacks run on a library worker thread.
 */

#ifndef NZBRUSH_FFI_H
#define NZBRUSH_FFI_H

#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Opaque handle to a running engine. */
typedef struct NzbrushRuntime NzbrushRuntime;

/* Receives the envelope of an async request, exactly once. It owns `response` and must
 * free it with nzbrush_string_free(). */
typedef void (*NzbrushRequestCallback)(void *context, char *response);

/* Start the engine from the configuration JSON; startup continues in the background.
 * Returns null on failure and, when error_out is not null, stores an error envelope
 * there (free it). */
NzbrushRuntime *nzbrush_runtime_create(const char *config_json, char **error_out);

/* Wait up to timeout_ms for the engine to run. Result: {"http_addr": "..." | null}. */
char *nzbrush_runtime_wait_ready(NzbrushRuntime *runtime, uint64_t timeout_ms);

/* Run one request and block until it has an answer. Requests sent while the engine
 * starts or restarts wait for it. */
char *nzbrush_runtime_request(NzbrushRuntime *runtime, const char *request_json);

/* Run one request without blocking. `callback` (may be null to ignore the answer) gets
 * the envelope exactly once, on a library thread; `context` must stay valid until
 * then. */
void nzbrush_runtime_request_async(NzbrushRuntime *runtime,
                                   const char *request_json,
                                   NzbrushRequestCallback callback,
                                   void *context);

/* Wait up to timeout_ms for the next event. The envelope's result is the event, or
 * null when none arrives in time. */
char *nzbrush_runtime_next_event(NzbrushRuntime *runtime, uint64_t timeout_ms);

/* Ask the engine to stop gracefully and return at once. Idempotent. Events keep coming
 * until "stopped". */
void nzbrush_runtime_shutdown(NzbrushRuntime *runtime);

/* Stop the engine, wait for it, and free the runtime. Do not use it afterwards. */
void nzbrush_runtime_destroy(NzbrushRuntime *runtime);

/* Free a string returned by this library. Null is ignored. */
void nzbrush_string_free(char *value);

/* The library version; static, do not free. */
const char *nzbrush_version(void);

#ifdef __cplusplus
}
#endif

#endif /* NZBRUSH_FFI_H */
