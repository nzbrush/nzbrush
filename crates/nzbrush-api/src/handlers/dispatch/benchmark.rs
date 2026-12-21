use axum::http::StatusCode;
use nzbrush_engine::engine::{NntpBenchmarkError, NzbEngine};
use serde_json::{json, Value};
use std::{collections::HashMap, sync::Arc};

pub(super) async fn dispatch(
    engine: &Arc<NzbEngine>,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let get = |k: &str| params.get(k).map(String::as_str).unwrap_or("");
    let error = |http, code: &str| (http, json!({"status":false,"error":code,"code":code}));
    let invalid = || error(StatusCode::BAD_REQUEST, "invalid_benchmark_options");
    let id = get("value");
    let report = match get("name") {
        "start" => {
            let Some(size) = params.get("size_mib").map_or(Some(100), |s| s.parse().ok()) else {
                return invalid();
            };
            let Some(connections) = params
                .get("connections")
                .map_or(Some(0), |s| s.parse().ok())
            else {
                return invalid();
            };
            match engine
                .start_nntp_benchmark(id.to_owned(), get("server").to_owned(), connections, size)
                .await
            {
                Ok(r) => r,
                Err(NntpBenchmarkError::Invalid) => return invalid(),
                Err(NntpBenchmarkError::Locked) => {
                    return error(StatusCode::FORBIDDEN, "config_locked")
                }
                Err(NntpBenchmarkError::Unavailable) => {
                    return error(StatusCode::CONFLICT, "no_benchmark_sample")
                }
                Err(NntpBenchmarkError::Busy) => {
                    return error(StatusCode::CONFLICT, "benchmark_busy")
                }
                Err(NntpBenchmarkError::Quota) => {
                    return error(StatusCode::CONFLICT, "benchmark_quota")
                }
            }
        }
        name @ ("status" | "cancel") => {
            let Some(report) = engine.nntp_benchmark_report(id, name == "cancel") else {
                return error(StatusCode::NOT_FOUND, "benchmark_not_found");
            };
            report
        }
        _ => return invalid(),
    };
    (StatusCode::OK, json!({"status":true,"benchmark":report}))
}
