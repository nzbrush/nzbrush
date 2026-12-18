use super::*;
use nzbrush_core::config::Priority;

pub(super) fn priority(engine: &NzbEngine, ids: &[&str], value2: &str) -> (StatusCode, Value) {
    let priority = value2.parse::<i32>().ok().and_then(Priority::from_i32);
    if priority.is_none() && value2 != "-100" {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": "Invalid priority value2" }),
        );
    }
    if ids.is_empty() {
        return (
            StatusCode::BAD_REQUEST,
            json!({
                "status": false,
                "error": "No queue job IDs specified",
                "updated": 0,
                "total": 0,
            }),
        );
    }
    let total = ids.len();
    let mut updated = 0usize;
    let mut failed_ids: Vec<&str> = Vec::new();
    let defaults = priority.is_none().then(|| engine.config_snapshot());
    for &id in ids {
        let prio = match &defaults {
            Some(cfg) => engine.get_job(id).ok().flatten().map(|job| {
                use nzbrush_core::category::{resolve_category, CategoryInputs};
                let inputs = CategoryInputs {
                    explicit_api_cat: Some(&job.category),
                    ..Default::default()
                };
                resolve_category(cfg, &inputs, None, None, None).priority
            }),
            None => priority,
        };
        if prio.is_some_and(|p| engine.change_job_priority(id, p).unwrap_or(false)) {
            updated += 1;
        } else {
            failed_ids.push(id);
        }
    }
    let ok = updated == total;
    let mut response = json!({
        "status": ok,
        "updated": updated,
        "total": total,
        "failed_ids": failed_ids,
    });
    // Single-job clients use the zero-based index in the unfiltered Queue.
    if let [id] = ids {
        let fetching = engine.par2_fetch_progress();
        let position = if ok {
            engine.list_active_jobs().ok().and_then(|jobs| {
                jobs.iter()
                    .filter(|j| !j.status.is_postproc() || fetching.contains_key(&j.nzo_id))
                    .position(|j| j.nzo_id == *id)
            })
        } else {
            None
        };
        response["position"] = position.map_or(json!(-1), |i| json!(i));
    }
    (StatusCode::OK, response)
}

pub(super) fn rename_values(
    value2: &str,
    params: &HashMap<String, String>,
) -> (Option<String>, Option<String>) {
    // Only interpret a trailing {{password}}. Keep leading category markers
    // and other literal braces in names. An explicit password takes precedence.
    let embedded = value2
        .trim_end()
        .strip_suffix("}}")
        .and_then(|v| v.rsplit_once("{{"))
        .filter(|(name, password)| {
            !name.trim().is_empty() && !password.is_empty() && !password.contains("}}")
        });
    let pw = params
        .get("value3")
        .or_else(|| params.get("password"))
        .cloned()
        .or_else(|| embedded.map(|(_, pw)| pw.to_owned()));
    let display = embedded.map_or(value2, |(name, _)| name.trim_end());
    let new_name = if display.is_empty() && pw.is_some() {
        None
    } else {
        Some(display.to_owned())
    };
    (new_name, pw)
}
