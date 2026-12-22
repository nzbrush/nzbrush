use super::*;
use nzbrush_core::{
    config::{SortType, SortingRule},
    sorting::{parse_media_name, plan_file_sort, ParsedMedia},
};

#[cfg(test)]
mod tests;

pub(super) fn sessions(
    state: &ApiState,
    headers: &HeaderMap,
    params: &HashMap<String, String>,
) -> (StatusCode, Value) {
    let action = params
        .get("name")
        .map(|s| s.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let error = |msg: &str| (StatusCode::OK, json!({"status":false,"error":msg}));
    match action.as_str() {
        "" => handle_list_sessions(state, headers),
        "delete_all" => {
            if state.revoke_sessions(None).is_err() {
                return session_error();
            }
            (StatusCode::OK, json!({"status":true}))
        }
        "delete" => {
            let id = params.get("value").map(|s| s.trim()).unwrap_or_default();
            if id.is_empty() {
                return error("expects one parameter");
            }
            // Never pass through the native bulk revoke sentinel or an unrelated id parameter.
            match revoke_by_id(state, id) {
                Ok(true) => (StatusCode::OK, json!({"status":true})),
                Ok(false) => error("item does not exist"),
                Err(_) => session_error(),
            }
        }
        _ => error("not implemented"),
    }
}

pub(super) fn eval_sort(mut cfg: Config, params: &HashMap<String, String>) -> (StatusCode, Value) {
    let field = |key: &str| params.get(key).map(|s| s.trim()).unwrap_or_default();
    let job = field("job_name");
    let mut template = field("sort_string").to_owned();
    if job.is_empty() || template.is_empty() {
        return (
            StatusCode::OK,
            json!({"status":false,"error":"not implemented"}),
        );
    }
    let filename = template.trim_end_matches('}');
    let directory = !filename.ends_with("%fn") && !filename.ends_with("%ext");
    // Empty episode markers in a preview should not become fabricated S00E00.
    let media = parse_media_name(job);
    if !matches!(
        media,
        Some(
            ParsedMedia::Tv {
                episode: Some(_),
                ..
            } | ParsedMedia::Episodes { .. }
        )
    ) {
        let mut fields = template.split('%');
        let mut filtered = fields.next().unwrap_or_default().to_owned();
        for token in fields {
            let bare = token.strip_prefix('0').unwrap_or(token);
            if bare.starts_with('e')
                && !["ext", "en", "e.n", "e_n"]
                    .iter()
                    .any(|k| bare.starts_with(k))
                || bare.starts_with('s')
                    && !matches!(media, Some(ParsedMedia::Tv { .. }))
                    && !["sn", "sN", "s.n", "s.N", "s_n", "s_N"]
                        .iter()
                        .any(|k| bare.starts_with(k))
            {
                filtered.push_str(&bare[1..]);
            } else {
                filtered.push('%');
                filtered.push_str(token);
            }
        }
        template = filtered;
    }
    cfg.deobfuscate_final_filenames = false;
    cfg.sorting = vec![SortingRule {
        name: "Preview".into(),
        enabled: true,
        categories: vec![],
        sort_type: SortType::Generic,
        template,
        min_size_bytes: 0,
        multipart_label: field("multipart_label").into(),
    }];
    let plan = plan_file_sort(job, "*", Path::new("Original Filename.ext"), 1, &cfg);
    let mut result = plan.relative_output_path;
    if directory {
        result.pop();
    }
    let mut path = result.to_string_lossy().replace('\\', "/");
    if directory && !path.is_empty() {
        path.push('/');
    }
    (StatusCode::OK, json!({"result":path}))
}

pub(super) fn browse(
    engine: &NzbEngine,
    params: &HashMap<String, String>,
    legacy: bool,
) -> (StatusCode, Value) {
    let cfg = engine.config_snapshot();
    let allowed_roots = cfg.effective_root_dirs();
    let canon_roots: Vec<PathBuf> = allowed_roots
        .iter()
        .filter_map(|r| std::fs::canonicalize(r).ok())
        .collect();
    if canon_roots.is_empty() {
        return (
            StatusCode::FORBIDDEN,
            json!({ "status": false, "error": "No existing allowed root directories available to browse" }),
        );
    }

    let compact = legacy && parse_bool_param(params.get("compact"), false);
    let files = legacy && parse_bool_param(params.get("show_files"), false);
    let hidden = !legacy || parse_bool_param(params.get("show_hidden_folders"), false);
    let requested = params
        .get(if legacy { "name" } else { "path" })
        .or_else(|| params.get("value"))
        .map(|s| s.trim())
        .filter(|s| !s.is_empty());
    let target = match requested {
        Some(p) if compact && !p.ends_with(std::path::is_separator) => {
            let path = Path::new(p);
            path.parent().unwrap_or(path).to_owned()
        }
        Some(p) => PathBuf::from(p),
        None => std::fs::canonicalize(&cfg.complete_dir)
            .ok()
            .unwrap_or_else(|| canon_roots[0].clone()),
    };
    let canonical = match resolve_path_within_roots(&target, &allowed_roots, true) {
        Ok(p) => p,
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                json!({ "status": false, "error": e }),
            );
        }
    };
    if !canonical.is_dir() {
        return (
            StatusCode::BAD_REQUEST,
            json!({ "status": false, "error": format!("Directory '{}' does not exist", canonical.display()) }),
        );
    }
    let parent = canonical
        .parent()
        .filter(|p| canon_roots.iter().any(|r| p.starts_with(r)))
        .map(|p| p.to_string_lossy().into_owned());
    let mut dirs = Vec::new();
    match std::fs::read_dir(&canonical) {
        Ok(rd) => {
            for entry in rd.flatten() {
                let p = entry.path();
                let name = entry.file_name().to_string_lossy().into_owned();
                if !hidden && name.starts_with('.') {
                    continue;
                }
                let is_dir = p.is_dir();
                if is_dir || (files && p.is_file()) {
                    if let Ok(canon_child) = std::fs::canonicalize(&p) {
                        if !canon_roots.iter().any(|r| canon_child.starts_with(r)) {
                            continue;
                        }
                        let mut item = json!({
                            "name": name,
                            "path": canon_child.to_string_lossy().into_owned(),
                        });
                        if legacy {
                            item["dir"] = json!(is_dir);
                        }
                        dirs.push(item);
                    }
                }
            }
        }
        Err(e) => {
            return (
                StatusCode::FORBIDDEN,
                json!({ "status": false, "error": format!("Cannot read '{}': {e}", canonical.display()) }),
            );
        }
    }
    if legacy {
        dirs.sort_by_cached_key(|entry| {
            (
                !entry["dir"].as_bool().unwrap_or(false),
                entry["name"].as_str().unwrap_or_default().to_lowercase(),
            )
        });
        let mut paths = Vec::new();
        if !compact {
            paths.push(json!({"current_path": canonical.to_string_lossy()}));
        }
        if let Some(parent) = parent {
            paths.push(if compact {
                json!(parent)
            } else {
                json!({"name":"..","path":parent,"dir":true})
            });
        }
        paths.extend(
            dirs.into_iter()
                .map(|mut entry| if compact { entry["path"].take() } else { entry }),
        );
        return (StatusCode::OK, json!({"paths":paths}));
    }
    dirs.sort_by(|a, b| {
        a["name"]
            .as_str()
            .unwrap_or("")
            .cmp(b["name"].as_str().unwrap_or(""))
    });
    let root_strings: Vec<String> = canon_roots
        .iter()
        .map(|r| r.to_string_lossy().into_owned())
        .collect();
    (
        StatusCode::OK,
        json!({
            "status": true,
            "current": canonical.to_string_lossy(),
            "parent": parent,
            "roots": root_strings,
            "directories": dirs,
        }),
    )
}
