//! Positional NZBGet v18 and legacy editqueue requests. Resolve all IDs before
//! any mutation, in the correct namespace (file IDs and NZB IDs may overlap).
use super::*;
use nzbrush_core::config::{PostProcessLevel, Priority};
use std::collections::{BTreeMap, HashSet};

pub(super) struct Edit {
    cmd: String,
    param: String,
    ids: Vec<i32>,
}

pub(super) fn parse(args: &[Value]) -> Option<Edit> {
    let (command, param, offset, ids) = match args {
        [cmd, param, Value::Array(ids)] => (cmd, param, None, ids),
        [cmd, offset, param, Value::Array(ids)] => {
            (cmd, param, Some(i32::try_from(offset.as_i64()?).ok()?), ids)
        }
        _ => return None,
    };
    let mut cmd = command.as_str()?.to_ascii_lowercase();
    if cmd.starts_with("postmove") {
        cmd.replace_range(..4, "group")
    }
    let mut param = param.as_str()?.to_owned();
    if param.len() > 1024
        || param.chars().any(char::is_control)
        || ids.len() > 1024
        || (ids.is_empty() && cmd != "groupsort")
    {
        return None;
    }
    if cmd.ends_with("moveoffset") {
        if let Some(n) = offset {
            param = n.to_string()
        }
        param.parse::<i32>().ok()?;
    } else if offset.unwrap_or(0) != 0
        || (!param.is_empty()
            && !cmd.contains("set")
            && !matches!(
                cmd.as_str(),
                "groupsort" | "groupapplycategory" | "filesplit"
            ))
    {
        return None;
    }
    let mut seen = HashSet::new();
    let ids = ids
        .iter()
        .map(|id| {
            i32::try_from(id.as_u64()?)
                .ok()
                .filter(|i| *i > 0 && seen.insert(*i))
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Edit { cmd, param, ids })
}

fn pause_pars(e: &NzbEngine, id: &str, selected: Option<&[usize]>, extra: bool) -> bool {
    if e.rpc_file_ids(id).is_err() {
        return false;
    }
    let Ok(files) = e.get_job_files(id) else {
        return false;
    };
    let indices: Vec<_> = files
        .iter()
        .filter(|f| {
            !f.deleted
                && f.is_par2
                && (!extra || f.is_par2_recovery)
                && selected.is_none_or(|sel| sel.contains(&f.file_index))
        })
        .map(|f| f.file_index)
        .collect();
    indices.is_empty()
        || e.rpc_edit_files(id, &indices, "filepause", 0)
            .unwrap_or(false)
}

// Stop the stream before changing a file plan. Never touch a file still
// owned by a writer or a postprocessor.
fn drain(e: &NzbEngine, key: &str) -> bool {
    if !e.pause_job(key).unwrap_or(false) {
        return false;
    }
    for _ in 0..100 {
        if !e.rpc_busy(key) {
            return true;
        }
        std::thread::sleep(std::time::Duration::from_millis(50));
    }
    false
}

fn files(e: &Arc<NzbEngine>, edit: &Edit) -> Option<bool> {
    let mut map = HashMap::new();
    for job in e
        .list_active_jobs()
        .ok()?
        .into_iter()
        .filter(|j| !j.status.is_postproc())
    {
        for (id, index, _) in e.rpc_file_ids(&job.nzo_id).ok()? {
            map.insert(id, (job.nzo_id.clone(), index));
        }
    }
    let mut groups = BTreeMap::<String, Vec<usize>>::new();
    for id in &edit.ids {
        let (key, index) = map.remove(id)?;
        groups.entry(key).or_default().push(index);
    }
    let cmd = edit.cmd.as_str();
    if groups.len() != 1 && matches!(cmd, "filereorder" | "filesplit") {
        return None;
    }
    for (key, indices) in groups {
        let running = e.rpc_busy(&key);
        if running && (cmd == "filesplit" || !drain(e, &key)) {
            return Some(false);
        }
        let ok = match cmd {
            "filepauseallpars" | "filepauseextrapars" => {
                pause_pars(e, &key, Some(&indices), cmd == "filepauseextrapars")
            }

            "filesplit" => e
                .reshape_queue(std::slice::from_ref(&key), Some(&indices))
                .is_ok(),
            "filesetpriority" => priority(e, &key, &edit.param),
            _ => e
                .rpc_edit_files(&key, &indices, cmd, edit.param.parse().unwrap_or_default())
                .unwrap_or(false),
        };
        if running && cmd != "filesplit" && !e.resume_job(&key).ok()? {
            return Some(false);
        }
        if !ok {
            return Some(false);
        }
    }
    Some(true)
}

fn priority(e: &NzbEngine, key: &str, p: &str) -> bool {
    let Ok(n) = p.parse::<i32>() else {
        return false;
    };
    let priority = match n {
        900.. => Priority::Force,
        1.. => Priority::High,
        0 => Priority::Normal,
        _ => Priority::Low,
    };
    e.change_job_priority(key, priority).unwrap_or(false)
}

fn parameter(e: &NzbEngine, key: &str, p: &str) -> bool {
    let Some((name, value)) = p.split_once('=') else {
        return false;
    };
    match name.to_ascii_lowercase().as_str() {
        "*unpack:password" | "password" => e
            .change_job_options(key, None, None, None, Some(value.to_owned()))
            .unwrap_or(false),
        "*unpack:" | "*unpack" => {
            let pp = match value.to_ascii_lowercase().as_str() {
                "yes" | "on" | "1" => PostProcessLevel::Delete,
                "no" | "off" | "0" => PostProcessLevel::Repair,
                _ => return false,
            };
            e.change_job_options(key, None, Some(pp), None, None)
                .unwrap_or(false)
        }
        _ => e
            .state_store()
            .rpc_set_parameter(key, name, value)
            .unwrap_or(false),
    }
}

pub(super) fn apply(e: &Arc<NzbEngine>, edit: Edit) -> Option<bool> {
    let cmd = edit.cmd.as_str();
    let param = edit.param.as_str();
    if !matches!(
        cmd,
        "filepause"
            | "fileresume"
            | "filedelete"
            | "filemovetop"
            | "filemovebottom"
            | "filemoveoffset"
            | "filesetpriority"
            | "filereorder"
            | "filesplit"
            | "filepauseallpars"
            | "filepauseextrapars"
    ) && cmd.starts_with("file")
    {
        return Some(false);
    }
    if cmd.starts_with("file") {
        return files(e, &edit);
    }
    let history = cmd.starts_with("history");
    let keys: Vec<String> = if history {
        e.list_all_history()
            .ok()?
            .into_iter()
            .map(|h| h.nzo_id)
            .collect()
    } else {
        e.list_active_jobs()
            .ok()?
            .into_iter()
            .filter(|j| j.status.is_postproc() == (cmd == "postdelete"))
            .map(|j| j.nzo_id)
            .collect()
    };
    let mut refs: HashMap<_, _> = e
        .rpc_job_refs(&keys)
        .ok()?
        .into_iter()
        .map(|r| r.id)
        .zip(keys)
        .collect();
    let keys = edit
        .ids
        .iter()
        .map(|i| refs.remove(i))
        .collect::<Option<Vec<_>>>()?;
    match cmd {
        "groupmerge" => return Some(e.reshape_queue(&keys, None).is_ok()),
        "groupsort" | "groupmoveoffset" => return e.rpc_order(&keys, cmd, param).ok(),
        "groupmovetop" | "groupmovebottom" => {
            let target = if cmd == "groupmovetop" {
                "top"
            } else {
                "bottom"
            };
            let ids: Vec<_> = keys.iter().map(String::as_str).collect();
            return Some(
                e.move_queue_jobs(&ids, target)
                    .ok()?
                    .is_ok_and(|r| r.failed_ids.is_empty()),
            );
        }
        _ => {}
    }
    for key in keys.iter().map(String::as_str) {
        let ok = match cmd {
            "grouppause" => e.pause_job(key).ok()?,
            "groupresume" => {
                let indices: Vec<usize> = e
                    .state_store()
                    .rpc_paused_files(key)
                    .ok()?
                    .into_iter()
                    .collect();
                (indices.is_empty() || e.rpc_edit_files(key, &indices, "fileresume", 0).ok()?)
                    && e.resume_job(key).ok()?
            }
            "groupdelete" | "groupdupedelete" | "groupfinaldelete" => {
                if e.rpc_busy(key) && !drain(e, key) {
                    return Some(false);
                }
                e.rpc_delete_group(key, cmd).ok()?
            }
            "postdelete" => {
                if e.active_postproc_jobs().contains(key) {
                    e.cancel_postproc(key)
                } else {
                    e.delete_job(key, false).ok()?
                }
            }
            "grouppauseallpars" | "grouppauseextrapars" => {
                let active = e.rpc_busy(key);
                if active && !drain(e, key) {
                    return Some(false);
                }
                let applied = pause_pars(e, key, None, cmd == "grouppauseextrapars");
                (!active || e.resume_job(key).ok()?) && applied
            }
            "groupsetpriority" => priority(e, key, param),
            "groupapplycategory" => e.change_job_category(key, param).ok()?,
            "groupsetcategory" | "historysetcategory" => {
                e.rpc_metadata(key, history, "category", param).ok()?
            }
            "groupsetname" | "historysetname"
                if !param.trim().is_empty()
                    && !param.contains(['/', '\\'])
                    && !matches!(param, "." | "..") =>
            {
                e.rpc_metadata(key, history, "name", param).ok()?
            }
            "groupsetparameter" | "historysetparameter" => parameter(e, key, param),
            "historydelete" => e.archive_history_item(key, true).ok()?,
            "historyfinaldelete" => e.rpc_final_history_delete(key).ok()?,
            "historyreturn" => {
                if e.get_history_item(key).ok()??.status == "Deleted" {
                    e.rpc_return_deleted(key).ok()?
                } else {
                    e.retry_job(key, None, None).ok()?.started().is_some()
                }
            }
            "historyprocess" => e
                .retry_failed_job_postproc_only(key, None)
                .ok()?
                .started()
                .is_some(),
            "historyredownload" => {
                tokio::runtime::Handle::current()
                    .block_on(e.rpc_redownload(key))
                    .ok()??
                    .accepted
            }
            "groupsetdupekey"
            | "groupsetdupescore"
            | "groupsetdupemode"
            | "historysetdupekey"
            | "historysetdupescore"
            | "historysetdupemode"
            | "historysetdupebackup"
            | "historymarkgood"
            | "historymarkbad"
            | "historymarksuccess" => e.rpc_dupe_edit(key, cmd, param),
            _ => false,
        };
        if !ok {
            return Some(false);
        }
    }
    Some(true)
}
