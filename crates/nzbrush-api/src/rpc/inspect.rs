use super::*;

pub(super) fn valid(method: &str, args: &[Value]) -> bool {
    if !args
        .iter()
        .all(|v| v.as_u64().is_some_and(|n| n <= i32::MAX as u64))
    {
        return false;
    }
    match (method, args) {
        ("postqueue", [] | [_]) | ("listfiles", []) => true,
        ("listfiles", [from, to, _]) => from == 0 && to == 0,
        ("loadlog", [id, from, count]) => id != 0 && (from == 0 || count == 0),
        ("log", [from, count]) => from == 0 || count == 0,
        _ => false,
    }
}

pub(super) fn read(e: &Arc<NzbEngine>, method: &str, args: &[Value]) -> Option<Value> {
    let cfg = e.config_snapshot();
    let secrets = rpc_secrets(&cfg);
    let clean = |s: &str| {
        nzbrush_core::logging::redact_braced_passwords(&scrub_secrets_in_text(s, &secrets))
    };
    let n = |i| args.get(i).and_then(Value::as_u64).unwrap_or_default();
    let mut out = vec![];
    let entry = |(id, r): (u64, nzbrush_core::logging::RuntimeLogEntry)| json!({"ID":id,"Time":r.time,"Kind":if r.level_name=="TRACE" {"DETAIL"}else{&r.level_name},"Text":clean(&r.message)});
    match method {
        "loadlog" => {
            if let Some(key) = e.state_store().rpc_job_key(n(0) as i32).ok()? {
                out = e
                    .numbered_logs(n(1), 0)
                    .into_iter()
                    .filter(|(_, r)| r.nzo_id.as_ref() == Some(&key))
                    .map(entry)
                    .collect();
                if n(2) > 0 {
                    out.drain(..out.len().saturating_sub(n(2) as usize));
                }
            }
        }
        "log" => {
            out = e
                .numbered_logs(n(0), n(1) as usize)
                .into_iter()
                .map(entry)
                .collect()
        }
        "postqueue" => {
            let jobs = e.active_postproc_history().ok()?;
            let keys: Vec<_> = jobs.iter().map(|j| j.record.nzo_id.clone()).collect();
            let logs = if n(0) > 0 {
                e.numbered_logs(0, 0)
            } else {
                vec![]
            };
            for (j, r) in jobs.into_iter().zip(e.rpc_job_refs(&keys).ok()?) {
                let h = j.record;
                let stage = match h.status.as_str() {
                    "Verifying" => "VERIFYING_SOURCES",
                    "Repairing" => "REPAIRING",
                    "Extracting" => "UNPACKING",
                    "Moving" => "MOVING",
                    "Running" => "EXECUTING_SCRIPT",
                    _ => "QUEUED",
                };
                let mut log: Vec<_> = logs
                    .iter()
                    .rev()
                    .filter(|(_, x)| x.nzo_id.as_ref() == Some(&h.nzo_id))
                    .take(n(0) as usize)
                    .cloned()
                    .map(entry)
                    .collect();
                log.reverse();
                // NZBGet reports stage progress in thousandths.
                let stage_progress = j
                    .progress
                    .as_ref()
                    .and_then(|p| p.percentage)
                    .map_or(0, |pct| (pct * 10.).round() as u64);
                let stage_secs = j.progress.as_ref().map_or(0, |p| p.elapsed_ms / 1000);
                out.push(json!({"ID":r.id,"NZBID":r.id,"NZBName":clean(&h.name),"NZBFilename":clean(&h.nzb_name),"InfoName":clean(&h.name),"Stage":stage,"ProgressLabel":clean(&j.action_line),"FileProgress":0,"StageProgress":stage_progress,"TotalTimeSec":h.postproc_time,"StageTimeSec":stage_secs,"Log":log}));
            }
        }
        _ => {
            let jobs = e.list_active_jobs().ok()?;
            let keys: Vec<_> = jobs.iter().map(|j| j.nzo_id.clone()).collect();
            let standby = e.standby_candidates().ok()?;
            for (j, r) in jobs.into_iter().zip(e.rpc_job_refs(&keys).ok()?) {
                if j.status.is_postproc() || (n(2) > 0 && r.id as u64 != n(2)) {
                    continue;
                }
                let ids: HashMap<_, _> = e
                    .rpc_file_ids(&j.nzo_id)
                    .ok()?
                    .into_iter()
                    .map(|(id, index, p)| (index, (id, p)))
                    .collect();
                for f in e
                    .get_job_files(&j.nzo_id)
                    .ok()?
                    .into_iter()
                    .filter(|f| !f.deleted && !f.completed)
                {
                    let Some(&(id, paused)) = ids.get(&f.file_index) else {
                        continue;
                    };
                    let done = e
                        .get_file_segments(&j.nzo_id, f.file_index)
                        .ok()?
                        .into_iter()
                        .filter(|s| s.state == nzbrush_core::state::SegmentState::Verified)
                        .fold(0u64, |sum, s| {
                            sum.saturating_add(s.decoded_len.unwrap_or(s.declared_bytes))
                        });
                    let mut row = json!({"ID":id,"NZBID":r.id,"NZBFilename":clean(j.source.original_filename.as_deref().unwrap_or(&j.name)),"NZBName":clean(&j.name),"NZBNicename":clean(&j.name),"Subject":clean(&f.subject),"Filename":clean(&f.filename),"FilenameConfirmed":f.actual_total_size.is_some(),"DestDir":clean(&j.work_dir.to_string_lossy()),"Paused":paused||j.paused||standby.contains(&j.nzo_id),"PostTime":f.post_date,"Category":clean(&j.category),"Priority":match j.priority.as_i32(){2=>900,1=>50,-1=>-50,_=>0}});
                    sizes(&mut row, "FileSize", f.declared_bytes);
                    sizes(
                        &mut row,
                        "RemainingSize",
                        f.declared_bytes.saturating_sub(done),
                    );
                    out.push(row);
                }
            }
        }
    }
    Some(Value::Array(out))
}
