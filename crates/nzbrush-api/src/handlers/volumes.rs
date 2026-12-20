//! NZBGet circular arrays and the opt-in chronological WebUI projection.
use nzbrush_core::state::volumes::{local_second, VolumeSeries, WINDOWS};
use nzbrush_engine::engine::NzbEngine;
use serde_json::{json, Value};

pub(crate) fn sizes(row: &mut Value, key: &str, bytes: u64) {
    row[format!("{key}Lo")] = json!(bytes as u32);
    row[format!("{key}Hi")] = json!(bytes >> 32);
    row[format!("{key}MB")] = json!(bytes >> 20);
}

fn size(bytes: u64) -> Value {
    let mut row = json!({});
    sizes(&mut row, "Size", bytes);
    row
}
pub(crate) fn render(
    engine: &NzbEngine,
    names: Vec<String>,
    reset: Option<i64>,
    compact: bool,
) -> Option<Value> {
    let _guard = engine.volume_guard();
    let stats = engine.server_stats();
    let ts = jiff::Timestamp::now();
    let now = ts.as_second();
    let zone = nzbrush_core::schedule::local_timezone();
    let local = local_second(ts, &zone);
    let mut counters = vec![(String::new(), 0u64)];
    for name in names {
        let stat = stats.iter().find(|s| s.server_name == name);
        let total = stat.map_or(0, |s| s.bytes_total);

        counters[0].1 = counters[0].1.saturating_add(total);

        counters.push((name, total));
    }
    if let Some(id) = reset {
        let values = counters
            .into_iter()
            .enumerate()
            .filter(|(i, _)| id == -1 || *i as i64 == id)
            .map(|(_, (name, total))| (name, total))
            .collect::<Vec<_>>();
        return Some(json!(engine.reset_custom_volumes(&values, now).is_ok()));
    }
    let today = local.div_euclid(86400);
    let mut histories: Vec<_> = counters
        .iter()
        .skip(1)
        .map(|(name, _)| {
            stats.iter().find(|s| &s.server_name == name).map_or_else(
                || (now, VolumeSeries::empty(today, today)),
                |s| (s.volumes.since, s.volumes.series(local, now)),
            )
        })
        .collect();
    let mut total = VolumeSeries::empty(
        histories
            .iter()
            .map(|(_, s)| s.first)
            .min()
            .unwrap_or(today),
        today,
    );
    for (_, s) in &histories {
        total.add(s);
    }
    let started = histories
        .iter()
        .map(|(start, _)| *start)
        .min()
        .unwrap_or(now);
    histories.insert(0, (started, total));
    let mut rows = vec![];
    for (id, ((name, total), (start, series))) in counters.into_iter().zip(histories).enumerate() {
        if compact {
            let mut values = series.rings;
            for (ring, (step, len)) in values.iter_mut().zip(WINDOWS) {
                ring.rotate_left(((local.div_euclid(step) + 1).rem_euclid(len as i64)) as usize);
            }
            rows.push(json!({"name":name,"rings":values,"days":series.days,"first":series.first}));
            continue;
        }
        let (since, base) = engine.custom_volume_baseline(&name).ok()?;
        let mut row = json!({
            "ServerID":id,"DataTime":now,"CustomTime":if since>0{since}else{start},"CountersResetTime":start,
            "FirstDay":series.first,"DaySlot":today-series.first,
            "BytesPerDays":series.days.iter().map(|d|size(d[0])).collect::<Vec<_>>(),
            "ArticlesPerDays":series.days.iter().map(|d|json!({"Success":d[1],"Failed":d[2]})).collect::<Vec<_>>()
        });
        for ((ring, (step, len)), (slot, key)) in series.rings.into_iter().zip(WINDOWS).zip([
            ("SecSlot", "BytesPerSeconds"),
            ("MinSlot", "BytesPerMinutes"),
            ("HourSlot", "BytesPerHours"),
        ]) {
            row[slot] = json!(local.div_euclid(step).rem_euclid(len as i64));
            row[key] = Value::Array(ring.into_iter().map(size).collect());
        }
        sizes(&mut row, "TotalSize", total);
        sizes(
            &mut row,
            "CustomSize",
            total.checked_sub(base).unwrap_or(total),
        );
        rows.push(row);
    }
    if compact {
        // Supply server-clock labels separately from elapsed positions across DST.
        let labels = WINDOWS.map(|(step, len)| {
            let last = now - local.rem_euclid(step);
            (0..len)
                .rev()
                .map(|i| {
                    let stamp = last - i as i64 * step;
                    jiff::Timestamp::from_second(stamp)
                        .map(|t| local_second(t, &zone))
                        .unwrap_or(stamp)
                })
                .collect::<Vec<_>>()
        });
        Some(json!({"local_second":local,"labels":labels,"series":rows}))
    } else {
        Some(Value::Array(rows))
    }
}
