use super::sorting::{parse_media_name, ParsedMedia};
use crate::config::{Config, DupAction};
use crate::state::StateStore;
use serde::{Deserialize, Serialize};

/// Duplicate detection decision.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum DupDecision {
    Unique,
    Duplicate {
        action: DupAction,
        matched_nzo_id: String,
        reason: String,
    },
}

/// Compute a normalized smart-dedup key for Movie/Series/Date releases.
pub fn smart_dedup_key(title: &str) -> Option<String> {
    match parse_media_name(title)? {
        // Do not guess whether absolute episodes and OVAs belong to the same season.
        ParsedMedia::Episodes {
            show,
            season,
            episodes,
        } => {
            let suffix: String = episodes.iter().map(|e| format!("e{e:02}")).collect();
            Some(format!(
                "tv:{}:s{:02}{suffix}",
                show.to_ascii_lowercase(),
                season?
            ))
        }
        ParsedMedia::Tv {
            show,
            season,
            episode: Some(ep),
            ..
        } => Some(format!(
            "tv:{}:s{:02}e{:02}",
            show.to_ascii_lowercase(),
            season,
            ep
        )),
        ParsedMedia::Tv {
            show,
            season,
            episode: None,
            ..
        } => Some(format!(
            "tv_pack:{}:s{:02}",
            show.to_ascii_lowercase(),
            season
        )),
        ParsedMedia::Date {
            show,
            year,
            month,
            day,
        } => Some(format!(
            "date:{}:{}-{}-{}",
            show.to_ascii_lowercase(),
            year,
            month,
            day
        )),
        ParsedMedia::Movie { title, year } => {
            Some(format!("movie:{}:{}", title.to_ascii_lowercase(), year))
        }
    }
}

fn is_correction(title: &str) -> bool {
    title.split(|c: char| !c.is_alphanumeric()).any(|token| {
        ["PROPER", "REAL", "REPACK"]
            .iter()
            .any(|tag| token.eq_ignore_ascii_case(tag))
    })
}

/// Evaluate duplicate detection against active queue & completed history.
pub fn check_duplicate(
    store: &StateStore,
    cfg: &Config,
    title: &str,
    content_hash: &str,
) -> crate::error::Result<DupDecision> {
    // 1. Exact title or content-hash match
    if cfg.no_dupes != DupAction::Off {
        if let Some(existing_id) = store.find_duplicate_by_title_or_hash(title, content_hash)? {
            return Ok(DupDecision::Duplicate {
                action: cfg.no_dupes,
                matched_nzo_id: existing_id,
                reason: "Exact title or NZB content match".into(),
            });
        }
    }

    // 2. Smart / Series duplicate check
    let smart_action = if cfg.no_smart_dupes != DupAction::Off {
        cfg.no_smart_dupes
    } else {
        cfg.no_series_dupes
    };

    if smart_action != DupAction::Off {
        if let Some(new_key) = smart_dedup_key(title) {
            // Only the first correction bypasses smart checks, never exact matches.
            let corrected = cfg.dupes_propercheck && is_correction(title);
            let matches = |other: &str| {
                (!corrected || is_correction(other))
                    && smart_dedup_key(other).as_ref() == Some(&new_key)
            };
            for job in store.list_active_jobs()? {
                if job.status != crate::state::JobStatus::Fetching && matches(&job.name) {
                    return Ok(DupDecision::Duplicate {
                        action: smart_action,
                        matched_nzo_id: job.nzo_id,
                        reason: format!("Smart duplicate match ({new_key}) in queue"),
                    });
                }
            }
            for hist in store.list_history(false, false, None, None)? {
                if hist.status == "Completed" && matches(&hist.name) {
                    return Ok(DupDecision::Duplicate {
                        action: smart_action,
                        matched_nzo_id: hist.nzo_id,
                        reason: format!("Smart duplicate match ({new_key}) in history"),
                    });
                }
            }
        }
    }

    Ok(DupDecision::Unique)
}
