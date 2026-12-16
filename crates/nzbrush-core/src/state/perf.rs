use serde::{Deserialize, Serialize};

/// Millisecond-resolution job performance telemetry persisted on [`super::HistoryRecord`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobPerfTelemetry {
    #[serde(default)]
    pub last_article_received_ms: Option<u64>,
    #[serde(default)]
    pub last_request_finished_ms: Option<u64>,
    #[serde(default)]
    pub network_drain_ms: u64,
    #[serde(default)]
    pub download_drain_ms: u64,
    #[serde(default)]
    pub supplemental_par2_download_ms: u64,
    #[serde(default)]
    pub disk_write_wait_ms: u64,
    #[serde(default)]
    pub disk_write_p95_ms: u64,
    #[serde(default)]
    pub db_commit_ms: u64,
    #[serde(default)]
    pub direct_unpack_ms: u64,
    #[serde(default)]
    pub direct_unpack_drain_ms: u64,
    #[serde(default)]
    pub direct_unpack_queued_peak_vols: usize,
    #[serde(default)]
    pub direct_unpack_queued_peak_bytes: u64,
    #[serde(default)]
    pub direct_unpack_bytes_per_sec: u64,
    #[serde(default)]
    pub par2_verify_ms: u64,
    #[serde(default)]
    pub par2_reread_bytes: u64,
    #[serde(default)]
    pub par2_repair_ms: u64,
    #[serde(default)]
    pub unpack_ms: u64,
    #[serde(default)]
    pub publish_ms: u64,
    #[serde(default)]
    pub script_ms: u64,
    #[serde(default)]
    pub publish_method: Option<String>,
    #[serde(default)]
    pub postproc_total_ms: u64,
    #[serde(default)]
    pub time_to_complete_ms: Option<u64>,
    #[serde(default)]
    pub time_to_complete_wall_ms: Option<u64>,
}

/// Compact per-stage wall-clock timing breakdown (in seconds) persisted on [`super::HistoryRecord`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct StageTimings {
    #[serde(default)]
    pub download_secs: u64,
    #[serde(default)]
    pub verify_secs: u64,
    #[serde(default)]
    pub repair_secs: u64,
    #[serde(default)]
    pub unpack_secs: u64,
    #[serde(default)]
    pub move_secs: u64,
    #[serde(default)]
    pub script_secs: u64,
}
