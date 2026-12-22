macro_rules! json_map {
    ($($k:literal : $v:expr),* $(,)?) => {
        serde_json::Map::from_iter([
            $(($k.to_string(), serde_json::json!($v)),)*
        ])
    };
}

mod backups;
mod config;
mod dispatch;
mod formatting;
mod history;
mod queue;
mod search;
mod status;
#[cfg(test)]
pub(crate) mod tests;
mod upload;
pub(crate) mod volumes;

pub use dispatch::{api_get_handler, api_post_handler};
pub(crate) use dispatch::{route_api_mode, ApiCaller};
pub use formatting::API_VERSION;
pub(crate) use formatting::{parse_byte_size_with_units, query_disk_space_bytes};
pub use upload::{
    MAX_CONCURRENT_NZB_UPLOAD_STREAMS, MAX_CONCURRENT_UPLOADS, MAX_CONCURRENT_UPLOAD_STREAMS,
    UPLOAD_CHUNK_IDLE_TIMEOUT, UPLOAD_MIN_RATE_BYTES, UPLOAD_MIN_RATE_WINDOW,
    UPLOAD_PERMIT_WAIT_TIMEOUT, UPLOAD_TOTAL_TIMEOUT,
};

use crate::format::format_api_response;
use crate::web_api::run_blocking_api;
use formatting::{
    build_shared_runtime_fields, format_bandwidth_max, format_mb, format_short_bytes, format_speed,
    parse_log_level_param, parse_pause_duration_secs, parse_speed_limit_spec, process_uptime,
    run_batch_delete,
};

#[cfg(test)]
use dispatch::{AuthLogDecision, AuthLogThrottle};
#[cfg(test)]
use nzbrush_core::config::redact_urls_in_text;
