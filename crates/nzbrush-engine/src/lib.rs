pub mod engine;
pub mod fault;
pub(crate) mod fetch_source;
pub mod http_client;
pub mod http_redirect;
pub mod indexer;
pub mod notify;
pub mod origin_rate_limit;
pub mod postproc;
pub mod rss;
pub mod scripts;
use postproc::unpack_io;
pub mod watch;

/// A configured free-space floor is checked off the runtime threads. Missing
/// directories are measured on their nearest existing parent filesystem.
pub(crate) async fn space_warning(
    path: &std::path::Path,
    floor: u64,
    label: &'static str,
) -> Option<String> {
    if floor == 0 {
        return None;
    }
    let path = path.to_owned();
    match tokio::task::spawn_blocking(move || nzbrush_core::storage::disk_space::disk_space(&path))
        .await
    {
        Ok(Some(s)) if s.available >= floor => None,
        Ok(Some(s)) => Some(format!(
            "{label}: {} bytes available, minimum {floor}",
            s.available
        )),
        _ => Some(format!("{label}: unable to check available disk space")),
    }
}
