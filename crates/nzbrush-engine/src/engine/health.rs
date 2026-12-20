use super::*;

/// Job-wide indicators only. Recovery bytes include PAR2 overhead and cannot
/// be pooled across independent sets. Never use this estimate to fail a job.
#[derive(Debug, Clone, Copy, serde::Serialize)]
pub struct DownloadHealth {
    pub data_articles: u64,
    pub missing_articles: u64,
    pub health_percent: f64,
    pub estimated_critical_percent: Option<f64>,
}

pub(super) struct HealthTracker<'a> {
    engine: &'a NzbEngine,
    id: String,
    previous: usize,
}

impl NzbEngine {
    pub fn download_health(&self, id: &str) -> Option<DownloadHealth> {
        self.download_health.lock().get(id).copied()
    }
}

impl DownloadHealth {
    fn new(total: u64, bytes: u64, recovery: Option<u64>) -> Self {
        Self {
            data_articles: total,
            missing_articles: 0,
            health_percent: 100.,
            estimated_critical_percent: recovery
                .filter(|_| bytes > 0)
                .map(|r| 100. * bytes.saturating_sub(r) as f64 / bytes as f64),
        }
    }
    fn observe(&mut self, missing: usize) {
        self.missing_articles = (missing as u64).min(self.data_articles);
        self.health_percent = 100.
            * self.data_articles.saturating_sub(self.missing_articles) as f64
            / self.data_articles.max(1) as f64;
    }
}

impl<'a> HealthTracker<'a> {
    pub(super) fn start(
        engine: &'a NzbEngine,
        id: &str,
        files: &[JobFileRecord],
        counts: &HashMap<usize, (String, u64)>,
        ignored: &HashSet<usize>,
        can_repair: bool,
    ) -> Self {
        let (mut total, mut data, mut recovery) = (0u64, 0u64, 0u64);
        let mut known = true;
        for f in files
            .iter()
            .filter(|f| !f.deleted && !ignored.contains(&f.file_index))
        {
            if f.is_par2_recovery {
                known &= f.declared_bytes != 0;
                recovery = recovery.saturating_add(f.declared_bytes);
            } else if !f.is_par2 {
                known &= f.declared_bytes != 0;
                data = data.saturating_add(f.declared_bytes);
                if let Some((_, count)) = counts.get(&f.file_index) {
                    total = total.saturating_add(*count);
                }
            }
        }
        if total > 0 {
            let estimate = if can_repair {
                (known && recovery > 0).then_some(recovery)
            } else {
                Some(0)
            };
            engine
                .download_health
                .lock()
                .insert(id.to_owned(), DownloadHealth::new(total, data, estimate));
        }
        Self {
            engine,
            id: id.to_owned(),
            previous: 0,
        }
    }

    pub(super) fn observe(&mut self, missing: usize) {
        if self.previous != missing {
            self.previous = missing;
            if let Some(h) = self.engine.download_health.lock().get_mut(&self.id) {
                h.observe(missing);
            }
        }
    }
}

impl Drop for HealthTracker<'_> {
    fn drop(&mut self) {
        self.engine.download_health.lock().remove(&self.id);
    }
}

#[test]
fn estimates_are_bounded_and_missing_articles_can_be_reclassified() {
    let mut h = DownloadHealth::new(100, 1000, Some(70));
    assert_eq!(h.estimated_critical_percent, Some(93.));
    h.observe(12);
    assert_eq!(h.health_percent, 88.);
    h.observe(0);
    assert_eq!(h.health_percent, 100.);
    assert!(DownloadHealth::new(5, 0, Some(0))
        .estimated_critical_percent
        .is_none());
    assert!(DownloadHealth::new(1, 100, None)
        .estimated_critical_percent
        .is_none());
}
