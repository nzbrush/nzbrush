//! One-shot rendezvous with a warm, idle primary worker. Speculative BODY
//! commands never enter the ordinary retry, ramp or lower-priority queues.
use super::{DynamicWorkItem, FetchWorkResult, NntpError, ProviderRuntime, StreamControl};
use parking_lot::Mutex;
use std::sync::Arc;
use tokio::sync::{mpsc, oneshot};

#[derive(Default)]
pub(super) struct IdlePrimary(Mutex<Vec<Slot>>);

impl std::fmt::Debug for IdlePrimary {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("IdlePrimary")
            .field(&self.0.lock().len())
            .finish()
    }
}

struct Slot {
    provider: Arc<ProviderRuntime>,
    group: Option<String>,
    replies: mpsc::Sender<FetchWorkResult>,
    tx: oneshot::Sender<Hedge>,
}

pub(super) struct Hedge {
    pub work: DynamicWorkItem,
    pub date: Option<i64>,
    reply: Option<mpsc::OwnedPermit<FetchWorkResult>>,
}

impl Hedge {
    pub fn finish(mut self, result: FetchWorkResult) {
        self.reply.take().unwrap().send(result);
    }
}

// A normal command, shrink or preemption may win select after dispatch.
// Always settle that copy, without blocking the worker on the result channel.
impl Drop for Hedge {
    fn drop(&mut self) {
        if let Some(reply) = self.reply.take() {
            reply.send(FetchWorkResult {
                id: self.work.item.id,
                message_id: std::mem::take(&mut self.work.item.message_id),
                provider_id: String::new(),
                outcome: Err(NntpError::ArticleNotFound),
                decoded: None,
                wire_bytes: 0,
                tried_providers: Vec::new(),
                memory_permit: None,
            });
        }
    }
}

impl StreamControl {
    pub fn idle_connections(&self) -> usize {
        self.idle_primary.0.lock().len()
    }

    pub fn try_dispatch_hedge(&self, work: DynamicWorkItem, date: Option<i64>) -> bool {
        if self.is_stop_sending() {
            return false;
        }
        let mut slots = self.idle_primary.0.lock();
        let Some(index) = slots.iter().position(|slot| {
            let p = &slot.provider;
            !p.has_high_priority_waiters()
                && !p.has_shrink_debt()
                && !work
                    .excluded_servers
                    .iter()
                    .any(|name| p.matches_name(name))
                && (!p.config_snapshot().send_group || slot.group == work.group)
                && p.is_available(date)
        }) else {
            return false;
        };
        let Ok(reply) = slots[index].replies.clone().try_reserve_owned() else {
            return false;
        };
        // Never reserve the last result slot: the original must still be
        // able to settle and interrupt a slow copy, even on a tiny channel.
        if slots[index].replies.capacity() == 0 {
            return false;
        }
        let slot = slots.swap_remove(index);
        // Even if the receiver just closed, Drop settles the reserved result.
        let _ = slot.tx.send(Hedge {
            work,
            date,
            reply: Some(reply),
        });
        true
    }

    pub(super) async fn wait_hedge(
        &self,
        provider: &Arc<ProviderRuntime>,
        group: &Option<String>,
        replies: &mpsc::Sender<FetchWorkResult>,
    ) -> Hedge {
        let (tx, rx) = oneshot::channel();
        self.idle_primary.0.lock().push(Slot {
            provider: Arc::clone(provider),
            group: group.clone(),
            replies: replies.clone(),
            tx,
        });
        struct Registration<'a> {
            idle: &'a IdlePrimary,
            rx: oneshot::Receiver<Hedge>,
        }
        impl Drop for Registration<'_> {
            fn drop(&mut self) {
                let mut slots = self.idle.0.lock();
                self.rx.close();
                slots.retain(|s| !s.tx.is_closed());
            }
        }
        let mut guard = Registration {
            idle: &self.idle_primary,
            rx,
        };
        (&mut guard.rx)
            .await
            .expect("idle worker owns the only receiver")
    }
}
