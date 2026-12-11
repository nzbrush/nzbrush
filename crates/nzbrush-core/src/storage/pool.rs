use parking_lot::Mutex;

#[cfg(test)]
pub(super) const ARTICLE_BUF_POOL_MAX_COUNT: usize = 36;
#[cfg(not(test))]
const ARTICLE_BUF_POOL_MAX_COUNT: usize = 36;
#[cfg(test)]
pub(super) const ARTICLE_BUF_MIN_CAP: usize = 64 * 1024;
#[cfg(not(test))]
const ARTICLE_BUF_MIN_CAP: usize = 64 * 1024;
const ARTICLE_BUF_MAX_CAP: usize = 2 * 1024 * 1024;

#[cfg(test)]
pub(super) static ARTICLE_BUF_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());
#[cfg(not(test))]
static ARTICLE_BUF_POOL: Mutex<Vec<Vec<u8>>> = Mutex::new(Vec::new());

/// Acquire a cleared reusable article buffer with capacity at least `min_cap`.
///
/// Buffers sized in `64 KiB ..= 2 MiB` are served from a bounded global pool (up to 36 buffers)
/// to avoid repeated large-allocation page faults across article fetches and yEnc decodes.
pub fn acquire_article_buf(min_cap: usize) -> Vec<u8> {
    if !(ARTICLE_BUF_MIN_CAP..=ARTICLE_BUF_MAX_CAP).contains(&min_cap) {
        return Vec::with_capacity(min_cap);
    }

    let popped = {
        let mut pool = ARTICLE_BUF_POOL.lock();
        let mut best_fit: Option<(usize, usize)> = None;
        let mut largest_within_2x: Option<(usize, usize)> = None;

        // Scan in reverse so equal-capacity ties prefer the most recently released (cache-warm) buffer.
        for (idx, buf) in pool.iter().enumerate().rev() {
            let cap = buf.capacity();
            if cap >= min_cap {
                if best_fit.is_none_or(|(_, best_cap)| cap < best_cap) {
                    best_fit = Some((idx, cap));
                    if cap == min_cap {
                        break;
                    }
                }
            } else if cap.saturating_mul(2) >= min_cap
                && largest_within_2x.is_none_or(|(_, max_cap)| cap > max_cap)
            {
                largest_within_2x = Some((idx, cap));
            }
        }

        best_fit
            .or(largest_within_2x)
            .map(|(idx, _)| pool.swap_remove(idx))
    };

    if let Some(mut buf) = popped {
        buf.clear();
        if buf.capacity() < min_cap {
            buf.reserve_exact(min_cap);
        }
        buf
    } else {
        Vec::with_capacity(min_cap)
    }
}

/// Return a finished article buffer to the bounded global pool if its capacity is within
/// `64 KiB ..= 2 MiB` and the pool has fewer than 36 buffers; otherwise drop it outside the lock.
pub fn release_article_buf(mut buf: Vec<u8>) {
    let cap = buf.capacity();
    if (ARTICLE_BUF_MIN_CAP..=ARTICLE_BUF_MAX_CAP).contains(&cap) {
        buf.clear();
        let mut pool = ARTICLE_BUF_POOL.lock();
        if pool.len() < ARTICLE_BUF_POOL_MAX_COUNT {
            pool.push(buf);
            return;
        }
        drop(pool);
    }
    drop(buf);
}

/// Drain all cached article buffers from the global pool (e.g. when a download phase ends)
/// so memory is returned to the allocator before post-processing or idle periods.
pub fn clear_article_buf_pool() {
    let drained = {
        let mut pool = ARTICLE_BUF_POOL.lock();
        std::mem::take(&mut *pool)
    };
    drop(drained);
}
