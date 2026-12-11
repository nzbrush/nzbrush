use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Half-open byte range `[start, end)` representing verified data written or cached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ByteRange {
    pub start: u64,
    pub end: u64,
}

/// Set of merged non-overlapping half-open byte intervals `[start, end)`.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct RangeSet {
    /// Sorted, disjoint, non-adjacent intervals: start -> end.
    intervals: BTreeMap<u64, u64>,
}

impl RangeSet {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert `[start, end)`, merging any overlapping or adjacent intervals in `O(log N + k)` time
    /// without full-tree walks or heap allocations.
    /// Returns the number of *newly* covered bytes (`0` if completely duplicate).
    pub fn insert(&mut self, start: u64, end: u64) -> u64 {
        use std::ops::Bound::{Excluded, Included};
        if end <= start {
            return 0;
        }

        let prev = self
            .intervals
            .range(..=start)
            .next_back()
            .map(|(&s, &e)| (s, e));
        if let Some((s_prev, e_prev)) = prev {
            if e_prev >= end {
                return 0;
            }
            if e_prev >= start {
                let mut new_end = end;
                let mut removed_bytes = e_prev - s_prev;
                let mut stack_keys = [0u64; 16];
                let mut stack_len = 0usize;
                let mut overflow_keys: Vec<u64> = Vec::new();

                for (&s, &e) in self.intervals.range((Excluded(start), Included(end))) {
                    removed_bytes += e - s;
                    if e > new_end {
                        new_end = e;
                    }
                    if stack_len < stack_keys.len() {
                        stack_keys[stack_len] = s;
                        stack_len += 1;
                    } else {
                        overflow_keys.push(s);
                    }
                }
                for &k in &stack_keys[..stack_len] {
                    self.intervals.remove(&k);
                }
                for k in overflow_keys {
                    self.intervals.remove(&k);
                }
                if let Some(slot) = self.intervals.get_mut(&s_prev) {
                    *slot = new_end;
                }
                return (new_end - s_prev) - removed_bytes;
            }
        }

        let mut new_end = end;
        let mut removed_bytes = 0u64;
        let mut stack_keys = [0u64; 16];
        let mut stack_len = 0usize;
        let mut overflow_keys: Vec<u64> = Vec::new();

        for (&s, &e) in self.intervals.range(start..=end) {
            removed_bytes += e - s;
            if e > new_end {
                new_end = e;
            }
            if stack_len < stack_keys.len() {
                stack_keys[stack_len] = s;
                stack_len += 1;
            } else {
                overflow_keys.push(s);
            }
        }
        for &k in &stack_keys[..stack_len] {
            self.intervals.remove(&k);
        }
        for k in overflow_keys {
            self.intervals.remove(&k);
        }
        self.intervals.insert(start, new_end);
        (new_end - start) - removed_bytes
    }

    pub fn remove_range(&mut self, start: u64, end: u64) {
        use std::ops::Bound::Excluded;
        if end <= start {
            return;
        }
        let mut overlapping: Vec<(u64, u64)> = Vec::new();
        if let Some((&s, &e)) = self.intervals.range(..=start).next_back() {
            if e > start {
                overlapping.push((s, e));
            }
        }
        for (&s, &e) in self.intervals.range((Excluded(start), Excluded(end))) {
            overlapping.push((s, e));
        }

        for (s, e) in overlapping {
            self.intervals.remove(&s);
            if s < start {
                self.intervals.insert(s, start);
            }
            if e > end {
                self.intervals.insert(end, e);
            }
        }
    }

    pub fn contains_range(&self, start: u64, end: u64) -> bool {
        if end <= start {
            return true;
        }
        self.intervals
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &e)| e >= end)
    }

    pub fn overlaps(&self, start: u64, end: u64) -> bool {
        if end <= start {
            return false;
        }
        if self
            .intervals
            .range(..=start)
            .next_back()
            .is_some_and(|(_, &e)| e > start)
        {
            return true;
        }
        self.intervals.range(start..end).next().is_some()
    }

    pub fn max_end(&self) -> u64 {
        self.intervals.values().next_back().copied().unwrap_or(0)
    }

    pub fn covered_bytes(&self) -> u64 {
        self.intervals.iter().map(|(&s, &e)| e - s).sum()
    }

    pub fn is_complete(&self, total_size: u64) -> bool {
        if total_size == 0 {
            return true;
        }
        self.intervals.len() == 1
            && self
                .intervals
                .get(&0)
                .map(|&e| e >= total_size)
                .unwrap_or(false)
    }

    /// Returns contiguous prefix length starting at byte 0.
    pub fn contiguous_prefix(&self) -> u64 {
        self.intervals.get(&0).copied().unwrap_or(0)
    }

    /// If `pos` lies inside or at the start of a covered interval `[s, e)`, returns `e`;
    /// otherwise returns `pos`.
    pub fn advance_over_covered(&self, pos: u64) -> u64 {
        if let Some((&s, &e)) = self.intervals.range(..=pos).next_back() {
            if s <= pos && e > pos {
                return e;
            }
        }
        pos
    }

    pub fn missing_ranges(&self, total_size: u64) -> Vec<ByteRange> {
        let mut missing = Vec::new();
        let mut cursor = 0u64;
        for (&s, &e) in &self.intervals {
            if s >= total_size {
                break;
            }
            if s > cursor {
                missing.push(ByteRange {
                    start: cursor,
                    end: s.min(total_size),
                });
            }
            cursor = cursor.max(e);
        }
        if cursor < total_size {
            missing.push(ByteRange {
                start: cursor,
                end: total_size,
            });
        }
        missing
    }

    pub fn intervals(&self) -> Vec<ByteRange> {
        self.intervals
            .iter()
            .map(|(&start, &end)| ByteRange { start, end })
            .collect()
    }
}
