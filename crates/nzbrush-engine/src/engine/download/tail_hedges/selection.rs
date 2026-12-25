//! Tie-break only after both attempts failed and neither stopped the pool.
//! A deferral must survive in either order. Prefer the first deferral, then
//! the original request's error over the speculative copy's error.
pub fn keep_first(first_deferred: bool, second_deferred: bool, second_is_copy: bool) -> bool {
    first_deferred || (second_is_copy && !second_deferred)
}
