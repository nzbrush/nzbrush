/// Parsed specification of a PAR2 recovery volume filename.
///
/// Supports both standard count syntax (`<base>.vol<start>+<count>.par2`) and
/// half-open range syntax (`<base>.vol<start>-<end>.par2`, where `end` is exclusive
/// so `vol31-63` represents `63 - 31 = 32` recovery slices with exponents `31..62`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Par2VolumeSpec {
    pub base_stem: String,
    pub start_slice: usize,
    pub slice_count: usize,
}

#[inline]
fn is_non_empty_ascii_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// Returns `true` if `filename` ends with `.par2` (ASCII case-insensitive) with a non-empty stem.
pub fn is_par2_filename(filename: &str) -> bool {
    let lower = filename.trim().to_ascii_lowercase();
    lower
        .strip_suffix(".par2")
        .is_some_and(|stem| !stem.is_empty())
}

/// Strictly parse a PAR2 recovery volume filename.
///
/// Accepted forms (case-insensitive `.par2` and `.vol`, leading zeros permitted):
/// - `<base>.vol<start>+<count>.par2` where `count > 0`
/// - `<base>.vol<start>-<end>.par2` where `end > start` (`slice_count = end - start`)
///
/// Rejects ordinary index `.par2` files, empty base stems (e.g. `.vol0+1.par2`),
/// non-ASCII-digit tokens, zero-length or inverted ranges (`+0`, `10-10`, `10-5`),
/// mixed/multiple operators, and integer overflow.
pub fn parse_par2_volume_spec(filename: &str) -> Option<Par2VolumeSpec> {
    let lower = filename.trim().to_ascii_lowercase();
    let without_ext = lower.strip_suffix(".par2")?;
    let (base_stem, vol_part) = without_ext.rsplit_once(".vol")?;
    if base_stem.is_empty() || vol_part.is_empty() {
        return None;
    }
    if let Some((start_str, count_str)) = vol_part.split_once('+') {
        if !is_non_empty_ascii_digits(start_str) || !is_non_empty_ascii_digits(count_str) {
            return None;
        }
        let start_slice = start_str.parse::<usize>().ok()?;
        let slice_count = count_str.parse::<usize>().ok()?;
        if slice_count == 0 || start_slice.checked_add(slice_count).is_none() {
            return None;
        }
        return Some(Par2VolumeSpec {
            base_stem: base_stem.to_string(),
            start_slice,
            slice_count,
        });
    }
    if let Some((start_str, end_str)) = vol_part.split_once('-') {
        if !is_non_empty_ascii_digits(start_str) || !is_non_empty_ascii_digits(end_str) {
            return None;
        }
        let start_slice = start_str.parse::<usize>().ok()?;
        let end_slice = end_str.parse::<usize>().ok()?;
        let slice_count = end_slice.checked_sub(start_slice)?;
        if slice_count == 0 {
            return None;
        }
        return Some(Par2VolumeSpec {
            base_stem: base_stem.to_string(),
            start_slice,
            slice_count,
        });
    }
    None
}

/// Returns `true` if `filename` is a valid PAR2 recovery volume (`vol<start>+<count>` or `vol<start>-<end>`).
pub fn is_par2_recovery_filename(filename: &str) -> bool {
    parse_par2_volume_spec(filename).is_some()
}

/// Returns the declared recovery slice count for a valid PAR2 recovery volume filename.
pub fn par2_volume_slice_count(filename: &str) -> Option<usize> {
    parse_par2_volume_spec(filename).map(|spec| spec.slice_count)
}

/// Extract the normalized base stem of any `.par2` filename, stripping `.par2` and any
/// valid recovery `.vol<start>+<count>` or `.vol<start>-<end>` suffix.
pub fn par2_base_stem(filename: &str) -> Option<String> {
    if let Some(spec) = parse_par2_volume_spec(filename) {
        return Some(spec.base_stem);
    }
    let lower = filename.trim().to_ascii_lowercase();
    let without_ext = lower.strip_suffix(".par2")?;
    (!without_ext.is_empty()).then(|| without_ext.to_string())
}

/// Split a filename leaf (no directory separators) into `(stem, suffix)` so a numeric
/// deduplication suffix `.{n}` can be inserted before the extension—or before `.vol...par2`
/// for PAR2 recovery volumes so PAR2 volume parsing (`is_par2_recovery_filename`,
/// `par2_volume_slice_count`, `par2_base_stem`) remains intact.
pub(crate) fn split_dedup_stem_and_suffix(leaf: &str) -> (&str, &str) {
    if is_par2_recovery_filename(leaf) {
        let trimmed_end = leaf.trim_end();
        let lower_ascii = trimmed_end.to_ascii_lowercase();
        if let Some(without_par2) = lower_ascii.strip_suffix(".par2") {
            if let Some(vol_pos) = without_par2.rfind(".vol") {
                if vol_pos > 0 {
                    return (&leaf[..vol_pos], &leaf[vol_pos..]);
                }
            }
        }
    }
    if let Some(dot_pos) = leaf.rfind('.') {
        if dot_pos > 0 && dot_pos + 1 < leaf.len() {
            return (&leaf[..dot_pos], &leaf[dot_pos..]);
        }
    }
    (leaf, "")
}
