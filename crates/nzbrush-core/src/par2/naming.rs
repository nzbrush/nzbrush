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

/// A single ordinal identifies a volume but does not declare any slice count or range.
/// Accept the legacy .par extension only with this explicit marker, never for a plain PAR1 file.
fn ordinal_stem(filename: &str) -> Option<&str> {
    let (stem, ext) = filename.rsplit_once('.')?;
    if !ext.eq_ignore_ascii_case("par2") && !ext.eq_ignore_ascii_case("par") {
        return None;
    }
    let (base, suffix) = stem.rsplit_once('.')?;
    let (marker, ordinal) = suffix.split_once('-')?;
    (!base.is_empty()
        && marker.eq_ignore_ascii_case("vol")
        && is_non_empty_ascii_digits(ordinal)
        && ordinal.parse::<u64>().is_ok())
    .then_some(base)
}

/// Recognize PAR2 index and recovery filenames, including single-number volumes.
pub fn is_par2_filename(filename: &str) -> bool {
    let name = filename.trim();
    name.rsplit_once('.').is_some_and(|(base, ext)| {
        !base.is_empty()
            && (ext.eq_ignore_ascii_case("par2")
                || (ext.eq_ignore_ascii_case("par") && ordinal_stem(name).is_some()))
    })
}

/// Classify filesystem entries without reading their contents.
pub fn has_par2_name(path: &std::path::Path) -> bool {
    path.file_name()
        .is_some_and(|name| is_par2_filename(&name.to_string_lossy()))
}

/// Parse a PAR2 recovery volume filename with an explicit slice count or range.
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

/// Includes ordinal-only volumes whose slice count must be read from verified packets.
pub fn is_par2_recovery_filename(filename: &str) -> bool {
    parse_par2_volume_spec(filename).is_some() || ordinal_stem(filename.trim()).is_some()
}

/// Returns the declared recovery slice count for a valid PAR2 recovery volume filename.
pub fn par2_volume_slice_count(filename: &str) -> Option<usize> {
    parse_par2_volume_spec(filename).map(|spec| spec.slice_count)
}

/// Extract the normalized base stem of PAR2 indexes and all recognized volume forms.
pub fn par2_base_stem(filename: &str) -> Option<String> {
    if let Some(spec) = parse_par2_volume_spec(filename) {
        return Some(spec.base_stem);
    }
    let lower = filename.trim().to_ascii_lowercase();
    if let Some(base) = ordinal_stem(&lower) {
        return Some(base.to_owned());
    }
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
        if let Some((without_par2, _)) = lower_ascii.rsplit_once('.') {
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
