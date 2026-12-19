use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

// Resolve DOS local time only if the caller wants archived dates. Header scans for
// discovery, passwords and recovery should never have to load system time zones.
#[derive(Debug, Clone, Copy)]
pub(in crate::archive) enum MemberTime {
    Dos(u32),
    Unix(u32, u32),
    Windows(u64),
}

impl MemberTime {
    pub(super) fn extra(data: &[u8]) -> Option<Self> {
        let mut cursor = 0;
        let flags = super::read_vint(data, &mut cursor).ok()?;
        if flags & 2 == 0 {
            return None;
        }
        let bytes = data.get(cursor..)?;
        if flags & 1 == 0 {
            return Some(Self::Windows(u64::from_le_bytes(
                bytes.get(..8)?.try_into().ok()?,
            )));
        }
        let secs = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
        let nanos = if flags & 16 != 0 {
            let offset = 4 + 4 * (flags & 12).count_ones() as usize;
            u32::from_le_bytes(bytes.get(offset..offset + 4)?.try_into().ok()?) & 0x3fff_ffff
        } else {
            0
        };
        Some(Self::Unix(secs, nanos))
    }

    fn resolve(self) -> Option<SystemTime> {
        match self {
            Self::Unix(sec, ns) if ns < 1_000_000_000 => {
                UNIX_EPOCH.checked_add(Duration::new(sec.into(), ns))
            }
            Self::Windows(ticks) => {
                let sec = i64::try_from(ticks / 10_000_000).ok()? - 11_644_473_600;
                if sec < 0 {
                    return None;
                }
                UNIX_EPOCH.checked_add(Duration::new(
                    sec as u64,
                    ((ticks % 10_000_000) * 100) as u32,
                ))
            }
            Self::Dos(v) => {
                let time = jiff::civil::DateTime::new(
                    1980 + (v >> 25) as i16,
                    ((v >> 21) & 15) as i8,
                    ((v >> 16) & 31) as i8,
                    ((v >> 11) & 31) as i8,
                    ((v >> 5) & 63) as i8,
                    ((v & 31) * 2) as i8,
                    0,
                )
                .ok()?;
                let secs = time
                    .to_zoned_datetime(crate::schedule::local_timezone())
                    .ok()?
                    .timestamp()
                    .as_second();
                UNIX_EPOCH.checked_add(Duration::from_secs(secs.try_into().ok()?))
            }
            _ => None,
        }
    }

    pub(in crate::archive) fn apply(self, target: &Path) {
        let Some(t) = self.resolve() else { return };
        // Best-effort metadata. A filesystem may reject dates outside its own range.
        if let Ok(file) = std::fs::OpenOptions::new().write(true).open(target) {
            let _ = file.set_modified(t);
        }
    }
}

#[test]
fn rar5_high_precision_file_times() {
    let mut record = vec![0x1f];
    for v in [12345u32, 2, 3, 98765, 4, 5] {
        record.extend(v.to_le_bytes());
    }
    assert_eq!(
        MemberTime::extra(&record).unwrap().resolve(),
        Some(UNIX_EPOCH + Duration::new(12345, 98765))
    );
    let mut windows = vec![2];
    windows.extend(116_444_736_010_000_000u64.to_le_bytes());
    assert_eq!(
        MemberTime::extra(&windows).unwrap().resolve(),
        Some(UNIX_EPOCH + Duration::from_secs(1))
    );
    assert!(MemberTime::extra(&windows[..4]).is_none());
}
