//! Explicit episode sets and seasonless numbers. A lone number is never sufficient.
use super::{clean_title, ParsedMedia};
use regex::Regex;
use std::sync::LazyLock;

pub(super) fn numbered(input: &str) -> Option<ParsedMedia> {
    if input.len() > 4096 {
        return None;
    }
    static SET: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)^(.+?)[. _-]+(?:S([0-9]{1,2})E|([0-9]{1,2})x)([0-9]{1,3})",
            r"((?:E[0-9]{1,3})+|-E?[0-9]{1,3}|(?:[. _]S[0-9]{1,2}E[0-9]{1,3})+)(?:[. _-]|$)"
        ))
        .unwrap()
    });
    static ABSOLUTE: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)^(.+?)[. _-]+(?:Episode|OVA)[. _-]+([0-9]{1,3})(?:[. _-]|$)").unwrap()
    });
    static SUB_GROUP: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"^\[[^\]]+\]\s+(.+?)\s+-\s+([0-9]{1,3})\s+\[[^\]]+\]").unwrap()
    });
    if let Some(c) = SET.captures(input) {
        let season: u32 = c.get(2).or_else(|| c.get(3))?.as_str().parse().ok()?;
        let first: u32 = c[4].parse().ok()?;
        let mut episodes = vec![first];
        let tail = c[5].to_ascii_lowercase();
        if let Some(end) = tail.strip_prefix('-') {
            let last: u32 = end.trim_start_matches('e').parse().ok()?;
            if last <= first || last - first >= 100 {
                return None;
            }
            episodes.extend(first + 1..=last);
        } else if let Some(list) = tail.strip_prefix('e') {
            for e in list.split('e') {
                episodes.push(e.parse().ok()?);
            }
        } else {
            for item in tail.split(['.', ' ', '_']).skip(1) {
                let (s, e) = item.strip_prefix('s')?.split_once('e')?;
                if s.parse::<u32>().ok()? != season {
                    return None;
                }
                episodes.push(e.parse().ok()?);
            }
        }
        if episodes.len() > 100 || episodes.windows(2).any(|pair| pair[0] >= pair[1]) {
            return None;
        }
        return Some(ParsedMedia::Episodes {
            show: clean_title(&c[1]),
            season: Some(season),
            episodes,
        });
    }
    let caps = SUB_GROUP
        .captures(input)
        .or_else(|| ABSOLUTE.captures(input))?;
    Some(ParsedMedia::Episodes {
        show: clean_title(&caps[1]),
        season: None,
        episodes: vec![caps[2].parse().ok()?],
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::policy::dedup::smart_dedup_key;

    #[test]
    fn ranges_are_not_single_episodes_or_season_packs() {
        for name in [
            "Blue.S01E01E02E03",
            "Blue.S1E1-03",
            "Blue.1x01-E03.720p",
            "Blue.S01E01.S01E02.S01E03.mkv",
        ] {
            assert_eq!(
                smart_dedup_key(name).as_deref(),
                Some("tv:blue:s01e01e02e03"),
                "{name}"
            );
        }
        assert_eq!(
            smart_dedup_key("Blue.S01E01-720p").as_deref(),
            Some("tv:blue:s01e01")
        );
        assert!(numbered("Blue.S01E01-999").is_none());
        assert!(numbered("Blue.S01E01.S02E02").is_none());
        assert!(smart_dedup_key("[Team] Blue - 012 [1080p].mkv").is_none());
        assert!(numbered("Blue.012.1080p.mkv").is_none());
    }
}
