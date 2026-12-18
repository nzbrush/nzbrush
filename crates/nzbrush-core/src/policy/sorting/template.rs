use super::{parse_media_name, ParsedMedia};
use crate::config::{SortType, SortingRule};
use regex::Regex;
use std::sync::LazyLock;

// A pack may contain short episode filenames with a different release name or
// just an episode marker. Keep the job's show and season for the entire pack.
pub(super) fn media_for_sort(job: &str, file: &str) -> Option<ParsedMedia> {
    static MULTI: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(concat!(
            r"(?i)^(.+?)[. _-]+(?:s([0-9]{1,2})e|([0-9]{1,2})x)",
            r"[0-9]{1,3}(?:-e?|e)[0-9]{1,3}(?:e|[. _-]|$)"
        ))
        .unwrap()
    });
    let parsed = if let Some(c) = MULTI.captures(job) {
        Some(ParsedMedia::Tv {
            show: super::clean_title(&c[1]),
            season: c.get(2).or_else(|| c.get(3))?.as_str().parse().ok()?,
            episode: None,
            ep_title: String::new(),
        })
    } else {
        parse_media_name(job)
    };
    match parsed {
        Some(ParsedMedia::Tv {
            show,
            season,
            episode: None,
            ..
        }) => {
            static EPISODE: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(
                    r"(?i)(?:^|[. _-])(?:s[0-9]{1,2}e|[0-9]{1,2}x|ep?)([0-9]{1,3})(?:[. _-]|$)",
                )
                .unwrap()
            });
            let (episode, ep_title) = match parse_media_name(file) {
                Some(ParsedMedia::Tv {
                    episode: Some(ep),
                    ep_title,
                    ..
                }) => (Some(ep), ep_title),
                _ => (
                    EPISODE.captures(file).and_then(|c| c[1].parse().ok()),
                    String::new(),
                ),
            };
            Some(ParsedMedia::Tv {
                show,
                season,
                episode,
                ep_title,
            })
        }
        None => parse_media_name(file),
        _ => parsed,
    }
}

pub(super) fn render(
    rule: &SortingRule,
    parsed: Option<&ParsedMedia>,
    job: &str,
    stem: &str,
    ext: &str,
    rename: bool,
) -> Option<String> {
    if !matches!(
        (rule.sort_type, parsed),
        (SortType::Generic, _)
            | (SortType::Tv, Some(ParsedMedia::Tv { .. }))
            | (SortType::Date, Some(ParsedMedia::Date { .. }))
            | (SortType::Movie, Some(ParsedMedia::Movie { .. }))
    ) {
        return None;
    }
    let mut title = job;
    let date_title;
    let mut ep_title = "";
    let mut year = "";
    let mut month = "";
    let mut day = "";
    let mut season = None;
    let mut episode = None;
    match parsed {
        Some(ParsedMedia::Tv {
            show,
            season: s,
            episode: e,
            ep_title: ep,
        }) => {
            title = show;
            season = Some(*s);
            episode = *e;
            ep_title = ep;
        }
        Some(ParsedMedia::Date {
            show,
            year: y,
            month: m,
            day: d,
        }) => {
            title = show;
            year = y;
            month = m;
            day = d;
            static DATE_END: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(r"(?:19|20)[0-9]{2}[. _-][0-9]{2}[. _-][0-9]{2}[. _-]+").unwrap()
            });
            if let Some(m) = DATE_END.find(job) {
                let suffix = &job[m.end()..];
                date_title = super::clean_title(suffix);
                ep_title = &date_title;
            }
        }
        Some(ParsedMedia::Movie { title: t, year: y }) => {
            title = t;
            year = y;
        }
        None => {}
    }
    static RESOLUTION: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"(?i)(?:^|[. _-])((?:480|576|720|1080|1440|2160|4320)[pi])(?:[. _-]|$)")
            .unwrap()
    });
    static KEY: LazyLock<Regex> = LazyLock::new(|| {
        Regex::new(r"\.?%ext|%(?:[._]?title|s[._]?[nN]|e[._]?n|0?decade|fn|dn|0?[semd]|[yrt])")
            .unwrap()
    });
    let original = if ext.is_empty() {
        stem.to_string()
    } else {
        format!("{stem}.{ext}")
    };
    let template = rule.template.as_str();
    let last = template.rsplit('/').next()?.trim_end_matches('}');
    let filename = last.ends_with("%ext") || last.ends_with("%fn");
    // Do not invent SxxE00 for a pack whose files carry no episode marker.
    let rename = rename
        && !(season.is_some()
            && episode.is_none()
            && KEY
                .find_iter(last)
                .any(|m| matches!(m.as_str(), "%0e" | "%e")));
    let directory_only = !filename || !rename;
    let template = if filename && !rename {
        template.rsplit_once('/').map_or("", |(dir, _)| dir)
    } else {
        template
    };
    let mut parts = Vec::new();
    for component in template.split('/').filter(|s| !s.is_empty()) {
        let lower = component
            .strip_prefix('{')
            .and_then(|s| s.strip_suffix('}'));
        let component = lower.unwrap_or(component);
        // Interpolate exactly once. A '%' or brace in the supplied title is data.
        let rendered = KEY.replace_all(component, |caps: &regex::Captures<'_>| {
            let key = &caps[0];
            match key {
                "%ext" | ".%ext" if ext.is_empty() => String::new(),
                "%ext" | ".%ext" => format!(".{ext}"),
                "%fn"
                    if component.ends_with("%fn")
                        && caps.get(0).unwrap().end() == component.len() =>
                {
                    original.clone()
                }
                "%fn" => stem.to_string(),
                "%dn" => job.to_string(),
                "%sn" | "%sN" | "%title" | "%t" => title.to_string(),
                "%s.n" | "%s.N" | "%.title" => title.replace(' ', "."),
                "%s_n" | "%s_N" | "%_title" => title.replace(' ', "_"),
                "%en" => ep_title.to_string(),
                "%e.n" => ep_title.replace(' ', "."),
                "%e_n" => ep_title.replace(' ', "_"),
                "%s" => season.unwrap_or_default().to_string(),
                "%0s" => format!("{:02}", season.unwrap_or_default()),
                "%e" => episode.unwrap_or_default().to_string(),
                "%0e" => format!("{:02}", episode.unwrap_or_default()),
                "%r" => RESOLUTION
                    .captures(job)
                    .or_else(|| RESOLUTION.captures(stem))
                    .map(|c| c[1].to_ascii_lowercase())
                    .unwrap_or_default(),
                "%y" => year.to_string(),
                "%decade" | "%0decade" => year
                    .parse::<u32>()
                    .ok()
                    .map(|y| {
                        let decade = y / 10 * 10;
                        if key == "%decade" {
                            format!("{:02}", decade % 100)
                        } else {
                            decade.to_string()
                        }
                    })
                    .unwrap_or_default(),
                "%0m" => month.to_string(),
                "%0d" => day.to_string(),
                "%m" => month.trim_start_matches('0').to_string(),
                "%d" => day.trim_start_matches('0').to_string(),
                _ => key.to_string(),
            }
        });
        parts.push(if lower.is_some() {
            rendered.to_lowercase()
        } else {
            rendered.into_owned()
        });
    }
    if directory_only {
        parts.push(original);
    }
    Some(parts.join("/"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{config::Config, sorting::plan_file_sort};
    use std::path::Path;

    fn plan(kind: SortType, template: &str, job: &str, file: &str, size: u64) -> String {
        let mut cfg = Config::with_base_dir(Path::new("."));
        cfg.deobfuscate_final_filenames = false;
        let rule = SortingRule {
            name: "target".into(),
            enabled: true,
            categories: vec!["movie".into(), " TV ".into()],
            sort_type: kind,
            template: template.into(),
            min_size_bytes: 100,
            multipart_label: String::new(),
        };
        cfg.sorting.push(SortingRule {
            name: "excluded".into(),
            categories: vec!["games".into()],
            ..rule.clone()
        });
        cfg.sorting.push(rule);
        let result = plan_file_sort(job, "tv", Path::new(file), size, &cfg);
        assert_eq!(result.matched_rule.as_deref(), Some("target"));
        result
            .relative_output_path
            .to_string_lossy()
            .replace('\\', "/")
    }

    #[test]
    fn dotted_and_legacy_extensions_are_equivalent() {
        for key in [".%ext", "%ext"] {
            assert_eq!(
                plan(
                    SortType::Tv,
                    &format!("%sn/Season %s/%sx%0e - %en{key}"),
                    "River.City.1x03.Red.Sky",
                    "item.mkv",
                    100
                ),
                "River City/Season 1/1x03 - Red Sky.mkv"
            );
        }
    }

    #[test]
    fn season_pack_keeps_job_name_and_reads_individual_episode_numbers() {
        for job in [
            "River.City.S03.1080p",
            "River.City.S03E02-04.1080p",
            "River.City.3x02-04.1080p",
        ] {
            for file in ["RC.S03E04.mkv", "E04.mp4"] {
                let ext = file.rsplit_once('.').unwrap().1;
                assert_eq!(
                    plan(SortType::Tv, "{%s.n}/S%0sE%0e.%r.%ext", job, file, 100),
                    format!("river.city/S03E04.1080p.{ext}")
                );
            }
        }
    }

    #[test]
    fn directory_only_and_small_or_sample_files_preserve_the_filename() {
        let job = "River.City.S02E03";
        assert_eq!(
            plan(SortType::Tv, "%sn/Season %s", job, "item.mkv", 100),
            "River City/Season 2/item.mkv"
        );
        for (file, size) in [("sample.mkv", 150), ("item.srt", 30)] {
            assert_eq!(
                plan(SortType::Tv, "%sn/%dn.%ext", job, file, size),
                format!("River City/{file}")
            );
        }
    }

    #[test]
    fn unknown_episode_preserves_name_and_disc_layout_is_untouched() {
        assert_eq!(
            plan(
                SortType::Tv,
                "%sn/S%0sE%0e.%ext",
                "River.City.S03",
                "PartA.mkv",
                100
            ),
            "River City/PartA.mkv"
        );
        let mut cfg = Config::with_base_dir(Path::new("."));
        cfg.sorting.push(SortingRule {
            name: "disc".into(),
            enabled: true,
            categories: vec!["*".into()],
            sort_type: SortType::Movie,
            template: "%title/%title.%ext".into(),
            min_size_bytes: 100,
            multipart_label: String::new(),
        });
        let rel = Path::new("BDMV/STREAM/00001.m2ts");
        let root = Path::new("disc");
        let result = crate::sorting::plan_file_sort_in_root(
            "River.City.2008",
            "movies",
            Some(root),
            &root.join(rel),
            1024,
            true,
            Some(false),
            &cfg,
        );
        assert_eq!(result.relative_output_path, rel);
    }

    #[test]
    fn movie_date_and_generic_patterns_expand_once() {
        assert_eq!(
            plan(
                SortType::Movie,
                "%0decade/%decade/%_title (%y).%ext",
                "River.City.2008",
                "item.mkv",
                100
            ),
            "2000/00/River_City (2008).mkv"
        );
        assert_eq!(
            plan(
                SortType::Date,
                "%title/%y-%m-%d %e_n.%ext",
                "River.City.2021.01.07.Red.Sky",
                "item.mkv",
                100
            ),
            "River City/2021-1-7 Red_Sky.mkv"
        );
        assert_eq!(
            plan(SortType::Generic, "%dn/%fn", "A%ext", "Thing.mp4", 100),
            "A%ext/Thing.mp4"
        );
    }
}
