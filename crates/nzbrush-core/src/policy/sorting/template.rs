use super::{metadata::Names, ParsedMedia};
use crate::config::{SortType, SortingRule};
use regex::Regex;
use std::sync::LazyLock;

// A pack may contain short episode filenames with a different release name or
// just an episode marker. Keep the job's show and season for the entire pack.
pub(super) fn media_for_sort(names: &Names<'_>, season_sorting: bool) -> Option<ParsedMedia> {
    let file = names.file.raw;
    let parsed = names.job.parse();
    match parsed {
        Some(
            ParsedMedia::Tv {
                ref show,
                season,
                episode: None,
                ..
            }
            | ParsedMedia::Episodes {
                ref show,
                season: Some(season),
                ..
            },
        ) if season_sorting => {
            static EPISODE: LazyLock<Regex> = LazyLock::new(|| {
                Regex::new(
                    r"(?i)(?:^|[. _-])(?:s[0-9]{1,2}e|[0-9]{1,2}x|ep?)([0-9]{1,3})(?:[. _-]|$)",
                )
                .unwrap()
            });
            let (episode, ep_title) = match names.file.parse() {
                Some(ParsedMedia::Tv {
                    episode: Some(ep),
                    ep_title,
                    ..
                }) => (Some(ep), ep_title),
                Some(ParsedMedia::Episodes { episodes, .. }) => {
                    return Some(ParsedMedia::Episodes {
                        show: show.clone(),
                        season: Some(season),
                        episodes,
                    })
                }
                _ => (
                    EPISODE.captures(file).and_then(|c| c[1].parse().ok()),
                    String::new(),
                ),
            };
            if episode.is_none() {
                return parsed;
            }
            Some(ParsedMedia::Tv {
                show: show.clone(),
                season,
                episode,
                ep_title,
            })
        }
        None => names.file.parse(),
        _ => parsed,
    }
}

pub(super) fn render(
    rule: &SortingRule,
    parsed: Option<&ParsedMedia>,
    names: &Names<'_>,
    stem: &str,
    ext: &str,
    rename: bool,
) -> Option<String> {
    if !matches!(
        (rule.sort_type, parsed),
        (SortType::Generic, _)
            | (
                SortType::Tv,
                Some(ParsedMedia::Tv { .. } | ParsedMedia::Episodes { .. })
            )
            | (SortType::Date, Some(ParsedMedia::Date { .. }))
            | (SortType::Movie, Some(ParsedMedia::Movie { .. }))
    ) {
        return None;
    }
    let job = names.job.raw;
    let mut title = job;
    let date_title;
    let mut ep_title = "";
    let mut year = "";
    let mut month = "";
    let mut day = "";
    let mut season = None;
    let mut episode = None;
    let mut extra = &[][..];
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
        Some(ParsedMedia::Episodes {
            show,
            season: s,
            episodes,
        }) => {
            title = show;
            season = *s;
            episode = episodes.first().copied();
            extra = episodes.get(1..).unwrap_or_default();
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
        Regex::new(r"%G[._]?I<[a-zA-Z0-9_]+>|\.?%ext|%(?:[._]?title|s[._]?[nN]|e[._]?n|0?decade|fn|dn|0?[semd]|[yrt])")
            .unwrap()
    });
    let original = if ext.is_empty() {
        stem.to_string()
    } else {
        format!("{stem}.{ext}")
    };
    let template = rule.template.as_str();
    // No season can be inferred from an absolute episode number.
    if season.is_none()
        && episode.is_some()
        && KEY
            .find_iter(template)
            .any(|m| matches!(m.as_str(), "%s" | "%0s"))
    {
        return None;
    }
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
                k if k.starts_with("%G") => names.expand(k, parsed),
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
                "%e" | "%0e" => {
                    let width = if key == "%0e" { 2 } else { 0 };
                    std::iter::once(episode.unwrap_or_default())
                        .chain(extra.iter().copied())
                        .map(|n| format!("{n:0width$}"))
                        .collect::<Vec<_>>()
                        .join("E")
                }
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
        // An absent optional field must not rename a payload to just ".mkv".
        if !directory_only
            && component.contains("%G")
            && rendered
                .trim()
                .trim_end_matches(&format!(".{ext}"))
                .trim_matches([' ', '.', '-', '_'])
                .is_empty()
            && component.ends_with("%ext")
        {
            parts.push(original.clone());
            continue;
        }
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
    fn hunch_enriches_templates_without_reclassifying_dates_or_plain_numbers() {
        assert_eq!(plan(SortType::Movie,
            "%G.I<title>/%G_I<title>-%GI<screen_size>-%GI<source>-%GI<video_codec>-%GI<release_group>.%ext",
            "The.Matrix.1999.1080p.BluRay.x264-GROUP", "item.mkv", 100),
            "The.Matrix/The_Matrix-1080p-Blu-ray-H.264-GROUP.mkv");
        assert_eq!(
            plan(
                SortType::Date,
                "%sn/%GI<episode>/%y-%0m-%0d.%ext",
                "Show.2024.05.06.Special",
                "item.mkv",
                100
            ),
            "Show/2024-05-06.mkv"
        );
        assert_eq!(
            plan(
                SortType::Generic,
                "%GI<unknown>.%ext",
                "Test",
                "original.mkv",
                100
            ),
            "original.mkv"
        );
        assert!(crate::sorting::parse_media_name("Example.103.1080p.mkv").is_none());
    }

    #[test]
    fn hunch_recovers_separated_episode_and_bracketed_movie_year() {
        for name in ["Show.Season.2.Episode.3.Pilot", "Show.S02.E03.Pilot"] {
            assert_eq!(
                plan(SortType::Tv, "%sn/S%0sE%0e-%en.%ext", name, "clip.mkv", 100),
                "Show/S02E03-Pilot.mkv"
            );
        }
        assert_eq!(
            plan(
                SortType::Movie,
                "%title (%y).%ext",
                "Example [2021] 1080p BluRay",
                "clip.mkv",
                100
            ),
            "Example (2021).mkv"
        );
        assert_eq!(
            plan(
                SortType::Tv,
                "%sn/%GI<episode>-%GI<video_codec>.%ext",
                "Show.S02.Complete",
                "Show.S02E04.x264.mkv",
                100
            ),
            "Show/4-H.264.mkv"
        );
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
    fn disabled_season_sorting_keeps_pack_filenames_but_sorts_single_episodes() {
        let mut cfg = Config::with_base_dir(Path::new("."));
        cfg.enable_season_sorting = false;
        cfg.deobfuscate_final_filenames = false;
        cfg.sorting.push(SortingRule {
            name: "series".into(),
            enabled: true,
            categories: vec![],
            sort_type: SortType::Tv,
            template: "%sn/S%0sE%0e.%ext".into(),
            min_size_bytes: 0,
            multipart_label: String::new(),
        });
        for (job, expected) in [
            ("River.City.S03.1080p", "E04.mkv"),
            ("River.City.S03E05.1080p", "S03E05.mkv"),
        ] {
            let out = plan_file_sort(job, "tv", Path::new("E04.mkv"), 100, &cfg);
            assert_eq!(
                out.relative_output_path,
                Path::new("River City").join(expected)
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
    fn multiple_and_absolute_episode_names_keep_their_numbers() {
        assert_eq!(
            plan(
                SortType::Tv,
                "%sn/S%0sE%0e.%ext",
                "Blue.S01E01-E03",
                "clip.mkv",
                100
            ),
            "Blue/S01E01E02E03.mkv"
        );
        assert_eq!(
            plan(
                SortType::Tv,
                "%sn/%0e.%ext",
                "[Team] 青い森 - 04 [720p]",
                "clip.mkv",
                100
            ),
            "青い森/04.mkv"
        );
        let names = Names::new("Blue.OVA.01", "clip.mkv");
        let rule = SortingRule {
            name: "absolute".into(),
            enabled: true,
            categories: vec![],
            sort_type: SortType::Tv,
            template: "%sn/S%0sE%0e.%ext".into(),
            min_size_bytes: 0,
            multipart_label: String::new(),
        };
        assert!(render(
            &rule,
            names.job.parse().as_ref(),
            &names,
            "clip",
            "mkv",
            true
        )
        .is_none());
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
