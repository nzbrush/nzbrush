//! Share one compiled rule set, but keep filenames and results local to a sort plan.
use super::{parse_standard_name, sanitize_path_separators, ParsedMedia};
use hunch::{HunchResult, MediaType, Pipeline, Property};
use regex::Regex;
use std::{cell::OnceCell, sync::LazyLock};

pub(super) struct Name<'a> {
    pub raw: &'a str,
    result: OnceCell<HunchResult>,
}

impl<'a> Name<'a> {
    pub fn new(raw: &'a str) -> Self {
        Self {
            raw,
            result: OnceCell::new(),
        }
    }

    fn metadata(&self) -> Option<&HunchResult> {
        static PIPELINE: LazyLock<Pipeline> = LazyLock::new(Pipeline::new);
        // Preview accepts arbitrary text. Never pass paths or whole NZBs to the parser.
        if self.raw.is_empty() || self.raw.len() > 4096 || self.raw.contains(['/', '\\', '\0']) {
            return None;
        }
        Some(self.result.get_or_init(|| PIPELINE.run(self.raw)))
    }

    pub fn parse(&self) -> Option<ParsedMedia> {
        static EP: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(concat!(
                r"(?i)(?:^|[. _-])s(?:eason)?[. _-]*[0-9]{1,2}",
                r"[. _-]*e(?:p(?:isode)?)?[. _-]*[0-9]{1,3}(?:[. _-]|$)"
            ))
            .unwrap()
        });
        static YEAR: LazyLock<Regex> = LazyLock::new(|| {
            Regex::new(r"(?:\[(?:19|20)[0-9]{2}\]|\((?:19|20)[0-9]{2}\))").unwrap()
        });
        let standard = parse_standard_name(self.raw);
        // A year or a number alone must not turn an arbitrary job into a movie or episode.
        let pack = matches!(standard, Some(ParsedMedia::Tv { episode: None, .. }));
        if standard.is_some() && !pack {
            return standard;
        }
        let episode = EP.is_match(self.raw);
        if !episode && (pack || !YEAR.is_match(self.raw)) {
            return standard;
        }
        let Some(r) = self.metadata() else {
            return standard;
        };
        let Some(title) = r.title().filter(|t| !t.trim().is_empty()) else {
            return standard;
        };
        if episode
            && r.media_type() == Some(MediaType::Episode)
            && r.all(Property::Episode).len() == 1
            && r.all(Property::Season).len() == 1
        {
            if let (Some(s), Some(e)) = (r.season(), r.episode()) {
                return Some(ParsedMedia::Tv {
                    show: match standard {
                        Some(ParsedMedia::Tv { show, .. }) => show,
                        _ => title.to_string(),
                    },
                    season: s.try_into().ok()?,
                    episode: Some(e.try_into().ok()?),
                    ep_title: r.episode_title().unwrap_or_default().to_string(),
                });
            }
        } else if !episode && r.media_type() == Some(MediaType::Movie) {
            return Some(ParsedMedia::Movie {
                title: title.to_string(),
                year: r.year()?.to_string(),
            });
        }
        standard
    }
}

pub(super) struct Names<'a> {
    pub job: Name<'a>,
    pub file: Name<'a>,
}

impl<'a> Names<'a> {
    pub fn new(job: &'a str, file: &'a str) -> Self {
        Self {
            job: Name::new(job),
            file: Name::new(file),
        }
    }

    pub fn expand(&self, key: &str, parsed: Option<&ParsedMedia>) -> String {
        let (prefix, field) = key.trim_end_matches('>').split_once('<').unwrap();
        let Some(property) = Property::from_name(&field.to_ascii_lowercase()) else {
            return String::new();
        };
        // Hunch may interpret the day of a date as an episode.
        if matches!(parsed, Some(ParsedMedia::Date { .. }))
            && matches!(property, Property::Episode | Property::Season)
        {
            return String::new();
        }
        let values =
            |name: &Name<'_>| Some(name.metadata()?.properties().get(&property)?.join("-"));
        let raw = match property {
            Property::Container | Property::Mimetype => values(&self.file),
            Property::Episode | Property::EpisodeTitle | Property::AbsoluteEpisode => {
                values(&self.file).or_else(|| values(&self.job))
            }
            _ => values(&self.job).or_else(|| values(&self.file)),
        }
        .unwrap_or_default();
        let value = sanitize_path_separators(&raw);
        match prefix {
            "%G.I" => value.replace(' ', "."),
            "%G_I" => value.replace(' ', "_"),
            _ => value,
        }
    }
}
