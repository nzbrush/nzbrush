use serde::{Deserialize, Serialize};

/// Only explicit per-release flags enable quota-consuming lookups.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SearchMetadata {
    pub fields: Vec<(String, String)>,
    pub nfo: bool,
    pub mediainfo: bool,
}

impl SearchMetadata {
    pub(crate) fn attribute(&mut self, name: &str, value: &str) {
        let enabled = || {
            matches!(
                value.trim().to_ascii_lowercase().as_str(),
                "1" | "yes" | "true"
            )
        };
        match name {
            "nfo" | "hasnfo" | "has_nfo" | "nfoavailable" | "nfo_available" => self.nfo = enabled(),
            "mediainfo"
            | "hasmediainfo"
            | "has_mediainfo"
            | "mediainfoavailable"
            | "mediainfo_available" => self.mediainfo = enabled(),
            "imdbid"
                if value
                    .trim()
                    .strip_prefix("tt")
                    .is_some_and(|digits| digits.parse::<u64>().is_ok_and(|n| n > 0)) =>
            {
                push(&mut self.fields, name, value)
            }
            "rating" | "imdbrating"
                if value
                    .trim()
                    .parse::<f64>()
                    .is_ok_and(|n| n.is_finite() && n > 0.) =>
            {
                push(&mut self.fields, name, value)
            }
            "imdbid" | "tvdbid" | "tmdbid" | "season" | "episode" | "grabs"
                if value.trim().parse::<u64>().is_ok_and(|n| n > 0) =>
            {
                push(&mut self.fields, name, value)
            }
            "genre" | "group" | "codec" | "videocodec" | "audiocodec" | "resolution"
            | "language" | "format" | "duration" | "video" | "audio" | "subtitles" | "bitrate"
            | "framerate"
                if !matches!(
                    value.trim().to_ascii_lowercase().as_str(),
                    "0" | "-1" | "n/a" | "none" | "unknown" | "null" | "false"
                ) =>
            {
                push(&mut self.fields, name, value)
            }
            _ => (),
        }
    }
}

// Only export recognized scalars. Never return URL, raw metadata, local paths,
// NFO/description HTML, attributes supplied as labels, or diagnostics.
pub(crate) fn push(rows: &mut Vec<(String, String)>, key: &str, value: &str) {
    let v = value.trim();
    if rows.len() >= 128
        || key.len() > 48
        || v.is_empty()
        || v.len() > 512
        || v.contains(['<', '>', '\\', '?', '='])
        || v.contains("://")
        || v.starts_with('/')
        || v.chars().any(char::is_control)
    {
        return;
    }
    let key = key.to_ascii_lowercase().replace(['_', '-', ' ', '@'], "");
    if matches!(
        key.as_str(),
        "title"
            | "category"
            | "pubdate"
            | "group"
            | "genre"
            | "rating"
            | "imdbrating"
            | "size"
            | "date"
            | "grabs"
            | "comments"
            | "imdb"
            | "imdbid"
            | "tvdbid"
            | "tmdbid"
            | "season"
            | "episode"
            | "resolution"
            | "codec"
            | "videocodec"
            | "audiocodec"
            | "videobitrate"
            | "audiobitrate"
            | "audiochannels"
            | "audiolanguage"
            | "audiolanguages"
            | "video"
            | "audio"
            | "subtitles"
            | "subtitle"
            | "language"
            | "languages"
            | "format"
            | "formatprofile"
            | "duration"
            | "filesize"
            | "overallbitrate"
            | "bitrate"
            | "framerate"
            | "width"
            | "height"
            | "bitdepth"
            | "channels"
            | "channelcount"
            | "channellayout"
            | "displayaspectratio"
            | "hdrformat"
            | "samplingrate"
            | "type"
            | "codecid"
            | "default"
            | "forced"
    ) {
        rows.push((key, v.into()));
    }
}
