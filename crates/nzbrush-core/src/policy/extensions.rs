use crate::config::{Config, UnwantedExtAction};
use crate::error::{NzbError, Result};
use regex::{RegexSet, RegexSetBuilder};

/// One bounded compilation per manifest or publication plan, never per file.
pub struct ExtensionPolicy {
    rules: Option<RegexSet>,
    allow: bool,
}

impl ExtensionPolicy {
    pub fn new(cfg: &Config) -> Result<Self> {
        let allow = cfg.extension_allowlist;
        if cfg.unwanted_extensions_mode == UnwantedExtAction::Off {
            return Ok(Self { rules: None, allow });
        }
        let expressions = cfg.unwanted_extensions.iter().map(|rule| {
            let rule = rule.trim();
            let body = if let Some(expr) = rule.strip_prefix("re:") {
                expr.to_owned()
            } else {
                regex::escape(rule.trim_start_matches('.'))
                    .replace(r"\*", ".*")
                    .replace(r"\?", ".")
            };
            format!(r"\A(?:{body})\z")
        });
        let rules = RegexSetBuilder::new(expressions)
            .case_insensitive(true)
            .size_limit(2 << 20)
            .build()
            .map_err(|_| NzbError::Config("Invalid or oversized extension pattern".into()))?;
        Ok(Self {
            rules: Some(rules),
            allow,
        })
    }

    pub fn blocks(&self, ext: &str) -> bool {
        !ext.is_empty()
            && self
                .rules
                .as_ref()
                .is_some_and(|rules| rules.is_match(ext) != self.allow)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extension_policy_uses_whole_extensions_and_skips_extensionless_files() {
        let mut cfg = Config {
            unwanted_extensions_mode: UnwantedExtAction::Pause,
            unwanted_extensions: [".exe", "re:r[0-9]{2}", "m?v", "s*"]
                .map(str::to_string)
                .to_vec(),
            ..Config::default()
        };
        for allow in [false, true] {
            cfg.extension_allowlist = allow;
            let policy = ExtensionPolicy::new(&cfg).unwrap();
            for ext in ["EXE", "r12", "mkv", "srt"] {
                assert_ne!(policy.blocks(ext), allow);
            }
            for ext in ["r123", "jpeg"] {
                assert_eq!(policy.blocks(ext), allow);
            }
            assert!(!policy.blocks(""));
        }
        cfg.unwanted_extensions = vec!["re:(".into()];
        assert!(ExtensionPolicy::new(&cfg).is_err());
        cfg.unwanted_extensions_mode = UnwantedExtAction::Off;
        assert!(!ExtensionPolicy::new(&cfg).unwrap().blocks("exe"));
    }
}
