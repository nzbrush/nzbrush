//! Local NZBGet extensions. Discovery reads descriptors only and never starts a process.
//! https://nzbget.com/documentation/extension-scripts/
use super::*;
use nzbrush_core::config::{
    collect_url_secret_values, is_sensitive_header_name, redact_urls_in_text, url_contains_secrets,
};
use serde::Serialize;
use serde_json::Value;
use std::{
    collections::{BTreeMap, HashSet},
    fs,
    io::Read,
};

#[derive(Serialize)]
pub struct Extension {
    pub script: String,
    pub label: String,
    pub kind: String,
    pub description: String,
    pub options: Vec<Field>,
}

#[derive(Serialize)]
pub struct Field {
    pub name: String,
    label: String,
    description: String,
    choices: Vec<String>,
    range: Option<(i64, i64)>,
    secret: bool,
    configured: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    value: String,
}

pub fn normalized(name: &str) -> String {
    name.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() {
                c.to_ascii_uppercase()
            } else {
                '_'
            }
        })
        .collect()
}

fn leaf(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('.')
        && !name.contains(['/', '\\', ':', '\0'])
        && !name.contains("..")
}

fn read(path: &Path) -> Option<String> {
    if !path.symlink_metadata().ok()?.is_file() {
        return None;
    }
    let mut data = Vec::new();
    fs::File::open(path)
        .ok()?
        .take(128 * 1024)
        .read_to_end(&mut data)
        .ok()?;
    String::from_utf8(data).ok()
}

fn scalar(v: &Value) -> Option<String> {
    match v {
        Value::String(s) => Some(s.clone()),
        Value::Bool(_) | Value::Number(_) => Some(v.to_string()),
        _ => None,
    }
}

fn description(v: &Value) -> String {
    if let Some(lines) = v.as_array() {
        lines
            .iter()
            .filter_map(Value::as_str)
            .collect::<Vec<_>>()
            .join(" ")
    } else {
        v.as_str().unwrap_or_default().into()
    }
}

fn legacy(text: &str) -> Option<Value> {
    let mut lines = text
        .lines()
        .map(|line| line.trim().trim_end_matches(" ###"));
    let marker = lines.find(|l| l.starts_with("### NZBGET ") && l.ends_with(" SCRIPT"))?;
    let kind = marker
        .strip_prefix("### NZBGET ")?
        .strip_suffix(" SCRIPT")?;
    let mut options = Vec::new();
    let mut notes = Vec::new();
    let mut about = String::new();
    for line in lines {
        if line.starts_with("### NZBGET ") {
            break;
        }
        let Some(comment) = line.strip_prefix('#') else {
            notes.clear();
            continue;
        };
        if comment.starts_with('#') {
            notes.clear();
            continue;
        }
        if let Some((name, value)) = comment
            .split_once('=')
            .filter(|(n, _)| !n.contains(char::is_whitespace))
        {
            let desc = notes.join(" ");
            let choices = desc
                .trim_end_matches('.')
                .strip_suffix(')')
                .and_then(|s| s.rsplit_once('('))
                .map(|(_, s)| s.split(',').map(str::trim).collect::<Vec<_>>())
                .filter(|v| v.len() > 1 && v.contains(&value))
                .unwrap_or_default();
            options.push(
                serde_json::json!({"name":name,"value":value,"description":desc,"select":choices}),
            );
            notes.clear();
        } else if comment.trim().is_empty() {
            if about.is_empty() {
                about = notes.join(" ")
            }
            notes.clear();
        } else {
            notes.push(comment.trim())
        }
    }
    Some(serde_json::json!({"kind":kind,"options":options,"about":about}))
}

fn descriptor(path: &Path) -> Option<Value> {
    if path.symlink_metadata().ok()?.is_dir() {
        serde_json::from_str(&read(&path.join("manifest.json"))?).ok()
    } else {
        legacy(&read(path)?)
    }
}

pub(super) fn entry(path: &Path) -> Option<PathBuf> {
    let manifest = descriptor(path)?;
    let name = manifest["main"].as_str()?;
    if !leaf(name) {
        return None;
    }
    let executable = path.join(name);
    executable
        .symlink_metadata()
        .ok()?
        .is_file()
        .then_some(executable)
}

fn sensitive_name(name: &str) -> bool {
    let key = normalized(name);
    is_sensitive_header_name(&key)
        || ["CREDENTIAL", "SESSION", "JWT", "PWD", "HMAC"]
            .iter()
            .any(|part| key.contains(part))
}

fn parse(cfg: &Config, script: &str) -> Option<Extension> {
    if !leaf(script) {
        return None;
    }
    let path = cfg.script_dir.as_ref()?.join(script);
    let doc = descriptor(&path)?;
    if path.is_dir() {
        entry(&path)?;
    }
    let mut options = Vec::new();
    let mut seen = HashSet::new();
    for o in doc["options"].as_array().into_iter().flatten().take(128) {
        let name = o["name"].as_str()?;
        if name.is_empty()
            || name.len() > 100
            || !name
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            || !seen.insert(normalized(name))
        {
            return None;
        }
        let saved = cfg.extension_options.get(script).and_then(|m| m.get(name));
        let value = saved
            .cloned()
            .or_else(|| scalar(&o["value"]))
            .unwrap_or_default();
        let secret =
            sensitive_name(name) || (value.contains("://") && url_contains_secrets(&value));
        let select = o["select"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default();
        let range = match select {
            [a, b] if o["value"].is_number() => a.as_i64().zip(b.as_i64()),
            _ => None,
        };
        let choices = if range.is_some() {
            vec![]
        } else {
            select.iter().filter_map(scalar).collect()
        };
        options.push(Field {
            name: name.into(),
            label: o["displayName"].as_str().unwrap_or(name).into(),
            description: description(&o["description"]),
            choices,
            range,
            secret,
            configured: !value.is_empty(),
            value,
        });
    }
    Some(Extension {
        script: script.into(),
        label: doc["displayName"].as_str().unwrap_or(script).into(),
        kind: doc["kind"].as_str()?.into(),
        description: doc["about"]
            .as_str()
            .map(String::from)
            .unwrap_or_else(|| description(&doc["description"])),
        options,
    })
}

/// Return the declared hooks for one validated directory extension, without
/// exporting option values or any other manifest-provided text.
pub fn manifest_kind(cfg: &Config, script: &str) -> Option<String> {
    if !leaf(script)
        || !cfg
            .script_dir
            .as_ref()?
            .join(script)
            .symlink_metadata()
            .ok()?
            .is_dir()
    {
        return None;
    }
    Some(parse(cfg, script)?.kind)
}

pub fn discover(cfg: &Config) -> Vec<Extension> {
    let mut result = Vec::new();
    if let Some(entries) = cfg.script_dir.as_ref().and_then(|d| fs::read_dir(d).ok()) {
        for item in entries.flatten() {
            if let Some(mut ext) = item.file_name().to_str().and_then(|s| parse(cfg, s)) {
                for field in &mut ext.options {
                    if field.secret {
                        field.value.clear();
                        field.choices.clear();
                    }
                }
                result.push(ext);
            }
        }
    }
    result.sort_by(|a, b| a.script.cmp(&b.script));
    result
}

/// Patch only declared options. An absent key keeps the old value, null resets it.
pub fn update(
    cfg: &mut Config,
    script: &str,
    changes: BTreeMap<String, Option<String>>,
) -> Option<()> {
    let ext = parse(cfg, script)?;
    let mut values = cfg
        .extension_options
        .get(script)
        .cloned()
        .unwrap_or_default();
    for (key, value) in changes {
        let field = ext.options.iter().find(|f| f.name == key)?;
        let Some(value) = value else {
            values.remove(&key);
            continue;
        };
        if value.len() > 4096
            || value.contains('\0')
            || (!field.choices.is_empty() && !field.choices.contains(&value))
        {
            return None;
        }
        if let Some((min, max)) = field.range {
            if !(min..=max).contains(&value.parse::<i64>().ok()?) {
                return None;
            }
        }
        values.insert(key, value);
    }
    cfg.extension_options.insert(script.into(), values);
    Some(())
}

pub(crate) fn environment(cfg: &Config, script: &str) -> HashMap<String, String> {
    let mut env = HashMap::new();
    if let Some(extension) = parse(cfg, script) {
        for f in extension.options {
            env.insert(format!("NZBPO_{}", normalized(&f.name)), f.value.clone());
            env.insert(format!("NZBPO_{}", f.name), f.value);
        }
    }
    for (key, value) in [
        ("VERSION", env!("CARGO_PKG_VERSION").into()),
        ("APPDIR", program_dir_string()),
        ("MAINDIR", cfg.admin_dir.display().to_string()),
        ("DESTDIR", cfg.complete_dir.display().to_string()),
        ("INTERDIR", cfg.download_dir.display().to_string()),
        ("NZBDIR", configured_tool_command(cfg.watch_dir.as_ref())),
        (
            "SCRIPTDIR",
            configured_tool_command(cfg.script_dir.as_ref()),
        ),
        ("UNRARCMD", configured_tool_command(cfg.unrar_bin.as_ref())),
        (
            "SEVENZIPCMD",
            configured_tool_command(cfg.sevenz_bin.as_ref()),
        ),
    ] {
        env.insert(format!("NZBOP_{key}"), value);
    }
    env
}

pub(super) fn status(cfg: &Config, script: &str, code: i32) -> i32 {
    if matches!(code, 93 | 95) && parse(cfg, script).is_some() {
        0
    } else {
        code
    }
}

pub(super) fn redact(text: &str, env: &HashMap<String, String>, secrets: &[&str]) -> String {
    let mut all = secrets.to_vec();
    let mut credentials = Vec::new();
    for (key, value) in env {
        let option = key
            .strip_prefix("NZBPO_")
            .or_else(|| key.strip_prefix("NZBPR_"));
        if key == "NZBOP_CONTROLPASSWORD" || option.is_some_and(sensitive_name) {
            all.push(value);
        }
        // Scripts may log a decoded password or query token separately from the URL.
        if (option.is_some() || key.ends_with("_URL")) && value.contains("://") {
            credentials.extend(collect_url_secret_values(value));
        }
    }
    all.extend(credentials.iter().map(String::as_str));
    all.sort_unstable_by(|a, b| b.len().cmp(&a.len()).then_with(|| a.cmp(b)));
    all.dedup();
    redact_secrets(&redact_urls_in_text(text), &all)
}

pub(super) fn post(cfg: &Config, env: &mut HashMap<String, String>) {
    let ok = env["NZBRUSH_PP_STATUS"] == "0" && env["NZBRUSH_STATUS"] != "Failed";
    let repair = env["NZBRUSH_REPAIR"] == "1";
    let unpack = env["NZBRUSH_UNPACK"] == "1";
    let result = if !ok {
        "FAILURE/HEALTH"
    } else if unpack {
        "SUCCESS/UNPACK"
    } else if repair {
        "SUCCESS/PAR"
    } else {
        "SUCCESS/HEALTH"
    };
    for (key, src) in [
        ("DIRECTORY", "COMPLETE_DIR"),
        ("FINALDIR", "COMPLETE_DIR"),
        ("NZBNAME", "FINAL_NAME"),
        ("NZBFILENAME", "FILENAME"),
        ("CATEGORY", "CAT"),
        ("NZBID", "NZBID"),
        ("SCRIPTSTATUS", "SCRIPTSTATUS"),
        ("URL", "URL"),
        ("DUPEKEY", "DUPLICATE_KEY"),
    ] {
        env.insert(
            format!("NZBPP_{key}"),
            env[&format!("NZBRUSH_{src}")].clone(),
        );
    }
    for (key, value) in [
        ("TOTALSTATUS", if ok { "SUCCESS" } else { "FAILURE" }),
        ("STATUS", result),
        (
            "PARSTATUS",
            if !repair {
                "0"
            } else if ok {
                "2"
            } else {
                "1"
            },
        ),
        (
            "UNPACKSTATUS",
            if !unpack {
                "0"
            } else if ok {
                "2"
            } else {
                "1"
            },
        ),
    ] {
        env.insert(format!("NZBPP_{key}"), value.into());
    }
    env.insert(
        "NZBOP_CONTROLIP".into(),
        if matches!(cfg.host.as_str(), "0.0.0.0" | "::" | "[::]" | "") {
            "127.0.0.1".into()
        } else {
            cfg.host.clone()
        },
    );
    env.insert("NZBOP_CONTROLPORT".into(), cfg.port.to_string());
    env.insert("NZBOP_CONTROLUSERNAME".into(), "nzbrush".into());
    env.insert("NZBOP_CONTROLPASSWORD".into(), cfg.api_key.clone());
    let password = env["NZBRUSH_PASSWORD"].clone();
    env.insert("NZBPR__PASSWORD".into(), password);
}

pub(super) fn queue(env: &mut HashMap<String, String>) {
    let event = match env["NZBRUSH_NOTIFICATION_TYPE"].as_str() {
        "download" => "NZB_ADDED",
        "pp" => "NZB_DOWNLOADED",
        "complete" | "failed" => "NZB_COMPLETED",
        _ => return,
    };
    env.insert("NZBNA_EVENT".into(), event.into());
    env.insert("NZBNA_CATEGORY".into(), env["NZBRUSH_CAT"].clone());
    for key in [
        "NZBID",
        "NZBNAME",
        "DIRECTORY",
        "FILENAME",
        "URL",
        "PRIORITY",
        "URLSTATUS",
        "DELETESTATUS",
    ] {
        env.insert(
            format!("NZBNA_{key}"),
            env.get(&format!("NZBRUSH_{key}"))
                .cloned()
                .unwrap_or_default(),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn redaction_preserves_ordinary_script_output() {
        let env = HashMap::from([
            ("NZBPO_Enabled".into(), "yes".into()),
            ("NZBPO_VERBOSE".into(), "no".into()),
            ("NZBPO_Mode".into(), "on".into()),
            ("NZBPO_RETRIES".into(), "10".into()),
            ("NZBPR_SORT_CATEGORY".into(), "tv".into()),
            ("NZBPR_drone".into(), "sample".into()),
            ("NZBPO_Endpoint".into(), "https://example.org/plain".into()),
        ]);
        let log = "yesterday no errors on connection 101, sample tv: yes https://example.org/plain";
        assert_eq!(redact(log, &env, &[]), log);
    }

    #[test]
    fn redaction_protects_parameters_and_url_credentials() {
        let env = HashMap::from([
            ("NZBPO_Server.Password".into(), "hidden-password".into()),
            ("NZBPR_My:api-key".into(), "hidden-api".into()),
            ("NZBPR__COOKIE".into(), "hidden-cookie".into()),
            ("NZBPR_Bearer".into(), "hidden-bearer".into()),
            ("NZBOP_CONTROLPASSWORD".into(), "hidden-control".into()),
            (
                "NZBPO_Endpoint".into(),
                "https://user:hidden%2Dpassword2@example.org/api?token=hidden%2Dtoken".into(),
            ),
        ]);
        let log = format!(
            "{} hidden-password2 hidden-token hidden-manual https://other.org/?apikey=hidden-other",
            env.values().cloned().collect::<Vec<_>>().join(" ")
        );
        let clean = redact(&log, &env, &["hidden-manual"]);
        assert!(!clean.contains("hidden"), "{clean}");
        assert!(clean.contains("example.org"));
    }

    #[test]
    fn extension_options_are_validated_and_redacted() {
        let temp = tempfile::tempdir().unwrap();
        let mut cfg = Config {
            script_dir: Some(temp.path().into()),
            ..Default::default()
        };
        let dir = temp.path().join("demo");
        fs::create_dir(&dir).unwrap();
        fs::write(dir.join("main.py"), "").unwrap();
        fs::write(dir.join("manifest.json"),r#"{"main":"main.py","kind":"POST-PROCESSING","options":[{"name":"Server.Port","value":25,"select":[1,65535]},{"name":"Password","value":""},{"name":"Mode","value":"A","select":["A","B"]}]}"#).unwrap();
        assert_eq!(
            resolve_script_path(&cfg, "demo").unwrap(),
            dir.join("main.py")
        );
        for (name, value) in [
            ("Mode", "C"),
            ("Server.Port", "65536"),
            ("unknown", "value"),
        ] {
            assert!(update(
                &mut cfg,
                "demo",
                BTreeMap::from([(name.into(), Some(value.into()))])
            )
            .is_none());
        }
        update(
            &mut cfg,
            "demo",
            BTreeMap::from([("Password".into(), Some("secret-value".into()))]),
        )
        .unwrap();
        let env = environment(&cfg, "demo");
        assert_eq!(env["NZBPO_Server.Port"], "25");
        assert_eq!(env["NZBPO_SERVER_PORT"], "25");
        assert_eq!(env["NZBPO_PASSWORD"], "secret-value");
        assert!(!serde_json::to_string(&discover(&cfg))
            .unwrap()
            .contains("secret-value"));
        assert!(!redact("secret-value", &env, &[]).contains("secret-value"));
        assert!(cfg.redacted_for_backup().extension_options.is_empty());
        fs::write(
            dir.join("manifest.json"),
            r#"{"main":"../escape","kind":"SCAN"}"#,
        )
        .unwrap();
        assert!(resolve_script_path(&cfg, "demo").is_err());
        assert!(discover(&cfg).is_empty());
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn extension_legacy_scan() {
        use std::os::unix::fs::PermissionsExt;
        let temp = tempfile::tempdir().unwrap();
        let cfg = Config {
            script_dir: Some(temp.path().into()),
            ..Default::default()
        };
        let path = temp.path().join("test.sh");
        fs::write(
            &path,
            r#"#!/bin/sh
### NZBGET SCAN SCRIPT ###
# Use mode (yes, no).
#Mode=yes
### NZBGET SCAN SCRIPT ###
[ "$NZBPO_MODE" = yes ] && [ -s "$NZBNP_FILENAME" ] && [ "$NZBNP_CATEGORY" = movies ] || exit 94
echo "[NZB] CATEGORY=tv"
echo "[NZB] PRIORITY=50"
exit 93
"#,
        )
        .unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(discover(&cfg)[0].options[0].choices, ["yes", "no"]);
        let result = run_pre_queue_script(
            &cfg,
            "test.sh",
            b"<nzb/>",
            Default::default(),
            "sample",
            PostProcessLevel::Repair,
            "movies",
            "",
            Priority::Normal,
            0,
            &[],
            "",
            &[],
        )
        .await
        .unwrap();
        assert_eq!(result.override_category.as_deref(), Some("tv"));
        assert_eq!(result.override_priority, Some(Priority::High));
    }
}
