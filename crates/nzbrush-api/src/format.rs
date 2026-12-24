use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};
use serde_json::Value;

/// Format a JSON `Value` as either JSON (default) or XML (`output=xml`).
pub fn format_api_response(status: StatusCode, output_fmt: &str, payload: Value) -> Response {
    if output_fmt.eq_ignore_ascii_case("xml") {
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n<result>");
        json_to_xml(&payload, &mut xml);
        xml.push_str("</result>\n");
        (
            status,
            [(header::CONTENT_TYPE, "application/xml; charset=utf-8")],
            xml,
        )
            .into_response()
    } else {
        (
            status,
            [(header::CONTENT_TYPE, "application/json; charset=utf-8")],
            serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into()),
        )
            .into_response()
    }
}

fn json_to_xml(val: &Value, out: &mut String) {
    match val {
        Value::Null => {}
        Value::Bool(b) => out.push_str(if *b { "True" } else { "False" }),
        Value::Number(n) => out.push_str(&n.to_string()),
        Value::String(s) => out.push_str(&xml_escape(s)),
        Value::Array(arr) => {
            for item in arr {
                out.push_str("<item>");
                json_to_xml(item, out);
                out.push_str("</item>");
            }
        }
        Value::Object(map) => {
            for (k, v) in map {
                let tag = sanitize_xml_tag(k);
                match v {
                    Value::Array(arr) => {
                        out.push_str(&format!("<{tag}>"));
                        let child_tag = singularize_tag(&tag);
                        for item in arr {
                            out.push_str(&format!("<{child_tag}>"));
                            json_to_xml(item, out);
                            out.push_str(&format!("</{child_tag}>"));
                        }
                        out.push_str(&format!("</{tag}>"));
                    }
                    _ => {
                        out.push_str(&format!("<{tag}>"));
                        json_to_xml(v, out);
                        out.push_str(&format!("</{tag}>"));
                    }
                }
            }
        }
    }
}

fn sanitize_xml_tag(k: &str) -> String {
    let clean: String = k
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    if clean.is_empty() || clean.as_bytes()[0].is_ascii_digit() {
        format!("_{clean}")
    } else {
        clean
    }
}

fn singularize_tag(tag: &str) -> String {
    if let Some(base) = tag.strip_suffix('s') {
        if !base.is_empty() {
            return base.to_string();
        }
    }
    "item".to_string()
}

pub(crate) fn xml_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            _ => out.push(c),
        }
    }
    out
}
