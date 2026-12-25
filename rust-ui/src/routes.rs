//! Portable Qt route files and conservative previews for the editor.
//! Unknown engine fields are kept verbatim. Never infer that a conditional
//! rule is a safe bypass or simplify a raw profile on import.
use crate::core_client::dto;
use crate::validation::{self, Checked, Issue};
use base64::{Engine, engine::general_purpose as b64};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::net::IpAddr;

pub use crate::core_client::dto::MAX_DOCUMENT;
const KIND: &str = "throne-route-profile";
const PREFIX: &str = "throne://route/";

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(try_from = "Value")]
pub struct Document(Value);

impl TryFrom<Value> for Document {
    type Error = &'static str;

    fn try_from(value: Value) -> Result<Self, Self::Error> {
        if value["kind"] != KIND
            || value["v"] != 1
            || value["name"]
                .as_str()
                .is_none_or(|v| validation::name(v).is_err())
            || value.get("raw").is_some_and(|v| !v.is_boolean())
        {
            return Err("invalid route header");
        }
        let raw = value["raw"] == true;
        let inner = if raw { &value["route"] } else { &value };
        if !inner.is_object() || (!raw && !inner["default_outbound"].is_string()) {
            return Err("invalid route body");
        }
        if !raw || inner.get("rules").is_some() {
            let rules = inner["rules"].as_array().ok_or("expected route rules")?;
            if rules.len() > dto::MAX_RULES {
                return Err("too many rules");
            }
            if !rules.iter().all(Value::is_object) {
                return Err("invalid rule");
            }
        }
        Ok(Self(value))
    }
}

/// The editing JSON and the file/QR preview must never contain source URLs.
/// The opaque hints are retained on the original typed route only.
pub fn without_sources(route: &dto::Route) -> dto::Route {
    let mut local = route.clone();
    local.remote_url = None;
    for set in &mut local.rule_set {
        set.origin = None;
    }
    local
}

impl Document {
    pub fn from_route(route: &dto::Route) -> Checked<Self> {
        let mut data =
            serde_json::to_value(without_sources(route)).map_err(|_| Issue::InvalidRoute)?;
        let map = data.as_object_mut().ok_or(Issue::InvalidRoute)?;
        for key in [
            "remote_url",
            "auto_update",
            "name",
            "prevent_modifications",
            "raw",
        ] {
            map.remove(key);
        }
        map.retain(|_, v| !v.is_null() && !v.as_array().is_some_and(Vec::is_empty));
        data["rules"] = Value::Array(route.rules.iter().map(compact_rule).collect());
        let root = if route.raw {
            data["final"] = data["default_outbound"].take();
            data.as_object_mut()
                .ok_or(Issue::InvalidRoute)?
                .remove("default_outbound");
            json!({"kind":KIND,"v":1,"name":route.name,"raw":true,"prevent_modifications":route.prevent_modifications,"route":data})
        } else {
            data["kind"] = json!(KIND);
            data["v"] = json!(1);
            data["name"] = json!(route.name);
            data
        };
        Self::try_from(root).map_err(|_| Issue::InvalidRoute)
    }

    pub fn into_route(self) -> Checked<dto::Route> {
        let raw = self.raw();
        let mut data = if raw {
            self.0["route"].clone()
        } else {
            self.0.clone()
        };
        let map = data.as_object_mut().ok_or(Issue::InvalidRoute)?;
        if raw {
            if let Some(value) = map.remove("final") {
                map.insert("default_outbound".into(), value);
            }
            map.insert("name".into(), self.0["name"].clone());
            map.insert("prevent_modifications".into(), json!(self.locked()));
            map.insert("raw".into(), json!(true));
        } else {
            map.remove("kind");
            map.remove("v");
        }
        if map.contains_key("remote_url") || map.contains_key("auto_update") {
            return Err(Issue::InvalidRoute);
        }
        normalize_legacy_target(&mut data["default_outbound"])?;
        if data["default_outbound"].is_null() {
            data["default_outbound"] = json!("proxy");
        }
        if let Some(rules) = data["rules"].as_array_mut() {
            for rule in rules {
                if let Some(v) = rule.get_mut("outbound") {
                    normalize_legacy_target(v)?;
                }
                for field in [
                    "network",
                    "protocol",
                    "domain",
                    "domain_suffix",
                    "ip_cidr",
                    "process_name",
                    "process_path",
                    "port",
                ] {
                    if let Some(v) = rule.get_mut(field)
                        && !v.is_array()
                    {
                        *v = json!([v.take()]);
                    }
                }
            }
        }
        serde_json::from_value(data).map_err(|_| Issue::InvalidRoute)
    }

    pub fn new(name: &str, outbound: &str, rules: Vec<Value>) -> Checked<Self> {
        Self::try_from(
            json!({"kind":KIND, "v":1, "name":name, "default_outbound":outbound, "rules":rules}),
        )
        .map_err(|_| Issue::InvalidRoute)
    }

    pub fn parse(input: &str, fallback_name: &str) -> Checked<Self> {
        if input.len() > MAX_DOCUMENT {
            return Err(Issue::TooLarge);
        }
        let text = input.trim().trim_start_matches('\u{feff}').trim();
        let value = if text.starts_with(['{', '[']) {
            crate::core_client::dto::strict_json(text.as_bytes(), MAX_DOCUMENT)
        } else {
            let payload = strip_scheme(text, PREFIX).unwrap_or(text);
            crate::core_client::dto::strict_json(
                &decode(payload).map_err(|_| Issue::InvalidRoute)?,
                MAX_DOCUMENT,
            )
        }
        .map_err(|_| Issue::InvalidRoute)?;
        match value {
            Value::Array(rules) if !rules.is_empty() => Self::new(fallback_name, "proxy", rules),
            mut value => {
                if value.is_object() && (value["name"].is_null() || value["name"] == "") {
                    value["name"] = json!(fallback_name);
                }
                Self::try_from(value).map_err(|_| Issue::InvalidRoute)
            }
        }
    }

    pub fn link(&self) -> String {
        format!(
            "{PREFIX}{}",
            b64::URL_SAFE_NO_PAD.encode(self.0.to_string())
        )
    }

    pub fn pretty(&self) -> String {
        format!("{:#}", self.0)
    }

    pub fn name(&self) -> &str {
        self.0["name"].as_str().unwrap_or_default()
    }
    pub fn rename(&mut self, name: &str) -> Checked<()> {
        self.0["name"] = json!(validation::name(name)?);
        Ok(())
    }
    pub fn raw(&self) -> bool {
        self.0["raw"] == true
    }
    pub fn locked(&self) -> bool {
        self.raw() && self.0["prevent_modifications"] == true
    }

    pub fn outbound(&self) -> &str {
        if self.raw() {
            outbound_name(&self.0["route"]["final"])
        } else {
            outbound_name(&self.0["default_outbound"])
        }
    }

    pub fn set_outbound(&mut self, outbound: &str) -> Checked<()> {
        if self.locked() {
            return Err(Issue::Permission);
        }
        if self.raw() {
            self.0["route"]["final"] = json!(outbound);
        } else {
            self.0["default_outbound"] = json!(outbound);
        }
        Ok(())
    }

    pub fn rules(&self) -> &[Value] {
        let body = if self.raw() {
            &self.0["route"]
        } else {
            &self.0
        };
        body["rules"]
            .as_array()
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub fn rules_mut(&mut self) -> Checked<&mut Vec<Value>> {
        if self.locked() {
            return Err(Issue::Permission);
        }
        let body = if self.raw() {
            &mut self.0["route"]
        } else {
            &mut self.0
        };
        if body["rules"].is_null() {
            body["rules"] = json!([]);
        }
        body["rules"].as_array_mut().ok_or(Issue::InvalidRoute)
    }

    pub fn decision(&self, target: &Target) -> Decision<'_> {
        for (index, rule) in self.rules().iter().enumerate() {
            match matches_target(rule, target) {
                Match::Yes => return Decision::Rule(index, action(rule)),
                Match::Unknown => return Decision::Conditional(index),
                Match::No => {}
            }
        }
        Decision::Default(self.outbound())
    }

    pub fn covered(&self, target: &Target) -> bool {
        matches!(self.decision(target), Decision::Rule(_, "direct"))
    }
}

pub fn strip_scheme<'a>(text: &'a str, prefix: &str) -> Option<&'a str> {
    text.get(..prefix.len())?
        .eq_ignore_ascii_case(prefix)
        .then(|| &text[prefix.len()..])
}

fn normalize_legacy_target(value: &mut Value) -> Checked<()> {
    if let Some(id) = value.as_i64() {
        *value = json!(dto::Target::from_legacy(id).map_err(|_| Issue::InvalidRoute)?);
    }
    Ok(())
}

pub fn compact_rule(rule: &dto::Rule) -> Value {
    let mut data = json!(rule);
    if let Some(o) = data.as_object_mut() {
        o.retain(|_, v| {
            !v.is_null() && v != false && v != "" && !v.as_array().is_some_and(Vec::is_empty)
        });
    }
    if !rule.rules.is_empty() {
        data["rules"] = Value::Array(rule.rules.iter().map(compact_rule).collect());
    }
    data
}

pub fn decode(data: &str) -> Checked<Vec<u8>> {
    if data.len() > MAX_DOCUMENT {
        return Err(Issue::TooLarge);
    }
    let data: String = data.split_whitespace().collect();
    [
        b64::URL_SAFE_NO_PAD,
        b64::URL_SAFE,
        b64::STANDARD,
        b64::STANDARD_NO_PAD,
    ]
    .iter()
    .find_map(|engine| engine.decode(&data).ok())
    .ok_or(Issue::Encoding)
}

fn outbound_name(value: &Value) -> &str {
    match value.as_i64() {
        Some(-1) => "proxy",
        Some(-2) => "direct",
        Some(-3) => "block",
        Some(-5) => "warp-bypass",
        _ => value.as_str().unwrap_or("?"),
    }
}

pub fn action(rule: &Value) -> &str {
    match rule["action"].as_str().unwrap_or("route") {
        "route" => outbound_name(&rule["outbound"]),
        "reject" => "block",
        other => other,
    }
}

#[derive(Debug, PartialEq)]
pub enum Decision<'a> {
    Rule(usize, &'a str),
    Conditional(usize),
    Default(&'a str),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case", tag = "kind", content = "value")]
pub enum Target {
    Domain(String),
    Suffix(String),
    Network(IpNet),
    App(String),
    Process(String),
}

impl Target {
    pub fn line(&self) -> String {
        format!("{}:{}", self.field(), self.value())
    }

    pub fn from_line(line: &str) -> Checked<Self> {
        let (field, value) = line.split_once(':').ok_or(Issue::InvalidRoute)?;
        match field {
            "process_path" => validation::application(value).map(Self::App),
            "process_name" => validation::name(value).map(Self::Process),
            "domain" => validation::host(value).map(Self::Domain),
            "domain_suffix" => validation::host(value).map(Self::Suffix),
            "ip_cidr" => value.parse().map(Self::Network).map_err(|_| Issue::Address),
            _ => Err(Issue::InvalidRoute),
        }
    }

    pub fn for_rule(&self, outbound: dto::Target, quick: bool) -> dto::Rule {
        let family = match self {
            Self::Process(_) => "process_name",
            Self::App(_) => "process_path",
            _ => "address",
        };
        let mut r = dto::Rule {
            name: if quick {
                "Quick route".into()
            } else {
                self.value()
            },
            kind: if quick {
                format!("simple_{family}_bypass")
            } else {
                "custom".into()
            },
            outbound: Some(outbound),
            ..dto::Rule::default()
        };
        match self {
            Self::Domain(s) => r.domain.push(s.clone()),
            Self::Suffix(s) => r.domain_suffix.push(s.clone()),
            Self::App(s) => r.process_path.push(s.clone()),
            Self::Process(s) => r.process_name.push(s.clone()),
            Self::Network(net) => r.ip_cidr.push(*net),
        }
        r
    }

    pub fn managed(rule: &dto::Rule) -> Option<Self> {
        if rule.name != "Quick route" {
            return None;
        }
        let target = if let Some(v) = rule.domain.first() {
            Self::Domain(v.clone())
        } else if let Some(v) = rule.domain_suffix.first() {
            Self::Suffix(v.clone())
        } else if let Some(v) = rule.ip_cidr.first() {
            Self::Network(*v)
        } else if let Some(v) = rule.process_path.first() {
            Self::App(v.clone())
        } else {
            Self::Process(rule.process_name.first()?.clone())
        };
        (target.for_rule(dto::Target::DIRECT, true) == *rule).then_some(target)
    }

    pub fn probe(&self) -> dto::Probe {
        let mut probe = dto::Probe::default();
        match self {
            Self::Suffix(v) | Self::Domain(v) => probe.domain = Some(v.clone()),
            Self::Network(net) => probe.ip = Some(net.addr()),
            Self::App(v) => {
                probe.process_name = v.rsplit(['/', '\\']).next().map(str::to_owned);
                probe.process_path = Some(v.clone());
            }
            Self::Process(v) => probe.process_name = Some(v.clone()),
        }
        probe
    }

    pub fn site(text: &str) -> Checked<Self> {
        let value = validation::site(text)?;
        Ok(match value.parse() {
            Ok(net) => Self::Network(net),
            Err(_) => Self::Suffix(value),
        })
    }

    pub fn inspect(text: &str) -> Checked<Self> {
        let text = text.trim();
        if text.starts_with('/')
            || text.as_bytes().get(1) == Some(&b':') && text.contains(['\\', '/'])
        {
            return validation::application(text).map(Self::App);
        }
        if text.to_ascii_lowercase().ends_with(".exe") {
            return validation::name(text).map(Self::Process);
        }
        if let Ok(net) = text.parse::<IpNet>() {
            return Ok(Self::Network(net.trunc()));
        }
        let host = if text.contains("://") {
            validation::web_url(text)?
                .host_str()
                .ok_or(Issue::Host)?
                .to_owned()
        } else {
            text.to_owned()
        };
        let value = validation::host(&host)?;
        Ok(match value.parse::<IpAddr>() {
            Ok(ip) => Self::Network(ip.into()),
            Err(_) => Self::Domain(value),
        })
    }

    pub fn value(&self) -> String {
        match self {
            Self::Domain(s) | Self::Suffix(s) | Self::Process(s) | Self::App(s) => s.clone(),
            Self::Network(net) => net.to_string(),
        }
    }

    pub fn field(&self) -> &'static str {
        match self {
            Self::Domain(_) => "domain",
            Self::Suffix(_) => "domain_suffix",
            Self::Network(_) => "ip_cidr",
            Self::App(_) => "process_path",
            Self::Process(_) => "process_name",
        }
    }

    pub fn rule(&self, outbound: &str, raw: bool) -> Value {
        let mut rule = if outbound == "block" {
            json!({"action":"reject"})
        } else {
            json!({"action":"route","outbound":outbound})
        };
        rule[self.field()] = json!([self.value()]);
        if !raw {
            rule["name"] = json!(self.value());
            rule["type"] = json!("custom");
        }
        rule
    }
}

pub fn selectors<'a>(rule: &'a Value, key: &str) -> impl Iterator<Item = &'a str> {
    rule[key].as_str().into_iter().chain(
        rule[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(Value::as_str),
    )
}

pub fn label(rule: &Value) -> &str {
    rule["name"]
        .as_str()
        .filter(|s| !s.is_empty())
        .or_else(|| {
            [
                "domain_suffix",
                "domain",
                "ip_cidr",
                "process_path",
                "process_name",
                "rule_set",
                "domain_keyword",
                "domain_regex",
                "process_path_regex",
            ]
            .iter()
            .find_map(|field| selectors(rule, field).next())
        })
        .unwrap_or("JSON")
}

enum Match {
    Yes,
    No,
    Unknown,
}

fn matches_target(rule: &Value, target: &Target) -> Match {
    let Some(fields) = rule.as_object() else {
        return Match::Unknown;
    };
    let mut condition = None;
    for k in fields.keys() {
        match k.as_str() {
            "type" | "name" | "action" | "outbound" | "reject_method" => {}
            "domain_suffix" | "domain" | "ip_cidr" | "process_name" | "process_path"
                if condition.is_none() =>
            {
                condition = Some(k.as_str())
            }
            _ => return Match::Unknown,
        }
    }
    let Some(field) = condition else {
        return Match::Unknown;
    };
    let mut partial = false;
    for value in selectors(rule, field) {
        let hit = match (field, target) {
            ("domain_suffix", Target::Domain(s) | Target::Suffix(s)) => {
                let value = value.trim_start_matches('.').to_ascii_lowercase();
                if matches!(target, Target::Suffix(_)) && value.ends_with(&format!(".{s}")) {
                    partial = true;
                }
                s == &value || s.ends_with(&format!(".{value}"))
            }
            ("domain", Target::Domain(s)) => value.eq_ignore_ascii_case(s),
            ("domain", Target::Suffix(s)) => {
                partial |= value.eq_ignore_ascii_case(s)
                    || value.to_ascii_lowercase().ends_with(&format!(".{s}"));
                false
            }
            ("process_path", Target::App(s)) if s.starts_with('/') => value == s,
            ("process_path", Target::App(s)) => {
                value.replace('/', "\\").to_lowercase() == s.to_lowercase()
            }
            ("process_name", Target::Process(s)) => value.eq_ignore_ascii_case(s),
            ("process_name", Target::App(s)) => s
                .rsplit(['/', '\\'])
                .next()
                .is_some_and(|v| value.eq_ignore_ascii_case(v)),
            ("ip_cidr", Target::Network(net)) => {
                let Ok(outer) = value.parse::<IpNet>() else {
                    return Match::Unknown;
                };
                partial |= net.contains(&outer) && outer != *net;
                outer.contains(net)
            }
            _ => false,
        };
        if hit {
            return Match::Yes;
        }
    }
    if partial { Match::Unknown } else { Match::No }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn qt_v1_and_legacy_round_trip() {
        let data = r#"{"kind":"throne-route-profile","v":1,"name":"Дом","default_outbound":"proxy","rules":[{"type":"custom","domain_suffix":["example.org"],"action":"route","outbound":"direct","protocol":"tcp"}]}"#;
        let doc = Document::parse(data, "Imported").unwrap();
        for encoded in [doc.link(), doc.pretty(), b64::STANDARD.encode(data)] {
            assert_eq!(Document::parse(&encoded, "Imported").unwrap(), doc);
        }
        let legacy = Document::parse(
            r#"[{"ip_cidr":["192.0.2.0/24"],"action":"reject"}]"#,
            "Import",
        )
        .unwrap();
        assert_eq!(legacy.name(), "Import");
        assert_eq!(action(&legacy.rules()[0]), "block");
        for bad in [
            "{}",
            "[]",
            "[1]",
            "throne://route/!",
            &data.replace("\"v\":1", "\"v\":2"),
        ] {
            assert!(Document::parse(bad, "Import").is_err());
        }
    }

    #[test]
    fn locked_raw_preserves_outbound_mapping() {
        let mut doc = Document::parse(r#"{"kind":"throne-route-profile","v":1,"name":"Raw","raw":true,"prevent_modifications":true,"route":{"final":-1,"rules":[]},"outbound_names":{"15":"Lab"}}"#, "Import").unwrap();
        assert_eq!(doc.outbound(), "proxy");
        assert_eq!(doc.rules_mut(), Err(Issue::Permission));
        assert!(doc.pretty().contains("Lab"));
    }

    #[test]
    fn order_and_scope_matter() {
        let site = Target::site("cdn.example.org").unwrap();
        let mut doc = Document::new(
            "Local",
            "proxy",
            vec![site.rule("proxy", false), site.rule("direct", false)],
        )
        .unwrap();
        assert!(!doc.covered(&site));
        doc.rules_mut().unwrap().reverse();
        assert!(doc.covered(&site));
        assert!(doc.covered(&Target::inspect("www.example.org").unwrap()));
        assert!(!doc.covered(&Target::site("someexample.org").unwrap()));
        doc.rules_mut().unwrap()[0]["port"] = json!([443]);
        assert_eq!(doc.decision(&site), Decision::Conditional(0));
        assert!(!doc.covered(&site));
        let net = Target::site("192.0.2.0/24").unwrap();
        let doc = Document::new("LAN", "proxy", vec![net.rule("direct", false)]).unwrap();
        assert!(doc.covered(&Target::site("192.0.2.8").unwrap()));
        assert!(!doc.covered(&Target::site("192.0.0.0/16").unwrap()));
    }
}
