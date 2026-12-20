use crate::{Id, Secret};
use ipnet::IpNet;
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Action {
    #[default]
    Route,
    Bypass,
    Reject,
    RouteOptions,
    Sniff,
    Resolve,
    HijackDns,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Builtin {
    #[default]
    Proxy,
    Direct,
    Block,
    WarpBypass,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Target {
    Builtin(Builtin),
    Profile(Id),
}

impl Target {
    pub const DIRECT: Self = Self::Builtin(Builtin::Direct);
    pub const PROXY: Self = Self::Builtin(Builtin::Proxy);
    pub const BLOCK: Self = Self::Builtin(Builtin::Block);
    pub const WARP: Self = Self::Builtin(Builtin::WarpBypass);

    pub fn from_legacy(id: Id) -> crate::Result<Self> {
        match id {
            -1 => Ok(Self::PROXY),
            -2 => Ok(Self::DIRECT),
            -3 => Ok(Self::BLOCK),
            -5 => Ok(Self::WARP),
            0.. => Ok(Self::Profile(id)),
            _ => Err(crate::Error::InvalidRoute),
        }
    }
    pub fn tag(self) -> String {
        match self {
            Self::PROXY => "proxy".into(),
            Self::DIRECT => "direct".into(),
            Self::BLOCK => "block".into(),
            Self::WARP => "warp-bypass".into(),
            Self::Profile(id) => format!("profile-{id}"),
        }
    }
}
impl Default for Target {
    fn default() -> Self {
        Self::PROXY
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Logic {
    And,
    Or,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Rule {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: String,
    pub mode: Option<Logic>,
    pub rules: Vec<Rule>,
    pub action: Action,
    pub outbound: Option<Target>,
    pub invert: bool,
    pub ip_version: Option<u8>,
    pub network: Vec<String>,
    pub protocol: Vec<String>,
    pub inbound: Vec<String>,
    pub domain: Vec<String>,
    pub domain_suffix: Vec<String>,
    pub domain_keyword: Vec<String>,
    pub domain_regex: Vec<String>,
    #[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
    pub ip_cidr: Vec<IpNet>,
    pub ip_is_private: bool,
    #[cfg_attr(feature = "schema", schemars(with = "Vec<String>"))]
    pub source_ip_cidr: Vec<IpNet>,
    pub source_ip_is_private: bool,
    pub port: Vec<u16>,
    pub port_range: Vec<String>,
    pub source_port: Vec<u16>,
    pub source_port_range: Vec<String>,
    pub process_name: Vec<String>,
    pub process_path: Vec<String>,
    pub process_path_regex: Vec<String>,
    pub wifi_ssid: Vec<String>,
    pub wifi_bssid: Vec<String>,
    pub rule_set: Vec<String>,
    pub override_address: Option<String>,
    pub override_port: Option<u16>,
    pub reject_method: Option<String>,
    pub no_drop: bool,
    pub sniffer: Vec<String>,
    pub override_destination: bool,
    pub strategy: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSet {
    pub tag: String,
    /// Packaged or content-addressed file. Empty for a pending legacy download.
    pub file: String,
    /// Untrusted import hint for the editor, never an instruction to download.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Secret>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Serialize, Deserialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RuleSetSource {
    Https(Secret),
    Base64(Secret),
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct RuleSetInfo {
    pub file: String,
    pub bytes: u64,
    pub managed: bool,
}

impl RuleSet {
    pub fn managed_file(sha256: &str) -> crate::Result<String> {
        if sha256.len() != 64
            || !sha256
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(crate::Error::InvalidInput);
        }
        Ok(format!("managed-{sha256}.srs"))
    }

    pub fn digest(file: &str) -> Option<&str> {
        let sha256 = file.strip_prefix("managed-")?.strip_suffix(".srs")?;
        Self::managed_file(sha256).ok()?;
        Some(sha256)
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Route {
    pub name: String,
    pub default_outbound: Target,
    pub rules: Vec<Rule>,
    pub rule_set: Vec<RuleSet>,
    pub raw: bool,
    pub prevent_modifications: bool,
    pub find_process: Option<bool>,
    pub auto_detect_interface: Option<bool>,
    pub remote_url: Option<Secret>,
    pub auto_update: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RouteInfo {
    pub id: Id,
    pub name: String,
    pub count: u32,
    pub raw: bool,
    pub remote: bool,
    pub last_update: i64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Probe {
    pub domain: Option<String>,
    pub ip: Option<IpAddr>,
    pub port: Option<u16>,
    pub source_ip: Option<IpAddr>,
    pub source_port: Option<u16>,
    pub process_name: Option<String>,
    pub process_path: Option<String>,
    pub network: Option<String>,
    pub protocol: Option<String>,
    pub inbound: Option<String>,
    pub wifi_ssid: Option<String>,
    pub wifi_bssid: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Decision {
    pub index: Option<usize>,
    pub target: Option<Target>,
    pub action: Action,
    /// Indexes of earlier rules that could match with additional context.
    pub conditional: Vec<usize>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub site: String,
    pub events: Vec<CaptureIssue>,
    #[serde(default)]
    pub observed: Vec<String>,
    pub blocked: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CaptureIssue {
    pub host: String,
    pub reason: Reason,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Reason {
    HtmlError,
    HttpError,
    NetworkError,
}
