use crate::{Id, Secret};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Socks,
    Http,
    Shadowsocks,
    Trojan,
    Vmess,
    Vless,
    Hysteria,
    Hysteria2,
    Tuic,
    Anytls,
    Mieru,
    Naive,
    Juicity,
    Trusttunnel,
    Shadowtls,
    Wireguard,
    Tailscale,
    Ssh,
    Direct,
    Xray,
    Chain,
    Autoselector,
    SingConfig,
    XrayConfig,
}

impl Protocol {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Shadowsocks => "shadowsocks",
            Self::Trojan => "trojan",
            Self::Vmess => "vmess",
            Self::Vless => "vless",
            Self::Hysteria => "hysteria",
            Self::Hysteria2 => "hysteria2",
            Self::Tuic => "tuic",
            Self::Anytls => "anytls",
            Self::Mieru => "mieru",
            Self::Naive => "naive",
            Self::Juicity => "juicity",
            Self::Trusttunnel => "trusttunnel",
            Self::Shadowtls => "shadowtls",
            Self::Wireguard => "wireguard",
            Self::Tailscale => "tailscale",
            Self::Ssh => "ssh",
            Self::Direct => "direct",
            Self::Xray => "xray",
            Self::Chain => "chain",
            Self::Autoselector => "autoselector",
            Self::SingConfig => "singconfig",
            Self::XrayConfig => "xrayconfig",
        }
    }
}

/// The only representation containing engine credentials. Never used in a list or event.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, PartialEq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub name: String,
    pub kind: Protocol,
    /// Engine-specific object. Semantic validation depends on the protocol.
    #[cfg_attr(
        feature = "schema",
        schemars(with = "std::collections::BTreeMap<String,Value>")
    )]
    pub settings: Value,
}

impl fmt::Debug for Profile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Profile")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Group {
    pub name: String,
    pub archived: bool,
    pub subscription: Option<Secret>,
    pub skip_auto_update: bool,
    pub auto_clear_unavailable: bool,
    pub front: Option<Id>,
    pub landing: Option<Id>,
    pub hwid: Option<Secret>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Quota {
    pub upload: Option<u64>,
    pub download: Option<u64>,
    pub total: Option<u64>,
    pub expires_at: Option<i64>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct GroupInfo {
    pub id: Id,
    pub name: String,
    pub archived: bool,
    pub subscribed: bool,
    pub last_update: i64,
    pub count: u32,
    pub quota: Quota,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileInfo {
    pub id: Id,
    pub group_id: Id,
    pub name: String,
    pub kind: Protocol,
    pub server: Option<String>,
    pub port: Option<u16>,
    pub latency_ms: Option<i32>,
    pub latency_at: i64,
    pub upload: u64,
    pub download: u64,
    pub country: Option<String>,
    pub exit_ip: Option<String>,
    pub download_bps: Option<u64>,
    pub upload_bps: Option<u64>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    pub added: Vec<Id>,
    pub updated: Vec<Id>,
    pub removed: Vec<Id>,
    pub unchanged: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Migration {
    pub groups: u32,
    pub profiles: u32,
    pub routes: u32,
    pub quarantined: u32,
    pub traffic_rows: u64,
    pub otp: u32,
    pub settings: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum LegacyCategory {
    Group,
    GroupLinks,
    Profile,
    Route,
    Otp,
    Selector,
    Settings,
    ConfigMeta,
    AppMeta,
}

impl LegacyCategory {
    pub fn quarantined(self) -> bool {
        matches!(
            self,
            Self::Group | Self::GroupLinks | Self::Profile | Self::Route | Self::Otp
        )
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LegacyItem {
    pub category: LegacyCategory,
    pub source_id: Id,
}

/// A UTF-8 fragment of authenticated JSON. Offsets are in bytes.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LegacyChunk {
    pub data: Secret,
    pub next: Option<u32>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, Eq, PartialEq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum BackupPart {
    Profiles,
    Routes,
    Settings,
    Traffic,
    Otp,
}
impl BackupPart {
    pub const ALL: [Self; 5] = [
        Self::Profiles,
        Self::Routes,
        Self::Settings,
        Self::Traffic,
        Self::Otp,
    ];
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BackupInfo {
    pub at: i64,
    pub bytes: u64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Otp {
    pub name: String,
    pub issuer: String,
    pub secret: Secret,
    pub algorithm: OtpAlgorithm,
    pub kind: OtpKind,
    pub digits: u8,
    pub period: u32,
    pub counter: u64,
}

impl Default for Otp {
    fn default() -> Self {
        Self {
            name: String::new(),
            issuer: String::new(),
            secret: Secret::default(),
            algorithm: OtpAlgorithm::default(),
            kind: OtpKind::default(),
            digits: 6,
            period: 30,
            counter: 0,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtpAlgorithm {
    #[default]
    Sha1,
    Sha256,
    Sha512,
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum OtpKind {
    #[default]
    Totp,
    Hotp,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OtpFormat {
    Links,
    Json,
    Migration,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OtpInfo {
    pub id: Id,
    pub name: String,
    pub issuer: String,
    pub kind: OtpKind,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OtpCode {
    pub code: Secret,
    pub remaining: Option<u32>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct KeyPair {
    pub private: Secret,
    pub public: String,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectorMode {
    #[default]
    Urltest,
    Throne,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BalanceMode {
    #[default]
    Rotate,
    Connection,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Selector {
    pub mode: SelectorMode,
    pub gid: Id,
    pub name_filter: String,
    pub country_filter: String,
    pub exclude_unavailable: bool,
    pub pool_cap: usize,
    pub build_limit: usize,
    pub result_validity_mins: u32,
    pub interval_sec: u32,
    pub tolerance_ms: u16,
    pub test_url: String,
    pub pinned_id: Option<Id>,
    pub interrupt_on_switch: bool,
    pub connectivity_url: String,
    pub bench_interval_sec: u32,
    pub watch_interval_sec: u32,
    pub active_size: u16,
    pub sampling: u16,
    pub max_rtt_ms: u32,
    pub expected: u16,
    pub dial_retries: u8,
    pub balance: bool,
    pub balance_mode: BalanceMode,
    pub balance_interval_sec: u32,
}

impl Default for Selector {
    fn default() -> Self {
        Self {
            mode: SelectorMode::Urltest,
            gid: 0,
            name_filter: String::new(),
            country_filter: String::new(),
            exclude_unavailable: true,
            pool_cap: 1000,
            build_limit: 300,
            result_validity_mins: 1440,
            interval_sec: 300,
            tolerance_ms: 300,
            test_url: String::new(),
            pinned_id: None,
            interrupt_on_switch: true,
            connectivity_url: String::new(),
            bench_interval_sec: 600,
            watch_interval_sec: 15,
            active_size: 8,
            sampling: 10,
            max_rtt_ms: 0,
            expected: 3,
            dial_retries: 2,
            balance: false,
            balance_mode: BalanceMode::Rotate,
            balance_interval_sec: 30,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stack {
    #[default]
    System,
    Gvisor,
    Mixed,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsStrategy {
    Auto,
    #[default]
    PreferIpv4,
    PreferIpv6,
    Ipv4Only,
    Ipv6Only,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DnsFinal {
    Direct,
    #[default]
    Remote,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DnsAnswer {
    /// Domain selectors use the same syntax as routing exceptions.
    pub selectors: Vec<String>,
    pub ipv4: Option<std::net::Ipv4Addr>,
    pub ipv6: Option<std::net::Ipv6Addr>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Dns {
    pub direct: String,
    pub remote: String,
    pub final_server: DnsFinal,
    pub route_rules: bool,
    pub answers: Vec<DnsAnswer>,
    pub strategy: DnsStrategy,
    pub cache_capacity: u32,
    pub disable_expire: bool,
    pub reverse_mapping: bool,
    pub fake_ip: bool,
    pub listen_port: Option<u16>,
}
impl Default for Dns {
    fn default() -> Self {
        Self {
            direct: "local".into(),
            remote: "https://8.8.8.8/dns-query".into(),
            final_server: DnsFinal::default(),
            route_rules: true,
            answers: Vec::new(),
            strategy: DnsStrategy::default(),
            cache_capacity: 65536,
            disable_expire: false,
            reverse_mapping: false,
            fake_ip: false,
            listen_port: None,
        }
    }
}
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Tun {
    pub ipv4: String,
    pub ipv6: Option<String>,
    pub stack: Stack,
    pub mtu: u16,
    pub strict: bool,
    pub auto_redirect: bool,
    pub bypass_private: bool,
    pub bypass_direct: bool,
}
impl Default for Tun {
    fn default() -> Self {
        Self {
            ipv4: "172.28.0.1/24".into(),
            ipv6: None,
            stack: Stack::System,
            mtu: 1500,
            strict: true,
            auto_redirect: false,
            bypass_private: true,
            bypass_direct: false,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MixedAuth {
    pub username: Secret,
    pub password: Secret,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Ntp {
    pub server: String,
    pub port: u16,
    pub interval_secs: u32,
    pub via_proxy: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CustomFragment {
    pub size_bytes: [u16; 2],
    pub sleep_ms: [u16; 2],
}

/// Defaults for sing-box outbounds with TLS enabled. An explicit per-profile
/// boolean, including false, always wins over the matching default.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct TlsDefaults {
    pub fingerprint: Option<String>,
    pub fragment: bool,
    pub custom_fragment: Option<CustomFragment>,
    pub mixedcase_sni: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Settings {
    pub mixed_enabled: bool,
    /// 0 selects an ephemeral port at start.
    pub mixed_port: u16,
    pub mixed_auth: Option<MixedAuth>,
    pub dns: Dns,
    pub ntp: Option<Ntp>,
    pub mozilla_certs: bool,
    pub tls: TlsDefaults,
    /// Optional SRS file for the built-in advertising filter.
    pub adblock: Option<String>,
    pub tun: Tun,
    pub stats: bool,
    pub retention_days: u16,
    pub refresh_minutes: u32,
    pub route_refresh_minutes: u32,
    pub test_timeout_ms: u32,
    pub test_concurrency: u8,
    pub test_url: String,
    pub warp: Option<Id>,
    pub bypass: Vec<String>,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            mixed_enabled: true,
            mixed_port: 2080,
            mixed_auth: None,
            dns: Dns::default(),
            ntp: None,
            mozilla_certs: false,
            tls: TlsDefaults::default(),
            adblock: None,
            tun: Tun::default(),
            stats: true,
            retention_days: 90,
            refresh_minutes: 360,
            route_refresh_minutes: 0,
            test_timeout_ms: 7000,
            test_concurrency: 8,
            test_url: "https://www.gstatic.com/generate_204".into(),
            warp: None,
            bypass: vec![
                "<local>".into(),
                "localhost".into(),
                "127.*".into(),
                "[::1]".into(),
            ],
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Start {
    pub profile_id: Id,
    pub route_id: Option<Id>,
    #[serde(default)]
    pub system_proxy: bool,
    #[serde(default)]
    pub tun: bool,
    #[serde(default)]
    pub system_dns: bool,
}
