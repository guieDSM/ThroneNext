use crate::{Error, Id};
use serde::{Deserialize, Serialize};

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Runtime {
    pub profile_id: Option<Id>,
    pub route_id: Option<Id>,
    pub mixed_port: Option<u16>,
    pub system_proxy: bool,
    pub tun: bool,
    pub system_dns: bool,
    pub recovery_pending: bool,
    pub started_at: Option<i64>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Capabilities {
    pub sing_box: bool,
    pub xray: bool,
    pub system_proxy: bool,
    pub system_dns: bool,
    pub privileged: bool,
    pub protected_storage: bool,
    pub default_interface: Option<u32>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bytes {
    pub up: u64,
    pub down: u64,
}
impl Bytes {
    pub fn add_bytes(&mut self, other: Self) {
        self.up = self.up.saturating_add(other.up);
        self.down = self.down.saturating_add(other.down);
    }
    pub fn delta(self, previous: Self) -> Self {
        Self {
            up: self.up.checked_sub(previous.up).unwrap_or(self.up),
            down: self.down.checked_sub(previous.down).unwrap_or(self.down),
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Stats {
    pub at: i64,
    pub totals: Bytes,
    pub delta: Bytes,
    pub elapsed_ms: u64,
    pub connections: u32,
    pub memory_bytes: Option<u64>,
    #[serde(default)]
    pub core_memory_bytes: Option<u64>,
    #[serde(default)]
    pub core_cpu_micros: Option<u64>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Connection {
    pub id: String,
    pub network: String,
    pub destination: String,
    pub domain: String,
    pub process: String,
    pub chain: Vec<String>,
    pub bytes: Bytes,
    #[serde(default)]
    pub closed_at: Option<i64>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Hash, Deserialize, Serialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
pub enum Subject {
    Profile(Id),
    App(String),
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TrafficScope {
    Apps,
    Profiles,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficRow {
    pub subject: Subject,
    pub bytes: Bytes,
    pub last_bucket: i64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TrafficPage {
    pub rows: Vec<TrafficRow>,
    pub has_more: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Bucket {
    pub start: i64,
    pub seconds: u32,
    pub bytes: Bytes,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TestKind {
    Tcp,
    Url,
    Download,
    Upload,
    ExitIp,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TestResult {
    pub profile_id: Id,
    pub latency_ms: Option<u32>,
    pub bytes: Bytes,
    pub elapsed_ms: u64,
    pub exit_ip: Option<String>,
    pub country: Option<String>,
    pub error: Option<Error>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Selection {
    pub selected: String,
    pub members: Vec<String>,
    pub history: Vec<u32>,
    pub active_id: Option<Id>,
    pub pinned_id: Option<Id>,
    pub measurements: Vec<LiveLatency>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LiveLatency {
    pub id: Id,
    pub delay_ms: u32,
    pub measured_at: Option<String>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MemberLatency {
    pub id: Id,
    pub delay_ms: i32,
    pub age_sec: u32,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SkipReason {
    Unsupported,
    ChainMember,
    Name,
    Country,
    Unavailable,
    PoolLimit,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RejectedMember {
    pub id: Id,
    pub reason: SkipReason,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorPlan {
    pub pool: Vec<Id>,
    pub built: Vec<Id>,
    pub fresh: Vec<MemberLatency>,
    pub rejected: Vec<RejectedMember>,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SelectorUsage {
    pub id: Id,
    pub first: i64,
    pub last: i64,
    pub builds: u32,
    pub fails: u32,
    pub name: String,
}
