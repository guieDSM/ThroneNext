//! Versioned UI wire types and framed transport.
#![forbid(unsafe_code)]

mod client;
pub use client::Client;

use model::*;
use serde::{Deserialize, Serialize, de::DeserializeOwned};
use std::io::{Read, Write};
pub use throne_model as model;
use zeroize::Zeroizing;

pub const VERSION: u16 = 1;

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    #[cfg_attr(feature = "schema", schemars(range(min = 1, max = 1)))]
    pub version: u16,
    #[cfg_attr(feature = "schema", schemars(range(min = 1)))]
    pub id: u64,
    pub command: Command,
}

impl Request {
    pub fn new(id: u64, command: Command) -> Self {
        Self {
            version: VERSION,
            id,
            command,
        }
    }
}

/// Each operation is explicit. No IPC argument selects files, executables or command lines.
#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize, Serialize)]
#[serde(tag = "op", rename_all = "snake_case", deny_unknown_fields)]
pub enum Command {
    Hello {},
    Subscribe {
        topics: Vec<Topic>,
    },
    Status {},
    Migration {},
    LegacyItems {
        offset: u32,
        limit: u16,
    },
    ReadLegacy {
        item: LegacyItem,
        offset: u32,
    },
    Backups {},
    Backup {},
    Restore {
        at: i64,
        parts: Vec<BackupPart>,
    },
    Settings {},
    SetSettings {
        settings: Box<Settings>,
    },
    Groups {},
    GetGroup {
        id: Id,
    },
    SaveGroup {
        id: Option<Id>,
        group: Group,
    },
    OrderGroups {
        ids: Vec<Id>,
    },
    DeleteGroup {
        id: Id,
    },
    Profiles {
        group_id: Id,
        offset: u32,
        limit: u16,
    },
    GetProfile {
        id: Id,
    },
    SaveProfile {
        id: Option<Id>,
        group_id: Id,
        profile: Profile,
    },
    MoveProfiles {
        ids: Vec<Id>,
        group_id: Id,
    },
    OrderProfiles {
        ids: Vec<Id>,
        group_id: Id,
    },
    DeleteProfiles {
        ids: Vec<Id>,
    },
    Import {
        group_id: Id,
        data: Secret,
        replace: bool,
    },
    PreviewImport {
        data: Secret,
    },
    PreviewSource {
        data: Secret,
    },
    CopyProfiles {
        ids: Vec<Id>,
        group_id: Id,
    },
    Deduplicate {
        group_id: Id,
    },
    RemoveUnavailable {
        group_id: Id,
    },
    Export {
        ids: Vec<Id>,
        format: ExportFormat,
    },
    Refresh {
        group_id: Id,
    },
    Routes {},
    RuleSets {},
    InstallRuleSet {
        source: RuleSetSource,
        sha256: String,
    },
    RemoveRuleSet {
        sha256: String,
    },
    GetRoute {
        id: Id,
    },
    SaveRoute {
        id: Option<Id>,
        route: Box<Route>,
    },
    DeleteRoute {
        id: Id,
    },
    ImportRoute {
        data: Secret,
    },
    PreviewRoute {
        data: Secret,
    },
    ExportRoute {
        id: Id,
        link: bool,
    },
    RefreshRoute {
        id: Id,
    },
    Explain {
        route_id: Id,
        probe: Box<Probe>,
    },
    Exceptions {
        route_ids: Vec<Id>,
        entries: Vec<String>,
        remove: bool,
    },
    Capture {
        enabled: bool,
        site: Option<String>,
    },
    Validate {
        start: Start,
    },
    Start {
        start: Start,
    },
    Stop {},
    Recover {},
    Stats {},
    Connections {
        offset: u32,
        limit: u16,
    },
    History {
        subject: Subject,
        from: i64,
        until: i64,
    },
    Traffic {
        scope: TrafficScope,
        from: i64,
        until: i64,
        offset: u32,
        limit: u16,
    },
    ResetTraffic {
        profile_id: Id,
    },
    Test {
        ids: Vec<Id>,
        kind: TestKind,
        url: Option<Secret>,
    },
    Cancel {
        job_id: u64,
    },
    Selector {},
    SelectorPlan {
        profile_id: Id,
    },
    SelectorHistory {
        profile_id: Id,
    },
    Select {
        member: Id,
    },
    Recheck {},
    WireguardKeys {},
    OtpList {},
    OrderOtp {
        ids: Vec<Id>,
    },
    OtpSave {
        id: Option<Id>,
        entry: Otp,
    },
    OtpImport {
        data: Secret,
    },
    OtpImportBatch {
        data: Secret,
    },
    OtpExportBatch {
        ids: Vec<Id>,
        format: OtpFormat,
    },
    OtpExport {
        id: Id,
    },
    OtpCode {
        id: Id,
    },
    OtpDelete {
        id: Id,
    },
    Shutdown {},
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ExportFormat {
    Json,
    Links,
    Base64,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Topic {
    State,
    Log,
    Stats,
    Jobs,
    Capture,
    Catalog,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize, Serialize)]
#[serde(tag = "type", rename_all = "snake_case", deny_unknown_fields)]
pub enum Frame {
    Response { id: u64, result: Reply },
    Error { id: u64, code: Error },
    Event { sequence: u64, event: Event },
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Reply {
    Hello {
        version: u16,
        max_frame: usize,
        capabilities: Capabilities,
    },
    Ok,
    Id(Id),
    Ids(Vec<Id>),
    Job(u64),
    Status(Runtime),
    Migration(Option<Migration>),
    LegacyItems(Vec<LegacyItem>),
    LegacyChunk(LegacyChunk),
    Backups(Vec<BackupInfo>),
    Backup(BackupInfo),
    Settings(Box<Settings>),
    Groups(Vec<GroupInfo>),
    Group(Group),
    Profiles(Vec<ProfileInfo>),
    Profile(Profile),
    Changes(Changes),
    Preview(Vec<Preview>),
    Sources(Vec<Source>),
    Export(Secret),
    Routes(Vec<RouteInfo>),
    RuleSets(Vec<RuleSetInfo>),
    Route(Box<Route>),
    Decision(Decision),
    Stats(Stats),
    Connections(Vec<Connection>),
    History(Vec<Bucket>),
    Traffic(TrafficPage),
    Selection(Selection),
    SelectorPlan(SelectorPlan),
    SelectorHistory(Vec<SelectorUsage>),
    Keys(KeyPair),
    OtpList(Vec<OtpInfo>),
    Code(OtpCode),
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Preview {
    pub name: String,
    pub kind: Protocol,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub name: String,
    pub url: Secret,
    pub route: bool,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(
    tag = "kind",
    content = "data",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum Event {
    State(Runtime),
    Log {
        at: i64,
        level: Level,
        message: Log,
        code: Option<Error>,
    },
    Stats(Stats),
    Test {
        job_id: u64,
        result: TestResult,
    },
    Finished {
        job_id: u64,
        error: Option<Error>,
        changes: Option<Changes>,
    },
    Capture(Capture),
    Catalog,
}
impl Event {
    pub fn topic(&self) -> Topic {
        match self {
            Self::State(_) => Topic::State,
            Self::Log { .. } => Topic::Log,
            Self::Stats(_) => Topic::Stats,
            Self::Test { .. } | Self::Finished { .. } => Topic::Jobs,
            Self::Capture(_) => Topic::Capture,
            Self::Catalog => Topic::Catalog,
        }
    }
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    Info,
    Warn,
    Error,
}

#[cfg_attr(feature = "schema", derive(schemars::JsonSchema))]
#[derive(Clone, Copy, Debug, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Log {
    Started,
    Stopped,
    EngineFailure,
    Recovery,
    Refresh,
    RuleSet,
    Probe,
    Storage,
    Monitoring,
    Capture,
}

/// Inherited anonymous pipes give the UI exclusive access. Require a versioned
/// greeting and unique, increasing IDs even when the caller uses an in-memory pipe.
#[derive(Default)]
pub struct Session {
    last: u64,
}

impl Session {
    pub fn accept(&mut self, request: &Request) -> Result<()> {
        if request.version != VERSION {
            return Err(Error::VersionMismatch);
        }
        if request.id <= self.last {
            return Err(Error::Conflict);
        }
        if self.last == 0 && !matches!(request.command, Command::Hello {}) {
            return Err(Error::HandshakeRequired);
        }
        if self.last != 0 && matches!(request.command, Command::Hello {}) {
            return Err(Error::Conflict);
        }
        self.last = request.id;
        Ok(())
    }
}

pub fn read<T: DeserializeOwned>(r: &mut impl Read) -> Result<Option<T>> {
    let mut header = [0u8; 4];
    loop {
        match r.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::Io),
        }
    }
    r.read_exact(&mut header[1..])
        .map_err(|_| Error::InvalidFrame)?;
    let size = u32::from_le_bytes(header) as usize;
    if !(1..=MAX_FRAME).contains(&size) {
        return Err(Error::InvalidFrame);
    }
    let mut bytes = Zeroizing::new(Vec::with_capacity(size.min(4096)));
    let mut limited = r.by_ref().take(size as u64);
    let mut chunk = Zeroizing::new([0u8; 8192]);
    while bytes.len() < size {
        match limited.read(&mut *chunk) {
            Ok(0) => return Err(Error::InvalidFrame),
            Ok(n) => bytes.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::InvalidFrame),
        }
    }
    let value = strict_json(&bytes, MAX_FRAME).map_err(|_| Error::InvalidFrame)?;
    serde_json::from_value(value)
        .map(Some)
        .map_err(|_| Error::InvalidFrame)
}

pub fn write<T: Serialize>(w: &mut impl Write, message: &T) -> Result<()> {
    write_bytes(w, &encode(message)?)
}

fn encode<T: Serialize>(message: &T) -> Result<Zeroizing<Vec<u8>>> {
    let buf = Zeroizing::new(serde_json::to_vec(message).map_err(|_| Error::InvalidFrame)?);
    if buf.len() > MAX_FRAME {
        return Err(Error::LimitExceeded);
    }
    Ok(buf)
}

fn write_bytes(w: &mut impl Write, buf: &[u8]) -> Result<()> {
    w.write_all(&(buf.len() as u32).to_le_bytes())
        .and_then(|_| w.write_all(buf))
        .and_then(|_| w.flush())
        .map_err(|_| Error::Io)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn start_must_identify_the_profile_even_when_zero_is_a_valid_id() {
        assert!(serde_json::from_str::<Command>(r#"{"op":"start","start":{}}"#).is_err());
        assert!(
            serde_json::from_str::<Command>(r#"{"op":"start","start":{"profile_id":0}}"#).is_ok()
        );
    }

    #[test]
    fn greeting_and_replay() {
        let req = Request::new(10, Command::Hello {});
        let mut bytes = Vec::new();
        write(&mut bytes, &req).unwrap();
        assert_eq!(
            &bytes[4..],
            br#"{"version":1,"id":10,"command":{"op":"hello"}}"#
        );
        let req: Request = read(&mut bytes.as_slice()).unwrap().unwrap();
        let mut s = Session::default();
        assert_eq!(
            s.accept(&Request::new(1, Command::Status {})),
            Err(Error::HandshakeRequired)
        );
        s.accept(&req).unwrap();
        assert_eq!(s.accept(&req), Err(Error::Conflict));
        assert_eq!(
            s.accept(&Request::new(11, Command::Hello {})),
            Err(Error::Conflict)
        );
        s.accept(&Request::new(11, Command::Status {})).unwrap();
    }

    #[test]
    fn reject_truncated_large_duplicate_and_unknown_fields() {
        assert!(read::<Request>(&mut &[][..]).unwrap().is_none());
        for data in [vec![1], vec![255; 4], vec![0; 4], vec![2, 0, 0, 0, b'{']] {
            assert!(matches!(
                read::<Request>(&mut data.as_slice()),
                Err(Error::InvalidFrame)
            ));
        }
        for data in [
            r#"{"version":1,"id":2,"command":{"op":"shutdown","path":"x"}}"#,
            r#"{"version":1,"id":1,"id":2,"command":{"op":"hello"}}"#,
            r#"{"version":1,"id":2,"command":{"op":"exec"}}"#,
        ] {
            let bytes = [
                (data.len() as u32).to_le_bytes().as_slice(),
                data.as_bytes(),
            ]
            .concat();
            assert!(read::<Request>(&mut bytes.as_slice()).is_err(), "{data}");
        }
    }

    #[test]
    fn distinguishes_replies_and_unsolicited_messages() {
        let mut buf = Vec::new();
        write(
            &mut buf,
            &Frame::Event {
                sequence: 9,
                event: Event::Catalog,
            },
        )
        .unwrap();
        write(
            &mut buf,
            &Frame::Response {
                id: 3,
                result: Reply::Ok,
            },
        )
        .unwrap();
        let mut r = buf.as_slice();
        assert!(matches!(
            read(&mut r),
            Ok(Some(Frame::Event { sequence: 9, .. }))
        ));
        assert!(matches!(
            read(&mut r),
            Ok(Some(Frame::Response { id: 3, .. }))
        ));
    }
}
