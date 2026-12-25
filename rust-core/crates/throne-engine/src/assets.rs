//! Content-addressed user rule sets are distinct from the read-only package.
use crate::{ChildProcess, Engines, Kind, ProcessGroup};
use flate2::{Decompress, FlushDecompress, Status};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use throne_model::*;
use throne_sys::{StateDir, check_dir, checked_file};

const BAD: Error = Error::InvalidConfig;
const MAX_UNPACKED: u64 = 128 * 1024 * 1024;
const STORE_LIMIT: u64 = 256 * 1024 * 1024;
const FILE_LIMIT: usize = 512;

fn stopped(cancel: &AtomicBool) -> Result<()> {
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    Ok(())
}

// Check the zlib end marker and checksum, not only a successful short read.
// The binary rule grammar is checked separately by the selected sing-box.
fn envelope(bytes: &[u8], cancel: &AtomicBool, max_unpacked: u64) -> Result<()> {
    if !bytes.starts_with(b"SRS") || !matches!(bytes.get(3), Some(1..=5)) {
        return Err(BAD);
    }
    let compressed = &bytes[4..];
    let mut zlib = Decompress::new(true);
    let mut buf = [0u8; 32768];
    let mut header = [0; 3];
    loop {
        stopped(cancel)?;
        let pos = zlib.total_in() as usize;
        let written = zlib.total_out() as usize;
        let status = zlib
            .decompress(&compressed[pos..], &mut buf, FlushDecompress::None)
            .map_err(|_| BAD)?;
        if zlib.total_out() > max_unpacked {
            return Err(Error::LimitExceeded);
        }
        if written < header.len() {
            let end = header.len().min(zlib.total_out() as usize);
            header[written..end].copy_from_slice(&buf[..end - written]);
        }
        if status == Status::StreamEnd {
            if zlib.total_in() as usize != compressed.len() {
                return Err(BAD);
            }
            break;
        }
        if pos == zlib.total_in() as usize && written == zlib.total_out() as usize {
            return Err(BAD);
        }
    }
    let mut count = 0u64;
    for (i, b) in header.into_iter().enumerate() {
        count |= u64::from(b & 127) << (i * 7);
        if b & 128 == 0 {
            if count == 0 || count > 100_000 || zlib.total_out() < 1 + i as u64 + 3 * count {
                return Err(BAD);
            }
            return Ok(());
        }
    }
    Err(Error::LimitExceeded)
}

fn check_file(path: &Path, digest: Option<&str>, cancel: &AtomicBool) -> Result<u64> {
    checked_file(path)?;
    let native = host_path(path)?;
    let mut file = File::open(&native).map_err(|_| Error::Io)?;
    let size = file.metadata().map_err(|_| Error::Io)?.len();
    let max = if digest.is_some() {
        MAX_ASSET as u64
    } else {
        64 * 1024 * 1024
    };
    if size == 0 || size > max {
        return Err(Error::LimitExceeded);
    }
    if let Some(expected) = digest {
        let mut hash = Sha256::new();
        let mut buf = [0u8; 32768];
        let mut remaining = size;
        loop {
            stopped(cancel)?;
            let n = file.read(&mut buf).map_err(|_| Error::Io)?;
            if n == 0 {
                break;
            }
            remaining = remaining.checked_sub(n as u64).ok_or(BAD)?;
            hash.update(&buf[..n]);
        }
        if remaining != 0 || format!("{:x}", hash.finalize()) != expected {
            return Err(BAD);
        }
    }
    Ok(size)
}

fn list(dir: &Path, managed: bool, out: &mut Vec<RuleSetInfo>) -> Result<()> {
    let dir_native = host_path(dir)?;
    if !dir_native.try_exists().map_err(|_| Error::Io)? {
        return Ok(());
    }
    check_dir(dir)?;
    for (i, entry) in fs::read_dir(&dir_native)
        .map_err(|_| Error::Io)?
        .enumerate()
    {
        if i >= 4096 {
            return Err(Error::LimitExceeded);
        }
        let entry = entry.map_err(|_| Error::Io)?;
        let Ok(file) = entry.file_name().into_string() else {
            continue;
        };
        if throne_routing::asset_name(&file).is_err() || RuleSet::digest(&file).is_some() != managed
        {
            continue;
        }
        if out.len() >= 2 * FILE_LIMIT {
            return Err(Error::LimitExceeded);
        }
        let file_path = dir.join(&file);
        checked_file(&file_path)?;
        let bytes = host_path(&file_path)?
            .metadata()
            .map_err(|_| Error::Io)?
            .len();
        out.push(RuleSetInfo {
            file,
            managed,
            bytes,
        });
    }
    Ok(())
}

/// A failed or cancelled install only drops a temporary file. The owner commits
/// a completed job after checking cancellation on its own event loop.
pub struct PendingRuleSet {
    state: StateDir,
    temp: tempfile::TempPath,
    digest: String,
}
impl PendingRuleSet {
    pub fn publish(self) -> Result<()> {
        let dir = self.state.rule_store()?;
        let file = RuleSet::managed_file(&self.digest)?;
        let dest = dir.join(file);
        let dest_native = host_path(&dest)?;
        if dest_native.try_exists().map_err(|_| Error::Io)? {
            return Err(Error::Conflict);
        }
        let mut installed = Vec::new();
        list(&dir, true, &mut installed)?;
        let temp_logical = dir.join(self.temp.file_name().ok_or(Error::Io)?);
        let size = check_file(&temp_logical, Some(&self.digest), &AtomicBool::new(false))?;
        let total = installed
            .iter()
            .fold(size, |total, info| total.saturating_add(info.bytes));
        if installed.len() >= FILE_LIMIT || total > STORE_LIMIT {
            return Err(Error::LimitExceeded);
        }
        self.temp
            .persist_noclobber(&dest_native)
            .map_err(|_| Error::Io)
    }
}

impl Engines {
    pub fn rule_sets(&self) -> Result<Vec<RuleSetInfo>> {
        let mut all = Vec::new();
        list(&self.root.join("rules"), false, &mut all)?;
        if let Some(state) = &self.state {
            list(&state.rule_store()?, true, &mut all)?;
        }
        all.sort_unstable_by(|a, b| a.file.cmp(&b.file));
        Ok(all)
    }

    pub fn remove_rule_set(&self, digest: &str) -> Result<()> {
        let file = RuleSet::managed_file(digest)?;
        let path = self
            .state
            .as_ref()
            .ok_or(Error::Unavailable)?
            .rule_store()?
            .join(file);
        checked_file(&path)?;
        fs::remove_file(host_path(&path)?).map_err(|_| Error::Io)
    }

    pub fn stage_rule_set(
        &self,
        source: RuleSetSource,
        digest: String,
        cancel: &AtomicBool,
    ) -> Result<PendingRuleSet> {
        let file = RuleSet::managed_file(&digest)?;
        stopped(cancel)?;
        let exe = self.executable(Kind::Sing)?;
        let state = self.state.as_ref().ok_or(Error::Unavailable)?.clone();
        let dir = state.rule_store()?;
        if host_path(&dir.join(file))?
            .try_exists()
            .map_err(|_| Error::Io)?
        {
            return Err(Error::Conflict);
        }
        let data = match source {
            RuleSetSource::Base64(raw) => decode64(&raw.0)?,
            RuleSetSource::Https(url) => throne_net::download_asset(&url, cancel)?,
        };
        if data.len() > MAX_ASSET || format!("{:x}", Sha256::digest(&data)) != digest {
            return Err(BAD);
        }
        envelope(&data, cancel, MAX_UNPACKED)?;
        let mut temp = tempfile::Builder::new()
            .prefix("stage-")
            .suffix(".tmp")
            .rand_bytes(24)
            .tempfile_in(host_path(&dir)?)
            .map_err(|_| Error::Io)?;
        temp.write_all(&data)
            .and_then(|_| temp.as_file().sync_all())
            .map_err(|_| Error::Io)?;
        drop(data);
        let temp = temp.into_temp_path();
        let temp_logical = dir.join(temp.file_name().ok_or(Error::Io)?);
        checked_file(&temp_logical)?;
        let plan = json!({"log":{"disabled":true},"route":{
            "rule_set":[{"type":"local","format":"binary","tag":"candidate","path":temp_logical.to_str().ok_or(BAD)?}],
            "rules":[{"rule_set":["candidate"],"action":"reject"}]
        }});
        let deadline = Instant::now() + Duration::from_secs(15);
        let job = ProcessGroup::validation()?;
        stopped(cancel)?;
        let mut child = ChildProcess::spawn(&exe, Kind::Sing, true, &job)?;
        child.send_config(&plan, deadline, cancel)?;
        child.check_exit(deadline, cancel)?;
        stopped(cancel)?;
        Ok(PendingRuleSet {
            state,
            temp,
            digest,
        })
    }

    pub(super) fn resolve_assets(&self, config: &mut Value, cancel: &AtomicBool) -> Result<()> {
        let Some(sets) = config["route"]
            .get_mut("rule_set")
            .and_then(Value::as_array_mut)
        else {
            return Ok(());
        };
        let mut checked = std::collections::HashMap::<String, (PathBuf, u64)>::new();
        let mut total = 0u64;
        for set in sets {
            let name = set["path"]
                .as_str()
                .and_then(|s| s.strip_prefix("rules/"))
                .ok_or(BAD)?;
            throne_routing::asset_name(name)?;
            let (file, bytes) = if let Some(existing) = checked.get(name) {
                existing
            } else {
                let digest = RuleSet::digest(name);
                let dir = if digest.is_some() {
                    self.state
                        .as_ref()
                        .ok_or(Error::Unavailable)?
                        .rule_store()?
                } else {
                    self.root.join("rules")
                };
                let path = dir.join(name);
                let bytes = check_file(&path, digest, cancel)?;
                checked.entry(name.into()).or_insert((path, bytes))
            };
            total = total.saturating_add(*bytes);
            if total > STORE_LIMIT {
                return Err(Error::LimitExceeded);
            }
            let path = file.to_str().ok_or(Error::PermissionDenied)?;
            if path.contains('$') {
                return Err(Error::PermissionDenied);
            }
            set["path"] = path.into();
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn envelope(bytes: &[u8], stop: &AtomicBool) -> Result<()> {
        super::envelope(bytes, stop, MAX_UNPACKED)
    }
    #[test]
    fn bounded_inflation_and_abandoned_staging() {
        let encoded = pack(&[1; 131072]);
        assert_eq!(
            super::envelope(&encoded, &AtomicBool::new(false), 65536),
            Err(Error::LimitExceeded)
        );
        let tmp = tempfile::tempdir().unwrap();
        let state = StateDir::open(tmp.path()).unwrap();
        let dir = state.rule_store().unwrap();
        let temp = tempfile::NamedTempFile::new_in(&dir)
            .unwrap()
            .into_temp_path();
        let stage = PendingRuleSet {
            temp,
            state,
            digest: "a".repeat(64),
        };
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 1);
        drop(stage);
        assert_eq!(std::fs::read_dir(&dir).unwrap().count(), 0);
    }
    fn pack(unpacked: &[u8]) -> Vec<u8> {
        let mut writer =
            flate2::write::ZlibEncoder::new(b"SRS\x02".to_vec(), flate2::Compression::fast());
        writer.write_all(unpacked).unwrap();
        writer.finish().unwrap()
    }
    #[test]
    fn streams_need_a_known_version_nonempty_count_and_exact_end() {
        let stop = AtomicBool::new(false);
        let body = pack(&[1, 0, 255, 0]);
        envelope(&body, &stop).unwrap();
        for n in 0..body.len() {
            assert!(envelope(&body[..n], &stop).is_err());
        }
        let mut appended = body.clone();
        appended.push(0);
        assert!(envelope(&appended, &stop).is_err());
        let mut broken = body.clone();
        *broken.last_mut().unwrap() ^= 1;
        assert!(envelope(&broken, &stop).is_err());
        broken[3] = 6;
        assert!(envelope(&broken, &stop).is_err());
        for header in [&[0u8; 4][..], &[128, 128, 128, 0, 1], &[2, 0, 0, 0]] {
            assert!(envelope(&pack(header), &stop).is_err());
        }
        assert_eq!(
            envelope(&body, &AtomicBool::new(true)),
            Err(Error::Cancelled)
        );
    }

    #[test]
    fn only_canonical_lowercase_digests_address_private_assets() {
        let pin = "ab".repeat(32);
        let file = RuleSet::managed_file(&pin).unwrap();
        assert_eq!(RuleSet::digest(&file), Some(pin.as_str()));
        for bad in [
            "../a.srs",
            "managed-short.srs",
            "MANAGED-tag.srs",
            &file.to_uppercase(),
            "com1.srs",
        ] {
            assert!(throne_routing::asset_name(bad).is_err());
        }
        assert!(RuleSet::managed_file(&pin.to_uppercase()).is_err());
    }
}
