use throne_model::*;
use throne_storage::Store;
use throne_sys::StateDir;

/// Snapshot identifiers are UTC seconds. A second copy requested within the
/// same second gets the next free identifier. Existing copies are never replaced.
pub fn backup(dir: &StateDir, db: &Store) -> Result<BackupInfo> {
    let now = now();
    for at in now..now + 60 {
        let path = match dir.backup(at) {
            Err(Error::Conflict) => continue,
            other => other?,
        };
        let proof = db.create_snapshot(&path, at)?;
        return dir.publish_backup(at, &proof);
    }
    Err(Error::Busy)
}

pub fn restore(dir: &StateDir, db: &Store, at: i64, parts: &[BackupPart]) -> Result<BackupInfo> {
    if dir.pending()? {
        return Err(Error::RecoveryRequired);
    }
    let (path, proof) = dir.snapshot(at)?;
    db.restore_snapshot(&path, at, &proof, parts, || backup(dir, db))
}
