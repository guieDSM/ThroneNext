use crate::{DbResultExt, Store, require_row};
use rusqlite::params;
use throne_model::*;

pub(super) fn key(subject: &Subject) -> Result<String> {
    match subject {
        Subject::Profile(id) if *id >= 0 => Ok(format!("profile/{id}")),
        Subject::Profile(_) => Err(Error::InvalidInput),
        Subject::App(name) => {
            let app = text(name, 512)?.to_lowercase();
            Ok(format!("app/{}", text(&app, 512)?))
        }
    }
}

impl Store {
    /// Flush each minute in one transaction. Lifetime totals and the graph
    /// either advance together or remain unchanged on a failed write.
    pub fn record(&self, at: i64, values: &[(Subject, Bytes)]) -> Result<()> {
        if values.len() > 16384 || at < 0 {
            return Err(Error::LimitExceeded);
        }
        self.atomic(||{
            let mut add=self.db.prepare_cached("INSERT INTO traffic(subject,seconds,bucket,up,down) VALUES(?,60,?,?,?)
                ON CONFLICT(subject,seconds,bucket) DO UPDATE SET up=up+excluded.up,down=down+excluded.down").db()?;
            let mut totals=self.db.prepare_cached("UPDATE profiles SET upload=upload+?,download=download+? WHERE id=?").db()?;
            for (subject,b) in values{
                if b.up==0 && b.down==0{continue;}
                add.execute(params![key(subject)?,at/60*60,b.up,b.down]).db()?;
                if let Subject::Profile(id)=subject {totals.execute(params![b.up,b.down,id]).db()?;}
            }
            Ok(())
        })
    }

    pub fn maintain(&self, at: i64, retention: u16) -> Result<()> {
        if !(1..=3650).contains(&retention) || at < 0 {
            return Err(Error::InvalidInput);
        }
        let cutoff = (at / 3600 - 48) * 3600;
        let expiry = at - i64::from(retention) * 86400;
        self.atomic(||{
            self.db.execute("INSERT INTO traffic(subject,seconds,bucket,up,down)
                SELECT subject,3600,(bucket/3600)*3600,SUM(up),SUM(down) FROM traffic
                WHERE seconds=60 AND bucket<? GROUP BY subject,bucket/3600
                ON CONFLICT(subject,seconds,bucket) DO UPDATE SET up=up+excluded.up,down=down+excluded.down",[cutoff]).db()?;
            self.db.execute("DELETE FROM traffic WHERE seconds=60 AND bucket<?",[cutoff]).db()?;
            self.db.execute("DELETE FROM traffic WHERE bucket<?",[expiry]).db()?;
            self.db.execute("DELETE FROM meta WHERE name GLOB 'selector/*'
                AND NOT EXISTS (SELECT 1 FROM selector_refs WHERE owner=CAST(substr(meta.name,10) AS INTEGER))",[]).db()?;
            Ok(())
        })
    }

    pub fn history(&self, subject: &Subject, from: i64, until: i64) -> Result<Vec<Bucket>> {
        if from < 0 || from >= until {
            return Err(Error::InvalidInput);
        }
        let mut st = self
            .db
            .prepare_cached(
                "SELECT bucket,seconds,up,down FROM traffic
            WHERE subject=? AND bucket>=? AND bucket<? ORDER BY bucket,seconds LIMIT 16385",
            )
            .db()?;
        let rows = st
            .query_map(params![key(subject)?, from, until], |r| {
                Ok(Bucket {
                    start: r.get(0)?,
                    seconds: r.get(1)?,
                    bytes: Bytes {
                        up: r.get(2)?,
                        down: r.get(3)?,
                    },
                })
            })
            .db()?
            .collect::<rusqlite::Result<Vec<_>>>()
            .db()?;
        if rows.len() > 16384 {
            return Err(Error::LimitExceeded);
        }
        Ok(rows)
    }

    /// Count each stored bucket once. Minute and hourly buckets are disjoint
    /// after maintenance. Separate applications and profiles so a chart never
    /// adds both views of the same connection.
    pub fn traffic(
        &self,
        scope: TrafficScope,
        from: i64,
        until: i64,
        offset: u32,
        limit: u16,
    ) -> Result<TrafficPage> {
        if from < 0 || from >= until {
            return Err(Error::InvalidInput);
        }
        if !(1..=500).contains(&limit) {
            return Err(Error::LimitExceeded);
        }
        let (prefix, end) = match scope {
            TrafficScope::Apps => ("app/", "app0"),
            TrafficScope::Profiles => ("profile/", "profile0"),
        };
        let mut stmt = self
            .db
            .prepare_cached(
                "SELECT subject, SUM(up) AS upload, SUM(down) AS download,
                MAX(bucket) FROM traffic
                WHERE subject >= ? AND subject < ? AND bucket >= ? AND bucket < ?
                GROUP BY subject ORDER BY upload+download DESC, subject ASC LIMIT ? OFFSET ?",
            )
            .db()?;
        let mut result = stmt
            .query(params![prefix, end, from, until, limit + 1, offset])
            .db()?;
        let mut rows = Vec::with_capacity(usize::from(limit));
        while let Some(row) = result.next().db()? {
            if rows.len() == usize::from(limit) {
                return Ok(TrafficPage {
                    rows,
                    has_more: true,
                });
            }
            let key = row.get::<_, String>(0).db()?;
            let name = key.strip_prefix(prefix).ok_or(Error::Storage)?;
            let subject = match scope {
                TrafficScope::Apps => Subject::App(text(name, 512)?.to_owned()),
                TrafficScope::Profiles => {
                    Subject::Profile(name.parse().map_err(|_| Error::Storage)?)
                }
            };
            rows.push(TrafficRow {
                subject,
                bytes: Bytes {
                    up: row.get(1).db()?,
                    down: row.get(2).db()?,
                },
                last_bucket: row.get(3).db()?,
            });
        }
        Ok(TrafficPage {
            rows,
            has_more: false,
        })
    }

    pub fn reset_traffic(&self, id: Id) -> Result<()> {
        self.atomic(|| {
            require_row(
                self.db
                    .execute("UPDATE profiles SET upload=0,download=0 WHERE id=?", [id])
                    .db()?,
            )?;
            self.db
                .execute(
                    "DELETE FROM traffic WHERE subject=?",
                    [key(&Subject::Profile(id))?],
                )
                .db()?;
            Ok(())
        })
    }

    pub fn save_test(&self, kind: TestKind, out: &TestResult) -> Result<()> {
        // Missing engines, permission failures and cancellation say nothing
        // about the remote peer. Never overwrite a known measurement with them.
        if !matches!(out.error, None | Some(Error::Network | Error::Timeout)) {
            return Ok(());
        }
        let speed = |n: u64| n.saturating_mul(1000) / out.elapsed_ms.max(1);
        let id = out.profile_id;
        let n = match kind {
            TestKind::Tcp | TestKind::Url => self.db.execute(
                "UPDATE profiles SET latency_ms=?,latency_at=? WHERE id=?",
                params![out.latency_ms.map_or(-1, i64::from), now(), id],
            ),
            TestKind::Download => self.db.execute(
                "UPDATE profiles SET download_bps=? WHERE id=?",
                params![speed(out.bytes.down), id],
            ),
            TestKind::Upload => self.db.execute(
                "UPDATE profiles SET upload_bps=? WHERE id=?",
                params![speed(out.bytes.up), id],
            ),
            TestKind::ExitIp => self.db.execute(
                "UPDATE profiles SET country=?,exit_ip=? WHERE id=?",
                params![out.country, out.exit_ip, id],
            ),
        }
        .db()?;
        require_row(n)
    }
}
