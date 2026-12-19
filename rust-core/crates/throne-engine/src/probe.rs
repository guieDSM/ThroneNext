use crate::{Engines, Prepared};
use std::{
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};
use throne_config::{Catalog, endpoint};
use throne_model::*;

pub struct ProbePlan {
    target: Target,
    id: Id,
    kind: TestKind,
    timeout: Duration,
}
enum Target {
    Tcp(String, u16),
    ThroughProxy(Box<Prepared>, Secret),
}

/// Run tests in isolated, ephemeral listeners. Never change OS settings, use
/// the user's selected route or count synthetic traffic toward profile totals.
pub fn prepare_probe(
    db: &dyn Catalog,
    id: Id,
    kind: TestKind,
    url: Option<&Secret>,
    settings: &Settings,
) -> Result<ProbePlan> {
    let target = if kind == TestKind::Tcp {
        let (_, profile) = db.profile(id)?;
        let (host, port) = endpoint(&profile).ok_or(Error::Unsupported)?;
        Target::Tcp(host.to_owned(), port)
    } else {
        let url = match (url, kind) {
            (Some(s), _) => s.clone(),
            (None, TestKind::Url) => Secret(settings.test_url.clone()),
            _ => return Err(Error::InvalidUrl),
        };
        remote_url(&url.0)?;
        let mut s = Settings {
            mixed_port: 0,
            stats: false,
            dns: settings.dns.clone(),
            ..Settings::default()
        };
        s.dns.listen_port = None;
        s.dns.fake_ip = false;
        let start = Start {
            profile_id: id,
            ..Start::default()
        };
        let route = Route {
            name: "Test".into(),
            ..Route::default()
        };
        let config = Prepared::new(db, &s, &start, &route)?;
        Target::ThroughProxy(Box::new(config), url)
    };
    Ok(ProbePlan {
        target,
        id,
        kind,
        timeout: Duration::from_millis(settings.test_timeout_ms.into()),
    })
}
impl ProbePlan {
    pub fn run(self, engines: &Engines, cancel: &AtomicBool) -> TestResult {
        let t = Instant::now();
        let result = (|| -> Result<TestResult> {
            if cancel.load(Ordering::Relaxed) {
                return Err(Error::Cancelled);
            }
            match self.target {
                Target::Tcp(host, port) => {
                    let ms = throne_net::tcp_latency(&host, port, self.timeout)?;
                    Ok(TestResult {
                        profile_id: self.id,
                        latency_ms: Some(ms),
                        elapsed_ms: u64::from(ms),
                        ..TestResult::default()
                    })
                }
                Target::ThroughProxy(p, url) => {
                    let proxy = engines.start(*p, cancel)?;
                    throne_net::probe(
                        proxy.port(),
                        self.id,
                        self.kind,
                        &url.0,
                        self.timeout,
                        cancel,
                    )
                }
            }
        })();
        if !cancel.load(Ordering::Relaxed)
            && let Ok(result) = result
        {
            return result;
        }
        TestResult {
            profile_id: self.id,
            error: Some(if cancel.load(Ordering::Relaxed) {
                Error::Cancelled
            } else {
                result.err().unwrap_or(Error::Internal)
            }),
            elapsed_ms: t.elapsed().as_millis() as u64,
            ..TestResult::default()
        }
    }
}
