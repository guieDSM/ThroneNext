use crate::{Engines, Prepared, Reservations};
use std::{
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc,
    },
    time::{Duration, Instant},
};
use throne_config::{Catalog, PortAllocator, endpoint};
use throne_model::*;

pub struct ProbePlan {
    target: Target,
    id: Id,
    kind: TestKind,
    timeout: Duration,
}
enum Target {
    Tcp(String, u16),
    ThroughProxy(Box<Prepared>, Secret, MixedAuth),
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
        let auth = MixedAuth {
            username: Secret("throne".into()),
            password: Reservations::default().secret()?,
        };
        let mut s = Settings {
            mixed_port: 0,
            mixed_auth: Some(auth.clone()),
            stats: false,
            dns: settings.dns.clone(),
            tls: settings.tls.clone(),
            mozilla_certs: settings.mozilla_certs,
            ..Settings::default()
        };
        s.dns.listen_port = None;
        s.dns.fake_ip = false;
        s.dns.answers.clear();
        let start = Start {
            profile_id: id,
            ..Start::default()
        };
        let route = Route {
            name: "Test".into(),
            ..Route::default()
        };
        let config = Prepared::new(db, &s, &start, &route)?;
        Target::ThroughProxy(Box::new(config), url, auth)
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
                    let ms = interruptible(cancel, self.timeout, move |flag| {
                        throne_net::tcp_latency(&host, port, self.timeout, flag)
                    })?;
                    Ok(TestResult {
                        profile_id: self.id,
                        latency_ms: Some(ms),
                        elapsed_ms: u64::from(ms),
                        ..TestResult::default()
                    })
                }
                Target::ThroughProxy(p, url, auth) => {
                    let proxy = engines.start(*p, cancel)?;
                    let port = proxy.port().ok_or(Error::Internal)?;
                    interruptible(cancel, self.timeout, move |flag| {
                        throne_net::probe(
                            port,
                            &auth,
                            self.id,
                            self.kind,
                            &url.0,
                            self.timeout,
                            flag,
                        )
                    })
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

// The OS resolver and a blocking TLS read may outlive cancellation. Keep the
// engine on the supervising thread so it is always killed and reaped promptly.
// Every outstanding blocking call, including a cancelled one, holds a slot.
fn interruptible<T: Send + 'static>(
    cancel: &AtomicBool,
    timeout: Duration,
    operation: impl FnOnce(&AtomicBool) -> Result<T> + Send + 'static,
) -> Result<T> {
    static PENDING: AtomicUsize = AtomicUsize::new(0);
    struct Slot;
    impl Drop for Slot {
        fn drop(&mut self) {
            PENDING.fetch_sub(1, Ordering::AcqRel);
        }
    }
    if cancel.load(Ordering::Acquire) {
        return Err(Error::Cancelled);
    }
    let pending = PENDING.fetch_add(1, Ordering::AcqRel);
    let slot = Slot;
    if pending >= 20 {
        return Err(Error::Busy);
    }
    let (tx, rx) = mpsc::sync_channel(1);
    let stop = Arc::new(AtomicBool::new(false));
    let flag = stop.clone();
    let start = Instant::now();
    std::thread::Builder::new()
        .name("probe-io".into())
        .spawn(move || {
            let _slot = slot;
            if !flag.load(Ordering::Acquire) {
                let _ = tx.send(operation(&flag));
            }
        })
        .map_err(|_| Error::Unavailable)?;
    loop {
        if cancel.load(Ordering::Acquire) || start.elapsed() >= timeout {
            stop.store(true, Ordering::Release);
            return Err(if cancel.load(Ordering::Acquire) {
                Error::Cancelled
            } else {
                Error::Timeout
            });
        }
        let wait = timeout
            .saturating_sub(start.elapsed())
            .min(Duration::from_millis(25));
        match rx.recv_timeout(wait) {
            Ok(result) => return result,
            Err(mpsc::RecvTimeoutError::Disconnected) => return Err(Error::Internal),
            Err(mpsc::RecvTimeoutError::Timeout) => (),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct SingleCatalog {
        group: Group,
        profile: Profile,
    }
    impl Catalog for SingleCatalog {
        fn group(&self, id: Id) -> Result<Group> {
            (id == 1).then(|| self.group.clone()).ok_or(Error::NotFound)
        }
        fn profile(&self, id: Id) -> Result<(Id, Profile)> {
            (id == 1)
                .then(|| (1, self.profile.clone()))
                .ok_or(Error::NotFound)
        }
        fn members(&self, _group: Id) -> Result<Vec<ProfileInfo>> {
            Ok(vec![])
        }
    }

    #[test]
    fn prepare_probe_preserves_global_tls_defaults() {
        let profile = throne_config::from_value(serde_json::json!({
            "type": "vless",
            "tag": "ProbeTls",
            "server": "203.0.113.10",
            "server_port": 443,
            "uuid": "11111111-1111-4111-8111-111111111111",
            "tls": { "enabled": true, "server_name": "probe.example" }
        }))
        .unwrap();
        let db = SingleCatalog {
            group: Group {
                name: "Default".into(),
                ..Group::default()
            },
            profile,
        };
        let mut settings = Settings::default();
        settings.tls.fingerprint = Some("firefox".into());
        settings.tls.fragment = true;
        let plan = prepare_probe(&db, 1, TestKind::Url, None, &settings).unwrap();
        let Target::ThroughProxy(prepared, _, _) = plan.target else {
            panic!("expected proxy target")
        };
        let outbounds = prepared.plan.sing["outbounds"].as_array().unwrap();
        let proxy = outbounds.iter().find(|o| o["tag"] == "proxy").unwrap();
        assert_eq!(proxy["tls"]["utls"]["fingerprint"], "firefox");
        assert_eq!(proxy["tls"]["fragment"], true);
    }

    #[test]
    fn blocking_operation_cannot_hold_shutdown_open() {
        let stop = Arc::new(AtomicBool::new(false));
        let signal = stop.clone();
        let (release, rx) = mpsc::channel();
        let (done, wait) = mpsc::channel();
        let result = interruptible(&stop, Duration::from_secs(3), move |flag| {
            signal.store(true, Ordering::Release);
            rx.recv_timeout(Duration::from_secs(3)).unwrap();
            done.send(flag.load(Ordering::Acquire)).unwrap();
            Ok(())
        });
        assert_eq!(result, Err(Error::Cancelled));
        release.send(()).unwrap();
        assert!(wait.recv_timeout(Duration::from_secs(1)).unwrap());
    }
}
