//! HTTP clients with distinct remote and loopback policies.
#![forbid(unsafe_code)]

pub mod capture;
mod diagnostics;
mod subscription;
pub use diagnostics::{Control, probe, tcp_latency};
pub use subscription::{Downloaded, download, download_asset, quota};

use std::time::Duration;
use throne_model::{Error, Result, public_ip};
use ureq::{
    Agent,
    config::Config,
    http::Uri,
    tls::{RootCerts, TlsConfig, TlsProvider},
    unversioned::{
        resolver::{DefaultResolver, ResolvedSocketAddrs, Resolver},
        transport::{DefaultConnector, NextTimeout},
    },
};

fn map_error(error: ureq::Error) -> Error {
    match error {
        ureq::Error::Timeout(_) => Error::Timeout,
        ureq::Error::BodyExceedsLimit(_) => Error::LimitExceeded,
        _ => Error::Network,
    }
}

fn config(timeout: Duration) -> ureq::config::ConfigBuilder<ureq::typestate::AgentScope> {
    Config::builder()
        .proxy(None)
        .max_redirects(0)
        .max_redirects_will_error(false)
        .max_response_header_size(32 * 1024)
        .timeout_global(Some(timeout))
        .timeout_connect(Some(timeout.min(Duration::from_secs(8))))
        .tls_config(
            TlsConfig::builder()
                .provider(TlsProvider::NativeTls)
                .root_certs(RootCerts::PlatformVerifier)
                .build(),
        )
}

/// The connector receives exactly the addresses checked here. There is no
/// second hostname lookup between validation and opening the TCP socket.
#[derive(Debug)]
struct InternetOnly;
impl Resolver for InternetOnly {
    fn resolve(
        &self,
        uri: &Uri,
        config: &Config,
        timeout: NextTimeout,
    ) -> std::result::Result<ResolvedSocketAddrs, ureq::Error> {
        let addresses = DefaultResolver::default().resolve(uri, config, timeout)?;
        if addresses.is_empty()
            || addresses
                .iter()
                .any(|a| !public_ip(a.ip()) || a.port() == 0)
        {
            return Err(ureq::Error::HostNotFound);
        }
        Ok(addresses)
    }
}

fn remote(timeout: Duration) -> Agent {
    Agent::with_parts(
        config(timeout).https_only(true).build(),
        DefaultConnector::default(),
        InternetOnly,
    )
}

fn body(mut response: ureq::http::Response<ureq::Body>, max: usize) -> Result<Vec<u8>> {
    if !response.status().is_success() {
        return Err(Error::Network);
    }
    if response
        .headers()
        .get("content-encoding")
        .is_some_and(|s| s != "identity")
    {
        return Err(Error::Unsupported);
    }
    if response
        .headers()
        .get("content-length")
        .and_then(|s| s.to_str().ok())
        .and_then(|v| v.parse::<u64>().ok())
        .is_some_and(|n| n > max as u64)
    {
        return Err(Error::LimitExceeded);
    }
    response
        .body_mut()
        .with_config()
        .limit(max as u64)
        .read_to_vec()
        .map_err(map_error)
}
