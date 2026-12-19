#![forbid(unsafe_code)]

use std::{env, ffi::OsString, path::PathBuf, process::ExitCode};
use throne_core::{Service, observe, serve};
use throne_engine::Engines;
use throne_model::{Error, Result, now};
use throne_storage::Store;
use throne_sys::{Network, StateDir, checked_database, default_base};

const HELP: &str = "ThroneNext Core
  throne-core serve [--data-dir DIR] [--engine-dir DIR]
  throne-core migrate LEGACY_DB [--stats STATS_DB] [--data-dir DIR]
  throne-core backup [--data-dir DIR]
  throne-core recover [--data-dir DIR]

Use absolute paths. The data directory contains a private core-v1 folder.
The default engine directory is engines beside the executable.
Serve speaks framed JSON on stdin and stdout. See docs/contracts/core-ui-contract.md.";

#[derive(Default)]
struct Options {
    mode: String,
    base: Option<PathBuf>,
    engines: Option<PathBuf>,
    source: Option<PathBuf>,
    stats: Option<PathBuf>,
}
fn absolute(p: Option<OsString>) -> Result<PathBuf> {
    let p = PathBuf::from(p.ok_or(Error::InvalidInput)?);
    if !p.is_absolute() {
        return Err(Error::InvalidInput);
    }
    Ok(p)
}
impl Options {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self> {
        let mode = args
            .next()
            .unwrap_or_else(|| "--help".into())
            .into_string()
            .map_err(|_| Error::InvalidInput)?;
        let mut o = Options {
            mode,
            ..Options::default()
        };
        if o.mode == "migrate" {
            o.source = Some(absolute(args.next())?);
        }
        while let Some(arg) = args.next() {
            if arg == "--data-dir" && o.base.is_none() {
                o.base = Some(absolute(args.next())?);
            } else if arg == "--engine-dir" && o.mode == "serve" && o.engines.is_none() {
                o.engines = Some(absolute(args.next())?);
            } else if arg == "--stats" && o.mode == "migrate" && o.stats.is_none() {
                o.stats = Some(absolute(args.next())?);
            } else {
                return Err(Error::InvalidInput);
            }
        }
        Ok(o)
    }
}

fn run() -> Result<()> {
    let opts = Options::parse(env::args_os().skip(1))?;
    match opts.mode.as_str() {
        "-h" | "--help" => {
            println!("{HELP}");
            return Ok(());
        }
        "--version" => {
            println!(
                "throne-core {} IPC {}",
                env!("CARGO_PKG_VERSION"),
                throne_ipc::VERSION
            );
            return Ok(());
        }
        "watch" if opts.base.is_some() => {
            return observe(
                &opts.base.ok_or(Error::InvalidInput)?,
                &mut std::io::stdin(),
                &mut std::io::stdout(),
            );
        }
        "serve" | "migrate" | "backup" | "recover" => (),
        _ => return Err(Error::InvalidInput),
    }
    let base = opts.base.map_or_else(default_base, Ok)?;
    let dir = StateDir::open(&base)?;
    match opts.mode.as_str() {
        "serve" => {
            let path = match opts.engines {
                Some(p) => p,
                None => env::current_exe()
                    .map_err(|_| Error::Io)?
                    .with_file_name("engines"),
            };
            let service = Service::open(dir, Engines::new(&path)?)?;
            serve(service, std::io::stdin(), std::io::stdout())
        }
        "recover" => {
            let report = Network::new(dir).recover()?;
            println!(
                "restored={} preserved={}",
                report.restored, report.preserved
            );
            Ok(())
        }
        "backup" => {
            let db = Store::open(&dir.database(), dir.vault())?;
            let timestamp = now();
            db.backup(&dir.backup(timestamp)?)?;
            println!("core-v1/copy-{timestamp}.db");
            Ok(())
        }
        "migrate" => {
            let main = opts.source.ok_or(Error::InvalidInput)?;
            checked_database(&main)?;
            if let Some(stats) = opts.stats.as_ref() {
                checked_database(stats)?;
            }
            let db = Store::open(&dir.database(), dir.vault())?;
            let result = db.migrate(&main, opts.stats.as_deref())?;
            db.checkpoint()?;
            println!(
                "{}",
                serde_json::to_string(&result).map_err(|_| Error::Internal)?
            );
            Ok(())
        }
        _ => Err(Error::InvalidInput),
    }
}
fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("internal")));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!(
                "{}",
                serde_json::to_string(&e).unwrap_or_else(|_| "internal".into())
            );
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_relative_unknown_and_duplicate_arguments() {
        for args in [
            vec!["serve", "--engine-dir", "relative"],
            vec!["serve", "--program", "arbitrary"],
            vec!["watch", "--engine-dir", "."],
            vec!["migrate", "../throne.db"],
            vec!["serve", "--data-dir"],
        ] {
            assert!(Options::parse(args.into_iter().map(OsString::from)).is_err());
        }
        let base = env::current_dir().unwrap().into_os_string();
        assert!(
            Options::parse(
                [
                    "serve".into(),
                    "--data-dir".into(),
                    base.clone(),
                    "--data-dir".into(),
                    base
                ]
                .into_iter()
            )
            .is_err()
        );
    }
}
