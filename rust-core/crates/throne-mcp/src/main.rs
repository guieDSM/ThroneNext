#![forbid(unsafe_code)]

use std::{env, ffi::OsString, path::PathBuf, process::ExitCode};
use throne_mcp::{
    AccessMode, CoreBridge, CoreConfig, McpServer, ThemeStore,
    core_bridge::{discover_core_beside_self, discover_engine_dir},
    themes::default_ui_dir,
};
use throne_model::{Error, Result, host_path};

const HELP: &str = "ThroneNext MCP Server (JSON-RPC 2.0 over stdio)
  throne-mcp [--core ABSOLUTE_PATH] [--data-dir ABSOLUTE_DIR] [--engine-dir ABSOLUTE_DIR]
             [--ui-dir ABSOLUTE_DIR] [--mode full|themes|read-only]
             [--read-only] [--allow-themes] [--version] [--help]

Modes:
  --mode full       Allow diagnostics, core control, and UI theme/preference updates (default).
  --mode themes     Allow diagnostics + UI theme/preference updates; deny core mutations.
  --mode read-only  Strictly read-only diagnostics and inspection (alias: --read-only).
  --allow-themes    Combine with --read-only to allow UI theme/preference updates only.

Paths:
  --core            Absolute path to throne-core binary (auto-discovered beside throne-mcp if omitted).
  --data-dir        Absolute path to core data directory (default: platform ThroneNext directory).
  --engine-dir      Absolute path to engines/ directory (auto-discovered beside --core if omitted).
  --ui-dir          Absolute path to UI config directory for ui.json and themes/<id>.json.";

struct CliOptions {
    help: bool,
    version: bool,
    core_exe: Option<PathBuf>,
    data_dir: Option<PathBuf>,
    engine_dir: Option<PathBuf>,
    ui_dir: Option<PathBuf>,
    mode: AccessMode,
}

impl CliOptions {
    fn parse(mut args: impl Iterator<Item = OsString>) -> Result<Self> {
        let mut help = false;
        let mut version = false;
        let mut core_exe: Option<PathBuf> = None;
        let mut data_dir: Option<PathBuf> = None;
        let mut engine_dir: Option<PathBuf> = None;
        let mut ui_dir: Option<PathBuf> = None;
        let mut explicit_mode: Option<AccessMode> = None;
        let mut read_only = false;
        let mut allow_themes = false;

        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("-h" | "--help") => help = true,
                Some("--version") => version = true,
                Some("--core") if core_exe.is_none() => {
                    let p = PathBuf::from(args.next().ok_or(Error::InvalidInput)?);
                    core_exe = Some(host_path(&p)?);
                }
                Some("--data-dir") if data_dir.is_none() => {
                    let p = PathBuf::from(args.next().ok_or(Error::InvalidInput)?);
                    data_dir = Some(host_path(&p)?);
                }
                Some("--engine-dir") if engine_dir.is_none() => {
                    let p = PathBuf::from(args.next().ok_or(Error::InvalidInput)?);
                    engine_dir = Some(host_path(&p)?);
                }
                Some("--ui-dir") if ui_dir.is_none() => {
                    let p = PathBuf::from(args.next().ok_or(Error::InvalidInput)?);
                    ui_dir = Some(host_path(&p)?);
                }
                Some("--read-only") => read_only = true,
                Some("--allow-themes") => allow_themes = true,
                Some("--mode") if explicit_mode.is_none() => {
                    let val = args.next().ok_or(Error::InvalidInput)?;
                    explicit_mode = Some(match val.to_str() {
                        Some("full") => AccessMode::Full,
                        Some("themes") => AccessMode::Themes,
                        Some("read-only") => AccessMode::ReadOnly,
                        _ => return Err(Error::InvalidInput),
                    });
                }
                _ => return Err(Error::InvalidInput),
            }
        }

        let mode = match explicit_mode {
            Some(m) => {
                if read_only && m != AccessMode::ReadOnly {
                    return Err(Error::InvalidInput);
                }
                if allow_themes && m == AccessMode::ReadOnly {
                    AccessMode::Themes
                } else {
                    m
                }
            }
            None => {
                if read_only && allow_themes {
                    AccessMode::Themes
                } else if read_only {
                    AccessMode::ReadOnly
                } else {
                    AccessMode::Full
                }
            }
        };

        Ok(Self {
            help,
            version,
            core_exe,
            data_dir,
            engine_dir,
            ui_dir,
            mode,
        })
    }
}

fn run() -> Result<()> {
    let opts = CliOptions::parse(env::args_os().skip(1))?;
    if opts.help {
        println!("{HELP}");
        return Ok(());
    }
    if opts.version {
        println!(
            "throne-mcp {} MCP {} IPC {}",
            env!("CARGO_PKG_VERSION"),
            throne_mcp::protocol::PROTOCOL_LATEST,
            throne_ipc::VERSION
        );
        return Ok(());
    }

    let core_exe = opts.core_exe.or_else(discover_core_beside_self);
    let engine_dir = opts
        .engine_dir
        .or_else(|| core_exe.as_deref().and_then(discover_engine_dir));
    let ui_dir = match opts.ui_dir {
        Some(dir) => dir,
        None => default_ui_dir()?,
    };

    let themes = ThemeStore::new(ui_dir)?;
    let bridge = CoreBridge::new(CoreConfig {
        core_exe,
        data_dir: opts.data_dir,
        engine_dir,
    });
    let mut server = McpServer::new(bridge, themes, opts.mode);
    server
        .serve(std::io::stdin().lock(), std::io::stdout().lock())
        .map_err(|_| Error::Io)
}

fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("throne-mcp: internal error")));
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("throne-mcp: {e:?}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_parses_modes_and_rejects_relative_paths() {
        let parse = |args: &[&str]| CliOptions::parse(args.iter().map(OsString::from));
        assert_eq!(parse(&[]).unwrap().mode, AccessMode::Full);
        assert_eq!(parse(&["--read-only"]).unwrap().mode, AccessMode::ReadOnly);
        assert_eq!(
            parse(&["--read-only", "--allow-themes"]).unwrap().mode,
            AccessMode::Themes
        );
        assert_eq!(
            parse(&["--mode", "themes"]).unwrap().mode,
            AccessMode::Themes
        );
        assert_eq!(
            parse(&["--mode", "read-only"]).unwrap().mode,
            AccessMode::ReadOnly
        );
        assert!(parse(&["--core", "relative/throne-core"]).is_err());
        assert!(parse(&["--ui-dir", "../evil"]).is_err());
        assert!(parse(&["--mode", "invalid"]).is_err());
        assert!(parse(&["--unknown-flag"]).is_err());
    }
}
