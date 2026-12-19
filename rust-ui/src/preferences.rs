//! Local presentation state. No URLs, form contents, credentials or logs.
use crate::{
    core_client::Backend,
    design::tokens::Appearance,
    i18n::Lang,
    model::Id,
    validation::{Checked, Issue},
};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeSet,
    env,
    ffi::OsString,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
};

#[derive(Clone, Debug, PartialEq, Eq, Deserialize, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct Preferences {
    pub lang: Lang,
    pub theme: Appearance,
    pub reduce_motion: bool,
    pub close_to_tray: bool,
    pub hotkeys: bool,
    pub clipboard_timeout: bool,
    pub remember_selection: bool,
    pub selected: Option<Id>,
    pub route: Option<Id>,
    pub favorites: BTreeSet<Id>,
    pub log_limit: usize,
}

impl Default for Preferences {
    fn default() -> Self {
        Self {
            lang: Lang::Ru,
            theme: Appearance::System,
            reduce_motion: false,
            close_to_tray: true,
            hotkeys: false,
            clipboard_timeout: true,
            remember_selection: true,
            selected: None,
            route: None,
            favorites: BTreeSet::new(),
            log_limit: 2000,
        }
    }
}

pub struct Options {
    pub backend: Backend,
    pub theme: Option<Appearance>,
    pub lang: Option<Lang>,
    pub no_tray: bool,
    pub no_save: bool,
    pub preview: Option<PathBuf>,
}
pub const USAGE: &str = "throne-ui [--mock | --empty | --core ABSOLUTE_PATH [--data-dir ABSOLUTE_DIR] [--engine-dir ABSOLUTE_DIR]] [--lang ru|en] [--theme system|light|dark] [--no-tray] [--no-save] [--preview-dir DIRECTORY]";

impl Options {
    pub fn parse(args: impl IntoIterator<Item = OsString>) -> Result<Self, &'static str> {
        let mut args = args.into_iter();
        let mut backend = None;
        let mut theme = None;
        let mut lang = None;
        let mut no_tray = false;
        let mut no_save = false;
        let mut preview = None;
        while let Some(arg) = args.next() {
            match arg.to_str() {
                Some("--core") if backend.is_none() => {
                    let path = PathBuf::from(args.next().ok_or(USAGE)?);
                    if !path.is_absolute() {
                        return Err(USAGE);
                    }
                    #[cfg(windows)]
                    if !path
                        .extension()
                        .is_some_and(|ext| ext.eq_ignore_ascii_case("exe"))
                    {
                        return Err(USAGE);
                    }
                    backend = Some(Backend::Process {
                        executable: path,
                        data_dir: None,
                        engine_dir: None,
                    });
                }
                Some("--data-dir" | "--engine-dir") => {
                    let Some(Backend::Process {
                        data_dir,
                        engine_dir,
                        ..
                    }) = &mut backend
                    else {
                        return Err(USAGE);
                    };
                    let field = if arg == "--data-dir" {
                        data_dir
                    } else {
                        engine_dir
                    };
                    let dir = PathBuf::from(args.next().ok_or(USAGE)?);
                    if !dir.is_absolute() || field.is_some() {
                        return Err(USAGE);
                    }
                    *field = Some(dir);
                }
                Some("--mock" | "--empty") if backend.is_none() => {
                    backend = Some(Backend::Mock {
                        empty: arg == "--empty",
                    })
                }
                Some("--lang") => {
                    lang = Some(match args.next().as_deref().and_then(|a| a.to_str()) {
                        Some("ru") => Lang::Ru,
                        Some("en") => Lang::En,
                        _ => return Err(USAGE),
                    })
                }
                Some("--theme") => {
                    theme = Some(match args.next().as_deref().and_then(|a| a.to_str()) {
                        Some("system") => Appearance::System,
                        Some("light") => Appearance::Light,
                        Some("dark") => Appearance::Dark,
                        _ => return Err(USAGE),
                    })
                }
                Some("--no-tray") => no_tray = true,
                Some("--no-save") => no_save = true,
                Some("--preview-dir") => {
                    preview = Some(PathBuf::from(args.next().ok_or(USAGE)?));
                    no_tray = true;
                    no_save = true;
                }
                _ => return Err(USAGE),
            }
        }
        let backend = backend.unwrap_or(Backend::Mock { empty: false });
        if preview.is_some() && !matches!(backend, Backend::Mock { empty: false }) {
            return Err(USAGE);
        }
        Ok(Self {
            backend,
            theme,
            lang,
            no_tray,
            no_save,
            preview,
        })
    }

    pub fn file(&self) -> Option<PathBuf> {
        if self.no_save {
            return None;
        }
        let root = if cfg!(windows) {
            env::var_os("LOCALAPPDATA").map(PathBuf::from)
        } else if cfg!(target_os = "macos") {
            env::var_os("HOME").map(|h| PathBuf::from(h).join("Library/Application Support"))
        } else {
            env::var_os("XDG_CONFIG_HOME")
                .map(PathBuf::from)
                .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        }?;
        if !root.is_absolute() {
            return None;
        }
        Some(root.join("ThroneNext-UI").join(if self.backend.demo() {
            "demo.json"
        } else {
            "ui.json"
        }))
    }
}

impl Preferences {
    pub fn load(file: Option<&Path>) -> Checked<Self> {
        let Some(file) = file else {
            return Ok(Self::default());
        };
        let f = match fs::File::open(file) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(Issue::Storage),
        };
        let mut prefs: Self =
            serde_json::from_reader(f.take(512 * 1024)).map_err(|_| Issue::Storage)?;
        prefs.log_limit = prefs.log_limit.clamp(200, 10000);
        if !prefs.remember_selection {
            prefs.selected = None;
            prefs.route = None;
        }
        Ok(prefs)
    }

    pub fn save(&self, file: &Path) -> Checked<()> {
        let dir = file.parent().ok_or(Issue::File)?;
        fs::create_dir_all(dir).map_err(|_| Issue::Storage)?;
        let data = serde_json::to_vec_pretty(self).map_err(|_| Issue::Storage)?;
        atomic_write(file, &data).map_err(|_| Issue::Storage)
    }
}

pub fn atomic_write(file: &Path, data: &[u8]) -> Checked<()> {
    let mut tmp = tempfile::NamedTempFile::new_in(file.parent().ok_or(Issue::File)?)
        .map_err(|_| Issue::File)?;
    tmp.write_all(data)
        .and_then(|()| tmp.as_file().sync_all())
        .map_err(|_| Issue::File)?;
    tmp.persist(file).map_err(|_| Issue::File)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn launch_modes_cannot_mix_demo_and_core() {
        let parse = |s: &str| Options::parse(s.split_whitespace().map(OsString::from));
        assert!(parse("").unwrap().backend.demo());
        assert!(parse("--core relative.exe").is_err());
        assert!(parse("--empty --mock").is_err());
        assert!(parse("--empty --preview-dir frames").is_err());
        let options = parse("--preview-dir frames").unwrap();
        assert!(options.no_tray && options.file().is_none());
        assert!(parse("--lang fr").is_err());
    }

    #[test]
    fn persists_only_local_state_and_honors_forget() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ui.json");
        let mut prefs = Preferences {
            lang: Lang::En,
            selected: Some(56),
            ..Default::default()
        };
        prefs.save(&file).unwrap();
        assert_eq!(Preferences::load(Some(&file)).unwrap(), prefs);
        prefs.remember_selection = false;
        prefs.save(&file).unwrap();
        assert_eq!(Preferences::load(Some(&file)).unwrap().selected, None);
        fs::write(&file, b"bad").unwrap();
        assert_eq!(Preferences::load(Some(&file)).unwrap_err(), Issue::Storage);
    }
}
