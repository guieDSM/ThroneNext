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

const MAX_PREFS_BYTES: u64 = 512 * 1024;
const MAX_FAVORITES: usize = 10_000;

fn is_reparse(meta: &fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    false
}

fn open_regular_nofollow(path: &Path) -> std::io::Result<fs::File> {
    let mut opts = fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(0x20000); // O_NOFOLLOW (checked via symlink_metadata below too)
    }
    opts.open(path)
}

impl Preferences {
    pub fn load(file: Option<&Path>) -> Checked<Self> {
        let Some(file) = file else {
            return Ok(Self::default());
        };
        let pre = match fs::symlink_metadata(file) {
            Ok(meta) => meta,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(Issue::Storage),
        };
        if is_reparse(&pre) || !pre.is_file() || pre.len() > MAX_PREFS_BYTES {
            return Err(Issue::Storage);
        }
        let f = match open_regular_nofollow(file) {
            Ok(f) => f,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(_) => return Err(Issue::Storage),
        };
        let meta = f.metadata().map_err(|_| Issue::Storage)?;
        if is_reparse(&meta) || !meta.is_file() || meta.len() > MAX_PREFS_BYTES {
            return Err(Issue::Storage);
        }
        let mut raw = Vec::with_capacity(meta.len() as usize);
        f.take(MAX_PREFS_BYTES + 1)
            .read_to_end(&mut raw)
            .map_err(|_| Issue::Storage)?;
        if raw.len() as u64 > MAX_PREFS_BYTES {
            return Err(Issue::Storage);
        }
        let value = crate::core_client::dto::strict_json(&raw, MAX_PREFS_BYTES as usize)
            .map_err(|_| Issue::Storage)?;
        if !value.is_object() {
            return Err(Issue::Storage);
        }
        let mut prefs: Self = serde_json::from_value(value).map_err(|_| Issue::Storage)?;
        if prefs.favorites.len() > MAX_FAVORITES {
            return Err(Issue::Storage);
        }
        prefs.log_limit = prefs.log_limit.clamp(200, 10000);
        if !prefs.remember_selection {
            prefs.selected = None;
            prefs.route = None;
        }
        Ok(prefs)
    }

    pub fn save(&self, file: &Path) -> Checked<()> {
        let dir = file.parent().ok_or(Issue::File)?;
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir).map_err(|_| Issue::Storage)?;
        }
        #[cfg(not(unix))]
        fs::create_dir_all(dir).map_err(|_| Issue::Storage)?;
        let data = serde_json::to_vec_pretty(self).map_err(|_| Issue::Storage)?;
        if data.len() as u64 > MAX_PREFS_BYTES {
            return Err(Issue::TooLarge);
        }
        atomic_write(file, &data).map_err(|_| Issue::Storage)
    }
}

pub fn atomic_write(file: &Path, data: &[u8]) -> Checked<()> {
    let parent = file.parent().ok_or(Issue::File)?;
    let parent_meta = fs::symlink_metadata(parent).map_err(|_| Issue::File)?;
    if is_reparse(&parent_meta) || !parent_meta.is_dir() {
        return Err(Issue::File);
    }
    match fs::symlink_metadata(file) {
        Ok(meta) if is_reparse(&meta) || !meta.is_file() => return Err(Issue::File),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(_) => return Err(Issue::File),
    }
    let mut tmp = tempfile::NamedTempFile::new_in(parent).map_err(|_| Issue::File)?;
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
        fs::write(&file, vec![b' '; (MAX_PREFS_BYTES + 1) as usize]).unwrap();
        assert_eq!(Preferences::load(Some(&file)).unwrap_err(), Issue::Storage);
        let too_many = (0..=MAX_FAVORITES as Id)
            .map(|n| n.to_string())
            .collect::<Vec<_>>()
            .join(",");
        fs::write(&file, format!("{{\"favorites\":[{too_many}]}}")).unwrap();
        assert_eq!(Preferences::load(Some(&file)).unwrap_err(), Issue::Storage);
        assert_eq!(atomic_write(dir.path(), b"x"), Err(Issue::File));
    }
}
