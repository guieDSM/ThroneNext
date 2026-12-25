//! Native pickers, bounded import and clipboard lifetime. None of these paths
//! are passed to the core as file operations.
use crate::{
    core_client::dto::{MAX_DOCUMENT, Secret},
    preferences::atomic_write,
    validation::{Checked, Issue},
};
use eframe::egui;
use std::{
    io::{Cursor, Read},
    path::{Path, PathBuf},
    sync::mpsc,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Destination {
    Auto,
    Profiles,
    Route,
    Application,
    RuleSet,
    Har,
    Otp,
    Theme,
}

pub enum FileJob {
    Read(Option<PathBuf>, Destination),
    Save {
        data: Secret,
        filename: &'static str,
    },
}

pub enum FileResult {
    Read(Secret, Destination),
    Saved,
}

pub fn qr_text(bytes: &[u8]) -> Checked<Secret> {
    let mut image = image::ImageReader::new(Cursor::new(bytes))
        .with_guessed_format()
        .map_err(|_| Issue::NoQr)?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(4096);
    limits.max_image_height = Some(4096);
    limits.max_alloc = Some(64 * 1024 * 1024);
    image.limits(limits);
    let luma = image.decode().map_err(|_| Issue::NoQr)?.into_luma8();
    let w = luma.width() as usize;
    let h = luma.height() as usize;
    if w < 21 || h < 21 {
        return Err(Issue::NoQr);
    }
    let mut prepared = rqrr::PreparedImage::prepare_from_greyscale(w, h, |x, y| {
        luma.get_pixel(x as u32, y as u32)[0]
    });
    let mut out = Secret::default();
    let mut count = 0usize;
    for grid in prepared.detect_grids() {
        if count >= 32 {
            return Err(Issue::TooLarge);
        }
        if let Ok((_, text)) = grid.decode() {
            let text = Zeroizing::new(text);
            if text.is_empty() {
                continue;
            }
            let added = text.len() + usize::from(!out.0.is_empty());
            if out.0.len().saturating_add(added) > MAX_DOCUMENT {
                return Err(Issue::TooLarge);
            }
            if !out.0.is_empty() {
                out.0.push('\n');
            }
            out.0.push_str(&text);
            count += 1;
        }
    }
    if out.0.is_empty() {
        return Err(Issue::NoQr);
    }
    Ok(out)
}

pub fn qr(data: &str) -> Checked<image::GrayImage> {
    if data.len() > 4096 {
        return Err(Issue::TooLarge);
    }
    let code = qrcode::QrCode::new(data.as_bytes()).map_err(|_| Issue::TooLarge)?;
    let side = code.width() as u32 + 8;
    let mut pixels = image::GrayImage::from_pixel(side, side, image::Luma([255]));
    for y in 0..code.width() {
        for x in 0..code.width() {
            if code[(x, y)] == qrcode::Color::Dark {
                pixels.put_pixel(x as u32 + 4, y as u32 + 4, image::Luma([0]));
            }
        }
    }
    Ok(pixels)
}

/// Reduce the capture on the file worker. The UI only receives unique host
/// names, never HAR headers, cookies, request paths or response bodies.
pub fn har_hosts(data: &[u8]) -> Checked<Secret> {
    let value =
        crate::core_client::dto::strict_json(data, MAX_DOCUMENT).map_err(|_| Issue::Json)?;
    let entries = value["log"]["entries"].as_array().ok_or(Issue::Json)?;
    let mut hosts = std::collections::BTreeSet::new();
    for entry in entries.iter().take(10_000) {
        let Some(request) = entry["request"]["url"].as_str() else {
            continue;
        };
        if let Ok(url) = crate::validation::web_url(request)
            && let Some(host) = url.domain()
        {
            hosts.insert(host.to_owned());
        }
        if hosts.len() >= 256 {
            break;
        }
    }
    if hosts.is_empty() {
        return Err(Issue::Address);
    }
    Ok(Secret(hosts.into_iter().collect::<Vec<_>>().join("\n")))
}

pub(crate) fn is_reparse(meta: &std::fs::Metadata) -> bool {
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

pub(crate) fn open_regular_nofollow(path: &Path) -> std::io::Result<std::fs::File> {
    let mut opts = std::fs::OpenOptions::new();
    opts.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        opts.custom_flags(0x0020_0000); // FILE_FLAG_OPEN_REPARSE_POINT
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.custom_flags(libc::O_NOFOLLOW);
    }
    opts.open(path)
}

fn sanitize_app_path(path: &Path) -> Checked<String> {
    let text = path
        .to_str()
        .filter(|s| {
            !s.chars().any(|c| {
                matches!(c, '\n' | '\r' | '\0')
                    || crate::validation::is_bidi(c)
                    || crate::validation::is_zero_width(c)
            })
        })
        .ok_or(Issue::Encoding)?;
    Ok(text.to_owned())
}

pub fn read(path: &Path, mut dest: Destination) -> Checked<FileResult> {
    if dest == Destination::Application {
        return Ok(FileResult::Read(Secret(sanitize_app_path(path)?), dest));
    }
    let max_bytes = if dest == Destination::Theme {
        crate::design::themes::MAX_THEME_BYTES as usize
    } else {
        MAX_DOCUMENT
    };
    let pre = std::fs::symlink_metadata(path).map_err(|_| Issue::File)?;
    if is_reparse(&pre) || !pre.is_file() || pre.len() > max_bytes as u64 {
        return Err(if pre.len() > max_bytes as u64 {
            Issue::TooLarge
        } else {
            Issue::File
        });
    }
    let file = open_regular_nofollow(path).map_err(|_| Issue::File)?;
    let meta = file.metadata().map_err(|_| Issue::File)?;
    if is_reparse(&meta) || !meta.is_file() {
        return Err(Issue::File);
    }
    if meta.len() > max_bytes as u64 {
        return Err(Issue::TooLarge);
    }
    let mut data = Zeroizing::new(Vec::with_capacity(meta.len() as usize));
    file.take(max_bytes as u64 + 1)
        .read_to_end(&mut data)
        .map_err(|_| Issue::File)?;
    if data.len() > max_bytes {
        return Err(Issue::TooLarge);
    }
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .to_lowercase();
    let text = if dest == Destination::RuleSet {
        use base64::{Engine, engine::general_purpose::STANDARD};
        if !name.ends_with(".srs") || data.is_empty() {
            return Err(Issue::File);
        }
        if data.len() > MAX_DOCUMENT / 4 * 3 {
            return Err(Issue::TooLarge);
        }
        Secret(STANDARD.encode(&data))
    } else if dest == Destination::Har {
        har_hosts(&data)?
    } else if name.ends_with(".png") || name.ends_with(".jpg") || name.ends_with(".jpeg") {
        qr_text(&data)?
    } else {
        if dest == Destination::Auto && name.ends_with(".throne-route.json") {
            dest = Destination::Route;
        }
        let text = std::str::from_utf8(&data).map_err(|_| Issue::Encoding)?;
        Secret(text.trim_start_matches('\u{feff}').trim().to_owned())
    };
    Ok(FileResult::Read(text, dest))
}

impl FileJob {
    fn run(self) -> Checked<FileResult> {
        match self {
            Self::Read(None, Destination::Application) => {
                let mut picker = rfd::FileDialog::new();
                if cfg!(windows) {
                    picker = picker.add_filter("Windows", &["exe"]);
                }
                let paths = picker.pick_files().ok_or(Issue::Cancelled)?;
                if paths.len() > 256 {
                    return Err(Issue::TooLarge);
                }
                let paths = paths
                    .iter()
                    .map(|p| sanitize_app_path(p))
                    .collect::<Checked<Vec<_>>>()?;
                Ok(FileResult::Read(
                    Secret(paths.join("\n")),
                    Destination::Application,
                ))
            }
            Self::Read(path, dest) => {
                let path = path
                    .or_else(|| {
                        let picker = rfd::FileDialog::new();
                        let picker = match dest {
                            Destination::RuleSet => picker.add_filter("sing-box", &["srs"]),
                            Destination::Theme => picker.add_filter("Theme JSON", &["json"]),
                            Destination::Route => picker
                                .add_filter("ThroneNext", &["json", "txt", "png", "jpg", "jpeg"]),
                            Destination::Har => picker.add_filter("HAR", &["har", "json"]),
                            _ => picker.add_filter(
                                "ThroneNext / QR",
                                &["json", "txt", "yaml", "yml", "conf", "png", "jpg", "jpeg"],
                            ),
                        };
                        picker.pick_file()
                    })
                    .ok_or(Issue::Cancelled)?;
                read(&path, dest)
            }
            Self::Save { data, filename } => {
                let path = rfd::FileDialog::new()
                    .set_file_name(filename)
                    .save_file()
                    .ok_or(Issue::Cancelled)?;
                atomic_write(&path, data.0.as_bytes())?;
                Ok(FileResult::Saved)
            }
        }
    }
}

#[derive(Default)]
pub struct Files(Option<mpsc::Receiver<Checked<FileResult>>>);

impl Files {
    pub fn start(&mut self, job: FileJob, ctx: &egui::Context) -> Checked<()> {
        if self.0.is_some() {
            return Err(Issue::Busy);
        }
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::Builder::new()
            .name("ui-file".into())
            .spawn(move || {
                let _ = tx.send(job.run());
                ctx.request_repaint();
            })
            .map_err(|_| Issue::File)?;
        self.0 = Some(rx);
        Ok(())
    }

    pub fn poll(&mut self) -> Option<Checked<FileResult>> {
        let result = match self.0.as_ref()?.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Empty) => return None,
            Err(mpsc::TryRecvError::Disconnected) => Err(Issue::File),
        };
        self.0 = None;
        Some(result)
    }
}

#[derive(Default)]
pub struct Clipboard {
    handle: Option<arboard::Clipboard>,
    expires: Option<(Instant, Secret)>,
}

impl Clipboard {
    fn open(&mut self) -> Checked<&mut arboard::Clipboard> {
        if self.handle.is_none() {
            self.handle = arboard::Clipboard::new().ok();
        }
        self.handle.as_mut().ok_or(Issue::Clipboard)
    }

    pub fn read(&mut self) -> Checked<Secret> {
        let text = Secret(self.open()?.get_text().map_err(|_| Issue::Clipboard)?);
        if text.0.len() > MAX_DOCUMENT {
            return Err(Issue::TooLarge);
        }
        Ok(text)
    }

    pub fn write(&mut self, text: &str, expire: bool) -> Checked<()> {
        self.open()?.set_text(text).map_err(|_| Issue::Clipboard)?;
        self.expires = expire.then(|| {
            (
                Instant::now() + Duration::from_secs(30),
                Secret(text.to_owned()),
            )
        });
        Ok(())
    }

    pub fn tick(&mut self, ctx: &egui::Context) {
        if let Some((time, _)) = self.expires.as_ref() {
            let remaining = time.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.clear_own();
            } else {
                ctx.request_repaint_after(remaining);
            }
        }
    }

    fn clear_own(&mut self) {
        if let Some((_, previous)) = self.expires.take()
            && let Ok(handle) = self.open()
            && let Ok(current) = handle.get_text()
            && Secret(current) == previous
        {
            let _ = handle.clear();
        }
    }
}
impl Drop for Clipboard {
    fn drop(&mut self) {
        self.clear_own();
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn qr_round_trip_and_source_limits() {
        let text = "throne://route/ZXhhbXBsZQ";
        let small = qr(text).unwrap();
        let scaled = image::imageops::resize(
            &small,
            small.width() * 6,
            small.height() * 6,
            image::imageops::FilterType::Nearest,
        );
        let mut file = Cursor::new(Vec::new());
        scaled.write_to(&mut file, image::ImageFormat::Png).unwrap();
        assert_eq!(qr_text(file.get_ref()).unwrap().0, text);
        assert_eq!(qr_text(b"invalid").unwrap_err(), Issue::NoQr);
        assert!(matches!(qr(&"x".repeat(9999)), Err(Issue::TooLarge)));
    }

    #[test]
    fn har_is_reduced_to_unique_host_names() {
        let text=br#"{"log":{"entries":[{"request":{"url":"https://example.org/a?token=xyz","headers":[{"name":"Cookie","value":"demo"}]}},{"request":{"url":"https://example.org/b"}},{"request":{"url":"file:///tmp/unsafe"}}]}}"#;
        assert_eq!(har_hosts(text).unwrap().0, "example.org");
    }

    #[test]
    fn file_type_and_utf8_are_checked_before_import() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("sample.throne-route.json");
        std::fs::write(&path, "\u{feff}  {}").unwrap();
        assert!(
            matches!(read(&path,Destination::Auto),Ok(FileResult::Read(data,Destination::Route)) if data.0=="{}")
        );
        std::fs::write(&path, [255, 254]).unwrap();
        assert!(matches!(
            read(&path, Destination::Auto),
            Err(Issue::Encoding)
        ));
    }

    #[test]
    fn sanitize_app_path_rejects_control_bidi_and_zero_width() {
        assert!(sanitize_app_path(Path::new(r"C:\Apps\player.exe")).is_ok());
        for bad in [
            "C:\\Apps\\bad\0.exe",
            "C:\\Apps\\bad\n.exe",
            "C:\\Apps\\bad\r.exe",
            "C:\\Apps\\bad\u{202e}.exe",
            "C:\\Apps\\bad\u{200b}.exe",
        ] {
            assert_eq!(sanitize_app_path(Path::new(bad)), Err(Issue::Encoding));
        }
    }

    #[test]
    fn nofollow_open_reads_regular_file_and_checks_platform_flag() {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("ok.txt");
        std::fs::write(&file, b"hello").unwrap();
        let opened = open_regular_nofollow(&file).unwrap();
        assert!(opened.metadata().unwrap().is_file());
        #[cfg(unix)]
        {
            assert_ne!(libc::O_NOFOLLOW, 0);
            let link = dir.path().join("link.txt");
            std::os::unix::fs::symlink(&file, &link).unwrap();
            assert!(open_regular_nofollow(&link).is_err());
        }
    }
}
