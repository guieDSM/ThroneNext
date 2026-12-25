//! Explicit import preview and export. Never send a subscription to the
//! profile parser automatically, and never display a secret in a notification.
use super::*;
use crate::{
    core_client::{
        ExportFormat, Preview,
        dto::{MAX_DOCUMENT, Secret},
    },
    routes::strip_scheme,
};

pub(super) struct Import {
    pub data: Secret,
    pub group: Id,
    pub preview: Option<Vec<Preview>>,
    pub reveal: bool,
}
pub(super) enum Source {
    Profiles(Vec<Id>),
    Route(Id),
    Otp(Vec<Id>),
}
pub(super) struct Export {
    source: Source,
    format: ExportFormat,
    otp_format: dto::OtpFormat,
    data: Option<Secret>,
    qr: Option<egui::TextureHandle>,
    reveal: bool,
}

impl Export {
    fn new(source: Source) -> Self {
        let format = if matches!(source, Source::Route(_)) {
            ExportFormat::Json
        } else {
            ExportFormat::Links
        };
        Self {
            source,
            format,
            otp_format: dto::OtpFormat::Links,
            data: None,
            qr: None,
            reveal: false,
        }
    }
}

fn subscription(text: &str) -> Option<Secret> {
    if strip_scheme(text, "throne://addsub/").is_some() {
        return Some(Secret(text.into()));
    }
    if strip_scheme(text, "https://").is_some()
        && text.len() <= MAX_DOCUMENT / 4 * 3
        && !text.contains(['\n', '\r'])
        && validation::web_url(text).is_ok()
    {
        return Some(Secret(format!(
            "throne://addsub/{}",
            dto::encode64(text.as_bytes())
        )));
    }
    None
}

impl App {
    pub(super) fn file(&mut self, ctx: &Context, job: FileJob) {
        if let Err(issue) = self.files.start(job, ctx) {
            self.dialog_issue = Some(issue);
            self.store.issue = Some(issue);
        } else {
            self.file_origin = self.dialog_id;
        }
    }
    pub(super) fn file_events(&mut self, ctx: &Context) {
        let l = self.prefs.lang;
        if let Some(result) = self.files.poll() {
            match result {
                Ok(FileResult::Read(data, Destination::Theme)) => self.import_theme_json(ctx, data),
                Ok(FileResult::Read(data, dest)) if self.file_origin == self.dialog_id => {
                    self.accept_input(data, dest)
                }
                Ok(FileResult::Saved) => self.flash(l.t("Файл сохранён", "File saved")),
                Err(e) => self.report(e),
                _ => {}
            }
        }
        if self.dialog.is_none() && !self.hidden.get() {
            let path = ctx.input(|i| i.raw.dropped_files.first().and_then(|f| f.path.clone()));
            if let Some(path) = path {
                let dest = if self.page == Page::Routes {
                    Destination::Route
                } else {
                    Destination::Auto
                };
                self.file(ctx, FileJob::Read(Some(path), dest));
            }
        }
    }
    pub(super) fn paste(&mut self, dest: Destination) {
        match self.clipboard.read() {
            Ok(data) => self.accept_input(data, dest),
            Err(e) => self.report(e),
        }
    }
    pub(super) fn accept_input(&mut self, data: Secret, dest: Destination) {
        if dest == Destination::RuleSet {
            if let Some(Dialog::RuleSets(form)) = &mut self.dialog {
                form.file = Some(data);
            }
            return;
        }
        let text = data.0.trim();
        if text.len() > MAX_DOCUMENT {
            self.report(Issue::TooLarge);
            return;
        }
        if text.is_empty() {
            self.report(Issue::EmptySelection);
            return;
        }
        if dest == Destination::Auto
            && (text.starts_with("otpauth://") || text.starts_with("otpauth-migration://"))
        {
            self.show(Dialog::Confirm(Confirm::ImportOtp(data)));
            return;
        }
        if matches!(
            dest,
            Destination::Application | Destination::Har | Destination::Otp
        ) {
            self.extra_input(data, dest);
            return;
        }
        if dest == Destination::Route
            || ["throne://route/", "throne://remoteroute/"]
                .iter()
                .any(|prefix| strip_scheme(text, prefix).is_some())
            || (text.starts_with('{') && text.contains("throne-route"))
        {
            self.import_route(Some(data));
            return;
        }
        if dest == Destination::Auto
            && let Some(data) = subscription(text)
        {
            self.fetch(Op::PreviewSource { data }, Purpose::PreviewSource(false));
            return;
        }
        if let Some(Dialog::Import(form)) = &mut self.dialog {
            form.data = data;
            form.reveal = false;
            form.preview = None;
            self.dialog_issue = None;
        } else {
            self.import_profiles(Some(data));
        }
    }
    pub(super) fn import_profiles(&mut self, data: Option<Secret>) {
        let Some(group) = self.default_group() else {
            self.new_group(None);
            return;
        };
        self.show(Dialog::Import(Box::new(Import {
            data: data.unwrap_or_default(),
            group,
            preview: None,
            reveal: false,
        })));
    }
    pub(super) fn import_editor(&mut self, ui: &mut Ui, form: &mut Import) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Импорт профилей", "Import profiles")) {
            return true;
        }
        self.group_combo(ui, &mut form.group);
        if let Some(rows) = &form.preview {
            c::secondary(ui, l.profiles(rows.len()));
            c::rule(ui);
            ScrollArea::vertical()
                .id_salt("preview")
                .max_height(205.)
                .auto_shrink([false, true])
                .show_rows(ui, 28., rows.len(), |ui, range| {
                    let p = Palette::get(ui);
                    for n in range {
                        let row = &rows[n];
                        let (rect, _) =
                            ui.allocate_exact_size(vec2(ui.available_width(), 28.), Sense::hover());
                        c::clipped(
                            ui,
                            c::column(rect, 0., rect.width() - 122.),
                            &row.name,
                            medium(size::BODY),
                            p.text,
                            Align::LEFT,
                        );
                        c::clipped(
                            ui,
                            c::column(rect, rect.width() - 122., 122.),
                            &row.kind.as_str().to_uppercase(),
                            body(size::CAPTION),
                            p.subtle,
                            Align::RIGHT,
                        );
                    }
                });
            c::rule(ui);
            if c::quiet(ui, l.t("Изменить данные", "Edit source")).clicked() {
                form.preview = None;
                return false;
            }
        } else {
            let label = l.t("Ссылки или JSON", "Links or JSON");
            let name = c::field_label(ui, label);
            if form.data.0.len() <= 8192 {
                ui.add(
                    egui::TextEdit::multiline(&mut form.data.0)
                        .password(!form.reveal)
                        .desired_width(ui.available_width())
                        .desired_rows(4)
                        .margin(egui::Margin::same(8))
                        .char_limit(MAX_DOCUMENT),
                )
                .labelled_by(name.id);
            } else {
                c::secondary(
                    ui,
                    format!(
                        "{}   {}",
                        l.t("Данные загружены", "Data loaded"),
                        l.bytes(form.data.0.len() as u64)
                    ),
                );
                if c::quiet(ui, l.t("Очистить", "Clear")).clicked() {
                    form.data = Secret::default();
                }
            }
            c::line(ui, 32., |ui| {
                if c::plain(ui, l.t("Из буфера", "Paste"), icon::CLIPBOARD_TEXT).clicked() {
                    match self.clipboard.read() {
                        Ok(text) => form.data = text,
                        Err(e) => self.dialog_issue = Some(e),
                    }
                }
                if c::plain(ui, l.t("Файл или QR", "File or QR"), icon::FOLDER_OPEN).clicked()
                {
                    self.file(ui.ctx(), FileJob::Read(None, Destination::Profiles));
                }
                if form.data.0.len() <= 8192 {
                    c::checkbox(ui, &mut form.reveal, l.t("Показать", "Show"));
                }
            });
        }
        let preview = form.preview.is_some();
        let valid = if let Some(rows) = &form.preview {
            !rows.is_empty()
        } else {
            !form.data.0.trim().is_empty()
        };
        match dialog_buttons(
            ui,
            l,
            if preview {
                l.add()
            } else {
                l.t("Проверить", "Preview")
            },
            valid,
            false,
        ) {
            Decision::Cancel => true,
            Decision::Submit => {
                if preview {
                    self.submit(
                        Op::Import {
                            group_id: form.group,
                            data: form.data.clone(),
                            replace: false,
                        },
                        Purpose::SaveProfile,
                    );
                } else {
                    let text = form.data.0.trim();
                    if strip_scheme(text, "throne://route/").is_some()
                        || strip_scheme(text, "throne://remoteroute/").is_some()
                    {
                        self.import_route(Some(form.data.clone()));
                    } else {
                        if let Some(data) = subscription(text) {
                            self.submit(Op::PreviewSource { data }, Purpose::PreviewSource(false));
                        } else {
                            self.submit(
                                Op::PreviewImport {
                                    data: form.data.clone(),
                                },
                                Purpose::Preview,
                            );
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }

    pub(super) fn export_profiles(&mut self, ids: Vec<Id>) {
        self.show(Dialog::Export(Box::new(Export::new(Source::Profiles(ids)))));
    }
    pub(super) fn export_route(&mut self, id: Id) {
        self.show(Dialog::Export(Box::new(Export::new(Source::Route(id)))));
    }
    pub(super) fn export_otp(&mut self, ids: Vec<Id>) {
        self.show(Dialog::Export(Box::new(Export::new(Source::Otp(ids)))));
    }

    pub(super) fn export_ready(&mut self, _ctx: &Context, data: Secret) {
        if let Some(Dialog::Export(form)) = &mut self.dialog {
            form.data = Some(data);
        }
    }

    pub(super) fn copy(&mut self, text: &str, sensitive: bool) {
        let l = self.prefs.lang;
        let expires = sensitive && self.prefs.clipboard_timeout;
        match self.clipboard.write(text, expires) {
            Ok(()) => self.flash(if expires {
                l.t("Скопировано на 30 секунд", "Copied for 30 seconds")
            } else {
                l.t("Скопировано", "Copied")
            }),
            Err(e) => {
                self.dialog_issue = Some(e);
                self.store.issue = Some(e);
            }
        }
    }
    pub(super) fn export_editor(&mut self, ui: &mut Ui, form: &mut Export) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.export()) {
            return true;
        }
        let route = matches!(form.source, Source::Route(_));
        let otp = matches!(form.source, Source::Otp(_));
        let warning = if route {
            l.t(
                "В файле могут быть адреса сайтов и пути к приложениям.",
                "The exported rules can contain domains and application paths.",
            )
        } else {
            l.t(
                "Передавайте данные только доверенному получателю. Они содержат ключи доступа.",
                "Share only with a trusted recipient. This export includes credentials.",
            )
        };
        c::secondary(ui, warning);
        let before = (form.format, form.otp_format);
        if otp {
            use dto::OtpFormat::*;
            c::line(ui, 36., |ui| {
                c::choice(ui, &mut form.otp_format, Links, l.t("Ссылки", "Links"));
                c::choice(ui, &mut form.otp_format, Json, "JSON");
                ui.add_enabled_ui(!self.backend.demo(), |ui| {
                    c::choice(ui, &mut form.otp_format, Migration, "Google Authenticator");
                });
            });
        } else {
            c::line(ui, 36., |ui| {
                c::choice(ui, &mut form.format, ExportFormat::Json, "JSON");
                c::choice(
                    ui,
                    &mut form.format,
                    ExportFormat::Links,
                    l.t("Ссылка", "Link"),
                );
                if !route {
                    c::choice(ui, &mut form.format, ExportFormat::Base64, "Base64");
                }
            });
        }
        if before != (form.format, form.otp_format) {
            form.qr = None;
            form.data = None;
            form.reveal = false;
            self.dialog_issue = None;
        }
        if let Some(value) = &form.data {
            c::line(ui, 38., |ui| {
                if c::primary(ui, l.t("Скопировать", "Copy"), icon::COPY).clicked() {
                    self.copy(&value.0, true);
                }
                if c::plain(
                    ui,
                    l.t("Сохранить файл", "Save file"),
                    icon::FILE_ARROW_DOWN,
                )
                .clicked()
                {
                    let filename = match (route, form.format) {
                        (true, ExportFormat::Json) => "profile.throne-route.json",
                        _ if otp && form.otp_format == dto::OtpFormat::Json => "otp.json",
                        (false, ExportFormat::Json) => "profiles.json",
                        _ if otp => "otp.txt",
                        _ => "throne.txt",
                    };
                    self.file(
                        ui.ctx(),
                        FileJob::Save {
                            data: value.clone(),
                            filename,
                        },
                    );
                }
                if c::plain(ui, "QR", icon::QR_CODE).clicked() {
                    if form.qr.is_some() {
                        form.qr = None;
                    } else {
                        match files::qr(&value.0) {
                            Ok(pixels) => {
                                let n = pixels.width() as usize;
                                form.qr = Some(ui.ctx().load_texture(
                                    "export",
                                    egui::ColorImage::from_gray([n, n], &pixels),
                                    egui::TextureOptions::NEAREST,
                                ));
                            }
                            Err(e) => self.dialog_issue = Some(e),
                        }
                    }
                }
            });
            if let Some(texture) = &form.qr {
                let px = ui.ctx().pixels_per_point();
                let target = texture.size_vec2();
                let scale = (274. * px / target.x).floor().max(1.) / px;
                ui.vertical_centered(|ui| {
                    ui.image((texture.id(), target * scale));
                });
            }
            if value.0.len() < 8192 {
                c::checkbox(ui, &mut form.reveal, l.t("Показать текст", "Show text"));
                if form.reveal {
                    ScrollArea::vertical().max_height(140.).show(ui, |ui| {
                        ui.add(
                            egui::Label::new(RichText::new(&value.0).monospace())
                                .wrap()
                                .selectable(false),
                        );
                    });
                }
            } else {
                c::caption(
                    ui,
                    l.t(
                        "Текст слишком большой для просмотра. Скопируйте или сохраните файл.",
                        "Text is too large to display here. Copy it or save to a file.",
                    ),
                );
            }
        } else {
            match dialog_buttons(ui, l, l.t("Подготовить", "Prepare export"), true, false)
            {
                Decision::Cancel => return true,
                Decision::Submit => match &form.source {
                    Source::Profiles(ids) => self.submit(
                        Op::Export {
                            ids: ids.clone(),
                            format: form.format,
                        },
                        Purpose::ExportProfile,
                    ),
                    Source::Route(id) => {
                        let link = form.format == ExportFormat::Links;
                        self.submit(
                            Op::ExportRoute { id: *id, link },
                            Purpose::ExportRoute(link),
                        );
                    }
                    Source::Otp(ids) => {
                        let command = if ids.len() == 1 && form.otp_format == dto::OtpFormat::Links
                        {
                            Op::OtpExport { id: ids[0] }
                        } else {
                            Op::OtpExportBatch {
                                ids: ids.clone(),
                                format: form.otp_format,
                            }
                        };
                        self.submit(command, Purpose::ExportProfile)
                    }
                },
                _ => {}
            }
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_single_source_links_go_to_source_preview() {
        assert!(subscription("ss://key@example.org").is_none());
        assert!(subscription("https://example.org/a\nhttps://example.org/b").is_none());
        let address = "https://example.org/list#Home";
        let link = subscription(address).unwrap();
        let path = strip_scheme(&link.0, "throne://addsub/").unwrap();
        assert_eq!(dto::decode64(path).unwrap(), address.as_bytes());
        assert!(subscription("HTTPS://example.org/list").is_some());
        assert!(subscription("https://sub.example.org/api?account=user@domain.com").is_some());
        assert!(subscription("https://user:pass@sub.example.org/api").is_none());
    }
}
