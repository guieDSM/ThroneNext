use super::*;
use crate::{
    core_client::dto::Secret,
    routes::{Document, strip_scheme},
};
use std::collections::VecDeque;

#[derive(Default)]
pub(super) struct RouteImport {
    data: Secret,
    preview: Option<RouteSource>,
    reveal: bool,
    automatic: bool,
}

enum RouteSource {
    File(Document),
    Remote(VecDeque<dto::Route>),
}

impl RouteSource {
    fn parse(text: &str, l: Lang) -> Checked<Self> {
        let text = text.trim();
        let decoded;
        let list = if let Some(encoded) = strip_scheme(text, "throne://remoteroute/") {
            decoded = Secret(
                String::from_utf8(dto::decode64(encoded).map_err(|_| Issue::Encoding)?)
                    .map_err(|_| Issue::Encoding)?,
            );
            &decoded.0
        } else if text.starts_with("https://") || text.starts_with("http://") {
            text
        } else {
            return Document::parse(text, l.t("Импортированный маршрут", "Imported route"))
                .map(Self::File);
        };
        let mut routes = VecDeque::new();
        for line in list.lines().map(str::trim).filter(|s| !s.is_empty()) {
            if routes.len() >= 64 {
                return Err(Issue::TooLarge);
            }
            let (src, name) = line.split_once('#').unwrap_or((line, ""));
            let url = dto::remote_url(src).map_err(|_| Issue::Url)?;
            let name = if name.is_empty() {
                url.host_str().ok_or(Issue::Url)?
            } else {
                name
            };
            routes.push_back(dto::Route {
                name: validation::name(name)?,
                remote_url: Some(Secret(src.to_owned())),
                ..Default::default()
            });
        }
        if routes.is_empty() {
            return Err(Issue::InvalidRoute);
        }
        Ok(Self::Remote(routes))
    }
}

impl App {
    pub(super) fn import_route(&mut self, data: Option<Secret>) {
        if let Some(Dialog::RouteImport(form)) = &mut self.dialog {
            form.data = data.unwrap_or_default();
            form.preview = None;
            self.dialog_issue = None;
        } else {
            self.show(Dialog::RouteImport(Box::new(RouteImport {
                data: data.unwrap_or_default(),
                ..Default::default()
            })));
        }
    }
    pub(super) fn remote_saved(&mut self, id: Id) {
        self.store.queue(Op::RefreshRoute { id }, Purpose::Refresh);
        if let Some(Dialog::RouteImport(form)) = &mut self.dialog
            && let Some(RouteSource::Remote(routes)) = &mut form.preview
        {
            routes.pop_front();
            if let Some(next) = routes.front() {
                let mut route = next.clone();
                route.auto_update = form.automatic;
                self.submit(
                    Op::SaveRoute {
                        id: None,
                        route: Box::new(route),
                    },
                    Purpose::AddSource,
                );
                return;
            }
        }
        self.dismiss();
        self.flash(self.prefs.lang.t("Источники добавлены", "Sources added"));
    }

    pub(super) fn route_import_editor(&mut self, ui: &mut Ui, form: &mut RouteImport) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Импорт маршрутов", "Import routes")) {
            return true;
        }
        match &mut form.preview {
            None => {
                let label =
                    c::field_label(ui, l.t("Ссылка, JSON или base64", "Link, JSON or base64"));
                if form.data.0.len() <= 8192 {
                    ui.add(
                        egui::TextEdit::multiline(&mut form.data.0)
                            .password(!form.reveal)
                            .desired_width(ui.available_width())
                            .desired_rows(4)
                            .margin(egui::Margin::same(8))
                            .char_limit(dto::MAX_DOCUMENT),
                    )
                    .labelled_by(label.id);
                } else {
                    c::secondary(ui, l.bytes(form.data.0.len() as u64));
                }
                c::line(ui, 32., |ui| {
                    if c::plain(ui, l.t("Из буфера", "Paste"), icon::CLIPBOARD_TEXT).clicked()
                    {
                        match self.clipboard.read() {
                            Ok(text) => form.data = text,
                            Err(e) => self.dialog_issue = Some(e),
                        }
                    }
                    if c::plain(ui, l.t("Открыть файл", "Open file"), icon::FOLDER_OPEN).clicked()
                    {
                        self.file(ui.ctx(), FileJob::Read(None, Destination::Route));
                    }
                    if form.data.0.len() <= 8192 {
                        ui.checkbox(&mut form.reveal, l.t("Показать", "Show"));
                    }
                });
            }
            Some(RouteSource::File(doc)) => {
                c::section(ui, doc.name());
                c::secondary(
                    ui,
                    format!(
                        "{}  {}   ·   {}",
                        l.t("Правил", "Rules"),
                        doc.rules().len(),
                        if doc.raw() {
                            l.t("Исходный JSON", "Raw JSON")
                        } else {
                            l.outbound(doc.outbound())
                        }
                    ),
                );
                c::caption(
                    ui,
                    l.t(
                        "Будет создан отдельный профиль маршрутизации.",
                        "This creates a separate routing profile.",
                    ),
                );
            }
            Some(RouteSource::Remote(routes)) => {
                c::secondary(ui,l.t("Ядро загрузит правила с указанных сайтов. Проверьте источники перед добавлением.","The core will download rules from these sites. Check the sources before adding them."));
                for route in routes {
                    let host = route
                        .remote_url
                        .as_ref()
                        .and_then(|v| url::Url::parse(&v.0).ok())
                        .and_then(|u| u.host_str().map(str::to_owned))
                        .unwrap_or_default();
                    ui.label(format!("{}   ·   {host}", route.name));
                }
                c::switch_line(
                    ui,
                    l.t("Обновлять автоматически", "Automatic refresh"),
                    &mut form.automatic,
                );
            }
        }
        if form.preview.is_some() && c::quiet(ui, l.t("Изменить данные", "Edit source")).clicked()
        {
            form.preview = None;
            self.dialog_issue = None;
        }
        let label = if form.preview.is_none() {
            l.t("Проверить", "Preview")
        } else {
            l.add()
        };
        match dialog_buttons(ui, l, label, !form.data.0.trim().is_empty(), false) {
            Decision::Cancel => true,
            Decision::Submit => {
                match &form.preview {
                    None => match RouteSource::parse(&form.data.0, l) {
                        Ok(src) => {
                            form.preview = Some(src);
                            self.dialog_issue = None;
                        }
                        Err(e) => self.dialog_issue = Some(e),
                    },
                    Some(RouteSource::File(_)) => self.submit(
                        Op::ImportRoute {
                            data: form.data.clone(),
                        },
                        Purpose::SaveRoute,
                    ),
                    Some(RouteSource::Remote(routes)) => {
                        if let Some(first) = routes.front() {
                            let mut route = first.clone();
                            route.auto_update = form.automatic;
                            self.submit(
                                Op::SaveRoute {
                                    id: None,
                                    route: Box::new(route),
                                },
                                Purpose::AddSource,
                            );
                        }
                    }
                }
                false
            }
            _ => false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn each_remote_is_validated_before_any_mutation() {
        let link = |text: &str| format!("throne://remoteroute/{}", dto::encode64(text.as_bytes()));
        let good = link("https://example.org/a#Office\nhttps://example.com/b");
        let Ok(RouteSource::Remote(items)) = RouteSource::parse(&good, Lang::En) else {
            panic!()
        };
        assert_eq!(items.len(), 2);
        assert_eq!(items[0].name, "Office");
        assert!(!items[0].auto_update);
        assert!(
            RouteSource::parse(&link("https://example.com\nhttp://example.org"), Lang::En).is_err()
        );
    }
}
