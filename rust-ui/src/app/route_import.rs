use super::*;
use crate::{core_client::dto::Secret, routes::strip_scheme};
use std::collections::VecDeque;

#[derive(Default)]
pub(super) struct RouteImport {
    data: Secret,
    preview: Option<RouteSource>,
    pub reveal: bool,
    automatic: bool,
}

enum RouteSource {
    File(Box<dto::Route>),
    Remote(VecDeque<dto::Route>),
}

impl App {
    pub(super) fn route_preview(&mut self, route: Box<dto::Route>) {
        if let Some(Dialog::RouteImport(form)) = &mut self.dialog {
            form.preview = Some(RouteSource::File(route));
        }
    }
    pub(super) fn source_preview(
        &mut self,
        sources: Vec<crate::core_client::Source>,
        remote: bool,
    ) {
        if sources.is_empty() || sources.len() > 32 || sources.iter().any(|s| s.route != remote) {
            self.dialog_issue = Some(Issue::InvalidRoute);
            return;
        }
        if remote {
            let routes = sources
                .into_iter()
                .map(|s| dto::Route {
                    name: s.name,
                    remote_url: Some(s.url),
                    ..Default::default()
                })
                .collect();
            if let Some(Dialog::RouteImport(form)) = &mut self.dialog {
                form.preview = Some(RouteSource::Remote(routes));
            }
        } else if let Some(source) = sources.into_iter().next() {
            self.new_group(Some(source.url));
            if let Some(Dialog::Group(form)) = &mut self.dialog {
                form.group.name = source.name;
            }
        }
    }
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
                        c::checkbox(ui, &mut form.reveal, l.t("Показать", "Show"));
                    }
                });
            }
            Some(RouteSource::File(doc)) => {
                c::section(ui, &doc.name);
                if doc.rule_set.iter().any(|set| set.file.is_empty()) {
                    c::caption(ui,l.t(
                        "Перед подключением назначьте локальные файлы SRS в параметрах маршрута. Источники не загружаются автоматически.",
                        "Assign local SRS files in the routing profile before connecting. Imported sources are never fetched automatically."
                    ));
                }
                c::secondary(
                    ui,
                    format!(
                        "{}  {}   ·   {}",
                        l.t("Правил", "Rules"),
                        doc.rules.len(),
                        if doc.raw {
                            l.t("Исходный JSON", "Raw JSON").to_owned()
                        } else {
                            super::routing::target_name(l, &self.store, doc.default_outbound)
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
                    None => {
                        let text = form.data.0.trim();
                        let is_http = strip_scheme(text, "https://").is_some()
                            || strip_scheme(text, "http://").is_some();
                        if strip_scheme(text, "throne://remoteroute/").is_some()
                            || (is_http && text.len() <= dto::MAX_DOCUMENT / 4 * 3)
                        {
                            let data = if is_http {
                                Secret(format!(
                                    "throne://remoteroute/{}",
                                    dto::encode64(text.as_bytes())
                                ))
                            } else {
                                Secret(text.to_owned())
                            };
                            self.submit(Op::PreviewSource { data }, Purpose::PreviewSource(true));
                        } else {
                            self.submit(
                                Op::PreviewRoute {
                                    data: form.data.clone(),
                                },
                                Purpose::PreviewRoute,
                            );
                        }
                    }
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
