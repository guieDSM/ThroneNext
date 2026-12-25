//! Rule-set metadata lives in the core. Routes hold only a tag and a
//! validated asset name. The UI never passes a path to an engine.
use super::*;
use dto::{RuleSet, RuleSetInfo, RuleSetSource, Secret};

#[derive(Default)]
pub(super) struct Assets {
    entries: Vec<RuleSetInfo>,
    installing: bool,
    remove: Option<String>,
    job: Option<u64>,
    remote: bool,
    url: Secret,
    pub reveal: bool,
    pub file: Option<Secret>,
    digest: String,
    trusted: bool,
}

#[derive(Default)]
pub(super) struct Binding {
    entries: Option<Vec<RuleSetInfo>>,
    selected: Option<usize>,
    tag: String,
}

impl Binding {
    fn add(&mut self, route: &mut dto::Route) -> Checked<()> {
        let set = self
            .entries
            .as_ref()
            .and_then(|entries| entries.get(self.selected?))
            .ok_or(Issue::EmptySelection)?;
        let tag = self.tag.trim();
        if tag.is_empty()
            || tag.len() > 96
            || !tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        {
            return Err(Issue::RuleTag);
        }
        if route.rule_set.iter().any(|s| s.tag == tag) {
            return Err(Issue::Duplicate);
        }
        if route.rule_set.len() >= 256 {
            return Err(Issue::TooLarge);
        }
        route.rule_set.push(RuleSet {
            file: set.file.clone(),
            tag: tag.into(),
            origin: None,
        });
        self.selected = None;
        self.tag.clear();
        Ok(())
    }
}

impl Assets {
    fn operation(&self) -> Checked<Op> {
        let sha256 = self.digest.trim().to_ascii_lowercase();
        if !self.trusted || RuleSet::managed_file(&sha256).is_err() {
            return Err(Issue::Checksum);
        }
        let source = if self.remote {
            dto::remote_url(self.url.0.trim()).map_err(|_| Issue::Url)?;
            RuleSetSource::Https(Secret(self.url.0.trim().to_owned()))
        } else {
            RuleSetSource::Base64(self.file.clone().ok_or(Issue::EmptySelection)?)
        };
        Ok(Op::InstallRuleSet { source, sha256 })
    }
}

impl App {
    pub(super) fn show_assets(&mut self) {
        self.show(Dialog::RuleSets(Box::default()));
        self.submit(Op::RuleSets {}, Purpose::RuleSets);
    }
    pub(super) fn assets_result(&mut self, reply: Reply) {
        match (&mut self.dialog, reply) {
            (Some(Dialog::RouteForm(form)), Reply::RuleSets(entries)) => {
                form.binding.entries = Some(entries)
            }
            (Some(Dialog::RuleSets(form)), Reply::RuleSets(entries)) => {
                self.settings.assets = Some(entries.clone());
                **form = Assets {
                    entries,
                    ..Assets::default()
                };
            }
            (Some(Dialog::RuleSets(form)), Reply::Ok) => {
                form.remove = None;
                self.submit(Op::RuleSets {}, Purpose::RuleSets);
            }
            (Some(Dialog::RuleSets(form)), Reply::Job(id)) => form.job = Some(id),
            _ => self.dialog_issue = Some(Issue::Protocol),
        }
    }
    pub(super) fn asset_finished(&mut self, job_id: u64, error: Option<dto::Error>) {
        if let Some(Dialog::RuleSets(form)) = &mut self.dialog
            && form.job == Some(job_id)
        {
            form.job = None;
            if let Some(e) = error {
                self.dialog_issue = Some(e.into());
                self.store.issue = None;
            } else {
                self.submit(Op::RuleSets {}, Purpose::RuleSets);
            }
        }
    }

    pub(super) fn rule_sets(&mut self, ui: &mut Ui, f: &mut Assets) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Наборы правил", "Rule sets")) {
            return true;
        }
        if f.job.is_some() {
            c::secondary(
                ui,
                l.t(
                    "Ядро проверяет и устанавливает набор…",
                    "Verifying and installing the rule set…",
                ),
            );
            return false;
        }
        if let Some(digest) = &f.remove {
            c::secondary(
                ui,
                l.t(
                    "Удалить установленный файл с этой контрольной суммой?",
                    "Remove the installed file with this checksum?",
                ),
            );
            ui.add(egui::Label::new(RichText::new(digest).monospace()).wrap());
            match dialog_buttons(ui, l, l.delete(), true, true) {
                Decision::Submit => self.submit(
                    Op::RemoveRuleSet {
                        sha256: digest.clone(),
                    },
                    Purpose::RuleSets,
                ),
                Decision::Cancel => {
                    f.remove = None;
                    self.dialog_issue = None;
                }
                _ => {}
            }
            return false;
        }
        if f.installing {
            c::line(ui, 38., |ui| {
                c::choice(ui, &mut f.remote, false, l.t("Файл", "File"));
                c::choice(ui, &mut f.remote, true, "HTTPS");
            });
            if f.remote {
                c::field(
                    ui,
                    l.t("Ссылка на файл SRS", "SRS file URL"),
                    &mut f.url.0,
                    "https://",
                    !f.reveal,
                );
                c::checkbox(ui, &mut f.reveal, l.t("Показать адрес", "Show URL"));
            } else {
                c::line(ui, 38., |ui| {
                    if c::plain(ui, l.t("Выбрать файл SRS", "Choose SRS file"), icon::FOLDER)
                        .clicked()
                    {
                        self.file(ui.ctx(), FileJob::Read(None, Destination::RuleSet));
                    }
                    if let Some(data) = &f.file {
                        c::caption(
                            ui,
                            l.bytes((data.0.trim_end_matches('=').len() * 3 / 4) as u64),
                        );
                    } else {
                        c::caption(ui, l.t("До 6 МиБ", "Up to 6 MiB"));
                    }
                });
            }
            c::input(
                ui,
                "SHA-256",
                &mut f.digest,
                l.t("64 шестнадцатеричных знака", "64 hexadecimal characters"),
            );
            c::checkbox(
                ui,
                &mut f.trusted,
                l.t(
                    "Контрольная сумма получена из доверенного источника",
                    "I obtained the checksum from a trusted source",
                ),
            );
            c::caption(
                ui,
                l.t(
                    "Ядро проверит файл перед установкой.",
                    "The core verifies the file before installation.",
                ),
            );
            let enabled = f.trusted
                && if f.remote {
                    !f.url.0.is_empty()
                } else {
                    f.file.is_some()
                };
            match dialog_buttons(ui, l, l.t("Установить", "Install"), enabled, false) {
                Decision::Submit => match f.operation() {
                    Ok(op) => self.submit(op, Purpose::RuleSets),
                    Err(e) => self.dialog_issue = Some(e),
                },
                Decision::Cancel => {
                    *f = Assets {
                        entries: std::mem::take(&mut f.entries),
                        ..Default::default()
                    };
                    self.dialog_issue = None;
                }
                _ => {}
            }
            return false;
        }
        let demo = self.backend.demo();
        c::caption(
            ui,
            if demo {
                l.t(
                    "Примеры для маршрутов. Установка доступна при работе с ядром.",
                    "Sample files for routes. Installation requires a local core.",
                )
            } else {
                l.t(
                    "В параметрах маршрута задайте метку для нужного файла.",
                    "Assign a file tag in the routing profile settings.",
                )
            },
        );
        if f.entries.is_empty() && self.waiting.is_none() {
            c::secondary(
                ui,
                l.t("Нет установленных наборов.", "No rule sets installed."),
            );
        }
        ScrollArea::vertical()
            .id_salt("srs")
            .max_height(305.)
            .show_rows(ui, 44., f.entries.len(), |ui, range| {
                for index in range {
                    let s = &f.entries[index];
                    c::line(ui, 44., |ui| {
                        let (rect, r) = ui.allocate_exact_size(
                            vec2(ui.available_width() - 90., 44.),
                            Sense::hover(),
                        );
                        let kind = if s.managed {
                            l.t("Установлен", "Installed")
                        } else {
                            l.t("Из комплекта", "Bundled")
                        };
                        c::pair(
                            ui,
                            rect,
                            &s.file,
                            &format!("{kind}   ·   {}", l.bytes(s.bytes)),
                            false,
                        );
                        r.on_hover_text(&s.file);
                        c::trailing(ui, |ui| {
                            if s.managed
                                && let Some(id) = RuleSet::digest(&s.file)
                            {
                                let available = self.store.link.phase == Phase::Idle
                                    && self.store.jobs.is_empty()
                                    && !demo;
                                if ui
                                    .add_enabled_ui(available, |ui| {
                                        c::tool(ui, icon::TRASH, l.delete())
                                    })
                                    .inner
                                    .clicked()
                                {
                                    f.remove = Some(id.into());
                                }
                            }
                            if c::tool(
                                ui,
                                icon::COPY,
                                l.t("Скопировать имя файла", "Copy filename"),
                            )
                            .clicked()
                            {
                                self.copy(&s.file, false);
                            }
                        });
                    });
                }
            });
        c::line(ui, 38., |ui| {
            if c::tool(ui, icon::ARROWS_CLOCKWISE, l.refresh()).clicked() {
                self.submit(Op::RuleSets {}, Purpose::RuleSets)
            }
            c::trailing(ui, |ui| {
                if c::plain(ui, l.close(), "").clicked() {
                    return true;
                }
                if !demo && c::primary(ui, l.t("Установить", "Install"), icon::PLUS).clicked()
                {
                    f.installing = true;
                }
                false
            })
        })
    }

    pub(super) fn binding(
        &mut self,
        ui: &mut Ui,
        b: &mut Binding,
        route: &mut dto::Route,
        locked: bool,
    ) {
        let l = self.prefs.lang;
        let mut remove = None;
        for (i, set) in route.rule_set.iter_mut().enumerate() {
            ui.push_id(("srs-link", i), |ui| {
                c::line(ui, 40., |ui| {
                    let (area, r) = ui
                        .allocate_exact_size(vec2(ui.available_width() - 92., 40.), Sense::hover());
                    let file = if set.file.is_empty() {
                        l.t("Нужен локальный файл", "Missing local file")
                    } else {
                        &set.file
                    };
                    c::pair(ui, area, &set.tag, file, false);
                    r.on_hover_text(file);
                    c::trailing(ui, |ui| {
                        if !locked
                            && c::tool(
                                ui,
                                icon::MINUS,
                                l.t("Убрать из маршрута", "Detach from route"),
                            )
                            .clicked()
                        {
                            remove = Some(i);
                        }
                        if let Some(origin) = &set.origin
                            && c::tool(
                                ui,
                                icon::COPY,
                                l.t(
                                    "Скопировать адрес источника с ключом",
                                    "Copy source URL including credentials",
                                ),
                            )
                            .clicked()
                        {
                            self.copy(&origin.0, true);
                        }
                    });
                });
                if let Some(entries) = &b.entries
                    && !entries.is_empty()
                {
                    let mut pick = entries.iter().position(|e| e.file == set.file);
                    let mut choices = vec![(None, l.t("Выберите файл SRS", "Choose an SRS file"))];
                    choices.extend(
                        entries
                            .iter()
                            .enumerate()
                            .map(|(i, r)| (Some(i), r.file.as_str())),
                    );
                    if c::combo(
                        ui,
                        "asset-substitution",
                        &mut pick,
                        &choices,
                        ui.available_width(),
                    ) && let Some(index) = pick
                    {
                        set.file.clone_from(&entries[index].file);
                    }
                }
            });
        }
        if let Some(i) = remove {
            route.rule_set.remove(i);
        }
        if route.rule_set.iter().any(|s| s.file.is_empty()) {
            c::caption(ui,l.t("Установите проверенный файл SRS в настройках ядра и назначьте его метке. До этого маршрут нельзя запустить или экспортировать.",
                "Install a verified SRS file under Core and assign it to the tag before starting or exporting this route."));
        }
        if locked && route.rule_set.is_empty() {
            return;
        }
        let Some(entries) = &b.entries else {
            let action = if route.rule_set.is_empty() {
                l.t("Добавить набор правил…", "Attach rule set…")
            } else {
                l.t("Выбрать локальные файлы…", "Choose local files…")
            };
            if c::quiet(ui, action).clicked() {
                self.submit(Op::RuleSets {}, Purpose::RuleSets);
            }
            return;
        };
        if entries.is_empty() {
            c::caption(
                ui,
                l.t(
                    "Установите набор правил в настройках ядра.",
                    "Install a rule set in Core settings.",
                ),
            );
            return;
        }
        if locked {
            return;
        }
        let mut choices = vec![(None, l.t("Выберите файл SRS", "Choose an SRS file"))];
        choices.extend(
            entries
                .iter()
                .enumerate()
                .map(|(i, r)| (Some(i), r.file.as_str())),
        );
        c::combo(
            ui,
            "asset-file",
            &mut b.selected,
            &choices,
            ui.available_width(),
        );
        c::line(ui, 36., |ui| {
            let tag_label = l.t("Метка для правил", "Tag for rules");
            ui.add_sized(
                [ui.available_width() - 126., layout::CONTROL],
                egui::TextEdit::singleline(&mut b.tag)
                    .char_limit(96)
                    .hint_text(tag_label),
            )
            .widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::TextEdit, true, tag_label));
            c::trailing(ui, |ui| {
                if c::plain(ui, l.add(), icon::PLUS).clicked() {
                    self.dialog_issue = b.add(route).err();
                }
            });
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn source_and_binding_require_explicit_trust_and_distinct_tags() {
        let mut f = Assets {
            digest: "A".repeat(64),
            url: Secret("https://example.org/net.srs".into()),
            remote: true,
            ..Default::default()
        };
        assert!(matches!(f.operation(), Err(Issue::Checksum)));
        f.trusted = true;
        assert!(
            matches!(f.operation(),Ok(Op::InstallRuleSet{sha256,..}) if sha256=="a".repeat(64))
        );
        f.url = Secret("http://example.org/file".into());
        assert!(matches!(f.operation(), Err(Issue::Url)));
        let mut route = dto::Route::default();
        let mut b = Binding {
            entries: Some(vec![RuleSetInfo {
                file: "net.srs".into(),
                bytes: 7,
                managed: false,
            }]),
            selected: Some(0),
            tag: "network".into(),
        };
        b.add(&mut route).unwrap();
        b.selected = Some(0);
        b.tag = "network".into();
        assert_eq!(b.add(&mut route), Err(Issue::Duplicate));
        b.tag = "../file".into();
        assert_eq!(b.add(&mut route), Err(Issue::RuleTag));
        assert_eq!(route.rule_set[0].file, "net.srs");
    }
}
