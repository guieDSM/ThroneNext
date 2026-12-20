//! List legacy identities without reading the archived secrets. Only an
//! explicit export requests the chunks. Never render the document in egui.
use super::*;
use dto::{LegacyCategory, LegacyChunk, LegacyItem, Secret};

const LIMIT: u16 = 64;

#[derive(Default)]
pub(super) struct Archive {
    page: u32,
    rows: Vec<LegacyItem>,
    selected: Option<LegacyItem>,
    data: Secret,
}

fn title(l: Lang, item: LegacyItem) -> String {
    use LegacyCategory::*;
    let kind = match item.category {
        Group => l.group(),
        GroupLinks => l.t("Связи группы", "Group links"),
        Profile => l.t("Профиль", "Profile"),
        Route => l.route(),
        Otp => l.t("Одноразовые пароли", "One-time passwords"),
        Selector => l.t("Автовыбор", "Server selection"),
        Settings => l.settings(),
        ConfigMeta => l.t("Данные конфигурации", "Configuration metadata"),
        AppMeta => l.t("Данные приложения", "Application metadata"),
    };
    format!("{kind}  #{}", item.source_id)
}

impl Archive {
    fn append(&mut self, chunk: LegacyChunk) -> Checked<Option<u32>> {
        let len = self
            .data
            .0
            .len()
            .checked_add(chunk.data.0.len())
            .ok_or(Issue::TooLarge)?;
        if len > dto::MAX_ASSET {
            return Err(Issue::TooLarge);
        }
        if chunk.data.0.is_empty() || chunk.next.is_some_and(|next| next as usize != len) {
            return Err(Issue::Protocol);
        }
        self.data.0.push_str(&chunk.data.0);
        if chunk.next.is_none() {
            serde_json::from_str::<serde::de::IgnoredAny>(&self.data.0).map_err(|_| Issue::Json)?;
        }
        Ok(chunk.next)
    }
}

impl App {
    pub(super) fn show_archive(&mut self, page: u32) {
        self.show(Dialog::Archive(Archive {
            page,
            ..Default::default()
        }));
        self.submit(
            Op::LegacyItems {
                offset: page.saturating_mul(u32::from(LIMIT)),
                limit: LIMIT,
            },
            Purpose::Archive,
        );
    }
    pub(super) fn archive_result(&mut self, ctx: &Context, reply: Reply) {
        let Some(Dialog::Archive(a)) = &mut self.dialog else {
            return;
        };
        match reply {
            Reply::LegacyItems(rows) => a.rows = rows,
            Reply::LegacyChunk(chunk) => {
                let Some(item) = a.selected else {
                    self.dialog_issue = Some(Issue::Protocol);
                    return;
                };
                match a.append(chunk) {
                    Ok(Some(offset)) => {
                        self.submit(Op::ReadLegacy { item, offset }, Purpose::Archive)
                    }
                    Ok(None) => {
                        let data = std::mem::take(&mut a.data);
                        a.selected = None;
                        self.file(
                            ctx,
                            FileJob::Save {
                                data,
                                filename: "throne-legacy.json",
                            },
                        );
                    }
                    Err(e) => {
                        a.data = Secret::default();
                        self.dialog_issue = Some(e);
                    }
                }
            }
            _ => self.dialog_issue = Some(Issue::Protocol),
        }
    }

    pub(super) fn archive(&mut self, ui: &mut Ui, a: &mut Archive) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Архив переноса", "Migration archive")) {
            return true;
        }
        if self.waiting.is_some() {
            return false;
        }
        if let Some(item) = a.selected {
            ui.strong(title(l, item));
            c::secondary(ui,l.t(
                "JSON может содержать пароли и ключи. Сохраните файл в защищённой папке. Запись в архиве останется без изменений.",
                "The JSON may contain passwords and keys. Save it in a private folder. The archived record will stay intact."
            ));
            match dialog_buttons(ui, l, l.t("Сохранить JSON", "Save JSON"), true, false) {
                Decision::Submit => {
                    a.data = Secret::default();
                    self.submit(Op::ReadLegacy { item, offset: 0 }, Purpose::Archive);
                }
                Decision::Cancel => {
                    a.selected = None;
                    a.data = Secret::default();
                    self.dialog_issue = None;
                }
                _ => {}
            }
            return false;
        }
        c::caption(
            ui,
            l.t(
                "Откройте запись для сохранения исходного JSON.",
                "Choose a record to save its original JSON.",
            ),
        );
        if a.rows.is_empty() {
            c::secondary(ui, l.t("Записей больше нет.", "No more records."));
        }
        ScrollArea::vertical()
            .id_salt("archive-list")
            .max_height((ui.available_height() - 56.).clamp(120., 380.))
            .show_rows(ui, 40., a.rows.len(), |ui, range| {
                for i in range {
                    let item = a.rows[i];
                    let note = if item.category.quarantined() {
                        l.t("Требует проверки", "Needs review")
                    } else {
                        l.t("Оригинал", "Original")
                    };
                    if c::action_row(ui, icon::FILE_TEXT, &title(l, item), note).clicked() {
                        a.selected = Some(item);
                    }
                }
            });
        c::line(ui, 36., |ui| {
            ui.add_enabled_ui(a.page > 0, |ui| {
                if c::quiet(ui, l.t("Назад", "Previous")).clicked() {
                    self.show_archive(a.page.saturating_sub(1))
                }
            });
            c::caption(ui, format!("{} {}", l.t("Страница", "Page"), a.page + 1));
            c::trailing(ui, |ui| {
                ui.add_enabled_ui(a.rows.len() == LIMIT as usize, |ui| {
                    if c::quiet(ui, l.t("Далее", "Next")).clicked() {
                        self.show_archive(a.page + 1)
                    }
                });
            });
        });
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn chunks_are_contiguous_utf8_and_end_on_a_valid_document() {
        let mut a = Archive::default();
        let fragment = "{\"name\":\"К";
        let next = Some(fragment.len() as u32);
        let chunk = |data: &str, next| LegacyChunk {
            data: Secret(data.into()),
            next,
        };
        assert_eq!(a.append(chunk(fragment, Some(1))), Err(Issue::Protocol));
        assert_eq!(a.append(chunk("", Some(0))), Err(Issue::Protocol));
        assert_eq!(a.append(chunk(fragment, next)), Ok(next));
        assert_eq!(a.append(chunk("иев\"}", None)), Ok(None));
        assert_eq!(a.append(chunk("[]", None)), Err(Issue::Json));
    }
}
