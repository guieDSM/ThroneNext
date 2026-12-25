//! Composite profiles refer to other catalog entries by stable ID.
mod inspector;
use super::*;
pub(super) use inspector::Inspector;
use settings::number;

impl App {
    pub(super) fn chain_editor(&self, ui: &mut Ui, id: Option<Id>, ids: &mut Vec<Id>) {
        let l = self.prefs.lang;
        c::caption(
            ui,
            l.t(
                "Расположите серверы от точки входа до выхода в интернет.",
                "Order servers from your entry point to the internet exit.",
            ),
        );
        let mut remove = None;
        let mut swap = None;
        for (i, &hop) in ids.iter().enumerate() {
            let name = self.server_name(hop);
            c::line(ui, 36., |ui| {
                let p = Palette::get(ui);
                let (idx_rect, _) = ui.allocate_exact_size(vec2(22., 28.), Sense::hover());
                c::clipped(
                    ui,
                    idx_rect,
                    &(i + 1).to_string(),
                    body(size::CAPTION),
                    p.subtle,
                    Align::LEFT,
                );
                let name_width = (ui.available_width() - 122.).max(60.);
                let (name_rect, name_resp) =
                    ui.allocate_exact_size(vec2(name_width, 28.), Sense::hover());
                let cut = c::clipped(ui, name_rect, &name, body(size::BODY), p.text, Align::LEFT);
                if cut {
                    name_resp.on_hover_text(&name);
                }
                c::trailing(ui, |ui| {
                    if c::tool(
                        ui,
                        icon::MINUS,
                        l.t("Убрать из цепочки", "Remove from chain"),
                    )
                    .clicked()
                    {
                        remove = Some(i);
                    }
                    if ui
                        .add_enabled_ui(i + 1 < ids.len(), |ui| {
                            c::tool(ui, icon::ARROW_DOWN, l.t("Ниже", "Move down"))
                        })
                        .inner
                        .clicked()
                    {
                        swap = Some((i, i + 1));
                    }
                    if ui
                        .add_enabled_ui(i > 0, |ui| {
                            c::tool(ui, icon::ARROW_UP, l.t("Выше", "Move up"))
                        })
                        .inner
                        .clicked()
                    {
                        swap = Some((i, i - 1));
                    }
                });
            });
        }
        if let Some(i) = remove {
            ids.remove(i);
        }
        if let Some((a, b)) = swap {
            ids.swap(a, b);
        }
        if ids.len() < 16 {
            let mut selected = None;
            let mut choices = vec![(None, l.t("Добавить сервер", "Add server"))];
            choices.extend(
                self.store
                    .profiles
                    .iter()
                    .filter(|p| {
                        Some(p.id) != id
                            && !ids.contains(&p.id)
                            && !matches!(p.protocol.as_str(), "chain" | "autoselector")
                    })
                    .map(|p| (Some(p.id), p.name.as_str())),
            );
            if choices.len() > 1 {
                c::combo(ui, "hop", &mut selected, &choices, ui.available_width());
                if let Some(hop) = selected {
                    ids.push(hop);
                }
            } else if ids.is_empty() {
                c::caption(
                    ui,
                    l.t(
                        "Сначала добавьте в каталог обычный сервер.",
                        "Add an individual server to the catalog first.",
                    ),
                );
            }
        }
    }

    fn server_name(&self, id: Id) -> String {
        self.store
            .profile(id)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| format!("{} #{id}", self.prefs.lang.server()))
    }

    pub(super) fn selector_editor(&self, ui: &mut Ui, s: &mut dto::Selector, reveal: &mut bool) {
        use dto::{BalanceMode, SelectorMode};
        let l = self.prefs.lang;
        c::field_label(ui, l.t("Группа для автовыбора", "Source group"));
        let groups = self
            .store
            .groups
            .iter()
            .map(|g| (g.id, g.name.as_str()))
            .collect::<Vec<_>>();
        c::combo(ui, "source", &mut s.gid, &groups, ui.available_width());
        ui.columns(2, |cols| {
            c::input(
                &mut cols[0],
                l.t("Название (рег. выражение)", "Name (regular expression)"),
                &mut s.name_filter,
                "London|Berlin",
            );
            c::input(
                &mut cols[1],
                l.t("Коды стран", "Country codes"),
                &mut s.country_filter,
                "GB, DE",
            );
        });
        c::switch_line(
            ui,
            l.t(
                "Исключать недоступные серверы",
                "Exclude unavailable servers",
            ),
            &mut s.exclude_unavailable,
        );
        c::line(ui, 36., |ui| {
            ui.label(l.t("Способ выбора", "Selection method"));
            c::trailing(ui, |ui| {
                c::choice(ui, &mut s.mode, SelectorMode::Throne, "Throne");
                if c::choice(ui, &mut s.mode, SelectorMode::Urltest, "URLTest") {
                    s.max_rtt_ms = 0;
                    s.balance = false;
                    s.connectivity_url.clear();
                }
            });
        });
        let sec = l.t(" с", " s");
        let ms = l.t(" мс", " ms");
        number(
            ui,
            l.t("Интервал проверки", "Test interval"),
            &mut s.interval_sec,
            10,
            86400,
            sec,
        );
        number(
            ui,
            l.t("Допуск задержки", "Latency tolerance"),
            &mut s.tolerance_ms,
            0,
            u16::MAX,
            ms,
        );
        if s.mode == SelectorMode::Throne {
            c::switch_line(
                ui,
                l.t("Распределять нагрузку", "Load balancing"),
                &mut s.balance,
            );
            if s.balance {
                c::line(ui, 38., |ui| {
                    c::choice(
                        ui,
                        &mut s.balance_mode,
                        BalanceMode::Rotate,
                        l.t("По времени", "Rotate"),
                    );
                    c::choice(
                        ui,
                        &mut s.balance_mode,
                        BalanceMode::Connection,
                        l.t("По соединениям", "Per connection"),
                    );
                });
                if s.balance_mode == BalanceMode::Rotate {
                    number(
                        ui,
                        l.t("Интервал смены", "Rotation interval"),
                        &mut s.balance_interval_sec,
                        5,
                        86400,
                        sec,
                    );
                }
            }
        }
        c::switch_line(
            ui,
            l.t(
                "Прерывать соединения при смене сервера",
                "Interrupt connections on switch",
            ),
            &mut s.interrupt_on_switch,
        );
        egui::CollapsingHeader::new(l.t(
            "Ограничения и проверка доступности",
            "Limits and connectivity checks",
        ))
        .icon(c::caret_icon)
        .show(ui, |ui| {
            number(
                ui,
                l.t("Лимит кандидатов", "Candidate limit"),
                &mut s.pool_cap,
                1,
                3000,
                "",
            );
            number(
                ui,
                l.t("Серверов в конфигурации", "Servers in configuration"),
                &mut s.build_limit,
                1,
                s.pool_cap.clamp(1, 512),
                "",
            );
            number(
                ui,
                l.t("Срок действия замеров", "Result lifetime"),
                &mut s.result_validity_mins,
                0,
                525600,
                l.t(" мин", " min"),
            );
            c::field(
                ui,
                l.t("Адрес проверки", "Test URL"),
                &mut s.test_url,
                l.t("Из настроек ядра", "Use core settings"),
                !*reveal,
            );
            if s.mode == SelectorMode::Throne {
                c::field(
                    ui,
                    l.t("Проверка связи", "Connectivity URL"),
                    &mut s.connectivity_url,
                    "https://",
                    !*reveal,
                );
                number(
                    ui,
                    l.t(
                        "Максимальная задержка (0 без лимита)",
                        "Max latency (0 for unlimited)",
                    ),
                    &mut s.max_rtt_ms,
                    0,
                    60000,
                    ms,
                );
                number(
                    ui,
                    l.t("Проверка резерва", "Bench interval"),
                    &mut s.bench_interval_sec,
                    10,
                    86400,
                    sec,
                );
                number(
                    ui,
                    l.t("Проверка активных", "Watch interval"),
                    &mut s.watch_interval_sec,
                    3,
                    86400,
                    sec,
                );
                number(
                    ui,
                    l.t("Активные серверы", "Active servers"),
                    &mut s.active_size,
                    1,
                    512,
                    "",
                );
                number(
                    ui,
                    l.t("Размер выборки", "Sample size"),
                    &mut s.sampling,
                    1,
                    100,
                    "",
                );
                number(
                    ui,
                    l.t("Целевое число ответов", "Expected replies"),
                    &mut s.expected,
                    1,
                    512,
                    "",
                );
                number(
                    ui,
                    l.t("Повторные попытки", "Connection retries"),
                    &mut s.dial_retries,
                    0,
                    16,
                    "",
                );
            }
            c::checkbox(ui, reveal, l.t("Показать адреса", "Show URLs"));
        });
    }
}
