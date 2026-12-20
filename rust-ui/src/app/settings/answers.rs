//! Local edits to the settings draft. Saving one answer does not affect DNS
//! until the entire settings snapshot is committed.
use super::*;

#[derive(Default)]
pub(crate) struct Answer {
    index: Option<usize>,
    domains: String,
    ipv4: String,
    ipv6: String,
}

impl Answer {
    fn build(&self) -> Checked<dto::DnsAnswer> {
        let mut selectors = Vec::new();
        for line in self
            .domains
            .lines()
            .map(str::trim)
            .filter(|v| !v.is_empty())
        {
            let selector = match line.split_once(':') {
                Some(("domain" | "domain_suffix", value)) => {
                    let name = validation::host(value).map_err(|_| Issue::DnsAnswer)?;
                    if name.parse::<std::net::IpAddr>().is_ok() {
                        return Err(Issue::DnsAnswer);
                    }
                    if line.starts_with("domain:") {
                        format!("domain:{name}")
                    } else {
                        format!("domain_suffix:{name}")
                    }
                }
                Some(("domain_keyword" | "domain_regex" | "rule_set", value))
                    if !value.is_empty() =>
                {
                    line.to_owned()
                }
                Some(_) => return Err(Issue::DnsAnswer),
                None => {
                    let name = validation::host(line).map_err(|_| Issue::DnsAnswer)?;
                    if name.parse::<std::net::IpAddr>().is_ok() {
                        return Err(Issue::DnsAnswer);
                    }
                    format!("domain:{name}")
                }
            };
            selectors.push(selector);
            if selectors.len() > dto::MAX_RULES {
                return Err(Issue::TooLarge);
            }
        }
        let ipv4 = (!self.ipv4.trim().is_empty())
            .then(|| self.ipv4.trim().parse())
            .transpose()
            .map_err(|_| Issue::DnsAnswer)?;
        let ipv6 = (!self.ipv6.trim().is_empty())
            .then(|| self.ipv6.trim().parse())
            .transpose()
            .map_err(|_| Issue::DnsAnswer)?;
        if selectors.is_empty() || ipv4.is_none() && ipv6.is_none() {
            return Err(Issue::DnsAnswer);
        }
        Ok(dto::DnsAnswer {
            selectors,
            ipv4,
            ipv6,
        })
    }
}

pub(super) fn list(ui: &mut Ui, dns: &mut dto::Dns, l: Lang) -> Option<Answer> {
    let mut edit = None;
    ui.add_space(8.);
    c::line(ui, 36., |ui| {
        c::section(ui, l.t("Ответы для доменов", "DNS overrides"));
        c::trailing(ui, |ui| {
            ui.add_enabled_ui(dns.answers.len() < 128, |ui| {
                if c::plain(ui, l.add(), icon::PLUS).clicked() {
                    edit = Some(Answer::default());
                }
            });
        });
    });
    if dns.answers.is_empty() {
        return edit;
    }
    let mut remove = None;
    let mut swap = None;
    c::surface(ui, |ui| {
        ScrollArea::vertical()
            .max_height(216.)
            .id_salt("dns-answers")
            .show_rows(ui, 48., dns.answers.len(), |ui, range| {
                for i in range {
                    let record = &dns.answers[i];
                    c::line(ui, 48., |ui| {
                        let (rect, r) = ui.allocate_exact_size(
                            vec2(ui.available_width() - 165., 48.),
                            Sense::click(),
                        );
                        let title = record.selectors.join(", ");
                        let details = [
                            record.ipv4.map(|a| a.to_string()),
                            record.ipv6.map(|a| a.to_string()),
                        ]
                        .into_iter()
                        .flatten()
                        .collect::<Vec<_>>()
                        .join("  ·  ");
                        r.widget_info(|| {
                            egui::WidgetInfo::labeled(
                                egui::WidgetType::Button,
                                ui.is_enabled(),
                                &title,
                            )
                        });
                        c::row_background(ui, &r, false);
                        if c::pair(ui, rect, &title, &details, false) {
                            r.clone().on_hover_text(format!("{title}\n{details}"));
                        }
                        c::trailing(ui, |ui| {
                            if c::tool(ui, icon::TRASH, l.delete()).clicked() {
                                remove = Some(i);
                            }
                            if c::tool(ui, icon::PENCIL_SIMPLE, l.edit()).clicked() || r.clicked() {
                                edit = Some(Answer {
                                    index: Some(i),
                                    domains: record.selectors.join("\n"),
                                    ipv4: record.ipv4.map(|v| v.to_string()).unwrap_or_default(),
                                    ipv6: record.ipv6.map(|v| v.to_string()).unwrap_or_default(),
                                });
                            }
                            ui.add_enabled_ui(i + 1 < dns.answers.len(), |ui| {
                                if c::tool(ui, icon::ARROW_DOWN, l.t("Ниже", "Move down")).clicked()
                                {
                                    swap = Some((i, i + 1));
                                }
                            });
                            ui.add_enabled_ui(i > 0, |ui| {
                                if c::tool(ui, icon::ARROW_UP, l.t("Выше", "Move up")).clicked()
                                {
                                    swap = Some((i, i - 1));
                                }
                            });
                        });
                    });
                }
            });
    });
    if let Some(i) = remove {
        dns.answers.remove(i);
    }
    if let Some((a, b)) = swap {
        dns.answers.swap(a, b);
    }
    edit
}

impl App {
    pub(crate) fn edit_answer(&mut self, ui: &mut Ui, form: &mut Answer) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Ответ DNS", "DNS override")) {
            return true;
        }
        c::multi(
            ui,
            l.t("Домены по одному в строке", "One domain per line"),
            &mut form.domains,
            4,
        );
        c::caption(
            ui,
            l.t(
                "Укажите точное имя или добавьте поддомены с помощью domain_suffix:example.org.",
                "Enter an exact name or include subdomains with domain_suffix:example.org.",
            ),
        );
        c::input(ui, "IPv4", &mut form.ipv4, "192.0.2.1");
        c::input(ui, "IPv6", &mut form.ipv6, "2001:db8::1");
        match dialog_buttons(
            ui,
            l,
            l.t("Готово", "Done"),
            !form.domains.trim().is_empty(),
            false,
        ) {
            Decision::Submit => {
                let item = match form.build() {
                    Ok(item) => item,
                    Err(issue) => {
                        self.dialog_issue = Some(issue);
                        return false;
                    }
                };
                if let Some(draft) = &mut self.settings.draft
                    && draft.original == self.store.settings
                {
                    let items = &mut draft.value.dns.answers;
                    match form.index {
                        Some(i) if i < items.len() => items[i] = item,
                        None if items.len() < 128 => items.push(item),
                        _ => {
                            self.dialog_issue = Some(Issue::Conflict);
                            return false;
                        }
                    }
                    return true;
                }
                self.dialog_issue = Some(Issue::Conflict);
            }
            Decision::Cancel => return true,
            _ => {}
        }
        false
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn answers_preserve_scope_and_require_an_address() {
        let mut f = Answer {
            domains: "cdn.Example.org\ndomain_suffix:example.net".into(),
            ..Default::default()
        };
        assert_eq!(f.build(), Err(Issue::DnsAnswer));
        f.ipv6 = "::1".into();
        assert_eq!(
            f.build().unwrap().selectors,
            ["domain:cdn.example.org", "domain_suffix:example.net"]
        );
        f.domains = "process_name:player.exe".into();
        assert_eq!(f.build(), Err(Issue::DnsAnswer));
    }
}
