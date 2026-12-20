//! The core owns key generation, HOTP counters, TOTP time and protection at
//! rest. Never request a fresh code in response to a repaint.
use super::*;
use crate::core_client::dto::{OtpAlgorithm, OtpKind, Secret};

pub(super) struct Code {
    value: Secret,
    until: Instant,
    timed: bool,
}
impl Code {
    pub fn new(code: dto::OtpCode) -> Self {
        Self {
            value: code.code,
            until: Instant::now()
                + Duration::from_secs(code.remaining.unwrap_or(30).min(3600) as u64),
            timed: code.remaining.is_some(),
        }
    }
}

#[derive(Default)]
pub(super) struct NewOtp {
    entry: dto::Otp,
    pub reveal: bool,
    from_link: bool,
    link: Secret,
}

impl App {
    pub(super) fn otp_list(&mut self) {
        self.fetch(Op::OtpList {}, Purpose::OtpList);
    }
    pub(super) fn otp_entries(&mut self, ui: &mut Ui, entries: &[dto::OtpInfo]) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Одноразовые пароли", "One-time passwords")) {
            return true;
        }
        c::line(ui, 34., |ui| {
            if c::plain(ui, l.add(), icon::PLUS).clicked() {
                self.show(Dialog::OtpNew(Box::default()));
            }
            if c::plain(ui, l.t("Ссылка или QR", "Link or QR"), icon::QR_CODE).clicked() {
                self.show(Dialog::OtpNew(Box::new(NewOtp {
                    from_link: true,
                    ..Default::default()
                })));
            }
        });
        if self.backend.demo() {
            c::caption(
                ui,
                l.t(
                    "Здесь показаны вымышленные коды. Не вводите действующие ключи.",
                    "Codes are illustrative. Do not enter real keys in demo mode.",
                ),
            );
        }
        if entries.is_empty() {
            c::empty(
                ui,
                icon::KEY,
                l.t("Ключей нет", "No keys"),
                l.t(
                    "Добавьте запись TOTP или HOTP.",
                    "Add a TOTP or HOTP entry.",
                ),
            );
        } else {
            c::rule(ui);
            ScrollArea::vertical()
                .id_salt("keys")
                .auto_shrink([false, true])
                .max_height(305.)
                .show_rows(ui, 48., entries.len(), |ui, range| {
                    for n in range {
                        let entry = &entries[n];
                        let id = entry.id;
                        let hotp = entry.kind == OtpKind::Hotp;
                        ui.push_id(id, |ui| {
                            c::line(ui, 48., |ui| {
                                let (rect, _) = ui.allocate_exact_size(
                                    vec2(ui.available_width() - 176., 48.),
                                    Sense::hover(),
                                );
                                let label = if hotp { "HOTP" } else { "TOTP" };
                                let detail = if entry.issuer.is_empty() {
                                    label.into()
                                } else {
                                    format!("{}   ·   {label}", entry.issuer)
                                };
                                c::pair(ui, rect, &entry.name, &detail, false);
                                c::trailing(ui, |ui| {
                                    let more =
                                        c::tool(ui, icon::DOTS_THREE, l.t("Действия", "Actions"));
                                    egui::Popup::menu(&more).show(|ui| {
                                        if ui.button(l.export()).clicked() {
                                            self.export_otp(id);
                                            ui.close();
                                        }
                                        for (dest, name) in [
                                            (n.checked_sub(1), l.t("Выше", "Move up")),
                                            (
                                                (n + 1 < entries.len()).then_some(n + 1),
                                                l.t("Ниже", "Move down"),
                                            ),
                                        ] {
                                            if let Some(to) = dest
                                                && ui.button(name).clicked()
                                            {
                                                let mut ids = entries
                                                    .iter()
                                                    .map(|e| e.id)
                                                    .collect::<Vec<_>>();
                                                ids.swap(n, to);
                                                self.submit(
                                                    Op::OrderOtp { ids },
                                                    Purpose::OtpMutation,
                                                );
                                                ui.close();
                                            }
                                        }
                                        if ui.button(l.delete()).clicked() {
                                            self.show(Dialog::Confirm(Confirm::DeleteOtp(
                                                id,
                                                entry.name.clone(),
                                            )));
                                            ui.close();
                                        }
                                    });
                                    let code = if hotp {
                                        l.t("Следующий код", "Next code")
                                    } else {
                                        l.t("Показать код", "Show code")
                                    };
                                    if c::quiet(ui, code).clicked() {
                                        self.submit(Op::OtpCode { id }, Purpose::OtpCode(id));
                                    }
                                });
                            });
                        });
                    }
                });
        }
        false
    }

    pub(super) fn otp_code(&mut self, ui: &mut Ui, code: &Code) -> bool {
        let l = self.prefs.lang;
        let remaining = code.until.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return true;
        }
        ui.ctx()
            .request_repaint_after(remaining.min(Duration::from_secs(1)));
        if dialog_header(
            ui,
            l,
            if self.backend.demo() {
                l.t("Пример кода", "Sample code")
            } else {
                l.t("Одноразовый пароль", "One-time password")
            },
        ) {
            return true;
        }
        ui.vertical_centered(|ui| {
            ui.add_space(8.);
            ui.add(
                egui::Label::new(RichText::new(&code.value.0).font(FontId::monospace(32.)))
                    .selectable(false),
            );
            c::secondary(
                ui,
                format!(
                    "{} {} {}",
                    if code.timed {
                        l.t("Действует ещё", "Expires in")
                    } else {
                        l.t("Скроется через", "Hidden in")
                    },
                    remaining.as_secs() + 1,
                    l.t("с", "s")
                ),
            );
            ui.add_space(8.);
            if c::primary(ui, l.t("Скопировать", "Copy"), icon::COPY).clicked() {
                self.copy(&code.value.0, true);
            }
        });
        if c::quiet(ui, l.t("К списку ключей", "Back to keys")).clicked() {
            self.otp_list();
        }
        false
    }

    pub(super) fn create_otp(&mut self, ui: &mut Ui, form: &mut NewOtp) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Новый ключ OTP", "New OTP key")) {
            return true;
        }
        if form.from_link {
            c::field(
                ui,
                l.t("Ссылка или ключ", "Link or key"),
                &mut form.link.0,
                "otpauth://",
                !form.reveal,
            );
            if c::plain(ui, l.t("Файл с QR-кодом", "Open QR image"), icon::QR_CODE).clicked()
            {
                self.file(ui.ctx(), FileJob::Read(None, Destination::Otp));
            }
        } else {
            let entry = &mut form.entry;
            ui.columns(2, |cols| {
                c::input(
                    &mut cols[0],
                    l.t("Учётная запись", "Account"),
                    &mut entry.name,
                    "",
                );
                c::input(&mut cols[1], l.t("Сервис", "Issuer"), &mut entry.issuer, "");
            });
            c::field(
                ui,
                l.t("Секретный ключ", "Secret key"),
                &mut entry.secret.0,
                "Base32",
                !form.reveal,
            );
            c::line(ui, 36., |ui| {
                c::choice(ui, &mut entry.kind, OtpKind::Totp, "TOTP");
                c::choice(ui, &mut entry.kind, OtpKind::Hotp, "HOTP");
                c::trailing(ui, |ui| {
                    c::combo(
                        ui,
                        "algorithm",
                        &mut entry.algorithm,
                        &[
                            (OtpAlgorithm::Sha1, "SHA-1"),
                            (OtpAlgorithm::Sha256, "SHA-256"),
                            (OtpAlgorithm::Sha512, "SHA-512"),
                        ],
                        140.,
                    );
                });
            });
            c::line(ui, 32., |ui| {
                ui.label(l.t("Цифр", "Digits"));
                ui.add(egui::DragValue::new(&mut entry.digits).range(4..=10));
                if entry.kind == OtpKind::Totp {
                    ui.label(l.t("Период, с", "Period, s"));
                    ui.add(egui::DragValue::new(&mut entry.period).range(1..=3600));
                } else {
                    ui.label(l.t("Счётчик", "Counter"));
                    ui.add(egui::DragValue::new(&mut entry.counter).range(0..=i64::MAX as u64));
                }
            });
        }
        ui.checkbox(&mut form.reveal, l.t("Показать ключ", "Show key"));
        let valid = if form.from_link {
            !form.link.0.trim().is_empty()
        } else {
            validation::name(&form.entry.name).is_ok() && !form.entry.secret.0.trim().is_empty()
        };
        match dialog_buttons(ui, l, l.add(), valid, false) {
            Decision::Cancel => true,
            Decision::Submit => {
                let op = if form.from_link {
                    Op::OtpImport {
                        data: form.link.clone(),
                    }
                } else {
                    Op::OtpSave {
                        id: None,
                        entry: form.entry.clone(),
                    }
                };
                self.submit(op, Purpose::OtpMutation);
                false
            }
            _ => false,
        }
    }

    pub(super) fn show_keys(
        &mut self,
        ui: &mut Ui,
        keys: &dto::KeyPair,
        reveal: &mut bool,
    ) -> bool {
        let l = self.prefs.lang;
        if dialog_header(ui, l, l.t("Ключи WireGuard", "WireGuard keys")) {
            return true;
        }
        c::secondary(
            ui,
            l.t(
                "Сохраните ключи перед закрытием окна. Клиент не записывает их на диск.",
                "Save the keys before closing. The client keeps no copy on disk.",
            ),
        );
        for (label, value, masked) in [
            (l.t("Открытый ключ", "Public key"), &keys.public, false),
            (
                l.t("Закрытый ключ", "Private key"),
                &keys.private.0,
                !*reveal,
            ),
        ] {
            c::field_label(ui, label);
            c::line(ui, 34., |ui| {
                ui.add(
                    egui::Label::new(
                        RichText::new(if masked {
                            "••••••••••••••••••••••••"
                        } else {
                            value.as_str()
                        })
                        .monospace(),
                    )
                    .selectable(false),
                );
                c::trailing(ui, |ui| {
                    if c::tool(ui, icon::COPY, l.t("Скопировать", "Copy")).clicked() {
                        self.copy(value, true);
                    }
                });
            });
        }
        ui.checkbox(reveal, l.t("Показать закрытый ключ", "Show private key"));
        false
    }
}
