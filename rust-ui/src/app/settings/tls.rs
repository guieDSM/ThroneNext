use super::*;

pub(super) fn controls(ui: &mut Ui, l: Lang, tls: &mut dto::TlsDefaults) {
    c::rule(ui);
    let title = l.t("Параметры TLS по умолчанию", "Default TLS settings");
    egui::CollapsingHeader::new(title)
        .icon(c::caret_icon)
        .show(ui, |ui| {
        c::caption(ui,l.t("Действуют для профилей sing-box с TLS. Настройки самого профиля имеют приоритет.","Applies to sing-box profiles using TLS. Explicit profile settings take precedence."));
        let mut enabled=tls.fingerprint.is_some();
        if c::switch_line(ui,l.t("Задать профиль uTLS","Set uTLS fingerprint"),&mut enabled){
            tls.fingerprint=enabled.then(String::new);
        }
        if let Some(name)=&mut tls.fingerprint{
            c::input(ui,l.t("Название профиля uTLS","uTLS fingerprint name"),name,"");
        }
        c::switch_line(ui,l.t("Фрагментация TLS","TLS fragmentation"),&mut tls.fragment);
        c::switch_line(ui,l.t("Смешанный регистр SNI","Mixed-case SNI"),&mut tls.mixedcase_sni);
        let mut custom=tls.custom_fragment.is_some();
        if c::switch_line(ui,l.t("Диапазоны фрагментации Throne","Throne fragmentation ranges"),&mut custom){
            tls.custom_fragment=custom.then_some(dto::CustomFragment{size_bytes:[1,16384],sleep_ms:[0,1000]});
        }
        if let Some(f)=&mut tls.custom_fragment{
            let bytes=l.t(" Б"," B");
            let ms=l.t(" мс"," ms");
            number(ui,l.t("Минимум байт","Minimum size"),&mut f.size_bytes[0],1,16384,bytes);
            number(ui,l.t("Максимум байт","Maximum size"),&mut f.size_bytes[1],1,16384,bytes);
            number(ui,l.t("Минимальная пауза","Minimum pause"),&mut f.sleep_ms[0],0,1000,ms);
            number(ui,l.t("Максимальная пауза","Maximum pause"),&mut f.sleep_ms[1],0,1000,ms);
        }
        if custom||tls.mixedcase_sni {
            c::caption(ui,l.t("Для выбранных параметров нужна сборка движка Throne.","The selected options require the Throne engine build."));
        }
    });
}
