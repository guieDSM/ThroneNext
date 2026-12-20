//! Editors preserve engine-specific JSON. Only fields the user can edit in
//! the simple view are merged into the original document.
use crate::{
    core_client::dto::{self, Id, Protocol, Secret},
    validation::{self, Checked, Issue},
};
use serde_json::{Value, json};

pub const PROTOCOLS: &[(Protocol, &str)] = {
    use Protocol::*;
    &[
        (Socks, "SOCKS"),
        (Http, "HTTP"),
        (Shadowsocks, "Shadowsocks"),
        (Trojan, "Trojan"),
        (Vless, "VLESS"),
        (Vmess, "VMess"),
        (Hysteria, "Hysteria"),
        (Hysteria2, "Hysteria 2"),
        (Tuic, "TUIC"),
        (Anytls, "AnyTLS"),
        (Naive, "Naive"),
        (Mieru, "Mieru"),
        (Juicity, "Juicity"),
        (Shadowtls, "ShadowTLS"),
        (Trusttunnel, "TrustTunnel"),
        (Wireguard, "WireGuard"),
        (Tailscale, "Tailscale"),
        (Ssh, "SSH"),
        (Direct, "Direct"),
        (Xray, "Xray"),
        (Chain, "Chain"),
        (Autoselector, "Auto selector"),
        (SingConfig, "sing-box JSON"),
        (XrayConfig, "Xray JSON"),
    ]
};

pub struct ProfileForm {
    pub id: Option<Id>,
    pub group: Id,
    pub name: String,
    pub kind: Protocol,
    pub server: String,
    pub port: String,
    pub username: Secret,
    pub password: Secret,
    pub uuid: Secret,
    pub method: String,
    pub tls: bool,
    pub sni: String,
    pub raw: Secret,
    pub detailed: bool,
    pub reveal: bool,
}

impl ProfileForm {
    pub fn new(group: Id, kind: Protocol) -> Self {
        use Protocol::*;
        let mut value = json!({"type":kind.as_str()});
        match kind {
            Autoselector => {
                value = json!(dto::Selector {
                    gid: group,
                    ..Default::default()
                })
            }
            Chain => value["list"] = json!([]),
            XrayConfig | SingConfig => value = json!({"outbounds":[]}),
            Xray => value = json!({"protocol":"socks","settings":{"servers":[]}}),
            Shadowsocks => value["method"] = json!("aes-256-gcm"),
            Socks => value["version"] = json!("5"),
            Trojan | Vless | Hysteria2 | Tuic | Anytls | Naive => {
                value["tls"] = json!({"enabled":true})
            }
            _ => {}
        }
        let mut form = Self::from_profile(
            None,
            group,
            dto::Profile {
                name: String::new(),
                kind,
                settings: value,
            },
        );
        form.port = match kind {
            Socks => "1080",
            Http => "8080",
            _ => "443",
        }
        .into();
        form.reveal = form.detailed;
        form
    }

    pub fn from_profile(id: Option<Id>, group: Id, profile: dto::Profile) -> Self {
        let value = &profile.settings;
        let get = |k: &str| Secret(value[k].as_str().unwrap_or_default().into());
        let mut form = Self {
            id,
            group,
            name: profile.name,
            kind: profile.kind,
            server: value["server"].as_str().unwrap_or_default().into(),
            port: value["server_port"]
                .as_u64()
                .map(|n| n.to_string())
                .unwrap_or_default(),
            username: get("username"),
            password: get("password"),
            uuid: get("uuid"),
            method: value["method"].as_str().unwrap_or_default().into(),
            tls: value["tls"]["enabled"].as_bool().unwrap_or_default(),
            sni: value["tls"]["server_name"]
                .as_str()
                .unwrap_or_default()
                .into(),
            raw: Secret(format!("{value:#}")),
            detailed: false,
            reveal: false,
        };
        form.detailed = !form.basic() || value.get("server_ports").is_some();
        form
    }
    pub fn basic(&self) -> bool {
        use Protocol::*;
        matches!(
            self.kind,
            Socks
                | Http
                | Shadowsocks
                | Trojan
                | Vless
                | Vmess
                | Hysteria
                | Hysteria2
                | Tuic
                | Anytls
                | Naive
        )
    }
    pub fn has_user(&self) -> bool {
        matches!(
            self.kind,
            Protocol::Http | Protocol::Socks | Protocol::Naive
        )
    }
    pub fn has_password(&self) -> bool {
        use Protocol::*;
        matches!(
            self.kind,
            Socks | Http | Shadowsocks | Trojan | Hysteria2 | Tuic | Anytls | Naive
        )
    }
    pub fn has_uuid(&self) -> bool {
        matches!(
            self.kind,
            Protocol::Vless | Protocol::Vmess | Protocol::Tuic
        )
    }
    pub fn has_tls(&self) -> bool {
        !matches!(self.kind, Protocol::Socks | Protocol::Shadowsocks)
    }

    fn settings(&self, validate: bool) -> Checked<Value> {
        let mut value =
            dto::strict_json(self.raw.0.as_bytes(), dto::MAX_PROFILE).map_err(|_| Issue::Json)?;
        if !value.is_object() {
            return Err(Issue::Json);
        }
        if self.detailed {
            return Ok(value);
        }
        value["type"] = json!(self.kind.as_str());
        let server = if validate {
            validation::host(&self.server)?
        } else {
            self.server.clone()
        };
        value["server"] = json!(server);
        if validate || !self.port.is_empty() {
            value["server_port"] = json!(validation::port(&self.port)?);
        }
        if self.has_user() {
            set_optional(&mut value, "username", &self.username.0);
        }
        if self.has_password() {
            if validate
                && !matches!(self.kind, Protocol::Http | Protocol::Socks)
                && self.password.0.is_empty()
            {
                return Err(Issue::Password);
            }
            set_optional(&mut value, "password", &self.password.0);
        }
        if self.has_uuid() {
            let uuid = self.uuid.0.trim();
            if validate && !valid_uuid(uuid) {
                return Err(Issue::Uuid);
            }
            value["uuid"] = json!(uuid);
        }
        if self.kind == Protocol::Shadowsocks {
            if validate && self.method.is_empty() {
                return Err(Issue::InvalidProfile);
            }
            value["method"] = json!(self.method);
        }
        if self.has_tls() && (self.tls || value.get("tls").is_some()) {
            if value.get("tls").is_some_and(|v| !v.is_object()) {
                return Err(Issue::Json);
            }
            value["tls"]["enabled"] = json!(self.tls);
            set_optional(&mut value["tls"], "server_name", self.sni.trim());
        }
        Ok(value)
    }
    pub fn switch_view(&mut self) -> Checked<()> {
        let value = self.settings(false)?;
        if self.detailed {
            if !self.basic() || value.get("server_ports").is_some() {
                return Err(Issue::Unsupported);
            }
            *self = Self::from_profile(
                self.id,
                self.group,
                dto::Profile {
                    name: self.name.clone(),
                    kind: self.kind,
                    settings: value,
                },
            );
        } else {
            self.raw = Secret(format!("{value:#}"));
            self.detailed = true;
            self.reveal = true;
        }
        Ok(())
    }
    pub fn build(&self) -> Checked<dto::Profile> {
        let name = validation::name(&self.name)?;
        let settings = self.settings(true)?;
        if settings.as_object().is_none_or(|v| v.is_empty())
            || self.basic() && settings["type"] != self.kind.as_str()
        {
            return Err(Issue::InvalidProfile);
        }
        Ok(dto::Profile {
            name,
            kind: self.kind,
            settings,
        })
    }
}

fn set_optional(value: &mut Value, key: &str, text: &str) {
    if text.is_empty() {
        if let Some(obj) = value.as_object_mut() {
            obj.remove(key);
        }
    } else {
        value[key] = json!(text);
    }
}

fn valid_uuid(text: &str) -> bool {
    uuid::Uuid::parse_str(text).is_ok()
}

#[derive(Default)]
pub struct GroupForm {
    pub id: Option<Id>,
    pub group: dto::Group,
    pub reveal: bool,
    pub advanced: bool,
    pub refresh_after_save: bool,
}

impl GroupForm {
    pub fn build(&self) -> Checked<dto::Group> {
        let mut group = self.group.clone();
        group.name = validation::name(&group.name)?;
        if let Some(url) = &mut group.subscription {
            dto::remote_url(url.0.trim()).map_err(|_| Issue::Url)?;
            url.0 = url.0.trim().into();
        }
        if let Some(hwid) = &group.hwid
            && (hwid.0.len() > 128
                || !hwid.0.is_ascii()
                || hwid.0.is_empty()
                || group.subscription.is_none())
        {
            return Err(Issue::InvalidProfile);
        }
        if group.front.is_some() && group.front == group.landing {
            return Err(Issue::InvalidProfile);
        }
        Ok(group)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn credential_requirements_and_unknown_engine_options() {
        let mut p = ProfileForm::new(0, Protocol::Vless);
        p.name = "Helsinki".into();
        p.server = "example.org".into();
        assert_eq!(p.build().unwrap_err(), Issue::Uuid);
        p.uuid = Secret("00000000-0000-0000-0000-000000000001".into());
        p.switch_view().unwrap();
        let mut value: Value = serde_json::from_str(&p.raw.0).unwrap();
        value["tls"]["utls"] = json!({"enabled":true,"fingerprint":"chrome"});
        p.raw = Secret(value.to_string());
        p.switch_view().unwrap();
        p.sni = "example.org".into();
        assert_eq!(
            p.build().unwrap().settings["tls"]["utls"]["fingerprint"],
            "chrome"
        );
        let mut t = ProfileForm::new(0, Protocol::Trojan);
        t.name = "Riga".into();
        t.server = "example.org".into();
        assert_eq!(t.build().unwrap_err(), Issue::Password);
    }
    #[test]
    fn separate_local_group_and_subscription() {
        let mut g = GroupForm::default();
        g.group.name = "Work".into();
        assert!(g.build().is_ok());
        g.group.subscription = Some(Secret("http://example.org/a".into()));
        assert_eq!(g.build().unwrap_err(), Issue::Url);
        g.group.subscription = Some(Secret("https://example.org/a".into()));
        assert!(g.build().is_ok());
    }
}
