use crate::{dns, endpoint, normalize, validate_settings, xray};
use serde_json::{Value, json};
use std::{
    collections::{HashMap, HashSet},
    net::IpAddr,
};
use throne_model::*;
use throne_routing as routing;

pub trait Catalog {
    fn profile(&self, id: Id) -> Result<(Id, Profile)>;
    fn group(&self, id: Id) -> Result<Group>;
    fn members(&self, group: Id) -> Result<Vec<ProfileInfo>>;
}

/// The runtime holds every reservation until it is ready to launch the engines.
pub trait PortAllocator {
    fn reserve(&mut self, preferred: u16) -> Result<u16>;
    fn secret(&self) -> Result<Secret>;
}

pub struct Plan {
    pub sing: Value,
    pub xray: Vec<Value>,
    pub mixed_port: Option<u16>,
    pub controller: u16,
    pub bearer: Secret,
    pub selector: Option<String>,
    pub selector_members: Vec<Id>,
    pub profiles: HashSet<Id>,
    pub tags: HashMap<String, Id>,
}

struct Builder<'a> {
    catalog: &'a dyn Catalog,
    settings: &'a Settings,
    ports: &'a mut dyn PortAllocator,
    plan: Plan,
    out: Vec<Value>,
    endpoints: Vec<Value>,
    inbounds: Vec<Value>,
    bridge_rules: Vec<Value>,
    shared_xray: Option<usize>,
    domains: Vec<String>,
    remaining: usize,
}

fn apply_tls(outbound: &mut Value, policy: &TlsDefaults) -> Result<()> {
    if outbound["tls"]["enabled"] != true {
        return Ok(());
    }
    let tls = &mut outbound["tls"];
    let fragment = tls["fragment"].as_bool().unwrap_or(policy.fragment);
    let mixedcase = tls["tls_tricks"]["mixedcase_sni"]
        .as_bool()
        .unwrap_or(policy.mixedcase_sni);
    if let Some(fp) = &policy.fingerprint
        && tls.get("utls").is_none()
    {
        tls["utls"] = json!({"enabled":true, "fingerprint":fp});
    }
    let obj = tls.as_object_mut().ok_or(Error::InvalidConfig)?;
    if mixedcase {
        obj.insert("tls_tricks".into(), json!({"mixedcase_sni":true}));
    } else {
        obj.remove("tls_tricks");
    }
    if fragment && policy.custom_fragment.is_none() {
        obj.insert("fragment".into(), true.into());
    } else {
        obj.remove("fragment");
        obj.remove("fragment_fallback_delay");
    }
    if fragment && let Some(custom) = &policy.custom_fragment {
        let range = |[min, max]: [u16; 2]| format!("{min}-{max}");
        let ob = outbound.as_object_mut().ok_or(Error::InvalidConfig)?;
        // The fork implements custom fragmentation on the dialer and
        // rejects TCP Fast Open in combination with it.
        ob.remove("tcp_fast_open");
        ob.insert(
            "tls_fragment".into(),
            json!({
                "enabled":true, "size":range(custom.size_bytes), "sleep":range(custom.sleep_ms)
            }),
        );
    }
    Ok(())
}

pub fn compile(
    catalog: &dyn Catalog,
    ports: &mut dyn PortAllocator,
    s: &Settings,
    start: &Start,
    route: &Route,
) -> Result<Plan> {
    validate_settings(s)?;
    let mut route = route.clone();
    if let Some(file) = &s.adblock {
        const TAG: &str = "throne-adblocksingbox";
        if let Some(set) = route.rule_set.iter_mut().find(|r| r.tag == TAG) {
            if set.file == "throne-adblocksingbox.srs" {
                set.file.clone_from(file);
            } else if !route.raw && set.file != *file {
                return Err(Error::Conflict);
            }
        } else if !route.raw {
            route.rule_set.push(RuleSet {
                tag: TAG.into(),
                file: file.clone(),
                origin: None,
            });
        }
        if !route.raw {
            let pos = route
                .rules
                .iter()
                .position(|r| r.action == Action::Route)
                .unwrap_or(route.rules.len());
            route.rules.insert(
                pos,
                Rule {
                    action: Action::Reject,
                    rule_set: vec![TAG.into()],
                    ..Default::default()
                },
            );
        }
    }
    routing::normalize(&mut route)?;
    if s.warp.is_none() {
        // Bypass skips only the WireGuard wrapper. It must still use the
        // selected proxy when there is no wrapper, including the final rule.
        if route.default_outbound == Target::WARP {
            route.default_outbound = Target::PROXY;
        }
        for rule in &mut route.rules {
            if rule.outbound == Some(Target::WARP) {
                rule.outbound = Some(Target::PROXY);
            }
        }
    }
    if start.system_dns && (s.dns.listen_port != Some(53) || route.prevent_modifications) {
        return Err(Error::InvalidConfig);
    }
    if start.tun && route.auto_detect_interface == Some(false) {
        return Err(Error::InvalidConfig);
    }
    if !s.mixed_enabled && (start.system_proxy || (!start.tun && s.dns.listen_port.is_none())) {
        return Err(Error::InvalidConfig);
    }
    let mixed_port = s
        .mixed_enabled
        .then(|| ports.reserve(s.mixed_port))
        .transpose()?;
    let controller = ports.reserve(0)?;
    let bearer = ports.secret()?;
    let mut inbounds = Vec::new();
    if let Some(port) = mixed_port {
        let mut inbound =
            json!({"type":"mixed","tag":"mixed-in","listen":"127.0.0.1","listen_port":port});
        if let Some(auth) = &s.mixed_auth {
            if start.system_proxy {
                return Err(Error::InvalidConfig);
            }
            inbound["users"] = json!([auth]);
        }
        inbounds.push(inbound);
    }
    if let Some(port) = s.dns.listen_port {
        ports.reserve(port)?;
        inbounds
            .push(json!({"type":"direct","tag":"dns-in","listen":"127.0.0.1","listen_port":port}));
        if start.system_dns {
            inbounds
                .push(json!({"type":"direct","tag":"dns-in-v6","listen":"::1","listen_port":port}));
        }
    }
    if start.tun {
        let tun = &s.tun;
        let mut addresses = vec![&tun.ipv4];
        addresses.extend(&tun.ipv6);
        inbounds.push(json!({"type":"tun","tag":"tun-in","address":addresses,"stack":tun.stack,
            "mtu":tun.mtu,"auto_route":true,"strict_route":tun.strict,"auto_redirect":tun.auto_redirect,
            "route_exclude_address":routing::tun_exclusions(&route,tun)?}));
    }
    let plan = Plan {
        sing: Value::Null,
        xray: vec![],
        mixed_port,
        controller,
        bearer,
        selector: None,
        selector_members: Vec::new(),
        profiles: HashSet::new(),
        tags: HashMap::new(),
    };
    let mut b = Builder {
        catalog,
        settings: s,
        ports,
        plan,
        inbounds,
        out: vec![json!({"type":"direct","tag":"direct"})],
        endpoints: vec![],
        domains: vec![],
        bridge_rules: vec![],
        shared_xray: None,
        remaining: MAX_DOCUMENT,
    };
    let proxy = if s.warp.is_some() {
        "warp-bypass"
    } else {
        "proxy"
    };
    b.add(start.profile_id, proxy, true)?;
    if let Some(warp) = s.warp {
        let (_, p) = b.load(warp)?;
        if p.kind != Protocol::Wireguard || b.plan.tags.values().any(|v| *v == warp) {
            return Err(Error::InvalidConfig);
        }
        b.hop(warp, p, "proxy", Some(proxy))?;
    }
    for id in routing::references(&route) {
        b.add(id, &Target::Profile(id).tag(), false)?;
    }
    let mut rules = routing::compile(&route, start.tun, s.stats, s.dns.listen_port.is_some())?;
    if start.system_dns {
        rules["rules"]
            .as_array_mut()
            .ok_or(Error::Internal)?
            .insert(0, json!({"inbound":"dns-in-v6","action":"hijack-dns"}));
    }
    if !b.bridge_rules.is_empty() {
        if route.prevent_modifications {
            return Err(Error::InvalidConfig);
        }
        let list = rules["rules"].as_array_mut().ok_or(Error::Internal)?;
        list.splice(0..0, b.bridge_rules);
    }
    let direct_proxy = b
        .out
        .iter()
        .any(|node| node["tag"] == "proxy" && node["type"] == "direct");
    let dns = dns::build(s, &route, b.domains, start.system_dns, direct_proxy)?;
    let mut config = json!({"log":{"disabled":true},"dns":dns,"route":rules,
        "experimental":{"clash_api":{"external_controller":format!("127.0.0.1:{controller}"),"secret":b.plan.bearer.0}}});
    if s.mozilla_certs {
        config["certificate"] = json!({"store":"mozilla"});
    }
    if let Some(ntp) = &s.ntp {
        let server = host(&ntp.server)?;
        let mut time = json!({"enabled":true, "write_to_system":false, "server":server,
            "server_port":ntp.port,"interval":format!("{}s",ntp.interval_secs)});
        if ntp.via_proxy && !direct_proxy {
            time["detour"] = "proxy".into();
        } else if server.parse::<IpAddr>().is_err() {
            time["domain_resolver"] = "dns-direct".into();
        }
        config["ntp"] = time;
    }
    config["outbounds"] = Value::Array(b.out);
    config["inbounds"] = Value::Array(b.inbounds);
    if !b.endpoints.is_empty() {
        config["endpoints"] = Value::Array(b.endpoints);
    }
    if serde_json::to_vec(&config)
        .map_err(|_| Error::InvalidConfig)?
        .len()
        > MAX_FRAME
    {
        return Err(Error::LimitExceeded);
    }
    b.plan.sing = config;
    Ok(b.plan)
}

impl Builder<'_> {
    fn load(&mut self, id: Id) -> Result<(Id, Profile)> {
        if id < 0 {
            return Err(Error::InvalidProfile);
        }
        if self.plan.profiles.len() >= 2048 || self.plan.tags.len() >= 2048 {
            return Err(Error::LimitExceeded);
        }
        let (gid, mut p) = self.catalog.profile(id)?;
        normalize(&mut p)?;
        self.remaining = self
            .remaining
            .checked_sub(
                serde_json::to_vec(&p)
                    .map_err(|_| Error::InvalidProfile)?
                    .len(),
            )
            .ok_or(Error::LimitExceeded)?;
        self.plan.profiles.insert(id);
        Ok((gid, p))
    }

    fn add(&mut self, id: Id, tag: &str, main: bool) -> Result<()> {
        let (gid, p) = self.load(id)?;
        let group = if main {
            self.catalog.group(gid)?
        } else {
            Group::default()
        };
        if p.kind == Protocol::Autoselector {
            if !main {
                return Err(Error::InvalidProfile);
            }
            let s: Selector =
                serde_json::from_value(p.settings).map_err(|_| Error::InvalidProfile)?;
            return self.selector(s, tag, &group);
        }
        let hops = if p.kind == Protocol::Chain {
            serde_json::from_value(p.settings["list"].clone()).map_err(|_| Error::InvalidProfile)?
        } else if group.front.is_none() && group.landing.is_none() {
            return self.hop(id, p, tag, None);
        } else {
            vec![id]
        };
        self.chain(&hops, tag, &group)
    }

    fn chain(&mut self, ids: &[Id], tag: &str, g: &Group) -> Result<()> {
        let hops: Vec<_> = g
            .landing
            .iter()
            .chain(ids.iter().rev())
            .chain(g.front.iter())
            .copied()
            .collect();
        let mut seen = HashSet::new();
        if hops.is_empty() || hops.len() > 18 || hops.iter().any(|id| !seen.insert(*id)) {
            return Err(Error::InvalidProfile);
        }
        let name = |i| {
            if i == 0 {
                tag.to_owned()
            } else {
                format!("{tag}-hop-{i}")
            }
        };
        for (i, id) in hops.iter().copied().enumerate() {
            let (_, p) = self.load(id)?;
            if matches!(p.kind, Protocol::Chain | Protocol::Autoselector) {
                return Err(Error::InvalidProfile);
            }
            let next = (i + 1 < hops.len()).then(|| name(i + 1));
            self.hop(id, p, &name(i), next.as_deref())?;
        }
        Ok(())
    }

    fn selector(&mut self, s: Selector, tag: &str, g: &Group) -> Result<()> {
        let ranked = crate::selector::rank(self.catalog, &s, g, now())?;
        if ranked.built.is_empty() {
            return Err(Error::NotFound);
        }
        let mut tags = Vec::with_capacity(ranked.built.len() + 1);
        for &id in &ranked.built {
            let name = format!("member-{id}");
            self.chain(&[id], &name, g)?;
            tags.push(name);
        }
        self.out.push(crate::selector::automatic(
            &s,
            self.settings,
            &ranked,
            &tags,
        ));
        self.plan.selector_members = ranked.built;
        let selected = s
            .pinned_id
            .map(|id| format!("member-{id}"))
            .filter(|t| tags.contains(t))
            .unwrap_or_else(|| "automatic".into());
        tags.insert(0, "automatic".into());
        self.out.push(json!({"type":"selector","tag":tag,"default":selected,"outbounds":tags,"interrupt_exist_connections":s.interrupt_on_switch}));
        self.plan.selector = Some(tag.to_owned());
        Ok(())
    }

    fn hop(&mut self, id: Id, p: Profile, tag: &str, next: Option<&str>) -> Result<()> {
        if self.plan.tags.insert(tag.into(), id).is_some() {
            return Err(Error::Conflict);
        }
        if let Some((name, _)) = endpoint(&p) {
            self.remember(name);
        }
        if p.kind == Protocol::SingConfig {
            if next.is_some() {
                return Err(Error::InvalidConfig);
            }
            return self.embed(p.settings, tag);
        }
        let is_xray = matches!(p.kind, Protocol::Xray | Protocol::XrayConfig);
        let mut ob = if is_xray {
            self.xray(p, tag, next)?
        } else {
            let mut ob = p.settings;
            apply_tls(&mut ob, &self.settings.tls)?;
            if let Some(next) = next {
                if matches!(p.kind, Protocol::Direct | Protocol::Tailscale) {
                    return Err(Error::InvalidConfig);
                }
                ob["detour"] = json!(next);
            }
            ob
        };
        ob["tag"] = json!(tag);
        if matches!(ob["type"].as_str(), Some("wireguard" | "tailscale")) {
            self.endpoints.push(ob);
        } else {
            self.out.push(ob);
        }
        Ok(())
    }

    fn remember(&mut self, addr: &str) {
        if addr.parse::<IpAddr>().is_err() {
            self.domains.push(addr.to_owned());
        }
    }

    fn embed(&mut self, mut v: Value, tag: &str) -> Result<()> {
        let Value::Array(mut items) = v["outbounds"].take() else {
            return Err(Error::InvalidConfig);
        };
        let default = v["route"]["final"]
            .as_str()
            .or_else(|| items.first().and_then(|i| i["tag"].as_str()))
            .ok_or(Error::InvalidConfig)?;
        let tags: HashMap<_, _> = items
            .iter()
            .enumerate()
            .map(|(i, x)| {
                let old = x["tag"].as_str().unwrap_or_default();
                (
                    old.to_owned(),
                    if old == default {
                        tag.to_owned()
                    } else {
                        format!("{tag}-internal-{i}")
                    },
                )
            })
            .collect();
        for mut item in items.drain(..) {
            if let Some(name) = item["server"].as_str() {
                self.remember(name);
            }
            for key in ["tag", "default"] {
                if let Some(name) = item[key].as_str() {
                    item[key] = json!(tags.get(name).ok_or(Error::InvalidConfig)?);
                }
            }
            if let Some(list) = item.get_mut("outbounds").and_then(Value::as_array_mut) {
                for ob in list {
                    *ob = json!(
                        tags.get(ob.as_str().ok_or(Error::InvalidConfig)?)
                            .ok_or(Error::InvalidConfig)?
                    );
                }
            }
            self.out.push(item);
        }
        Ok(())
    }

    fn xray(&mut self, p: Profile, tag: &str, next: Option<&str>) -> Result<Value> {
        if self.plan.xray.len() >= 16
            && (p.kind == Protocol::XrayConfig || self.shared_xray.is_none())
        {
            return Err(Error::LimitExceeded);
        }
        let port = self.ports.reserve(0)?;
        let key = self.ports.secret()?;
        let mut inbound = xray::bridge(port, &key.0);
        if p.kind == Protocol::XrayConfig {
            if next.is_some() {
                return Err(Error::InvalidConfig);
            }
            for ob in p.settings["outbounds"]
                .as_array()
                .ok_or(Error::InvalidConfig)?
            {
                let s = &ob["settings"];
                for addr in [
                    &s["address"],
                    &s["servers"][0]["address"],
                    &s["vnext"][0]["address"],
                ] {
                    if let Some(name) = addr.as_str() {
                        self.remember(name);
                    }
                }
            }
            let mut config = p.settings;
            config["inbounds"] = json!([inbound]);
            config["log"] = json!({"loglevel":"none"});
            self.plan.xray.push(config);
        } else {
            // Independent client outbounds share one process. Each listener has
            // its own password and exactly one inbound-specific routing rule.
            let index=*self.shared_xray.get_or_insert_with(||{
                self.plan.xray.push(json!({"inbounds":[],"outbounds":[],"routing":{"rules":[]},"log":{"loglevel":"none"}}));
                self.plan.xray.len()-1
            });
            let config = &mut self.plan.xray[index];
            let group = config["inbounds"].as_array_mut().ok_or(Error::Internal)?;
            if group.len() >= 512 {
                return Err(Error::LimitExceeded);
            }
            let input = format!("in-{tag}");
            let exit = format!("exit-{tag}");
            inbound["tag"] = json!(input);
            group.push(inbound);
            config["routing"]["rules"]
                .as_array_mut()
                .ok_or(Error::Internal)?
                .push(json!({"type":"field","inboundTag":[input],"outboundTag":exit}));
            let mut node = p.settings;
            node["tag"] = json!(exit);
            let mut obs = vec![node];
            if let Some(next) = next {
                let back_port = self.ports.reserve(0)?;
                let auth = self.ports.secret()?;
                let incoming = format!("bridge-{tag}");
                self.inbounds.push(json!({"type":"socks","tag":incoming,"listen":"127.0.0.1","listen_port":back_port,
                    "users":[{"username":"throne","password":auth.0}]}));
                self.bridge_rules
                    .push(json!({"inbound":incoming,"action":"route","outbound":next}));
                let back_tag = format!("return-{tag}");
                obs[0]["streamSettings"]["sockopt"]["dialerProxy"] = json!(back_tag);
                let mut back = xray::egress(back_port, &auth.0);
                back["tag"] = json!(back_tag);
                obs.push(back);
            }
            config["outbounds"]
                .as_array_mut()
                .ok_or(Error::Internal)?
                .extend(obs);
        }
        Ok(
            json!({"type":"socks","server":"127.0.0.1","server_port":port,"version":"5",
            "username":"throne","password":key.0}),
        )
    }
}
