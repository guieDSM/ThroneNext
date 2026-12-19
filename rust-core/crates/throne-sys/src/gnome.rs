use super::*;
use std::{
    io::Read,
    process::{Command, Stdio},
    time::{Duration, Instant},
};

const TOOL: &str = "/usr/bin/gsettings";
const PROXY: &str = "org.gnome.system.proxy";

pub fn proxy_supported() -> bool {
    Path::new(TOOL).is_file()
        && std::env::var_os("DBUS_SESSION_BUS_ADDRESS").is_some()
        && std::env::var("XDG_CURRENT_DESKTOP")
            .is_ok_and(|name| name.to_ascii_lowercase().contains("gnome"))
}

fn command(schema: &str, key: &str, value: Option<&str>) -> Result<String> {
    if !matches!(
        (schema, key),
        (PROXY, "mode" | "ignore-hosts")
            | (
                "org.gnome.system.proxy.http"
                    | "org.gnome.system.proxy.https"
                    | "org.gnome.system.proxy.socks",
                "host" | "port"
            )
            | ("org.gnome.system.proxy.http", "use-authentication")
    ) {
        return Err(DENY);
    }
    let mut cmd = Command::new(TOOL);
    cmd.env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for key in [
        "HOME",
        "DBUS_SESSION_BUS_ADDRESS",
        "XDG_RUNTIME_DIR",
        "XDG_CONFIG_HOME",
        "LANG",
    ] {
        if let Some(s) = std::env::var_os(key) {
            cmd.env(key, s);
        }
    }
    cmd.args([if value.is_some() { "set" } else { "get" }, schema, key]);
    if let Some(value) = value {
        if value.len() > 32768 || value.starts_with('-') || value.chars().any(char::is_control) {
            return Err(Error::InvalidInput);
        }
        cmd.arg(value);
    }
    let mut child = cmd.spawn().map_err(|_| Error::Unavailable)?;
    let mut stdout = child.stdout.take().ok_or(Error::Io)?.take(32769);
    let read = std::thread::spawn(move || {
        let mut result = String::new();
        stdout.read_to_string(&mut result).map(|_| result)
    });
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                if !status.success() {
                    return Err(DENY);
                }
                break;
            }
            Ok(None) if start.elapsed() < Duration::from_secs(3) => {
                std::thread::sleep(Duration::from_millis(5))
            }
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(Error::Timeout);
            }
        }
    }
    let result = read
        .join()
        .map_err(|_| Error::Internal)?
        .map_err(|_| Error::Io)?;
    if result.len() > 32768 {
        return Err(Error::LimitExceeded);
    }
    Ok(result.trim_end().to_owned())
}

pub(crate) fn read(setting: &Setting) -> Result<Setting> {
    let Setting::Desktop { schema, key, .. } = setting else {
        return Err(Error::Unsupported);
    };
    Ok(Setting::Desktop {
        schema: schema.clone(),
        key: key.clone(),
        value: command(schema, key, None)?,
    })
}
pub(crate) fn write(setting: &Setting) -> Result<()> {
    let Setting::Desktop { schema, key, value } = setting else {
        return Err(Error::Unsupported);
    };
    command(schema, key, Some(value)).map(|_| ())
}

pub(crate) fn proxy_plan(port: u16, bypass: &[String]) -> Result<Vec<Edit>> {
    if !proxy_supported() {
        return Err(Error::Unsupported);
    }
    let mut changes = Vec::new();
    let mut add = |schema: &str, key: &str, value: String| -> Result<()> {
        let applied = Setting::Desktop {
            schema: schema.into(),
            key: key.into(),
            value,
        };
        let before = read(&applied)?;
        changes.push(Edit { before, applied });
        Ok(())
    };
    add(
        "org.gnome.system.proxy.http",
        "use-authentication",
        "false".into(),
    )?;
    for kind in ["http", "https", "socks"] {
        let schema = format!("{PROXY}.{kind}");
        add(&schema, "host", "'127.0.0.1'".into())?;
        add(&schema, "port", port.to_string())?;
    }
    let mut hosts = vec![
        "'localhost'".to_owned(),
        "'127.0.0.0/8'".into(),
        "'::1'".into(),
    ];
    for s in bypass {
        if !matches!(s.as_str(), "<local>" | "localhost" | "127.*" | "[::1]") {
            hosts.push(format!("'{s}'"));
        }
    }
    add(PROXY, "ignore-hosts", format!("[{}]", hosts.join(", ")))?;
    add(PROXY, "mode", "'manual'".into())?;
    Ok(changes)
}
