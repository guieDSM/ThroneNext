//! Generate or verify the two committed wire schemas. Never linked into a daemon.
use std::{collections::BTreeSet, env, fs, path::PathBuf};
use throne_ipc::{Frame, Request};

fn check_contract(body: &str) -> Result<(), Box<dyn std::error::Error>> {
    let request = serde_json::to_value(schemars::schema_for!(Request))?;
    let frame = serde_json::to_value(schemars::schema_for!(Frame))?;
    let replies = frame["$defs"]["Reply"]["oneOf"]
        .as_array()
        .ok_or("reply variants")?
        .iter()
        .filter_map(|v| v["properties"]["kind"]["const"].as_str())
        .collect::<BTreeSet<_>>();
    let mut entries = body
        .lines()
        .filter(|line| line.starts_with("| `"))
        .collect::<BTreeSet<_>>();
    let mut count = 0;
    for variant in request["$defs"]["Command"]["oneOf"]
        .as_array()
        .ok_or("command variants")?
    {
        let props = variant["properties"].as_object().ok_or("command fields")?;
        let op = props["op"]["const"].as_str().ok_or("command name")?;
        let required = variant["required"].as_array().ok_or("required fields")?;
        let fields = props
            .keys()
            .filter(|k| *k != "op")
            .map(|k| {
                if required.iter().any(|name| name == k) {
                    k.clone()
                } else {
                    format!("{k}?")
                }
            })
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        let columns = if fields.is_empty() {
            "—".to_owned()
        } else {
            format!("`{fields}`")
        };
        let prefix = format!("| `{op}` | {columns} | `");
        let Some(line) = entries.iter().copied().find(|s| s.starts_with(&prefix)) else {
            return Err(format!("missing or outdated command row for {op}").into());
        };
        let kind = line[prefix.len()..]
            .split('`')
            .next()
            .ok_or("result kind")?;
        if !replies.contains(kind) {
            return Err(format!("unknown reply for {op}").into());
        }
        entries.remove(line);
        count += 1;
    }
    if !entries.is_empty() {
        return Err("unexpected command rows".into());
    }
    let mut samples = 0;
    for block in body.split("```jsonl").skip(1) {
        for line in block
            .split("```")
            .next()
            .unwrap_or_default()
            .lines()
            .filter(|s| !s.trim().is_empty())
        {
            if serde_json::from_str::<Request>(line).is_err() {
                serde_json::from_str::<Frame>(line)?;
            }
            samples += 1;
        }
    }
    if samples == 0 {
        return Err("missing protocol examples".into());
    }
    println!("{count} commands and {samples} example frames checked");
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args_os().skip(1);
    let mode = args.next().ok_or("expected --check or --write")?;
    let root = PathBuf::from(args.next().ok_or("expected docs/contracts directory")?);
    if !root.is_dir() || args.next().is_some() || (mode != "--check" && mode != "--write") {
        return Err("usage: schema (--check|--write) docs/contracts".into());
    }
    for (kind, schema) in [
        ("request", schemars::schema_for!(Request)),
        ("frame", schemars::schema_for!(Frame)),
    ] {
        let filename = format!("core-ui-v{}.{}.schema.json", throne_ipc::VERSION, kind);
        let path = root.join(&filename);
        let json = serde_json::to_string_pretty(&schema)? + "\n";
        if mode == "--check" {
            if fs::read_to_string(&path)?.replace("\r\n", "\n") != json {
                return Err(format!("{filename} differs from the Rust types").into());
            }
        } else {
            fs::write(&path, json)?;
        }
        println!("{filename}");
    }
    if mode == "--check" {
        check_contract(&fs::read_to_string(root.join("core-ui-contract.md"))?)?;
    }
    Ok(())
}
