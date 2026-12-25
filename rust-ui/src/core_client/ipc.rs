//! Framed v1 transport over private pipes. A dedicated reader must continue
//! draining events even while the command writer is idle or blocked.
use super::{Frame, Worker};
use crate::validation::{Checked, Issue};
use std::{
    io::{BufReader, BufWriter, Read, Write},
    path::{Component, Path},
    process::{Child, Command, Stdio},
    sync::mpsc as signal,
    thread,
    time::{Duration, Instant},
};

// The UI and both pipe workers hold one of these. The first endpoint
// to close wakes the supervisor. No thread polls the child during a session.
#[derive(Clone)]
pub(super) struct Owner(signal::Sender<()>);

impl Drop for Owner {
    fn drop(&mut self) {
        let _ = self.0.send(());
    }
}

fn is_reparse(meta: &std::fs::Metadata) -> bool {
    if meta.file_type().is_symlink() {
        return true;
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        meta.file_attributes() & 0x0400 != 0
    }
    #[cfg(not(windows))]
    false
}

fn local(path: &Path) -> bool {
    if !path.is_absolute()
        || path
            .components()
            .any(|p| matches!(p, Component::ParentDir | Component::CurDir))
        || path
            .to_str()
            .is_some_and(|s| s.split(['\\', '/']).any(|seg| matches!(seg, "." | "..")))
    {
        return false;
    }
    #[cfg(windows)]
    {
        if !matches!(path.components().next(), Some(Component::Prefix(p)) if matches!(p.kind(), std::path::Prefix::Disk(_)))
        {
            return false;
        }
        for c in path.components() {
            if let Component::Normal(s) = c {
                let Some(s) = s.to_str() else {
                    return false;
                };
                if s.contains([':', '\0']) || s.ends_with([' ', '.']) {
                    return false;
                }
                let stem = s
                    .split('.')
                    .next()
                    .unwrap_or_default()
                    .trim()
                    .to_ascii_uppercase();
                if matches!(
                    stem.as_str(),
                    "CON" | "AUX" | "PRN" | "NUL" | "CLOCK$" | "CONIN$" | "CONOUT$"
                ) || ["COM", "LPT"].iter().any(|prefix| {
                    stem.strip_prefix(prefix).is_some_and(|end| {
                        end.chars().count() == 1 && end.chars().all(char::is_numeric)
                    })
                }) {
                    return false;
                }
            }
        }
    }
    true
}

pub(super) fn spawn(
    worker: Worker,
    path: &Path,
    data_dir: Option<&Path>,
    engine_dir: Option<&Path>,
) -> Checked<Owner> {
    #[cfg(windows)]
    if !path
        .extension()
        .is_some_and(|s| s.eq_ignore_ascii_case("exe"))
    {
        return Err(Issue::File);
    }
    if !local(path) {
        return Err(Issue::File);
    }
    let meta = path.symlink_metadata().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Issue::Missing,
        std::io::ErrorKind::PermissionDenied => Issue::Permission,
        _ => Issue::File,
    })?;
    if !meta.is_file() || is_reparse(&meta) {
        return Err(Issue::Permission);
    }
    let mut command = Command::new(path);
    command
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (flag, value) in [("--data-dir", data_dir), ("--engine-dir", engine_dir)] {
        if let Some(dir) = value {
            if !local(dir) {
                return Err(Issue::File);
            }
            if let Ok(meta) = dir.symlink_metadata()
                && (!meta.is_dir() || is_reparse(&meta))
            {
                return Err(Issue::Permission);
            }
            command.arg(flag).arg(dir);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let output = worker.output.clone();
    let (observe, stopped) = signal::channel();
    let owner = Owner(observe);
    let writer = owner.clone();
    let reader = owner.clone();
    thread::Builder::new()
        .name("core-session".into())
        .spawn(move || {
            let status = serve(command, worker, reader, writer, stopped);
            output.send(Err(status.err().unwrap_or(Issue::Offline)));
        })
        .map_err(|_| Issue::Offline)?;
    Ok(owner)
}

fn serve(
    mut command: Command,
    worker: Worker,
    reader: Owner,
    writer: Owner,
    stopped: signal::Receiver<()>,
) -> Checked<()> {
    if worker.output.frames.is_closed() {
        return Ok(());
    }
    let mut child = command.spawn().map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => Issue::Missing,
        std::io::ErrorKind::PermissionDenied => Issue::Permission,
        _ => Issue::Offline,
    })?;
    let (Some(pipe_in), Some(pipe_out)) = (child.stdin.take(), child.stdout.take()) else {
        terminate(&mut child);
        return Err(Issue::Offline);
    };
    let output = worker.output.clone();
    let read = thread::Builder::new()
        .name("core-events".into())
        .spawn(move || {
            read_loop(BufReader::new(pipe_out), &output);
            drop(reader);
        });
    let Ok(read) = read else {
        terminate(&mut child);
        return Err(Issue::Offline);
    };
    if thread::Builder::new()
        .name("core-commands".into())
        .spawn(move || {
            write_loop(BufWriter::new(pipe_in), worker);
            drop(writer);
        })
        .is_err()
    {
        terminate(&mut child);
        return Err(Issue::Offline);
    }
    let _ = stopped.recv();
    // Closing stdin normally allows the core to restore its network lease.
    // As in the SDK, a wedged private child has a bounded teardown.
    let result = wait_for_exit(&mut child);
    if result.is_err() {
        terminate(&mut child);
    }
    // Deliver the shutdown reply before the terminal transport notification.
    read.join().map_err(|_| Issue::Protocol)?;
    result
}

fn wait_for_exit(child: &mut Child) -> Checked<()> {
    let stop = Instant::now() + Duration::from_secs(30);
    loop {
        if let Some(code) = child.try_wait().map_err(|_| Issue::Offline)? {
            return if code.success() {
                Ok(())
            } else {
                Err(Issue::CoreExit)
            };
        }
        if Instant::now() >= stop {
            return Err(Issue::Timeout);
        }
        thread::sleep(Duration::from_millis(15));
    }
}

fn terminate(child: &mut Child) {
    if !matches!(child.try_wait(), Ok(Some(_))) {
        let _ = child.kill();
        let _ = child.wait();
    }
}

fn read_loop(mut reader: impl Read, output: &super::Output) {
    loop {
        match throne_ipc::read::<Frame>(&mut reader) {
            Ok(Some(frame)) => {
                if !output.send(Ok(frame)) {
                    break;
                }
            }
            Ok(None) => break,
            Err(e) => {
                output.send(Err(e.into()));
                break;
            }
        }
    }
}

fn write_loop(mut writer: impl Write, mut worker: Worker) {
    while let Some(request) = worker.requests.blocking_recv() {
        if worker.output.frames.is_closed() {
            return;
        }
        let last = matches!(request.command, super::Command::Shutdown {});
        if let Err(error) = throne_ipc::write(&mut writer, &request) {
            worker.output.send(Err(error.into()));
            return;
        }
        if last {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core_client::{Command as Op, CoreClient, Event, Reply, Request, dto::Start};
    use serde_json::{Value, json};

    #[test]
    fn framing_and_operation_fields_match_v1() {
        for (op, expected) in [
            (Op::Hello {}, json!({"op":"hello"})),
            (
                Op::Profiles {
                    group_id: 0,
                    offset: 128,
                    limit: 128,
                },
                json!({"op":"profiles","group_id":0,"offset":128,"limit":128}),
            ),
            (
                Op::Start {
                    start: Start {
                        profile_id: 0,
                        route_id: Some(3),
                        system_proxy: true,
                        ..Start::default()
                    },
                },
                json!({"op":"start","start":{"profile_id":0,"route_id":3,"system_proxy":true,"tun":false,"system_dns":false}}),
            ),
            (
                Op::Exceptions {
                    route_ids: vec![0, 4],
                    entries: vec!["example.org".into()],
                    remove: false,
                },
                json!({"op":"exceptions","route_ids":[0,4],"entries":["example.org"],"remove":false}),
            ),
        ] {
            let mut buf = Vec::new();
            throne_ipc::write(&mut buf, &Request::new(1, op)).unwrap();
            assert_eq!(
                u32::from_le_bytes(buf[..4].try_into().unwrap()) as usize,
                buf.len() - 4
            );
            assert_eq!(
                serde_json::from_slice::<Value>(&buf[4..]).unwrap(),
                json!({"version":1,"id":1,"command":expected})
            );
        }
    }

    #[test]
    fn local_paths_never_come_from_an_import_or_network_share() {
        assert!(!local(Path::new("relative")));
        let root = std::env::current_dir().unwrap();
        assert!(local(&root));
        assert!(!local(&root.join("..").join("elsewhere")));
        #[cfg(windows)]
        {
            assert!(!local(Path::new(r"\\server\share\throne-core.exe")));
            assert!(!local(Path::new(r"C:\dir\CLOCK$.exe")));
            assert!(!local(Path::new(r"C:\dir\CON.exe")));
            assert!(!local(Path::new(r"C:\dir\app.exe:ads")));
            assert!(!local(Path::new(r"C:\dir.\app.exe")));
            assert!(!local(Path::new(r"C:\dir\.\app.exe")));
        }
    }

    #[test]
    fn independent_events_and_truncated_frames() {
        let (mut client, worker) = super::super::channel(|| {});
        let mut data = Vec::new();
        throne_ipc::write(
            &mut data,
            &Frame::Event {
                sequence: 1,
                event: Event::Catalog,
            },
        )
        .unwrap();
        throne_ipc::write(
            &mut data,
            &Frame::Response {
                id: 22,
                result: Reply::Ok,
            },
        )
        .unwrap();
        data.extend_from_slice(&[8, 0, 0, 0, b'{']);
        read_loop(&data[..], &worker.output);
        assert!(matches!(
            client.poll(),
            Ok(Some(Frame::Event { sequence: 1, .. }))
        ));
        assert!(matches!(
            client.poll(),
            Ok(Some(Frame::Response { id: 22, .. }))
        ));
        assert!(matches!(client.poll(), Err(Issue::Protocol)));
    }
}
