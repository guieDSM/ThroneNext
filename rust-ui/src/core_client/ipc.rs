//! Framed v1 transport over private pipes. A dedicated reader must continue
//! draining events even while the command writer is idle or blocked.
use super::{Frame, Worker};
use crate::validation::{Checked, Issue};
use std::{
    io::{BufReader, BufWriter, Read, Write},
    path::Path,
    process::{Command, Stdio},
    thread,
};

pub(super) fn spawn(
    worker: Worker,
    path: &Path,
    data_dir: Option<&Path>,
    engine_dir: Option<&Path>,
) -> Checked<()> {
    if !path.is_absolute() || !path.is_file() {
        return Err(Issue::Missing);
    }
    let mut command = Command::new(path);
    command
        .arg("serve")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    for (flag, value) in [("--data-dir", data_dir), ("--engine-dir", engine_dir)] {
        if let Some(dir) = value {
            if !dir.is_absolute() {
                return Err(Issue::File);
            }
            command.arg(flag).arg(dir);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(0x08000000); // CREATE_NO_WINDOW
    }
    let mut child = command.spawn().map_err(|_| Issue::Offline)?;
    let pipe_in = child.stdin.take().ok_or(Issue::Offline)?;
    let pipe_out = child.stdout.take().ok_or(Issue::Offline)?;
    let output = worker.output.clone();
    let exited = output.clone();
    let read = thread::Builder::new()
        .name("core-events".into())
        .spawn(move || {
            read_loop(BufReader::new(pipe_out), &output);
        });
    let write = thread::Builder::new()
        .name("core-commands".into())
        .spawn(move || {
            write_loop(BufWriter::new(pipe_in), worker);
        });
    let read = read.map_err(|_| Issue::Offline)?;
    write.map_err(|_| Issue::Offline)?;
    thread::Builder::new()
        .name("core-exit".into())
        .spawn(move || {
            // All preceding frames, including the shutdown reply, must reach the
            // UI before EOF is observed. Keep the process handle until it exits.
            let _ = read.join();
            let _ = child.wait();
            exited.send(Err(Issue::Offline));
        })
        .map_err(|_| Issue::Offline)?;
    Ok(())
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
