use std::{
    fs::File,
    path::Path,
    process::{Command as Program, Stdio},
    time::Duration,
};
use throne_ipc::{Client, Command, Event, Frame, Reply, Topic, model::Error};

const EXE: &str = env!("CARGO_BIN_EXE_throne-core");
const WAIT: Duration = Duration::from_secs(10);

#[test]
fn client_correlates_responses_bounds_the_queue_and_releases_the_store() {
    let tmp = tempfile::tempdir().unwrap();
    let connect = || Client::connect(Path::new(EXE), Some(tmp.path()), Some(tmp.path()), WAIT);
    let mut client = connect().unwrap();
    assert!(!client.capabilities().sing_box);
    assert_eq!(client.pending(), 0);
    assert!(matches!(connect(), Err(Error::Busy)));
    assert!(client.receive(Duration::ZERO).unwrap().is_none());
    assert_eq!(client.send(Command::Hello {}), Err(Error::InvalidInput));
    assert_eq!(client.send(Command::Shutdown {}), Err(Error::InvalidInput));
    for (i, command) in [
        Command::Subscribe {
            topics: vec![Topic::Catalog],
        },
        Command::Groups {},
        Command::GetProfile { id: 9999 },
        Command::Status {},
    ]
    .into_iter()
    .enumerate()
    {
        assert_eq!(client.send(command).unwrap(), i as u64 + 2);
    }
    assert_eq!(client.pending(), 4);
    assert_eq!(client.send(Command::Groups {}), Err(Error::Busy));
    assert!(matches!(
        client.receive(WAIT).unwrap(),
        Some(Frame::Response {
            id: 2,
            result: Reply::Ok
        })
    ));
    assert!(matches!(
        client.receive(WAIT).unwrap(),
        Some(Frame::Response {
            id: 3,
            result: Reply::Groups(_)
        })
    ));
    assert!(matches!(
        client.receive(WAIT).unwrap(),
        Some(Frame::Error {
            id: 4,
            code: Error::NotFound
        })
    ));
    assert!(matches!(
        client.receive(WAIT).unwrap(),
        Some(Frame::Response {
            id: 5,
            result: Reply::Status(_)
        })
    ));
    assert_eq!(client.pending(), 0);
    let group = throne_ipc::model::Group {
        name: "Example".into(),
        ..Default::default()
    };
    assert_eq!(
        client.send(Command::SaveGroup { id: None, group }).unwrap(),
        6
    );
    assert!(matches!(
        client.receive(WAIT).unwrap(),
        Some(Frame::Response {
            id: 6,
            result: Reply::Id(_)
        })
    ));
    assert!(matches!(
        client.receive(WAIT).unwrap(),
        Some(Frame::Event {
            sequence: 1,
            event: Event::Catalog
        })
    ));
    client.send(Command::Groups {}).unwrap();
    client.shutdown(WAIT).unwrap();
    // Also exercise the EOF fallback if the UI drops an otherwise idle client.
    drop(connect().unwrap());
    connect().unwrap().shutdown(WAIT).unwrap();
}

#[test]
fn requires_absolute_paths_and_dedicated_pipes_before_opening_storage() {
    assert!(matches!(
        Client::connect(Path::new("throne-core"), None, None, WAIT),
        Err(Error::InvalidInput)
    ));
    assert!(matches!(
        Client::connect(Path::new(EXE), Some(Path::new("relative")), None, WAIT),
        Err(Error::InvalidInput)
    ));
    let tmp = tempfile::tempdir().unwrap();
    let input = tmp.path().join("input");
    let output = tmp.path().join("output");
    File::create(&input).unwrap();
    for (stdin, stdout) in [
        (Stdio::from(File::open(&input).unwrap()), Stdio::piped()),
        (Stdio::piped(), Stdio::from(File::create(&output).unwrap())),
        (Stdio::null(), Stdio::null()),
    ] {
        let result = Program::new(EXE)
            .args(["serve", "--data-dir"])
            .arg(tmp.path())
            .stdin(stdin)
            .stdout(stdout)
            .stderr(Stdio::piped())
            .spawn()
            .unwrap()
            .wait_with_output()
            .unwrap();
        assert!(!result.status.success());
        assert_eq!(
            serde_json::from_slice::<Error>(&result.stderr).unwrap(),
            Error::PermissionDenied
        );
        assert!(!tmp.path().join("core-v1").exists());
    }
}
