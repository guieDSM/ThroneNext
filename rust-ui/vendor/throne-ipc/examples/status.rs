//! cargo run -p throne-ipc --example status -- <absolute core executable> <private data directory>
use std::{
    env,
    path::PathBuf,
    time::{Duration, Instant},
};
use throne_ipc::{
    Client, Command, Frame, Reply,
    model::{Error, Result},
};

fn main() -> Result<()> {
    let mut arguments = env::args_os().skip(1).map(PathBuf::from);
    let exe = arguments.next().ok_or(Error::InvalidInput)?;
    let data = arguments.next().ok_or(Error::InvalidInput)?;
    if arguments.next().is_some() {
        return Err(Error::InvalidInput);
    }
    let timeout = Duration::from_secs(10);
    let mut client = Client::connect(&exe, Some(&data), None, timeout)?;
    let id = client.send(Command::Status {})?;
    let end = Instant::now() + timeout;
    loop {
        let remaining = end
            .checked_duration_since(Instant::now())
            .ok_or(Error::Timeout)?;
        match client.receive(remaining)?.ok_or(Error::Timeout)? {
            Frame::Event { .. } => continue,
            Frame::Response {
                id: received,
                result: Reply::Status(state),
            } if id == received => {
                println!(
                    "connected={} recovery_pending={}",
                    state.profile_id.is_some(),
                    state.recovery_pending
                );
                break;
            }
            Frame::Error { code, .. } => return Err(code),
            _ => return Err(Error::InvalidFrame),
        }
    }
    client.shutdown(timeout)
}
