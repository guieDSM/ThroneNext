use super::*;
use std::{
    io::{Read, Write},
    sync::{
        atomic::Ordering,
        mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread,
};

/// One in-flight request plus one buffered request. Replies, test results and
/// completion events are reliable. A reader that stops consuming data cannot
/// leave an unbounded queue or an unmonitored system proxy behind.
pub fn serve(
    mut service: Service,
    input: impl Read + Send + 'static,
    output: impl Write + Send + 'static,
) -> Result<()> {
    let (tx, rx) = mpsc::sync_channel::<Result<Option<Request>>>(1);
    let (out, writer) = mpsc::sync_channel::<Frame>(4);
    let (done, finished) = mpsc::sync_channel(1);
    let flag = service.disconnected.clone();
    thread::Builder::new()
        .name("ui-input".into())
        .spawn(move || {
            let mut input = std::io::BufReader::with_capacity(8192, input);
            loop {
                let request = ipc::read::<Request>(&mut input);
                let stop = !matches!(request, Ok(Some(_)));
                if stop {
                    flag.store(true, Ordering::Release);
                }
                if tx.send(request).is_err() || stop {
                    break;
                }
            }
        })
        .map_err(|_| Error::Io)?;
    let flag = service.disconnected.clone();
    thread::Builder::new()
        .name("ui-output".into())
        .spawn(move || {
            let mut output = output;
            let result =
                writer
                    .into_iter()
                    .try_for_each(|frame| match ipc::write(&mut output, &frame) {
                        Err(Error::LimitExceeded) if matches!(frame, Frame::Response { .. }) => {
                            let Frame::Response { id, .. } = frame else {
                                return Err(Error::Internal);
                            };
                            ipc::write(
                                &mut output,
                                &Frame::Error {
                                    id,
                                    code: Error::LimitExceeded,
                                },
                            )
                        }
                        other => other,
                    });
            flag.store(true, Ordering::Release);
            let _ = done.send(result);
        })
        .map_err(|_| Error::Io)?;
    let mut seq = 0u64;
    let result = (|| {
        while !service.closing {
            if let Ok(res) = finished.try_recv() {
                return res.and(Err(Error::Io));
            }
            match rx.recv_timeout(service.delay()) {
                Ok(Ok(Some(request))) => {
                    let response = service.request(request);
                    send_frame(&out, response)?;
                }
                Ok(Err(e)) => return Err(e),
                Ok(Ok(None)) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => (),
            }
            service.tick();
            for event in service.take_events() {
                send_event(&out, event, &mut seq)?;
            }
        }
        Ok(())
    })();
    let stopped = service.shutdown();
    drop(out);
    drop(rx);
    result?;
    finished
        .recv_timeout(Duration::from_secs(3))
        .map_err(|_| Error::Timeout)??;
    stopped
}

fn send_frame(tx: &SyncSender<Frame>, mut frame: Frame) -> Result<()> {
    let start = Instant::now();
    loop {
        match tx.try_send(frame) {
            Ok(()) => return Ok(()),
            Err(TrySendError::Disconnected(_)) => return Err(Error::Io),
            Err(TrySendError::Full(pending)) => {
                if start.elapsed() >= Duration::from_secs(2) {
                    return Err(Error::Timeout);
                }
                frame = pending;
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

/// Assigns `sequence` only when an event is actually enqueued for delivery,
/// so dropping lossy `Stats`/`Log` events under backpressure never creates
/// false sequence gaps on the client.
fn send_event(tx: &SyncSender<Frame>, event: Event, seq: &mut u64) -> Result<()> {
    let next = seq.saturating_add(1);
    let mut frame = Frame::Event {
        sequence: next,
        event,
    };
    let start = Instant::now();
    loop {
        match tx.try_send(frame) {
            Ok(()) => {
                *seq = next;
                return Ok(());
            }
            Err(TrySendError::Disconnected(_)) => return Err(Error::Io),
            Err(TrySendError::Full(Frame::Event {
                event: Event::Stats(_) | Event::Log { .. },
                ..
            })) => return Ok(()),
            Err(TrySendError::Full(pending)) => {
                if start.elapsed() >= Duration::from_secs(2) {
                    return Err(Error::Timeout);
                }
                frame = pending;
                thread::sleep(Duration::from_millis(2));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dropped_stats_and_log_never_create_sequence_gaps() {
        let (tx, rx) = mpsc::sync_channel::<Frame>(2);
        let mut seq = 0u64;
        send_event(&tx, Event::Catalog, &mut seq).unwrap();
        send_event(&tx, Event::Catalog, &mut seq).unwrap();
        assert_eq!(seq, 2);
        // Channel is now full: lossy Stats and Log must be dropped without advancing `seq`.
        send_event(&tx, Event::Stats(Stats::default()), &mut seq).unwrap();
        send_event(
            &tx,
            Event::Log {
                at: 1,
                level: Level::Info,
                message: Log::Started,
                code: None,
            },
            &mut seq,
        )
        .unwrap();
        assert_eq!(seq, 2);
        // Drain one slot and send a reliable event: sequence continues contiguously at 3.
        let first = rx.recv().unwrap();
        assert!(matches!(first, Frame::Event { sequence: 1, .. }));
        send_event(&tx, Event::Catalog, &mut seq).unwrap();
        assert_eq!(seq, 3);
        let second = rx.recv().unwrap();
        let third = rx.recv().unwrap();
        assert!(matches!(second, Frame::Event { sequence: 2, .. }));
        assert!(matches!(third, Frame::Event { sequence: 3, .. }));
    }
}
