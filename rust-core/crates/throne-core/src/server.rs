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
    let result = (|| {
        while !service.closing {
            if let Ok(res) = finished.try_recv() {
                return res.and(Err(Error::Io));
            }
            match rx.recv_timeout(service.delay()) {
                Ok(Ok(Some(request))) => {
                    let response = service.request(request);
                    send(&out, response)?;
                }
                Ok(Err(e)) => return Err(e),
                Ok(Ok(None)) | Err(RecvTimeoutError::Disconnected) => break,
                Err(RecvTimeoutError::Timeout) => (),
            }
            service.tick();
            for frame in service.events() {
                send(&out, frame)?;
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

fn send(tx: &SyncSender<Frame>, mut frame: Frame) -> Result<()> {
    let start = Instant::now();
    loop {
        match tx.try_send(frame) {
            Ok(()) => return Ok(()),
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
