//! Readiness and shutdown for the bounded TCP listeners.

use std::io::{self, Read, Write};
use std::net::{Shutdown, TcpListener};
use std::os::unix::net::UnixStream;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, Receiver, Sender};
use std::thread::Scope;

use rustix::event::{PollFd, PollFlags, Timespec, poll};

pub(crate) struct AcceptLoop {
    wake_reader: UnixStream,
    wake: Arc<Wake>,
    active: AtomicUsize,
    limit: usize,
}

pub(crate) struct AcceptStop(Arc<Wake>);

struct Wake {
    writer: UnixStream,
    stopped: AtomicBool,
}

impl AcceptStop {
    pub(crate) fn stop(self) {
        self.0.stopped.store(true, Ordering::Release);
        let _ = self.0.writer.shutdown(Shutdown::Write);
    }
}

impl AcceptLoop {
    pub(crate) fn new(limit: usize) -> io::Result<(Self, AcceptStop)> {
        let (wake_reader, writer) = UnixStream::pair()?;
        wake_reader.set_nonblocking(true)?;
        writer.set_nonblocking(true)?;
        let wake = Arc::new(Wake {
            writer,
            stopped: AtomicBool::new(false),
        });
        Ok((
            Self {
                wake_reader,
                wake: Arc::clone(&wake),
                active: AtomicUsize::new(0),
                limit,
            },
            AcceptStop(wake),
        ))
    }

    pub(crate) fn stopped(&self) -> bool {
        self.wake.stopped.load(Ordering::Acquire)
    }

    pub(crate) fn has_capacity(&self) -> bool {
        self.active.load(Ordering::Acquire) < self.limit
    }

    /// Only the accept thread reserves slots. Workers can release them.
    pub(crate) fn reserve(&self) -> Option<ConnectionSlot<'_>> {
        if !self.has_capacity() {
            return None;
        }
        self.active.fetch_add(1, Ordering::AcqRel);
        Some(ConnectionSlot(self))
    }

    pub(crate) fn wait(
        &self,
        listener: Option<&TcpListener>,
        management: Option<&TcpListener>,
    ) -> io::Result<()> {
        let readable = PollFlags::IN;
        let mut fds = [
            PollFd::new(&self.wake_reader, readable),
            PollFd::new(&self.wake_reader, PollFlags::empty()),
            PollFd::new(&self.wake_reader, PollFlags::empty()),
        ];
        let mut count = 1;
        for listener in [listener, management].into_iter().flatten() {
            fds[count] = PollFd::new(listener, readable);
            count += 1;
        }
        self.poll(&mut fds[..count], None)
    }

    /// Retry after an accept error such as a temporary descriptor shortage.
    /// Waiting on the listen backlog alone could spin while it remains ready.
    pub(crate) fn wait_to_retry(&self) -> io::Result<()> {
        self.poll(
            &mut [PollFd::new(&self.wake_reader, PollFlags::IN)],
            Some(&Timespec {
                tv_sec: 0,
                tv_nsec: 5_000_000,
            }),
        )
    }

    fn poll(&self, fds: &mut [PollFd<'_>], timeout: Option<&Timespec>) -> io::Result<()> {
        match poll(fds, timeout) {
            Err(rustix::io::Errno::INTR) => return Ok(()),
            result => result?,
        };
        if !fds[0].revents().is_empty() {
            let mut reader = &self.wake_reader;
            let mut signals = [0; 64];
            // Return to the accept loop after draining one batch. Any
            // remaining notifications keep the wake socket readable.
            match reader.read(&mut signals) {
                Ok(_) => {}
                Err(error)
                    if matches!(
                        error.kind(),
                        io::ErrorKind::Interrupted | io::ErrorKind::WouldBlock
                    ) => {}
                Err(error) => return Err(error),
            }
        }
        Ok(())
    }
}

pub(crate) struct ConnectionSlot<'a>(&'a AcceptLoop);

impl Drop for ConnectionSlot<'_> {
    fn drop(&mut self) {
        let state = self.0;
        if state.active.fetch_sub(1, Ordering::AcqRel) == state.limit {
            // A full HTTP/TLS listener waits on this socket alone. A full
            // socket already has a pending wake, and shutdown closes it.
            let mut writer = &state.wake.writer;
            while writer
                .write(&[1])
                .is_err_and(|error| error.kind() == io::ErrorKind::Interrupted)
            {}
        }
    }
}

/// Starts workers on demand and gives at most one accepted connection to each
/// idle worker. Dropping the dispatcher disconnects idle workers and lets busy
/// workers exit after their accepted connection finishes.
pub(crate) struct ConnectionWorkers<'a, Job> {
    idle: Receiver<Worker<'a, Job>>,
    recycle: Sender<Worker<'a, Job>>,
}

type Worker<'a, Job> = Sender<Assignment<'a, Job>>;

struct Assignment<'a, Job> {
    job: Job,
    slot: ConnectionSlot<'a>,
    worker: Worker<'a, Job>,
}

impl<'a, Job: Send + 'a> ConnectionWorkers<'a, Job> {
    pub(crate) fn new() -> Self {
        let (recycle, idle) = mpsc::channel();
        Self { idle, recycle }
    }

    pub(crate) fn dispatch(
        &self,
        scope: &'a Scope<'a, '_>,
        job: Job,
        slot: ConnectionSlot<'a>,
        handle: &'a (impl Fn(Job) + Sync),
    ) {
        if let Ok(worker) = self.idle.try_recv() {
            assert!(
                worker
                    .send(Assignment {
                        job,
                        slot,
                        worker: worker.clone(),
                    })
                    .is_ok(),
                "idle connection worker exited"
            );
            return;
        }

        let (worker, assignments) = mpsc::channel();
        let first = Assignment { job, slot, worker };
        let recycle = self.recycle.clone();
        scope.spawn(move || {
            for Assignment { job, slot, worker } in std::iter::once(first).chain(assignments) {
                handle(job);
                // Publish availability before freeing capacity. A listener
                // woken by this slot can reuse the same worker immediately.
                let _ = recycle.send(worker);
                drop(slot);
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use std::sync::mpsc;
    use std::thread;
    use std::time::Duration;

    use super::*;

    #[test]
    fn full_listener_wakes_on_slot_release_and_shutdown() {
        let (accept, stop) = AcceptLoop::new(1).unwrap();
        let slot = accept.reserve().unwrap();
        assert!(accept.reserve().is_none());
        let (ready, result) = mpsc::channel();
        thread::scope(|scope| {
            scope.spawn(|| {
                accept.wait(None, None).unwrap();
                ready
                    .send(accept.has_capacity() && !accept.stopped())
                    .unwrap();
                while !accept.stopped() {
                    accept.wait(None, None).unwrap();
                }
            });
            drop(slot);
            let released = result.recv_timeout(Duration::from_secs(2));
            stop.stop();
            assert_eq!(released, Ok(true));
        });
    }

    #[test]
    fn reuses_the_worker_after_releasing_the_connection_slot() {
        let (accept, stop) = AcceptLoop::new(1).unwrap();
        let (handled, results) = mpsc::channel();
        let handle = |job| handled.send((job, thread::current().id())).unwrap();
        thread::scope(|scope| {
            let workers = ConnectionWorkers::new();
            workers.dispatch(scope, 1, accept.reserve().unwrap(), &handle);
            let (first, worker) = results.recv_timeout(Duration::from_secs(2)).unwrap();
            assert_eq!(first, 1);
            let deadline = std::time::Instant::now() + Duration::from_secs(2);
            let slot = loop {
                if let Some(slot) = accept.reserve() {
                    break slot;
                }
                assert!(std::time::Instant::now() < deadline);
                accept.wait_to_retry().unwrap();
            };
            workers.dispatch(scope, 2, slot, &handle);
            assert_eq!(
                results.recv_timeout(Duration::from_secs(2)).unwrap(),
                (2, worker)
            );
        });
        stop.stop();
    }
}
