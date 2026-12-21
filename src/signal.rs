use std::sync::atomic::{AtomicI32, Ordering};
use std::time::{Duration, Instant};

static LAST_SIGNAL: AtomicI32 = AtomicI32::new(0);
static PENDING_SIGNAL: AtomicI32 = AtomicI32::new(0);
static WAKE_WRITE: AtomicI32 = AtomicI32::new(-1);

/// Termination signals are recorded; every handled signal (including SIGCHLD
/// and SIGWINCH) writes one byte so a sleeping `Events::wait` returns at once.
extern "C" fn on_signal(signal: libc::c_int) {
  if signal != libc::SIGCHLD && signal != libc::SIGWINCH {
    LAST_SIGNAL.store(signal, Ordering::SeqCst);
    PENDING_SIGNAL.store(signal, Ordering::SeqCst);
  }
  let byte = [1u8];
  let _ = unsafe { libc::write(WAKE_WRITE.load(Ordering::Relaxed), byte.as_ptr().cast(), 1) };
}

/// The most recent termination signal observed by a handler, or 0.
pub fn last_signal() -> i32 {
  LAST_SIGNAL.load(Ordering::SeqCst)
}

/// Self-pipe woken by signal handlers. The owning thread sleeps in poll(2)
/// with no periodic wakeups, so an idle Porthmeus costs no CPU.
pub struct Events {
  read_fd: libc::c_int,
}

/// Most descriptors `Events::wait_with` watches besides the signal pipe.
pub const MAX_EXTRA: usize = 2;

impl Events {
  /// Installs handlers for SIGINT, SIGTERM, SIGHUP, SIGCHLD, plus `extra`
  /// signals that should only wake the waiter.
  pub fn install(extra: &[libc::c_int]) -> Result<Self, String> {
    let mut fds = [0 as libc::c_int; 2];
    if unsafe { libc::pipe(fds.as_mut_ptr()) } != 0 {
      return Err(format!(
        "create signal pipe: {}",
        std::io::Error::last_os_error()
      ));
    }
    let (read_fd, write_fd) = (fds[0], fds[1]);
    for fd in fds {
      set_flags(fd)?;
    }
    WAKE_WRITE.store(write_fd, Ordering::SeqCst);
    let base = [libc::SIGINT, libc::SIGTERM, libc::SIGHUP, libc::SIGCHLD];
    for &signal in base.iter().chain(extra) {
      install_handler(signal)?;
    }
    Ok(Self { read_fd })
  }

  /// Takes a pending termination signal, if any.
  pub fn take_signal(&self) -> Option<i32> {
    match PENDING_SIGNAL.swap(0, Ordering::SeqCst) {
      0 => None,
      signal => Some(signal),
    }
  }

  /// Observes a pending termination signal without consuming it.
  pub fn peek_signal(&self) -> Option<i32> {
    match PENDING_SIGNAL.load(Ordering::SeqCst) {
      0 => None,
      signal => Some(signal),
    }
  }

  /// Sleeps until a signal arrives or the timeout passes; `None` waits
  /// indefinitely.
  pub fn wait(&self, timeout: Option<Duration>) {
    self.wait_with(&[], timeout);
  }

  /// Like `wait`, but also returns when one of `extra` becomes readable
  /// (or hangs up). Negative descriptors are ignored. Entry `i` of the
  /// result reports `extra[i]`.
  ///
  /// # Panics
  /// When given more than `MAX_EXTRA` descriptors.
  pub fn wait_with(&self, extra: &[libc::c_int], timeout: Option<Duration>) -> [bool; MAX_EXTRA] {
    assert!(extra.len() <= MAX_EXTRA, "too many descriptors to wait on");
    let mut watched = [(-1, libc::POLLIN); MAX_EXTRA];
    for (slot, &fd) in watched.iter_mut().zip(extra) {
      slot.0 = fd;
    }
    poll_with(Some(self), &watched, timeout).unwrap_or([false; MAX_EXTRA])
  }

  fn drain(&self) {
    let mut buffer = [0u8; 64];
    while unsafe { libc::read(self.read_fd, buffer.as_mut_ptr().cast(), buffer.len()) } > 0 {}
  }
}

/// One fixed-capacity poll boundary for signal-aware IO and owner lifetimes.
/// Without a signal observer, EINTR retries retain the original absolute cap.
pub(crate) fn poll_with(
  events: Option<&Events>,
  extra: &[(libc::c_int, libc::c_short); MAX_EXTRA],
  timeout: Option<Duration>,
) -> std::io::Result<[bool; MAX_EXTRA]> {
  let blank = libc::pollfd {
    fd: -1,
    events: libc::POLLIN,
    revents: 0,
  };
  let mut fds = [blank; MAX_EXTRA + 1];
  fds[0].fd = events.map_or(-1, |events| events.read_fd);
  for (slot, &(fd, interests)) in fds[1..].iter_mut().zip(extra) {
    slot.fd = fd;
    slot.events = interests;
  }
  let deadline = timeout
    .map(|duration| Instant::now() + duration.min(Duration::from_millis(libc::c_int::MAX as u64)));
  loop {
    let millis = match deadline {
      None => -1,
      Some(deadline) => {
        let duration = deadline.saturating_duration_since(Instant::now());
        let rounded = duration
          .as_millis()
          .saturating_add(u128::from(duration.subsec_nanos() % 1_000_000 != 0));
        libc::c_int::try_from(rounded).unwrap_or(libc::c_int::MAX)
      }
    };
    let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
    if result < 0 {
      let error = std::io::Error::last_os_error();
      if error.kind() != std::io::ErrorKind::Interrupted {
        return Err(error);
      }
      if events.is_none() {
        if deadline.is_some_and(|deadline| Instant::now() >= deadline) {
          return Ok([false; MAX_EXTRA]);
        }
        continue;
      }
    }
    if fds[0].revents != 0 {
      if let Some(events) = events {
        events.drain();
      }
    }
    let mut ready = [false; MAX_EXTRA];
    for (flag, slot) in ready.iter_mut().zip(&fds[1..]) {
      *flag = slot.revents != 0;
    }
    return Ok(ready);
  }
}

fn set_flags(fd: libc::c_int) -> Result<(), String> {
  let status = unsafe { libc::fcntl(fd, libc::F_GETFL) };
  let descriptor = unsafe { libc::fcntl(fd, libc::F_GETFD) };
  if status < 0
    || descriptor < 0
    || unsafe { libc::fcntl(fd, libc::F_SETFL, status | libc::O_NONBLOCK) } < 0
    || unsafe { libc::fcntl(fd, libc::F_SETFD, descriptor | libc::FD_CLOEXEC) } < 0
  {
    return Err(format!(
      "configure signal pipe: {}",
      std::io::Error::last_os_error()
    ));
  }
  Ok(())
}

fn install_handler(signal: libc::c_int) -> Result<(), String> {
  let mut action: libc::sigaction = unsafe { std::mem::zeroed() };
  action.sa_sigaction = on_signal as *const () as libc::sighandler_t;
  // SA_RESTART keeps blocking I/O in relay threads uninterrupted.
  action.sa_flags = libc::SA_RESTART | libc::SA_NOCLDSTOP;
  if unsafe { libc::sigemptyset(&mut action.sa_mask) } != 0
    || unsafe { libc::sigaction(signal, &action, std::ptr::null_mut()) } != 0
  {
    return Err(format!(
      "register signal handler: {}",
      std::io::Error::last_os_error()
    ));
  }
  Ok(())
}

/// Delivers a signal to the process group. Returns false when the group is gone.
pub fn signal_process_group(process_group_id: u32, signal: libc::c_int) -> bool {
  let Ok(pgid) = i32::try_from(process_group_id) else {
    return false;
  };
  unsafe { libc::kill(-pgid, signal) == 0 }
}

pub fn signal_pid(pid: u32, signal: libc::c_int) -> bool {
  let Ok(pid) = i32::try_from(pid) else {
    return false;
  };
  unsafe { libc::kill(pid, signal) == 0 }
}

/// The group is alive unless the kernel reports it no longer exists.
pub fn process_group_alive(process_group_id: u32) -> bool {
  let Ok(pgid) = i32::try_from(process_group_id) else {
    return false;
  };
  let result = unsafe { libc::kill(-pgid, 0) };
  if result == 0 {
    return true;
  }
  std::io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::io::{Read, Write};
  use std::os::fd::AsRawFd;
  use std::os::unix::net::UnixStream;

  #[test]
  fn poll_preserves_indices_negative_fds_and_directional_interests() {
    let (mut reader, mut writer) = UnixStream::pair().unwrap();
    writer.write_all(b"x").unwrap();
    let ready = poll_with(
      None,
      &[(-1, libc::POLLIN), (reader.as_raw_fd(), libc::POLLIN)],
      Some(Duration::ZERO),
    )
    .unwrap();
    assert_eq!(ready, [false, true]);
    let writable = poll_with(
      None,
      &[(writer.as_raw_fd(), libc::POLLOUT), (-1, libc::POLLIN)],
      Some(Duration::ZERO),
    )
    .unwrap();
    assert_eq!(writable, [true, false]);
    let mut byte = [0];
    reader.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'x']);
  }

  #[test]
  fn poll_reports_hangup_without_consuming_the_eof() {
    let (mut reader, writer) = UnixStream::pair().unwrap();
    drop(writer);
    assert_eq!(
      poll_with(
        None,
        &[(reader.as_raw_fd(), libc::POLLIN), (-1, libc::POLLIN)],
        Some(Duration::ZERO),
      )
      .unwrap(),
      [true, false],
    );
    assert_eq!(reader.read(&mut [0]).unwrap(), 0);
  }

  #[test]
  fn public_wait_preserves_indices_and_drains_only_its_signal_pipe() {
    let (mut wake, mut sender) = UnixStream::pair().unwrap();
    wake.set_nonblocking(true).unwrap();
    let events = Events {
      read_fd: wake.as_raw_fd(),
    };
    let (mut reader, mut writer) = UnixStream::pair().unwrap();
    sender.write_all(b"w").unwrap();
    writer.write_all(b"e").unwrap();
    assert_eq!(
      events.wait_with(&[-1, reader.as_raw_fd()], Some(Duration::ZERO)),
      [false, true],
    );
    assert_eq!(
      wake.read(&mut [0]).unwrap_err().kind(),
      std::io::ErrorKind::WouldBlock
    );
    let mut byte = [0];
    reader.read_exact(&mut byte).unwrap();
    assert_eq!(byte, [b'e']);
  }

  #[test]
  #[should_panic(expected = "too many descriptors to wait on")]
  fn public_wait_rejects_more_than_its_documented_capacity() {
    let (wake, _sender) = UnixStream::pair().unwrap();
    let events = Events {
      read_fd: wake.as_raw_fd(),
    };
    events.wait_with(&[-1; MAX_EXTRA + 1], Some(Duration::ZERO));
  }
}
