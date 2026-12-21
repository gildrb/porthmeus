//! Deadline-bounded nonblocking transport shared by LocalAPI, control IPC, and publisher pipes.

use crate::signal::{self, Events};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, BorrowedFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::time::{Duration, Instant};

const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Debug)]
pub(crate) enum Error {
  TimedOut,
  Interrupted(i32),
  Io(io::Error),
}

impl From<io::Error> for Error {
  fn from(error: io::Error) -> Self {
    Self::Io(error)
  }
}

impl std::fmt::Display for Error {
  fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
    match self {
      Self::TimedOut => formatter.write_str("Unix socket operation timed out"),
      Self::Interrupted(signal) => write!(
        formatter,
        "Unix socket operation interrupted by signal {signal}"
      ),
      Self::Io(error) => error.fmt(formatter),
    }
  }
}

#[derive(Clone, Copy, Default)]
pub(crate) enum Cancellation<'a> {
  #[default]
  None,
  Signals(&'a Events),
  Lifetime(BorrowedFd<'a>),
}

impl<'a> Cancellation<'a> {
  fn sources(self) -> (Option<&'a Events>, RawFd) {
    match self {
      Self::None => (None, -1),
      Self::Signals(events) => (Some(events), -1),
      Self::Lifetime(fd) => (None, fd.as_raw_fd()),
    }
  }
}

/// Every IO descriptor must already be nonblocking. Socket connect and pipe owners establish
/// this before the first read/write; polling cannot bound an initially blocking syscall.
pub(crate) struct Operation<'a> {
  deadline: Instant,
  cancellation: Cancellation<'a>,
}

impl<'a> Operation<'a> {
  /// A caller's remaining budget can shorten, but never extend, the one cap.
  pub(crate) fn new(deadline: Option<Instant>, cancellation: Cancellation<'a>) -> Self {
    let cap = Instant::now() + REQUEST_TIMEOUT;
    Self {
      deadline: deadline.map_or(cap, |deadline| deadline.min(cap)),
      cancellation,
    }
  }

  /// Pipe protocols have one caller-owned absolute budget, not a per-request socket cap.
  pub(crate) fn until(deadline: Instant, cancellation: Cancellation<'a>) -> Self {
    Self {
      deadline,
      cancellation,
    }
  }

  pub(crate) fn check(&self) -> Result<(), Error> {
    let (events, lifetime) = self.cancellation.sources();
    if let Some(signal) = events.and_then(Events::peek_signal) {
      return Err(Error::Interrupted(signal));
    }
    if lifetime >= 0 {
      let [completed, _] = signal::poll_with(
        None,
        &[(lifetime, libc::POLLIN), (-1, libc::POLLIN)],
        Some(Duration::ZERO),
      )?;
      if completed {
        return Err(
          io::Error::new(
            ErrorKind::ConnectionAborted,
            "supervisor control endpoint is closing",
          )
          .into(),
        );
      }
    }
    if Instant::now() >= self.deadline {
      return Err(Error::TimedOut);
    }
    Ok(())
  }

  pub(crate) fn wait(
    &self,
    fd: RawFd,
    interests: libc::c_short,
    until: Instant,
  ) -> Result<bool, Error> {
    self.check()?;
    let remaining = until
      .min(self.deadline)
      .saturating_duration_since(Instant::now());
    let (events, completion) = self.cancellation.sources();
    let [ready, _] = signal::poll_with(
      events,
      &[(fd, interests), (completion, libc::POLLIN)],
      Some(remaining),
    )?;
    self.check()?;
    Ok(ready)
  }

  /// Watches both child output pipes within the same operation budget.
  /// Lifetime cancellation reserves the second poll slot; it cannot be combined here.
  pub(crate) fn wait_pipes(
    &self,
    output: RawFd,
    diagnostics: RawFd,
    until: Instant,
  ) -> Result<[bool; 2], Error> {
    self.check()?;
    let (events, completion) = self.cancellation.sources();
    assert_eq!(completion, -1, "pipe pair cannot also watch a lifetime");
    let ready = signal::poll_with(
      events,
      &[(output, libc::POLLIN), (diagnostics, libc::POLLIN)],
      Some(
        until
          .min(self.deadline)
          .saturating_duration_since(Instant::now()),
      ),
    )?;
    self.check()?;
    Ok(ready)
  }

  pub(crate) fn pause(&self, duration: Duration) -> Result<(), Error> {
    let until = Instant::now() + duration;
    while Instant::now() < until {
      self.wait(-1, libc::POLLIN, until)?;
    }
    self.check()
  }

  fn retry<T>(
    &self,
    fd: RawFd,
    interests: libc::c_short,
    mut action: impl FnMut() -> io::Result<T>,
  ) -> Result<T, Error> {
    loop {
      self.check()?;
      match action() {
        Ok(value) => {
          self.check()?;
          return Ok(value);
        }
        Err(error) if error.kind() == ErrorKind::WouldBlock => {
          self.wait(fd, interests, self.deadline)?;
        }
        Err(error) if error.kind() == ErrorKind::Interrupted => {}
        Err(error) => return Err(error.into()),
      }
    }
  }

  pub(crate) fn connect(&self, path: &Path) -> Result<UnixStream, Error> {
    self.check()?;
    let path = path.as_os_str().as_bytes();
    let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
    if path.len() >= address.sun_path.len() || path.contains(&0) {
      return Err(io::Error::new(ErrorKind::InvalidInput, "invalid Unix socket path").into());
    }
    address.sun_family = libc::AF_UNIX as libc::sa_family_t;
    for (slot, &byte) in address.sun_path.iter_mut().zip(path) {
      *slot = byte as libc::c_char;
    }
    let length =
      (std::mem::offset_of!(libc::sockaddr_un, sun_path) + path.len() + 1) as libc::socklen_t;
    #[cfg(target_os = "macos")]
    {
      address.sun_len = length as u8;
    }
    let fd = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
    if fd < 0 {
      return Err(io::Error::last_os_error().into());
    }
    // Own the descriptor before any fallible operation.
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if unsafe { libc::fcntl(fd.as_raw_fd(), libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
      return Err(io::Error::last_os_error().into());
    }
    #[cfg(target_os = "macos")]
    {
      let enabled: libc::c_int = 1;
      if unsafe {
        libc::setsockopt(
          fd.as_raw_fd(),
          libc::SOL_SOCKET,
          libc::SO_NOSIGPIPE,
          (&enabled as *const libc::c_int).cast(),
          std::mem::size_of_val(&enabled) as libc::socklen_t,
        )
      } < 0
      {
        return Err(io::Error::last_os_error().into());
      }
    }
    let stream = UnixStream::from(fd);
    stream.set_nonblocking(true)?;
    loop {
      self.check()?;
      let result = unsafe {
        libc::connect(
          stream.as_raw_fd(),
          (&address as *const libc::sockaddr_un).cast(),
          length,
        )
      };
      if result == 0 {
        self.check()?;
        return Ok(stream);
      }
      let error = io::Error::last_os_error();
      match error.raw_os_error() {
        Some(libc::EINPROGRESS | libc::EALREADY) => {
          while !self.wait(stream.as_raw_fd(), libc::POLLOUT, self.deadline)? {}
          if let Some(error) = stream.take_error()? {
            return Err(error.into());
          }
          return Ok(stream);
        }
        Some(libc::EAGAIN) => {
          // A full Unix backlog is not a pending connect. Polling its
          // writability would spin; retry within the same deadline.
          self.pause(Duration::from_millis(25))?;
        }
        Some(libc::EINTR) => {}
        Some(libc::EISCONN) => return Ok(stream),
        _ => return Err(error.into()),
      }
    }
  }

  pub(crate) fn write_all(
    &self,
    stream: &mut (impl Write + AsRawFd),
    mut body: &[u8],
  ) -> Result<(), Error> {
    while !body.is_empty() {
      let written = self.retry(stream.as_raw_fd(), libc::POLLOUT, || stream.write(body))?;
      if written == 0 {
        return Err(io::Error::new(ErrorKind::WriteZero, "socket write returned zero").into());
      }
      body = &body[written..];
    }
    self.check()
  }

  pub(crate) fn read(
    &self,
    stream: &mut (impl Read + AsRawFd),
    buffer: &mut [u8],
  ) -> Result<usize, Error> {
    self.retry(stream.as_raw_fd(), libc::POLLIN, || stream.read(buffer))
  }

  pub(crate) fn read_to_end(
    &self,
    stream: &mut (impl Read + AsRawFd),
    limit: usize,
  ) -> Result<Vec<u8>, Error> {
    let mut raw = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
      let read = self.read(stream, &mut chunk)?;
      if read == 0 {
        return Ok(raw);
      }
      if raw.len() + read > limit {
        return Err(io::Error::new(ErrorKind::InvalidData, "response too large").into());
      }
      raw.extend_from_slice(&chunk[..read]);
    }
  }
}

#[cfg(test)]
mod tests {
  use super::*;
  use std::os::fd::AsFd;
  use std::sync::mpsc;

  #[test]
  fn owner_completion_cancels_an_incomplete_frame_without_waiting_for_the_io_cap() {
    let (completion, lifetime) = UnixStream::pair().unwrap();
    let (mut client, mut server) = UnixStream::pair().unwrap();
    server.set_nonblocking(true).unwrap();
    let (started, receiving) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let worker = std::thread::spawn(move || {
      let operation = Operation::new(None, Cancellation::Lifetime(lifetime.as_fd()));
      let mut first = [0];
      assert_eq!(operation.read(&mut server, &mut first).unwrap(), 1);
      started.send(()).unwrap();
      let response = operation.read_to_end(&mut server, 64);
      let _ = finished.send(response);
    });
    client.write_all(b"i").unwrap();
    receiving.recv_timeout(Duration::from_secs(1)).unwrap();
    drop(completion);
    let failure = result
      .recv_timeout(Duration::from_secs(1))
      .unwrap()
      .unwrap_err();
    assert!(matches!(failure, Error::Io(error) if error.kind() == ErrorKind::ConnectionAborted));
    worker.join().unwrap();
  }

  fn pipe() -> (std::fs::File, std::fs::File) {
    let mut fds = [-1; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    let reader = unsafe { std::fs::File::from_raw_fd(fds[0]) };
    let writer = unsafe { std::fs::File::from_raw_fd(fds[1]) };
    for fd in fds {
      assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) },
        0
      );
      let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
      assert!(flags >= 0);
      assert_eq!(
        unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) },
        0
      );
    }
    (reader, writer)
  }

  #[test]
  fn pipe_lease_eof_cancels_an_incomplete_read() {
    let (lifetime, completion) = pipe();
    let (mut input, _writer) = pipe();
    let (started, receiving) = mpsc::channel();
    let worker = std::thread::spawn(move || {
      let operation = Operation::new(None, Cancellation::Lifetime(lifetime.as_fd()));
      started.send(()).unwrap();
      operation.read(&mut input, &mut [0])
    });
    receiving.recv_timeout(Duration::from_secs(1)).unwrap();
    drop(completion);
    let result = worker.join().unwrap();
    assert!(matches!(result, Err(Error::Io(error))
      if error.kind() == ErrorKind::ConnectionAborted));
  }

  #[test]
  fn full_pipe_write_cannot_outlive_its_absolute_deadline() {
    let (_reader, mut writer) = pipe();
    let chunk = [0; 4096];
    while writer.write(&chunk).is_ok() {}
    let start = Instant::now();
    let operation = Operation::until(start + Duration::from_millis(40), Cancellation::None);
    assert!(matches!(
      operation.write_all(&mut writer, b"x"),
      Err(Error::TimedOut)
    ));
    assert!(start.elapsed() < Duration::from_secs(1));
  }
}
