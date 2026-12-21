//! Deadline-bounded Unix transport shared by LocalAPI and private control IPC.

use crate::signal::{self, Events};
use std::io::{self, ErrorKind, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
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
  Lifetime(&'a UnixStream),
}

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

  pub(crate) fn check(&self) -> Result<(), Error> {
    match self.cancellation {
      Cancellation::Signals(events) => {
        if let Some(signal) = events.peek_signal() {
          return Err(Error::Interrupted(signal));
        }
      }
      Cancellation::Lifetime(lifetime) => {
        let [completed, _] = signal::poll_with(
          None,
          &[(lifetime.as_raw_fd(), libc::POLLIN), (-1, libc::POLLIN)],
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
      Cancellation::None => {}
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
    let (events, completion) = match self.cancellation {
      Cancellation::None => (None, -1),
      Cancellation::Signals(events) => (Some(events), -1),
      Cancellation::Lifetime(lifetime) => (None, lifetime.as_raw_fd()),
    };
    let [ready, _] = signal::poll_with(
      events,
      &[(fd, interests), (completion, libc::POLLIN)],
      Some(remaining),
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

  pub(crate) fn write_all(&self, stream: &mut UnixStream, mut body: &[u8]) -> Result<(), Error> {
    while !body.is_empty() {
      let written = self.retry(stream.as_raw_fd(), libc::POLLOUT, || stream.write(body))?;
      if written == 0 {
        return Err(io::Error::new(ErrorKind::WriteZero, "socket write returned zero").into());
      }
      body = &body[written..];
    }
    self.check()
  }

  pub(crate) fn read(&self, stream: &mut UnixStream, buffer: &mut [u8]) -> Result<usize, Error> {
    self.retry(stream.as_raw_fd(), libc::POLLIN, || stream.read(buffer))
  }

  pub(crate) fn read_to_end(
    &self,
    stream: &mut UnixStream,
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
  use std::sync::mpsc;

  #[test]
  fn owner_completion_cancels_an_incomplete_frame_without_waiting_for_the_io_cap() {
    let (completion, lifetime) = UnixStream::pair().unwrap();
    let (mut client, mut server) = UnixStream::pair().unwrap();
    server.set_nonblocking(true).unwrap();
    let (started, receiving) = mpsc::channel();
    let (finished, result) = mpsc::channel();
    let worker = std::thread::spawn(move || {
      let operation = Operation::new(None, Cancellation::Lifetime(&lifetime));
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
}
