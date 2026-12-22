use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

pub(crate) fn euid() -> u32 {
  // SAFETY: geteuid has no preconditions.
  unsafe { libc::geteuid() }
}

pub(crate) fn process_group() -> Option<u32> {
  u32::try_from(process_group_id()).ok()
}

pub(crate) fn process_group_id() -> i32 {
  // SAFETY: getpgrp has no preconditions.
  unsafe { libc::getpgrp() }
}

pub(crate) fn try_lock_exclusive(file: &std::fs::File) -> io::Result<bool> {
  // SAFETY: an open descriptor; flock only borrows it.
  let result = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
  if result == 0 {
    return Ok(true);
  }
  let error = io::Error::last_os_error();
  if error.kind() == io::ErrorKind::WouldBlock {
    Ok(false)
  } else {
    Err(error)
  }
}

pub(crate) fn set_cloexec(fd: RawFd) -> io::Result<()> {
  // SAFETY: fcntl borrows the descriptor.
  let result = unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) };
  if result < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

pub(crate) fn clear_cloexec(fd: RawFd) -> io::Result<()> {
  if fd < 0 {
    return Ok(());
  }
  // SAFETY: fcntl borrows the descriptor.
  let result = unsafe { libc::fcntl(fd, libc::F_SETFD, 0) };
  if result < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

pub(crate) fn set_nonblocking(fd: RawFd) -> io::Result<()> {
  // SAFETY: fcntl borrows the descriptor.
  let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
  if flags < 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: fcntl borrows the descriptor.
  let result = unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) };
  if result < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

pub(crate) unsafe fn adopt_inherited(fd: RawFd) -> io::Result<OwnedFd> {
  set_cloexec(fd)?;
  // SAFETY: the caller guarantees `fd` is an open descriptor it owns.
  Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

pub(crate) fn installed_handler(signal: libc::c_int) -> io::Result<bool> {
  // SAFETY: zeroed sigaction is valid memory for the out parameter.
  let mut disposition: libc::sigaction = unsafe { std::mem::zeroed() };
  // SAFETY: a null action only queries the installed disposition.
  if unsafe { libc::sigaction(signal, std::ptr::null(), &mut disposition) } != 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(!matches!(
    disposition.sa_sigaction,
    libc::SIG_DFL | libc::SIG_IGN
  ))
}

pub(crate) fn detach_session() -> io::Result<()> {
  // SAFETY: only async-signal-safe syscalls; safe between fork and exec.
  unsafe {
    if libc::setsid() < 0 {
      return Err(io::Error::last_os_error());
    }
    let mut blocked: libc::sigset_t = std::mem::zeroed();
    libc::sigemptyset(&mut blocked);
    libc::sigaddset(&mut blocked, libc::SIGHUP);
    let failure = libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, std::ptr::null_mut());
    if failure != 0 {
      return Err(io::Error::from_raw_os_error(failure));
    }
  }
  Ok(())
}

pub(crate) fn hand_terminal(group: i32) {
  // SAFETY: only async-signal-safe syscalls; safe between fork and exec.
  unsafe {
    let mut block: libc::sigset_t = std::mem::zeroed();
    let mut previous: libc::sigset_t = std::mem::zeroed();
    libc::sigemptyset(&mut block);
    libc::sigaddset(&mut block, libc::SIGTTOU);
    libc::pthread_sigmask(libc::SIG_BLOCK, &block, &mut previous);
    let _ = libc::tcsetpgrp(libc::STDIN_FILENO, group);
    libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut());
  }
}

pub(crate) fn send_signal(target: i32, signal: libc::c_int) -> bool {
  // SAFETY: callers pass a validated positive pid or its negated group id.
  unsafe { libc::kill(target, signal) == 0 }
}

pub(crate) fn foreground_terminal() -> bool {
  use std::io::IsTerminal;
  // SAFETY: tcgetpgrp and getpgrp have no preconditions.
  std::io::stdin().is_terminal()
    && unsafe { libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp() }
}

pub(crate) fn set_process_group(pid: u32) -> io::Result<()> {
  // SAFETY: setpgid only changes the child's process group; failure is reported.
  if unsafe { libc::setpgid(pid as libc::pid_t, pid as libc::pid_t) } != 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

pub(crate) fn child_exited_unreaped(pid: u32) -> io::Result<bool> {
  // SAFETY: zeroed siginfo_t is valid memory for the out parameter.
  let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
  // SAFETY: P_PID names the child; WNOHANG|WNOWAIT observes without reaping.
  let result = unsafe {
    libc::waitid(
      libc::P_PID,
      pid as libc::id_t,
      &mut info,
      libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
    )
  };
  if result < 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(info.si_signo != 0)
}

pub(crate) fn wait_for_exit(pid: u32) -> io::Result<()> {
  loop {
    // SAFETY: zeroed siginfo_t is valid memory for the out parameter.
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    // SAFETY: WEXITED|WNOWAIT blocks for exit without reaping.
    let result = unsafe {
      libc::waitid(
        libc::P_PID,
        pid as libc::id_t,
        &mut info,
        libc::WEXITED | libc::WNOWAIT,
      )
    };
    if result == 0 {
      return Ok(());
    }
    let error = io::Error::last_os_error();
    if error.kind() != io::ErrorKind::Interrupted {
      return Err(error);
    }
  }
}

pub(crate) fn poll(fds: &mut [libc::pollfd], millis: libc::c_int) -> io::Result<libc::c_int> {
  // SAFETY: `fds` is a live slice of pollfd values.
  let result = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, millis) };
  if result < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(result)
  }
}

pub(crate) fn dup_to(fd: RawFd, target: RawFd) -> io::Result<()> {
  // SAFETY: dup2 only rewires the target descriptor number.
  if unsafe { libc::dup2(fd, target) } < 0 {
    Err(io::Error::last_os_error())
  } else {
    Ok(())
  }
}

pub(crate) fn close(fd: RawFd) {
  // SAFETY: closing a standard descriptor owned by this process.
  let _ = unsafe { libc::close(fd) };
}

#[cfg(target_os = "linux")]
pub(crate) fn unix_socket() -> io::Result<OwnedFd> {
  // SAFETY: socket returns a new descriptor or -1.
  let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
  if raw < 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: the new descriptor has no other owner.
  Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

#[cfg(target_os = "macos")]
pub(crate) fn unix_socket() -> io::Result<OwnedFd> {
  // SAFETY: socket returns a new descriptor or -1.
  let raw = unsafe { libc::socket(libc::AF_UNIX, libc::SOCK_STREAM, 0) };
  if raw < 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: the new descriptor has no other owner.
  let fd = unsafe { OwnedFd::from_raw_fd(raw) };
  set_cloexec(fd.as_raw_fd())?;
  let enabled: libc::c_int = 1;
  // SAFETY: setsockopt reads one c_int from the live `enabled`.
  let result = unsafe {
    libc::setsockopt(
      fd.as_raw_fd(),
      libc::SOL_SOCKET,
      libc::SO_NOSIGPIPE,
      (&enabled as *const libc::c_int).cast(),
      std::mem::size_of_val(&enabled) as libc::socklen_t,
    )
  };
  if result < 0 {
    return Err(io::Error::last_os_error());
  }
  Ok(fd)
}

pub(crate) fn connect_unix(fd: RawFd, path: &[u8]) -> io::Result<()> {
  // SAFETY: a zeroed sockaddr_un is a valid C struct layout.
  let mut address: libc::sockaddr_un = unsafe { std::mem::zeroed() };
  if path.len() >= address.sun_path.len() || path.contains(&0) {
    return Err(io::Error::new(
      io::ErrorKind::InvalidInput,
      "invalid Unix socket path",
    ));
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
  // SAFETY: `address` is a live sockaddr_un and `fd` is an open socket.
  let result = unsafe { libc::connect(fd, (&address as *const libc::sockaddr_un).cast(), length) };
  if result == 0 {
    Ok(())
  } else {
    Err(io::Error::last_os_error())
  }
}

#[cfg(target_os = "linux")]
pub(crate) fn netlink_socket(protocol: libc::c_int) -> io::Result<OwnedFd> {
  // SAFETY: socket returns a new descriptor or -1.
  let raw = unsafe {
    libc::socket(
      libc::AF_NETLINK,
      libc::SOCK_DGRAM | libc::SOCK_CLOEXEC,
      protocol,
    )
  };
  if raw < 0 {
    return Err(io::Error::last_os_error());
  }
  // SAFETY: the new descriptor has no other owner.
  Ok(unsafe { OwnedFd::from_raw_fd(raw) })
}

pub(crate) mod terminal {
  use std::io::IsTerminal;

  /// Raw-mode alternate screen; restored on drop, including during panics.
  pub(crate) struct Raw {
    original: libc::termios,
  }

  pub(crate) fn is_tty() -> bool {
    std::io::stdin().is_terminal() && std::io::stdout().is_terminal()
  }

  impl Raw {
    pub(crate) fn enter() -> Result<Self, String> {
      // SAFETY: zeroed termios is valid memory for tcgetattr.
      let mut original: libc::termios = unsafe { std::mem::zeroed() };
      // SAFETY: STDIN is open; tcgetattr fills `original`.
      if unsafe { libc::tcgetattr(libc::STDIN_FILENO, &mut original) } != 0 {
        return Err(format!(
          "read terminal mode: {}",
          std::io::Error::last_os_error()
        ));
      }
      let mut raw = original;
      // Keep ISIG: Ctrl-C arrives as SIGINT and ends the loop cleanly.
      raw.c_lflag &= !(libc::ICANON | libc::ECHO | libc::IEXTEN);
      raw.c_iflag &= !(libc::IXON | libc::ICRNL);
      raw.c_cc[libc::VMIN] = 1;
      raw.c_cc[libc::VTIME] = 0;
      // SAFETY: tcsetattr applies the prepared settings to STDIN.
      if unsafe { libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &raw) } != 0 {
        return Err(format!(
          "set terminal mode: {}",
          std::io::Error::last_os_error()
        ));
      }
      let terminal = Self { original };
      write_str("\x1b[?1049h\x1b[?25l")?;
      Ok(terminal)
    }
  }

  impl Drop for Raw {
    fn drop(&mut self) {
      let _ = write_str("\x1b[?25h\x1b[?1049l");
      // SAFETY: restores the captured settings on STDIN.
      unsafe {
        libc::tcsetattr(libc::STDIN_FILENO, libc::TCSANOW, &self.original);
      }
    }
  }

  fn write_str(text: &str) -> Result<(), String> {
    use std::io::Write;
    let mut stdout = std::io::stdout();
    stdout
      .write_all(text.as_bytes())
      .and_then(|()| stdout.flush())
      .map_err(|error| format!("write terminal: {error}"))
  }

  /// Columns and rows; 80x24 when the size cannot be read.
  pub(crate) fn size() -> (usize, usize) {
    // SAFETY: zeroed winsize is valid memory for TIOCGWINSZ.
    let mut size: libc::winsize = unsafe { std::mem::zeroed() };
    // SAFETY: TIOCGWINSZ writes the size into `size`.
    let ok = unsafe { libc::ioctl(libc::STDOUT_FILENO, libc::TIOCGWINSZ, &mut size) } == 0;
    if ok && size.ws_col > 0 && size.ws_row > 0 {
      (usize::from(size.ws_col), usize::from(size.ws_row))
    } else {
      (80, 24)
    }
  }
}
