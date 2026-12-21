//! A separate Unix process owns each command group. Only the supervisor holds
//! the control socket's other end: even SIGKILL closes it and triggers cleanup.
use crate::signal::Events;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::net::UnixStream;
use std::os::unix::process::CommandExt;
use std::process::{Child, Command};
use std::time::{Duration, Instant};

pub(crate) const INTERNAL: &str = "--porthmeus-internal-guardian";
const GRACE: Duration = Duration::from_secs(3);

pub(crate) struct GuardedChild {
    pub(crate) process: Child,
    pub(crate) pid: u32,
    pub(crate) terminal: bool,
    control: UnixStream,
}

impl GuardedChild {
    pub(crate) fn command(
        command: &Command,
        lock: Option<RawFd>,
        signal: i32,
    ) -> Result<(Command, UnixStream), String> {
        let (control, inherited) = UnixStream::pair().map_err(|error| error.to_string())?;
        let fd = inherited.as_raw_fd();
        let mut builder = Command::new(std::env::current_exe().map_err(|error| error.to_string())?);
        builder
            .arg(INTERNAL)
            .arg(fd.to_string())
            .arg(lock.unwrap_or(-1).to_string())
            .arg(signal.to_string())
            .arg(command.get_program())
            .args(command.get_args());
        // The closure keeps the child's socket alive until Command is dropped.
        // Only descriptor flags are changed between fork and exec.
        unsafe {
            builder.pre_exec(move || {
                for descriptor in [inherited.as_raw_fd(), lock.unwrap_or(-1)] {
                    if descriptor >= 0 && libc::fcntl(descriptor, libc::F_SETFD, 0) < 0 {
                        return Err(std::io::Error::last_os_error());
                    }
                }
                Ok(())
            });
        }
        Ok((builder, control))
    }

    pub(crate) fn start(mut builder: Command, mut control: UnixStream) -> Result<Self, String> {
        control
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|error| error.to_string())?;
        let mut process = builder.spawn().map_err(|error| error.to_string())?;
        drop(builder);
        let mut handshake = [0u8; 5];
        if let Err(error) = control.read_exact(&mut handshake) {
            let _ = control.shutdown(std::net::Shutdown::Both);
            wait_guardian(&mut process);
            return Err(format!("start command guardian: {error}"));
        }
        Ok(Self {
            process,
            pid: u32::from_ne_bytes([handshake[0], handshake[1], handshake[2], handshake[3]]),
            terminal: handshake[4] != 0,
            control,
        })
    }

    pub(crate) fn stop(&mut self, signal: i32) {
        let _ = self.control.write_all(&[signal as u8]);
        wait_guardian(&mut self.process);
    }
}

fn wait_guardian(process: &mut Child) {
    let deadline = Instant::now() + GRACE + Duration::from_secs(2);
    while matches!(process.try_wait(), Ok(None)) && Instant::now() < deadline {
        std::thread::sleep(Duration::from_millis(20));
    }
    if matches!(process.try_wait(), Ok(None)) {
        let _ = process.kill();
    }
    let _ = process.wait();
}

pub(crate) fn run(args: &[String]) -> i32 {
    match supervise(args) {
        Ok(code) => code,
        Err(error) => {
            eprintln!("porthmeus: command guardian: {error}");
            1
        }
    }
}

fn supervise(args: &[String]) -> Result<i32, String> {
    let fd: RawFd = args
        .first()
        .ok_or("missing control socket")?
        .parse()
        .map_err(|_| "invalid control socket")?;
    let lock: RawFd = args
        .get(1)
        .ok_or("missing lock")?
        .parse()
        .map_err(|_| "invalid lock")?;
    let fallback: i32 = args
        .get(2)
        .ok_or("missing signal")?
        .parse()
        .map_err(|_| "invalid signal")?;
    if fd < 3 || unsafe { libc::fcntl(fd, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err("invalid control descriptor".to_string());
    }
    if lock >= 0 && unsafe { libc::fcntl(lock, libc::F_SETFD, libc::FD_CLOEXEC) } < 0 {
        return Err("invalid lock descriptor".to_string());
    }
    let mut control = unsafe { UnixStream::from_raw_fd(fd) };
    let events = Events::install(&[])?;
    let program = args.get(3).ok_or("missing command")?;
    let terminal = unsafe {
        libc::isatty(libc::STDIN_FILENO) == 1
            && libc::tcgetpgrp(libc::STDIN_FILENO) == libc::getpgrp()
    };
    let mut command = Command::new(program);
    command.args(&args[4..]);
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if terminal {
                crate::runner::hand_terminal(libc::getpgrp());
            }
            Ok(())
        });
    }
    let mut child = command.spawn().map_err(|error| error.to_string())?;
    let pid = child.id();
    unsafe {
        libc::setpgid(pid as libc::pid_t, pid as libc::pid_t);
    }
    if terminal {
        crate::runner::hand_terminal(pid as libc::pid_t);
    }
    let mut handshake = [0u8; 5];
    handshake[..4].copy_from_slice(&pid.to_ne_bytes());
    handshake[4] = u8::from(terminal);
    let connected = control.write_all(&handshake).is_ok();
    let mut signal = fallback;
    let mut exited = Ok(false);
    if connected {
        loop {
            match child_exited(pid) {
                Ok(true) => {
                    exited = Ok(true);
                    break;
                }
                Ok(false) => {}
                Err(error) => {
                    exited = Err(error);
                    break;
                }
            }
            if let Some(received) = events.take_signal() {
                signal = received;
                break;
            }
            let [readable, _] = events.wait_with(&[fd], None);
            if readable {
                let mut byte = [0u8];
                if matches!(control.read(&mut byte), Ok(1)) {
                    signal = i32::from(byte[0]);
                }
                break;
            }
        }
    }
    let status = terminate_group(&mut child, signal);
    let status = status.map_err(|error| error.to_string())?;
    let exited = exited.map_err(|error| error.to_string())?;
    Ok(if exited {
        status.code().unwrap_or(1)
    } else {
        0
    })
}

/// Observe without reaping: the leader reserves its PID/PGID until the final
/// group signal, so even rapid PID reuse cannot target an unrelated command.
fn child_exited(pid: u32) -> std::io::Result<bool> {
    let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
    if unsafe {
        libc::waitid(
            libc::P_PID,
            pid as libc::id_t,
            &mut info,
            libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
        )
    } < 0
    {
        return Err(std::io::Error::last_os_error());
    }
    Ok(info.si_signo != 0)
}

fn terminate_group(child: &mut Child, signal: i32) -> std::io::Result<std::process::ExitStatus> {
    let pid = child.id();
    crate::signal::signal_process_group(pid, signal);
    let deadline = Instant::now() + GRACE;
    while Instant::now() < deadline {
        if child_exited(pid).unwrap_or(false)
            && crate::discovery::owned_processes(pid)
                .iter()
                .all(|process| process.pid == pid)
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    crate::signal::signal_process_group(pid, libc::SIGKILL);
    child.wait()
}
