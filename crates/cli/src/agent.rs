//! A polkit text agent for commands that need authorization.
//!
//! A desktop session without a polkit agent cannot show a password prompt.
//! For commands that change face or finger enrollments, this program starts
//! pkttyagent for its own process when stdin is a terminal. polkit then
//! asks for the password in the terminal.

use std::fs::File;
use std::io::{IsTerminal as _, Read as _};
use std::os::fd::{AsFd as _, AsRawFd as _};
use std::process::{Child, Command};
use std::time::{Duration, Instant};

use nix::errno::Errno;
use nix::fcntl::{FcntlArg, FdFlag, OFlag, fcntl};
use nix::poll::{PollFd, PollFlags, PollTimeout, poll};
use nix::unistd::pipe2;

use crate::diag;

/// Maximum time to wait for `pkttyagent` to register and close its notify fd.
const NOTIFY_TIMEOUT: Duration = Duration::from_secs(5);

/// The pkttyagent program. The Nix build sets the store path.
const PKTTYAGENT: &str = match option_env!("PAM_BIOMETRICS_PKTTYAGENT") {
    Some(path) => path,
    None => "pkttyagent",
};

/// A running pkttyagent. Dropping it stops the agent.
#[derive(Debug)]
pub struct TtyAgent {
    child: Child,
}

impl TtyAgent {
    /// Starts pkttyagent for this process if stdin is a terminal. Returns
    /// `None` without a terminal or if the agent does not start.
    pub fn start_for_terminal() -> Option<Self> {
        if !std::io::stdin().is_terminal() {
            return None;
        }
        match Self::start() {
            Ok(agent) => Some(agent),
            Err(error) => {
                eprintln!("pam-biometrics: cannot start {PKTTYAGENT}: {error}");
                None
            }
        }
    }

    fn start() -> std::io::Result<Self> {
        // pkttyagent closes the notify descriptor after it registers. Only
        // the write end goes to the child.
        let (read, write) = pipe2(OFlag::O_CLOEXEC)?;
        fcntl(&write, FcntlArg::F_SETFD(FdFlag::empty()))?;
        let child = Command::new(PKTTYAGENT)
            .arg("--process")
            .arg(std::process::id().to_string())
            .arg("--notify-fd")
            .arg(write.as_raw_fd().to_string())
            .arg("--fallback")
            .spawn()?;
        drop(write);
        // Wait for the registration. The read also ends if the agent exits.
        let read_file = File::from(read);
        let deadline = Instant::now() + NOTIFY_TIMEOUT;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                diag::log_error(&format!(
                    "DEADLOCK/TIMEOUT: {PKTTYAGENT} (pid {}) did not finish registering within {} s",
                    child.id(),
                    NOTIFY_TIMEOUT.as_secs()
                ));
                break;
            }
            let timeout = PollTimeout::try_from(remaining).unwrap_or(PollTimeout::MAX);
            let mut fds = [PollFd::new(read_file.as_fd(), PollFlags::POLLIN)];
            match poll(&mut fds, timeout) {
                Ok(0) => {
                    diag::log_error(&format!(
                        "DEADLOCK/TIMEOUT: {PKTTYAGENT} (pid {}) did not finish registering within {} s",
                        child.id(),
                        NOTIFY_TIMEOUT.as_secs()
                    ));
                    break;
                }
                Ok(_) => {
                    let mut byte = [0];
                    let _ = (&read_file).read(&mut byte);
                    break;
                }
                Err(Errno::EINTR) => {}
                Err(_) => break,
            }
        }
        Ok(Self { child })
    }
}

impl Drop for TtyAgent {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
