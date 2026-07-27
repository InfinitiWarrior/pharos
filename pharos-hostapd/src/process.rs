//! hostapd subprocess lifecycle: start, monitor, stop.

use std::fmt;
use std::io;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::Duration;

/// Build the `hostapd <config-file>` command. Split out from
/// [`HostapdProcess::start`] so the exact argv can be asserted in tests
/// without actually spawning a process.
pub fn hostapd_command(hostapd_bin: &str, config_path: &Path) -> Command {
    let mut cmd = Command::new(hostapd_bin);
    cmd.arg(config_path);
    cmd.stdout(Stdio::piped());
    cmd.stderr(Stdio::piped());
    cmd
}

/// A running (or exited) hostapd subprocess and the config file it was
/// started with.
pub struct HostapdProcess {
    child: Child,
    config_path: PathBuf,
    hostapd_bin: String,
}

#[derive(Debug)]
pub enum ProcessError {
    Spawn(io::Error),
    Wait(io::Error),
    Kill(io::Error),
    ConfigWrite(io::Error),
    ExitedWithFailure { status: std::process::ExitStatus },
}

impl fmt::Display for ProcessError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ProcessError::Spawn(e) => write!(f, "failed to spawn hostapd: {e}"),
            ProcessError::Wait(e) => write!(f, "failed to wait on hostapd: {e}"),
            ProcessError::Kill(e) => write!(f, "failed to stop hostapd: {e}"),
            ProcessError::ConfigWrite(e) => write!(f, "failed to write hostapd config: {e}"),
            ProcessError::ExitedWithFailure { status } => {
                write!(f, "hostapd exited with failure: {status}")
            }
        }
    }
}

impl std::error::Error for ProcessError {}

impl HostapdProcess {
    /// Start hostapd against an already-written config file at `config_path`.
    pub fn start(hostapd_bin: &str, config_path: impl Into<PathBuf>) -> Result<Self, ProcessError> {
        let config_path = config_path.into();
        let child = hostapd_command(hostapd_bin, &config_path)
            .spawn()
            .map_err(ProcessError::Spawn)?;
        Ok(HostapdProcess {
            child,
            config_path,
            hostapd_bin: hostapd_bin.to_string(),
        })
    }

    pub fn config_path(&self) -> &Path {
        &self.config_path
    }

    /// `Some(status)` if the process has already exited, `None` if still running.
    pub fn poll(&mut self) -> Result<Option<std::process::ExitStatus>, ProcessError> {
        self.child.try_wait().map_err(ProcessError::Wait)
    }

    /// Send SIGTERM (via `Child::kill`, which is `SIGKILL` on Unix through
    /// std -- acceptable here since campaigns favor deterministic teardown
    /// between SSID rotations over graceful hostapd shutdown) and wait for exit.
    pub fn stop(mut self) -> Result<(), ProcessError> {
        // Already exited on its own (e.g. crashed on a malformed SSID --
        // exactly the interesting case for this tool) -- nothing to kill.
        if self.poll()?.is_some() {
            return Ok(());
        }
        self.child.kill().map_err(ProcessError::Kill)?;
        self.child.wait().map_err(ProcessError::Wait)?;
        Ok(())
    }

    /// Block until hostapd exits or `timeout` elapses, polling every 100ms.
    pub fn wait_with_timeout(&mut self, timeout: Duration) -> Result<Option<std::process::ExitStatus>, ProcessError> {
        let start = std::time::Instant::now();
        loop {
            if let Some(status) = self.poll()? {
                return Ok(Some(status));
            }
            if start.elapsed() >= timeout {
                return Ok(None);
            }
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    pub fn hostapd_bin(&self) -> &str {
        &self.hostapd_bin
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsStr;

    #[test]
    fn hostapd_command_uses_given_binary_and_config_path() {
        let cmd = hostapd_command("/usr/sbin/hostapd", Path::new("/tmp/pharos.conf"));
        assert_eq!(cmd.get_program(), OsStr::new("/usr/sbin/hostapd"));
        let args: Vec<_> = cmd.get_args().collect();
        assert_eq!(args, vec![OsStr::new("/tmp/pharos.conf")]);
    }

    #[test]
    fn start_reports_spawn_failure_for_missing_binary() {
        let result = HostapdProcess::start(
            "pharos-definitely-not-a-real-binary",
            "/tmp/pharos-test.conf",
        );
        assert!(matches!(result, Err(ProcessError::Spawn(_))));
    }

    #[test]
    fn stop_reaps_a_process_that_already_ran_to_completion() {
        // `true` exits immediately; stop() should notice it's already dead
        // and return Ok without erroring on a redundant kill.
        let process = HostapdProcess::start("true", "/tmp/pharos-test.conf").unwrap();
        std::thread::sleep(Duration::from_millis(50));
        assert!(process.stop().is_ok());
    }
}
