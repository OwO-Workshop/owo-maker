//! Isolated process-group subprocess runner with cleared environment, timeout kill, and bounded output.

use std::ffi::OsString;
use std::io::Read;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::process::{CommandExt, ExitStatusExt};
use std::path::{Component, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use crate::error::{CadFsError, CadFsResult};
use crate::staging::check_clean_path;

/// Default grace period between `SIGTERM` and `SIGKILL` when terminating a timed-out process group.
pub const DEFAULT_KILL_GRACE_PERIOD: Duration = Duration::from_millis(250);
/// Default maximum bytes captured per output stream (`1 MiB`).
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1024 * 1024;

/// Polling cadence while waiting for child exit, pipe EOF, or timeout enforcement.
const PROCESS_POLL_INTERVAL: Duration = Duration::from_millis(10);
/// Chunk size for incremental bounded pipe reads so stdout/stderr drains without large upfront allocations.
const PIPE_READ_CHUNK_BYTES: usize = 8 * 1024;

/// Configuration for running an isolated subprocess inside its own POSIX process group.
#[derive(Debug, Clone)]
pub struct ProcessSpec {
    /// Executable path or command name to spawn (never interpreted by a shell).
    pub program: PathBuf,
    /// Arguments passed directly to `exec`.
    pub args: Vec<OsString>,
    /// Optional working directory for the child process.
    pub working_dir: Option<PathBuf>,
    /// Explicit environment variable allowlist applied after `env_clear()`.
    pub env_allowlist: Vec<(OsString, OsString)>,
    /// Maximum wall-clock execution time before `SIGTERM` -> `SIGKILL` process-group termination.
    pub timeout: Duration,
    /// Grace period between `SIGTERM` and `SIGKILL` on timeout or output overflow.
    pub kill_grace_period: Duration,
    /// Maximum stdout bytes captured before aborting the child.
    pub max_stdout_bytes: usize,
    /// Maximum stderr bytes captured before aborting the child.
    pub max_stderr_bytes: usize,
}

impl ProcessSpec {
    /// Creates a new [`ProcessSpec`] with empty args/env and safe default output and grace caps.
    pub fn new(program: impl Into<PathBuf>, timeout: Duration) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            working_dir: None,
            env_allowlist: Vec::new(),
            timeout,
            kill_grace_period: DEFAULT_KILL_GRACE_PERIOD,
            max_stdout_bytes: DEFAULT_MAX_OUTPUT_BYTES,
            max_stderr_bytes: DEFAULT_MAX_OUTPUT_BYTES,
        }
    }
}

/// Captured exit status and bounded output returned by [`run_isolated_process`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProcessOutput {
    /// Exit code returned by the child, or `None` if terminated by signal.
    pub exit_code: Option<i32>,
    /// Terminating POSIX signal number if the child did not exit normally.
    pub signal: Option<i32>,
    /// Bounded standard output bytes.
    pub stdout: Vec<u8>,
    /// Bounded standard error bytes.
    pub stderr: Vec<u8>,
    /// Measured wall-clock execution time.
    pub duration: Duration,
}

impl ProcessOutput {
    /// Returns `true` when the child exited with status code `0` and no terminating signal.
    pub fn success(&self) -> bool {
        self.exit_code == Some(0) && self.signal.is_none()
    }
}

/// RAII guard owning a spawned child process and its dedicated process group so any early error
/// terminates `-pgid` and reaps the child without leaking zombies or orphan grandchildren.
struct ChildProcessGuard {
    /// Spawned child process handle.
    child: Child,
    /// Dedicated POSIX process group ID (`pgid == child.id()`).
    pgid: libc::pid_t,
    /// Grace window between `SIGTERM` and `SIGKILL` during teardown.
    kill_grace_period: Duration,
    /// Whether `child` has already been reaped via `try_wait` or `wait`.
    reaped: bool,
}

impl ChildProcessGuard {
    /// Polls `child.try_wait()` if not yet reaped and records the reaped flag on exit.
    fn try_wait(&mut self) -> CadFsResult<Option<ExitStatus>> {
        if self.reaped {
            return Ok(None);
        }
        let status = self.child.try_wait().map_err(|source| CadFsError::Io {
            context: "poll isolated subprocess status",
            source,
        })?;
        if status.is_some() {
            self.reaped = true;
        }
        Ok(status)
    }

    /// Terminates the entire POSIX process group `-pgid` with `SIGTERM`, waits up to
    /// `kill_grace_period`, and escalates to `SIGKILL` if the child or any grandchild survives.
    fn terminate_group(&mut self) -> CadFsResult<()> {
        send_signal_to_group(self.pgid, libc::SIGTERM);

        let grace_start = Instant::now();
        while grace_start.elapsed() < self.kill_grace_period {
            if !self.reaped
                && self
                    .child
                    .try_wait()
                    .map_err(|source| CadFsError::Io {
                        context: "wait for subprocess after SIGTERM",
                        source,
                    })?
                    .is_some()
            {
                self.reaped = true;
            }
            if self.reaped && !process_group_alive(self.pgid) {
                return Ok(());
            }
            let remaining = self.kill_grace_period.saturating_sub(grace_start.elapsed());
            thread::sleep(remaining.min(PROCESS_POLL_INTERVAL));
        }

        if self.reaped && !process_group_alive(self.pgid) {
            return Ok(());
        }

        send_signal_to_group(self.pgid, libc::SIGKILL);
        if !self.reaped {
            let _ = self.child.wait().map_err(|source| CadFsError::Io {
                context: "reap subprocess after SIGKILL",
                source,
            })?;
            self.reaped = true;
        }
        Ok(())
    }
}

impl Drop for ChildProcessGuard {
    fn drop(&mut self) {
        if !self.reaped || process_group_alive(self.pgid) {
            let _ = self.terminate_group();
        }
    }
}

/// RAII flag setter that marks a pipe reader finished even on early error return.
struct DoneFlagGuard(Arc<AtomicBool>);

impl Drop for DoneFlagGuard {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Release);
    }
}

/// Runs `spec` inside a dedicated POSIX process group (`setpgid(0, 0)`) with `env_clear()`,
/// explicit environment allowlist, capped `stdout`/`stderr`, and `SIGTERM` -> `SIGKILL`
/// termination of the entire process group on timeout, output overflow, or stray grandchildren.
pub fn run_isolated_process(spec: &ProcessSpec) -> CadFsResult<ProcessOutput> {
    validate_process_spec(spec)?;

    let mut command = Command::new(&spec.program);
    command
        .args(&spec.args)
        .env_clear()
        .envs(spec.env_allowlist.iter().map(|(k, v)| (k, v)))
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());

    if let Some(working_dir) = &spec.working_dir {
        command.current_dir(working_dir);
    }

    // SAFETY: `pre_exec` runs between `fork` and `exec`, where only async-signal-safe calls are
    // permitted. `libc::setpgid(0, 0)` and reading `errno` via `last_os_error()` are async-signal-safe.
    unsafe {
        command.pre_exec(|| {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }

    let started = Instant::now();
    let child = command.spawn().map_err(|source| CadFsError::Io {
        context: "spawn isolated subprocess",
        source,
    })?;

    let pgid = match i32::try_from(child.id()) {
        Ok(pid) => pid,
        Err(_) => {
            let mut failed_child = child;
            let _ = failed_child.kill();
            let _ = failed_child.wait();
            return Err(CadFsError::InvalidCommand {
                reason: "spawned child pid exceeds i32 range".to_owned(),
            });
        }
    };

    let mut guard = ChildProcessGuard {
        child,
        pgid,
        kill_grace_period: spec.kill_grace_period,
        reaped: false,
    };

    let stdout_pipe = guard
        .child
        .stdout
        .take()
        .ok_or_else(|| CadFsError::InvalidCommand {
            reason: "child stdout pipe missing".to_owned(),
        })?;
    let stderr_pipe = guard
        .child
        .stderr
        .take()
        .ok_or_else(|| CadFsError::InvalidCommand {
            reason: "child stderr pipe missing".to_owned(),
        })?;

    let overflow_flag = Arc::new(AtomicBool::new(false));
    let stdout_done = Arc::new(AtomicBool::new(false));
    let stderr_done = Arc::new(AtomicBool::new(false));

    let stdout_thread = spawn_bounded_reader(
        stdout_pipe,
        "stdout",
        spec.max_stdout_bytes,
        Arc::clone(&overflow_flag),
        Arc::clone(&stdout_done),
    )?;
    let stderr_thread = match spawn_bounded_reader(
        stderr_pipe,
        "stderr",
        spec.max_stderr_bytes,
        Arc::clone(&overflow_flag),
        Arc::clone(&stderr_done),
    ) {
        Ok(handle) => handle,
        Err(err) => {
            let _ = guard.terminate_group();
            let _ = join_reader(stdout_thread, "join stdout reader thread");
            return Err(err);
        }
    };

    let wait_outcome = match wait_for_child(
        &mut guard,
        started,
        spec.timeout,
        &overflow_flag,
        &stdout_done,
        &stderr_done,
    ) {
        Ok(outcome) => outcome,
        Err(err) => {
            let _ = guard.terminate_group();
            let _ = join_reader(stdout_thread, "join stdout reader thread");
            let _ = join_reader(stderr_thread, "join stderr reader thread");
            return Err(err);
        }
    };

    let stdout_res = join_reader(stdout_thread, "join stdout reader thread");
    let stderr_res = join_reader(stderr_thread, "join stderr reader thread");

    match wait_outcome {
        WaitOutcome::Exited(status) => {
            // Reap any detached orphan grandchildren that closed stdio before returning.
            if process_group_alive(guard.pgid) {
                guard.terminate_group()?;
            }
            let stdout = stdout_res?;
            let stderr = stderr_res?;
            Ok(ProcessOutput {
                exit_code: status.code(),
                signal: status.signal(),
                stdout,
                stderr,
                duration: started.elapsed(),
            })
        }
        WaitOutcome::OutputOverflow => {
            if let Err(err @ CadFsError::OutputExceededLimit { .. }) = stdout_res {
                return Err(err);
            }
            if let Err(err @ CadFsError::OutputExceededLimit { .. }) = stderr_res {
                return Err(err);
            }
            let _ = stdout_res?;
            let _ = stderr_res?;
            Err(CadFsError::OutputExceededLimit {
                stream: "stdout",
                max_bytes: spec.max_stdout_bytes,
            })
        }
        WaitOutcome::TimedOut => {
            // saturating_from - clamping u128 ms into u64 only triggers above 584 million years.
            let timeout_ms = u64::try_from(spec.timeout.as_millis()).unwrap_or(u64::MAX);
            Err(CadFsError::ProcessTimedOut {
                program: spec.program.clone(),
                timeout_ms,
            })
        }
    }
}

/// Result of polling a running child process and its pipe readers against timeout and output caps.
enum WaitOutcome {
    /// Child exited and both stdout/stderr pipes drained cleanly before timeout or overflow.
    Exited(ExitStatus),
    /// A pipe reader tripped its byte limit and the process group was terminated.
    OutputOverflow,
    /// Wall-clock timeout elapsed and the process group was terminated.
    TimedOut,
}

/// Validates all fields of [`ProcessSpec`] before spawning any child process (`PROG-064`).
fn validate_process_spec(spec: &ProcessSpec) -> CadFsResult<()> {
    check_clean_path(&spec.program, "program path")
        .map_err(|reason| CadFsError::InvalidCommand { reason })?;
    if spec.timeout.is_zero() {
        return Err(CadFsError::InvalidCommand {
            reason: "subprocess timeout must be greater than zero".to_owned(),
        });
    }
    if let Some(working_dir) = &spec.working_dir {
        check_clean_path(working_dir, "working directory")
            .map_err(|reason| CadFsError::InvalidCommand { reason })?;
        if working_dir
            .components()
            .any(|component| matches!(component, Component::ParentDir))
        {
            return Err(CadFsError::InvalidCommand {
                reason: "working directory must not contain `..` traversal components".to_owned(),
            });
        }
    }
    for arg in &spec.args {
        if arg.as_bytes().contains(&0) {
            return Err(CadFsError::InvalidCommand {
                reason: "subprocess argument must not contain NUL bytes".to_owned(),
            });
        }
    }
    for (key, value) in &spec.env_allowlist {
        let key_bytes = key.as_bytes();
        if key_bytes.is_empty()
            || key_bytes.contains(&b'=')
            || key_bytes.iter().any(|&b| b.is_ascii_control())
            || key
                .to_str()
                .is_some_and(|s| s.chars().any(char::is_control))
        {
            return Err(CadFsError::InvalidCommand {
                reason: "environment allowlist key must be non-empty and free of `=` or control characters"
                    .to_owned(),
            });
        }
        if value.as_bytes().contains(&0) {
            return Err(CadFsError::InvalidCommand {
                reason: "environment allowlist value must not contain NUL bytes".to_owned(),
            });
        }
    }
    Ok(())
}

/// Spawns a background thread draining `reader` up to `max_bytes`, setting `overflow_flag`
/// immediately if the child emits more than `max_bytes` and `done_flag` once reading finishes.
fn spawn_bounded_reader<R>(
    mut reader: R,
    stream: &'static str,
    max_bytes: usize,
    overflow_flag: Arc<AtomicBool>,
    done_flag: Arc<AtomicBool>,
) -> CadFsResult<JoinHandle<CadFsResult<Vec<u8>>>>
where
    R: Read + Send + 'static,
{
    thread::Builder::new()
        .name(format!("owo-cad-{stream}"))
        .spawn(move || {
            let _done_guard = DoneFlagGuard(done_flag);
            let mut collected = Vec::new();
            let mut chunk = [0_u8; PIPE_READ_CHUNK_BYTES];
            loop {
                match reader.read(&mut chunk) {
                    Ok(0) => return Ok(collected),
                    Ok(n) => {
                        if collected
                            .len()
                            .checked_add(n)
                            .is_none_or(|next_len| next_len > max_bytes)
                        {
                            overflow_flag.store(true, Ordering::Release);
                            return Err(CadFsError::OutputExceededLimit { stream, max_bytes });
                        }
                        collected.extend_from_slice(&chunk[..n]);
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::Interrupted => continue,
                    Err(source) => {
                        return Err(CadFsError::Io {
                            context: "read subprocess output pipe",
                            source,
                        });
                    }
                }
            }
        })
        .map_err(|source| CadFsError::Io {
            context: "spawn subprocess output reader thread",
            source,
        })
}

/// Joins a bounded pipe reader thread and converts panics into typed [`CadFsError::Io`].
fn join_reader(
    handle: JoinHandle<CadFsResult<Vec<u8>>>,
    context: &'static str,
) -> CadFsResult<Vec<u8>> {
    match handle.join() {
        Ok(result) => result,
        Err(_) => Err(CadFsError::Io {
            context,
            source: std::io::Error::other("pipe reader thread panicked"),
        }),
    }
}

/// Polls `guard` until both the direct child has exited AND both stdout/stderr pipes have reached
/// EOF, enforcing `overflow_flag` and `timeout` across the entire process group even when the
/// direct child exits early while a grandchild holds pipes open.
fn wait_for_child(
    guard: &mut ChildProcessGuard,
    started: Instant,
    timeout: Duration,
    overflow_flag: &AtomicBool,
    stdout_done: &AtomicBool,
    stderr_done: &AtomicBool,
) -> CadFsResult<WaitOutcome> {
    let mut exit_status: Option<ExitStatus> = None;

    loop {
        if exit_status.is_none()
            && let Some(status) = guard.try_wait()?
        {
            exit_status = Some(status);
        }

        if overflow_flag.load(Ordering::Acquire) {
            guard.terminate_group()?;
            return Ok(WaitOutcome::OutputOverflow);
        }

        if let Some(status) = exit_status
            && stdout_done.load(Ordering::Acquire)
            && stderr_done.load(Ordering::Acquire)
        {
            return Ok(WaitOutcome::Exited(status));
        }

        let elapsed = started.elapsed();
        if elapsed >= timeout {
            guard.terminate_group()?;
            return Ok(WaitOutcome::TimedOut);
        }

        let remaining = timeout.saturating_sub(elapsed);
        thread::sleep(remaining.min(PROCESS_POLL_INTERVAL));
    }
}

/// Sends `signal` to process group `-pgid`.
fn send_signal_to_group(pgid: libc::pid_t, signal: libc::c_int) {
    if pgid <= 0 {
        return;
    }
    // SAFETY: `pgid > 0` targets exclusively the dedicated process group created via `setpgid(0, 0)`.
    let _ = unsafe { libc::kill(-pgid, signal) };
}

/// Returns `true` if at least one process in process group `pgid` still exists.
fn process_group_alive(pgid: libc::pid_t) -> bool {
    if pgid <= 0 {
        return false;
    }
    // SAFETY: `kill(-pgid, 0)` checks group existence without delivering a signal.
    let rc = unsafe { libc::kill(-pgid, 0) };
    if rc == 0 {
        return true;
    }
    std::io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
}
