//! Thin async command runner used by every dvpn-net helper.
//!
//! Rules:
//! * argv ARRAYS only — a shell string is never constructed, so there is no
//!   quoting and no injection surface.
//! * stdout + stderr are captured (combined into one string) and the joined
//!   argv is logged at DEBUG level before every spawn.
//! * A non-zero exit becomes [`dvpn_shared::DvpnError`] with kind
//!   [`dvpn_shared::ErrorKind::NetworkUnavailable`], carrying `argv[0]` and
//!   the tail of the combined output.
//! * Every command is bounded by [`CMD_TIMEOUT_SECS`] so a wedged helper
//!   binary can never hang the engine; the child is killed when the future
//!   is dropped (`kill_on_drop`).

use std::process::Stdio;
use std::time::Duration;

use dvpn_shared::{DvpnError, ErrorKind, Result};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::process::Command;

/// Error-source tag attached to every error produced here.
const ERROR_SOURCE: &str = "dvpn-net";
/// Hard wall-clock cap for a single helper command.
const CMD_TIMEOUT_SECS: u64 = 30;
/// How many characters of combined output to keep in error messages.
const OUTPUT_TAIL_CHARS: usize = 400;

/// Substrings (matched case-insensitively) that mark a failed command as
/// "target already absent" instead of a real failure: "No such file or
/// directory" (nft), "No such process" (ip route del), "File exists"
/// (ip route add — re-apply), etc.
const NOT_FOUND_MARKERS: [&str; 6] = [
    "no such file",
    "no such process",
    "cannot find device",
    "does not exist",
    "not found",
    "file exists",
];

/// How a command run failed before producing an exit status.
#[derive(Debug)]
enum ExecError {
    /// The binary could not be spawned at all.
    Spawn(std::io::Error),
    /// The command exceeded [`CMD_TIMEOUT_SECS`].
    Timeout,
    /// `wait()` or a pipe read failed.
    Io(std::io::Error),
}

/// Outcome of one helper command run.
#[derive(Debug, Clone)]
struct CmdOutcome {
    exit_code: Option<i32>,
    success: bool,
    /// Combined stdout + stderr (trimmed).
    output: String,
}

/// Run `argv` and return its combined stdout+stderr on success (exit 0).
///
/// Non-zero exits and spawn failures become
/// [`ErrorKind::NetworkUnavailable`] (marked retryable) with `argv[0]` and
/// the tail of the output. Never uses a shell.
pub async fn run_cmd(argv: &[&str]) -> Result<String> {
    guard_argv(argv)?;
    let out = spawn_capture(argv, None)
        .await
        .map_err(|e| to_dvpn_error(argv, e))?;
    finish_strict(argv, out)
}

/// Like [`run_cmd`] but pipes `stdin` into the command (used for `nft -f -`).
/// EOF is delivered after the payload has been written.
pub async fn run_cmd_stdin(argv: &[&str], stdin: &str) -> Result<String> {
    guard_argv(argv)?;
    let out = spawn_capture(argv, Some(stdin))
        .await
        .map_err(|e| to_dvpn_error(argv, e))?;
    finish_strict(argv, out)
}

/// Run `argv` for a delete/revert-style IDEMPOTENT operation and report
/// whether it actually changed anything.
///
/// Returns `Ok(true)` when the command ran (exit 0) and `Ok(false)` when
/// the target was already absent — either because one of the "not found"
/// markers appears in the output ("No such file", "No such process",
/// "File exists", …) or because the binary itself is missing (with the tool
/// gone, the target it would delete cannot exist either; this keeps
/// rollback paths from failing on tool-less hosts). Any other failure is
/// an error.
pub async fn run_cmd_ignore_missing(argv: &[&str]) -> Result<bool> {
    guard_argv(argv)?;
    match spawn_capture(argv, None).await {
        Ok(out) if out.success => Ok(true),
        Ok(out) => {
            if is_not_found(&out.output) {
                tracing::debug!(command = argv.join(" "), "target already absent");
                Ok(false)
            } else {
                Err(command_error(argv, &out))
            }
        }
        Err(ExecError::Spawn(io)) if io.kind() == std::io::ErrorKind::NotFound => {
            tracing::debug!(
                command = argv.join(" "),
                "binary missing; treating target as absent"
            );
            Ok(false)
        }
        Err(e) => Err(to_dvpn_error(argv, e)),
    }
}

// ---------------------------------------------------------------------
// internals

fn guard_argv(argv: &[&str]) -> Result<()> {
    if argv.is_empty() {
        return Err(DvpnError::new(
            ErrorKind::InvalidConfig,
            "run_cmd: empty argv (binary name required)",
        )
        .with_source(ERROR_SOURCE));
    }
    Ok(())
}

fn finish_strict(argv: &[&str], out: CmdOutcome) -> Result<String> {
    if out.success {
        Ok(out.output)
    } else {
        Err(command_error(argv, &out))
    }
}

fn command_error(argv: &[&str], out: &CmdOutcome) -> DvpnError {
    let first = argv.first().copied().unwrap_or("");
    DvpnError::new(
        ErrorKind::NetworkUnavailable,
        format!(
            "'{}' failed (exit {:?}): {}",
            first,
            out.exit_code,
            tail(&out.output)
        ),
    )
    .with_source(ERROR_SOURCE)
    .retryable(true)
}

fn to_dvpn_error(argv: &[&str], e: ExecError) -> DvpnError {
    let first = argv.first().copied().unwrap_or("");
    let msg = match e {
        ExecError::Spawn(io) => format!("'{first}' could not be spawned: {io}"),
        ExecError::Timeout => format!("'{first}' timed out after {CMD_TIMEOUT_SECS}s"),
        ExecError::Io(io) => format!("'{first}' io failure: {io}"),
    };
    DvpnError::new(ErrorKind::NetworkUnavailable, msg)
        .with_source(ERROR_SOURCE)
        .retryable(true)
}

/// Spawn `argv`, write optional stdin, read stdout+stderr concurrently,
/// then wait — all under the [`CMD_TIMEOUT_SECS`] cap.
async fn spawn_capture(
    argv: &[&str],
    stdin_data: Option<&str>,
) -> std::result::Result<CmdOutcome, ExecError> {
    tracing::debug!(
        command = argv.join(" "),
        with_stdin = stdin_data.is_some(),
        "exec"
    );

    let mut command = Command::new(argv[0]);
    command
        .args(&argv[1..])
        .kill_on_drop(true)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .stdin(if stdin_data.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        });
    let mut child = command.spawn().map_err(ExecError::Spawn)?;

    let stdin_pipe = child.stdin.take();
    let stdout_pipe = child.stdout.take();
    let stderr_pipe = child.stderr.take();

    let write_stdin = async {
        if let (Some(data), Some(mut pipe)) = (stdin_data, stdin_pipe) {
            if let Err(e) = pipe.write_all(data.as_bytes()).await {
                tracing::debug!(error = %e, "stdin write failed (child exited early?)");
            }
        }
        // `pipe` is dropped here, so the child sees EOF.
    };
    let read_stdout = read_all(stdout_pipe);
    let read_stderr = read_all(stderr_pipe);

    let joined = tokio::time::timeout(Duration::from_secs(CMD_TIMEOUT_SECS), async {
        let ((), out, err) = tokio::join!(write_stdin, read_stdout, read_stderr);
        let out = out?;
        let err = err?;
        let status = child.wait().await.map_err(ExecError::Io)?;
        Ok::<_, ExecError>((out, err, status))
    })
    .await;

    match joined {
        Err(_) => Err(ExecError::Timeout),
        Ok(Err(e)) => Err(e),
        Ok(Ok((out, err, status))) => Ok(CmdOutcome {
            exit_code: status.code(),
            success: status.success(),
            output: combine(out, err),
        }),
    }
}

async fn read_all<R: AsyncRead + Unpin>(
    pipe: Option<R>,
) -> std::result::Result<Vec<u8>, ExecError> {
    match pipe {
        Some(mut reader) => {
            let mut buf = Vec::new();
            reader.read_to_end(&mut buf).await.map_err(ExecError::Io)?;
            Ok(buf)
        }
        None => Ok(Vec::new()),
    }
}

/// Concatenate stdout and stderr into one trimmed string.
fn combine(out: Vec<u8>, err: Vec<u8>) -> String {
    let out = String::from_utf8_lossy(&out).trim().to_string();
    let err = String::from_utf8_lossy(&err).trim().to_string();
    if out.is_empty() {
        err
    } else if err.is_empty() {
        out
    } else {
        format!("{out}\n{err}")
    }
}

/// Keep at most [`OUTPUT_TAIL_CHARS`] characters, whitespace-collapsed.
fn tail(output: &str) -> String {
    let collapsed: String = output
        .chars()
        .map(|c| if c.is_whitespace() { ' ' } else { c })
        .collect();
    let collapsed = collapsed.trim();
    let chars: Vec<char> = collapsed.chars().collect();
    if chars.len() <= OUTPUT_TAIL_CHARS {
        collapsed.to_string()
    } else {
        chars[chars.len() - OUTPUT_TAIL_CHARS..].iter().collect()
    }
}

/// True when the combined output of a failed command mentions a
/// "not found / already absent" condition.
fn is_not_found(output: &str) -> bool {
    let lower = output.to_ascii_lowercase();
    NOT_FOUND_MARKERS.iter().any(|m| lower.contains(m))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn not_found_marker_detection() {
        assert!(is_not_found(
            "Error: No such file or directory\nskipped 0 lines"
        ));
        assert!(is_not_found("RTNETLINK answers: No such process"));
        assert!(is_not_found("RTNETLINK answers: File exists"));
        assert!(is_not_found("Device \"dvpn-c0\" does not exist."));
        assert!(!is_not_found("RTNETLINK answers: Invalid argument"));
        assert!(!is_not_found(""));
    }

    #[test]
    fn tail_collapses_and_truncates() {
        let long = "a\nb\nc\n".repeat(200);
        let t = tail(&long);
        assert!(t.chars().count() <= OUTPUT_TAIL_CHARS);
        assert!(!t.contains('\n'));
        let short = tail("  hello \n world ");
        assert_eq!(short, "hello   world");
    }

    #[test]
    fn combine_merges_streams() {
        assert_eq!(combine(b"out".to_vec(), b"err".to_vec()), "out\nerr");
        assert_eq!(combine(b"only".to_vec(), Vec::new()), "only");
        assert_eq!(combine(Vec::new(), b"err".to_vec()), "err");
        assert_eq!(combine(Vec::new(), Vec::new()), "");
    }

    #[tokio::test]
    async fn empty_argv_is_invalid_config() {
        let err = run_cmd(&[]).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        let err = run_cmd_stdin(&[], "x").await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
        let err = run_cmd_ignore_missing(&[]).await.unwrap_err();
        assert_eq!(err.kind, ErrorKind::InvalidConfig);
    }

    #[tokio::test]
    async fn missing_binary_is_network_unavailable() {
        // A binary that certainly does not exist on PATH.
        let err = run_cmd(&["dvpn-definitely-not-a-binary-xyz", "--version"])
            .await
            .unwrap_err();
        assert_eq!(err.kind, ErrorKind::NetworkUnavailable);
        assert!(err.retryable);
        // …but for idempotent delete-style ops it means "already absent".
        let ran = run_cmd_ignore_missing(&["dvpn-definitely-not-a-binary-xyz", "delete"])
            .await
            .unwrap();
        assert!(!ran);
    }
}
