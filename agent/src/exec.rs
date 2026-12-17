//! Running external programs for management jobs: no shell, bounded time, bounded output.

use std::{path::Path, process::Stdio, time::Duration};

/// Keep at most this much output (the tail is kept; errors are at the end).
pub const MAX_OUTPUT: usize = 900_000;

pub fn tail(mut s: String, max: usize) -> String {
    if s.len() > max {
        let mut cut = s.len() - max;
        while !s.is_char_boundary(cut) {
            cut += 1;
        }
        s = format!("[...earlier output cut...]\n{}", &s[cut..]);
    }
    s
}

pub fn which(prog: &str) -> bool {
    ["/usr/local/sbin", "/usr/local/bin", "/usr/sbin", "/usr/bin", "/sbin", "/bin"].iter().any(|d| Path::new(d).join(prog).is_file())
}

pub struct Out {
    pub success: bool,
    /// stdout (and stderr too when `merge` was set).
    pub text: String,
}

/// Run `prog args...` directly (never through a shell string). With `merge` stderr is
/// interleaved into the output; otherwise only stdout is returned and stderr is appended
/// when the program failed.
pub async fn run(prog: &str, args: &[&str], timeout: Duration, merge: bool) -> Result<Out, String> {
    let mut cmd;
    if merge {
        // `exec "$0" "$@" 2>&1`: the program and its arguments travel as positional parameters,
        // never as shell syntax, so nothing can be injected.
        cmd = tokio::process::Command::new("/bin/sh");
        cmd.arg("-c").arg("exec \"$0\" \"$@\" 2>&1").arg(prog).args(args);
    } else {
        cmd = tokio::process::Command::new(prog);
        cmd.args(args);
    }
    cmd.env("DEBIAN_FRONTEND", "noninteractive")
        .env("LC_ALL", "C")
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .env("SYSTEMD_PAGER", "")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .process_group(0);
    let child = cmd.spawn().map_err(|e| format!("cannot start {prog}: {e}"))?;
    let pid = child.id();
    match tokio::time::timeout(timeout, child.wait_with_output()).await {
        Ok(Ok(o)) => {
            let mut text = String::from_utf8_lossy(&o.stdout).into_owned();
            if !merge && !o.status.success() && !o.stderr.is_empty() {
                text.push_str(&String::from_utf8_lossy(&o.stderr));
            }
            let mut text = tail(text, MAX_OUTPUT);
            if !o.status.success() {
                text.push_str(&format!("\n[exit status {}]", o.status.code().map_or("signal".to_string(), |c| c.to_string())));
            }
            Ok(Out { success: o.status.success(), text })
        }
        Ok(Err(e)) => Err(format!("{prog}: {e}")),
        Err(_) => {
            if let Some(pid) = pid {
                let _ = std::process::Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).status();
            }
            Err(format!("{prog} timed out after {}s and was killed", timeout.as_secs()))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn merges_and_reports_failure() {
        let o = run("sh", &["-c", "echo out; echo err >&2; exit 3"], Duration::from_secs(5), true).await.unwrap();
        assert!(!o.success);
        assert!(o.text.contains("out") && o.text.contains("err") && o.text.contains("exit status 3"), "{}", o.text);
    }

    #[tokio::test]
    async fn arguments_are_not_interpreted_by_a_shell() {
        let o = run("echo", &["$(touch /tmp/pkm-should-not-exist); `id`"], Duration::from_secs(5), true).await.unwrap();
        assert!(o.text.contains("$(touch"), "{}", o.text);
        assert!(!Path::new("/tmp/pkm-should-not-exist").exists());
    }

    #[tokio::test]
    async fn timeout_kills() {
        let e = run("sleep", &["30"], Duration::from_millis(200), false).await.err().unwrap();
        assert!(e.contains("timed out"), "{e}");
    }

    #[test]
    fn tail_keeps_the_end() {
        let t = tail("a".repeat(100) + "END", 10);
        assert!(t.ends_with("END") && t.contains("cut"));
    }
}
