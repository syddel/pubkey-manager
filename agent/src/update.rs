//! Running the locally configured `update_command` (e.g. apt upgrade && reboot).
//!
//! The command only ever comes from this host's config.toml; the server merely asks for it to
//! be run. Because the command may reboot the machine, progress is kept in a marker file next
//! to the state file, so that the result can still be reported after the agent restarts.

use serde::{Deserialize, Serialize};
use std::{
    fs,
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::Duration,
};

/// How many 2 s polls to wait for a shutdown to start after the command succeeded.
#[cfg(not(test))]
const GRACE_POLLS: u32 = 15;
#[cfg(test)]
const GRACE_POLLS: u32 = 1;

/// True while this process is running an update command.
static RUNNING: AtomicBool = AtomicBool::new(false);

#[derive(Serialize, Deserialize)]
struct Marker {
    boot_id: String,
    /// "running" | "ok" | "failed"
    state: String,
    detail: String,
}

pub fn marker_path(state_file: &Path) -> PathBuf {
    state_file.with_file_name("update-marker.json")
}

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

fn write_marker(p: &Path, state: &str, detail: &str) {
    let m = Marker { boot_id: boot_id(), state: state.into(), detail: detail.into() };
    if let Some(d) = p.parent() {
        let _ = fs::create_dir_all(d);
    }
    let tmp = p.with_extension("tmp");
    let _ = fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?.write_all(&serde_json::to_vec(&m).unwrap())
    };
    if write().and_then(|_| fs::rename(&tmp, p)).is_err() {
        eprintln!("warning: cannot write update marker {}", p.display());
    }
}

/// What to tell the server about an update that started earlier (before an agent restart or
/// reboot). `None` = nothing pending, or one is still running in this process.
pub fn pending(marker: &Path) -> Option<(bool, String)> {
    if RUNNING.load(Ordering::SeqCst) {
        return None;
    }
    let m: Marker = serde_json::from_str(&fs::read_to_string(marker).ok()?).ok()?;
    Some(match m.state.as_str() {
        "ok" => (true, m.detail),
        "failed" => (false, m.detail),
        _ if m.boot_id != boot_id() => (true, "update finished; the host rebooted".into()),
        _ => (false, "the agent restarted while the update command was running".into()),
    })
}

pub fn clear(marker: &Path) {
    let _ = fs::remove_file(marker);
}

/// Is the system shutting down / rebooting right now?
fn shutting_down() -> bool {
    std::process::Command::new("systemctl")
        .arg("is-system-running")
        .output()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim() == "stopping")
        .unwrap_or(false)
        || Path::new("/run/systemd/shutdown/scheduled").exists()
}

/// Run `command` as this process's user (root) with a timeout. Returns `None` if the
/// command succeeded and the system is going down (the result is then reported after boot),
/// otherwise `Some((ok, detail))`, which has also been stored in the marker file.
pub async fn run(marker: PathBuf, command: String, timeout: Duration) -> Option<(bool, String)> {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return None; // already running: ignore the duplicate request
    }
    write_marker(&marker, "running", "");
    eprintln!("update: running the configured update command");
    let result = exec(&command, timeout).await;
    let outcome = match result {
        Ok(true) => {
            // A trailing `reboot` returns immediately and shutdown begins a moment later.
            let mut going_down = false;
            for _ in 0..GRACE_POLLS {
                if shutting_down() {
                    going_down = true;
                    break;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            if going_down {
                eprintln!("update: command finished; system is going down - result will be reported after boot");
                None
            } else {
                Some((true, "update command finished".to_string()))
            }
        }
        Ok(false) => Some((false, "update command timed out".to_string())),
        Err(e) => Some((false, e)),
    };
    if let Some((ok, detail)) = &outcome {
        eprintln!("update: {} ({detail})", if *ok { "ok" } else { "FAILED" });
        write_marker(&marker, if *ok { "ok" } else { "failed" }, detail);
    }
    RUNNING.store(false, Ordering::SeqCst);
    outcome
}

/// Ok(true) = exit 0; Ok(false) = timed out (killed); Err = failed to start or non-zero exit.
async fn exec(command: &str, timeout: Duration) -> Result<bool, String> {
    let mut child = tokio::process::Command::new("/bin/sh")
        .arg("-c")
        .arg(command)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(std::process::Stdio::null())
        .process_group(0) // own group so a timeout can kill everything it started
        .spawn()
        .map_err(|e| format!("cannot start /bin/sh: {e}"))?;
    let pid = child.id();
    match tokio::time::timeout(timeout, child.wait()).await {
        Ok(Ok(st)) if st.success() => Ok(true),
        Ok(Ok(st)) => Err(match st.code() {
            Some(c) => format!("exit status {c}"),
            None => "killed by a signal".into(),
        }),
        Ok(Err(e)) => Err(format!("wait failed: {e}")),
        Err(_) => {
            if let Some(pid) = pid {
                let _ = std::process::Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).status();
            }
            let _ = child.wait().await;
            Ok(false)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Tests share the process-wide RUNNING flag, so they must not overlap.
    static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

    fn tmp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("pkm-upd-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&d);
        fs::create_dir_all(&d).unwrap();
        d.join("update-marker.json")
    }

    #[tokio::test]
    async fn success_and_failure_are_recorded() {
        let _g = SERIAL.lock().await;
        let m = tmp("a");
        assert_eq!(run(m.clone(), "true".into(), Duration::from_secs(10)).await.map(|r| r.0), Some(true));
        assert_eq!(pending(&m).map(|r| r.0), Some(true));
        clear(&m);
        assert!(pending(&m).is_none());
        let r = run(m.clone(), "exit 7".into(), Duration::from_secs(10)).await.unwrap();
        assert_eq!(r, (false, "exit status 7".into()));
        assert_eq!(pending(&m), Some((false, "exit status 7".into())));
    }

    #[tokio::test]
    async fn timeout_kills_the_whole_group() {
        let _g = SERIAL.lock().await;
        let m = tmp("b");
        let r = run(m.clone(), "sleep 300 & sleep 300".into(), Duration::from_millis(300)).await.unwrap();
        assert_eq!(r, (false, "update command timed out".into()));
    }

    #[test]
    fn leftover_running_marker_means_reboot_or_crash() {
        let m = tmp("c");
        fs::write(&m, r#"{"boot_id":"some-old-boot","state":"running","detail":""}"#).unwrap();
        assert_eq!(pending(&m).map(|r| r.0), Some(true)); // different boot => rebooted
        write_marker(&m, "running", "");
        assert_eq!(pending(&m).map(|r| r.0), Some(false)); // same boot => agent restarted mid-run
    }
}
