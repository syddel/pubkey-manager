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
    /// While running: the command's shell (its own process group leader), so that a restarted
    /// agent can find it again. 0 = not started yet / unknown.
    #[serde(default)]
    pid: u32,
    /// While running: when it started (unix seconds) and its timeout, for a restarted agent.
    #[serde(default)]
    started: u64,
    #[serde(default)]
    timeout: u64,
}

/// argv[0] of the wrapper shell; how a process is recognised as "the update command".
const WRAPPER_NAME: &str = "pkm-update";
/// Runs the real command, then records its exit status in a file (for a restarted agent, which
/// is not the shell's parent and so cannot wait() for it) and exits with the same status.
const WRAPPER: &str = r#"/bin/sh -c "$1"; c=$?; echo $c > "$2"; exit $c"#;

pub fn marker_path(state_file: &Path) -> PathBuf {
    state_file.with_file_name("update-marker.json")
}

/// Where the running command's output is collected (next to the marker, so it survives a reboot).
fn output_path(marker: &Path) -> PathBuf {
    marker.with_file_name("update-output.log")
}

/// Most output kept and sent per run; the end is kept because errors are at the end.
const MAX_OUTPUT: usize = 1_000_000;

/// The output collected for the last run, if any (tail-truncated to MAX_OUTPUT).
pub fn read_output(marker: &Path) -> Option<String> {
    let bytes = fs::read(output_path(marker)).ok()?;
    let start = bytes.len().saturating_sub(MAX_OUTPUT);
    let mut text = String::from_utf8_lossy(&bytes[start..]).into_owned();
    if start > 0 {
        text = format!("[...earlier output cut ({} bytes dropped)...]\n{text}", start);
    }
    Some(text)
}

fn exit_path(marker: &Path) -> PathBuf {
    marker.with_file_name("update-exit")
}

fn now_secs() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

/// Is `pid` still our update wrapper (and not a zombie, or a recycled pid)?
fn wrapper_alive(pid: u32, marker: &Path) -> bool {
    if pid == 0 {
        return false;
    }
    let Ok(raw) = fs::read(format!("/proc/{pid}/cmdline")) else { return false };
    let exit = exit_path(marker);
    let args: Vec<&[u8]> = raw.split(|b| *b == 0).collect();
    args.iter().any(|a| *a == WRAPPER_NAME.as_bytes()) && args.iter().any(|a| *a == exit.as_os_str().as_encoded_bytes())
}

fn append_output(marker: &Path, line: &str) {
    use std::io::Write;
    if let Ok(mut f) = fs::OpenOptions::new().append(true).open(output_path(marker)) {
        let _ = writeln!(f, "{line}");
    }
}

fn boot_id() -> String {
    fs::read_to_string("/proc/sys/kernel/random/boot_id").map(|s| s.trim().to_string()).unwrap_or_default()
}

fn write_marker(p: &Path, state: &str, detail: &str) {
    write_marker_full(p, state, detail, 0, 0, 0);
}

fn write_marker_full(p: &Path, state: &str, detail: &str, pid: u32, started: u64, timeout: u64) {
    let m = Marker { boot_id: boot_id(), state: state.into(), detail: detail.into(), pid, started, timeout };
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
    let _ = fs::remove_file(output_path(marker));
    let _ = fs::remove_file(exit_path(marker));
}

/// Is an update command, started by an earlier agent process on this boot, still running?
/// (Only possible when the agent's service uses `KillMode=process`, so a stop or crash of the
/// agent does not kill the update, which would leave e.g. pacman's db.lck behind.)
pub fn orphan_running(marker: &Path) -> bool {
    if RUNNING.load(Ordering::SeqCst) {
        return false;
    }
    let Some(m) = fs::read_to_string(marker).ok().and_then(|s| serde_json::from_str::<Marker>(&s).ok()) else { return false };
    m.state == "running" && m.boot_id == boot_id() && wrapper_alive(m.pid, marker)
}

/// Take over an update command that an earlier agent process started and that is still
/// running: wait for it (enforcing its original timeout), then conclude like `run` does.
/// Call only after `orphan_running` said yes. Same return value as `run`.
pub async fn adopt(marker: PathBuf, capture: bool) -> Option<(bool, String)> {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return None;
    }
    let m: Marker = match fs::read_to_string(&marker).ok().and_then(|s| serde_json::from_str(&s).ok()) {
        Some(m) => m,
        None => {
            RUNNING.store(false, Ordering::SeqCst);
            return None;
        }
    };
    eprintln!("update: the agent restarted while an update command was running (pid {}); waiting for it", m.pid);
    if capture {
        append_output(&marker, "\n[the agent restarted here; the update command kept running]");
    }
    let deadline = m.started + m.timeout.max(60);
    let mut timed_out = false;
    while wrapper_alive(m.pid, &marker) {
        if now_secs() >= deadline && !timed_out {
            timed_out = true;
            let _ = std::process::Command::new("kill").args(["-KILL", "--", &format!("-{}", m.pid)]).status();
        }
        tokio::time::sleep(Duration::from_secs(if cfg!(test) { 1 } else { 2 })).await;
    }
    let result = if timed_out {
        Ok(false)
    } else {
        match fs::read_to_string(exit_path(&marker)).ok().and_then(|s| s.trim().parse::<i32>().ok()) {
            Some(0) => Ok(true),
            Some(c) => Err(format!("exit status {c}")),
            None if shutting_down() => {
                // The host is going down (the command's own reboot): reported after boot.
                RUNNING.store(false, Ordering::SeqCst);
                return None;
            }
            None => Err("the update command was killed before it finished".into()),
        }
    };
    conclude(&marker, capture, Duration::from_secs(m.timeout), result).await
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
///
/// With `capture` the command's stdout and stderr go to a file (see `read_output`) instead of the
/// agent's own log, so they can be sent to the server.
pub async fn run(marker: PathBuf, command: String, timeout: Duration, capture: bool) -> Option<(bool, String)> {
    if RUNNING.swap(true, Ordering::SeqCst) {
        return None; // already running: ignore the duplicate request
    }
    write_marker(&marker, "running", "");
    eprintln!("update: running the configured update command");
    let result = exec(&command, timeout, capture.then(|| output_path(&marker)).as_deref(), &marker).await;
    conclude(&marker, capture, timeout, result).await
}

/// Turn the command's result into the stored marker and the value `run` returns; clears RUNNING.
async fn conclude(marker: &Path, capture: bool, timeout: Duration, result: Result<bool, String>) -> Option<(bool, String)> {
    if capture {
        match &result {
            Ok(true) => {}
            Ok(false) => append_output(marker, &format!("\n[timed out after {}s; the command was killed]", timeout.as_secs())),
            Err(e) => append_output(marker, &format!("\n[{e}]")),
        }
    }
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
                if capture {
                    append_output(marker, "\n[command finished; the system is going down]");
                }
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
        write_marker(marker, if *ok { "ok" } else { "failed" }, detail);
    }
    RUNNING.store(false, Ordering::SeqCst);
    outcome
}

/// Ok(true) = exit 0; Ok(false) = timed out (killed); Err = failed to start or non-zero exit.
async fn exec(command: &str, timeout: Duration, output: Option<&Path>, marker: &Path) -> Result<bool, String> {
    let exit_file = exit_path(marker);
    let _ = fs::remove_file(&exit_file);
    let mut cmd = tokio::process::Command::new("/bin/sh");
    cmd.arg("-c")
        .arg(WRAPPER)
        .arg(WRAPPER_NAME)
        .arg(command)
        .arg(&exit_file)
        .env("DEBIAN_FRONTEND", "noninteractive")
        .env("PATH", "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(std::process::Stdio::null())
        .process_group(0); // own group so a timeout can kill everything it started
    if let Some(path) = output {
        use std::os::unix::fs::OpenOptionsExt;
        let _ = fs::remove_file(path);
        // 0600: update output can contain anything the command prints. O_APPEND so that notes the agent
        // adds while the command still runs (after an agent restart) land at the end, not over its output. stdout and stderr share one
        // file descriptor, so their lines stay in the order they were written.
        let f = fs::OpenOptions::new().append(true).create_new(true).mode(0o600).open(path).map_err(|e| format!("cannot create {}: {e}", path.display()))?;
        let f2 = f.try_clone().map_err(|e| format!("cannot duplicate the output file: {e}"))?;
        cmd.stdout(std::process::Stdio::from(f)).stderr(std::process::Stdio::from(f2));
    }
    let mut child = cmd.spawn().map_err(|e| format!("cannot start /bin/sh: {e}"))?;
    let pid = child.id();
    // Remember the shell, so an agent that restarts while the command runs can find it again.
    write_marker_full(marker, "running", "", pid.unwrap_or(0), now_secs(), timeout.as_secs());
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
        assert_eq!(run(m.clone(), "true".into(), Duration::from_secs(10), false).await.map(|r| r.0), Some(true));
        assert_eq!(pending(&m).map(|r| r.0), Some(true));
        clear(&m);
        assert!(pending(&m).is_none());
        let r = run(m.clone(), "exit 7".into(), Duration::from_secs(10), false).await.unwrap();
        assert_eq!(r, (false, "exit status 7".into()));
        assert_eq!(pending(&m), Some((false, "exit status 7".into())));
    }

    #[tokio::test]
    async fn timeout_kills_the_whole_group() {
        let _g = SERIAL.lock().await;
        let m = tmp("b");
        let r = run(m.clone(), "sleep 300 & sleep 300".into(), Duration::from_millis(300), false).await.unwrap();
        assert_eq!(r, (false, "update command timed out".into()));
    }

    #[tokio::test]
    async fn output_is_captured_in_order_with_a_footer() {
        let _g = SERIAL.lock().await;
        let m = tmp("d");
        let r = run(m.clone(), "echo one; echo two >&2; echo three; exit 3".into(), Duration::from_secs(10), true).await.unwrap();
        assert_eq!(r, (false, "exit status 3".into()));
        let out = read_output(&m).unwrap();
        assert!(out.starts_with("one\ntwo\nthree\n"), "{out:?}");
        assert!(out.contains("[exit status 3]"), "{out:?}");
        use std::os::unix::fs::MetadataExt;
        assert_eq!(fs::metadata(output_path(&m)).unwrap().mode() & 0o777, 0o600);
        clear(&m);
        assert!(read_output(&m).is_none(), "clear removes the output too");
    }

    #[tokio::test]
    async fn successful_run_keeps_output_and_not_capturing_keeps_none() {
        let _g = SERIAL.lock().await;
        let m = tmp("e");
        assert_eq!(run(m.clone(), "echo hello".into(), Duration::from_secs(10), true).await.map(|r| r.0), Some(true));
        assert_eq!(read_output(&m).unwrap().trim(), "hello");
        let m2 = tmp("f");
        run(m2.clone(), "echo hello".into(), Duration::from_secs(10), false).await;
        assert!(read_output(&m2).is_none());
    }

    #[test]
    fn huge_output_is_cut_to_the_tail() {
        let m = tmp("g");
        fs::write(output_path(&m), format!("{}END", "x".repeat(MAX_OUTPUT + 500))).unwrap();
        let out = read_output(&m).unwrap();
        assert!(out.starts_with("[...earlier output cut") && out.ends_with("END"), "{}", &out[..60]);
        assert!(out.len() < MAX_OUTPUT + 100);
    }

    /// Starts the wrapper the way `exec` does, but leaves it running on its own, like an update
    /// that outlives a stopped agent. Returns its pid.
    fn start_orphan(m: &Path, command: &str) -> u32 {
        use std::os::unix::process::CommandExt;
        let child = std::process::Command::new("/bin/sh")
            .arg("-c")
            .arg(WRAPPER)
            .arg(WRAPPER_NAME)
            .arg(command)
            .arg(exit_path(m))
            .process_group(0)
            .spawn()
            .unwrap();
        let pid = child.id();
        // A real orphan is reaped by init; here the test process reaps it as soon as it ends.
        std::thread::spawn(move || {
            let mut c = child;
            let _ = c.wait();
        });
        write_marker_full(m, "running", "", pid, now_secs(), 3600);
        pid
    }

    #[tokio::test]
    async fn a_restarted_agent_adopts_the_running_update_and_reports_its_exit_status() {
        let _g = SERIAL.lock().await;
        let m = tmp("h");
        fs::write(output_path(&m), "before the restart\n").unwrap();
        start_orphan(&m, "sleep 2; exit 5");
        assert!(orphan_running(&m));
        assert_eq!(pending(&m).map(|r| r.0), Some(false), "pending() alone would call it failed");
        let r = adopt(m.clone(), true).await.unwrap();
        assert_eq!(r, (false, "exit status 5".into()));
        assert!(read_output(&m).unwrap().contains("[the agent restarted here; the update command kept running]"));
        assert!(!orphan_running(&m));
        let m2 = tmp("i");
        start_orphan(&m2, "sleep 1");
        assert_eq!(adopt(m2.clone(), false).await, Some((true, "update command finished".into())));
        assert_eq!(pending(&m2).map(|r| r.0), Some(true));
    }

    #[tokio::test]
    async fn an_adopted_update_is_killed_when_its_original_timeout_has_passed() {
        let _g = SERIAL.lock().await;
        let m = tmp("j");
        let pid = start_orphan(&m, "sleep 300 & sleep 300");
        write_marker_full(&m, "running", "", pid, now_secs().saturating_sub(7200), 60);
        let r = adopt(m.clone(), false).await.unwrap();
        assert_eq!(r, (false, "update command timed out".into()));
    }

    #[tokio::test]
    async fn orphan_detection_needs_a_live_wrapper_on_the_same_boot() {
        let _g = SERIAL.lock().await;
        let m = tmp("k");
        write_marker_full(&m, "running", "", 0, now_secs(), 60);
        assert!(!orphan_running(&m), "pid 0");
        write_marker_full(&m, "running", "", std::process::id(), now_secs(), 60);
        assert!(!orphan_running(&m), "a live process that is not the wrapper (pid reuse)");
        fs::write(&m, format!(r#"{{"boot_id":"old","state":"running","detail":"","pid":{},"started":1,"timeout":60}}"#, std::process::id())).unwrap();
        assert!(!orphan_running(&m), "different boot");
    }

    #[tokio::test]
    async fn leftover_running_marker_means_reboot_or_crash() {
        let _g = SERIAL.lock().await; // pending() looks at the process-wide RUNNING flag
        let m = tmp("c");
        fs::write(&m, r#"{"boot_id":"some-old-boot","state":"running","detail":""}"#).unwrap();
        assert_eq!(pending(&m).map(|r| r.0), Some(true)); // different boot => rebooted
        write_marker(&m, "running", "");
        assert_eq!(pending(&m).map(|r| r.0), Some(false)); // same boot => agent restarted mid-run
    }
}
