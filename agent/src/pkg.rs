//! Package management for apt, dnf/yum, pacman, zypper and apk.

use crate::exec;
use pubkey_common::JobOp;
use std::time::Duration;

const TIMEOUT: Duration = Duration::from_secs(30 * 60);

/// Never removable through the web UI, on any distro: removing these can lock you out of the host
/// or break the system (the package managers themselves guard many more).
const PROTECTED: &[&str] = &[
    "openssh", "openssh-server", "openssh-client", "openssh-clients", "openssh-sftp-server", "ssh", "sshd",
    "systemd", "systemd-sysv", "sudo", "bash", "dash", "busybox", "coreutils", "glibc", "libc6", "libc-bin", "musl",
    "apt", "dpkg", "dnf", "yum", "rpm", "pacman", "zypper", "apk-tools", "linux", "kernel", "kernel-core", "base",
    "base-files", "filesystem", "util-linux", "shadow", "passwd", "login", "pubkey-agent", "networkmanager", "iproute2", "iproute",
];

pub fn detect() -> Option<&'static str> {
    [("pacman", "pacman"), ("apt-get", "apt"), ("dnf", "dnf"), ("zypper", "zypper"), ("apk", "apk"), ("yum", "yum")]
        .into_iter()
        .find(|(bin, _)| exec::which(bin))
        .map(|(_, name)| name)
}

/// Does `name` refer to the protected package `p`? Package managers accept the same package under
/// several spellings: `sudo:amd64` (apt architecture), `sudo.x86_64` (dnf architecture) and
/// `sudo-1.9.5` (dnf / zypper version). All of those must hit the protection too.
fn refers_to(name: &str, p: &str) -> bool {
    if name == p {
        return true;
    }
    let Some(rest) = name.strip_prefix(p) else { return false };
    let mut c = rest.chars();
    match c.next() {
        Some(':') | Some('.') => true,
        Some('-') => c.next().map_or(false, |d| d.is_ascii_digit()),
        _ => false,
    }
}

pub fn check_removal(names: &[String], extra_protected: &[String]) -> Result<(), String> {
    for n in names {
        let l = n.to_lowercase();
        if PROTECTED.iter().any(|p| refers_to(&l, p)) || extra_protected.iter().any(|p| refers_to(&l, &p.to_lowercase())) {
            return Err(format!("'{n}' is protected on this host and cannot be removed remotely"));
        }
    }
    Ok(())
}

/// The program and arguments for an install / remove (never a shell string).
pub fn command(mgr: &str, install: bool, purge: bool, names: &[String]) -> Option<(&'static str, Vec<String>)> {
    let mut a: Vec<String> = match (mgr, install) {
        ("apt", true) => vec!["install".into(), "-y".into()],
        ("apt", false) => vec![if purge { "purge" } else { "remove" }.into(), "-y".into()],
        ("dnf" | "yum", true) => vec!["install".into(), "-y".into()],
        ("dnf" | "yum", false) => vec!["remove".into(), "-y".into()],
        ("pacman", true) => vec!["-S".into(), "--noconfirm".into(), "--needed".into()],
        ("pacman", false) => vec![if purge { "-Rns" } else { "-Rs" }.into(), "--noconfirm".into()],
        ("zypper", true) => vec!["--non-interactive".into(), "install".into()],
        ("zypper", false) => vec!["--non-interactive".into(), "remove".into()],
        ("apk", true) => vec!["add".into()],
        ("apk", false) => vec!["del".into()],
        _ => return None,
    };
    a.extend(names.iter().cloned());
    let prog = match mgr {
        "apt" => "apt-get",
        "dnf" => "dnf",
        "yum" => "yum",
        "pacman" => "pacman",
        "zypper" => "zypper",
        "apk" => "apk",
        _ => return None,
    };
    Some((prog, a))
}

pub async fn run(mgr: &str, op: &JobOp, extra_protected: &[String]) -> (bool, String) {
    match op {
        JobOp::PkgInstall { names } => exec_pkg(mgr, true, false, names).await,
        JobOp::PkgRemove { names, purge } => {
            if let Err(e) = check_removal(names, extra_protected) {
                return (false, e);
            }
            exec_pkg(mgr, false, *purge, names).await
        }
        JobOp::PkgList => list(mgr).await,
        _ => (false, "not a package operation".into()),
    }
}

async fn exec_pkg(mgr: &str, install: bool, purge: bool, names: &[String]) -> (bool, String) {
    let Some((prog, args)) = command(mgr, install, purge, names) else { return (false, format!("unsupported package manager '{mgr}'")) };
    let argv: Vec<&str> = args.iter().map(String::as_str).collect();
    match exec::run(prog, &argv, TIMEOUT, true).await {
        Ok(o) => (o.success, o.text),
        Err(e) => (false, e),
    }
}

async fn list(mgr: &str) -> (bool, String) {
    let (prog, args): (&str, Vec<&str>) = match mgr {
        "apt" => ("dpkg-query", vec!["-W", "-f=${Package}\\t${Version}\\n"]),
        "dnf" | "yum" | "zypper" => ("rpm", vec!["-qa", "--qf", "%{NAME}\\t%{VERSION}-%{RELEASE}\\n"]),
        "pacman" => ("pacman", vec!["-Q"]),
        "apk" => ("apk", vec!["info", "-v"]),
        _ => return (false, format!("unsupported package manager '{mgr}'")),
    };
    match exec::run(prog, &args, Duration::from_secs(120), false).await {
        Ok(o) if o.success => (true, serde_json::to_string(&parse_list(mgr, &o.text)).unwrap_or_default()),
        Ok(o) => (false, o.text),
        Err(e) => (false, e),
    }
}

pub fn parse_list(mgr: &str, text: &str) -> Vec<serde_json::Value> {
    let mut v: Vec<serde_json::Value> = text
        .lines()
        .filter_map(|l| {
            let (n, ver) = match mgr {
                "apt" | "dnf" | "yum" | "zypper" => l.split_once('\t')?,
                "pacman" => l.split_once(' ')?,
                _ => {
                    // apk: name-version-rN, the version starts at the first '-' followed by a digit.
                    let i = l.char_indices().find(|(i, c)| *c == '-' && l[i + 1..].chars().next().map_or(false, |d| d.is_ascii_digit()))?.0;
                    (&l[..i], &l[i + 1..])
                }
            };
            Some(serde_json::json!({"name": n.trim(), "version": ver.trim()}))
        })
        .collect();
    v.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn commands_per_manager() {
        assert_eq!(command("apt", true, false, &names(&["nginx"])).unwrap(), ("apt-get", names(&["install", "-y", "nginx"])));
        assert_eq!(command("apt", false, true, &names(&["nginx"])).unwrap().1[0], "purge");
        assert_eq!(command("pacman", true, false, &names(&["htop"])).unwrap(), ("pacman", names(&["-S", "--noconfirm", "--needed", "htop"])));
        assert_eq!(command("pacman", false, false, &names(&["htop"])).unwrap().1[0], "-Rs");
        assert_eq!(command("dnf", true, false, &names(&["htop"])).unwrap(), ("dnf", names(&["install", "-y", "htop"])));
        assert_eq!(command("zypper", false, false, &names(&["htop"])).unwrap().1, names(&["--non-interactive", "remove", "htop"]));
        assert_eq!(command("apk", true, false, &names(&["htop"])).unwrap(), ("apk", names(&["add", "htop"])));
        assert!(command("nix", true, false, &names(&["x"])).is_none());
    }

    #[test]
    fn protected_packages() {
        assert!(check_removal(&names(&["htop"]), &[]).is_ok());
        assert!(check_removal(&names(&["OpenSSH-Server"]), &[]).is_err());
        assert!(check_removal(&names(&["sudo"]), &[]).is_err());
        assert!(check_removal(&names(&["mydb"]), &names(&["MyDB"])).is_err());
        // other spellings of the same package
        for n in ["sudo:amd64", "sudo.x86_64", "sudo-1.9.5", "openssh-server:arm64", "systemd-255.4"] {
            assert!(check_removal(&names(&[n]), &[]).is_err(), "{n}");
        }
        // different packages that merely start with a protected name
        for n in ["sudo-rs-docs", "linux-tools-common", "basex", "login-manager-theme"] {
            assert!(check_removal(&names(&[n]), &[]).is_ok(), "{n}");
        }
    }

    #[test]
    fn parses_lists() {
        assert_eq!(parse_list("apt", "nginx\t1.24\nbash\t5.2\n")[0]["name"], "bash");
        assert_eq!(parse_list("pacman", "htop 3.3.0-1\n")[0]["version"], "3.3.0-1");
        let apk = parse_list("apk", "libstdc++-13.2.1-r0\npy3-foo-1.0-r2\n");
        assert_eq!((apk[0]["name"].as_str().unwrap(), apk[0]["version"].as_str().unwrap()), ("libstdc++", "13.2.1-r0"));
        assert_eq!(apk[1]["name"], "py3-foo");
    }
}
