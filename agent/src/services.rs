//! systemd service management.

use crate::exec;
use pubkey_common::{JobOp, ServiceActionKind};
use std::{collections::BTreeMap, time::Duration};

/// Stopping, restarting or disabling these can cut the host off (SSH, networking) or kill the agent
/// itself, so they are refused by default. Starting, enabling, reloading and status are allowed.
const PROTECTED: &[&str] = &[
    "pubkey-agent", "sshd", "ssh", "NetworkManager", "systemd-networkd", "networking", "network", "wpa_supplicant",
    "dbus", "dbus-broker", "systemd-logind", "systemd-resolved", "iwd", "dhcpcd", "dhclient",
];

const SUFFIXES: &[&str] = &[".service", ".socket", ".timer", ".target", ".mount", ".path"];

/// `nginx` -> `nginx.service`.
pub fn unit_name(n: &str) -> String {
    if SUFFIXES.iter().any(|s| n.ends_with(s)) { n.to_string() } else { format!("{n}.service") }
}

fn base(n: &str) -> &str {
    n.strip_suffix(".service").unwrap_or(n)
}

/// Like `base`, but a socket counts as the service it activates (`ssh.socket` is sshd).
fn protected_base(n: &str) -> &str {
    n.strip_suffix(".service").or_else(|| n.strip_suffix(".socket")).unwrap_or(n)
}

pub fn check(name: &str, action: ServiceActionKind, extra_protected: &[String], allowlist: &[String]) -> Result<(), String> {
    let b = base(name);
    // Targets are system states (poweroff.target, reboot.target, rescue.target...): starting one
    // would shut the host down or strand it. Reading their status is fine.
    if name.ends_with(".target") && action != ServiceActionKind::Status {
        return Err(format!("'{name}' is a target; targets (reboot, poweroff, rescue...) cannot be controlled remotely"));
    }
    if !allowlist.is_empty() && !allowlist.iter().any(|a| base(a) == b) {
        return Err(format!("'{name}' is not in this agent's service_allowlist"));
    }
    let risky = matches!(action, ServiceActionKind::Stop | ServiceActionKind::Restart | ServiceActionKind::Disable);
    let pb = protected_base(name);
    let protected = PROTECTED.iter().any(|p| p.eq_ignore_ascii_case(pb)) || extra_protected.iter().any(|p| protected_base(p).eq_ignore_ascii_case(pb));
    if risky && protected {
        return Err(format!("'{name}' is protected on this host: it cannot be stopped, restarted or disabled remotely"));
    }
    Ok(())
}

pub async fn run(op: &JobOp, extra_protected: &[String], allowlist: &[String]) -> (bool, String) {
    match op {
        JobOp::ServiceList => list().await,
        JobOp::ServiceAction { name, action } => {
            let unit = unit_name(name);
            if let Err(e) = check(&unit, *action, extra_protected, allowlist) {
                return (false, e);
            }
            let args: Vec<&str> = if *action == ServiceActionKind::Status {
                vec!["status", "--no-pager", "-l", "--", &unit]
            } else {
                vec![action.as_str(), "--no-ask-password", "--", &unit]
            };
            match exec::run("systemctl", &args, Duration::from_secs(120), true).await {
                // `systemctl status` exits non-zero for inactive units; that is information, not an error.
                Ok(o) => (o.success || *action == ServiceActionKind::Status, if o.text.trim().is_empty() { "done".into() } else { o.text }),
                Err(e) => (false, e),
            }
        }
        _ => (false, "not a service operation".into()),
    }
}

async fn list() -> (bool, String) {
    let t = Duration::from_secs(30);
    let files = exec::run("systemctl", &["list-unit-files", "--type=service", "--no-legend", "--no-pager", "--plain"], t, false).await;
    let units = exec::run("systemctl", &["list-units", "--type=service", "--all", "--no-legend", "--no-pager", "--plain"], t, false).await;
    match (files, units) {
        (Ok(f), Ok(u)) if f.success && u.success => (true, serde_json::to_string(&merge(&f.text, &u.text)).unwrap_or_default()),
        (Err(e), _) | (_, Err(e)) => (false, e),
        (Ok(f), Ok(u)) => (false, format!("{}{}", f.text, u.text)),
    }
}

pub fn merge(files: &str, units: &str) -> Vec<serde_json::Value> {
    let mut m: BTreeMap<String, (String, String, String, String)> = BTreeMap::new(); // name -> (enabled, active, sub, description)
    for l in files.lines() {
        let mut f = l.split_whitespace();
        if let (Some(n), Some(state)) = (f.next(), f.next()) {
            m.insert(n.to_string(), (state.to_string(), "inactive".into(), "dead".into(), String::new()));
        }
    }
    for l in units.lines() {
        let f: Vec<&str> = l.trim_start_matches(|c: char| !c.is_alphanumeric()).split_whitespace().collect();
        if f.len() >= 4 {
            let e = m.entry(f[0].to_string()).or_insert_with(|| ("".into(), "".into(), "".into(), "".into()));
            e.1 = f[2].to_string();
            e.2 = f[3].to_string();
            e.3 = f[4..].join(" ");
        }
    }
    m.into_iter()
        .filter(|(n, _)| !n.contains("@.")) // template units cannot be started by themselves
        .map(|(n, (en, a, s, d))| serde_json::json!({"name": n, "enabled": en, "active": a, "sub": s, "description": d}))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names() {
        assert_eq!(unit_name("nginx"), "nginx.service");
        assert_eq!(unit_name("cron.timer"), "cron.timer");
    }

    #[test]
    fn protection() {
        let none: Vec<String> = vec![];
        assert!(check("sshd.service", ServiceActionKind::Stop, &none, &none).is_err());
        assert!(check("sshd.service", ServiceActionKind::Restart, &none, &none).is_err());
        assert!(check("sshd.service", ServiceActionKind::Disable, &none, &none).is_err());
        assert!(check("sshd.service", ServiceActionKind::Start, &none, &none).is_ok());
        assert!(check("sshd.service", ServiceActionKind::Status, &none, &none).is_ok());
        assert!(check("pubkey-agent.service", ServiceActionKind::Restart, &none, &none).is_err());
        assert!(check("nginx.service", ServiceActionKind::Stop, &none, &none).is_ok());
        // the socket that activates sshd is as protected as sshd itself
        assert!(check("ssh.socket", ServiceActionKind::Stop, &none, &none).is_err());
        assert!(check("sshd.socket", ServiceActionKind::Disable, &none, &none).is_err());
        assert!(check("nginx.socket", ServiceActionKind::Stop, &none, &none).is_ok());
        // targets are never controllable (reboot.target would reboot the machine)
        for t in ["reboot.target", "poweroff.target", "halt.target", "rescue.target", "multi-user.target"] {
            assert!(check(t, ServiceActionKind::Start, &none, &none).is_err(), "{t}");
            assert!(check(t, ServiceActionKind::Restart, &none, &none).is_err(), "{t}");
        }
        assert!(check("multi-user.target", ServiceActionKind::Status, &none, &none).is_ok());
        assert!(check("db.service", ServiceActionKind::Stop, &["db".to_string()], &none).is_err());
        assert!(check("nginx.service", ServiceActionKind::Start, &none, &["cron".to_string()]).is_err());
        assert!(check("cron.service", ServiceActionKind::Start, &none, &["cron".to_string()]).is_ok());
    }

    #[test]
    fn merges_listings() {
        let files = "nginx.service enabled disabled\ncron.service enabled enabled\ngetty@.service enabled enabled\n";
        let units = "nginx.service loaded active running A high performance web server\n● bad.service loaded failed failed Broken thing\n";
        let v = merge(files, units);
        let names: Vec<&str> = v.iter().map(|x| x["name"].as_str().unwrap()).collect();
        assert_eq!(names, ["bad.service", "cron.service", "nginx.service"]);
        let nginx = v.iter().find(|x| x["name"] == "nginx.service").unwrap();
        assert_eq!((nginx["enabled"].as_str().unwrap(), nginx["active"].as_str().unwrap(), nginx["description"].as_str().unwrap()), ("enabled", "active", "A high performance web server"));
        assert_eq!(v.iter().find(|x| x["name"] == "cron.service").unwrap()["active"], "inactive");
    }
}
