//! Local user accounts: list, add, remove, disable, enable.

use crate::exec;
use pubkey_common::JobOp;
use std::{collections::BTreeMap, fs, time::Duration};

pub struct Policy<'a> {
    pub allow_users: &'a [String],
    pub deny_users: &'a [String],
    /// Allow creating users that join groups which grant administrative power (see PRIVILEGED_GROUPS).
    pub allow_privileged_groups: bool,
}

/// Groups that are (nearly) root: membership of `sudo`/`wheel` is root, `docker`/`lxd` can mount
/// the host filesystem, `disk` reads raw devices, `shadow` reads password hashes. A new account
/// may only join them if this host's config.toml says allow_privileged_groups = true.
pub const PRIVILEGED_GROUPS: &[&str] = &[
    "root", "sudo", "wheel", "admin", "adm", "docker", "lxd", "libvirt", "disk", "shadow", "staff", "systemd-journal", "sys", "operator", "bin", "daemon",
];

pub fn privileged_group(g: &str) -> bool {
    PRIVILEGED_GROUPS.iter().any(|p| p.eq_ignore_ascii_case(g))
}

impl Policy<'_> {
    fn permitted(&self, user: &str) -> bool {
        !self.deny_users.iter().any(|u| u == user) && (self.allow_users.is_empty() || self.allow_users.iter().any(|u| u == user))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Account {
    pub name: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    pub shell: String,
    pub locked: bool,
    pub expired: bool,
    pub groups: Vec<String>,
}

impl Account {
    fn system(&self) -> bool {
        (self.uid < 1000 && self.uid != 0) || self.uid >= 60000 || (self.nologin() && !self.home.starts_with("/home/"))
    }
    fn nologin(&self) -> bool {
        self.shell.ends_with("nologin") || self.shell.ends_with("/false")
    }
}

/// Parse /etc/passwd, /etc/shadow and /etc/group. `today` is days since the epoch.
pub fn parse_accounts(passwd: &str, shadow: &str, group: &str, today: i64) -> Vec<Account> {
    let mut sh: BTreeMap<&str, (&str, &str)> = BTreeMap::new(); // name -> (hash, expire)
    for l in shadow.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 8 {
            sh.insert(f[0], (f[1], f[7]));
        }
    }
    let mut groups: BTreeMap<&str, Vec<String>> = BTreeMap::new();
    for l in group.lines() {
        let f: Vec<&str> = l.split(':').collect();
        if f.len() >= 4 {
            for m in f[3].split(',').filter(|m| !m.is_empty()) {
                groups.entry(m).or_default().push(f[0].to_string());
            }
        }
    }
    let mut v: Vec<Account> = passwd
        .lines()
        .filter_map(|l| {
            let f: Vec<&str> = l.split(':').collect();
            if f.len() < 7 {
                return None;
            }
            let (hash, expire) = sh.get(f[0]).copied().unwrap_or(("", ""));
            Some(Account {
                name: f[0].into(),
                uid: f[2].parse().ok()?,
                gid: f[3].parse().ok()?,
                home: f[5].into(),
                shell: f[6].into(),
                locked: hash.starts_with('!'),
                expired: expire.parse::<i64>().map_or(false, |e| e >= 0 && e <= today),
                groups: groups.get(f[0]).cloned().unwrap_or_default(),
            })
        })
        .collect();
    v.sort_by_key(|a| (a.system(), a.uid));
    v
}

fn accounts() -> Vec<Account> {
    let rd = |p: &str| fs::read_to_string(p).unwrap_or_default();
    let today = (std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0) / 86400) as i64;
    parse_accounts(&rd("/etc/passwd"), &rd("/etc/shadow"), &rd("/etc/group"), today)
}

fn find(name: &str) -> Option<Account> {
    accounts().into_iter().find(|a| a.name == name)
}

pub async fn run(op: &JobOp, pol: &Policy<'_>) -> (bool, String) {
    match op {
        JobOp::UserList => {
            let v: Vec<_> = accounts()
                .into_iter()
                .map(|a| {
                    serde_json::json!({"name": a.name, "uid": a.uid, "gid": a.gid, "home": a.home, "shell": a.shell, "system": a.system(),
                        "locked": a.locked, "disabled": a.expired, "nologin": a.nologin(), "groups": a.groups,
                        "managed": pol.permitted(&a.name) && a.uid != 0 && !a.system()})
                })
                .collect();
            (true, serde_json::to_string(&v).unwrap_or_default())
        }
        JobOp::UserAdd { name, shell, groups, create_home } => {
            if !pol.permitted(name) {
                return (false, format!("'{name}' is blocked by this agent's allow_users/deny_users policy"));
            }
            if find(name).is_some() {
                return (false, format!("user '{name}' already exists"));
            }
            if !pol.allow_privileged_groups {
                if let Some(g) = groups.iter().find(|g| privileged_group(g)) {
                    return (false, format!("group '{g}' grants administrative power; this agent only allows it when allow_privileged_groups = true in its config.toml"));
                }
            }
            let mut args: Vec<String> = vec![if *create_home { "-m" } else { "-M" }.into()];
            if let Some(sh) = shell {
                let listed = fs::read_to_string("/etc/shells").unwrap_or_default().lines().any(|l| l.trim() == sh);
                if !listed {
                    return (false, format!("shell '{sh}' is not listed in /etc/shells"));
                }
                args.extend(["-s".into(), sh.clone()]);
            }
            if !groups.is_empty() {
                args.extend(["-G".into(), groups.join(",")]);
            }
            args.push(name.clone());
            let argv: Vec<&str> = args.iter().map(String::as_str).collect();
            tool("useradd", &argv).await
        }
        JobOp::UserRemove { name, remove_home, force } => {
            if let Err(e) = guard(name, pol) {
                return (false, e);
            }
            let mut args = vec![];
            if *remove_home {
                args.push("-r");
            }
            if *force {
                args.push("-f");
            }
            args.push(name.as_str());
            tool("userdel", &args).await
        }
        JobOp::UserDisable { name } => {
            if let Err(e) = guard(name, pol) {
                return (false, e);
            }
            // Expiring the account blocks every kind of login, SSH keys included, and unlike `usermod -L`
            // it cannot leave a passwordless account behind when the account is re-enabled.
            let (ok, mut out) = tool("usermod", &["-e", "1", name]).await;
            if ok && exec::which("loginctl") {
                let _ = exec::run("loginctl", &["terminate-user", name], Duration::from_secs(20), true).await; // end live sessions
                out.push_str("\nactive sessions of the user were terminated");
            }
            (ok, out)
        }
        JobOp::UserEnable { name } => {
            if let Err(e) = guard(name, pol) {
                return (false, e);
            }
            tool("usermod", &["-e", "", name]).await
        }
        _ => (false, "not a user operation".into()),
    }
}

/// Only existing, ordinary (uid >= 1000), permitted accounts may be changed or removed.
fn guard(name: &str, pol: &Policy<'_>) -> Result<(), String> {
    if !pol.permitted(name) {
        return Err(format!("'{name}' is blocked by this agent's allow_users/deny_users policy"));
    }
    match find(name) {
        None => Err(format!("no such user '{name}'")),
        Some(a) if a.uid == 0 || a.system() => Err(format!("'{name}' is a system account and is not managed remotely")),
        Some(_) => Ok(()),
    }
}

async fn tool(prog: &str, args: &[&str]) -> (bool, String) {
    if !exec::which(prog) {
        return (false, format!("{prog} is not available on this host"));
    }
    match exec::run(prog, args, Duration::from_secs(120), true).await {
        Ok(o) => (o.success, if o.text.trim().is_empty() { "done".into() } else { o.text }),
        Err(e) => (false, e),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const PASSWD: &str = "root:x:0:0:root:/root:/bin/bash\ndaemon:x:1:1::/usr/sbin:/usr/sbin/nologin\nalice:x:1000:1000:Alice:/home/alice:/bin/bash\nbob:x:1001:1001::/home/bob:/bin/zsh\nnobody:x:65534:65534::/:/usr/sbin/nologin\nnixbld1:x:30001:30000::/var/empty:/sbin/nologin\n";
    const SHADOW: &str = "root:$6$x:19000:0:99999:7:::\nalice:$6$y:19000:0:99999:7:::\nbob:!$6$z:19000:0:99999:7::1:\n";
    const GROUP: &str = "root:x:0:\nsudo:x:27:alice\ndocker:x:998:alice,bob\n";

    #[test]
    fn privileged_groups_are_recognised() {
        for g in ["sudo", "WHEEL", "docker", "root", "adm"] {
            assert!(privileged_group(g), "{g}");
        }
        for g in ["developers", "www-data", "video", "users"] {
            assert!(!privileged_group(g), "{g}");
        }
    }

    #[tokio::test]
    async fn user_add_refuses_privileged_groups_by_default() {
        let none: Vec<String> = vec![];
        let p = Policy { allow_users: &none, deny_users: &none, allow_privileged_groups: false };
        let op = JobOp::UserAdd { name: "pkmtest-nobody-here".into(), shell: None, groups: vec!["sudo".into()], create_home: true };
        let (ok, m) = run(&op, &p).await;
        assert!(!ok && m.contains("administrative power"), "{m}");
    }

    #[test]
    fn parses_state() {
        let v = parse_accounts(PASSWD, SHADOW, GROUP, 20000);
        let names: Vec<&str> = v.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["root", "alice", "bob", "daemon", "nixbld1", "nobody"]); // ordinary accounts first, system ones last
        let alice = &v[1];
        assert!(!alice.locked && !alice.expired);
        assert_eq!(alice.groups, ["sudo", "docker"]);
        let bob = &v[2];
        assert!(bob.locked && bob.expired); // '!' hash and an expiry date in the past
        assert!(v[3].system() && v[4].system() && v[5].system() && !v[0].system());
    }

    #[test]
    fn future_expiry_is_not_disabled() {
        let v = parse_accounts("carl:x:1002:1002::/home/carl:/bin/sh\n", "carl:h:1:0:99999:7::25000:\n", "", 20000);
        assert!(!v[0].expired);
    }

    #[test]
    fn policy() {
        let deny = vec!["alice".to_string()];
        let p = Policy { allow_users: &[], deny_users: &deny, allow_privileged_groups: false };
        assert!(!p.permitted("alice") && p.permitted("bob"));
        let allow = vec!["bob".to_string()];
        let p = Policy { allow_users: &allow, deny_users: &[], allow_privileged_groups: false };
        assert!(p.permitted("bob") && !p.permitted("carl"));
    }
}
