//! Shared protocol types and validation for the pubkey-manager server and agent.

use base64::{engine::general_purpose::STANDARD, Engine};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

// ---------------------------------------------------------------- protocol

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterRequest {
    /// Shared enrollment secret; only needed when the agent has no valid host token.
    pub enroll_token: Option<String>,
    /// Stable identity of the machine (/etc/machine-id).
    pub machine_id: String,
    pub hostname: String,
    pub ips: Vec<String>,
    pub agent_version: String,
    /// True when the agent's config.toml defines an `update_command`.
    #[serde(default)]
    pub can_update: bool,
    /// What this agent is configured to let the server do (see `Capabilities`).
    #[serde(default)]
    pub caps: Capabilities,
}

/// Optional features an agent offers. Every one is switched on only by the agent's own
/// config.toml, so a compromised server cannot enable a feature on a host.
#[derive(Debug, Serialize, Deserialize, Default, Clone, PartialEq)]
pub struct Capabilities {
    /// Package manager in use ("apt", "dnf", "yum", "pacman", "zypper", "apk"), if package
    /// management is enabled and a supported manager was found.
    #[serde(default)]
    pub packages: Option<String>,
    #[serde(default)]
    pub services: bool,
    #[serde(default)]
    pub users: bool,
    /// Seconds between metric samples (0 = the agent sends none).
    #[serde(default)]
    pub metrics_secs: u64,
    /// PRETTY_NAME from /etc/os-release.
    #[serde(default)]
    pub os: String,
    /// How many past update runs' output the server should keep for this host (0 = none).
    #[serde(default)]
    pub update_keep: u32,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct RegisterResponse {
    pub host_id: i64,
    /// Present only when a new per-host token was issued; the agent must persist it.
    pub token: Option<String>,
}

/// What a host should have installed: unix user -> list of public keys.
#[derive(Debug, Serialize, Deserialize, PartialEq, Eq, Clone)]
pub struct DesiredState {
    pub revision: String,
    pub users: BTreeMap<String, Vec<String>>,
}

impl DesiredState {
    pub fn new(users: BTreeMap<String, Vec<String>>) -> Self {
        let canonical = serde_json::to_string(&users).expect("serialize");
        let revision = sha256_hex(&canonical)[..16].to_string();
        Self { revision, users }
    }
}

#[derive(Debug, Serialize, Deserialize)]
pub struct UserResult {
    pub user: String,
    pub ok: bool,
    pub message: String,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct SyncReport {
    pub revision: String,
    pub results: Vec<UserResult>,
}

/// Messages pushed from the server to a connected agent over the WebSocket.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ServerMessage {
    /// Desired state may have changed: fetch it and re-apply.
    Update,
    /// Run the agent's own locally configured `update_command` (never a command from the server).
    RunUpdate,
    /// Run one typed management operation and report its result to /agent/v1/job-result.
    Job { id: i64, op: JobOp },
}

/// Messages an agent sends to the server over the WebSocket.
#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase")]
pub enum ClientMessage {
    Metrics(MetricsSample),
    /// Current identity, sent on every (re)connect and whenever the IP addresses change, so the
    /// server's host list stays accurate without the server ever asking.
    Hello(Hello),
}

#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct Hello {
    pub hostname: String,
    pub ips: Vec<String>,
    pub agent_version: String,
}

/// One resource sample. Rates are averages since the previous sample.
#[derive(Debug, Serialize, Deserialize, Clone, Default)]
pub struct MetricsSample {
    pub cpu_pct: f64,
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub load1: f64,
    pub disk_read_bps: u64,
    pub disk_write_bps: u64,
    pub net_rx_bps: u64,
    pub net_tx_bps: u64,
    pub fs_total: u64,
    pub fs_used: u64,
    pub uptime_secs: u64,
}

#[derive(Debug, Serialize, Deserialize, Clone, Copy, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ServiceActionKind {
    Start,
    Stop,
    Restart,
    Reload,
    Enable,
    Disable,
    Status,
}

impl ServiceActionKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Start => "start",
            Self::Stop => "stop",
            Self::Restart => "restart",
            Self::Reload => "reload",
            Self::Enable => "enable",
            Self::Disable => "disable",
            Self::Status => "status",
        }
    }
}

/// A management operation. Always typed and validated: the server can never send a shell
/// command, only one of these.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum JobOp {
    PkgInstall { names: Vec<String> },
    PkgRemove { names: Vec<String>, #[serde(default)] purge: bool },
    PkgList,
    ServiceList,
    ServiceAction { name: String, action: ServiceActionKind },
    UserList,
    UserAdd {
        name: String,
        #[serde(default)]
        shell: Option<String>,
        #[serde(default)]
        groups: Vec<String>,
        #[serde(default = "yes")]
        create_home: bool,
    },
    UserRemove { name: String, #[serde(default)] remove_home: bool, #[serde(default)] force: bool },
    UserDisable { name: String },
    UserEnable { name: String },
}

fn yes() -> bool {
    true
}

impl JobOp {
    /// Which agent feature must be enabled: "packages" | "services" | "users".
    pub fn feature(&self) -> &'static str {
        match self {
            Self::PkgInstall { .. } | Self::PkgRemove { .. } | Self::PkgList => "packages",
            Self::ServiceList | Self::ServiceAction { .. } => "services",
            _ => "users",
        }
    }

    /// Operations that only read state and return JSON (so a viewer account may run them).
    pub fn is_list(&self) -> bool {
        matches!(self, Self::PkgList | Self::ServiceList | Self::UserList)
    }

    pub fn summary(&self) -> String {
        match self {
            Self::PkgInstall { names } => format!("install {}", names.join(" ")),
            Self::PkgRemove { names, purge } => format!("{} {}", if *purge { "purge" } else { "remove" }, names.join(" ")),
            Self::PkgList => "list packages".into(),
            Self::ServiceList => "list services".into(),
            Self::ServiceAction { name, action } => format!("{} {}", action.as_str(), name),
            Self::UserList => "list users".into(),
            Self::UserAdd { name, .. } => format!("add user {name}"),
            Self::UserRemove { name, remove_home, .. } => format!("remove user {name}{}", if *remove_home { " (and home)" } else { "" }),
            Self::UserDisable { name } => format!("disable user {name}"),
            Self::UserEnable { name } => format!("enable user {name}"),
        }
    }

    /// Check every field. Used by the server before sending and again by the agent before running.
    pub fn validate(&self) -> Result<(), String> {
        match self {
            Self::PkgInstall { names } | Self::PkgRemove { names, .. } => {
                if names.is_empty() || names.len() > 50 {
                    return Err("give between 1 and 50 package names".into());
                }
                names.iter().try_for_each(|n| validate_package_name(n))
            }
            Self::PkgList | Self::ServiceList | Self::UserList => Ok(()),
            Self::ServiceAction { name, .. } => validate_service_name(name),
            Self::UserAdd { name, shell, groups, .. } => {
                validate_unix_user(name)?;
                if let Some(sh) = shell {
                    if !sh.starts_with('/') || sh.len() > 100 || sh.chars().any(|c| c.is_whitespace() || c.is_control() || c == ':') {
                        return Err(format!("invalid shell '{sh}'"));
                    }
                }
                if groups.len() > 20 {
                    return Err("too many groups".into());
                }
                groups.iter().try_for_each(|g| validate_unix_user(g))
            }
            Self::UserRemove { name, .. } | Self::UserDisable { name } | Self::UserEnable { name } => validate_unix_user(name),
        }
    }
}

/// Outcome of a `Job`, posted by the agent.
#[derive(Debug, Serialize, Deserialize)]
pub struct JobResult {
    pub id: i64,
    pub ok: bool,
    /// Combined output (tail-truncated by the agent) or, for list operations, a JSON document.
    pub output: String,
}

pub fn validate_package_name(n: &str) -> Result<(), String> {
    let b = n.as_bytes();
    // A trailing '-' is refused because `apt-get install foo-` means "REMOVE foo", which would turn
    // an install into a removal that skips the protected-package check.
    let ok = !b.is_empty()
        && b.len() <= 100
        && b[0].is_ascii_alphanumeric()
        && !n.ends_with('-')
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"+._:@-".contains(c));
    if ok { Ok(()) } else { Err(format!("invalid package name '{n}'")) }
}

/// A systemd unit name such as `nginx`, `nginx.service` or `getty@tty1.service`.
pub fn validate_service_name(n: &str) -> Result<(), String> {
    let b = n.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 100
        && b[0].is_ascii_alphanumeric()
        && b.iter().all(|c| c.is_ascii_alphanumeric() || b"@:._-\\".contains(c))
        && !n.contains("..");
    if ok { Ok(()) } else { Err(format!("invalid service name '{n}'")) }
}

/// Outcome of a locally run update command, sent by the agent after it finishes
/// (or, if the host rebooted, after it comes back).
#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateResult {
    pub ok: bool,
    pub detail: String,
    /// Everything the update command printed (tail-truncated). `None` when this agent keeps no output.
    #[serde(default)]
    pub output: Option<String>,
}

// -------------------------------------------------------------- validation

pub fn sha256_hex(s: &str) -> String {
    sha256_hex_bytes(s.as_bytes())
}

pub fn sha256_hex_bytes(b: &[u8]) -> String {
    Sha256::digest(b).iter().map(|b| format!("{b:02x}")).collect()
}

/// Normalise a user-supplied SHA-256 fingerprint ("AB:CD:..", "abcd..", with
/// optional "sha256:" prefix) to 64 lowercase hex chars.
pub fn parse_fingerprint(s: &str) -> Result<String, String> {
    let t = s.trim().trim_start_matches("sha256:").trim_start_matches("SHA256:");
    let hex: String = t.chars().filter(|c| *c != ':' && !c.is_whitespace()).collect::<String>().to_lowercase();
    if hex.len() == 64 && hex.chars().all(|c| c.is_ascii_hexdigit()) {
        Ok(hex)
    } else {
        Err("fingerprint must be 64 hex characters (SHA-256 of the DER certificate)".into())
    }
}

const KEY_TYPES: &[&str] = &[
    "ssh-ed25519",
    "ssh-rsa",
    "ecdsa-sha2-nistp256",
    "ecdsa-sha2-nistp384",
    "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com",
    "sk-ecdsa-sha2-nistp256@openssh.com",
];

/// Validate a single OpenSSH public key line and return it normalised
/// (`type base64 [comment]`). Options such as `command="..."` are rejected on
/// purpose: the key must be a bare key, so a grant can never smuggle in forced
/// commands or other authorized_keys options.
pub fn validate_public_key(input: &str) -> Result<String, String> {
    let line = input.trim();
    if line.is_empty() {
        return Err("empty key".into());
    }
    if line.chars().any(|c| c.is_control()) {
        return Err("key must be a single line without control characters".into());
    }
    let mut parts = line.splitn(3, char::is_whitespace);
    let ktype = parts.next().unwrap_or_default();
    let blob = parts.next().unwrap_or_default().trim();
    let comment = parts.next().unwrap_or_default().trim();

    if !KEY_TYPES.contains(&ktype) {
        return Err(format!("unsupported or malformed key type '{ktype}' (options are not allowed)"));
    }
    let raw = STANDARD
        .decode(blob)
        .map_err(|_| "key body is not valid base64".to_string())?;
    // The decoded blob starts with a length-prefixed copy of the key type.
    if raw.len() < 4 {
        return Err("key body too short".into());
    }
    let n = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]) as usize;
    if raw.len() < 4 + n || &raw[4..4 + n] != ktype.as_bytes() {
        return Err("key body does not match declared key type".into());
    }
    Ok(if comment.is_empty() {
        format!("{ktype} {blob}")
    } else {
        format!("{ktype} {blob} {comment}")
    })
}

/// POSIX-ish portable username check (also blocks path tricks like `../x`).
pub fn validate_unix_user(name: &str) -> Result<(), String> {
    let b = name.as_bytes();
    let ok = !b.is_empty()
        && b.len() <= 32
        && (b[0].is_ascii_lowercase() || b[0] == b'_')
        && b.iter().enumerate().all(|(i, c)| {
            c.is_ascii_lowercase()
                || c.is_ascii_digit()
                || *c == b'_'
                || *c == b'-'
                || (*c == b'$' && i == b.len() - 1)
        });
    if ok {
        Ok(())
    } else {
        Err(format!("invalid unix username '{name}'"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl alice@laptop";

    #[test]
    fn accepts_valid_key() {
        assert_eq!(validate_public_key(ED).unwrap(), ED);
        assert!(validate_public_key("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl").is_ok());
    }

    #[test]
    fn rejects_options_and_garbage() {
        assert!(validate_public_key(&format!("command=\"rm -rf /\" {ED}")).is_err());
        assert!(validate_public_key(&format!("{ED}\nssh-rsa AAAA")).is_err());
        assert!(validate_public_key("ssh-ed25519 !!!").is_err());
        assert!(validate_public_key("ssh-rsa AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl").is_err());
        assert!(validate_public_key("").is_err());
    }

    #[test]
    fn usernames() {
        for ok in ["root", "alice", "deploy-1", "_apt", "svc$"] {
            assert!(validate_unix_user(ok).is_ok(), "{ok}");
        }
        for bad in ["", "../etc", "Alice", "a b", "1abc", "a/b", &"x".repeat(33)] {
            assert!(validate_unix_user(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn job_validation() {
        let ok = |op: JobOp| op.validate().is_ok();
        assert!(ok(JobOp::PkgInstall { names: vec!["nginx".into(), "libstdc++6".into(), "python3.12".into()] }));
        assert!(!ok(JobOp::PkgInstall { names: vec!["-y".into()] }));
        assert!(!ok(JobOp::PkgInstall { names: vec!["a b".into()] }));
        assert!(!ok(JobOp::PkgRemove { names: vec![], purge: false }));
        assert!(!ok(JobOp::PkgInstall { names: vec!["x;rm".into()] }));
        assert!(ok(JobOp::ServiceAction { name: "getty@tty1.service".into(), action: ServiceActionKind::Restart }));
        assert!(!ok(JobOp::ServiceAction { name: "../x".into(), action: ServiceActionKind::Stop }));
        assert!(!ok(JobOp::ServiceAction { name: "--now".into(), action: ServiceActionKind::Enable }));
        assert!(ok(JobOp::UserAdd { name: "bob".into(), shell: Some("/bin/bash".into()), groups: vec!["wheel".into()], create_home: true }));
        assert!(!ok(JobOp::UserAdd { name: "bob".into(), shell: Some("/bin/bash -c x".into()), groups: vec![], create_home: true }));
        assert!(!ok(JobOp::UserAdd { name: "Bob".into(), shell: None, groups: vec![], create_home: true }));
    }

    #[test]
    fn package_names_cannot_smuggle_apt_remove_syntax() {
        assert!(validate_package_name("sudo-").is_err());
        assert!(validate_package_name("g++").is_ok());
        assert!(validate_package_name("libstdc++-12-dev").is_ok());
        assert!(validate_package_name("libc6:i386").is_ok());
        assert!(validate_package_name("-y").is_err());
    }

    #[test]
    fn client_message_shapes() {
        let h = ClientMessage::Hello(Hello { hostname: "a".into(), ips: vec!["10.0.0.1".into()], agent_version: "1".into() });
        let j = serde_json::to_string(&h).unwrap();
        assert!(j.contains("\"type\":\"hello\""), "{j}");
        assert!(matches!(serde_json::from_str::<ClientMessage>(&j).unwrap(), ClientMessage::Hello(_)));
        let m = serde_json::to_string(&ClientMessage::Metrics(MetricsSample::default())).unwrap();
        assert!(matches!(serde_json::from_str::<ClientMessage>(&m).unwrap(), ClientMessage::Metrics(_)));
    }

    #[test]
    fn job_json_shape() {
        let m = ServerMessage::Job { id: 3, op: JobOp::PkgRemove { names: vec!["nano".into()], purge: true } };
        let j = serde_json::to_string(&m).unwrap();
        assert!(j.contains("\"type\":\"job\"") && j.contains("\"op\":\"pkg_remove\""), "{j}");
        assert!(matches!(serde_json::from_str::<ServerMessage>(&j).unwrap(), ServerMessage::Job { id: 3, .. }));
        let u: JobOp = serde_json::from_str(r#"{"op":"user_add","name":"x"}"#).unwrap();
        assert!(matches!(u, JobOp::UserAdd { create_home: true, .. }));
    }

    #[test]
    fn fingerprints() {
        let h = sha256_hex_bytes(b"x");
        let colon: Vec<String> = h.as_bytes().chunks(2).map(|c| String::from_utf8_lossy(c).to_uppercase()).collect();
        assert_eq!(parse_fingerprint(&colon.join(":")).unwrap(), h);
        assert_eq!(parse_fingerprint(&format!("sha256:{h}")).unwrap(), h);
        assert!(parse_fingerprint("abcd").is_err());
    }

    #[test]
    fn revision_is_stable() {
        let mut m = BTreeMap::new();
        m.insert("a".to_string(), vec!["k".to_string()]);
        assert_eq!(DesiredState::new(m.clone()).revision, DesiredState::new(m).revision);
    }
}
