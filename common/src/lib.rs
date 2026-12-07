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
}

/// Outcome of a locally run update command, sent by the agent after it finishes
/// (or, if the host rebooted, after it comes back).
#[derive(Debug, Serialize, Deserialize)]
pub struct UpdateResult {
    pub ok: bool,
    pub detail: String,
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
