//! Safe maintenance of a user's authorized_keys.
//!
//! For every user the server mentions, the file is REPLACED with exactly the
//! keys the server sent: anything not on the list is removed. (Users the server
//! has never mentioned are never touched.)

use std::{
    fs,
    io::Write,
    os::unix::fs::{chown, DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

/// First line of every file the agent writes; also tells us the file is already ours.
pub const HEADER: &str = "# Managed by pubkey-manager. Keys not on the server's list are removed; local edits are overwritten.";

/// Name of the one-time backup made when the agent first replaces a file that
/// contained anything other than what it would write itself.
pub const BACKUP: &str = "authorized_keys.pre-pubkey-manager";

pub struct UserInfo {
    pub uid: u32,
    pub gid: u32,
    pub home: PathBuf,
}

/// The complete file content for `keys`. Nothing from any previous file survives.
pub fn render(keys: &[String]) -> String {
    std::iter::once(HEADER).chain(keys.iter().map(String::as_str)).collect::<Vec<_>>().join("\n") + "\n"
}

/// Number of key lines (non-blank, non-comment) in an existing file; used to decide
/// whether a one-time backup is worthwhile before it gets overwritten.
fn foreign_keys(existing: &str) -> usize {
    existing.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).count()
}

/// Look up a user via NSS (`getent passwd`), so LDAP/SSSD users work too.
pub fn lookup_user(name: &str) -> Result<UserInfo, String> {
    let out = std::process::Command::new("getent")
        .args(["passwd", name])
        .output()
        .map_err(|e| format!("getent failed: {e}"))?;
    if !out.status.success() {
        return Err(format!("user '{name}' does not exist on this host"));
    }
    let line = String::from_utf8_lossy(&out.stdout);
    let f: Vec<&str> = line.trim().split(':').collect();
    if f.len() < 6 {
        return Err("malformed passwd entry".into());
    }
    Ok(UserInfo {
        uid: f[2].parse().map_err(|_| "bad uid")?,
        gid: f[3].parse().map_err(|_| "bad gid")?,
        home: PathBuf::from(f[5]),
    })
}

fn is_real_dir(p: &Path) -> Result<bool, String> {
    match fs::symlink_metadata(p) {
        Ok(m) if m.file_type().is_symlink() => Err(format!("{} is a symlink; refusing", p.display())),
        Ok(m) if m.is_dir() => Ok(true),
        Ok(_) => Err(format!("{} exists but is not a directory", p.display())),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(e.to_string()),
    }
}

/// Make `keys` the complete contents of the user's authorized_keys. Returns a short status.
///
/// Hardening: refuses symlinked `.ssh` / `authorized_keys` (this runs as root
/// inside a user-writable directory), writes via an O_EXCL temp file + rename,
/// and forces mode 0600 / correct ownership.
pub fn apply_user(user: &UserInfo, keys: &[String]) -> Result<String, String> {
    let ssh = user.home.join(".ssh");
    let target = ssh.join("authorized_keys");

    if !is_real_dir(&user.home)? {
        return if keys.is_empty() { Ok("no home directory; nothing to remove".into()) } else { Err(format!("home {} does not exist", user.home.display())) };
    }
    if !is_real_dir(&ssh)? {
        if keys.is_empty() {
            return Ok("nothing to remove".into());
        }
        fs::DirBuilder::new().mode(0o700).create(&ssh).map_err(|e| format!("create .ssh: {e}"))?;
        chown(&ssh, Some(user.uid), Some(user.gid)).map_err(|e| format!("chown .ssh: {e}"))?;
    }

    let existing = match fs::symlink_metadata(&target) {
        Ok(m) if m.file_type().is_symlink() => return Err("authorized_keys is a symlink; refusing".into()),
        Ok(_) => fs::read_to_string(&target).map_err(|e| format!("read: {e}"))?,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e.to_string()),
    };
    if keys.is_empty() && existing.is_empty() && !target.exists() {
        return Ok("nothing to do".into());
    }
    let updated = render(keys);
    if updated == existing {
        return Ok("unchanged".into());
    }
    // First takeover of a file with foreign content: keep a copy so nothing is lost for good.
    let removed = foreign_keys(&existing);
    let backup = ssh.join(BACKUP);
    if removed > 0 && !backup.exists() {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&backup).map_err(|e| format!("backup: {e}"))?;
        f.write_all(existing.as_bytes()).map_err(|e| format!("backup: {e}"))?;
        chown(&backup, Some(user.uid), Some(user.gid)).map_err(|e| format!("backup chown: {e}"))?;
    }

    let tmp = ssh.join(format!(".authorized_keys.pkm-{}", std::process::id()));
    let _ = fs::remove_file(&tmp);
    let write = || -> std::io::Result<()> {
        let mut f = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        f.write_all(updated.as_bytes())?;
        f.sync_all()?;
        chown(&tmp, Some(user.uid), Some(user.gid))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o600))?;
        fs::rename(&tmp, &target)
    };
    write().map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("write: {e}")
    })?;
    Ok(format!("authorized_keys now holds exactly {} key(s); {removed} other entr{} removed", keys.len(), if removed == 1 { "y" } else { "ies" }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::MetadataExt;
    use std::path::PathBuf;

    fn k(n: &str) -> String {
        format!("ssh-ed25519 AAAA{n} c{n}")
    }

    #[test]
    fn render_is_exactly_header_plus_keys() {
        assert_eq!(render(&[k("1"), k("2")]), format!("{HEADER}\n{}\n{}\n", k("1"), k("2")));
        assert_eq!(render(&[]), format!("{HEADER}\n"));
    }

    fn setup(name: &str) -> (UserInfo, PathBuf) {
        let dir = std::env::temp_dir().join(format!("pkm-test-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        let me = fs::metadata(&dir).unwrap();
        (UserInfo { uid: me.uid(), gid: me.gid(), home: dir.clone() }, dir)
    }

    #[test]
    fn replaces_everything_not_on_the_list() {
        let (u, dir) = setup("replace");
        fs::create_dir_all(dir.join(".ssh")).unwrap();
        let p = dir.join(".ssh/authorized_keys");
        let old = format!("ssh-rsa MANUAL me\n# a comment\n{k1}\n", k1 = k("keep"));
        fs::write(&p, &old).unwrap();

        // server sends keep + new: the manual key must go, keep stays, new is added
        apply_user(&u, &[k("keep"), k("new")]).unwrap();
        let got = fs::read_to_string(&p).unwrap();
        assert_eq!(got, format!("{HEADER}\n{}\n{}\n", k("keep"), k("new")));
        assert!(!got.contains("MANUAL"));
        // one-time backup holds the original content
        assert_eq!(fs::read_to_string(dir.join(".ssh").join(BACKUP)).unwrap(), old);

        // dropping a key from the server's list removes it; backup is not overwritten
        apply_user(&u, &[k("new")]).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), format!("{HEADER}\n{}\n", k("new")));
        assert_eq!(fs::read_to_string(dir.join(".ssh").join(BACKUP)).unwrap(), old);

        // empty list => no keys at all remain
        apply_user(&u, &[]).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), format!("{HEADER}\n"));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn old_marker_block_and_hand_edits_are_wiped() {
        let (u, dir) = setup("legacy");
        fs::create_dir_all(dir.join(".ssh")).unwrap();
        let p = dir.join(".ssh/authorized_keys");
        fs::write(&p, format!("a-manual-key\n# BEGIN pubkey-manager\n{}\n# END pubkey-manager\n", k("old"))).unwrap();
        apply_user(&u, &[k("1")]).unwrap();
        assert_eq!(fs::read_to_string(&p).unwrap(), format!("{HEADER}\n{}\n", k("1")));
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn apply_writes_file_with_secure_mode_and_refuses_symlinks() {
        let (u, dir) = setup("mode");

        assert!(apply_user(&u, &[k("1")]).unwrap().contains("exactly 1 key(s)"));
        let p = dir.join(".ssh/authorized_keys");
        assert_eq!(fs::metadata(&p).unwrap().mode() & 0o777, 0o600);
        assert_eq!(fs::metadata(dir.join(".ssh")).unwrap().mode() & 0o777, 0o700);
        assert_eq!(apply_user(&u, &[k("1")]).unwrap(), "unchanged");
        assert!(!dir.join(".ssh").join(BACKUP).exists(), "no backup when nothing foreign was removed");

        fs::remove_file(&p).unwrap();
        std::os::unix::fs::symlink("/etc/passwd", &p).unwrap();
        assert!(apply_user(&u, &[k("2")]).is_err());
        fs::remove_dir_all(&dir).unwrap();
    }
}
