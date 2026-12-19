//! Safe maintenance of a user's authorized_keys.
//!
//! For every user the server mentions, the file is REPLACED with exactly the
//! keys the server sent: anything not on the list is removed. (Users the server
//! has never mentioned are never touched.)

use std::path::PathBuf;
#[cfg(test)]
use std::fs;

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

// The agent runs as root, but the directories it writes into belong to the (unprivileged) user,
// who can rename or replace anything inside them at any moment. Checking a path and then using
// that path would leave a window in which the user swaps `.ssh` for a symlink and has root write
// somewhere else. So everything below works relative to directory file descriptors opened with
// O_NOFOLLOW: once a directory is open, it stays that directory whatever happens to its name.

use std::{
    ffi::CString,
    fs::File,
    io::{Error, ErrorKind, Read},
    os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd},
};

fn cs(s: &str) -> std::io::Result<CString> {
    CString::new(s).map_err(|_| Error::new(ErrorKind::InvalidInput, "NUL in path"))
}

fn check(r: libc::c_int) -> std::io::Result<libc::c_int> {
    if r < 0 { Err(Error::last_os_error()) } else { Ok(r) }
}

/// Open a directory without following a symlink in the last component.
fn open_dir(dir: Option<RawFd>, name: &str) -> std::io::Result<OwnedFd> {
    let flags = libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC;
    let c = cs(name)?;
    let fd = match dir {
        Some(d) => unsafe { libc::openat(d, c.as_ptr(), flags) },
        None => unsafe { libc::open(c.as_ptr(), flags) },
    };
    check(fd).map(|fd| unsafe { OwnedFd::from_raw_fd(fd) })
}

fn open_file(dir: RawFd, name: &str, flags: libc::c_int, mode: u32) -> std::io::Result<File> {
    let c = cs(name)?;
    let fd = unsafe { libc::openat(dir, c.as_ptr(), flags | libc::O_NOFOLLOW | libc::O_CLOEXEC, mode as libc::c_uint) };
    check(fd).map(|fd| unsafe { File::from_raw_fd(fd) })
}

fn is_link_error(e: &Error) -> bool {
    matches!(e.raw_os_error(), Some(libc::ELOOP) | Some(libc::ENOTDIR))
}

fn fchown(fd: RawFd, uid: u32, gid: u32) -> std::io::Result<()> {
    check(unsafe { libc::fchown(fd, uid, gid) }).map(|_| ())
}

/// Make `keys` the complete contents of the user's authorized_keys. Returns a short status.
///
/// Hardening: refuses a symlinked home, `.ssh` or `authorized_keys`; all operations go through
/// directory file descriptors opened with O_NOFOLLOW (see above); the new file is written via an
/// O_EXCL temp file and renamed into place with mode 0600 and the user's ownership.
pub fn apply_user(user: &UserInfo, keys: &[String]) -> Result<String, String> {
    let home = match open_dir(None, &user.home.to_string_lossy()) {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return if keys.is_empty() { Ok("no home directory; nothing to remove".into()) } else { Err(format!("home {} does not exist", user.home.display())) };
        }
        Err(e) if is_link_error(&e) => return Err(format!("{} is a symlink or not a directory; refusing", user.home.display())),
        Err(e) => return Err(format!("open home: {e}")),
    };
    let ssh = match open_dir(Some(home.as_raw_fd()), ".ssh") {
        Ok(fd) => fd,
        Err(e) if e.kind() == ErrorKind::NotFound => {
            if keys.is_empty() {
                return Ok("nothing to remove".into());
            }
            let c = cs(".ssh").map_err(|e| e.to_string())?;
            check(unsafe { libc::mkdirat(home.as_raw_fd(), c.as_ptr(), 0o700) }).map_err(|e| format!("create .ssh: {e}"))?;
            let fd = open_dir(Some(home.as_raw_fd()), ".ssh").map_err(|e| format!("open .ssh: {e}"))?;
            fchown(fd.as_raw_fd(), user.uid, user.gid).map_err(|e| format!("chown .ssh: {e}"))?;
            fd
        }
        Err(e) if is_link_error(&e) => return Err(format!("{}/.ssh is a symlink or not a directory; refusing", user.home.display())),
        Err(e) => return Err(format!("open .ssh: {e}")),
    };
    let sshfd = ssh.as_raw_fd();

    let (existing, existed) = match open_file(sshfd, "authorized_keys", libc::O_RDONLY, 0) {
        Ok(mut f) => {
            if !f.metadata().map_err(|e| format!("read: {e}"))?.is_file() {
                return Err("authorized_keys is not a regular file; refusing".into());
            }
            let mut text = String::new();
            f.read_to_string(&mut text).map_err(|e| format!("read: {e}"))?;
            (text, true)
        }
        Err(e) if e.kind() == ErrorKind::NotFound => (String::new(), false),
        Err(e) if is_link_error(&e) => return Err("authorized_keys is a symlink; refusing".into()),
        Err(e) => return Err(format!("read: {e}")),
    };
    if keys.is_empty() && existing.is_empty() && !existed {
        return Ok("nothing to do".into());
    }
    let updated = render(keys);
    if updated == existing {
        return Ok("unchanged".into());
    }
    // First takeover of a file with foreign content: keep a copy so nothing is lost for good.
    let removed = foreign_keys(&existing);
    if removed > 0 {
        match open_file(sshfd, BACKUP, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600) {
            Ok(mut f) => {
                use std::io::Write;
                f.write_all(existing.as_bytes()).map_err(|e| format!("backup: {e}"))?;
                fchown(f.as_raw_fd(), user.uid, user.gid).map_err(|e| format!("backup chown: {e}"))?;
            }
            Err(e) if e.kind() == ErrorKind::AlreadyExists => {} // an earlier backup is kept
            Err(e) => return Err(format!("backup: {e}")),
        }
    }

    let tmp = format!(".authorized_keys.pkm-{}", std::process::id());
    let write = || -> std::io::Result<()> {
        use std::io::Write;
        let ctmp = cs(&tmp)?;
        unsafe { libc::unlinkat(sshfd, ctmp.as_ptr(), 0) };
        let mut f = open_file(sshfd, &tmp, libc::O_WRONLY | libc::O_CREAT | libc::O_EXCL, 0o600)?;
        f.write_all(updated.as_bytes())?;
        f.sync_all()?;
        fchown(f.as_raw_fd(), user.uid, user.gid)?;
        check(unsafe { libc::fchmod(f.as_raw_fd(), 0o600) })?;
        let target = cs("authorized_keys")?;
        check(unsafe { libc::renameat(sshfd, ctmp.as_ptr(), sshfd, target.as_ptr()) })?;
        Ok(())
    };
    write().map_err(|e| {
        if let Ok(c) = cs(&tmp) {
            unsafe { libc::unlinkat(sshfd, c.as_ptr(), 0) };
        }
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
    fn refuses_symlinked_ssh_dir_and_home() {
        let (u, dir) = setup("symdir");
        let elsewhere = dir.join("elsewhere");
        fs::create_dir_all(&elsewhere).unwrap();
        std::os::unix::fs::symlink(&elsewhere, dir.join(".ssh")).unwrap();
        let e = apply_user(&u, &[k("1")]).unwrap_err();
        assert!(e.contains("symlink"), "{e}");
        assert!(fs::read_dir(&elsewhere).unwrap().next().is_none(), "nothing may be written through the symlink");

        let real = dir.join("realhome");
        fs::create_dir_all(&real).unwrap();
        let link = dir.join("linkhome");
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let u2 = UserInfo { uid: u.uid, gid: u.gid, home: link };
        let e = apply_user(&u2, &[k("1")]).unwrap_err();
        assert!(e.contains("symlink"), "{e}");
        assert!(!real.join(".ssh").exists());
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
