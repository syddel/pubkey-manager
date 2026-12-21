//! Admin accounts, sessions, roles and the audit log.
//!
//! Two ways to authenticate to the admin API (both sent as `X-Admin-Token` or
//! `Authorization: Bearer`):
//!   * the break-glass `PKM_ADMIN_TOKEN` (always an admin, shown as "token"), and
//!   * a session token obtained from `POST /api/login` with a username and password.
//! Roles: `admin` (everything) and `viewer` (read-only: hosts, dashboard, listings).

use super::*;
use argon2::{
    password_hash::{phc::PasswordHash, PasswordHasher, PasswordVerifier},
    Argon2,
};

const SESSION_SECS: i64 = 12 * 3600;
const MAX_FAILS: u32 = 5;
pub const LOCKOUT_MS: i64 = 5 * 60 * 1000;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Admin,
    Viewer,
}

impl Role {
    pub fn as_str(self) -> &'static str {
        match self {
            Role::Admin => "admin",
            Role::Viewer => "viewer",
        }
    }
    fn parse(s: &str) -> Option<Role> {
        match s {
            "admin" => Some(Role::Admin),
            "viewer" => Some(Role::Viewer),
            _ => None,
        }
    }
}

#[derive(Clone, Debug)]
pub struct Actor {
    pub name: String,
    pub role: Role,
}

impl App {
    /// Who is calling? Any valid credential, whatever the role.
    pub fn can_view(&self, h: &HeaderMap) -> Result<Actor, ApiErr> {
        let supplied = h.get("x-admin-token").and_then(|v| v.to_str().ok()).or_else(|| bearer(h)).ok_or_else(unauthorized)?;
        let hash = sha256_hex(supplied);
        if hash == self.admin_hash {
            return Ok(Actor { name: "token".into(), role: Role::Admin });
        }
        let db = self.db.lk();
        let row: Option<(String, String)> = db
            .query_row(
                "SELECT a.username, a.role FROM sessions s JOIN admins a ON a.id = s.admin_id
                 WHERE s.token_hash = ? AND s.expires_at > ? AND a.disabled = 0",
                params![hash, now()],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .optional()
            .map_err(ise)?;
        match row.and_then(|(n, r)| Role::parse(&r).map(|role| Actor { name: n, role })) {
            Some(a) => Ok(a),
            None => Err(unauthorized()),
        }
    }

    /// Caller must be an admin (not merely a viewer).
    pub fn is_admin(&self, h: &HeaderMap) -> Result<Actor, ApiErr> {
        let a = self.can_view(h)?;
        if a.role == Role::Admin {
            Ok(a)
        } else {
            Err((StatusCode::FORBIDDEN, "this account is read-only".into()))
        }
    }

    pub fn audit(&self, who: &Actor, action: &str, target: &str, detail: &str) {
        let ip = CLIENT_IP.try_with(|i| i.clone()).unwrap_or_default();
        self.audit_raw(&who.name, action, target, detail, &ip);
    }

    pub fn audit_raw(&self, actor: &str, action: &str, target: &str, detail: &str, ip: &str) {
        // Some of these come from unauthenticated requests (a failed login's username), so every
        // field is cut to a small size: the log cannot be used to fill the disk.
        let cut = |s: &str, n: usize| s.chars().take(n).collect::<String>();
        let db = self.db.lk();
        let _ = db.execute(
            "INSERT INTO audit(ts_ms, actor, action, target, detail, ip) VALUES(?,?,?,?,?,?)",
            params![now_ms(), cut(actor, 64), cut(action, 64), cut(target, 200), cut(detail, 500), cut(ip, 64)],
        );
    }
}

fn hash_password(pw: &str) -> Result<String, ApiErr> {
    Argon2::default().hash_password(pw.as_bytes()).map(|h| h.to_string()).map_err(ise)
}

fn verify_password(pw: &str, stored: &str) -> bool {
    PasswordHash::new(stored).map(|p| Argon2::default().verify_password(pw.as_bytes(), &p).is_ok()).unwrap_or(false)
}

fn check_username(u: &str) -> Result<(), ApiErr> {
    let ok = !u.is_empty() && u.len() <= 32 && u.chars().all(|c| c.is_ascii_alphanumeric() || "._@-".contains(c));
    if ok && u != "token" { Ok(()) } else { Err(bad("username must be 1-32 characters from A-Z a-z 0-9 . _ @ - (and not \"token\")")) }
}

fn check_password(p: &str) -> Result<(), ApiErr> {
    if p.chars().count() < 10 || p.len() > 200 { Err(bad("password must be at least 10 characters")) } else { Ok(()) }
}

// ----------------------------------------------------------------- login

#[derive(Deserialize)]
pub struct LoginReq {
    username: String,
    password: String,
}

pub async fn login(State(app): St, ConnectInfo(peer): ConnectInfo<SocketAddr>, headers: HeaderMap, Json(req): Json<LoginReq>) -> ApiResult<Value> {
    let ip = client_ip(&app, &headers, peer);
    // Real usernames and passwords are short. Refusing long ones early means nothing large is
    // hashed, stored or logged on behalf of an unauthenticated caller.
    if req.username.len() > 64 || req.password.len() > 1024 {
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        return Err(unauthorized());
    }
    // Failures are counted per (username, client address): someone elsewhere cannot lock you out.
    let key = format!("{}|{}", req.username.to_lowercase(), ip);
    {
        let fails = app.login_fail.lk();
        if let Some((n, last)) = fails.get(&key) {
            if *n >= MAX_FAILS && now_ms() - *last < LOCKOUT_MS {
                return Err((StatusCode::TOO_MANY_REQUESTS, "too many failed attempts; try again in a few minutes".into()));
            }
        }
    }
    let row: Option<(i64, String, String, i64)> = {
        let db = app.db.lk();
        db.query_row("SELECT id, pw_hash, role, disabled FROM admins WHERE username = ?", [&req.username], |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?)))
            .optional()
            .map_err(ise)?
    };
    // Always hash, so an unknown user costs the same as a wrong password.
    let stored = row.as_ref().map(|r| r.1.clone()).unwrap_or_else(|| dummy_hash().to_string());
    let pw = req.password.clone();
    let _permit = match tokio::time::timeout(std::time::Duration::from_secs(10), app.hash_sem.acquire()).await {
        Ok(Ok(p)) => p,
        _ => return Err((StatusCode::SERVICE_UNAVAILABLE, "server busy; try again".into())),
    };
    let ok = tokio::task::spawn_blocking(move || verify_password(&pw, &stored)).await.unwrap_or(false);
    drop(_permit);
    let valid = match &row {
        Some((_, _, _, disabled)) => ok && *disabled == 0,
        None => false,
    };
    if !valid {
        {
            let now = now_ms();
            let mut fails = app.login_fail.lk();
            if fails.len() > 10_000 {
                fails.retain(|_, (_, last)| now - *last < LOCKOUT_MS);
                if fails.len() > 10_000 {
                    fails.clear();
                }
            }
            let e = fails.entry(key).or_insert((0, now));
            if now - e.1 >= LOCKOUT_MS {
                e.0 = 0; // old failures expire
            }
            e.0 += 1;
            e.1 = now;
        }
        app.audit_raw(&req.username, "login.failed", "", "", &ip);
        tokio::time::sleep(std::time::Duration::from_millis(400)).await;
        return Err(unauthorized());
    }
    let (id, _, role, _) = row.unwrap();
    app.login_fail.lk().remove(&key);
    let token = random_token();
    let expires = now() + SESSION_SECS;
    {
        let db = app.db.lk();
        db.execute("DELETE FROM sessions WHERE expires_at < ?", [now()]).map_err(ise)?;
        db.execute("INSERT INTO sessions(token_hash, admin_id, expires_at) VALUES(?,?,?)", params![sha256_hex(&token), id, expires]).map_err(ise)?;
        db.execute("UPDATE admins SET last_login = ? WHERE id = ?", params![now(), id]).map_err(ise)?;
    }
    app.audit_raw(&req.username, "login", "", "", &ip);
    Ok(Json(json!({"token": token, "username": req.username, "role": role, "expires_at": expires})))
}

/// A real hash of a throw-away password, used to equalise timing for unknown users.
fn dummy_hash() -> &'static str {
    static H: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    H.get_or_init(|| hash_password("timing-equaliser-not-a-real-password").unwrap_or_default())
}

pub async fn logout(State(app): St, headers: HeaderMap) -> ApiResult<Value> {
    if let Some(t) = headers.get("x-admin-token").and_then(|v| v.to_str().ok()).or_else(|| bearer(&headers)) {
        app.db.lk().execute("DELETE FROM sessions WHERE token_hash = ?", [sha256_hex(t)]).map_err(ise)?;
    }
    Ok(Json(json!({"ok": true})))
}

pub async fn me(State(app): St, h: HeaderMap) -> ApiResult<Value> {
    let a = app.can_view(&h)?;
    // The version is only shown to signed-in users, not to anyone who can reach the login page.
    Ok(Json(json!({"username": a.name, "role": a.role.as_str(), "version": env!("CARGO_PKG_VERSION")})))
}

#[derive(Deserialize)]
pub struct PwChange {
    current: String,
    new: String,
}

pub async fn change_own_password(State(app): St, h: HeaderMap, Json(r): Json<PwChange>) -> ApiResult<Value> {
    let a = app.can_view(&h)?;
    if a.name == "token" {
        return Err(bad("the admin token has no password; change PKM_ADMIN_TOKEN instead"));
    }
    check_password(&r.new)?;
    let (id, stored): (i64, String) = app
        .db
        .lk()
        .query_row("SELECT id, pw_hash FROM admins WHERE username = ?", [&a.name], |x| Ok((x.get(0)?, x.get(1)?)))
        .map_err(ise)?;
    let cur = r.current.clone();
    if !tokio::task::spawn_blocking(move || verify_password(&cur, &stored)).await.unwrap_or(false) {
        return Err(bad("current password is wrong"));
    }
    let newpw = r.new.clone();
    let hash = tokio::task::spawn_blocking(move || hash_password(&newpw)).await.map_err(ise)??;
    let db = app.db.lk();
    db.execute("UPDATE admins SET pw_hash = ? WHERE id = ?", params![hash, id]).map_err(ise)?;
    drop(db);
    app.audit(&a, "account.password", &a.name, "own password changed");
    Ok(Json(json!({"ok": true})))
}

// -------------------------------------------------------- account admin

#[derive(Serialize)]
pub struct AdminView {
    id: i64,
    username: String,
    role: String,
    disabled: bool,
    created_at: i64,
    last_login: Option<i64>,
}

pub async fn list_admins(State(app): St, h: HeaderMap) -> ApiResult<Vec<AdminView>> {
    app.is_admin(&h)?;
    let db = app.db.lk();
    let mut st = db.prepare("SELECT id, username, role, disabled, created_at, last_login FROM admins ORDER BY username").map_err(ise)?;
    let v = st
        .query_map([], |r| Ok(AdminView { id: r.get(0)?, username: r.get(1)?, role: r.get(2)?, disabled: r.get::<_, i64>(3)? != 0, created_at: r.get(4)?, last_login: r.get(5)? }))
        .map_err(ise)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ise)?;
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct NewAdmin {
    username: String,
    password: String,
    #[serde(default = "default_role")]
    role: String,
}
fn default_role() -> String {
    "admin".into()
}

pub async fn add_admin(State(app): St, h: HeaderMap, Json(n): Json<NewAdmin>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    check_username(&n.username)?;
    check_password(&n.password)?;
    let role = Role::parse(&n.role).ok_or_else(|| bad("role must be admin or viewer"))?;
    let pw = n.password.clone();
    let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.map_err(ise)??;
    let res = {
        let db = app.db.lk();
        db.execute(
            "INSERT INTO admins(username, pw_hash, role, created_at) VALUES(?,?,?,?)",
            params![n.username, hash, role.as_str(), now()],
        )
    };
    match res {
        Ok(_) => {
            app.audit(&who, "account.add", &n.username, role.as_str());
            Ok(Json(json!({"ok": true})))
        }
        Err(rusqlite::Error::SqliteFailure(e, _)) if e.code == rusqlite::ErrorCode::ConstraintViolation => {
            Err((StatusCode::CONFLICT, "that username already exists".into()))
        }
        Err(e) => Err(ise(e)),
    }
}

#[derive(Deserialize)]
pub struct EditAdmin {
    password: Option<String>,
    role: Option<String>,
    disabled: Option<bool>,
}

pub async fn edit_admin(State(app): St, h: HeaderMap, Path(id): Path<i64>, Json(e): Json<EditAdmin>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    let name: String = app
        .db
        .lk()
        .query_row("SELECT username FROM admins WHERE id = ?", [id], |r| r.get(0))
        .optional()
        .map_err(ise)?
        .ok_or((StatusCode::NOT_FOUND, "no such account".into()))?;
    let is_self = name.eq_ignore_ascii_case(&who.name);
    if is_self && (e.disabled == Some(true) || e.role.as_deref().map_or(false, |r| r != "admin")) {
        return Err(bad("you cannot disable or demote your own account"));
    }
    let mut changes = vec![];
    if let Some(pw) = &e.password {
        check_password(pw)?;
        let pw = pw.clone();
        let hash = tokio::task::spawn_blocking(move || hash_password(&pw)).await.map_err(ise)??;
        app.db.lk().execute("UPDATE admins SET pw_hash = ? WHERE id = ?", params![hash, id]).map_err(ise)?;
        changes.push("password");
    }
    if let Some(r) = &e.role {
        let role = Role::parse(r).ok_or_else(|| bad("role must be admin or viewer"))?;
        app.db.lk().execute("UPDATE admins SET role = ? WHERE id = ?", params![role.as_str(), id]).map_err(ise)?;
        changes.push("role");
    }
    if let Some(d) = e.disabled {
        app.db.lk().execute("UPDATE admins SET disabled = ? WHERE id = ?", params![d, id]).map_err(ise)?;
        changes.push(if d { "disabled" } else { "enabled" });
    }
    if e.password.is_some() || e.disabled == Some(true) {
        app.db.lk().execute("DELETE FROM sessions WHERE admin_id = ?", [id]).map_err(ise)?; // sign them out
    }
    app.audit(&who, "account.edit", &name, &changes.join(", "));
    Ok(Json(json!({"ok": true})))
}

pub async fn delete_admin(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<Value> {
    let who = app.is_admin(&h)?;
    let name: String = app
        .db
        .lk()
        .query_row("SELECT username FROM admins WHERE id = ?", [id], |r| r.get(0))
        .optional()
        .map_err(ise)?
        .ok_or((StatusCode::NOT_FOUND, "no such account".into()))?;
    if name.eq_ignore_ascii_case(&who.name) {
        return Err(bad("you cannot delete your own account"));
    }
    {
        let db = app.db.lk();
        db.execute("DELETE FROM sessions WHERE admin_id = ?", [id]).map_err(ise)?;
        db.execute("DELETE FROM admins WHERE id = ?", [id]).map_err(ise)?;
    }
    app.audit(&who, "account.delete", &name, "");
    Ok(Json(json!({"ok": true})))
}

// ------------------------------------------------------------- audit log

#[derive(Deserialize)]
pub struct AuditQuery {
    limit: Option<i64>,
}

pub async fn list_audit(State(app): St, h: HeaderMap, axum::extract::Query(q): axum::extract::Query<AuditQuery>) -> ApiResult<Vec<Value>> {
    app.is_admin(&h)?;
    let limit = q.limit.unwrap_or(300).clamp(1, 2000);
    let db = app.db.lk();
    let mut st = db.prepare("SELECT ts_ms, actor, action, target, detail, ip FROM audit ORDER BY id DESC LIMIT ?").map_err(ise)?;
    let v = st
        .query_map([limit], |r| {
            Ok(json!({"ts_ms": r.get::<_, i64>(0)?, "actor": r.get::<_, String>(1)?, "action": r.get::<_, String>(2)?,
                      "target": r.get::<_, String>(3)?, "detail": r.get::<_, String>(4)?, "ip": r.get::<_, String>(5)?}))
        })
        .map_err(ise)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ise)?;
    Ok(Json(v))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn password_roundtrip() {
        let h = hash_password("correct horse battery").unwrap();
        assert!(verify_password("correct horse battery", &h));
        assert!(!verify_password("wrong password!!", &h));
        assert!(!verify_password("x", "not a hash"));
    }

    #[test]
    fn dummy_hash_parses_and_rejects() {
        // Must be parseable, otherwise unknown users would return faster than known ones.
        assert!(PasswordHash::new(dummy_hash()).is_ok());
        assert!(!verify_password("anything-at-all", dummy_hash()));
    }

    #[test]
    fn input_checks() {
        assert!(check_username("alice.smith@corp").is_ok());
        assert!(check_username("token").is_err());
        assert!(check_username("a b").is_err());
        assert!(check_password("short").is_err());
        assert!(check_password("long enough pw").is_ok());
    }
}
