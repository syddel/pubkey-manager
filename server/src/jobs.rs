//! Management jobs (packages, services, users): the server sends a typed `JobOp` to a
//! connected agent over the existing WebSocket; the agent runs it and POSTs the result.

use super::*;

/// A job that has not reported back within this long is shown as failed.
const JOB_TIMEOUT_MS: i64 = 70 * 60 * 1000;
/// Output kept per job.
const MAX_OUTPUT: usize = 1_000_000;

fn effective_status(status: &str, created_ms: i64, now_ms: i64) -> &'static str {
    match status {
        "ok" => "ok",
        "failed" => "failed",
        _ if now_ms - created_ms > JOB_TIMEOUT_MS => "failed",
        _ => "running",
    }
}

#[derive(Deserialize)]
pub struct NewJob {
    host_ids: Vec<i64>,
    op: JobOp,
}

pub async fn create_jobs(State(app): St, h: HeaderMap, Json(req): Json<NewJob>) -> ApiResult<Value> {
    // Listing state is read-only, so viewers may do it; everything else needs an admin.
    let who = if req.op.is_list() { app.can_view(&h)? } else { app.is_admin(&h)? };
    req.op.validate().map_err(bad)?;
    if req.host_ids.is_empty() || req.host_ids.len() > 500 {
        return Err(bad("choose between 1 and 500 hosts"));
    }
    let op_json = serde_json::to_string(&req.op).map_err(ise)?;
    let summary = req.op.summary();
    let feature = req.op.feature();
    let mut out = vec![];
    for host_id in &req.host_ids {
        let db = app.db.lk();
        let row: Option<(String, Option<String>)> = db
            .query_row("SELECT hostname, caps FROM hosts WHERE id = ?", [host_id], |r| Ok((r.get(0)?, r.get(1)?)))
            .optional()
            .map_err(ise)?;
        let Some((hostname, caps)) = row else {
            out.push(json!({"host_id": host_id, "status": "failed", "detail": "no such host"}));
            continue;
        };
        let caps: Capabilities = caps.and_then(|c| serde_json::from_str(&c).ok()).unwrap_or_default();
        let enabled = match feature {
            "packages" => caps.packages.is_some(),
            "services" => caps.services,
            _ => caps.users,
        };
        let refusal = if !enabled {
            Some(format!("{feature} management is not enabled in this agent's config.toml"))
        } else if !app.is_online(*host_id) {
            Some("the host is offline".to_string())
        } else {
            None
        };
        let t = now_ms();
        db.execute(
            "INSERT INTO jobs(host_id, op, summary, status, output, created_ms, finished_ms, actor) VALUES(?,?,?,?,?,?,?,?)",
            params![host_id, op_json, summary, if refusal.is_some() { "failed" } else { "running" }, refusal.clone().unwrap_or_default(), t, refusal.as_ref().map(|_| t), who.name],
        )
        .map_err(ise)?;
        let job_id = db.last_insert_rowid();
        let mut detail = refusal;
        if detail.is_none() {
            let sent = app.hub.lk().get(host_id).map_or(false, |c| c.tx.send(ServerMessage::Job { id: job_id, op: req.op.clone() }).is_ok());
            if !sent {
                let _ = db.execute("UPDATE jobs SET status='failed', output='the host went offline', finished_ms=? WHERE id=?", params![now_ms(), job_id]);
                detail = Some("the host went offline".into());
            }
        }
        drop(db);
        if !req.op.is_list() {
            app.audit(&who, "job", &hostname, &summary);
        }
        out.push(json!({"host_id": host_id, "job_id": job_id, "status": if detail.is_some() { "failed" } else { "running" }, "detail": detail}));
    }
    Ok(Json(json!({"jobs": out})))
}

fn job_json(r: &rusqlite::Row, with_output: bool) -> rusqlite::Result<Value> {
    let status: String = r.get(4)?;
    let created: i64 = r.get(5)?;
    let mut v = json!({
        "id": r.get::<_, i64>(0)?, "host_id": r.get::<_, i64>(1)?, "summary": r.get::<_, String>(3)?,
        "status": effective_status(&status, created, now_ms()), "created_ms": created,
        "finished_ms": r.get::<_, Option<i64>>(6)?, "actor": r.get::<_, String>(7)?,
        "list": serde_json::from_str::<JobOp>(&r.get::<_, String>(2)?).map(|o| o.is_list()).unwrap_or(false),
    });
    if with_output {
        let out: String = r.get(8)?;
        let out = if status == "running" && effective_status(&status, created, now_ms()) == "failed" { "the agent did not report back in time".to_string() } else { out };
        v["output"] = json!(out);
    }
    Ok(v)
}

#[derive(Deserialize)]
pub struct JobsQuery {
    host_id: Option<i64>,
    limit: Option<i64>,
}

const COLS: &str = "id, host_id, op, summary, status, created_ms, finished_ms, actor, output";

pub async fn list_jobs(State(app): St, h: HeaderMap, axum::extract::Query(q): axum::extract::Query<JobsQuery>) -> ApiResult<Vec<Value>> {
    let who = app.can_view(&h)?;
    // Job history and output can contain user and package lists: admins see all of it, a viewer
    // only the jobs it started itself (the listings it is allowed to request).
    let only_actor: Option<String> = (who.role != auth::Role::Admin).then(|| who.name.clone());
    let limit = q.limit.unwrap_or(50).clamp(1, 500);
    let db = app.db.lk();
    let mut st = db
        .prepare(&format!("SELECT {COLS} FROM jobs WHERE (?1 IS NULL OR host_id = ?1) AND op NOT LIKE '%\"pkg_list\"%' AND op NOT LIKE '%\"service_list\"%' AND op NOT LIKE '%\"user_list\"%' AND (?3 IS NULL OR actor = ?3) ORDER BY id DESC LIMIT ?2"))
        .map_err(ise)?;
    let v = st.query_map(params![q.host_id, limit, only_actor], |r| job_json(r, false)).map_err(ise)?.collect::<Result<Vec<_>, _>>().map_err(ise)?;
    Ok(Json(v))
}

pub async fn get_job(State(app): St, h: HeaderMap, Path(id): Path<i64>) -> ApiResult<Value> {
    let who = app.can_view(&h)?;
    let db = app.db.lk();
    let job = db
        .query_row(&format!("SELECT {COLS} FROM jobs WHERE id = ?"), [id], |r| job_json(r, true))
        .optional()
        .map_err(ise)?
        .ok_or((StatusCode::NOT_FOUND, "no such job".into()))?;
    if who.role != auth::Role::Admin && job["actor"].as_str() != Some(who.name.as_str()) {
        return Err((StatusCode::FORBIDDEN, "viewers can only see jobs they started themselves".into()));
    }
    Ok(Json(job))
}

/// Agent -> server: the outcome of a job it was given.
pub async fn agent_job_result(State(app): St, headers: HeaderMap, Json(r): Json<JobResult>) -> ApiResult<Value> {
    let host = app.host_for_token(&headers)?;
    let mut output = r.output;
    if output.len() > MAX_OUTPUT {
        let mut cut = output.len() - MAX_OUTPUT;
        while !output.is_char_boundary(cut) {
            cut += 1;
        }
        output = format!("[...truncated...]\n{}", &output[cut..]);
    }
    let db = app.db.lk();
    let n = db
        .execute(
            "UPDATE jobs SET status=?, output=?, finished_ms=? WHERE id=? AND host_id=? AND status='running'",
            params![if r.ok { "ok" } else { "failed" }, output, now_ms(), r.id, host],
        )
        .map_err(ise)?;
    if n == 0 {
        return Err((StatusCode::NOT_FOUND, "no such running job for this host".into()));
    }
    Ok(Json(json!({"ok": true})))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn running_jobs_time_out() {
        assert_eq!(effective_status("running", 1000, 2000), "running");
        assert_eq!(effective_status("running", 1000, 1000 + JOB_TIMEOUT_MS + 1), "failed");
        assert_eq!(effective_status("ok", 0, i64::MAX / 2), "ok");
    }
}
