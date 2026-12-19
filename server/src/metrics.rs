//! Resource metrics pushed by agents over the WebSocket, stored for the dashboard.

use super::*;

impl App {
    pub fn store_metrics(&self, host_id: i64, m: &MetricsSample) {
        // A misbehaving agent must not be able to flood the database.
        {
            let mut last = self.last_metric.lk();
            let t = now_ms();
            if last.get(&host_id).map_or(false, |p| t - p < 900) {
                return;
            }
            last.insert(host_id, t);
        }
        let db = self.db.lk();
        let _ = db.execute(
            "INSERT INTO metrics(host_id, ts_ms, cpu, mem_total, mem_used, swap_total, swap_used, load1, disk_r, disk_w, net_rx, net_tx, fs_total, fs_used, uptime)
             VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            params![
                host_id, now_ms(), m.cpu_pct.clamp(0.0, 100.0), m.mem_total as i64, m.mem_used as i64, m.swap_total as i64, m.swap_used as i64,
                m.load1, m.disk_read_bps as i64, m.disk_write_bps as i64, m.net_rx_bps as i64, m.net_tx_bps as i64,
                m.fs_total as i64, m.fs_used as i64, m.uptime_secs as i64
            ],
        );
    }

    pub fn prune_metrics(&self) {
        let cutoff = now_ms() - self.metrics_retention_days * 86_400_000;
        let db = self.db.lk();
        let _ = db.execute("DELETE FROM metrics WHERE ts_ms < ?", [cutoff]);
        let _ = db.execute("DELETE FROM sessions WHERE expires_at < ?", [now()]);
        let _ = db.execute("DELETE FROM audit WHERE ts_ms < ?", [now_ms() - self.audit_retention_days * 86_400_000]);
        let _ = db.execute("DELETE FROM jobs WHERE created_ms < ? AND status != 'running'", [now_ms() - self.jobs_retention_days * 86_400_000]);
        drop(db);
        self.prune_security_state();
    }
}

/// Latest sample for every host, for the dashboard overview.
pub async fn latest(State(app): St, h: HeaderMap) -> ApiResult<Vec<Value>> {
    app.can_view(&h)?;
    let db = app.db.lk();
    let mut st = db
        .prepare(
            "SELECT h.id, h.hostname, h.caps, m.ts_ms, m.cpu, m.mem_total, m.mem_used, m.swap_total, m.swap_used, m.load1,
                    m.disk_r, m.disk_w, m.net_rx, m.net_tx, m.fs_total, m.fs_used, m.uptime
             FROM hosts h LEFT JOIN metrics m ON m.host_id = h.id AND m.ts_ms = (SELECT MAX(ts_ms) FROM metrics WHERE host_id = h.id)
             ORDER BY h.hostname, h.id",
        )
        .map_err(ise)?;
    let rows = st
        .query_map([], |r| {
            let caps: Capabilities = r.get::<_, Option<String>>(2)?.and_then(|c| serde_json::from_str(&c).ok()).unwrap_or_default();
            let id: i64 = r.get(0)?;
            let ts: Option<i64> = r.get(3)?;
            Ok((id, json!({
                "host_id": id, "hostname": r.get::<_, String>(1)?, "metrics_secs": caps.metrics_secs, "os": caps.os,
                "ts_ms": ts, "cpu": r.get::<_, Option<f64>>(4)?, "mem_total": r.get::<_, Option<i64>>(5)?, "mem_used": r.get::<_, Option<i64>>(6)?,
                "swap_total": r.get::<_, Option<i64>>(7)?, "swap_used": r.get::<_, Option<i64>>(8)?, "load1": r.get::<_, Option<f64>>(9)?,
                "disk_r": r.get::<_, Option<i64>>(10)?, "disk_w": r.get::<_, Option<i64>>(11)?,
                "net_rx": r.get::<_, Option<i64>>(12)?, "net_tx": r.get::<_, Option<i64>>(13)?,
                "fs_total": r.get::<_, Option<i64>>(14)?, "fs_used": r.get::<_, Option<i64>>(15)?, "uptime": r.get::<_, Option<i64>>(16)?,
            })))
        })
        .map_err(ise)?
        .collect::<Result<Vec<_>, _>>()
        .map_err(ise)?;
    drop(st);
    drop(db);
    Ok(Json(rows.into_iter().map(|(id, mut v)| { v["online"] = json!(app.is_online(id)); v }).collect()))
}

pub fn range_ms(r: &str) -> Option<i64> {
    Some(match r {
        "1h" => 3_600_000,
        "6h" => 6 * 3_600_000,
        "24h" => 86_400_000,
        "7d" => 7 * 86_400_000,
        "30d" => 30 * 86_400_000,
        _ => return None,
    })
}

#[derive(Deserialize)]
pub struct RangeQuery {
    range: Option<String>,
}

/// History for one host, averaged into at most ~240 buckets.
pub async fn history(State(app): St, h: HeaderMap, Path(id): Path<i64>, axum::extract::Query(q): axum::extract::Query<RangeQuery>) -> ApiResult<Vec<Value>> {
    app.can_view(&h)?;
    let span = range_ms(q.range.as_deref().unwrap_or("1h")).ok_or_else(|| bad("range must be 1h, 6h, 24h, 7d or 30d"))?;
    let bucket = (span / 240).max(1000);
    let since = now_ms() - span;
    let db = app.db.lk();
    let mut st = db
        .prepare(
            "SELECT (ts_ms / ?1) * ?1 AS b, AVG(cpu), AVG(mem_used), MAX(mem_total), AVG(swap_used), MAX(swap_total), AVG(load1),
                    AVG(disk_r), AVG(disk_w), AVG(net_rx), AVG(net_tx), MAX(fs_used), MAX(fs_total)
             FROM metrics WHERE host_id = ?2 AND ts_ms >= ?3 GROUP BY b ORDER BY b",
        )
        .map_err(ise)?;
    let v = st
        .query_map(params![bucket, id, since], |r| {
            Ok(json!({"t": r.get::<_, i64>(0)?, "cpu": r.get::<_, f64>(1)?, "mem_used": r.get::<_, f64>(2)?, "mem_total": r.get::<_, i64>(3)?,
                      "swap_used": r.get::<_, f64>(4)?, "swap_total": r.get::<_, i64>(5)?, "load1": r.get::<_, f64>(6)?,
                      "disk_r": r.get::<_, f64>(7)?, "disk_w": r.get::<_, f64>(8)?, "net_rx": r.get::<_, f64>(9)?, "net_tx": r.get::<_, f64>(10)?,
                      "fs_used": r.get::<_, i64>(11)?, "fs_total": r.get::<_, i64>(12)?}))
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
    fn ranges() {
        assert_eq!(range_ms("1h"), Some(3_600_000));
        assert_eq!(range_ms("30d"), Some(30 * 86_400_000));
        assert_eq!(range_ms("1y"), None);
    }
}
