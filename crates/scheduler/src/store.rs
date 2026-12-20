use anyhow::Result;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::params;

use crate::Schedule;

#[derive(Clone)]
pub struct ScheduleStore {
    pool: Pool<SqliteConnectionManager>,
}

impl ScheduleStore {
    /// Wrap a pool. The caller is responsible for having run the schema
    /// migration (the `schedules` table is created at schema v13).
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        ScheduleStore { pool }
    }

    /// Insert (or replace on id collision) a schedule row. The `action` is
    /// serialised to the JSON `action` column.
    pub fn insert(&self, s: &Schedule) -> Result<()> {
        let action = serde_json::to_string(&s.action)?;
        let conn = self.pool.get()?;
        conn.execute(
            "INSERT OR REPLACE INTO schedules
             (id, name, enabled, cron, action, last_run, next_run, created_at)
             VALUES (?1,?2,?3,?4,?5,?6,?7,?8)",
            params![
                s.id,
                s.name,
                s.enabled as i64,
                s.cron,
                action,
                s.last_run,
                s.next_run,
                s.created_at,
            ],
        )?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Option<Schedule>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT id, name, enabled, cron, action, last_run, next_run, created_at
                 FROM schedules WHERE id = ?1",
                params![id],
                schedule_from_sql,
            )
            .ok()
            .transpose()?;
        Ok(row)
    }

    /// List every schedule, most recently created first.
    pub fn list(&self) -> Result<Vec<Schedule>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, name, enabled, cron, action, last_run, next_run, created_at
             FROM schedules ORDER BY created_at DESC, id DESC",
        )?;
        let rows = stmt.query_map([], schedule_from_sql)?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row??);
        }
        Ok(out)
    }

    /// Flip a schedule's enabled flag. Returns `true` if the row existed.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute(
            "UPDATE schedules SET enabled = ?2 WHERE id = ?1",
            params![id, enabled as i64],
        )?;
        Ok(n > 0)
    }

    /// Update the run bookkeeping (`last_run`, `next_run`) for a schedule.
    /// Returns `true` if the row existed.
    pub fn update_runs(
        &self,
        id: &str,
        last_run: Option<&str>,
        next_run: Option<&str>,
    ) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute(
            "UPDATE schedules SET last_run = ?2, next_run = ?3 WHERE id = ?1",
            params![id, last_run, next_run],
        )?;
        Ok(n > 0)
    }

    pub fn set_next_run(&self, id: &str, next_run: Option<&str>) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute(
            "UPDATE schedules SET next_run = ?2 WHERE id = ?1",
            params![id, next_run],
        )?;
        Ok(n > 0)
    }

    /// Delete a schedule. Returns `true` if a row was removed.
    pub fn delete(&self, id: &str) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute("DELETE FROM schedules WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }
}

/// Map a row to a [`Schedule`]. The outer `rusqlite::Result` is the
/// row read; the inner `Result` guards the `action` JSON parse.
fn schedule_from_sql(r: &rusqlite::Row<'_>) -> rusqlite::Result<Result<Schedule>> {
    let action_json: String = r.get(4)?;
    let action = match serde_json::from_str(&action_json) {
        Ok(a) => a,
        Err(e) => return Ok(Err(anyhow::anyhow!("bad action JSON: {e}"))),
    };
    Ok(Ok(Schedule {
        id: r.get(0)?,
        name: r.get(1)?,
        enabled: r.get::<_, i64>(2)? != 0,
        cron: r.get(3)?,
        action,
        last_run: r.get(5)?,
        next_run: r.get(6)?,
        created_at: r.get(7)?,
    }))
}
