//! Organizer: a lightweight shelf for interesting exchanges and findings to
//! revisit (Burp's "Organizer"). Backed by the schema v10 `organizer_items`
//! table over the shared pool.

use anyhow::Result;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use rusqlite::{params, OptionalExtension};

/// One shelved item.
#[derive(Debug, Clone, serde::Serialize)]
#[serde(rename_all = "camelCase")]
pub struct OrganizerItem {
    pub id: String,
    pub created_at: String,
    /// `"exchange"` or `"finding"`.
    pub kind: String,
    /// The referenced exchange id or finding id.
    pub ref_id: String,
    pub title: String,
    pub note: Option<String>,
    /// Colour / severity tag.
    pub label: Option<String>,
    /// `"todo"` | `"done"`.
    pub status: String,
}

/// What to shelve.
#[derive(Debug, Clone)]
pub struct NewOrganizerItem {
    pub kind: String,
    pub ref_id: String,
    pub title: String,
    pub note: Option<String>,
    pub label: Option<String>,
}

#[derive(Clone)]
pub struct Organizer {
    pool: Pool<SqliteConnectionManager>,
}

impl Organizer {
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        Organizer { pool }
    }

    /// Shelve an item; returns its new id.
    pub fn add(&self, item: NewOrganizerItem) -> Result<String> {
        let conn = self.pool.get()?;
        let id = uuid::Uuid::now_v7().to_string();
        conn.execute(
            "INSERT INTO organizer_items
             (id, created_at, kind, ref_id, title, note, label, status)
             VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, 'todo')",
            params![
                id,
                now(),
                item.kind,
                item.ref_id,
                item.title,
                item.note,
                item.label
            ],
        )?;
        Ok(id)
    }

    /// List shelved items, newest first.
    pub fn list(&self) -> Result<Vec<OrganizerItem>> {
        let conn = self.pool.get()?;
        let mut stmt = conn.prepare(
            "SELECT id, created_at, kind, ref_id, title, note, label, status
             FROM organizer_items ORDER BY created_at DESC",
        )?;
        let rows = stmt.query_map([], row_to_item)?;
        Ok(rows.collect::<std::result::Result<Vec<_>, _>>()?)
    }

    pub fn get(&self, id: &str) -> Result<Option<OrganizerItem>> {
        let conn = self.pool.get()?;
        let row = conn
            .query_row(
                "SELECT id, created_at, kind, ref_id, title, note, label, status
                 FROM organizer_items WHERE id = ?1",
                params![id],
                row_to_item,
            )
            .optional()?;
        Ok(row)
    }

    /// Update an item's status (`todo` / `done`). Returns `false` when no such id.
    pub fn set_status(&self, id: &str, status: &str) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute(
            "UPDATE organizer_items SET status = ?2 WHERE id = ?1",
            params![id, status],
        )?;
        Ok(n > 0)
    }

    /// Remove a shelved item. Returns `false` when no such id.
    pub fn remove(&self, id: &str) -> Result<bool> {
        let conn = self.pool.get()?;
        let n = conn.execute("DELETE FROM organizer_items WHERE id = ?1", params![id])?;
        Ok(n > 0)
    }
}

fn row_to_item(r: &rusqlite::Row<'_>) -> rusqlite::Result<OrganizerItem> {
    Ok(OrganizerItem {
        id: r.get(0)?,
        created_at: r.get(1)?,
        kind: r.get(2)?,
        ref_id: r.get(3)?,
        title: r.get(4)?,
        note: r.get(5)?,
        label: r.get(6)?,
        status: r.get(7)?,
    })
}

fn now() -> String {
    use std::time::{SystemTime, UNIX_EPOCH};
    let d = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    format!("{}.{:03}", d.as_secs(), d.subsec_millis())
}
