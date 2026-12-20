use std::str::FromStr;

use anyhow::{anyhow, Context, Result};
use chrono::{DateTime, SecondsFormat, Utc};
use cron::Schedule as CronSchedule;
use r2d2::Pool;
use r2d2_sqlite::SqliteConnectionManager;
use serde::{Deserialize, Serialize};

mod store;

pub use store::ScheduleStore;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ScheduleAction {
    /// `"active_scan"` or `"crawl"`.
    pub kind: String,
    /// The seed target (URL or host) the action runs against.
    pub target: String,
    /// Stored by earlier versions; runs do not use it.
    #[serde(default)]
    pub profile: Option<String>,
    /// Stored by earlier versions; runs do not use it. Session rules apply by
    /// host and tool.
    #[serde(default)]
    pub session_rule: Option<String>,
}

/// A persisted recurring scan/crawl definition. Timestamps (`last_run`,
/// `next_run`, `created_at`) are RFC3339 strings in UTC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Schedule {
    /// Primary key (UUIDv7).
    pub id: String,
    pub name: String,
    /// Whether the fire loop should consider this schedule.
    pub enabled: bool,
    /// 5-field cron expression (UTC).
    pub cron: String,
    pub action: ScheduleAction,
    /// RFC3339 timestamp of the last fire, if any.
    pub last_run: Option<String>,
    /// RFC3339 timestamp of the next due fire, if any.
    pub next_run: Option<String>,
    /// RFC3339 timestamp the schedule was created.
    pub created_at: String,
}

#[derive(Clone)]
pub struct Scheduler {
    store: ScheduleStore,
}

impl Scheduler {
    /// Build a scheduler over an already-migrated (v13) shared pool.
    pub fn new(pool: Pool<SqliteConnectionManager>) -> Self {
        Scheduler {
            store: ScheduleStore::new(pool),
        }
    }

    /// Build a scheduler over an existing store (shares the pool).
    pub fn with_store(store: ScheduleStore) -> Self {
        Scheduler { store }
    }

    pub fn store(&self) -> &ScheduleStore {
        &self.store
    }

    /// Create and persist a new enabled schedule. Validates `cron` via the
    /// [`cron`] crate and computes the first `next_run` from now (UTC).
    ///
    /// Returns an error if the cron expression is invalid or yields no
    /// upcoming time.
    pub fn create(
        &self,
        name: impl Into<String>,
        cron: impl Into<String>,
        action: ScheduleAction,
    ) -> Result<Schedule> {
        let cron = cron.into();
        let now = Utc::now();
        let next = Self::next_after(&cron, now)
            .ok_or_else(|| anyhow!("cron expression {cron:?} yields no upcoming time"))?;

        let sched = Schedule {
            id: uuid::Uuid::now_v7().to_string(),
            name: name.into(),
            enabled: true,
            cron,
            action,
            last_run: None,
            next_run: Some(to_rfc3339(next)),
            created_at: to_rfc3339(now),
        };
        self.store.insert(&sched)?;
        Ok(sched)
    }

    /// List every schedule, most recently created first.
    pub fn list(&self) -> Result<Vec<Schedule>> {
        self.store.list()
    }

    pub fn get(&self, id: &str) -> Result<Option<Schedule>> {
        self.store.get(id)
    }

    /// Enable or disable a schedule. Returns `true` if it existed. Enabling a
    /// paused schedule starts from its next slot, not one missed meanwhile.
    pub fn set_enabled(&self, id: &str, enabled: bool) -> Result<bool> {
        if enabled && self.store.get(id)?.is_some_and(|s| !s.enabled) {
            self.skip_to_next(id, Utc::now())?;
        }
        self.store.set_enabled(id, enabled)
    }

    /// Delete a schedule. Returns `true` if it existed.
    pub fn delete(&self, id: &str) -> Result<bool> {
        self.store.delete(id)
    }

    /// Enabled schedules whose `next_run` is at or before `now`.
    ///
    /// A schedule with no `next_run`, or a `next_run` in the future, or
    /// that is disabled, is never returned. An unparseable stored
    /// `next_run` is skipped (it will be repaired by the next
    /// [`mark_fired`](Self::mark_fired)).
    pub fn due(&self, now: DateTime<Utc>) -> Result<Vec<Schedule>> {
        let mut due = Vec::new();
        for s in self.store.list()? {
            if !s.enabled {
                continue;
            }
            let Some(next) = s.next_run.as_deref().and_then(parse_rfc3339) else {
                continue;
            };
            if next <= now {
                due.push(s);
            }
        }
        Ok(due)
    }

    /// Move a schedule to its next slot after `now` without recording a run.
    pub fn skip_to_next(&self, id: &str, now: DateTime<Utc>) -> Result<()> {
        if let Some(s) = self.store.get(id)? {
            let next = Self::next_after(&s.cron, now).map(to_rfc3339);
            self.store.set_next_run(id, next.as_deref())?;
        }
        Ok(())
    }

    /// Move every schedule to its next slot after `now`. Called at startup so
    /// slots missed while Artemis was closed do not run.
    pub fn skip_missed(&self, now: DateTime<Utc>) -> Result<()> {
        for s in self.store.list()? {
            self.skip_to_next(&s.id, now)?;
        }
        Ok(())
    }

    /// Record that a schedule fired at `now`: set `last_run = now` and
    /// recompute `next_run` from the cron expression starting at `now`
    /// (so missed slots are not backfilled). Returns the updated schedule,
    /// or `None` if no such schedule exists.
    pub fn mark_fired(&self, id: &str, now: DateTime<Utc>) -> Result<Option<Schedule>> {
        let Some(mut sched) = self.store.get(id)? else {
            return Ok(None);
        };
        let last_run = to_rfc3339(now);
        let next_run = Self::next_after(&sched.cron, now).map(to_rfc3339);
        self.store
            .update_runs(id, Some(&last_run), next_run.as_deref())?;
        sched.last_run = Some(last_run);
        sched.next_run = next_run;
        Ok(Some(sched))
    }

    /// The next time strictly after `after` that `cron` fires, or `None`
    /// if the expression is invalid or has no further occurrence.
    ///
    /// `cron` is a standard 5-field expression (`min hour dom month dow`),
    /// interpreted in UTC.
    pub fn next_after(cron: &str, after: DateTime<Utc>) -> Option<DateTime<Utc>> {
        parse_cron(cron)
            .ok()?
            .iter()
            .filter_map(|s| s.after(&after).next())
            .min()
    }
}

/// Parse a standard 5-field cron expression into schedules for the [`cron`]
/// crate; the expression fires whenever any of them does. The crate wants a
/// leading seconds field, numbers weekdays from 1 = Sunday where standard cron
/// has 0 or 7 = Sunday, and requires day-of-month and weekday to both match
/// where standard cron fires on either. A 6- or 7-field expression is passed
/// through unchanged. Any other field count, or an empty string, is an error.
fn parse_cron(cron: &str) -> Result<Vec<CronSchedule>> {
    let fields: Vec<&str> = cron.split_whitespace().collect();
    let expressions = match fields[..] {
        [min, hour, dom, month, dow] => {
            let days = translate_weekdays(dow)?;
            // As in standard cron, a field starting with `*` (such as `*/2`)
            // does not count as a restriction.
            if [dom, dow].iter().any(|f| f.starts_with(['*', '?'])) {
                vec![format!("0 {min} {hour} {dom} {month} {days}")]
            } else {
                vec![
                    format!("0 {min} {hour} {dom} {month} *"),
                    format!("0 {min} {hour} * {month} {days}"),
                ]
            }
        }
        _ if matches!(fields.len(), 6 | 7) => vec![fields.join(" ")],
        _ => {
            return Err(anyhow!(
                "cron expression must have 5 fields (min hour dom month dow), got {}: {cron:?}",
                fields.len()
            ))
        }
    };
    expressions
        .iter()
        .map(|e| {
            CronSchedule::from_str(e).with_context(|| format!("invalid cron expression {cron:?}"))
        })
        .collect()
}

/// Expand a standard cron weekday field into the [`cron`] crate's numbers.
fn translate_weekdays(field: &str) -> Result<String> {
    if matches!(field, "*" | "?") {
        return Ok(field.to_string());
    }
    let bad = || anyhow!("invalid weekday {field:?}");
    let mut days = std::collections::BTreeSet::new();
    for item in field.split(',') {
        let (range, step) = match item.split_once('/') {
            Some((range, step)) => (range, Some(step.parse::<usize>()?)),
            None => (item, None),
        };
        let (start, end) = if matches!(range, "*" | "?") {
            (0, 6)
        } else if let Some((a, b)) = range.split_once('-') {
            let start = weekday(a).ok_or_else(bad)?;
            // A range may end on Sunday, as in "fri-sun".
            match weekday(b).ok_or_else(bad)? {
                0 if start > 0 => (start, 7),
                end => (start, end),
            }
        } else {
            let day = weekday(range).ok_or_else(bad)?;
            // "2/2" counts from Tuesday to the end of the week.
            (day, if step.is_some() { day.max(6) } else { day })
        };
        if start > end || step == Some(0) {
            return Err(bad());
        }
        days.extend((start..=end).step_by(step.unwrap_or(1)).map(|d| d % 7 + 1));
    }
    let days: Vec<String> = days.iter().map(u32::to_string).collect();
    Ok(days.join(","))
}

/// A standard cron weekday, 0 to 7, where both 0 and 7 are Sunday.
fn weekday(s: &str) -> Option<u32> {
    match s.to_ascii_lowercase().as_str() {
        "sun" | "sunday" => Some(0),
        "mon" | "monday" => Some(1),
        "tue" | "tues" | "tuesday" => Some(2),
        "wed" | "wednesday" => Some(3),
        "thu" | "thurs" | "thursday" => Some(4),
        "fri" | "friday" => Some(5),
        "sat" | "saturday" => Some(6),
        n => n.parse().ok().filter(|n| *n <= 7),
    }
}

fn to_rfc3339(dt: DateTime<Utc>) -> String {
    dt.to_rfc3339_opts(SecondsFormat::Secs, true)
}

fn parse_rfc3339(s: &str) -> Option<DateTime<Utc>> {
    DateTime::parse_from_rfc3339(s)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

/// Parse a 5-field cron expression, returning an error (not a panic) for an
/// invalid one. Exposed so callers can validate without persisting.
pub fn validate_cron(cron: &str) -> Result<()> {
    parse_cron(cron).map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Datelike, TimeZone};

    #[test]
    fn next_after_daily_same_day() {
        // 02:00 every day; from 01:00 the next slot is 02:00 the same day.
        let after = Utc.with_ymd_and_hms(2026, 3, 15, 1, 0, 0).unwrap();
        let next = Scheduler::next_after("0 2 * * *", after).expect("next");
        assert_eq!(next, Utc.with_ymd_and_hms(2026, 3, 15, 2, 0, 0).unwrap());
    }

    #[test]
    fn next_after_advances_to_next_day() {
        // From 03:00, the 02:00 slot has passed, so the next is tomorrow.
        let after = Utc.with_ymd_and_hms(2026, 3, 15, 3, 0, 0).unwrap();
        let next = Scheduler::next_after("0 2 * * *", after).expect("next");
        assert_eq!(next, Utc.with_ymd_and_hms(2026, 3, 16, 2, 0, 0).unwrap());
    }

    #[test]
    fn next_after_hourly_advances() {
        // Minute 30 of every hour.
        let after = Utc.with_ymd_and_hms(2026, 3, 15, 10, 45, 0).unwrap();
        let next = Scheduler::next_after("30 * * * *", after).expect("next");
        assert_eq!(next, Utc.with_ymd_and_hms(2026, 3, 15, 11, 30, 0).unwrap());
    }

    #[test]
    fn next_after_rejects_bad_expression() {
        let after = Utc.with_ymd_and_hms(2026, 3, 15, 1, 0, 0).unwrap();
        assert!(Scheduler::next_after("not a cron", after).is_none());
        assert!(Scheduler::next_after("0 2 * *", after).is_none()); // 4 fields
    }

    #[test]
    fn weekdays_follow_standard_cron() {
        // 2026-03-15 is a Sunday. Days are the dates that fire that week.
        let start = Utc.with_ymd_and_hms(2026, 3, 14, 23, 0, 0).unwrap();
        for (dow, want) in [
            ("0", vec![15]),
            ("7", vec![15]),
            ("1", vec![16]),
            ("6", vec![21]),
            ("1-5", vec![16, 17, 18, 19, 20]),
            ("MON-Fri", vec![16, 17, 18, 19, 20]),
            ("mon,3,sun", vec![15, 16, 18]),
            ("5-7", vec![15, 20, 21]),
            ("fri-sun", vec![15, 20, 21]),
            ("*/2", vec![15, 17, 19, 21]),
            ("1-5/2", vec![16, 18, 20]),
            ("2/2", vec![17, 19, 21]),
            ("*", vec![15, 16, 17, 18, 19, 20, 21]),
        ] {
            let mut at = start;
            let mut got = Vec::new();
            while got.len() < want.len() {
                at = Scheduler::next_after(&format!("0 2 * * {dow}"), at).expect(dow);
                got.push(at.day());
            }
            assert_eq!(got, want, "{dow}");
        }
        for bad in ["8", "5-1", "1-", "*/0", "1/x", "noday", "1,,2"] {
            assert!(validate_cron(&format!("0 2 * * {bad}")).is_err(), "{bad}");
        }
    }

    #[test]
    fn day_of_month_and_weekday_fire_on_either() {
        // 2026-03-15 is a Sunday.
        let start = Utc.with_ymd_and_hms(2026, 3, 14, 23, 0, 0).unwrap();
        for (cron, want) in [
            // The 18th is a Wednesday; the 23rd is both and fires once.
            ("0 2 18,23 * 1", vec![(3, 16), (3, 18), (3, 23), (3, 30)]),
            // The month still applies to both.
            ("0 2 2 4 1", vec![(4, 2), (4, 6), (4, 13)]),
            // A step over `*` narrows the other field: odd dates on Mondays.
            ("0 2 */2 * 1", vec![(3, 23), (4, 13)]),
            ("0 2 18 * *", vec![(3, 18), (4, 18)]),
        ] {
            let mut at = start;
            for day in want {
                at = Scheduler::next_after(cron, at).expect(cron);
                assert_eq!((at.month(), at.day()), day, "{cron}");
            }
        }
        // A date that never comes leaves the weekday.
        let next = Scheduler::next_after("0 2 30 2 1", start).expect("a Monday in February");
        assert_eq!(next, Utc.with_ymd_and_hms(2027, 2, 1, 2, 0, 0).unwrap());
        assert!(validate_cron("0 2 32 * 1").is_err());
    }

    #[test]
    fn validate_cron_accepts_and_rejects() {
        assert!(validate_cron("0 2 * * *").is_ok());
        assert!(validate_cron("*/15 * * * *").is_ok());
        assert!(validate_cron("99 2 * * *").is_err()); // minute out of range
        assert!(validate_cron("0 2 * *").is_err()); // too few fields
        assert!(validate_cron("").is_err());
    }
}
