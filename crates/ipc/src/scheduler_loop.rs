//! The scheduler fire loop. A single background task that wakes
//! each minute, finds due schedules, and fires each by dispatching the
//! matching bus tool (so firing re-enters the gateway + audit path). Spawned
//! by the driver (desktop-app) after the `ToolRegistry` is built. Slots missed
//! while the app was closed are not backfilled.

use std::collections::HashSet;
use std::future::Future;
use std::sync::Arc;
use std::time::Duration;

use artemis_capability_bus::{ApprovalGateway, ToolRegistry};
use artemis_scheduler::{Schedule, Scheduler};
use artemis_tools::AppDeps;
use chrono::{DateTime, Utc};
use parking_lot::Mutex;

use crate::Artemis;

/// Ids of the schedules whose run has not finished.
type Running = Arc<Mutex<HashSet<String>>>;

/// Clears a schedule's running mark when its run ends, even by panic.
struct RunGuard {
    running: Running,
    id: String,
}

impl Drop for RunGuard {
    fn drop(&mut self) {
        self.running.lock().remove(&self.id);
    }
}

/// Spawn the per-minute scheduler loop on Tauri's managed tokio runtime.
///
/// This is called from Tauri's synchronous `setup` hook, which is **not**
/// inside a tokio runtime context — so a bare `tokio::spawn` here panics with
/// "there is no reactor running" and crashes the app at boot. We spawn via
/// `tauri::async_runtime::spawn`, which schedules onto the runtime Tauri
/// manages (the same one the `block_on` calls in `setup` use). The spawned
/// task itself then runs on tokio, so `tokio::time::interval` inside it is
/// fine. (Async `#[tauri::command]`s run on that runtime already, which is why
/// the event-poller's `tokio::spawn` in `commands.rs` is safe but this one was
/// not.)
pub fn spawn_scheduler(
    artemis: Arc<Artemis>,
    deps: Arc<AppDeps>,
    registry: Arc<ToolRegistry<AppDeps>>,
    gateway: Arc<dyn ApprovalGateway>,
) {
    if let Err(e) = artemis.scheduler.skip_missed(Utc::now()) {
        tracing::warn!(error = %e, "scheduler: could not skip missed runs");
    }
    tauri::async_runtime::spawn(async move {
        let running = Running::default();
        let mut tick = tokio::time::interval(Duration::from_secs(60));
        loop {
            tick.tick().await;
            start_due(&artemis.scheduler, &running, Utc::now(), |sched| {
                fire(sched, deps.clone(), registry.clone(), gateway.clone())
            });
        }
    });
}

/// Start every due schedule in its own task, so a long scan or an unanswered
/// approval does not hold up the others. A schedule whose previous run has not
/// finished skips this slot.
fn start_due<F>(
    scheduler: &Scheduler,
    running: &Running,
    now: DateTime<Utc>,
    run: impl Fn(Schedule) -> F,
) where
    F: Future<Output = ()> + Send + 'static,
{
    let due = match scheduler.due(now) {
        Ok(d) => d,
        Err(e) => {
            tracing::warn!(error = %e, "scheduler: due() failed");
            return;
        }
    };
    for sched in due {
        if !running.lock().insert(sched.id.clone()) {
            tracing::info!(schedule = %sched.id, "scheduler: previous run not finished; skipping");
            if let Err(e) = scheduler.skip_to_next(&sched.id, now) {
                tracing::warn!(error = %e, schedule = %sched.id, "scheduler: skip failed");
            }
            continue;
        }
        let guard = RunGuard {
            running: running.clone(),
            id: sched.id.clone(),
        };
        // Without a recorded run the schedule would stay due and fire again.
        match scheduler.mark_fired(&sched.id, now) {
            Ok(Some(_)) => {}
            Ok(None) => continue,
            Err(e) => {
                tracing::warn!(error = %e, schedule = %sched.id, "scheduler: mark_fired failed");
                continue;
            }
        }
        let job = run(sched);
        tokio::spawn(async move {
            let _guard = guard;
            job.await;
        });
    }
}

async fn fire(
    sched: Schedule,
    deps: Arc<AppDeps>,
    registry: Arc<ToolRegistry<AppDeps>>,
    gateway: Arc<dyn ApprovalGateway>,
) {
    let (tool, args) = match sched.action.kind.as_str() {
        "active_scan" => (
            "scanner.active_scan",
            if url::Url::parse(&sched.action.target).is_ok() {
                serde_json::json!({ "url_prefix": sched.action.target })
            } else {
                serde_json::json!({ "exchange_id": sched.action.target })
            },
        ),
        "crawl" => (
            "crawler.start",
            serde_json::json!({ "seeds": [sched.action.target] }),
        ),
        other => {
            tracing::warn!(kind = other, "scheduler: unknown action kind; skipping");
            return;
        }
    };
    tracing::info!(schedule = %sched.id, tool, "scheduler: firing");
    let res = registry
        .dispatch(
            tool,
            args,
            &deps,
            gateway.as_ref(),
            "scheduler",
            &sched.name,
        )
        .await;
    if let Err(e) = res {
        tracing::warn!(error = %e, schedule = %sched.id, "scheduler: fire failed");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use artemis_scheduler::ScheduleAction;
    use tokio::sync::{mpsc, Notify};

    #[tokio::test]
    async fn a_stuck_run_blocks_only_its_own_schedule() {
        let dir = tempfile::tempdir().unwrap();
        let (_actor, _ingest, pool) =
            artemis_history::IngestActor::open(dir.path().join("p.sqlite"), dir.path().join("b"))
                .unwrap();
        let scheduler = Scheduler::new(pool);
        for name in ["stuck", "quick"] {
            let action = ScheduleAction {
                kind: "crawl".into(),
                target: "https://example.com/".into(),
                profile: None,
                session_rule: None,
            };
            scheduler.create(name, "* * * * *", action).unwrap();
        }

        let running = Running::default();
        let release = Arc::new(Notify::new());
        let (tx, mut started) = mpsc::unbounded_channel();
        let tick = |now| {
            start_due(&scheduler, &running, now, |s| {
                let (tx, release) = (tx.clone(), release.clone());
                async move {
                    tx.send(s.name.clone()).unwrap();
                    if s.name == "stuck" {
                        release.notified().await;
                    }
                }
            })
        };
        let idle = |n: usize| {
            let running = running.clone();
            async move {
                while running.lock().len() > n {
                    tokio::task::yield_now().await;
                }
            }
        };

        let t0 = Utc::now() + chrono::Duration::minutes(2);
        tick(t0);
        let mut first = [started.recv().await.unwrap(), started.recv().await.unwrap()];
        first.sort();
        assert_eq!(first, ["quick", "stuck"]);
        idle(1).await;

        // Only the finished schedule runs again.
        tick(t0 + chrono::Duration::minutes(2));
        assert_eq!(started.recv().await.unwrap(), "quick");
        idle(1).await;
        assert!(started.try_recv().is_err());

        // Once its run ends, the stuck schedule is due at its next slot.
        release.notify_one();
        idle(0).await;
        tick(t0 + chrono::Duration::minutes(4));
        let mut third = [started.recv().await.unwrap(), started.recv().await.unwrap()];
        third.sort();
        assert_eq!(third, ["quick", "stuck"]);
    }
}
