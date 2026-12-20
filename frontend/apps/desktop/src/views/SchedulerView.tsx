import { useCallback, useEffect, useRef, useState } from "react";
import clsx from "clsx";
import {
  schedulerApi,
  type Schedule,
  type ScheduleInput,
  type ScheduleKind,
} from "../api/scheduler";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useNav } from "../context";
import { errorText } from "../lib/errorText";
import { formatDateTime } from "../lib/time";

// Runs change the next and last times without a backend event.
const POLL_MS = 15_000;

const KIND_OPTIONS: ScheduleKind[] = ["active_scan", "crawl"];

const CRON_PRESETS: { label: string; cron: string }[] = [
  { label: "Nightly 02:00 UTC", cron: "0 2 * * *" },
  { label: "Hourly", cron: "0 * * * *" },
  { label: "Weekdays 06:00 UTC", cron: "0 6 * * 1-5" },
  { label: "Sundays 03:00 UTC", cron: "0 3 * * 0" },
];

interface ScheduleDraft {
  name: string;
  cron: string;
  kind: ScheduleKind;
  target: string;
}

const EMPTY_DRAFT: ScheduleDraft = {
  name: "",
  cron: "0 2 * * *",
  kind: "active_scan",
  target: "",
};

export function SchedulerView() {
  const { tab } = useNav();
  const visible = tab === "scheduler";
  const [rows, setRows] = useState<Schedule[]>([]);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmDelete, setConfirmDelete] = useState<Schedule | null>(null);

  const [draft, setDraft] = useState<ScheduleDraft>(EMPTY_DRAFT);
  const [saving, setSaving] = useState(false);
  const [formErr, setFormErr] = useState<string | null>(null);

  // Bumped by every load and edit, so a slow reply cannot undo a newer change.
  const seq = useRef(0);
  const load = useCallback(async () => {
    if (!schedulerApi.inTauri) return;
    const mine = ++seq.current;
    try {
      const list = await schedulerApi.list();
      if (mine === seq.current) setRows(list);
    } catch (e: unknown) {
      if (mine === seq.current) setErr(errorText(e));
    }
  }, []);

  const refresh = useCallback(async () => {
    setErr(null);
    setLoading(true);
    await load();
    setLoading(false);
  }, [load]);

  useEffect(() => {
    void refresh();
  }, [refresh]);

  // Paused while a change is being confirmed or saved, then re-read.
  const paused = busyId !== null || confirmDelete !== null;
  useEffect(() => {
    if (!visible || paused) return;
    void load();
    const timer = window.setInterval(load, POLL_MS);
    return () => window.clearInterval(timer);
  }, [visible, paused, load]);

  async function toggleEnabled(s: Schedule) {
    if (busyId) return;
    const next = !s.enabled;
    seq.current++;
    setBusyId(s.id);
    setErr(null);
    setRows((list) => list.map((r) => (r.id === s.id ? { ...r, enabled: next } : r)));
    try {
      const ok = await schedulerApi.setEnabled(s.id, next);
      if (!ok) throw new Error(`Could not update ${s.name}: it no longer exists.`);
    } catch (e: unknown) {
      setRows((list) => list.map((r) => (r.id === s.id ? { ...r, enabled: !next } : r)));
      setErr(errorText(e));
    } finally {
      setBusyId(null);
    }
  }

  async function remove(s: Schedule) {
    if (busyId) return;
    const snapshot = rows;
    seq.current++;
    setConfirmDelete(null);
    setBusyId(s.id);
    setErr(null);
    setRows((list) => list.filter((r) => r.id !== s.id));
    try {
      const ok = await schedulerApi.remove(s.id);
      if (!ok) throw new Error(`Could not delete ${s.name}: it no longer exists.`);
    } catch (e: unknown) {
      setRows(snapshot);
      setErr(errorText(e));
    } finally {
      setBusyId(null);
    }
  }

  async function submit() {
    if (saving) return;
    const name = draft.name.trim();
    const target = draft.target.trim();
    const cron = draft.cron.trim();
    if (!name || !target || !cron) {
      setFormErr("Enter a name, a cron expression and a URL.");
      return;
    }
    const input: ScheduleInput = {
      name,
      cron,
      kind: draft.kind,
      target,
    };
    setSaving(true);
    setFormErr(null);
    try {
      await schedulerApi.create(input);
      setDraft(EMPTY_DRAFT);
      await refresh();
    } catch (e: unknown) {
      setFormErr(errorText(e));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="h-full flex flex-col">
      {/* Toolbar. */}
      <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-fg-0 font-semibold">Scheduler</span>
        <button
          onClick={refresh}
          className="px-2 h-7 text-fg-1 hover:text-fg-0"
          title="Reload schedules"
        >
          Refresh
        </button>
        <span className="text-fg-2">
          {loading
            ? "loading…"
            : `${rows.length} schedule${rows.length === 1 ? "" : "s"}`}
        </span>
        {err && (
          <span className="text-err truncate" title={err}>
            {err}
          </span>
        )}
      </div>

      <div className="flex-1 min-h-0 overflow-auto p-4 space-y-6">
        {/* ---- Schedules table ------------------------------------------- */}
        <section>
          <div className="border border-bg-3 rounded overflow-hidden">
            <div
              className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 bg-bg-1 border-b border-bg-3"
              style={{ gridTemplateColumns: GRID }}
            >
              <div>Enabled</div>
              <div>Name</div>
              <div>Cron</div>
              <div>Kind</div>
              <div>Target</div>
              <div>Next run</div>
              <div>Last run</div>
              <div className="text-right">Actions</div>
            </div>
            {rows.length === 0 ? (
              <div className="px-3 py-6 text-fg-2 text-xs text-center">
                {loading ? "Loading schedules…" : "No schedules yet — add one below."}
              </div>
            ) : (
              rows.map((s) => (
                <div
                  key={s.id}
                  className="grid gap-2 px-3 py-1.5 text-xs items-center border-b border-bg-2 last:border-b-0 text-fg-1"
                  style={{ gridTemplateColumns: GRID }}
                >
                  <div>
                    <input
                      type="checkbox"
                      checked={s.enabled}
                      disabled={busyId === s.id}
                      onChange={() => toggleEnabled(s)}
                      aria-label={`Enable schedule ${s.name}`}
                      title="Enable / disable schedule"
                    />
                  </div>
                  <div className="truncate text-fg-0" title={s.name}>
                    {s.name}
                  </div>
                  <div className="truncate font-mono text-fg-2" title={s.cron}>
                    {s.cron}
                  </div>
                  <div>
                    <KindChip kind={s.kind} />
                  </div>
                  <div className="truncate font-mono text-fg-2" title={s.target}>
                    {s.target}
                  </div>
                  <div className="truncate text-fg-2" title={s.nextRun ? formatDateTime(s.nextRun) : ""}>
                    {s.enabled ? nextRunTime(s.nextRun) : <span className="text-fg-2">paused</span>}
                  </div>
                  <div className="truncate text-fg-2" title={s.lastRun ? formatDateTime(s.lastRun) : ""}>
                    {shortTime(s.lastRun)}
                  </div>
                  <div className="text-right">
                    <button
                      onClick={() => setConfirmDelete(s)}
                      disabled={busyId === s.id}
                      className="px-2 h-6 rounded bg-bg-2 text-fg-2 hover:text-err hover:bg-bg-3 disabled:opacity-50"
                      aria-label={`Delete schedule ${s.name}`}
                    >
                      Delete
                    </button>
                  </div>
                </div>
              ))
            )}
          </div>
        </section>

        {/* ---- New schedule form ----------------------------------------- */}
        <section>
          <h3 className="text-fg-0 text-xs font-semibold mb-2 uppercase tracking-wide">
            New schedule
          </h3>
          <div
            className="border border-bg-3 rounded p-3 bg-bg-1 space-y-3 max-w-3xl"
            onKeyDown={(e) => {
              if (e.key === "Enter" && e.target instanceof HTMLInputElement) submit();
            }}
          >
            <div className="grid grid-cols-2 gap-3">
              <Field label="Name">
                <input
                  value={draft.name}
                  onChange={(e) => setDraft({ ...draft, name: e.target.value })}
                  placeholder="e.g. nightly scan of app.example.com"
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-full"
                />
              </Field>
              <Field
                label={
                  draft.kind === "active_scan"
                    ? "URL prefix (scans matching captured requests)"
                    : "Start URL"
                }
              >
                <input
                  value={draft.target}
                  onChange={(e) => setDraft({ ...draft, target: e.target.value })}
                  placeholder="https://app.example.com"
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-full font-mono"
                />
              </Field>
              <Field label="Kind">
                <select
                  value={draft.kind}
                  onChange={(e) => setDraft({ ...draft, kind: e.target.value as ScheduleKind })}
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-full"
                >
                  {KIND_OPTIONS.map((k) => (
                    <option key={k} value={k}>
                      {k.replace("_", " ")}
                    </option>
                  ))}
                </select>
              </Field>
            </div>

            <Field label="Cron expression (5-field, UTC)">
              <div className="flex items-center gap-2 flex-wrap">
                <input
                  value={draft.cron}
                  onChange={(e) => setDraft({ ...draft, cron: e.target.value })}
                  placeholder="0 2 * * *"
                  className="bg-bg-2 h-7 px-2 rounded text-xs w-40 font-mono"
                />
                {CRON_PRESETS.map((p) => (
                  <button
                    key={p.cron}
                    type="button"
                    onClick={() => setDraft((d) => ({ ...d, cron: p.cron }))}
                    className={clsx(
                      "px-2 h-7 rounded border text-2xs",
                      draft.cron === p.cron
                        ? "bg-accent/20 text-accent border-accent/50"
                        : "bg-bg-2 text-fg-2 border-bg-3 hover:text-fg-0",
                    )}
                    title={p.cron}
                  >
                    {p.label}
                  </button>
                ))}
              </div>
            </Field>

            <div className="flex items-center gap-3">
              <button
                onClick={submit}
                disabled={saving}
                className="px-3 h-7 bg-accent/20 text-accent rounded text-xs disabled:opacity-50"
              >
                {saving ? "Saving…" : "Create schedule"}
              </button>
              {formErr && (
                <span className="text-err text-xs truncate" title={formErr}>
                  {formErr}
                </span>
              )}
            </div>

            <p className="text-2xs text-fg-2 max-w-2xl">
              Each scheduled run asks for approval before it sends traffic.
            </p>
          </div>
        </section>
      </div>

      <ConfirmDialog
        open={confirmDelete !== null}
        title="Delete schedule?"
        message={
          <>
            <b className="break-all">{confirmDelete?.name}</b> will be deleted. This cannot be
            undone.
          </>
        }
        confirmLabel="Delete"
        destructive
        onConfirm={() => confirmDelete && void remove(confirmDelete)}
        onCancel={() => setConfirmDelete(null)}
      />
    </div>
  );
}

const GRID = "70px 1fr 110px 110px 1fr 120px 120px 90px";

function Field({ label, children }: { label: string; children: React.ReactNode }) {
  return (
    <label className="block">
      <div className="text-2xs text-fg-2 mb-1">{label}</div>
      {children}
    </label>
  );
}

function KindChip({ kind }: { kind: string }) {
  const cls =
    kind === "crawl"
      ? "bg-ok/15 text-ok border-ok/40"
      : "bg-accent/15 text-accent border-accent/40";
  return (
    <span
      className={clsx(
        "px-1.5 h-5 inline-flex items-center rounded border text-2xs uppercase tracking-wide",
        cls,
      )}
    >
      {kind.replace("_", " ")}
    </span>
  );
}

/** The scheduler starts due runs on its next tick, a few seconds later. */
function nextRunTime(iso: string | null): string {
  return iso && Date.parse(iso) <= Date.now() ? "now" : shortTime(iso);
}

function shortTime(iso: string | null): string {
  if (!iso) return "—";
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  const now = Date.now();
  const diff = d.getTime() - now;
  const abs = Math.abs(diff);
  const suffix = diff >= 0 ? "" : " ago";
  const prefix = diff >= 0 ? "in " : "";
  if (abs < 60_000) return `${prefix}${Math.max(0, Math.floor(abs / 1000))}s${suffix}`;
  if (abs < 3_600_000) return `${prefix}${Math.floor(abs / 60_000)}m${suffix}`;
  if (abs < 86_400_000) return `${prefix}${Math.floor(abs / 3_600_000)}h${suffix}`;
  return formatDateTime(iso).slice(0, 16);
}
