import { useEffect, useMemo, useState } from "react";
import clsx from "clsx";
import {
  organizerApi,
  type OrganizerItem,
  type OrganizerStatus,
} from "../api/organizer";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { useNav } from "../context";
import { errorText } from "../lib/errorText";
import { formatDateTime, shortTime } from "../lib/time";

const STATUS_FILTERS: { key: OrganizerStatus | ""; label: string }[] = [
  { key: "", label: "All" },
  { key: "todo", label: "To do" },
  { key: "done", label: "Done" },
];

export function OrganizerView() {
  const { tab, selectExchange, selectFinding } = useNav();
  const [items, setItems] = useState<OrganizerItem[]>([]);
  const [loading, setLoading] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [statusFilter, setStatusFilter] = useState<OrganizerStatus | "">("");
  const [refreshBump, setRefreshBump] = useState(0);
  const [busyId, setBusyId] = useState<string | null>(null);
  const [confirmRemove, setConfirmRemove] = useState<OrganizerItem | null>(null);

  useEffect(() => {
    if (!organizerApi.inTauri) return;
    let cancelled = false;
    setLoading(true);
    setErr(null);
    organizerApi
      .list()
      .then((list) => {
        if (!cancelled) setItems(list);
      })
      .catch((e: unknown) => {
        if (!cancelled) setErr(errorText(e));
      })
      .finally(() => {
        if (!cancelled) setLoading(false);
      });
    return () => {
      cancelled = true;
    };
  }, [refreshBump]);

  // The view stays mounted across tab switches, so reload when it is opened.
  useEffect(() => {
    if (tab === "organizer") setRefreshBump((n) => n + 1);
  }, [tab]);

  const filtered = useMemo(
    () => (statusFilter ? items.filter((i) => i.status === statusFilter) : items),
    [items, statusFilter],
  );

  async function toggleStatus(item: OrganizerItem) {
    if (busyId) return;
    const next: OrganizerStatus = item.status === "done" ? "todo" : "done";
    const prev = item.status;
    setBusyId(item.id);
    setErr(null);
    setItems((list) => list.map((i) => (i.id === item.id ? { ...i, status: next } : i)));
    try {
      const ok = await organizerApi.setStatus(item.id, next);
      if (!ok) throw new Error(`Could not update ${item.title}: it is no longer in the Organizer.`);
    } catch (e: unknown) {
      setItems((list) => list.map((i) => (i.id === item.id ? { ...i, status: prev } : i)));
      setErr(errorText(e));
    } finally {
      setBusyId(null);
    }
  }

  async function remove(item: OrganizerItem) {
    if (busyId) return;
    setConfirmRemove(null);
    const snapshot = items;
    setBusyId(item.id);
    setErr(null);
    setItems((list) => list.filter((i) => i.id !== item.id));
    try {
      const ok = await organizerApi.remove(item.id);
      if (!ok) throw new Error(`Could not remove ${item.title}: it is no longer in the Organizer.`);
    } catch (e: unknown) {
      setItems(snapshot);
      setErr(errorText(e));
    } finally {
      setBusyId(null);
    }
  }

  return (
    <div className="h-full flex flex-col">
      {/* Toolbar: title + status filter + refresh + count. */}
      <div className="flex items-center gap-3 px-3 h-10 border-b border-bg-3 bg-bg-1 text-xs">
        <span className="text-fg-0 font-semibold">Organizer</span>
        <div className="flex items-center gap-1">
          {STATUS_FILTERS.map((s) => (
            <button
              key={s.label}
              onClick={() => setStatusFilter(s.key)}
              aria-pressed={statusFilter === s.key}
              className={clsx(
                "px-2 h-7 rounded border text-xs",
                statusFilter === s.key
                  ? "bg-bg-3 text-fg-0 border-accent"
                  : "bg-bg-2 text-fg-1 border-bg-3 hover:text-fg-0 hover:bg-bg-3",
              )}
            >
              {s.label}
            </button>
          ))}
        </div>
        <button
          onClick={() => setRefreshBump((n) => n + 1)}
          className="px-2 h-7 text-fg-1 hover:text-fg-0"
          title="Reload shelved items"
        >
          Refresh
        </button>
        <span className="text-fg-2">
          {loading
            ? "loading…"
            : `${filtered.length} item${filtered.length === 1 ? "" : "s"}`}
        </span>
        {err && (
          <span className="text-err truncate" title={err}>
            {err}
          </span>
        )}
      </div>

      <div className="flex-1 min-h-0 flex flex-col bg-bg-0">
        <div
          className="grid gap-2 px-3 py-1 text-2xs uppercase tracking-wide text-fg-2 border-b border-bg-3 bg-bg-1"
          style={{ gridTemplateColumns: GRID }}
        >
          <div>Title</div>
          <div>Kind</div>
          <div>Label</div>
          <div>Status</div>
          <div>Created</div>
          <div className="text-right">Actions</div>
        </div>

        <div className="flex-1 overflow-auto">
          {filtered.length === 0 ? (
            <div className="m-auto h-full flex items-center justify-center text-fg-2 text-sm text-center px-6">
              {loading
                ? "Loading shelved items…"
                : items.length === 0
                  ? "Nothing shelved yet — right-click a request in the Proxy history and choose “Send to Organizer”."
                  : "No items match the current filter."}
            </div>
          ) : (
            filtered.map((item) => (
              <div
                key={item.id}
                className="grid gap-2 px-3 py-1.5 text-xs items-center border-b border-bg-2 text-fg-1"
                style={{ gridTemplateColumns: GRID }}
              >
                <div className="min-w-0">
                  <div className="truncate text-fg-0" title={item.title}>
                    {item.title}
                  </div>
                  {item.note && (
                    <div className="truncate text-fg-2 text-2xs" title={item.note}>
                      {item.note}
                    </div>
                  )}
                </div>
                <div>
                  <KindBadge kind={item.kind} />
                </div>
                <div className="truncate">
                  {item.label ? <LabelChip label={item.label} /> : <span className="text-fg-2">—</span>}
                </div>
                <div>
                  <StatusPill status={item.status} />
                </div>
                <div className="truncate text-fg-2" title={formatDateTime(item.createdAt)}>
                  {shortTime(item.createdAt)}
                </div>
                <div className="flex items-center justify-end gap-2">
                  <button
                    onClick={() =>
                      item.kind === "finding"
                        ? selectFinding(item.refId)
                        : selectExchange(item.refId)
                    }
                    className="px-2 h-6 rounded bg-bg-2 text-fg-1 hover:text-fg-0 hover:bg-bg-3"
                    title={item.kind === "finding" ? "Open in Issues" : "Open in Proxy"}
                    aria-label={`Open ${item.title}`}
                  >
                    Open
                  </button>
                  <button
                    onClick={() => toggleStatus(item)}
                    disabled={busyId === item.id}
                    className="px-2 h-6 rounded bg-bg-2 text-fg-1 hover:text-fg-0 hover:bg-bg-3 disabled:opacity-50"
                    aria-label={`${item.status === "done" ? "Reopen" : "Mark done"}: ${item.title}`}
                  >
                    {item.status === "done" ? "Reopen" : "Mark done"}
                  </button>
                  <button
                    onClick={() => setConfirmRemove(item)}
                    disabled={busyId === item.id}
                    className="px-2 h-6 rounded bg-bg-2 text-fg-2 hover:text-err hover:bg-bg-3 disabled:opacity-50"
                    aria-label={`Remove ${item.title}`}
                  >
                    Remove
                  </button>
                </div>
              </div>
            ))
          )}
        </div>
      </div>

      <ConfirmDialog
        open={confirmRemove !== null}
        title="Remove from Organizer?"
        message={
          <>
            <b className="break-all">{confirmRemove?.title}</b>
            {confirmRemove?.note ? " and its note" : ""} will be removed. The{" "}
            {confirmRemove?.kind === "finding" ? "finding" : "request"} itself is kept.
          </>
        }
        confirmLabel="Remove"
        destructive
        onConfirm={() => confirmRemove && void remove(confirmRemove)}
        onCancel={() => setConfirmRemove(null)}
      />
    </div>
  );
}

const GRID = "1fr 90px 140px 90px 110px 220px";

function KindBadge({ kind }: { kind: string }) {
  const cls =
    kind === "finding"
      ? "bg-accent/15 text-accent border-accent/40"
      : "bg-ok/15 text-ok border-ok/40";
  return (
    <span
      className={clsx(
        "px-1.5 h-5 inline-flex items-center rounded border text-2xs uppercase tracking-wide",
        cls,
      )}
    >
      {kind}
    </span>
  );
}

function StatusPill({ status }: { status: string }) {
  const done = status === "done";
  return (
    <span
      className={clsx(
        "px-1.5 h-5 inline-flex items-center rounded text-2xs uppercase tracking-wide",
        done ? "bg-ok/15 text-ok" : "bg-warn/15 text-warn",
      )}
    >
      {status}
    </span>
  );
}

function LabelChip({ label }: { label: string }) {
  return (
    <span className="px-1.5 h-5 inline-flex items-center rounded border border-bg-3 bg-bg-2 text-2xs text-fg-1 truncate" title={label}>
      {label}
    </span>
  );
}
