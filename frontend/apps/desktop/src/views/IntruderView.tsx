import { useCallback, useEffect, useState } from "react";
import clsx from "clsx";
import { api, onIntruderEvent, type AttackStatus } from "../ipc";
import { useNav, type StagedItem } from "../context";
import { IntruderAttackPanel } from "./IntruderAttackPanel";
import { ATTACK_STATE_LABELS, IntruderResultsTable } from "./IntruderResultsTable";
import { ConfirmDialog } from "../components/ConfirmDialog";
import { DocsLink } from "../components/DocsLink";

export function IntruderView() {
  const { intruderItems, removeIntruderItem, intruderFocusKey, clearIntruderFocus } = useNav();
  const [selectedKey, setSelectedKey] = useState<string | null>(null);
  /** Attack ids launched from each staged request, oldest first. */
  const [attacks, setAttacks] = useState<Record<string, string[]>>({});
  const [statuses, setStatuses] = useState<Record<string, AttackStatus>>({});
  /** The attack whose results each staged request shows; none = its setup. */
  const [shown, setShown] = useState<Record<string, string | null>>({});
  /** The attack from Arti or an MCP client whose results are open, if any. */
  const [shownToolAttack, setShownToolAttack] = useState<string | null>(null);
  const [removing, setRemoving] = useState<StagedItem | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const onStatus = useCallback((s: AttackStatus) => {
    setStatuses((all) => {
      const known = all[s.attack_id];
      // A late reply must not turn a finished attack back into a running one.
      if (known && known.state !== "running" && s.state === "running") return all;
      return { ...all, [s.attack_id]: s };
    });
  }, []);

  useEffect(() => {
    const off = onIntruderEvent((ev) => {
      if (ev.type !== "rows") onStatus(ev.status);
    });
    return () => {
      off.then((u) => u());
    };
  }, [onStatus]);

  // Consume the focus key once so we don't keep hijacking the user's
  // clicks on subsequent renders.
  useEffect(() => {
    if (!intruderFocusKey) return;
    setSelectedKey(intruderFocusKey);
    setShownToolAttack(null);
    clearIntruderFocus();
  }, [intruderFocusKey, clearIntruderFocus]);

  const toolAttacks = Object.values(statuses).filter((s) => s.from_tool);
  const selected: StagedItem | undefined = shownToolAttack
    ? undefined
    : (intruderItems.find((i) => i.key === selectedKey) ?? intruderItems[0]);
  const shownAttack = selected && shown[selected.key];

  // An attack counts as running until a status says otherwise.
  const isRunning = (id: string) => (statuses[id]?.state ?? "running") === "running";

  function select(key: string) {
    setSelectedKey(key);
    setShownToolAttack(null);
  }

  function show(key: string, attackId: string | null) {
    select(key);
    setShown((all) => ({ ...all, [key]: attackId }));
  }

  async function cancel(id: string) {
    setErr(null);
    try {
      await api.intruderCancel(id);
      onStatus(await api.intruderStatus(id));
    } catch (e: unknown) {
      setErr(String(e));
    }
  }

  async function remove(item: StagedItem) {
    setRemoving(null);
    setErr(null);
    try {
      await Promise.all((attacks[item.key] ?? []).filter(isRunning).map(api.intruderCancel));
      removeIntruderItem(item.key);
    } catch (e: unknown) {
      // Keep the request listed: its attack is still running.
      setErr(String(e));
    }
  }

  return (
    <div className="h-full flex flex-col min-w-0">
      {err && (
        <div role="alert" className="px-3 py-1 text-xs bg-err/10 text-err border-b border-bg-3">
          {err}
        </div>
      )}
      {intruderItems.length === 0 && toolAttacks.length === 0 ? (
        <div className="m-auto text-fg-2 text-sm text-center max-w-md">
          No staged requests yet.
          <br />
          <span className="text-2xs">
            Right-click a row in the Proxy tab and pick{" "}
            <span className="text-fg-1">Send to Intruder</span> to get started.
          </span>
          <div className="mt-3 text-2xs">
            <DocsLink feature="intruder" />
          </div>
        </div>
      ) : (
        <div className="flex-1 min-h-0 grid grid-cols-[clamp(150px,25%,280px)_minmax(0,1fr)] gap-px bg-bg-3">
          <div className="bg-bg-0 overflow-auto">
            {intruderItems.map((item) => {
              const ids = attacks[item.key] ?? [];
              const current = selected?.key === item.key;
              return (
                <div
                  key={item.key}
                  className={clsx(
                    "border-b border-bg-2 text-xs",
                    current ? "bg-bg-2 text-fg-0" : "text-fg-1 hover:bg-bg-2",
                  )}
                >
                  <button
                    onClick={() => select(item.key)}
                    aria-current={current}
                    className="block w-full px-3 pt-2 text-left"
                  >
                    <span className="block truncate font-semibold">{item.label}</span>
                    <span className="block truncate text-fg-2 font-mono">
                      {item.scheme}://{item.host}:{item.port}
                    </span>
                  </button>
                  {ids.map((id, i) => (
                    <AttackLine
                      key={id}
                      label={`Attack ${i + 1}`}
                      status={statuses[id]}
                      current={current && shownAttack === id}
                      onShow={() => show(item.key, id)}
                      onCancel={() => cancel(id)}
                    />
                  ))}
                  <button
                    onClick={() => (ids.length ? setRemoving(item) : remove(item))}
                    aria-label={`Remove ${item.label}`}
                    className="text-err hover:underline text-2xs mx-3 mt-1 mb-2"
                  >
                    Remove
                  </button>
                </div>
              );
            })}
            {toolAttacks.length > 0 && (
              <section aria-label="Started by Arti or MCP clients" className="pb-2 text-xs">
                <h3 className="px-3 pt-2 text-2xs text-fg-2">Started by Arti or MCP clients</h3>
                {toolAttacks.map((s, i) => (
                  <div key={s.attack_id} className="pt-1">
                    <div className="px-3 truncate text-fg-2 font-mono" title={s.target}>
                      {s.target}
                    </div>
                    <AttackLine
                      label={`Tool attack ${i + 1}`}
                      status={s}
                      current={shownToolAttack === s.attack_id}
                      onShow={() => setShownToolAttack(s.attack_id)}
                      onCancel={() => cancel(s.attack_id)}
                    />
                  </div>
                ))}
              </section>
            )}
          </div>

          <div className="bg-bg-0 flex flex-col min-h-0 min-w-0">
            {shownToolAttack ? (
              <IntruderResultsTable
                key={shownToolAttack}
                attackId={shownToolAttack}
                onStatus={onStatus}
                onDone={() => setShownToolAttack(null)}
              />
            ) : !selected ? (
              <div className="m-auto text-fg-2 text-sm">Select an attack.</div>
            ) : shownAttack ? (
              <IntruderResultsTable
                key={shownAttack}
                attackId={shownAttack}
                onStatus={onStatus}
                onDone={() => show(selected.key, null)}
              />
            ) : (
              <IntruderAttackPanel
                key={selected.key}
                item={selected}
                onLaunched={(id) => {
                  // The user may have selected another request meanwhile.
                  const key = selected.key;
                  setAttacks((all) => ({ ...all, [key]: [...(all[key] ?? []), id] }));
                  setShown((all) => ({ ...all, [key]: id }));
                }}
              />
            )}
          </div>
        </div>
      )}
      <ConfirmDialog
        open={removing !== null}
        title="Remove request"
        message={
          removing && (attacks[removing.key] ?? []).some(isRunning)
            ? "Its running attacks will be cancelled and their results removed."
            : "Its attack results will be removed."
        }
        confirmLabel="Remove"
        destructive
        onConfirm={() => removing && remove(removing)}
        onCancel={() => setRemoving(null)}
      />
    </div>
  );
}

function AttackLine({
  label,
  status,
  current,
  onShow,
  onCancel,
}: {
  label: string;
  /** Absent until the first update, while the attack is starting. */
  status: AttackStatus | undefined;
  current: boolean;
  onShow: () => void;
  onCancel: () => void;
}) {
  const state = status?.state ?? "running";
  return (
    <div className="flex items-center gap-2 px-3 pt-1 text-2xs">
      <button
        onClick={onShow}
        aria-current={current}
        className={clsx(
          "truncate text-left hover:text-fg-0 hover:underline",
          current ? "text-accent" : "text-fg-1",
        )}
      >
        {label} · {ATTACK_STATE_LABELS[state]}
        {status && ` · ${status.sent}${status.total != null ? `/${status.total}` : ""}`}
      </button>
      {state === "running" && (
        <button
          onClick={onCancel}
          aria-label={`Cancel ${label.toLowerCase()}`}
          className="ml-auto text-err hover:underline"
        >
          Cancel
        </button>
      )}
    </div>
  );
}
