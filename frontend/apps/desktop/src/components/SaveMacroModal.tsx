import { useState } from "react";
import { Dialog } from "./Dialog";
import { sessionsApi } from "../api/sessions";

export function SaveMacroModal({
  exchangeIds,
  onClose,
  onSaved,
}: {
  /** Requests to record, oldest first. */
  exchangeIds: string[];
  onClose: () => void;
  onSaved: (name: string) => void;
}) {
  const [name, setName] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function save() {
    const n = name.trim();
    if (!n || busy) return;
    setBusy(true);
    setErr(null);
    try {
      await sessionsApi.recordMacro(n, exchangeIds);
      onSaved(n);
    } catch (e: unknown) {
      setErr(String(e));
      setBusy(false);
    }
  }

  const count = exchangeIds.length;

  return (
    <Dialog labelledBy="save-macro-title" onClose={onClose} className="w-[min(420px,95vw)]">
      <form
        onSubmit={(e) => {
          e.preventDefault();
          save();
        }}
      >
        <div className="px-4 py-3 border-b border-bg-3">
          <h2 id="save-macro-title" className="text-fg-0 text-sm font-semibold">
            {count === 1 ? "Save request as macro" : `Save ${count} requests as macro`}
          </h2>
        </div>
        {err && (
          <div className="px-4 py-1.5 text-2xs text-err border-b border-err/40 bg-err/10 break-words">
            {err}
          </div>
        )}
        <label className="block px-4 py-3 space-y-1">
          <span className="text-xs uppercase tracking-wide text-fg-2">Name</span>
          <input
            autoFocus
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. app.example.com login"
            className="w-full bg-bg-0 text-fg-0 border border-bg-3 rounded px-2 h-8 text-xs outline-none focus:border-accent"
          />
        </label>
        <div className="px-4 py-3 flex justify-end gap-2 border-t border-bg-3">
          <button
            type="button"
            onClick={onClose}
            className="px-3 h-7 text-xs text-fg-1 bg-bg-2 border border-bg-3 rounded hover:text-fg-0"
          >
            Cancel
          </button>
          <button
            type="submit"
            disabled={busy || !name.trim()}
            className="px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15 disabled:opacity-40"
          >
            {busy ? "Saving…" : "Save macro"}
          </button>
        </div>
      </form>
    </Dialog>
  );
}
