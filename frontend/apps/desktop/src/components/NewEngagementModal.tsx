import { useEffect, useState } from "react";
import clsx from "clsx";
import { api } from "../ipc";
import { Dialog } from "./Dialog";

export function NewEngagementModal({
  open,
  onClose,
  onCreated,
}: {
  open: boolean;
  onClose: () => void;
  onCreated: (id: string) => void;
}) {
  const [name, setName] = useState("");
  const [authDoc, setAuthDoc] = useState("");
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (open) {
      setName("");
      setAuthDoc("");
      setErr(null);
      setBusy(false);
    }
  }, [open]);

  if (!open) return null;

  async function save() {
    const n = name.trim();
    if (!n) {
      setErr("A name is required.");
      return;
    }
    setBusy(true);
    setErr(null);
    try {
      const id = await api.engagementCreate(n, authDoc);
      onCreated(id);
      onClose();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog labelledBy="new-project-title" onClose={onClose} className="w-[min(620px,95vw)]">
      <div className="px-4 py-3 border-b border-bg-3 flex items-center gap-3">
        <h2 id="new-project-title" className="text-fg-0 text-sm font-semibold">
          New project
        </h2>
        <button
          className="ml-auto text-fg-2 hover:text-fg-0 text-sm"
          onClick={onClose}
          aria-label="Close"
        >
          ✕
        </button>
      </div>

      {err && (
        <div className="px-4 py-1.5 text-2xs text-err border-b border-err/40 bg-err/10">
          {err}
        </div>
      )}

      <div className="px-4 py-3 overflow-auto space-y-3">
        <label className="block space-y-1">
          <span className="text-xs uppercase tracking-wide text-fg-2">Name</span>
          <input
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. Acme Q4 external pentest"
            className="w-full bg-bg-0 text-fg-0 border border-bg-3 rounded px-2 h-8 text-xs outline-none focus:border-accent"
          />
        </label>
        <label className="block space-y-1">
          <span className="text-xs uppercase tracking-wide text-fg-2">
            Authorization document <span className="normal-case">(optional)</span>
          </span>
          <textarea
            value={authDoc}
            onChange={(e) => setAuthDoc(e.target.value)}
            spellCheck={false}
            placeholder="Paste the scope or authorization letter"
            className="w-full h-48 bg-bg-0 text-fg-0 border border-bg-3 rounded p-2 text-xs font-mono resize-vertical outline-none focus:border-accent"
          />
          <span className="block text-2xs text-fg-2">
            A BLAKE3 hash of this text is saved with the project.
          </span>
        </label>
      </div>

      <div className="px-4 py-3 border-t border-bg-3 flex justify-end gap-2">
        <button
          className="px-3 h-7 text-xs text-fg-1 bg-bg-2 border border-bg-3 rounded hover:text-fg-0"
          onClick={onClose}
        >
          Cancel
        </button>
        <button
          className={clsx(
            "px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15",
            "disabled:opacity-40",
          )}
          onClick={save}
          disabled={busy || !name.trim()}
        >
          {busy ? "Creating…" : "Create project"}
        </button>
      </div>
    </Dialog>
  );
}
