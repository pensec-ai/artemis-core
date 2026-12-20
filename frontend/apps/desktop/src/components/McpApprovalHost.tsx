import { useEffect, useRef, useState } from "react";
import {
  api,
  onMcpApprovalPending,
  onMcpApprovalResolved,
  type PendingApproval,
} from "../ipc";
import { ApprovalModal } from "./ApprovalModal";

export function McpApprovalHost() {
  const [queue, setQueue] = useState<PendingApproval[]>([]);
  const [notice, setNotice] = useState<string | null>(null);
  const queueRef = useRef(queue);

  function update(next: PendingApproval[]) {
    queueRef.current = next;
    setQueue(next);
  }

  /** Take a request off the queue; undefined if it was already gone. */
  function take(id: string): PendingApproval | undefined {
    const found = queueRef.current.find((x) => x.id === id);
    if (found) update(queueRef.current.filter((x) => x.id !== id));
    return found;
  }

  useEffect(() => {
    let active = true;
    const unsubs: Array<() => void> = [];
    const keep = (u: () => void) => (active ? unsubs.push(u) : u());
    // Requests that end while the initial list is still loading.
    const ended = new Set<string>();

    function add(list: PendingApproval[]) {
      if (!active) return;
      const known = new Set(queueRef.current.map((x) => x.id));
      const fresh = list.filter((x) => !known.has(x.id) && !ended.has(x.id));
      if (fresh.length > 0) update([...queueRef.current, ...fresh]);
    }

    // Listen first, then list, so a request cannot fall between the two.
    Promise.all([
      onMcpApprovalPending((p) => add([p])).then(keep),
      onMcpApprovalResolved(({ id, outcome }) => {
        ended.add(id);
        const gone = take(id);
        if (!gone) return;
        if (outcome === "expired") {
          setNotice(`The request for ${gone.tool} expired. It was not run.`);
        } else if (outcome === "withdrawn") {
          setNotice(`The request for ${gone.tool} was withdrawn. It was not run.`);
        }
      }).then(keep),
    ])
      .then(() => api.mcpListPending())
      // Ids sort by creation time; the backend list has no order.
      .then((list) => add([...list].sort((a, b) => (a.id < b.id ? -1 : 1))))
      .catch((e) => console.warn("could not load pending approvals:", e));

    return () => {
      active = false;
      for (const u of unsubs) u();
    };
  }, []);

  async function decide(p: PendingApproval, approved: boolean) {
    setNotice(null);
    take(p.id);
    try {
      await api.mcpResolveApproval(p.id, approved);
    } catch {
      if (approved) setNotice(`The request for ${p.tool} had already ended. It was not allowed.`);
    }
  }

  const head = queue[0];

  return (
    <>
      {head && (
        <ApprovalModal
          key={head.id}
          request={{ ...head, args: safeJson(head.args_preview) }}
          waiting={queue.length - 1}
          onDecide={(approved) => decide(head, approved)}
        />
      )}
      {/* Above the dialog, so it is seen while another request is open. */}
      <div role="status" className="fixed top-3 inset-x-0 z-[95] flex justify-center pointer-events-none">
        {notice && (
          <div className="pointer-events-auto flex items-center gap-3 max-w-[90vw] px-3 py-2 text-xs text-fg-0 bg-bg-1 border border-warn/60 rounded shadow-xl">
            <span className="break-words min-w-0">{notice}</span>
            <button
              onClick={() => setNotice(null)}
              className="shrink-0 text-fg-2 hover:text-fg-0"
            >
              Dismiss
            </button>
          </div>
        )}
      </div>
    </>
  );
}

/// Parse the gateway's stringified args; fall back to the raw string when
/// it isn't JSON (shouldn't happen, but we don't want the modal to crash
/// on a malformed payload).
function safeJson(s: string): unknown {
  try {
    return JSON.parse(s);
  } catch {
    return s;
  }
}
