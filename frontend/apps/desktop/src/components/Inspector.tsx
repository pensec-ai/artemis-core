// The host view's raw textarea stays the source of truth: `raw` flows in as
// a prop and edits push back through `onChange`. We re-parse `raw` every
// render, so there's no local mirror of the message to drift out of sync.

import { useMemo, useState } from "react";
import clsx from "clsx";
import { applyEdit, parseMessage, type Field, type Section } from "../inspector/parse";

const SECTION_ORDER: { key: Section; label: string }[] = [
  { key: "query", label: "Query params" },
  { key: "cookies", label: "Cookies" },
  { key: "body", label: "Body params" },
  { key: "headers", label: "Headers" },
];

export function Inspector({
  raw,
  onChange,
  onClose,
}: {
  raw: string;
  /** Omit for a read-only Inspector (e.g. over a response). */
  onChange?: (raw: string) => void;
  /** When provided, renders a collapse/close affordance in the header. */
  onClose?: () => void;
}) {
  const parsed = useMemo(() => parseMessage(raw), [raw]);
  const readOnly = !onChange;

  const bySection = useMemo(() => {
    const map: Record<Section, Field[]> = { query: [], cookies: [], body: [], headers: [] };
    for (const f of parsed.fields) map[f.section].push(f);
    return map;
  }, [parsed]);

  const total = parsed.fields.length;

  return (
    <div className="flex flex-col min-h-0 h-full bg-bg-0 w-[320px] max-w-[45%] shrink-0 border-l border-bg-3">
      <div className="flex items-center gap-2 px-3 h-8 border-b border-bg-3 bg-bg-1 shrink-0">
        <span className="text-2xs uppercase tracking-wide text-fg-1">Inspector</span>
        <span className="text-2xs text-fg-2">
          {parsed.isResponse ? "response" : parsed.method ?? "message"} · {total} field
          {total === 1 ? "" : "s"}
        </span>
        {onClose && (
          <button
            onClick={onClose}
            className="ml-auto text-fg-2 hover:text-fg-0 text-sm leading-none"
            title="Hide Inspector"
            aria-label="Hide Inspector"
          >
            ×
          </button>
        )}
      </div>

      <div className="flex-1 overflow-auto">
        {total === 0 ? (
          <div className="m-auto h-full flex items-center justify-center text-fg-2 text-xs text-center px-6">
            No fields
          </div>
        ) : (
          SECTION_ORDER.map(({ key, label }) =>
            bySection[key].length === 0 ? null : (
              <SectionBlock
                key={key}
                label={label}
                fields={bySection[key]}
                readOnly={readOnly}
                onEdit={(id, value) => onChange?.(applyEdit(raw, { id, value }))}
              />
            ),
          )
        )}
      </div>
    </div>
  );
}

function SectionBlock({
  label,
  fields,
  readOnly,
  onEdit,
}: {
  label: string;
  fields: Field[];
  readOnly: boolean;
  onEdit: (id: string, value: string) => void;
}) {
  const [open, setOpen] = useState(true);
  return (
    <div className="border-b border-bg-3">
      <button
        aria-expanded={open}
        className="flex w-full items-center gap-2 px-3 h-7 bg-bg-1 text-left select-none"
        onClick={() => setOpen((o) => !o)}
      >
        <span aria-hidden="true" className="text-fg-2 w-3 text-xs">{open ? "▾" : "▸"}</span>
        <span className="text-2xs uppercase tracking-wide text-fg-1">{label}</span>
        <span className="ml-auto text-2xs text-fg-2">{fields.length}</span>
      </button>
      {open && (
        <div className="px-3 py-2 space-y-1.5">
          {fields.map((f) => (
            <label key={f.id} className="flex items-center gap-2 text-xs">
              <span
                className="text-fg-2 font-mono truncate w-28 shrink-0 text-right"
                title={f.name}
              >
                {f.name}
              </span>
              <input
                value={f.value}
                readOnly={readOnly}
                onChange={(e) => onEdit(f.id, e.target.value)}
                className={clsx(
                  "flex-1 min-w-0 bg-bg-2 px-2 h-6 rounded font-mono text-xs outline-none",
                  readOnly ? "text-fg-2 cursor-default" : "text-fg-0 focus:ring-1 focus:ring-accent",
                )}
                spellCheck={false}
              />
            </label>
          ))}
        </div>
      )}
    </div>
  );
}
