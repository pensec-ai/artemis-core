import type { BinaryBody } from "../lib/rawHttp";

/** Shown under a message editor whose body is binary and so not editable. */
export function BinaryBodyNote({
  body,
  onRemove,
}: {
  body: BinaryBody;
  onRemove: () => void;
}) {
  return (
    <div className="flex flex-wrap items-center gap-2 px-3 py-1 border-t border-bg-3 bg-bg-1 text-xs text-fg-2">
      <span>Binary body, {body.bytes.length.toLocaleString()} bytes, sent unchanged.</span>
      <button
        onClick={onRemove}
        className="px-2 h-6 rounded border border-bg-3 bg-bg-2 text-fg-1 hover:text-fg-0 hover:bg-bg-3"
      >
        Remove body
      </button>
    </div>
  );
}
