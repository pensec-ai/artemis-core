import { useRef } from "react";
import clsx from "clsx";
import { Dialog } from "./Dialog";

export function ConfirmDialog({
  open,
  title,
  message,
  confirmLabel = "OK",
  cancelLabel = "Cancel",
  destructive = false,
  onConfirm,
  onCancel,
}: {
  open: boolean;
  title: string;
  message: React.ReactNode;
  confirmLabel?: string;
  cancelLabel?: string;
  destructive?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}) {
  // A stray Enter must not confirm anything.
  const cancelBtnRef = useRef<HTMLButtonElement>(null);
  if (!open) return null;

  return (
    <Dialog
      labelledBy="confirm-dialog-title"
      onClose={onCancel}
      initialFocus={cancelBtnRef}
      className="min-w-[320px] !max-w-[480px]"
    >
      <div className="px-4 py-3 border-b border-bg-3">
        <h2 id="confirm-dialog-title" className="text-fg-0 text-sm font-semibold">
          {title}
        </h2>
      </div>
      <div className="px-4 py-3 text-sm text-fg-1 overflow-auto">{message}</div>
      <div className="px-4 py-3 flex justify-end gap-2 border-t border-bg-3">
        <button
          ref={cancelBtnRef}
          onClick={onCancel}
          className="px-3 h-7 text-xs text-fg-1 bg-bg-2 border border-bg-3 rounded hover:text-fg-0 hover:border-fg-2"
        >
          {cancelLabel}
        </button>
        <button
          onClick={onConfirm}
          className={clsx(
            "px-3 h-7 text-xs rounded border",
            destructive
              ? "text-err border-err/60 hover:bg-err/15"
              : "text-fg-0 border-accent hover:bg-accent/15",
          )}
        >
          {confirmLabel}
        </button>
      </div>
    </Dialog>
  );
}
