import { useLayoutEffect, useRef, useState, type ReactNode, type RefObject } from "react";
import { createPortal } from "react-dom";
import clsx from "clsx";

interface OpenDialog {
  panel: HTMLElement;
  alwaysOnTop: boolean;
  /** Where focus goes when this dialog closes. */
  returnTo: Element | null;
}

// Open dialogs, oldest first. Only the top one reacts to the keyboard.
const openDialogs: OpenDialog[] = [];

function topDialog(): OpenDialog | undefined {
  return openDialogs.filter((d) => d.alwaysOnTop).at(-1) ?? openDialogs.at(-1);
}

function focusableIn(panel: HTMLElement): HTMLElement[] {
  const all = panel.querySelectorAll<HTMLElement>(
    'a[href], button:enabled, input:enabled, select:enabled, textarea:enabled, [tabindex="0"]',
  );
  // A radio group is one tab stop: its checked option.
  return [...all].filter(
    (el) => !(el instanceof HTMLInputElement && el.type === "radio" && !el.checked),
  );
}

/** Modal shell: focus moves in on open, stays inside, and returns on close.
 *  Render it only while open. */
export function Dialog({
  labelledBy,
  onClose,
  initialFocus,
  alwaysOnTop = false,
  closeOnBackdrop = true,
  className,
  children,
}: {
  /** Id of the element that titles the dialog. */
  labelledBy: string;
  /** Called on Escape, and on a backdrop click if `closeOnBackdrop`. */
  onClose: () => void;
  /** Defaults to the first field, else the panel itself. */
  initialFocus?: RefObject<HTMLElement>;
  /** Stays above, and keeps the keyboard from, dialogs opened later. */
  alwaysOnTop?: boolean;
  closeOnBackdrop?: boolean;
  className?: string;
  children: ReactNode;
}) {
  const panelRef = useRef<HTMLDivElement>(null);
  // Read while rendering: an autoFocus child takes focus before effects run.
  const [opener] = useState(() => {
    const element = document.activeElement;
    return { element, dialog: openDialogs.find((d) => d.panel.contains(element)) };
  });
  const onCloseRef = useRef(onClose);
  useLayoutEffect(() => {
    onCloseRef.current = onClose;
  });

  useLayoutEffect(() => {
    const panel = panelRef.current!;
    // When this dialog replaces another, focus goes back to where that one
    // would have sent it.
    const returnTo = opener.element?.isConnected
      ? opener.element
      : (opener.dialog?.returnTo ?? null);
    const self: OpenDialog = { panel, alwaysOnTop, returnTo };
    openDialogs.push(self);
    if (topDialog() === self && !panel.contains(document.activeElement)) {
      const target =
        initialFocus?.current ??
        panel.querySelector<HTMLElement>("input:enabled, select:enabled, textarea:enabled") ??
        panel;
      target.focus();
    }

    function onKey(e: KeyboardEvent) {
      if (topDialog() !== self || e.isComposing) return;
      if (e.key === "Escape") {
        e.preventDefault();
        // Nothing underneath may react to the same key press.
        e.stopImmediatePropagation();
        if (!e.repeat) onCloseRef.current();
      } else if (e.key === "Tab") {
        // Moved by hand because WebKit skips buttons when tabbing by default.
        e.preventDefault();
        const stops = focusableIn(panel);
        if (stops.length === 0) return;
        const at = stops.indexOf(document.activeElement as HTMLElement);
        const next = e.shiftKey ? (at <= 0 ? stops.length - 1 : at - 1) : (at + 1) % stops.length;
        stops[next].focus();
      }
    }
    document.addEventListener("keydown", onKey, true);

    return () => {
      document.removeEventListener("keydown", onKey, true);
      const wasTop = topDialog() === self;
      openDialogs.splice(openDialogs.indexOf(self), 1);
      if (!wasTop) return;
      const below = topDialog()?.panel;
      if (
        returnTo instanceof HTMLElement &&
        returnTo.isConnected &&
        (!below || below.contains(returnTo))
      ) {
        returnTo.focus();
      } else {
        below?.focus();
      }
    };
    // Focus moves once per opening, not on every parent render.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  return createPortal(
    <div
      className={clsx(
        "fixed inset-0 flex items-center justify-center bg-black/60",
        alwaysOnTop ? "z-[90]" : "z-[60]",
      )}
      onMouseDown={(e) => {
        if (closeOnBackdrop && e.target === e.currentTarget) onClose();
      }}
    >
      <div
        ref={panelRef}
        role="dialog"
        aria-modal="true"
        aria-labelledby={labelledBy}
        tabIndex={-1}
        className={clsx(
          "max-w-[95vw] max-h-[90vh] flex flex-col bg-bg-1 border border-bg-3 rounded shadow-xl outline-none",
          className,
        )}
      >
        {children}
      </div>
    </div>,
    document.body,
  );
}
