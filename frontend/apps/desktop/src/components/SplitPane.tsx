// Two-pane resizable split with a drag handle; the fraction persists to
// localStorage per `storageKey`.
//
// Why not a third-party splitter: the existing layouts are already
// `min-h-0` / `min-w-0` correct (bg-bg-3 gap, bg-bg-0 panes); a
// hand-rolled splitter avoids a new dep and matches the rest of the UI.

import { useCallback, useEffect, useRef, useState, type ReactNode } from "react";
import clsx from "clsx";

/** How far one arrow key press moves the divider. */
const KEY_STEP = 0.02;

export type SplitDirection = "horizontal" | "vertical";

export function SplitPane({
  direction,
  storageKey,
  defaultFraction = 0.5,
  minFraction = 0.15,
  maxFraction = 0.85,
  className,
  collapsed,
  children,
}: {
  direction: SplitDirection;
  storageKey?: string;
  defaultFraction?: number;
  minFraction?: number;
  maxFraction?: number;
  className?: string;
  /// When set, hides the divider and the matching pane so the other
  /// pane fills the container — but both children stay mounted so
  /// React state survives a collapse / expand cycle.
  collapsed?: "first" | "second";
  children: [ReactNode, ReactNode];
}) {
  const containerRef = useRef<HTMLDivElement>(null);
  const draggingRef = useRef(false);

  const [fraction, setFraction] = useState<number>(() => {
    if (!storageKey || typeof window === "undefined") return defaultFraction;
    try {
      const raw = window.localStorage.getItem(`artemis.split.${storageKey}`);
      if (!raw) return defaultFraction;
      const n = Number(raw);
      if (!Number.isFinite(n)) return defaultFraction;
      return clamp(n, minFraction, maxFraction);
    } catch {
      return defaultFraction;
    }
  });

  useEffect(() => {
    if (!storageKey || typeof window === "undefined") return;
    try {
      window.localStorage.setItem(
        `artemis.split.${storageKey}`,
        String(fraction),
      );
    } catch {
      /* ignore */
    }
  }, [fraction, storageKey]);

  const onMouseDown = useCallback(
    (e: React.MouseEvent) => {
      e.preventDefault();
      draggingRef.current = true;
      // Set body cursor + disable text selection while dragging so
      // crossing into a textarea or pre doesn't change the cursor.
      document.body.style.cursor =
        direction === "horizontal" ? "col-resize" : "row-resize";
      document.body.style.userSelect = "none";
    },
    [direction],
  );

  useEffect(() => {
    function onMove(e: MouseEvent) {
      if (!draggingRef.current) return;
      const el = containerRef.current;
      if (!el) return;
      const rect = el.getBoundingClientRect();
      const f =
        direction === "horizontal"
          ? (e.clientX - rect.left) / rect.width
          : (e.clientY - rect.top) / rect.height;
      setFraction(clamp(f, minFraction, maxFraction));
    }
    function onUp() {
      if (!draggingRef.current) return;
      draggingRef.current = false;
      document.body.style.cursor = "";
      document.body.style.userSelect = "";
    }
    window.addEventListener("mousemove", onMove);
    window.addEventListener("mouseup", onUp);
    return () => {
      window.removeEventListener("mousemove", onMove);
      window.removeEventListener("mouseup", onUp);
    };
  }, [direction, minFraction, maxFraction]);

  const isH = direction === "horizontal";

  function onKeyDown(e: React.KeyboardEvent) {
    const to = {
      [isH ? "ArrowLeft" : "ArrowUp"]: fraction - KEY_STEP,
      [isH ? "ArrowRight" : "ArrowDown"]: fraction + KEY_STEP,
      Home: minFraction,
      End: maxFraction,
      Enter: defaultFraction,
    }[e.key];
    if (to === undefined) return;
    e.preventDefault();
    setFraction(clamp(to, minFraction, maxFraction));
  }

  const [a, b] = children;
  const aHidden = collapsed === "first";
  const bHidden = collapsed === "second";
  // Effective fraction: if one side is collapsed, the other takes the
  // entire container — but we keep the stored `fraction` untouched so
  // the user's resize state is preserved across a collapse / expand
  // cycle.
  const effFraction = aHidden ? 0 : bHidden ? 1 : fraction;
  return (
    <div
      ref={containerRef}
      className={clsx(
        "min-h-0 min-w-0 flex",
        isH ? "flex-row" : "flex-col",
        className,
      )}
    >
      <div
        className={clsx("min-h-0 min-w-0 overflow-hidden", isH ? "h-full" : "w-full")}
        style={{
          flexGrow: effFraction,
          flexShrink: 1,
          flexBasis: 0,
          display: aHidden ? "none" : undefined,
        }}
      >
        {a}
      </div>
      {collapsed == null && (
        <div
          role="separator"
          tabIndex={0}
          aria-label="Resize panes"
          aria-valuemin={Math.round(minFraction * 100)}
          aria-valuemax={Math.round(maxFraction * 100)}
          aria-orientation={isH ? "vertical" : "horizontal"}
          aria-valuenow={Math.round(fraction * 100)}
          onMouseDown={onMouseDown}
          onKeyDown={onKeyDown}
          onDoubleClick={() => setFraction(defaultFraction)}
          title="Drag or use the arrow keys to resize. Double-click or press Enter to reset."
          className={clsx(
            "shrink-0 bg-bg-3 hover:bg-accent/40 focus-visible:bg-accent transition-colors",
            isH ? "w-1 cursor-col-resize" : "h-1 cursor-row-resize",
          )}
        />
      )}
      <div
        className={clsx("min-h-0 min-w-0 overflow-hidden", isH ? "h-full" : "w-full")}
        style={{
          flexGrow: 1 - effFraction,
          flexShrink: 1,
          flexBasis: 0,
          display: bHidden ? "none" : undefined,
        }}
      >
        {b}
      </div>
    </div>
  );
}

function clamp(n: number, lo: number, hi: number): number {
  return Math.max(lo, Math.min(hi, n));
}
