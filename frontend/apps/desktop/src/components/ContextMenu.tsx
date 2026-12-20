import { useEffect, useRef, useState, type KeyboardEvent as ReactKeyboardEvent } from "react";
import clsx from "clsx";

export type MenuItem =
  | { kind: "item"; label: string; onClick: () => void; disabled?: boolean; accent?: boolean }
  | { kind: "sep" }
  | { kind: "submenu"; label: string; items: MenuItem[] };

const MENU_WIDTH = 220;
const SUBMENU_WIDTH = 190;

/** The enabled entries of one menu level, without those of open submenus. */
function entries(menu: HTMLElement): HTMLElement[] {
  return [...menu.querySelectorAll<HTMLElement>('[role="menuitem"]')].filter(
    (el) => el.closest('[role="menu"]') === menu && !el.hasAttribute("disabled"),
  );
}

function moveFocus(e: ReactKeyboardEvent<HTMLElement>) {
  const items = entries(e.currentTarget);
  const at = items.indexOf(document.activeElement as HTMLElement);
  const to = {
    ArrowDown: (at + 1) % items.length,
    ArrowUp: at <= 0 ? items.length - 1 : at - 1,
    Home: 0,
    End: items.length - 1,
  }[e.key];
  if (to === undefined) return false;
  e.preventDefault();
  e.stopPropagation();
  items[to]?.focus();
  return true;
}

export function ContextMenu({
  x,
  y,
  items,
  onClose,
}: {
  x: number;
  y: number;
  items: MenuItem[];
  onClose: () => void;
}) {
  const rootRef = useRef<HTMLDivElement>(null);

  useEffect(() => {
    const opener = document.activeElement as HTMLElement | null;
    const root = rootRef.current;
    if (root) entries(root)[0]?.focus();
    return () => {
      // Leave focus alone if the chosen action has already moved it.
      const now = document.activeElement;
      if (!now || now === document.body || root?.contains(now)) {
        opener?.focus({ preventScroll: true });
      }
    };
  }, []);

  useEffect(() => {
    function onDoc(e: MouseEvent) {
      if (!rootRef.current) return;
      if (!rootRef.current.contains(e.target as Node)) onClose();
    }
    function onKey(e: KeyboardEvent) {
      if (e.key === "Escape") onClose();
    }
    document.addEventListener("mousedown", onDoc);
    document.addEventListener("keydown", onKey);
    return () => {
      document.removeEventListener("mousedown", onDoc);
      document.removeEventListener("keydown", onKey);
    };
  }, [onClose]);

  // Clamp to viewport.
  const left = Math.max(4, Math.min(x, window.innerWidth - MENU_WIDTH));
  const top = Math.max(4, Math.min(y, window.innerHeight - items.length * 28 - 8));
  const flip = left + MENU_WIDTH + SUBMENU_WIDTH > window.innerWidth;

  return (
    <div
      ref={rootRef}
      role="menu"
      style={{ position: "fixed", left, top, zIndex: 1000 }}
      className="min-w-[200px] bg-bg-2 border border-bg-3 rounded shadow-lg py-1 text-sm"
      onClick={(e) => e.stopPropagation()}
      onKeyDown={(e) => {
        if (moveFocus(e)) return;
        if (e.key === "Tab") {
          e.preventDefault();
          onClose();
        }
      }}
    >
      {items.map((it, i) => (
        <Row key={i} item={it} flip={flip} onClose={onClose} />
      ))}
    </div>
  );
}

const ROW_CLASS =
  "w-full text-left px-3 py-1 hover:bg-bg-3 focus:bg-bg-3 focus:outline-none disabled:opacity-40 disabled:cursor-not-allowed";

function Row({ item, flip, onClose }: { item: MenuItem; flip: boolean; onClose: () => void }) {
  if (item.kind === "sep") return <div role="separator" className="my-1 border-t border-bg-3" />;
  if (item.kind === "submenu") return <Submenu item={item} flip={flip} onClose={onClose} />;
  return (
    <button
      type="button"
      role="menuitem"
      tabIndex={-1}
      disabled={item.disabled}
      onMouseEnter={(e) => e.currentTarget.focus({ preventScroll: true })}
      onClick={() => {
        item.onClick();
        onClose();
      }}
      className={clsx("block", ROW_CLASS, item.accent ? "text-accent" : "text-fg-0")}
    >
      {item.label}
    </button>
  );
}

function Submenu({
  item,
  flip,
  onClose,
}: {
  item: { label: string; items: MenuItem[] };
  flip: boolean;
  onClose: () => void;
}) {
  const [open, setOpen] = useState(false);
  const triggerRef = useRef<HTMLButtonElement>(null);
  const menuRef = useRef<HTMLDivElement>(null);
  const focusFirst = useRef(false);

  useEffect(() => {
    if (open && focusFirst.current && menuRef.current) entries(menuRef.current)[0]?.focus();
    focusFirst.current = false;
  }, [open]);

  return (
    <div
      className="relative"
      onMouseEnter={() => setOpen(true)}
      onMouseLeave={() => setOpen(false)}
    >
      <button
        ref={triggerRef}
        type="button"
        role="menuitem"
        tabIndex={-1}
        aria-haspopup="menu"
        aria-expanded={open}
        onMouseEnter={(e) => e.currentTarget.focus({ preventScroll: true })}
        onClick={() => setOpen(true)}
        onKeyDown={(e) => {
          if (e.key !== "ArrowRight" && e.key !== "Enter" && e.key !== " ") return;
          e.preventDefault();
          if (open && menuRef.current) entries(menuRef.current)[0]?.focus();
          focusFirst.current = !open;
          setOpen(true);
        }}
        className={clsx("flex items-center justify-between text-fg-0", ROW_CLASS)}
      >
        <span>{item.label}</span>
        <span aria-hidden className="text-fg-2">▸</span>
      </button>
      {open && (
        <div
          ref={menuRef}
          role="menu"
          aria-label={item.label}
          className={clsx(
            "absolute top-0 min-w-[180px] bg-bg-2 border border-bg-3 rounded shadow-lg py-1",
            flip ? "right-full mr-px" : "left-full ml-px",
          )}
          onKeyDown={(e) => {
            if (moveFocus(e)) return;
            if (e.key === "ArrowLeft" || e.key === "Escape") {
              e.preventDefault();
              // Otherwise the document listener closes the whole menu.
              e.stopPropagation();
              triggerRef.current?.focus();
              setOpen(false);
            }
          }}
        >
          {item.items.map((sub, i) => (
            <Row key={i} item={sub} flip={flip} onClose={onClose} />
          ))}
        </div>
      )}
    </div>
  );
}
