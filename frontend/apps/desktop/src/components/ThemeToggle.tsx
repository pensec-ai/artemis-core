import { useEffect, useState } from "react";

const KEY = "artemis.theme";

function readPref(): "light" | "dark" {
  try {
    return localStorage.getItem(KEY) === "light" ? "light" : "dark";
  } catch {
    return "dark";
  }
}

/**
 * Light/dark switch. **Dark is the default.** The choice persists per browser
 * in `localStorage` and is applied before paint (see `main.tsx`) so there's no
 * flash of the wrong theme before React mounts. Colors come from CSS variables
 * (see `index.css`); flipping `data-theme` on `<html>` swaps the whole palette,
 * so no component needs to know about the theme.
 */
export function ThemeToggle() {
  const [theme, setTheme] = useState<"light" | "dark">(readPref);

  useEffect(() => {
    const root = document.documentElement;
    if (theme === "light") root.setAttribute("data-theme", "light");
    else root.removeAttribute("data-theme");
    try {
      localStorage.setItem(KEY, theme);
    } catch {
      /* private window / blocked storage: keep the in-memory choice */
    }
  }, [theme]);

  const next = theme === "light" ? "dark" : "light";
  return (
    <button
      onClick={() => setTheme(next)}
      className="h-6 w-6 shrink-0 rounded grid place-items-center bg-bg-2 text-fg-2 hover:text-fg-0"
      title={`Switch to ${next} theme`}
      aria-label={`Switch to ${next} theme`}
    >
      {theme === "light" ? "☀" : "☾"}
    </button>
  );
}
