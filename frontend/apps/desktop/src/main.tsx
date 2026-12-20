import React from "react";
import ReactDOM from "react-dom/client";
import App from "./App";
import { ErrorBoundary } from "./components/ErrorBoundary";
import { installPlainTextInputs } from "./lib/plainTextInputs";
import "./index.css";

// Apply the saved theme before the first React render (dark is the default;
// only an explicit "light" preference switches). CSP blocks an inline script
// in index.html, so this module — loaded from 'self' — does it instead.
try {
  if (localStorage.getItem("artemis.theme") === "light") {
    document.documentElement.setAttribute("data-theme", "light");
  }
} catch {
  /* private window / blocked storage: fall back to the dark default */
}

// Suppress the webview's built-in context menu (Print / Save As / Back / …)
// globally. Our own custom menus already call e.preventDefault() before
// opening, but without this handler a right-click on *empty* space still
// pops the browser-default menu. We keep the default on form controls so
// Cut / Copy / Paste on inputs / textareas still works.
if (typeof window !== "undefined") {
  window.addEventListener("contextmenu", (e) => {
    const t = e.target as HTMLElement | null;
    const tag = t?.tagName;
    const editable =
      tag === "INPUT" ||
      tag === "TEXTAREA" ||
      (t && (t as HTMLElement).isContentEditable);
    if (!editable) {
      e.preventDefault();
    }
  });
}

installPlainTextInputs(document.body);

ReactDOM.createRoot(document.getElementById("root")!).render(
  <React.StrictMode>
    <ErrorBoundary>
      <App />
    </ErrorBoundary>
  </React.StrictMode>,
);
