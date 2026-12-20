/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{ts,tsx}"],
  theme: {
    extend: {
      fontFamily: {
        mono: ["JetBrains Mono", "Consolas", "Menlo", "monospace"],
        // Header wordmark only; @font-face lives in index.css.
        wordmark: ["Artemis Wordmark", "Consolas", "monospace"],
      },
      fontSize: {
        // bump the tiny/small scale so the dense UI stays readable.
        "2xs": ["0.75rem", { lineHeight: "1rem" }],
        xs: ["0.875rem", { lineHeight: "1.25rem" }],
        sm: ["0.9375rem", { lineHeight: "1.375rem" }],
      },
      // Colors are CSS variables (channels, so Tailwind opacity modifiers like
      // `bg-accent/20` still work). The palette is defined in index.css: dark
      // on :root (default), light under :root[data-theme="light"].
      colors: {
        bg: {
          0: "rgb(var(--bg-0) / <alpha-value>)",
          1: "rgb(var(--bg-1) / <alpha-value>)",
          2: "rgb(var(--bg-2) / <alpha-value>)",
          3: "rgb(var(--bg-3) / <alpha-value>)",
        },
        fg: {
          0: "rgb(var(--fg-0) / <alpha-value>)",
          1: "rgb(var(--fg-1) / <alpha-value>)",
          2: "rgb(var(--fg-2) / <alpha-value>)",
        },
        accent: "rgb(var(--accent) / <alpha-value>)",
        ok: "rgb(var(--ok) / <alpha-value>)",
        warn: "rgb(var(--warn) / <alpha-value>)",
        err: "rgb(var(--err) / <alpha-value>)",
      },
    },
  },
  plugins: [],
};
