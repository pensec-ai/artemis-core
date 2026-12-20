// Colour-coded severity pill, shared by the findings table and detail panel.
//
// The app's custom palette (accent/ok/warn/err) only carries four semantic
// colours, but findings need five *distinct* severity levels. We therefore
// reach for Tailwind's built-in palette here (red / orange / amber / blue /
// slate), which stays available because `tailwind.config` extends rather than
// replaces `theme.colors`. Class strings are written out in full (no runtime
// string concatenation) so Tailwind's content scanner keeps them.

import clsx from "clsx";
import type { Severity } from "../api/findings";

/** Rank used for sorting Critical→Info. Exported so the table can sort rows
 *  without re-deriving the ordering. */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
  info: 0,
};

const SEVERITY_CLASS: Record<Severity, string> = {
  critical: "bg-red-500/20 text-red-400 border-red-500/40",
  high: "bg-orange-500/20 text-orange-400 border-orange-500/40",
  medium: "bg-amber-400/20 text-amber-300 border-amber-400/40",
  low: "bg-blue-500/20 text-blue-300 border-blue-500/40",
  info: "bg-slate-500/20 text-slate-300 border-slate-500/40",
};

export function SeverityBadge({ severity }: { severity: Severity }) {
  return (
    <span
      className={clsx(
        "px-1.5 h-5 inline-flex items-center rounded border text-2xs uppercase tracking-wide",
        SEVERITY_CLASS[severity],
      )}
    >
      {severity}
    </span>
  );
}
