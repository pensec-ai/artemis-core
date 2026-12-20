import { useState } from "react";
import clsx from "clsx";
import { openExternal } from "../lib/openExternal";

/** Root of the Artemis product documentation site. */
export const DOCS_ROOT = "https://arti.ms/docs";

/**
 * Build a docs URL for an optional per-feature slug.
 *   docsUrl()         -> https://arti.ms/docs
 *   docsUrl("proxy")  -> https://arti.ms/docs/proxy
 */
export function docsUrl(feature?: string): string {
  return feature ? `${DOCS_ROOT}/${feature}` : DOCS_ROOT;
}

/**
 * Small, consistent "Learn more" affordance that opens the product docs in the
 * user's default browser.
 */
export function DocsLink({
  feature,
  label = "Learn more",
  className,
}: {
  /** Per-feature docs slug (e.g. "proxy"); omit for the docs root. */
  feature?: string;
  /** Link text; defaults to "Learn more". */
  label?: string;
  /** Extra classes for placement (e.g. "ml-auto text-xs"). */
  className?: string;
}) {
  const [failed, setFailed] = useState(false);
  const url = docsUrl(feature);

  return (
    <a
      href={url}
      onClick={(e) => {
        e.preventDefault();
        openExternal(url).then(
          () => setFailed(false),
          () => setFailed(true),
        );
      }}
      className={clsx(
        "text-accent hover:underline whitespace-nowrap",
        className,
      )}
      title={`Open the Artemis documentation${feature ? ` for ${feature}` : ""}`}
    >
      {failed ? `Could not open ${url}` : `${label} ↗`}
    </a>
  );
}
