// Text fields hold requests, payloads and hostnames, so the OS must not
// spell-correct or capitalise them. `autocorrect` and `autocapitalize` are only
// inherited from a form, so every field needs them set.

const FIELDS = "input, textarea";
const ATTRIBUTES: [string, string][] = [
  ["spellcheck", "false"],
  ["autocorrect", "off"],
  ["autocapitalize", "off"],
];

function apply(field: Element) {
  for (const [name, value] of ATTRIBUTES) {
    if (!field.hasAttribute(name)) field.setAttribute(name, value);
  }
}

function applyWithin(node: Element) {
  if (node.matches(FIELDS)) apply(node);
  node.querySelectorAll(FIELDS).forEach(apply);
}

/** Turn off text substitution for every field under `root`, now and as fields
 *  are added. Returns a function that stops watching. */
export function installPlainTextInputs(root: Element): () => void {
  applyWithin(root);
  const observer = new MutationObserver((records) => {
    for (const record of records) {
      record.addedNodes.forEach((n) => {
        if (n instanceof Element) applyWithin(n);
      });
    }
  });
  observer.observe(root, { childList: true, subtree: true });
  return () => observer.disconnect();
}
