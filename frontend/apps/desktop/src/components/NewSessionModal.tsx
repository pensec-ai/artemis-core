import { useEffect, useState } from "react";
import clsx from "clsx";
import { api, type ProviderInfo, type ProviderKind } from "../ipc";
import { needsKey } from "../lib/providers";
import { Dialog } from "./Dialog";

export function NewSessionModal({
  open,
  providers,
  defaultProviderId,
  projectName,
  onClose,
  onCreate,
}: {
  open: boolean;
  providers: ProviderInfo[];
  defaultProviderId: string | null;
  projectName: string;
  onClose: () => void;
  /// Create + select the chat. Throws to surface an error in the modal.
  onCreate: (args: {
    providerId: string;
    model: string;
    label: string;
  }) => Promise<void>;
}) {
  const [providerId, setProviderId] = useState("");
  const [model, setModel] = useState("");
  const [baseUrl, setBaseUrl] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [reuseKey, setReuseKey] = useState(true);
  const [label, setLabel] = useState("");
  const [models, setModels] = useState<string[]>([]);
  const [modelsLoading, setModelsLoading] = useState(false);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  const provider = providers.find((p) => p.id === providerId) ?? null;
  const isCompat = provider?.kind === "openai_compat";
  const effectiveBase = isCompat ? baseUrl : (provider?.base_url ?? null);
  const keyRequired = provider ? needsKey(provider.kind, effectiveBase) : false;

  // Reset the form each time the modal opens, seeding from the default
  // provider.
  useEffect(() => {
    if (!open) return;
    const initId =
      defaultProviderId && providers.some((p) => p.id === defaultProviderId)
        ? defaultProviderId
        : (providers[0]?.id ?? "");
    setProviderId(initId);
    setApiKey("");
    setLabel("");
    setErr(null);
    setBusy(false);
  }, [open, defaultProviderId, providers]);

  // When the chosen provider changes, seed model / base URL / key defaults
  // from its config and fetch its model catalogue.
  useEffect(() => {
    if (!open || !provider) return;
    setModel(provider.default_model ?? "");
    setBaseUrl(provider.base_url ?? "");
    setReuseKey(provider.has_key);
    setApiKey("");
    setErr(null);

    let cancelled = false;
    setModelsLoading(true);
    setModels([]);
    api
      .providerListModels(provider.id)
      .then((ms) => !cancelled && setModels(ms))
      .catch(() => !cancelled && setModels([]))
      .finally(() => !cancelled && setModelsLoading(false));
    return () => {
      cancelled = true;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, providerId]);

  if (!open) return null;

  const showKeyInput = !provider?.has_key || !reuseKey;

  async function create() {
    if (!provider) return;
    const m = model.trim();
    if (!m) {
      setErr("Choose or enter a model.");
      return;
    }
    const base = isCompat ? baseUrl.trim() : (provider.base_url ?? null);
    if (isCompat && !base) {
      setErr("This provider needs an endpoint URL (e.g. http://localhost:11434/v1).");
      return;
    }
    const enteredKey = showKeyInput ? apiKey.trim() : "";

    setBusy(true);
    setErr(null);
    try {
      // Persist config when anything changed or a new key was entered. Omitting
      // api_key leaves any existing in-memory key untouched.
      const baseChanged = isCompat && base !== (provider.base_url ?? "");
      const modelChanged = m !== (provider.default_model ?? "");
      if (enteredKey || baseChanged || modelChanged) {
        await api.providerUpsert({
          id: provider.id,
          kind: provider.kind as ProviderKind,
          name: provider.name,
          base_url: base,
          default_model: m,
          flags: provider.flags,
          api_key: enteredKey || undefined,
        });
      }
      // Validate a freshly-entered key so a bad one is caught here, not on the
      // first turn. Reused keys and keyless local endpoints skip the probe.
      if (enteredKey) {
        await api.providerTest(provider.id, m);
      }
      await onCreate({ providerId: provider.id, model: m, label: label.trim() });
      onClose();
    } catch (e) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Dialog labelledBy="new-chat-title" onClose={onClose} className="w-[min(560px,95vw)]">
      <div className="px-4 py-3 border-b border-bg-3 flex items-center gap-3">
        <h2 id="new-chat-title" className="text-fg-0 text-sm font-semibold">
          New chat
        </h2>
        <span className="text-2xs text-fg-2">in {projectName}</span>
        <button
          className="ml-auto text-fg-2 hover:text-fg-0 text-sm"
          onClick={onClose}
          aria-label="Close"
        >
          ✕
        </button>
      </div>

      {err && (
        <div className="px-4 py-1.5 text-2xs text-err border-b border-err/40 bg-err/10">
          {err}
        </div>
      )}

      <div className="px-4 py-3 overflow-auto space-y-3">
        {/* Provider */}
        <label className="block space-y-1">
          <span className="text-xs uppercase tracking-wide text-fg-2">Provider</span>
          <select
            value={providerId}
            onChange={(e) => setProviderId(e.target.value)}
            className="w-full bg-bg-0 text-fg-0 border border-bg-3 rounded px-2 h-8 text-xs outline-none focus:border-accent"
          >
            {providers.length === 0 && <option value="">No providers configured</option>}
            {providers.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
                {p.has_key ? " · key set" : ""}
              </option>
            ))}
          </select>
        </label>

        {/* Endpoint URL — only for OpenAI-compatible (local / OpenRouter). */}
        {isCompat && (
          <label className="block space-y-1">
            <span className="text-xs uppercase tracking-wide text-fg-2">Endpoint URL</span>
            <input
              value={baseUrl}
              onChange={(e) => setBaseUrl(e.target.value)}
              placeholder="http://localhost:11434/v1"
              spellCheck={false}
              className="w-full bg-bg-0 text-fg-0 border border-bg-3 rounded px-2 h-8 text-xs font-mono outline-none focus:border-accent"
            />
            <span className="text-2xs text-fg-2">
              OpenAI-compatible base URL. Local servers such as Ollama need no key.
            </span>
          </label>
        )}

        {/* Model */}
        <label className="block space-y-1">
          <span className="text-xs uppercase tracking-wide text-fg-2">
            Model{" "}
            {modelsLoading && <span className="text-fg-2 normal-case">· loading…</span>}
          </span>
          <input
            value={model}
            onChange={(e) => setModel(e.target.value)}
            list="new-chat-models"
            placeholder="Model ID"
            spellCheck={false}
            className="w-full bg-bg-0 text-fg-0 border border-bg-3 rounded px-2 h-8 text-xs font-mono outline-none focus:border-accent"
          />
          <datalist id="new-chat-models">
            {models.map((m) => (
              <option key={m} value={m} />
            ))}
          </datalist>
          {!modelsLoading && models.length === 0 && (
            <span className="text-2xs text-fg-2">
              No model list available. Enter the model ID.
            </span>
          )}
        </label>

        {/* Key — reuse checkbox when one is already held, else an input. */}
        {provider?.has_key && (
          <label className="flex items-center gap-2 text-xs text-fg-1">
            <input
              type="checkbox"
              checked={reuseKey}
              onChange={(e) => setReuseKey(e.target.checked)}
            />
            Reuse the saved key for {provider.name}
          </label>
        )}
        {showKeyInput && (
          <label className="block space-y-1">
            <span className="text-xs uppercase tracking-wide text-fg-2">
              API key{" "}
              <span className="normal-case">
                {keyRequired ? "" : "(optional for local servers)"}
              </span>
            </span>
            <input
              type="password"
              value={apiKey}
              onChange={(e) => setApiKey(e.target.value)}
              placeholder={keyRequired ? "API key" : "Leave blank for a local server"}
              className="w-full bg-bg-0 text-fg-0 border border-bg-3 rounded px-2 h-8 text-xs font-mono outline-none focus:border-accent"
            />
            <span className="text-2xs text-fg-2">
              Kept in memory until Artemis closes. Checked before the chat opens.
            </span>
          </label>
        )}

        {/* Name */}
        <label className="block space-y-1">
          <span className="text-xs uppercase tracking-wide text-fg-2">
            Chat name <span className="normal-case">(optional)</span>
          </span>
          <input
            value={label}
            onChange={(e) => setLabel(e.target.value)}
            placeholder="e.g. Login flow recon"
            className="w-full bg-bg-0 text-fg-0 border border-bg-3 rounded px-2 h-8 text-xs outline-none focus:border-accent"
          />
        </label>

        {keyRequired && !provider?.has_key && !apiKey.trim() && (
          <p className="text-2xs text-warn">
            This provider needs a key. Enter it here, or use Set key in the chat.
          </p>
        )}
      </div>

      <div className="px-4 py-3 border-t border-bg-3 flex justify-end gap-2">
        <button
          className="px-3 h-7 text-xs text-fg-1 bg-bg-2 border border-bg-3 rounded hover:text-fg-0"
          onClick={onClose}
        >
          Cancel
        </button>
        <button
          className={clsx(
            "px-3 h-7 text-xs text-fg-0 border border-accent rounded hover:bg-accent/15",
            "disabled:opacity-40",
          )}
          onClick={create}
          disabled={busy || !providerId || !model.trim()}
        >
          {busy ? "Creating…" : "Create chat"}
        </button>
      </div>
    </Dialog>
  );
}
