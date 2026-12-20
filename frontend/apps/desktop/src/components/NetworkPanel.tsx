import { useEffect, useState } from "react";
import { networkApi, type NetworkSettings } from "../api/network";

export function NetworkPanel() {
  const [settings, setSettings] = useState<NetworkSettings | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!networkApi.inTauri) return;
    let cancelled = false;
    networkApi
      .get()
      .then((s) => {
        if (!cancelled) setSettings(s);
      })
      .catch((e: unknown) => {
        if (!cancelled) setErr(String(e));
      });
    return () => {
      cancelled = true;
    };
  }, []);

  async function change(allow: boolean) {
    setBusy(true);
    setErr(null);
    try {
      setSettings(await networkApi.set(allow));
    } catch (e: unknown) {
      setErr(String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section>
      <h2 className="text-fg-0 text-sm font-semibold mb-2">Network</h2>
      <label className="inline-flex items-center gap-2 text-xs text-fg-1">
        <input
          type="checkbox"
          checked={settings?.allowPrivateTargets ?? false}
          disabled={!settings || settings.lockedByEnv || busy}
          onChange={(e) => change(e.target.checked)}
        />
        Allow private and loopback targets
      </label>
      <p className="text-2xs text-fg-2 mt-1 max-w-2xl">
        Lets Repeater, Intruder, the scanner and the crawler reach localhost and internal addresses.
      </p>
      {settings?.lockedByEnv && (
        <p className="text-2xs text-warn mt-1">
          Set by <code className="font-mono">ARTEMIS_ALLOW_PRIVATE_TARGETS</code>.
        </p>
      )}
      {err && <p className="text-xs text-err mt-1">{err}</p>}
    </section>
  );
}
