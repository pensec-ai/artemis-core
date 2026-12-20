import { describe, it, expect } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { ExtensionsView } from "../ExtensionsView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const PLUGIN = {
  id: "p1",
  name: "Nuclei Bridge",
  version: "1.2.0",
  tier: "tier_a",
  state: "loaded",
  capabilities: ["send"],
  tools: ["nuclei.scan"],
  description: null,
};

describe("ExtensionsView", () => {
  it("shows the empty state and subprocess-disabled banner", async () => {
    renderWithNav(<ExtensionsView />);
    expect(await screen.findByText(/No plugins loaded/)).toBeInTheDocument();
    expect(screen.getByText(/subprocess plugins disabled/)).toBeInTheDocument();
  });

  it("lists loaded plugins with their capabilities", async () => {
    setInvoke("plugins_list", () => [PLUGIN]);
    renderWithNav(<ExtensionsView />);
    expect(await screen.findByText("Nuclei Bridge")).toBeInTheDocument();
    expect(screen.getByText("nuclei.scan")).toBeInTheDocument();
    expect(screen.getByText("send")).toBeInTheDocument();
  });

  it("loads a plugin through the confirm dialog", async () => {
    setInvoke("plugins_load", () => ({ id: "p2" }));
    const user = makeUser();
    renderWithNav(<ExtensionsView />);

    await user.type(screen.getByPlaceholderText(/manifest.toml/), "/plugins/foo");
    await user.click(screen.getByRole("button", { name: /Load plugin/ }));
    // Confirm dialog appears; confirm it.
    await user.click(await screen.findByRole("button", { name: "Load" }));

    await waitFor(() => expect(wasCalled("plugins_load")).toBe(true));
    expect(lastCall("plugins_load")?.args).toMatchObject({ path: "/plugins/foo" });
  });

  it("keeps the confirm dialog open when Enter opens it", async () => {
    const user = makeUser();
    renderWithNav(<ExtensionsView />);

    await user.type(screen.getByPlaceholderText(/manifest.toml/), "/plugins/foo{Enter}");

    expect(await screen.findByRole("dialog")).toBeInTheDocument();
    expect(wasCalled("plugins_load")).toBe(false);
  });

  it("unloads a plugin via plugins_unload", async () => {
    setInvoke("plugins_list", () => [PLUGIN]);
    setInvoke("plugins_unload", () => true);
    const user = makeUser();
    renderWithNav(<ExtensionsView />);

    await user.click(await screen.findByRole("button", { name: "Unload Nuclei Bridge" }));
    await waitFor(() => expect(lastCall("plugins_unload")?.args).toMatchObject({ id: "p1" }));
  });

  it("shows the plugin folder and loads an installed plugin with its grants", async () => {
    setInvoke("plugins_dir", () => "C:/Users/me/AppData/Roaming/io.artemis.desktop/plugins");
    setInvoke("plugins_installed", () => [
      {
        folder: "server-version",
        id: "demo.server_version",
        name: "Server Version",
        version: "0.1.0",
        tier: "tier_a",
        capabilities: ["register_checks:passive", "observe", "add_findings"],
        egress: [],
        loaded: false,
        error: null,
      },
      { folder: "broken", id: null, name: null, version: null, tier: null, capabilities: [], egress: [], loaded: false, error: "manifest parse error" },
    ]);
    setInvoke("plugins_load", () => ({ id: "demo.server_version" }));
    const user = makeUser();
    renderWithNav(<ExtensionsView />);

    expect(await screen.findByTestId("plugin-dir")).toHaveTextContent("io.artemis.desktop/plugins");
    expect(await screen.findByText("manifest parse error")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load Server Version" }));
    expect(await screen.findByText(/register_checks:passive, observe, add_findings/)).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Load" }));
    await waitFor(() => expect(lastCall("plugins_load")?.args).toMatchObject({ path: "server-version" }));
  });

  it("shows a loaded plugin's scanner checks and egress", async () => {
    setInvoke("plugins_list", () => [{ ...PLUGIN, checks: ["demo.robots_probe"], egress: ["in-scope"] }]);
    renderWithNav(<ExtensionsView />);
    expect(await screen.findByText("demo.robots_probe")).toBeInTheDocument();
    expect(screen.getByText("in-scope")).toBeInTheDocument();
  });

  it("warns before enabling plugins that are not sandboxed", async () => {
    setInvoke("plugins_subprocess_ack", () => "ack");
    const user = makeUser();
    renderWithNav(<ExtensionsView />);
    await user.click(await screen.findByRole("button", { name: "Enable subprocess plugins" }));
    expect(screen.getByRole("dialog")).toHaveTextContent(
      /not sandboxed. They run with full access to your account/,
    );
    expect(wasCalled("plugins_set_subprocess_allowed")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Enable full access" }));
    await waitFor(() => expect(wasCalled("plugins_set_subprocess_allowed")).toBe(true));
  });
});
