import { describe, it, expect } from "vitest";
import { act, screen, waitFor } from "@testing-library/react";
import { SettingsView } from "../SettingsView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";
import { emit } from "../../test/mocks/tauri-event";

describe("SettingsView", () => {
  it("renders runtime info from status", async () => {
    setInvoke("status", () => ({
      data_dir: "/home/u/.artemis",
      proxy_listen: "127.0.0.1:8080",
      ca_cert_pem_first_line: "-----BEGIN CERTIFICATE-----",
    }));
    renderWithNav(<SettingsView />);
    expect(await screen.findByText("/home/u/.artemis")).toBeInTheDocument();
    expect(screen.getByText("127.0.0.1:8080")).toBeInTheDocument();
  });

  it("shows the CA PEM on demand", async () => {
    setInvoke("ca_pem", () => "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----");
    const user = makeUser();
    renderWithNav(<SettingsView />);
    await user.click(screen.getByRole("button", { name: "Show PEM" }));
    await waitFor(() => expect(wasCalled("ca_pem")).toBe(true));
    expect(await screen.findByText(/MIIB/)).toBeInTheDocument();
  });

  it("installs the CA into the system trust store", async () => {
    setInvoke("install_ca_to_system", () => "Installed into login keychain.");
    const user = makeUser();
    renderWithNav(<SettingsView />);
    await user.click(screen.getByRole("button", { name: /Install to system trust/ }));
    await waitFor(() => expect(wasCalled("install_ca_to_system")).toBe(true));
    expect(await screen.findByText(/Installed into login keychain/)).toBeInTheDocument();
  });

  it("starts the MCP gateway (a persisted toggle in the settings panel)", async () => {
    setInvoke("mcp_gateway_start", () => ({
      running: true,
      url: "http://127.0.0.1:9090/mcp",
      port: 9090,
      token: "t",
    }));
    const user = makeUser();
    renderWithNav(<SettingsView />);
    // The gateway panel's start control.
    const startBtn = await screen.findByRole("button", { name: /Start gateway/ });
    await user.click(startBtn);
    await waitFor(() => expect(wasCalled("mcp_gateway_start")).toBe(true));
  });

  it("follows the proxy starting and stopping", async () => {
    renderWithNav(<SettingsView />);
    expect(await screen.findByText("stopped")).toBeInTheDocument();
    act(() => emit("proxy-event", { type: "proxy_started", listen: "127.0.0.1:9999" }));
    expect(screen.getByText("127.0.0.1:9999")).toBeInTheDocument();
    act(() => emit("proxy-event", { type: "proxy_stopped" }));
    expect(screen.getByText("stopped")).toBeInTheDocument();
  });

  it("edits, validates and resets per-host rate limits", async () => {
    setInvoke("ratelimit_get", () => ({
      defaultRatePerSec: null,
      defaultConcurrency: 16,
      hosts: [
        { host: "api.test", ratePerSec: 5, concurrency: 2, breakerState: "closed", overridden: true },
        { host: "www.test", ratePerSec: null, concurrency: 16, breakerState: "closed", overridden: false },
      ],
    }));
    setInvoke("ratelimit_set", () => true);
    setInvoke("ratelimit_clear", () => true);
    const user = makeUser();
    renderWithNav(<SettingsView />);

    const rate = await screen.findByRole("textbox", { name: "Rate for api.test" });
    await user.clear(rate);
    await user.type(rate, "fast");
    await user.click(screen.getByRole("button", { name: "Save" }));
    expect(await screen.findByText(/Rate must be a number/)).toBeInTheDocument();
    expect(wasCalled("ratelimit_set")).toBe(false);

    await user.clear(rate);
    await user.click(screen.getByRole("button", { name: "Save" }));
    await waitFor(() =>
      expect(lastCall("ratelimit_set")?.args).toMatchObject({
        host: "api.test",
        ratePerSec: undefined,
        concurrency: 2,
      }),
    );

    await user.clear(rate);
    await user.type(rate, "5");
    expect(screen.queryByRole("button", { name: /Reset www\.test/ })).toBeNull();
    await user.click(screen.getByRole("button", { name: /Reset api\.test/ }));
    await waitFor(() => expect(lastCall("ratelimit_clear")?.args).toEqual({ host: "api.test" }));
  });

  it("persists the private-target setting", async () => {
    setInvoke("network_settings_set", (a) => ({ ...a, lockedByEnv: false }));
    const user = makeUser();
    renderWithNav(<SettingsView />);
    const box = await screen.findByRole("checkbox", { name: "Allow private and loopback targets" });
    await waitFor(() => expect(box).toBeEnabled());
    expect(box).not.toBeChecked();
    await user.click(box);
    await waitFor(() => expect(box).toBeChecked());
    expect(lastCall("network_settings_set")?.args).toEqual({ allowPrivateTargets: true });
  });

  it("disables the private-target setting when the environment fixes it", async () => {
    setInvoke("network_settings_get", () => ({ allowPrivateTargets: true, lockedByEnv: true }));
    renderWithNav(<SettingsView />);
    expect(await screen.findByText("ARTEMIS_ALLOW_PRIVATE_TARGETS")).toBeInTheDocument();
    const box = screen.getByRole("checkbox", { name: "Allow private and loopback targets" });
    expect(box).toBeChecked();
    expect(box).toBeDisabled();
  });

  it("saves the certificate through the system dialog", async () => {
    setInvoke("ca_pem", () => "PEM");
    setInvoke("save_text_file", () => "/home/u/artemis-ca.pem");
    const user = makeUser();
    renderWithNav(<SettingsView />);
    const button = screen.getByRole("button", { name: "Download .pem" });
    await user.click(button);
    expect(await screen.findByText("/home/u/artemis-ca.pem")).toBeInTheDocument();
    expect(lastCall("save_text_file")?.args).toEqual({ fileName: "artemis-ca.pem", contents: "PEM" });

    // Cancelling says nothing.
    setInvoke("save_text_file", () => null);
    await user.click(button);
    await waitFor(() => expect(screen.queryByText(/Saved to/)).not.toBeInTheDocument());

    setInvoke("save_text_file", () => {
      throw "Could not save /x: permission denied";
    });
    await user.click(button);
    expect(await screen.findByText(/permission denied/)).toBeInTheDocument();
  });

  it("opens documentation links in the default browser", async () => {
    const user = makeUser();
    renderWithNav(<SettingsView />);
    const link = screen.getByRole("link", { name: /Browse the docs/ });
    await user.click(link);
    await waitFor(() =>
      expect(lastCall("open_external")?.args).toEqual({ url: "https://arti.ms/docs" }),
    );
    setInvoke("open_external", () => {
      throw "no browser";
    });
    await user.click(link);
    expect(await screen.findByText(/Could not open https/)).toBeInTheDocument();
  });

  it("rejects an invalid MCP port instead of using a random one", async () => {
    setInvoke("mcp_gateway_start", () => ({ running: true, url: "u", port: 1, token: "t" }));
    const user = makeUser();
    renderWithNav(<SettingsView />);
    const port = await screen.findByRole("textbox", { name: "Port" });
    const start = screen.getByRole("button", { name: "Start gateway" });
    for (const bad of ["abc", "-1", "70000", "1.5"]) {
      await user.clear(port);
      await user.type(port, bad);
      expect(start).toBeDisabled();
      expect(screen.getByText(/Enter a port from 1 to 65535/)).toBeInTheDocument();
    }
    await user.clear(port);
    await user.type(port, "9000");
    await user.click(start);
    await waitFor(() => expect(lastCall("mcp_gateway_start")?.args).toEqual({ port: 9000 }));
  });

  it("imports a chosen bundle and shows how to open it", async () => {
    setInvoke("pick_path", (a) => (a?.kind === "folder" ? "/w/new" : "/w/a.artemis"));
    setInvoke("workspace_manifest", () => ({
      formatVersion: 1,
      artemisVersion: "0.1.0",
      schemaVersion: 1,
      createdUnix: 1,
      label: "acme",
      encrypted: false,
      includedAudit: false,
      dbBytes: 1,
      blobCount: 0,
      blobBytes: 0,
    }));
    setInvoke("workspace_open_command", () => "ARTEMIS_DATA_DIR='/w/new' '/opt/artemis'");
    const user = makeUser();
    renderWithNav(<SettingsView />);
    await user.click(screen.getByRole("button", { name: "Browse: Bundle" }));
    expect(await screen.findByText("acme")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: /Browse: Destination folder/ }));
    await user.click(screen.getByRole("button", { name: "Import workspace" }));
    expect(await screen.findByText("ARTEMIS_DATA_DIR='/w/new' '/opt/artemis'")).toBeInTheDocument();
    expect(lastCall("workspace_import")?.args).toMatchObject({
      bundlePath: "/w/a.artemis",
      destDir: "/w/new",
    });
    expect(screen.getByRole("button", { name: "Copy command" })).toBeInTheDocument();
  });
});
