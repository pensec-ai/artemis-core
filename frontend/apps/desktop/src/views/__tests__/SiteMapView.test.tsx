import { afterEach, describe, it, expect } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { SiteMapView } from "../SiteMapView";
import { renderWithNav, makeUser } from "../../test/render";
import { lastCall, setInvoke } from "../../test/mocks/tauri-core";
import { useNav } from "../../context";
import { buildTree } from "../sitemap/tree";

const NODE = {
  scheme: "https",
  host: "app.test",
  port: 443,
  path: "/login",
  methods: ["GET"],
  status_codes: [200],
  last_seen: new Date().toISOString(),
  count: 3,
  in_scope: true,
};

describe("SiteMapView", () => {
  afterEach(() => window.localStorage?.clear());

  it("shows the waiting-for-traffic empty state", async () => {
    renderWithNav(<SiteMapView />);
    expect(await screen.findByText(/Waiting for proxy traffic/)).toBeInTheDocument();
  });

  it("renders the aggregated host tree", async () => {
    setInvoke("site_map", () => [NODE]);
    renderWithNav(<SiteMapView />);
    expect(await screen.findByText(/app\.test/)).toBeInTheDocument();
    expect(screen.getByText(/endpoints: 1/)).toBeInTheDocument();
  });

  it("filters the tree by host/path", async () => {
    setInvoke("site_map", () => [NODE]);
    const user = makeUser();
    renderWithNav(<SiteMapView />);
    expect(await screen.findByText(/app\.test/)).toBeInTheDocument();
    await user.type(screen.getByPlaceholderText("filter host/path"), "nomatch");
    expect(await screen.findByText(/No nodes match the current filter/)).toBeInTheDocument();
  });

  it("shows only in-scope endpoints on request", async () => {
    setInvoke("site_map", () => [NODE, { ...NODE, path: "/out", in_scope: false }]);
    const user = makeUser();
    renderWithNav(<SiteMapView />);
    expect(await screen.findByText("out")).toBeInTheDocument();
    await user.click(screen.getByLabelText("In-scope only"));
    expect(screen.queryByText("out")).not.toBeInTheDocument();
    expect(screen.getByText("login")).toBeInTheDocument();
  });

  it("uses the port of the clicked node, by mouse and by keyboard", async () => {
    const dev = { ...NODE, scheme: "http", host: "localhost", path: "/" };
    setInvoke("site_map", () => [
      { ...dev, port: 3000, path: "/a" },
      { ...dev, port: 8080, path: "/b" },
    ]);
    setInvoke("target_analyze", () => ({ host: "localhost", paths: [], params: [], authSurfaces: [] }));
    let endpoint: unknown;
    const Probe = () => {
      endpoint = useNav().proxyEndpoint;
      return null;
    };
    const user = makeUser();
    renderWithNav(<SiteMapView />, { extra: <Probe /> });
    fireEvent.contextMenu(await screen.findByText("b"));
    await user.click(screen.getByRole("menuitem", { name: "Analyze target" }));
    expect(await screen.findByText("None detected.")).toBeInTheDocument();
    expect(lastCall("target_analyze")?.args).toEqual({ scheme: "http", host: "localhost", port: 8080 });

    screen.getByRole("tree").focus();
    await user.keyboard("{End}{ArrowLeft}{ArrowLeft}{ArrowLeft}");
    expect(screen.queryByText("b")).not.toBeInTheDocument();
    await user.keyboard("{ArrowRight}{ArrowRight}{End}{ContextMenu}{End}{Enter}");
    await waitFor(() =>
      expect(endpoint).toEqual({ scheme: "http", host: "localhost", port: 8080, path: "/b" }),
    );
  });

  it("keeps paths that differ only in slashes apart", () => {
    const paths = ["/", "/api", "/api/", "/api//x", "//"];
    const [group] = buildTree(paths.map((path) => ({ ...NODE, path })));
    const seen: string[] = [];
    const walk = (n: (typeof group)["root"]) => {
      if (n.node) seen.push(`${n.path} ${n.node.path}`);
      n.children.forEach(walk);
    };
    walk(group.root);
    expect(seen.sort()).toEqual(paths.map((p) => `${p} ${p}`).sort());
  });
});
