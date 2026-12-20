import { describe, it, expect } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { CrawlView } from "../CrawlView";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

describe("CrawlView", () => {
  it("renders the crawler and discovery sections", () => {
    renderWithNav(<CrawlView />);
    expect(screen.getByText("Crawler")).toBeInTheDocument();
    expect(screen.getByText("Content discovery")).toBeInTheDocument();
    expect(screen.getByText(/Launch a crawl to map/)).toBeInTheDocument();
  });

  it("requires at least one seed before crawling", async () => {
    const user = makeUser();
    renderWithNav(<CrawlView />);
    await user.click(screen.getByRole("button", { name: "Crawl" }));
    expect(await screen.findByText(/Add at least one seed URL/)).toBeInTheDocument();
  });

  it("runs a crawl and shows the discovered nodes", async () => {
    setInvoke("crawler_start", () => ({
      crawlId: "cr1",
      requestsSent: 12,
      pagesSeen: 5,
      nodesFound: 1,
      state: "done",
      nodes: [
        { url: "https://app.test/login", method: "GET", via: "seed", params: [], depth: 0, exchangeId: null },
      ],
    }));
    const user = makeUser();
    renderWithNav(<CrawlView />);

    // The seeds textarea placeholder is the only one that mentions "/login".
    await user.type(screen.getByPlaceholderText(/example\.com\/login/), "https://app.test/");
    await user.click(screen.getByRole("button", { name: "Crawl" }));

    await waitFor(() => expect(wasCalled("crawler_start")).toBe(true));
    expect(lastCall("crawler_start")?.args).toMatchObject({ seeds: ["https://app.test/"] });
    expect(await screen.findByText("https://app.test/login")).toBeInTheDocument();
  });

  it("runs content discovery via discovery_run", async () => {
    setInvoke("discovery_run", () => [
      { url: "https://app.test/admin", method: "GET", via: "wordlist", params: [], depth: 0, exchangeId: null },
    ]);
    const user = makeUser();
    renderWithNav(<CrawlView />);

    // Testing-library normalizes placeholder whitespace, so match on a word.
    await user.type(screen.getByPlaceholderText(/admin/), "admin\nconfig");
    await user.type(screen.getByPlaceholderText("https://app.example.com/"), "https://app.test/");
    await user.click(screen.getByRole("button", { name: /Run discovery/ }));

    await waitFor(() => expect(wasCalled("discovery_run")).toBe(true));
    expect(lastCall("discovery_run")?.args).toMatchObject({ base: "https://app.test/", words: ["admin", "config"] });
    expect(await screen.findByText("https://app.test/admin")).toBeInTheDocument();
  });

  it("sends depth 0 and refuses invalid limits", async () => {
    setInvoke("crawler_start", () => ({
      crawlId: "c", requestsSent: 1, pagesSeen: 1, nodesFound: 0, state: "done", nodes: [],
    }));
    const user = makeUser();
    renderWithNav(<CrawlView />);
    await user.type(screen.getByPlaceholderText(/example\.com\/login/), "https://app.test/");
    const crawl = screen.getByRole("button", { name: "Crawl" });
    const pages = screen.getByRole("textbox", { name: "Max pages" });
    for (const bad of ["0", "ten", "1.5"]) {
      await user.clear(pages);
      await user.type(pages, bad);
      expect(crawl).toBeDisabled();
      expect(screen.getByText(/must be whole numbers of at least 1/)).toBeInTheDocument();
    }
    await user.clear(pages);
    const depth = screen.getByRole("textbox", { name: "Max depth" });
    await user.clear(depth);
    await user.type(depth, "0");
    await user.click(crawl);
    await waitFor(() => expect(wasCalled("crawler_start")).toBe(true));
    expect(lastCall("crawler_start")?.args).toMatchObject({ maxDepth: 0, maxPages: undefined });
  });
});
