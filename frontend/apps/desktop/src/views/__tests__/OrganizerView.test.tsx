import { describe, it, expect } from "vitest";
import { screen, waitFor } from "@testing-library/react";
import { OrganizerView } from "../OrganizerView";
import { useNav } from "../../context";
import { renderWithNav, makeUser } from "../../test/render";
import { setInvoke, lastCall, wasCalled } from "../../test/mocks/tauri-core";

const ITEM = {
  id: "o1",
  createdAt: new Date().toISOString(),
  kind: "finding" as const,
  refId: "f1",
  title: "SQL injection in /login",
  note: "needs retest",
  label: "sqli",
  status: "todo",
};

describe("OrganizerView", () => {
  it("shows the empty-shelf hint when nothing is stored", async () => {
    renderWithNav(<OrganizerView />);
    expect(await screen.findByText(/Nothing shelved yet/)).toBeInTheDocument();
  });

  it("lists shelved items from the backend", async () => {
    setInvoke("organizer_list", () => [ITEM]);
    renderWithNav(<OrganizerView />);
    expect(await screen.findByText("SQL injection in /login")).toBeInTheDocument();
    expect(screen.getByText("needs retest")).toBeInTheDocument();
  });

  it("toggles an item's status via organizer_set_status", async () => {
    setInvoke("organizer_list", () => [ITEM]);
    setInvoke("organizer_set_status", () => true);
    const user = makeUser();
    renderWithNav(<OrganizerView />);

    await user.click(await screen.findByRole("button", { name: /^Mark done/ }));

    await waitFor(() => expect(wasCalled("organizer_set_status")).toBe(true));
    expect(lastCall("organizer_set_status")?.args).toMatchObject({ id: "o1", status: "done" });
  });

  it("removes an item via organizer_remove", async () => {
    setInvoke("organizer_list", () => [ITEM]);
    setInvoke("organizer_remove", () => true);
    const user = makeUser();
    renderWithNav(<OrganizerView />);

    await user.click(await screen.findByRole("button", { name: /^Remove SQL/ }));
    expect(wasCalled("organizer_remove")).toBe(false);
    await user.click(screen.getByRole("button", { name: "Remove" }));

    await waitFor(() => expect(lastCall("organizer_remove")?.args).toMatchObject({ id: "o1" }));
    expect(screen.queryByText("SQL injection in /login")).not.toBeInTheDocument();
  });

  it("opens findings in Issues and exchanges in Proxy", async () => {
    setInvoke("organizer_list", () => [
      ITEM,
      { ...ITEM, id: "o2", kind: "exchange", refId: "e1", title: "GET /admin" },
    ]);
    function Where() {
      const { tab, findingsFocusId, proxyFocusId } = useNav();
      return <output>{`${tab} ${findingsFocusId} ${proxyFocusId}`}</output>;
    }
    const user = makeUser();
    renderWithNav(<OrganizerView />, { extra: <Where /> });
    await user.click(await screen.findByRole("button", { name: /^Open SQL/ }));
    expect(screen.getByText("issues f1 null")).toBeInTheDocument();
    await user.click(screen.getByRole("button", { name: "Open GET /admin" }));
    expect(screen.getByText("proxy f1 e1")).toBeInTheDocument();
  });
});
