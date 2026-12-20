import { describe, it, expect } from "vitest";
import { fireEvent, screen, waitFor } from "@testing-library/react";
import { InterceptRulesPanel } from "../InterceptRulesPanel";
import { RewriteRulesPanel } from "../RewriteRulesPanel";
import { renderWithNav, makeUser } from "../../test/render";
import { callsFor, lastCall, setInvoke, wasCalled } from "../../test/mocks/tauri-core";

const type = (name: string, value: string) =>
  fireEvent.change(screen.getByRole("textbox", { name }), { target: { value } });

describe("InterceptRulesPanel", () => {
  it("saves nothing until a complete rule is applied", async () => {
    const user = makeUser();
    renderWithNav(<InterceptRulesPanel open onClose={() => {}} onApplied={() => {}} />);
    await user.click(await screen.findByRole("button", { name: "Add rule" }));
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect(screen.getByRole("alert")).toHaveTextContent("Set a specific method, host or path.");
    type("Host contains", "ads");
    expect(wasCalled("interceptor_rules_set")).toBe(false);

    await user.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(callsFor("interceptor_rules_set")).toHaveLength(1));
    expect(lastCall("interceptor_rules_set")?.args).toMatchObject({
      args: { default_action: "intercept", rules: [{ action: "forward", host_contains: "ads" }] },
    });
    await waitFor(() =>
      expect(screen.queryByRole("button", { name: "Apply" })).not.toBeInTheDocument(),
    );
  });

  it("checks response statuses and discards changes", async () => {
    const user = makeUser();
    renderWithNav(<InterceptRulesPanel open onClose={() => {}} onApplied={() => {}} />);
    await user.click(await screen.findByRole("button", { name: "Add rule" }));
    await user.selectOptions(screen.getByRole("combobox", { name: "Applies to" }), "response");
    for (const [low, high, message] of [
      ["50", "", "Status must be from 100 to 599."],
      ["500", "400", "The lowest status is above the highest."],
    ]) {
      type("Lowest status", low);
      type("Highest status", high);
      await user.click(screen.getByRole("button", { name: "Apply" }));
      expect(screen.getByRole("alert")).toHaveTextContent(message);
    }
    // A status never limits requests, so it is not enough for a "both" rule.
    type("Highest status", "599");
    await user.selectOptions(screen.getByRole("combobox", { name: "Applies to" }), "both");
    expect(screen.getByRole("alert")).toHaveTextContent("Set a specific method, host or path.");
    await user.click(screen.getByRole("button", { name: "Discard changes" }));
    expect(screen.getByText("No rules.")).toBeInTheDocument();
    expect(wasCalled("interceptor_rules_set")).toBe(false);
  });
});

describe("RewriteRulesPanel", () => {
  it("applies a draft only when it is complete and its regex compiles", async () => {
    setInvoke("proxy_rules_list", () => []);
    setInvoke("proxy_rules_test", () => Promise.reject("bad regex: unclosed group"));
    const user = makeUser();
    renderWithNav(<RewriteRulesPanel open onClose={() => {}} />);
    await user.click(await screen.findByRole("button", { name: "Add rule" }));
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect(await screen.findByText("Enter the text to match.")).toBeInTheDocument();

    type("Match", "(a");
    await user.selectOptions(screen.getByRole("combobox", { name: "Match type" }), "regex");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    expect(await screen.findByText(/unclosed group/)).toBeInTheDocument();
    expect(wasCalled("proxy_rules_set")).toBe(false);

    setInvoke("proxy_rules_test", () => ({ before: "", after: "", applications: 0 }));
    type("Match", "(a)");
    await user.click(screen.getByRole("button", { name: "Apply" }));
    await waitFor(() => expect(callsFor("proxy_rules_set")).toHaveLength(1));
    expect(lastCall("proxy_rules_set")?.args).toMatchObject({
      args: { rules: [{ match_text: "(a)", match_type: "regex", status_min: null }] },
    });
  });
});
