import { describe, it, expect, vi } from "vitest";
import { render, screen } from "@testing-library/react";
import { ConfirmDialog } from "../ConfirmDialog";
import { Dialog } from "../Dialog";
import { makeUser } from "../../test/render";

function Confirm({
  open = true,
  onConfirm = () => {},
}: {
  open?: boolean;
  onConfirm?: () => void;
}) {
  return (
    <>
      <button>Opener</button>
      {/* Inline callbacks, as every caller passes them. */}
      <ConfirmDialog
        open={open}
        destructive
        title="Delete it?"
        message="Gone for good."
        confirmLabel="Delete"
        onConfirm={() => onConfirm()}
        onCancel={() => {}}
      />
    </>
  );
}

describe("ConfirmDialog", () => {
  it("starts on Cancel and leaves focus alone when the parent re-renders", async () => {
    const user = makeUser();
    const onConfirm = vi.fn();
    const { rerender } = render(<Confirm onConfirm={onConfirm} />);
    const cancel = screen.getByRole("button", { name: "Cancel" });
    const del = screen.getByRole("button", { name: "Delete" });
    expect(cancel).toHaveFocus();

    await user.tab();
    expect(del).toHaveFocus();
    rerender(<Confirm onConfirm={onConfirm} />);
    expect(del).toHaveFocus();
    await user.tab();
    rerender(<Confirm onConfirm={onConfirm} />);
    expect(cancel).toHaveFocus();
    await user.keyboard("{Enter}");
    expect(onConfirm).not.toHaveBeenCalled();
  });

  it("returns focus to where it was", () => {
    const { rerender } = render(<Confirm open={false} />);
    const opener = screen.getByRole("button", { name: "Opener" });
    opener.focus();
    rerender(<Confirm />);
    expect(opener).not.toHaveFocus();
    rerender(<Confirm open={false} />);
    expect(opener).toHaveFocus();
  });
});

describe("Dialog", () => {
  it("returns focus after one dialog replaces another", () => {
    const tree = (n: number) => (
      <>
        <input aria-label="Composer" />
        {n > 0 && (
          <Dialog key={n} labelledBy="t" onClose={() => {}}>
            <h2 id="t">Request {n}</h2>
            <button autoFocus>Deny</button>
          </Dialog>
        )}
      </>
    );
    const { rerender } = render(tree(0));
    screen.getByRole("textbox", { name: "Composer" }).focus();
    rerender(tree(1));
    rerender(tree(2));
    expect(screen.getByRole("button", { name: "Deny" })).toHaveFocus();
    rerender(tree(0));
    expect(screen.getByRole("textbox", { name: "Composer" })).toHaveFocus();
  });

  it("sends Escape only to the top dialog and keeps alwaysOnTop above later ones", async () => {
    const user = makeUser();
    const top = vi.fn();
    const later = vi.fn();
    const both = (withLater: boolean) => (
      <>
        <Dialog labelledBy="t" onClose={top} alwaysOnTop>
          <h2 id="t">Top</h2>
          <button autoFocus>Deny</button>
        </Dialog>
        {withLater && (
          <Dialog labelledBy="l" onClose={later}>
            <h2 id="l">Later</h2>
            <input />
          </Dialog>
        )}
      </>
    );
    const { rerender } = render(both(false));
    rerender(both(true));
    expect(screen.getByRole("button", { name: "Deny" })).toHaveFocus();
    await user.keyboard("{Escape}");
    expect(top).toHaveBeenCalledTimes(1);
    expect(later).not.toHaveBeenCalled();
  });
});
