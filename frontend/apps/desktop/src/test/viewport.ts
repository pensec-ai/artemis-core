import { vi } from "vitest";

/** Give elements a size so @tanstack/react-virtual paints rows under jsdom.
 *  Undo with `vi.restoreAllMocks()`. */
export function mockViewport(): void {
  vi.spyOn(HTMLElement.prototype, "offsetHeight", "get").mockReturnValue(600);
  vi.spyOn(HTMLElement.prototype, "offsetWidth", "get").mockReturnValue(800);
}
