import { describe, it, expect } from "vitest";
import { sortRows } from "../sortRows";

describe("sortRows", () => {
  const sort = (values: (string | null)[], dir: "asc" | "desc") => sortRows(values, (v) => v, dir);

  it("sorts numeric strings numerically and before text", () => {
    expect(sort(["10", "b", "9", "a"], "asc")).toEqual(["9", "10", "a", "b"]);
  });

  it("keeps missing values last in both directions", () => {
    expect(sort([null, "2", "1"], "asc")).toEqual(["1", "2", null]);
    expect(sort([null, "1", "2"], "desc")).toEqual(["2", "1", null]);
  });
});
