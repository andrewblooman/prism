import { test } from "node:test";
import assert from "node:assert/strict";
import { series, day } from "./ui/series.ts";
function event(id, observation, state, d) {
  return { id, observation, state, at: new Date(day * d).toISOString() };
}
test("Opening balance, duplicate observations, closures and reopenings", () => {
  const events = [
    event(1, 1, "Open", 1),
    event(2, 1, "Open", 3),
    event(3, 2, "Open", 4),
    event(4, 1, "Resolved", 5),
    event(5, 1, "Reopened", 5),
    event(6, 1, "Resolved", 6),
  ].reverse();
  const s = series(events, 4, 6);
  assert.deepEqual(
    s.points.map((p) => p.open),
    [1, 2, 2, 1],
  );
  assert.equal(s.opened, 2);
  assert.equal(s.closed, 2);
  assert.equal(s.mean, 2.5);
});
test("No implied resolution time without closure", () => {
  const s = series([], 90);
  assert.equal(s.mean, null);
  assert.equal(s.first, Infinity);
  assert.equal(s.points.length, 90);
});
