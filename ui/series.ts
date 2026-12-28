import type { Snapshot } from "./main";
export const day = 86400000;
const dayOf = (at: string) => Math.floor(Date.parse(at) / day);
export function series(
  events: Snapshot["events"],
  days: number,
  today = Math.floor(Date.now() / day),
) {
  const start = today - days + 1;
  let opened = 0,
    closed = 0,
    elapsed = 0,
    balance = 0;
  const pending = new Map<number, number>();
  const points = Array.from({ length: days }, (_, i) => ({
    day: start + i,
    added: 0,
    closed: 0,
    open: 0,
  }));
  const sorted = [...events].sort(
    (a, b) => Date.parse(a.at) - Date.parse(b.at) || a.id - b.id,
  );
  for (const e of sorted) {
    const d = dayOf(e.at),
      t = Date.parse(e.at);
    if (d > today) continue;
    const point = points[d - start];
    const since = pending.get(e.observation);
    if (e.state === "Resolved") {
      if (since === undefined) continue;
      pending.delete(e.observation);
      if (point) {
        closed++;
        point.closed++;
        elapsed += t - since;
      } else balance--;
    } else if (
      (e.state === "Open" || e.state === "Reopened") &&
      since === undefined
    ) {
      pending.set(e.observation, t);
      if (point) {
        opened++;
        point.added++;
      } else balance++;
    }
  }
  for (const p of points) {
    balance += p.added - p.closed;
    p.open = balance;
  }
  return {
    points,
    opened,
    closed,
    mean: closed ? elapsed / closed / day : null,
    first: sorted.length ? dayOf(sorted[0].at) : Infinity,
  };
}
