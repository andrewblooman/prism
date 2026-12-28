import { useState } from "react";
import type { Snapshot } from "./main";
import { series, day } from "./series";
function label(d: number) {
  return new Date(day * d).toLocaleDateString("en-GB", {
    day: "numeric",
    month: "short",
    timeZone: "UTC",
  });
}
export function Trends({ events }: { events: Snapshot["events"] }) {
  const [days, range] = useState(30),
    [hover, inspect] = useState<number>();
  const { points, opened, closed, mean, first } = series(events, days);
  const max = Math.max(1, ...points.map((p) => p.open));
  const current = points[hover ?? days - 1] || points[days - 1];
  const coords = points
    .map((p, i) => ({
      x: 12 + (576 * i) / (days - 1),
      y: 146 - (132 * p.open) / max,
      ...p,
    }))
    .filter((p) => p.day >= first);
  const line = coords.map((p) => p.x + "," + p.y).join(" ");
  const focus = coords.find((p) => p.day === current.day);
  return (
    <section className="trend">
      <div className="line">
        <h2>Open observations over time</h2>
        <select
          aria-label="Trend period"
          value={days}
          onChange={(e) => {
            range(Number(e.target.value));
            inspect(undefined);
          }}
        >
          {[7, 30, 90].map((i) => (
            <option key={i} value={i}>
              {i} days
            </option>
          ))}
        </select>
      </div>
      <p>All sources · Unfiltered · Daily balance, UTC</p>
      {coords.length ? (
        <>
          <div className="trend-label">
            {focus
              ? label(current.day) +
                " · " +
                current.open +
                " open · +" +
                current.added +
                " opened · " +
                current.closed +
                " resolved"
              : "No observations recorded yet"}
          </div>
          <svg
            preserveAspectRatio="none"
            viewBox="0 0 600 160"
            role="img"
            aria-label={
              "Daily observations, " + points[days - 1].open + " currently open"
            }
            onPointerLeave={() => inspect(undefined)}
            onPointerMove={(e) => {
              const r = e.currentTarget.getBoundingClientRect();
              inspect(
                Math.max(
                  0,
                  Math.min(
                    days - 1,
                    Math.round(
                      ((((e.clientX - r.left) / r.width) * 600 - 12) / 576) *
                        (days - 1),
                    ),
                  ),
                ),
              );
            }}
          >
            <defs>
              <linearGradient id="fade" x1="0" y1="0" x2="0" y2="1">
                <stop stopColor="#8170ee" stopOpacity=".32" />
                <stop offset="1" stopColor="#8170ee" stopOpacity=".02" />
              </linearGradient>
            </defs>
            {[14, 58, 102, 146].map((y) => (
              <path
                key={y}
                d={"M12 " + y + "H588"}
                stroke="#8793aa44"
                strokeDasharray="4 4"
              />
            ))}
            <polygon
              points={coords[0].x + ",146 " + line + " 588,146"}
              fill="url(#fade)"
            />
            <polyline
              points={line}
              stroke="#8877fa"
              strokeLinejoin="round"
              strokeWidth="3"
              fill="none"
            />
            {focus && (
              <>
                <path
                  d={"M" + focus.x + " 14V146"}
                  stroke="#9181fa"
                  strokeDasharray="3 4"
                />
                <circle
                  cx={focus.x}
                  cy={focus.y}
                  r="5"
                  fill="#8576f9"
                  stroke="white"
                  strokeWidth="2"
                />
              </>
            )}
          </svg>
          <div className="line muted">
            {[0, Math.floor(days / 2), days - 1].map((i) => (
              <span key={i}>{label(points[i].day)}</span>
            ))}
          </div>
        </>
      ) : (
        <div className="empty">
          Your first import with findings will start this timeline.
        </div>
      )}
      <div className="trendstats">
        {[
          ["Opened / reopened", opened],
          ["Resolved", closed],
          [
            "Mean time to resolution",
            mean === null
              ? "—"
              : mean < 1
                ? (mean * 24).toFixed(1) + " h"
                : mean.toFixed(1) + " d",
          ],
        ].map(([title, value]) => (
          <div key={title}>
            {title}
            <strong>{value}</strong>
          </div>
        ))}
      </div>
    </section>
  );
}
