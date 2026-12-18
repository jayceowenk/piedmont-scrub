import { useState } from "react";
import {
  ArrowRight,
  SlidersHorizontal,
  RotateCcw,
  Layers3,
  CodeXml,
  Database,
  ShieldAlert,
  TrendingUp,
  ChevronDown,
  ChartNoAxesColumn,
} from "lucide-react";
import { Run, num, usd, label } from "./api";
const palette = [
  "#41d4eb",
  "#818cf8",
  "#f4ba64",
  "#53ccab",
  "#6b86a6",
  "#d680ba",
  "#97a9c9",
];
const avg = (v: number[]) => v.reduce((a, b) => a + b, 0) / (v.length || 1);
function Terrain() {
  const points = (n: number) =>
    Array.from({ length: 131 }, (_, j) => {
      const x = j * 5,
        z = n / 36;
      const ridge = (center: number, width: number) =>
        Math.exp(-(((x - center) / width) ** 2));
      const h =
        45 * ridge(235 + z * 160, 53) +
        104 * ridge(410 - z * 130, 62) +
        54 * ridge(555 + z * 60, 50) +
        15 * Math.sin(x / 40 + z * 6) +
        4 * Math.sin(x / 12 - z * 4);
      return x + "," + (147 + z * 70 - h * (1 - z * 0.48)).toFixed(1);
    }).join(" ");
  return (
    <svg
      aria-hidden
      className="terrain"
      viewBox="0 0 650 230"
      preserveAspectRatio="none"
    >
      <defs>
        <linearGradient id="wire">
          <stop stopColor="#168baa" stopOpacity="0" />
          <stop offset=".55" stopColor="#26b0df" />
          <stop offset=".78" stopColor="#57edfa" />
          <stop offset="1" stopColor="#1c87b7" />
        </linearGradient>
      </defs>
      {Array.from({ length: 37 }, (_, i) => (
        <polyline
          key={i}
          points={points(i)}
          fill="none"
          stroke="url(#wire)"
          strokeWidth=".95"
          opacity={0.85 - i / 52}
        />
      ))}
    </svg>
  );
}
function Gauge({ score }: { score: number }) {
  return (
    <div className="gauge">
      <svg viewBox="0 0 200 200">
        {Array.from({ length: 100 }, (_, i) => (
          <path
            key={i}
            d="M100 9v15"
            transform={"rotate(" + i * 3.6 + " 100 100)"}
            stroke={i < score ? "#51dbef" : "#26394e"}
            strokeWidth="2.8"
          />
        ))}
      </svg>
      <div>
        <strong>{score}</strong>
        <span>/ 100</span>
      </div>
    </div>
  );
}
export default function Dashboard({
  run,
  review,
}: {
  run: Run;
  review: () => void;
}) {
  const [sliders, set] = useState([0, 0, 0]),
    [data, tab] = useState(false);
  const p = run.dossier.payload,
    v = p.valuation,
    c = p.code,
    d = p.data,
    w = run.weights,
    f = v.factors;
  const cols = d.tables.flatMap((t) => t.columns);
  const mix = Object.entries(
    data
      ? d.inventory
      : Object.fromEntries(
          Object.entries(c.languages)
            .sort((a, b) => b[1].loc - a[1].loc)
            .map(([k, x]) => [k, x.loc]),
        ),
  );
  const total = mix.reduce((n, [, x]) => n + x, 0);
  const lifts = [-f.secrets, -f.pii, w.freshness - f.freshness];
  const projected = Math.min(
    100,
    v.score +
      Math.round(sliders.reduce((n, x, i) => n + (x * lifts[i]) / 100, 0)),
  );
  const base = Math.round((v.potential * projected) / 100);
  const blocking = run.findings.filter(
    (x) => x.status === "PENDING" && ["HIGH", "CRITICAL"].includes(x.severity),
  ).length;
  const pending = run.findings.filter((x) => x.status === "PENDING").length;
  const stats = data
    ? [
        [num(d.rows), "Rows"],
        [num(d.columns), "Columns"],
        [avg(cols.map((x) => x.entropy)).toFixed(2), "Mean entropy"],
        [
          (avg(cols.map((x) => x.null_ratio)) * 100).toFixed(1) + "%",
          "Null rate",
        ],
      ]
    : [
        [num(c.loc), "Lines of code"],
        [c.functions, "Functions"],
        [c.complexity, "Complexity"],
        [c.git.days_90, "Commits · 90d"],
      ];
  return (
    <>
      <div className="title">
        <div>
          <h1>Asset valuation</h1>
          <p>Non-exclusive licensing estimate based on your latest scan.</p>
        </div>
        <button className="primary" onClick={review}>
          Review findings <ArrowRight />
        </button>
      </div>
      <div className="dashboard">
        <section className="hero">
          <Terrain />
          <h3>
            <TrendingUp />
            Annual licensing value
          </h3>
          <div className="price">
            {usd(v.base)} <small>USD / year</small>
          </div>
          <div className="baseLabel">
            <i /> Base estimate
          </div>
          <div className="range">
            <div className="track">
              <i
                style={{
                  left:
                    (100 * (v.base - v.low)) / Math.max(1, v.high - v.low) +
                    "%",
                }}
              />
            </div>
            <div className="between">
              <div>
                Low <b>{usd(v.low)}</b>
              </div>
              <div>
                High <b>{usd(v.high)}</b>
              </div>
            </div>
          </div>
        </section>
        <section className="readiness">
          <h2>
            <ChartNoAxesColumn />
            Licensing readiness
          </h2>
          <div className="radial">
            <Gauge score={v.score} />
            <div>
              <span className="tier">{v.tier}</span>
              <div className="scoreline">
                Strengths{" "}
                <b>
                  +
                  {Math.round(
                    Object.values(f)
                      .filter((x) => x > 0)
                      .reduce((a, b) => a + b, 0),
                  )}
                </b>
              </div>
              <div className="scoreline">
                Risk deductions{" "}
                <b className="amber">
                  {Math.round(f.pii + f.secrets + f.copyleft)}
                </b>
              </div>
            </div>
          </div>
          <button className="risk" onClick={review}>
            <ShieldAlert />
            {blocking
              ? blocking + " high or critical findings pending"
              : pending
                ? pending + " findings pending"
                : "All findings reviewed"}
            <ArrowRight />
          </button>
        </section>
        <section className="composition">
          <div className="between">
            <h2>
              <Layers3 />
              Asset composition
            </h2>
            <div className="switch">
              <button className={!data ? "on" : ""} onClick={() => tab(false)}>
                <CodeXml />
                Code
              </button>
              <button className={data ? "on" : ""} onClick={() => tab(true)}>
                <Database />
                Data
              </button>
            </div>
          </div>
          <div className="stats">
            {stats.map(([v, k]) => (
              <div key={k}>
                <b>{v}</b>
                {k}
              </div>
            ))}
          </div>
          <div className="between">
            <h4>{data ? "File formats" : "Language mix"}</h4>
            <span>
              {data
                ? total
                : Object.values(c.languages).reduce(
                    (n, x) => n + x.files,
                    0,
                  )}{" "}
              files
            </span>
          </div>
          {mix.length ? (
            <>
              <svg className="bar" width="100%" height="12">
                {mix.map(([k, x], i) => (
                  <rect
                    key={k}
                    x={
                      (100 * mix.slice(0, i).reduce((n, [, x]) => n + x, 0)) /
                        total +
                      "%"
                    }
                    width={(100 * x) / total + "%"}
                    height="12"
                    fill={palette[i]}
                  >
                    <title>
                      {k} · {num(x)}
                    </title>
                  </rect>
                ))}
              </svg>
              <div className="legend">
                {mix.map(([k, x], i) => (
                  <div key={k}>
                    <i style={{ background: palette[i] }} />
                    {k}
                    <span>{((100 * x) / (total || 1)).toFixed(1)}%</span>
                  </div>
                ))}
              </div>
            </>
          ) : (
            <p>No matching assets</p>
          )}
          {data && !!cols.length && (
            <div className="flex items-end gap-1 mt-6 h-12">
              {cols.map((x, i) => (
                <div
                  className="flex-1 bg-cyan-500 rounded-sm"
                  key={i}
                  style={{ height: Math.max(2, 100 * x.entropy) + "%" }}
                  title={
                    "Column " +
                    (i + 1) +
                    " · entropy " +
                    x.entropy +
                    " · null " +
                    x.null_ratio
                  }
                />
              ))}
            </div>
          )}
        </section>
        <section className="sim">
          <div className="between">
            <h2>
              <SlidersHorizontal />
              What-if simulator
            </h2>
            <button className="quiet" onClick={() => set([0, 0, 0])}>
              <RotateCcw />
              Reset
            </button>
          </div>
          {["Secrets remediated", "PII remediated", "Freshness improved"].map(
            (s, i) => (
              <label key={s}>
                <span className="between">
                  {s}
                  <b>{sliders[i]}%</b>
                </span>
                <input
                  aria-label={s}
                  type="range"
                  min="0"
                  max="100"
                  value={sliders[i]}
                  style={{
                    background:
                      "linear-gradient(90deg,#49d4e9 " +
                      sliders[i] +
                      "%,#26374a " +
                      sliders[i] +
                      "%)",
                  }}
                  onChange={(e) =>
                    set(
                      sliders.map((x, j) =>
                        j === i ? Number(e.target.value) : x,
                      ),
                    )
                  }
                />
              </label>
            ),
          )}
          <div className="forecast between">
            <span>Projected base · {projected}/100</span>
            <strong>{usd(base)}</strong>
          </div>
        </section>
      </div>
      <section className="breakdown">
        <details>
          <summary>
            <h2>Model contributions</h2>
            <span>
              Readiness points <ChevronDown />
            </span>
          </summary>
          <div className="factors">
            {Object.entries(f).map(([k, x]) => (
              <div key={k}>
                {label(k)}
                <b className={x < 0 ? "amber" : ""}>
                  {x > 0 ? "+" : ""}
                  {x}
                </b>
              </div>
            ))}
          </div>
          <p>
            At full readiness the modeled annual price is {usd(v.potential)}.
            Simulations recover a share of risk deductions and unused freshness
            points. Estimates are illustrative and depend on rights and buyer
            demand.
          </p>
        </details>
      </section>
    </>
  );
}
