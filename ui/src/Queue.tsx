import { useEffect, useState } from "react";
import {
  Check,
  ArrowRight,
  CheckCheck,
  ChevronDown,
  ChevronUp,
  PenLine,
  X,
  Filter,
  Database,
  CodeXml,
} from "lucide-react";
import { api, label, Run, Finding } from "./api";

const strategies = [
  "redact",
  "hash_salted",
  "mask_partial",
  "synthetic_surrogate",
  "tokenize_deterministic",
];
const filters = ["severity", "asset", "entity", "detector", "status"] as const;
const rank = ["CRITICAL", "HIGH", "MEDIUM", "LOW"];
export default function Queue({
  run,
  refresh,
  release,
}: {
  run: Run;
  refresh: () => Promise<void>;
  release: () => void;
}) {
  const [filter, setFilter] = useState<Record<string, string>>({}),
    [id, setId] = useState(0),
    [editing, edit] = useState(false),
    [error, fail] = useState(""),
    [busy, setBusy] = useState(false),
    [strategy, choose] = useState(""),
    [text, type] = useState(""),
    [column, apply] = useState(false),
    [preview, show] = useState<{ id: number; replacement: string }[]>([]);
  const items = run.findings
    .filter((f) => filters.every((k) => !filter[k] || filter[k] === f[k]))
    .sort((a, b) => rank.indexOf(a.severity) - rank.indexOf(b.severity));
  const index = Math.max(
      0,
      items.findIndex((f) => f.id === id),
    ),
    item = items[index] as Finding | undefined;
  const selected = item?.id;
  function select(n: number) {
    setId(items[n]?.id || 0);
    edit(false);
    choose("");
    apply(false);
    show([]);
    fail("");
  }
  function step(n: number) {
    if (items.length) select((index + n + items.length) % items.length);
  }
  const url = "/" + run.id;
  useEffect(() => {
    document.getElementById("selected")?.scrollIntoView({ block: "nearest" });
  }, [selected]);
  useEffect(() => {
    let live = true;
    show([]);
    if (strategy && item)
      api<{ id: number; replacement: string }[]>(url + "/preview", {
        id: item.id,
        status: "MODIFIED",
        scope: column ? "column" : "one",
        strategy,
      })
        .then((data) => {
          if (live) show(data);
        })
        .catch((e) => fail(e.message));
    return () => {
      live = false;
    };
  }, [selected, strategy, column, url]);
  async function decide(status: string, scope = "one") {
    if (!item || busy) return;
    fail("");
    setBusy(true);
    try {
      await api(url + "/decision", {
        id: item.id,
        status,
        scope,
        ...(status === "MODIFIED"
          ? strategy
            ? { strategy }
            : { replacement: text }
          : {}),
      });
      await refresh();
      step(1);
    } catch (e) {
      fail((e as Error).message);
    } finally {
      setBusy(false);
    }
  }
  useEffect(() => {
    function key(e: KeyboardEvent) {
      if (
        e.ctrlKey ||
        e.metaKey ||
        e.altKey ||
        editing ||
        ["INPUT", "SELECT", "TEXTAREA"].includes(
          (e.target as HTMLElement).tagName,
        )
      )
        return;
      if (e.key === "j") step(1);
      if (e.key === "k") step(-1);
      if (e.key === "a") decide("APPROVED");
      if (e.key === "r") decide("REJECTED");
    }
    window.addEventListener("keydown", key);
    return () => window.removeEventListener("keydown", key);
  });
  const similar = run.findings.filter(
    (f) =>
      f.entity === item?.entity && f.confidence > 0.9 && f.status === "PENDING",
  ).length;
  function replacement(f: Finding) {
    return editing
      ? strategy
        ? preview.find((p) => p.id === f.id)?.replacement || f.replacement
        : text
      : f.status === "REJECTED"
        ? f.original
        : f.replacement;
  }
  function diff(f: Finding, after: boolean) {
    return (
      <code>
        {f.context.slice(0, f.offset)}
        <mark className={after ? "after" : ""}>
          {after ? replacement(f) : f.original}
        </mark>
        {f.context.slice(f.offset + f.original.length)}
      </code>
    );
  }
  return (
    <>
      <div className="title">
        <div>
          <h1>Review queue</h1>
          <p>
            {run.findings.filter((f) => f.status !== "PENDING").length} of{" "}
            {run.findings.length} decisions recorded · Original evidence stays
            local
          </p>
        </div>
        <button onClick={release}>
          Export center <ArrowRight />
        </button>
      </div>
      <div className="filters">
        <Filter />
        {filters.map((k) => (
          <select
            aria-label={k}
            key={k}
            value={filter[k] || ""}
            onChange={(e) => {
              setFilter({ ...filter, [k]: e.target.value });
              select(0);
              setId(0);
            }}
          >
            <option value="">{label(k)} · All</option>
            {Array.from(new Set(run.findings.map((f) => f[k]))).map((x) => (
              <option value={x} key={x}>
                {label(x)}
              </option>
            ))}
          </select>
        ))}
        <button
          onClick={() => {
            setFilter({});
            select(0);
            setId(0);
          }}
        >
          Clear
        </button>
      </div>
      {item ? (
        <div className="queue">
          <section className="list">
            <h2>
              Findings <span>{items.length}</span>
            </h2>
            <div>
              {items.map((f) => (
                <button
                  key={f.id}
                  id={f.id === item.id ? "selected" : undefined}
                  onClick={() => select(items.indexOf(f))}
                >
                  <span className="between">
                    <strong>{f.entity}</strong>
                    <small className={f.severity}>{f.severity}</small>
                  </span>
                  <span className="between">
                    <span className="truncate">{f.path}</span>
                    <span>{label(f.status)}</span>
                  </span>
                </button>
              ))}
            </div>
          </section>
          <section className="detail">
            <div className="between">
              <h2>
                {item.asset === "Code" ? <CodeXml /> : <Database />}
                {item.entity}
              </h2>
              <div className="flex items-center gap-2">
                {index + 1} / {items.length}
                <button onClick={() => step(-1)} aria-label="Previous">
                  <ChevronUp />
                </button>
                <button onClick={() => step(1)} aria-label="Next">
                  <ChevronDown />
                </button>
              </div>
            </div>
            <p className="break-all">
              {item.path} ·{" "}
              {item.row === undefined
                ? "Line " + item.line + ", column " + item.col
                : [item.table, item.column, "Row " + (item.row + 1)]
                    .filter(Boolean)
                    .join(" · ")}
            </p>
            <div className="chips">
              <span className={item.severity}>{item.severity}</span>
              <span>
                {item.detector} · {Math.round(100 * item.confidence)}%
              </span>
              <span>{item.strategy}</span>
              <span>{item.status}</span>
            </div>
            {item.asset === "Code" ? (
              <div className="diff">
                {["Original", "Proposed"].map((s, i) => (
                  <div key={s}>
                    <h4>{s}</h4>
                    {diff(item, !!i)}
                  </div>
                ))}
              </div>
            ) : (
              <div className="tablewrap">
                <table>
                  <thead>
                    <tr>
                      <th>Row</th>
                      <th>Original cell</th>
                      <th>Proposed cell</th>
                    </tr>
                  </thead>
                  <tbody>
                    {[
                      item,
                      ...run.findings
                        .filter(
                          (x) =>
                            x.id !== item.id &&
                            x.path === item.path &&
                            x.column === item.column &&
                            x.table === item.table,
                        )
                        .slice(0, 3),
                    ].map((f) => (
                      <tr key={f.id}>
                        <td>{(f.row || 0) + 1}</td>
                        <td>{diff(f, false)}</td>
                        <td>
                          {editing && !column && f.id !== item.id ? (
                            <code>{f.replacement}</code>
                          ) : (
                            diff(f, true)
                          )}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
            {editing ? (
              <div className="editor">
                <select
                  aria-label="Replacement strategy"
                  value={strategy}
                  onChange={(e) => {
                    choose(e.target.value);
                    apply(false);
                  }}
                >
                  <option value="">Custom text</option>
                  {strategies.map((s) => (
                    <option key={s}>{s}</option>
                  ))}
                </select>
                {!strategy ? (
                  <input
                    value={text}
                    aria-label="Replacement text"
                    onChange={(e) => type(e.target.value)}
                  />
                ) : (
                  item.asset === "Dataset" && (
                    <label>
                      <input
                        type="checkbox"
                        checked={column}
                        onChange={(e) => apply(e.target.checked)}
                      />{" "}
                      Replace all decisions for this column{" "}
                      {column ? "(" + preview.length + ")" : ""}
                    </label>
                  )
                )}
                <div className="actions">
                  <button
                    className="primary"
                    disabled={busy || (!!strategy && !preview.length)}
                    onClick={() =>
                      decide("MODIFIED", column ? "column" : "one")
                    }
                  >
                    Save replacement
                  </button>
                  <button
                    onClick={() => {
                      edit(false);
                      choose("");
                      apply(false);
                    }}
                  >
                    Cancel
                  </button>
                </div>
              </div>
            ) : (
              <>
                <div className="actions">
                  <button
                    disabled={busy}
                    className="primary"
                    onClick={() => decide("APPROVED")}
                  >
                    <Check />
                    Approve
                  </button>
                  <button
                    disabled={busy}
                    onClick={() => decide("REJECTED")}
                    title="False positive. Retain original"
                  >
                    <X />
                    Reject · keep original
                  </button>
                  <button
                    onClick={() => {
                      type(item.replacement);
                      edit(true);
                    }}
                  >
                    <PenLine />
                    Edit
                  </button>
                </div>
                {similar > 0 && (
                  <button
                    disabled={busy}
                    className="quiet"
                    onClick={() => decide("APPROVED", "similar")}
                  >
                    <CheckCheck />
                    Approve {similar} pending {item.entity} above 90%
                  </button>
                )}
              </>
            )}
            {error && <p className="error">{error}</p>}
            <p className="note">
              J / K &nbsp; navigate &nbsp; · &nbsp; A &nbsp; approve &nbsp; ·
              &nbsp; R &nbsp; reject as false positive
            </p>
          </section>
        </div>
      ) : (
        <section>No findings match the current filters.</section>
      )}
    </>
  );
}
