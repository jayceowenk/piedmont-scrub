import { useEffect, useState } from "react";
import { createRoot } from "react-dom/client";
import {
  LayoutDashboard,
  ListChecks,
  PackageCheck,
  ShieldCheck,
  LockKeyhole,
  FolderGit2,
  ChevronDown,
  Clock3,
  X,
  Download,
  CheckCircle2,
  Fingerprint,
  ArrowRight,
} from "lucide-react";
import "@fontsource-variable/inter/index.css";
import "./style.css";
import { api, Run, Meta, download } from "./api";
import Dashboard from "./Dashboard";
import Queue from "./Queue";
import Release from "./Release";

function Proof({ run, close }: { run: Run; close: () => void }) {
  useEffect(() => {
    function escape(e: KeyboardEvent) {
      if (e.key === "Escape") close();
    }
    window.addEventListener("keydown", escape);
    return () => window.removeEventListener("keydown", escape);
  }, [close]);
  return (
    <div className="overlay" onClick={close}>
      <section
        role="dialog"
        aria-modal="true"
        aria-label="Zero-exposure proof"
        className="modal"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="between">
          <h2>
            <ShieldCheck />
            Zero-exposure proof
          </h2>
          <button autoFocus onClick={close} aria-label="Close">
            <X />
          </button>
        </div>
        <div className="proof">
          <div>
            <div className="between">
              <h3>Signed dossier</h3>
              <button onClick={() => download("dossier.json", run.serialized)}>
                <Download />
                JSON
              </button>
            </div>
            <pre>{run.serialized}</pre>
          </div>
          <div>
            <p className="verified">
              <CheckCircle2 />
              {run.verified ? "Ed25519 signature verified" : "Unverified"}
            </p>
            <p>
              Checked against the embedded key. Verify the signer offline with a
              trusted public key.
            </p>
            <h3>Public key</h3>
            <code>{run.dossier.public_key}</code>
            <h3>
              <LockKeyhole /> Kept on this machine
            </h3>
            {[
              "Source files and data rows",
              "File paths and column names",
              "Author identities and commit text",
              "Original spans and proposed edits",
              "Review log and pseudonym key",
            ].map((x) => (
              <p className="flex gap-2 items-center" key={x}>
                <CheckCircle2 />
                {x}
              </p>
            ))}
            <p className="note">
              Only the signed aggregate dossier is intended for external
              sharing.
            </p>
          </div>
        </div>
      </section>
    </div>
  );
}

function App() {
  const [runs, setRuns] = useState<Meta[]>([]),
    [run, setRun] = useState<Run>(),
    [page, setPage] = useState(0),
    [proof, show] = useState(false),
    [error, fail] = useState("");
  async function load(id: string) {
    setRun(await api<Run>("/" + id));
  }
  useEffect(() => {
    api<Meta[]>("")
      .then(async (list) => {
        setRuns(list);
        if (list.length) await load(list[0].id);
        else fail("No scans yet. Run piedmont-scrub scrub to begin.");
      })
      .catch((e) => fail(e.message));
  }, []);
  const pending =
    run?.findings.filter((f) => f.status === "PENDING").length || 0;
  const tabs = ["Valuation", "Review queue", "Export center"];
  function go(i: number) {
    setPage(i);
    window.scrollTo(0, 0);
  }
  return (
    <>
      <header>
        <div className="shell topbar">
          <div className="brand">
            <svg width="36" height="32" viewBox="0 0 36 32" fill="none">
              <path d="M1 26 15 3l5 8-3 5-2-4-8 14Z" fill="#68e3f3" />
              <path d="m10 26 13-21 13 21h-7l-6-11-7 11Z" fill="#29bcd8" />
              <path d="m19 26 4-6 4 6Z" fill="#82edfa" />
            </svg>
            Piedmont <span>Scrub</span>
          </div>
          <nav>
            {[LayoutDashboard, ListChecks, PackageCheck].map((Icon, i) => (
              <button
                key={i}
                className={page === i ? "active" : ""}
                onClick={() => go(i)}
              >
                <Icon />
                {tabs[i]}
                {i === 1 && <b>{pending}</b>}
              </button>
            ))}
          </nav>
          <span className="local">
            <i />
            Local only
          </span>
        </div>
      </header>
      <main className="shell">
        {error && <div className="error">{error}</div>}
        {run ? (
          <div key={run.id}>
            <div className="runbar">
              <div className="flex items-center gap-4 flex-wrap">
                <label className="selector">
                  <FolderGit2 />
                  <select
                    aria-label="Select scan"
                    value={run.id}
                    onChange={(e) =>
                      load(e.target.value).catch((e) => fail(e.message))
                    }
                  >
                    {runs.map((r) => (
                      <option key={r.id} value={r.id}>
                        {r.name} · {r.id.slice(0, 8)}
                      </option>
                    ))}
                  </select>
                  <ChevronDown />
                </label>
                <span className="stamp">
                  <Clock3 />
                  Scanned{" "}
                  {new Date(run.created).toLocaleString("en-US", {
                    month: "short",
                    day: "numeric",
                    year: "numeric",
                    hour: "numeric",
                    minute: "2-digit",
                  })}
                </span>
              </div>
              <button className="proofbtn" onClick={() => show(true)}>
                <ShieldCheck />
                Zero-exposure proof
                <ArrowRight />
              </button>
            </div>
            {page === 0 ? (
              <Dashboard run={run} review={() => go(1)} />
            ) : page === 1 ? (
              <Queue
                run={run}
                refresh={() => load(run.id)}
                release={() => go(2)}
              />
            ) : (
              <Release
                run={run}
                refresh={() => load(run.id)}
                review={() => go(1)}
              />
            )}
            {proof && <Proof run={run} close={() => show(false)} />}
            <footer>
              <span>
                <Fingerprint />
                Piedmont Licensing Group
              </span>
              <span>Session secured · 127.0.0.1</span>
            </footer>
          </div>
        ) : (
          !error && <p>Verifying scan…</p>
        )}
      </main>
    </>
  );
}
createRoot(document.getElementById("root")!).render(<App />);
