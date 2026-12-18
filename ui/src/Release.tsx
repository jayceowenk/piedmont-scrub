import { useState } from "react";
import {
  ArrowRight,
  LockKeyhole,
  ShieldCheck,
  PackageCheck,
  Download,
  History,
} from "lucide-react";
import { Run, Result, api, label, download } from "./api";
export default function Release({
  run,
  refresh,
  review,
}: {
  run: Run;
  refresh: () => Promise<void>;
  review: () => void;
}) {
  const [out, set] = useState(run.destination),
    [reason, explain] = useState(""),
    [override, toggle] = useState(false),
    [strict, requireAll] = useState(false),
    [error, fail] = useState(""),
    [result, save] = useState<Result>(),
    [busy, wait] = useState(false);
  const pending = run.findings.filter((f) => f.status === "PENDING"),
    blocked = pending.filter((f) =>
      ["CRITICAL", "HIGH"].includes(f.severity),
    ).length;
  const denied = strict
    ? run.findings.some((f) => !["APPROVED", "MODIFIED"].includes(f.status))
    : !!blocked && (!override || reason.trim().length < 8);
  async function publish() {
    wait(true);
    fail("");
    try {
      save(
        await api<Result>("/" + run.id + "/export", {
          out,
          strict,
          reason: override ? reason : null,
        }),
      );
      await refresh();
    } catch (e) {
      fail((e as Error).message);
    } finally {
      wait(false);
    }
  }
  return (
    <>
      <div className="title">
        <div>
          <h1>Export center</h1>
          <p>Validate, sign and release an isolated copy of your assets.</p>
        </div>
        <button onClick={review}>
          Review queue <ArrowRight />
        </button>
      </div>
      <div className="dashboard">
        <section className="release">
          <h2>
            <PackageCheck />
            Sanitized export
          </h2>
          {result ? (
            <>
              <h3 className="verified">
                <ShieldCheck />
                Release verified
              </h3>
              <p className="break-all">{result.path}</p>
              <button
                onClick={() =>
                  download("SANITIZATION_ATTESTATION.json", result.attestation)
                }
                className="primary"
              >
                <Download />
                Signed attestation
              </button>
              <h3>SHA-256 inventory</h3>
              {Object.entries(result.attestation.payload.files).map(
                ([k, v]) => (
                  <p key={k}>
                    {k}
                    <br />
                    <code>{v}</code>
                  </p>
                ),
              )}
              <details>
                <summary>Inspect attestation</summary>
                <pre>{JSON.stringify(result.attestation, null, 2)}</pre>
              </details>
            </>
          ) : (
            <>
              <label>
                New output directory
                <input
                  aria-label="New output directory"
                  value={out}
                  onChange={(e) => set(e.target.value)}
                />
              </label>
              <label>
                <input
                  type="checkbox"
                  checked={strict}
                  onChange={(e) => requireAll(e.target.checked)}
                />{" "}
                Require all findings approved or modified
              </label>
              <p>
                Pending findings receive their proposed edits. Rejected findings
                retain their original text. Inspect filenames and business data
                before sharing.
              </p>
              {!!blocked && !strict && (
                <>
                  <label>
                    <input
                      type="checkbox"
                      checked={override}
                      onChange={(e) => toggle(e.target.checked)}
                    />{" "}
                    Override the release gate with a recorded reason
                  </label>
                  {override && (
                    <textarea
                      placeholder="Reason for override · at least 8 characters"
                      value={reason}
                      onChange={(e) => explain(e.target.value)}
                    />
                  )}
                </>
              )}
              <p>
                {run.ephemeral
                  ? "Ephemeral signing key · identity unpinned"
                  : "Signing with the configured Ed25519 key"}
              </p>
              <button
                disabled={busy || denied || !out.trim()}
                className="primary"
                onClick={publish}
              >
                <PackageCheck />
                {busy ? "Validating…" : "Generate clean export & sign"}
              </button>
              {error && <p className="error">{error}</p>}
            </>
          )}
        </section>
        <section>
          <h2>
            <LockKeyhole />
            Release gate
          </h2>
          <h3 className={denied ? "amber" : "verified"}>
            {denied
              ? "Review required"
              : blocked
                ? "Override documented"
                : "Ready for export"}
          </h3>
          <p>{blocked} unresolved critical or high findings</p>
          {["APPROVED", "MODIFIED", "REJECTED", "PENDING"].map((s) => (
            <div className="scoreline" key={s}>
              {label(s)}
              <b>{run.findings.filter((f) => f.status === s).length}</b>
            </div>
          ))}
          <h3>
            <History />
            Recent activity
          </h3>
          {run.audit
            .slice(-5)
            .reverse()
            .map((e) => (
              <p key={e.hash}>
                {label(e.action)} · {e.actor} ·{" "}
                {new Date(e.time).toLocaleTimeString()}
              </p>
            ))}
        </section>
      </div>
    </>
  );
}
