export type Finding = {
  id: number;
  entity: string;
  status: string;
  path: string;
  severity: string;
  confidence: number;
  detector: string;
  asset: string;
  context: string;
  offset: number;
  original: string;
  replacement: string;
  strategy: string;
  line?: number;
  col?: number;
  row?: number;
  column?: string;
  table?: string;
};
export type Payload = {
  files: number;
  bytes: number;
  excluded: number;
  code: {
    loc: number;
    functions: number;
    complexity: number;
    classes: number;
    symbols: number;
    max_depth: number;
    avg_depth: number;
    nodes_per_line: number;
    test_ratio: number;
    doc_coverage: number;
    licenses: string[];
    git: { days_90: number };
    languages: Record<
      string,
      { files: number; loc: number; comment_ratio: number; blank: number }
    >;
  };
  data: {
    rows: number;
    columns: number;
    inventory: Record<string, number>;
    tables: {
      cleanliness: number;
      columns: { entropy: number; null_ratio: number }[];
    }[];
  };
  valuation: {
    score: number;
    potential: number;
    base: number;
    low: number;
    high: number;
    tier: string;
    factors: Record<string, number>;
  };
};
export type Run = {
  id: string;
  created: string;
  verified: boolean;
  ephemeral: boolean;
  destination: string;
  weights: Record<string, number>;
  serialized: string;
  dossier: { payload: Payload; public_key: string; signature: string };
  findings: Finding[];
  audit: { action: string; actor: string; time: string; hash: string }[];
};
export type Meta = Pick<Run, "id" | "created"> & { name: string };
export type Result = {
  path: string;
  attestation: {
    payload: { files: Record<string, string>; audit_head: string };
  };
};
const fragment = location.hash.slice(1);
if (fragment) {
  sessionStorage.setItem("access", fragment);
  history.replaceState(null, "", location.pathname);
}
export async function api<T>(path: string, body?: unknown): Promise<T> {
  const r = await fetch("/api/runs" + path, {
    method: body ? "POST" : "GET",
    headers: {
      Authorization: "Bearer " + sessionStorage.getItem("access"),
      "Content-Type": "application/json",
    },
    body: body ? JSON.stringify(body) : undefined,
  });
  if (!r.ok) {
    const err = await r.json().catch(() => ({}));
    throw Error(
      typeof err.detail === "string"
        ? err.detail
        : "Request failed. Check the local review server and input.",
    );
  }
  return r.json();
}
export function download(name: string, data: unknown) {
  const a = document.createElement("a");
  a.href = URL.createObjectURL(
    new Blob(
      [typeof data === "string" ? data : JSON.stringify(data, null, 2)],
      { type: "application/json" },
    ),
  );
  a.download = name;
  a.click();
  setTimeout(() => URL.revokeObjectURL(a.href), 500);
}
export const num = (n: number) => n.toLocaleString("en-US");
export const usd = (n: number) => "$" + num(Math.round(n));
export const label = (s: string) =>
  s
    .replaceAll("_", " ")
    .toLowerCase()
    .replace(/\b\w/g, (x) => x.toUpperCase());
