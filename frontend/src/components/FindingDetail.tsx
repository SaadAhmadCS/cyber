"use client";

import { useState } from "react";
import { api, type Finding, type Remediation } from "@/lib/api";
import { Button, SeverityBadge } from "./ui";

const METRIC_NAMES: Record<string, [string, Record<string, string>]> = {
  AV: ["Attack vector", { N: "Network", A: "Adjacent", L: "Local", P: "Physical" }],
  AC: ["Attack complexity", { L: "Low", H: "High" }],
  PR: ["Privileges required", { N: "None", L: "Low", H: "High" }],
  UI: ["User interaction", { N: "None", R: "Required" }],
  S: ["Scope", { U: "Unchanged", C: "Changed" }],
  C: ["Confidentiality", { N: "None", L: "Low", H: "High" }],
  I: ["Integrity", { N: "None", L: "Low", H: "High" }],
  A: ["Availability", { N: "None", L: "Low", H: "High" }],
};

function CvssBreakdown({ vector }: { vector: string }) {
  const parts = vector.split("/").slice(1).map((p) => p.split(":"));
  return (
    <div className="grid grid-cols-2 gap-1.5 sm:grid-cols-4">
      {parts.map(([k, v]) => {
        const meta = METRIC_NAMES[k];
        if (!meta) return null;
        return (
          <div key={k} className="rounded-lg bg-white/[0.03] px-2.5 py-1.5 ring-1 ring-white/5">
            <div className="text-[10px] uppercase tracking-wider text-muted">{meta[0]}</div>
            <div className="text-sm font-medium">{meta[1][v] ?? v}</div>
          </div>
        );
      })}
    </div>
  );
}

function CopyButton({ text }: { text: string }) {
  const [done, setDone] = useState(false);
  return (
    <button type="button" className="rounded-md bg-white/5 px-2 py-0.5 text-[11px] text-muted hover:text-fg"
      onClick={() => navigator.clipboard?.writeText(text).then(() => { setDone(true); setTimeout(() => setDone(false), 1200); })}>
      {done ? "Copied" : "Copy"}
    </button>
  );
}

function RemediationView({ r }: { r: Remediation }) {
  const [tab, setTab] = useState(0);
  const snippet = r.snippets[tab];
  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center gap-2 text-xs">
        <span className={`rounded-full px-2.5 py-0.5 font-semibold ring-1 ${r.source === "gemini" ? "bg-cyan/10 text-cyan ring-cyan/30" : "bg-white/5 text-muted ring-white/10"}`}>
          {r.source === "gemini" ? `✦ Gemini AI${r.model ? ` · ${r.model}` : ""}` : "Built-in knowledge base"}
        </span>
        {r.detected_stack && <span className="text-muted">Detected stack: <b className="text-fg">{r.detected_stack}</b></span>}
        {r.note && <span className="text-amber">{r.note}</span>}
      </div>
      <p className="text-sm">{r.summary}</p>
      <div className="rounded-xl bg-danger/[0.06] px-3 py-2 text-sm ring-1 ring-danger/20">
        <span className="font-semibold text-danger">Business impact: </span>{r.business_impact}
      </div>
      <ol className="list-decimal space-y-1 pl-5 text-sm text-fg/90">
        {r.steps.map((s, i) => <li key={i}>{s}</li>)}
      </ol>
      {r.snippets.length > 0 && (
        <div className="overflow-hidden rounded-xl ring-1 ring-white/10">
          <div className="flex flex-wrap gap-1 border-b border-white/10 bg-white/[0.03] p-1.5">
            {r.snippets.map((s, i) => (
              <button key={`${s.stack}-${i}`} type="button" onClick={() => setTab(i)}
                className={`rounded-md px-2.5 py-1 text-xs ${i === tab ? "bg-accent/15 text-accent" : "text-muted hover:text-fg"}`}>
                {s.label}
              </button>
            ))}
          </div>
          {snippet && (
            <div className="relative">
              <div className="absolute right-2 top-2 flex items-center gap-2">
                <span className="text-[10px] uppercase text-muted">{snippet.language}</span>
                <CopyButton text={snippet.code} />
              </div>
              <pre className="scrollbar-thin max-h-80 overflow-auto bg-ink/80 p-4 pt-8 text-xs leading-relaxed text-[#c9f7e6]">{snippet.code}</pre>
            </div>
          )}
        </div>
      )}
      {r.verification && <p className="text-sm"><span className="font-semibold">How to verify: </span>{r.verification}</p>}
      {r.references && r.references.length > 0 && (
        <ul className="space-y-0.5 text-xs">
          {r.references.map((u) => (
            <li key={u}><a href={u} target="_blank" rel="noreferrer noopener" className="text-cyan hover:underline">{u}</a></li>
          ))}
        </ul>
      )}
    </div>
  );
}

export default function FindingDetail({ finding }: { finding: Finding }) {
  const [rem, setRem] = useState<Remediation>(finding.remediation);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  async function askAi() {
    setBusy(true); setErr(null);
    try {
      setRem(await api.ai(finding.id, rem.source === "gemini"));
    } catch (e) {
      setErr((e as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="grid gap-6 border-t border-white/5 bg-ink/30 p-5 lg:grid-cols-2">
      <div className="space-y-4 text-sm">
        <p className="text-fg/90">{finding.description}</p>
        <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5">
          <dt className="text-muted">URL</dt><dd className="break-all font-mono text-xs">{finding.url}</dd>
          {finding.parameter && (<><dt className="text-muted">Parameter</dt><dd className="font-mono text-xs">{finding.parameter}</dd></>)}
          <dt className="text-muted">OWASP</dt><dd>{finding.category}</dd>
          <dt className="text-muted">CWE</dt>
          <dd>
            <a className="text-cyan hover:underline" target="_blank" rel="noreferrer noopener"
              href={`https://cwe.mitre.org/data/definitions/${finding.cwe.replace("CWE-", "")}.html`}>{finding.cwe}</a>
          </dd>
          <dt className="text-muted">Confidence</dt><dd className="capitalize">{finding.confidence}</dd>
          <dt className="text-muted">CVSS v3.1</dt>
          <dd className="flex items-center gap-2"><SeverityBadge severity={finding.severity} score={finding.cvss_score} /></dd>
        </dl>
        {finding.cvss_vector && (
          <div className="space-y-2">
            <code className="block break-all text-xs text-muted">{finding.cvss_vector}</code>
            <CvssBreakdown vector={finding.cvss_vector} />
          </div>
        )}
        {finding.evidence && (
          <div>
            <div className="mb-1 text-xs uppercase tracking-wider text-muted">Evidence</div>
            <pre className="scrollbar-thin max-h-56 overflow-auto whitespace-pre-wrap break-all rounded-xl bg-ink/80 p-3 text-xs text-amber/90 ring-1 ring-white/5">{finding.evidence}</pre>
          </div>
        )}
        {finding.request && (
          <div>
            <div className="mb-1 text-xs uppercase tracking-wider text-muted">Request that proved it</div>
            <pre className="scrollbar-thin overflow-auto whitespace-pre-wrap break-all rounded-xl bg-ink/80 p-3 text-xs text-cyan/90 ring-1 ring-white/5">{finding.request}</pre>
          </div>
        )}
      </div>
      <div className="space-y-3">
        <div className="flex items-center justify-between gap-3">
          <h4 className="text-sm font-semibold uppercase tracking-wider text-muted">How to fix it</h4>
          <Button variant="ghost" onClick={askAi} disabled={busy} className="px-3 py-1.5 text-xs">
            {busy ? "Asking Gemini…" : rem.source === "gemini" ? "✦ Regenerate with AI" : "✦ Generate fix with Gemini"}
          </Button>
        </div>
        {err && <p className="text-xs text-danger">{err}</p>}
        <RemediationView key={`${rem.source}-${rem.summary.length}`} r={rem} />
      </div>
    </div>
  );
}
