"use client";

import Link from "next/link";
import { useRouter, useSearchParams } from "next/navigation";
import { Suspense, useEffect, useState } from "react";
import { ScoreGauge } from "@/components/charts";
import { Card, Empty, ErrorBox, SectionTitle, SeverityBadge } from "@/components/ui";
import { api, fmtDate, type CompareResult, type Finding, type Scan } from "@/lib/api";

function FindingList({ items, empty, tone }: { items: Finding[]; empty: string; tone: string }) {
  if (!items.length) return <Empty>{empty}</Empty>;
  return (
    <ul className="space-y-2">
      {items.map((f) => (
        <li key={`${f.fingerprint}-${f.id}`} className={`flex items-center gap-3 rounded-lg px-3 py-2 ring-1 ${tone}`}>
          <SeverityBadge severity={f.severity} score={f.cvss_score} />
          <span className="min-w-0 flex-1">
            <span className="block text-sm">{f.title}</span>
            <span className="block truncate font-mono text-xs text-muted">{f.url}</span>
          </span>
        </li>
      ))}
    </ul>
  );
}

function Picker({ scans, value, onChange, label }: { scans: Scan[]; value: string; onChange: (v: string) => void; label: string }) {
  return (
    <label className="flex-1 text-sm">
      <span className="mb-1 block text-xs uppercase tracking-wider text-muted">{label}</span>
      <select value={value} onChange={(e) => onChange(e.target.value)}
        className="w-full rounded-lg border border-white/10 bg-ink/70 px-3 py-2 text-sm outline-none focus:border-accent/50">
        <option value="">Select a scan…</option>
        {scans.map((s) => (
          <option key={s.id} value={s.id}>{s.target} · {fmtDate(s.created_at)} · grade {s.summary.grade ?? "-"}</option>
        ))}
      </select>
    </label>
  );
}

function CompareInner() {
  const params = useSearchParams();
  const router = useRouter();
  const a = params.get("a") ?? "";
  const b = params.get("b") ?? "";
  const [scans, setScans] = useState<Scan[]>([]);
  const [res, setRes] = useState<CompareResult | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    api.scans(200).then((l) => setScans(l.filter((s) => !["queued", "running"].includes(s.status))))
      .catch((e) => setError(e.message));
  }, []);
  useEffect(() => {
    if (a && b) api.compare(a, b).then(setRes).catch((e) => setError(e.message));
  }, [a, b]);

  const setParam = (k: "a" | "b", v: string) => {
    const p = new URLSearchParams(params.toString());
    if (v) p.set(k, v); else p.delete(k);
    setRes(null);
    router.replace(`/compare?${p.toString()}`);
  };

  return (
    <div className="space-y-6">
      <Card>
        <SectionTitle>Compare two scans</SectionTitle>
        <p className="mb-4 text-sm text-muted">Pick a baseline and a re-scan of the same target to see what was fixed after remediation.</p>
        <div className="flex flex-col gap-3 sm:flex-row">
          <Picker scans={scans} value={a} onChange={(v) => setParam("a", v)} label="Baseline (before)" />
          <Picker scans={scans} value={b} onChange={(v) => setParam("b", v)} label="Re-scan (after)" />
        </div>
      </Card>
      {error && <ErrorBox message={error} />}
      {res && (
        <>
          <div className="grid gap-6 md:grid-cols-3">
            <Card className="flex flex-col items-center">
              <Link href={`/scans/${res.a.id}`} className="text-xs text-muted hover:text-fg">Before · {fmtDate(res.a.created_at)}</Link>
              <ScoreGauge score={res.a.summary.score} grade={res.a.summary.grade} size={140} />
            </Card>
            <Card className="flex flex-col items-center justify-center text-center">
              <div className="text-xs uppercase tracking-wider text-muted">Score change</div>
              <div className={`text-5xl font-extrabold ${res.score_delta > 0 ? "text-accent" : res.score_delta < 0 ? "text-danger" : "text-fg"}`}>
                {res.score_delta > 0 ? "+" : ""}{res.score_delta}
              </div>
              <div className="mt-3 flex gap-5 text-sm">
                <span className="text-accent">{res.fixed.length} fixed</span>
                <span className="text-danger">{res.new.length} new</span>
                <span className="text-muted">{res.persisting.length} remaining</span>
              </div>
            </Card>
            <Card className="flex flex-col items-center">
              <Link href={`/scans/${res.b.id}`} className="text-xs text-muted hover:text-fg">After · {fmtDate(res.b.created_at)}</Link>
              <ScoreGauge score={res.b.summary.score} grade={res.b.summary.grade} size={140} />
            </Card>
          </div>
          <div className="grid gap-6 lg:grid-cols-3">
            <Card><SectionTitle>Fixed ✓</SectionTitle><FindingList items={res.fixed} empty="Nothing fixed yet." tone="ring-accent/20 bg-accent/[0.04]" /></Card>
            <Card><SectionTitle>New ⚠</SectionTitle><FindingList items={res.new} empty="No new issues." tone="ring-danger/20 bg-danger/[0.04]" /></Card>
            <Card><SectionTitle>Still open</SectionTitle><FindingList items={res.persisting} empty="Nothing left open." tone="ring-white/5 bg-white/[0.02]" /></Card>
          </div>
        </>
      )}
    </div>
  );
}

export default function ComparePage() {
  return (
    <Suspense fallback={<Empty>Loading…</Empty>}>
      <CompareInner />
    </Suspense>
  );
}
