"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { HBars, SeverityDonut, SeverityStrip } from "@/components/charts";
import NewScanForm from "@/components/NewScanForm";
import { Card, Empty, ErrorBox, SectionTitle, StatusPill } from "@/components/ui";
import { api, fmtDate, gradeColor, type Scan, type Stats } from "@/lib/api";

function Metric({ label, value, sub, color }: { label: string; value: React.ReactNode; sub?: string; color?: string }) {
  return (
    <Card className="p-4">
      <div className="text-xs uppercase tracking-wider text-muted">{label}</div>
      <div className="mt-1 text-3xl font-bold" style={color ? { color } : undefined}>{value}</div>
      {sub && <div className="mt-0.5 text-xs text-muted">{sub}</div>}
    </Card>
  );
}

export default function Dashboard() {
  const [stats, setStats] = useState<Stats | null>(null);
  const [scans, setScans] = useState<Scan[]>([]);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    Promise.all([api.stats(), api.scans(8)])
      .then(([s, l]) => { setStats(s); setScans(l); })
      .catch((e) => setError(e.message));
  }, []);

  return (
    <div className="space-y-8">
      <section className="flex flex-col gap-2">
        <p className="font-mono text-xs uppercase tracking-[0.3em] text-accent">Automated · Ethical · AI-assisted</p>
        <h1 className="text-3xl font-bold tracking-tight sm:text-4xl">
          Web &amp; API vulnerability scanner with <span className="bg-gradient-to-r from-accent to-cyan bg-clip-text text-transparent">AI-driven remediation</span>
        </h1>
        <p className="max-w-3xl text-muted">
          SecuriPulse audits a web app against the OWASP Top 10:2021, scores every finding with CVSS v3.1 and
          explains how to fix it in your own stack. Non-destructive by design.
        </p>
      </section>

      {error && <ErrorBox message={error} />}

      <div className="grid gap-4 sm:grid-cols-2 lg:grid-cols-4">
        <Metric label="Scans run" value={stats?.total_scans ?? "–"} sub={`${stats?.hosts ?? 0} hosts tested`} />
        <Metric label="Average score" value={stats?.average_score ?? "–"} sub="out of 100" color={stats?.average_score != null ? gradeColor(stats.average_score >= 90 ? "A" : stats.average_score >= 70 ? "C" : "F") : undefined} />
        <Metric label="Critical + high" value={(stats?.severity_totals.critical ?? 0) + (stats?.severity_totals.high ?? 0)} sub="across all scans" color="#ff4d6d" />
        <Metric label="Refused requests" value={stats?.denied_requests ?? "–"} sub="blocked by scope guard" color="#ffd166" />
      </div>

      <div className="grid gap-6 lg:grid-cols-5">
        <Card className="lg:col-span-3">
          <SectionTitle>New scan</SectionTitle>
          <NewScanForm />
        </Card>
        <div className="space-y-6 lg:col-span-2">
          <Card>
            <SectionTitle>Findings by severity</SectionTitle>
            {stats ? <SeverityDonut counts={stats.severity_totals} /> : <Empty>Loading…</Empty>}
          </Card>
          <Card>
            <SectionTitle>Most common issues</SectionTitle>
            {stats?.top_findings.length ? (
              <HBars data={stats.top_findings.map((t) => ({ label: t.title, value: t.count }))} />
            ) : (
              <Empty>No findings yet. Run your first scan.</Empty>
            )}
          </Card>
        </div>
      </div>

      <Card>
        <SectionTitle hint={<Link href="/history" className="hover:text-fg">View all →</Link>}>Recent scans</SectionTitle>
        {scans.length === 0 ? (
          <Empty>No scans yet.</Empty>
        ) : (
          <ul className="divide-y divide-white/5">
            {scans.map((s) => (
              <li key={s.id}>
                <Link href={`/scans/${s.id}`} className="flex flex-wrap items-center gap-4 py-3 hover:bg-white/[0.02]">
                  <span className="w-10 text-center text-2xl font-extrabold" style={{ color: gradeColor(s.summary.grade) }}>
                    {s.summary.grade ?? "–"}
                  </span>
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-mono text-sm">{s.target}</span>
                    <span className="text-xs text-muted">{fmtDate(s.created_at)}</span>
                  </span>
                  <SeverityStrip counts={s.summary.counts} />
                  <span className="w-20 text-right text-sm text-muted">{s.summary.total} findings</span>
                  <StatusPill status={s.status} />
                </Link>
              </li>
            ))}
          </ul>
        )}
      </Card>
    </div>
  );
}
