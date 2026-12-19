"use client";

import Link from "next/link";
import { useParams, useRouter } from "next/navigation";
import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { HBars, ScoreGauge, SeverityDonut } from "@/components/charts";
import FindingDetail from "@/components/FindingDetail";
import { Button, Card, Empty, ErrorBox, SectionTitle, SeverityBadge, StatusPill } from "@/components/ui";
import { api, duration, fmtDate, SEV_STYLE, SEVERITIES, type Scan, type Severity } from "@/lib/api";

interface LiveFinding { check_id: string; title: string; severity: Severity; cvss_score: number; url: string }
interface LogLine { level: string; message: string }

const RUNNING = ["queued", "running"];

function ScanView() {
  const { id } = useParams<{ id: string }>();
  const router = useRouter();
  const [scan, setScan] = useState<Scan | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [progress, setProgress] = useState(0);
  const [phase, setPhase] = useState("Waiting in queue…");
  const [log, setLog] = useState<LogLine[]>([]);
  const [live, setLive] = useState<LiveFinding[]>([]);
  const [pages, setPages] = useState(0);
  const [open, setOpen] = useState<number | null>(null);
  const [sevFilter, setSevFilter] = useState<Severity | "all">("all");
  const [query, setQuery] = useState("");
  const logRef = useRef<HTMLDivElement>(null);

  const load = useCallback(() => api.scan(id).then(setScan).catch((e) => setError(e.message)), [id]);

  useEffect(() => { load(); }, [load]);

  const isRunning = scan ? RUNNING.includes(scan.status) : false;

  useEffect(() => {
    if (!isRunning) return;
    const es = new EventSource(api.eventsUrl(id));
    es.onmessage = (msg) => {
      const ev = JSON.parse(msg.data);
      if (ev.type === "phase") { setPhase(ev.phase); setProgress(ev.progress); }
      else if (ev.type === "log") setLog((l) => [...l.slice(-300), { level: ev.level, message: ev.message }]);
      else if (ev.type === "finding") setLive((f) => [ev.finding, ...f]);
      else if (ev.type === "crawl") setPages(ev.pages);
      else if (ev.type === "status" && !RUNNING.includes(ev.status)) { es.close(); load(); }
    };
    es.onerror = () => { es.close(); setTimeout(load, 1500); };
    return () => es.close();
  }, [id, isRunning, load]);

  useEffect(() => { logRef.current?.scrollTo({ top: logRef.current.scrollHeight }); }, [log]);

  const findings = useMemo(() => {
    const q = query.toLowerCase();
    return (scan?.findings ?? []).filter((f) =>
      (sevFilter === "all" || f.severity === sevFilter) &&
      (!q || `${f.title} ${f.url} ${f.category} ${f.cwe}`.toLowerCase().includes(q)));
  }, [scan, sevFilter, query]);

  const categories = useMemo(() => {
    const m = new Map<string, number>();
    for (const f of scan?.findings ?? []) if (f.severity !== "info") m.set(f.category, (m.get(f.category) || 0) + 1);
    return [...m.entries()].sort((a, b) => b[1] - a[1]).map(([label, value]) => ({ label, value }));
  }, [scan]);

  if (error) return <ErrorBox message={error} />;
  if (!scan) return <Empty>Loading scan…</Empty>;

  if (isRunning) {
    return (
      <div className="space-y-6">
        <Card className="relative overflow-hidden">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div>
              <p className="text-xs uppercase tracking-[0.2em] text-muted">Scanning</p>
              <h1 className="font-mono text-xl">{scan.target}</h1>
            </div>
            <Button variant="danger" onClick={() => api.cancel(id).catch((e) => setError(e.message))}>Stop scan</Button>
          </div>
          <div className="mt-6">
            <div className="mb-2 flex justify-between text-sm">
              <span className="text-accent">{phase}</span>
              <span className="font-mono">{progress}%</span>
            </div>
            <div className="relative h-3 overflow-hidden rounded-full bg-white/5">
              <div className="h-3 rounded-full bg-gradient-to-r from-accent to-cyan transition-all duration-500" style={{ width: `${progress}%` }} />
              <div className="animate-scanline absolute inset-y-0 w-1/4 bg-gradient-to-r from-transparent via-white/25 to-transparent" />
            </div>
            <div className="mt-3 flex gap-6 text-xs text-muted">
              <span>Pages crawled: <b className="text-fg">{pages}</b></span>
              <span>Findings so far: <b className="text-fg">{live.length}</b></span>
            </div>
          </div>
        </Card>
        <div className="grid gap-6 lg:grid-cols-2">
          <Card>
            <SectionTitle>Live findings</SectionTitle>
            {live.length === 0 ? <Empty>Nothing yet…</Empty> : (
              <ul className="scrollbar-thin max-h-96 space-y-2 overflow-auto">
                {live.map((f, i) => (
                  <li key={`${f.check_id}-${i}`} className="flex items-center gap-3 rounded-lg bg-white/[0.02] px-3 py-2">
                    <SeverityBadge severity={f.severity} />
                    <span className="min-w-0 flex-1 truncate text-sm">{f.title}</span>
                  </li>
                ))}
              </ul>
            )}
          </Card>
          <Card>
            <SectionTitle>Scanner console</SectionTitle>
            <div ref={logRef} className="scrollbar-thin h-96 overflow-auto rounded-xl bg-ink/80 p-3 font-mono text-xs leading-relaxed">
              {log.map((l, i) => (
                <div key={i} className={l.level === "error" ? "text-danger" : l.level === "warning" ? "text-amber" : "text-accent/80"}>
                  <span className="text-muted">›</span> {l.message}
                </div>
              ))}
            </div>
          </Card>
        </div>
      </div>
    );
  }

  const s = scan.summary;
  return (
    <div className="space-y-6">
      <div className="flex flex-wrap items-start justify-between gap-4">
        <div>
          <Link href="/history" className="text-xs text-muted hover:text-fg">← All scans</Link>
          <h1 className="mt-1 break-all font-mono text-2xl">{scan.target}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-3 text-xs text-muted">
            <StatusPill status={scan.status} />
            <span>{fmtDate(scan.created_at)}</span>
            <span>Duration {duration(scan)}</span>
            <span>{scan.stats?.requests ?? 0} requests</span>
            <span>Scope: {scan.scope?.method}</span>
          </div>
        </div>
        <div className="flex flex-wrap gap-2">
          <a href={api.pdfUrl(id)}><Button>Download PDF report</Button></a>
          <a href={api.jsonUrl(id)}><Button variant="ghost">Export JSON</Button></a>
          <Button variant="ghost" onClick={() => router.push(`/compare?a=${id}`)}>Compare…</Button>
        </div>
      </div>

      {scan.error && <ErrorBox message={scan.error} />}

      <div className="grid gap-6 lg:grid-cols-3">
        <Card className="flex flex-col items-center justify-center gap-2">
          <ScoreGauge score={s.score} grade={s.grade} />
          <div className="text-center">
            <div className="text-sm font-semibold">{s.risk_level ?? "-"} risk</div>
            <div className="text-xs text-muted">Highest CVSS: <span className="font-mono text-fg">{s.max_cvss?.toFixed(1) ?? "-"}</span></div>
          </div>
        </Card>
        <Card>
          <SectionTitle>Severity</SectionTitle>
          <SeverityDonut counts={s.counts} />
        </Card>
        <Card>
          <SectionTitle>OWASP Top 10 categories</SectionTitle>
          {categories.length ? <HBars data={categories} color="#4cc9f0" /> : <Empty>No issues above Info.</Empty>}
        </Card>
      </div>

      <div className="grid gap-6 lg:grid-cols-3">
        <Card>
          <SectionTitle>Detected technology</SectionTitle>
          {Object.keys(scan.technologies).length ? (
            <div className="flex flex-wrap gap-2">
              {Object.entries(scan.technologies).map(([k, v]) => (
                <span key={k} className="rounded-lg bg-white/[0.04] px-2.5 py-1 text-xs ring-1 ring-white/10">
                  {k}{v ? <span className="ml-1 font-mono text-muted">{v}</span> : null}
                </span>
              ))}
            </div>
          ) : <p className="text-sm text-muted">Nothing identified.</p>}
        </Card>
        <Card className="lg:col-span-2">
          <SectionTitle>Coverage</SectionTitle>
          <div className="grid grid-cols-2 gap-4 text-center sm:grid-cols-4">
            {[["Pages crawled", scan.stats?.pages_crawled], ["Inputs tested", scan.stats?.injection_points],
              ["API routes found", scan.stats?.api_endpoints], ["HTTP requests", scan.stats?.requests]].map(([l, v]) => (
              <div key={l as string}>
                <div className="text-2xl font-bold">{(v as number) ?? 0}</div>
                <div className="text-xs text-muted">{l}</div>
              </div>
            ))}
          </div>
        </Card>
      </div>

      <Card className="p-0">
        <div className="flex flex-wrap items-center gap-3 p-5 pb-3">
          <h2 className="text-sm font-semibold uppercase tracking-[0.18em] text-muted">Findings ({findings.length})</h2>
          <div className="ml-auto flex flex-wrap gap-1">
            {(["all", ...SEVERITIES] as const).map((sv) => (
              <button key={sv} type="button" onClick={() => setSevFilter(sv)}
                className={`rounded-lg px-2.5 py-1 text-xs capitalize ring-1 ${sevFilter === sv ? "bg-white/10 ring-white/20" : "ring-white/5 text-muted hover:text-fg"}`}
                style={sv !== "all" && sevFilter === sv ? { color: SEV_STYLE[sv].color } : undefined}>
                {sv} {sv !== "all" && <span className="font-mono">{s.counts[sv] ?? 0}</span>}
              </button>
            ))}
          </div>
          <input value={query} onChange={(e) => setQuery(e.target.value)} placeholder="Filter…"
            className="w-40 rounded-lg border border-white/10 bg-ink/60 px-3 py-1.5 text-xs outline-none focus:border-accent/50" />
        </div>
        {findings.length === 0 ? <div className="p-5 pt-0"><Empty>No findings match.</Empty></div> : (
          <ul className="border-t border-white/5">
            {findings.map((f) => (
              <li key={f.id} className="border-b border-white/5 last:border-0">
                <button type="button" onClick={() => setOpen(open === f.id ? null : f.id)}
                  className="flex w-full items-center gap-4 px-5 py-3.5 text-left hover:bg-white/[0.02]">
                  <span className="w-28 shrink-0"><SeverityBadge severity={f.severity} score={f.cvss_score} /></span>
                  <span className="min-w-0 flex-1">
                    <span className="block font-medium">{f.title}</span>
                    <span className="block truncate font-mono text-xs text-muted">{f.url}{f.parameter ? `  [${f.parameter}]` : ""}</span>
                  </span>
                  <span className="hidden text-xs text-muted md:block">{f.category.split("-")[0]} · {f.cwe}</span>
                  {f.has_ai && <span className="text-xs text-cyan">✦ AI</span>}
                  <span className="text-muted">{open === f.id ? "▾" : "▸"}</span>
                </button>
                {open === f.id && <FindingDetail finding={f} />}
              </li>
            ))}
          </ul>
        )}
      </Card>

      {scan.log && scan.log.length > 0 && (
        <details className="rounded-2xl border border-white/[0.07] bg-panel/60 p-5">
          <summary className="cursor-pointer text-sm text-muted">Scanner log ({scan.log.length} lines)</summary>
          <pre className="scrollbar-thin mt-3 max-h-80 overflow-auto font-mono text-xs text-accent/80">{scan.log.join("\n")}</pre>
        </details>
      )}
    </div>
  );
}

export default function ScanPage() {
  return (
    <Suspense fallback={<Empty>Loading scan…</Empty>}>
      <ScanView />
    </Suspense>
  );
}
