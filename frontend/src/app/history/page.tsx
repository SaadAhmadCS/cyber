"use client";

import Link from "next/link";
import { useRouter } from "next/navigation";
import { useEffect, useState } from "react";
import { SeverityStrip } from "@/components/charts";
import { Button, Card, Empty, ErrorBox, SectionTitle, StatusPill } from "@/components/ui";
import { api, duration, fmtDate, gradeColor, type Scan } from "@/lib/api";

export default function History() {
  const router = useRouter();
  const [scans, setScans] = useState<Scan[] | null>(null);
  const [picked, setPicked] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);

  const load = () => api.scans(200).then(setScans).catch((e) => setError(e.message));
  useEffect(() => { load(); }, []);

  const toggle = (id: string) =>
    setPicked((p) => (p.includes(id) ? p.filter((x) => x !== id) : [...p, id].slice(-2)));

  async function remove(id: string) {
    if (!confirm("Delete this scan and its findings? The audit log entry is kept.")) return;
    try { await api.remove(id); setPicked((p) => p.filter((x) => x !== id)); load(); }
    catch (e) { setError((e as Error).message); }
  }

  function compare() {
    if (!scans || picked.length !== 2) return;
    const order = [...picked].sort((x, y) =>
      (scans.find((s) => s.id === x)?.created_at ?? "").localeCompare(scans.find((s) => s.id === y)?.created_at ?? ""));
    router.push(`/compare?a=${order[0]}&b=${order[1]}`);
  }

  return (
    <Card>
      <SectionTitle hint={
        <Button onClick={compare} disabled={picked.length !== 2} className="px-3 py-1.5 text-xs">
          Compare selected ({picked.length}/2)
        </Button>
      }>Scan history</SectionTitle>
      {error && <ErrorBox message={error} />}
      {!scans ? <Empty>Loading…</Empty> : scans.length === 0 ? <Empty>No scans yet.</Empty> : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-muted">
              <tr className="border-b border-white/5">
                <th className="py-2 pr-2" />
                <th className="py-2 pr-4">Grade</th>
                <th className="py-2 pr-4">Target</th>
                <th className="py-2 pr-4">Date</th>
                <th className="py-2 pr-4">Findings</th>
                <th className="py-2 pr-4">Duration</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2" />
              </tr>
            </thead>
            <tbody>
              {scans.map((s) => (
                <tr key={s.id} className="border-b border-white/5 hover:bg-white/[0.02]">
                  <td className="py-3 pr-2">
                    <input type="checkbox" aria-label="Select for comparison" checked={picked.includes(s.id)}
                      onChange={() => toggle(s.id)} className="h-4 w-4 accent-[#2ee6a6]" />
                  </td>
                  <td className="py-3 pr-4 text-xl font-extrabold" style={{ color: gradeColor(s.summary.grade) }}>
                    {s.summary.grade ?? "–"}<span className="ml-1 text-xs font-normal text-muted">{s.summary.score ?? ""}</span>
                  </td>
                  <td className="max-w-xs truncate py-3 pr-4 font-mono">
                    <Link href={`/scans/${s.id}`} className="hover:text-accent">{s.target}</Link>
                  </td>
                  <td className="py-3 pr-4 text-muted">{fmtDate(s.created_at)}</td>
                  <td className="py-3 pr-4">
                    <div className="flex items-center gap-2"><SeverityStrip counts={s.summary.counts} /><span className="text-muted">{s.summary.total}</span></div>
                  </td>
                  <td className="py-3 pr-4 text-muted">{duration(s)}</td>
                  <td className="py-3 pr-4"><StatusPill status={s.status} /></td>
                  <td className="py-3 text-right">
                    <button type="button" onClick={() => remove(s.id)} className="text-xs text-muted hover:text-danger">Delete</button>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
