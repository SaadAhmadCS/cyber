"use client";

import Link from "next/link";
import { useEffect, useState } from "react";
import { Card, Empty, ErrorBox, SectionTitle } from "@/components/ui";
import { api, fmtDate, type AuditEntry } from "@/lib/api";

const TONE: Record<string, string> = {
  allowed: "text-accent", denied: "text-danger", error: "text-amber", info: "text-cyan",
};

export default function Audit() {
  const [rows, setRows] = useState<AuditEntry[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  useEffect(() => { api.audit(500).then(setRows).catch((e) => setError(e.message)); }, []);

  return (
    <Card>
      <SectionTitle hint="Append-only record of every scan request, allowed or refused">Audit log</SectionTitle>
      {error && <ErrorBox message={error} />}
      {!rows ? <Empty>Loading…</Empty> : rows.length === 0 ? <Empty>No entries yet.</Empty> : (
        <div className="overflow-x-auto">
          <table className="w-full text-sm">
            <thead className="text-left text-xs uppercase tracking-wider text-muted">
              <tr className="border-b border-white/5">
                <th className="py-2 pr-4">Time</th><th className="py-2 pr-4">Action</th><th className="py-2 pr-4">Outcome</th>
                <th className="py-2 pr-4">Target</th><th className="py-2 pr-4">Client</th><th className="py-2">Detail</th>
              </tr>
            </thead>
            <tbody className="font-mono text-xs">
              {rows.map((r) => (
                <tr key={r.id} className="border-b border-white/5 align-top">
                  <td className="whitespace-nowrap py-2 pr-4 text-muted">{fmtDate(r.ts)}</td>
                  <td className="py-2 pr-4">{r.scan_id ? <Link className="hover:text-accent" href={`/scans/${r.scan_id}`}>{r.action}</Link> : r.action}</td>
                  <td className={`py-2 pr-4 font-semibold ${TONE[r.outcome] ?? ""}`}>{r.outcome}</td>
                  <td className="max-w-[16rem] break-all py-2 pr-4">{r.target ?? "-"}</td>
                  <td className="py-2 pr-4 text-muted">{r.client ?? "-"}</td>
                  <td className="py-2 text-muted">{r.detail ?? ""}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}
