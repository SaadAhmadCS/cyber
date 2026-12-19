import { SEV_STYLE, SEVERITIES, gradeColor, type Severity } from "@/lib/api";

/** Circular score gauge with the letter grade in the middle. */
export function ScoreGauge({ score, grade, size = 168 }: { score: number | null; grade: string | null; size?: number }) {
  const r = 70;
  const c = 2 * Math.PI * r;
  const pct = Math.max(0, Math.min(100, score ?? 0)) / 100;
  const color = gradeColor(grade);
  return (
    <svg width={size} height={size} viewBox="0 0 180 180" role="img" aria-label={`Security score ${score ?? "-"} of 100, grade ${grade ?? "-"}`}>
      <circle cx="90" cy="90" r={r} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="14" />
      <circle
        cx="90" cy="90" r={r} fill="none" stroke={color} strokeWidth="14" strokeLinecap="round"
        strokeDasharray={`${c * pct} ${c}`} transform="rotate(-90 90 90)"
        style={{ filter: `drop-shadow(0 0 8px ${color}88)`, transition: "stroke-dasharray 0.8s ease" }}
      />
      <text x="90" y="88" textAnchor="middle" fontSize="54" fontWeight="800" fill={color}>{grade ?? "–"}</text>
      <text x="90" y="118" textAnchor="middle" fontSize="15" fill="#8b95a7">{score ?? "–"} / 100</text>
    </svg>
  );
}

/** Donut chart of findings by severity. */
export function SeverityDonut({ counts, size = 170 }: { counts: Partial<Record<Severity, number>>; size?: number }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts[s] || 0), 0);
  const r = 62;
  const c = 2 * Math.PI * r;
  let offset = 0;
  return (
    <div className="flex items-center gap-5">
      <svg width={size} height={size} viewBox="0 0 170 170" role="img" aria-label={`${total} findings by severity`}>
        <circle cx="85" cy="85" r={r} fill="none" stroke="rgba(255,255,255,0.06)" strokeWidth="22" />
        {total > 0 &&
          SEVERITIES.map((s) => {
            const n = counts[s] || 0;
            if (!n) return null;
            const len = (n / total) * c;
            const el = (
              <circle key={s} cx="85" cy="85" r={r} fill="none" stroke={SEV_STYLE[s].color} strokeWidth="22"
                strokeDasharray={`${Math.max(len - 2, 1)} ${c}`} strokeDashoffset={-offset} transform="rotate(-90 85 85)" />
            );
            offset += len;
            return el;
          })}
        <text x="85" y="84" textAnchor="middle" fontSize="34" fontWeight="800" fill="#e6edf3">{total}</text>
        <text x="85" y="106" textAnchor="middle" fontSize="12" fill="#8b95a7">findings</text>
      </svg>
      <ul className="space-y-1.5 text-sm">
        {SEVERITIES.map((s) => (
          <li key={s} className="flex items-center gap-2">
            <span className="h-2.5 w-2.5 rounded-sm" style={{ background: SEV_STYLE[s].color }} />
            <span className="w-16 text-muted">{SEV_STYLE[s].label}</span>
            <span className="font-mono font-semibold">{counts[s] || 0}</span>
          </li>
        ))}
      </ul>
    </div>
  );
}

/** Horizontal bars, e.g. findings per OWASP category. */
export function HBars({ data, color = "#2ee6a6" }: { data: { label: string; value: number; color?: string }[]; color?: string }) {
  const max = Math.max(1, ...data.map((d) => d.value));
  return (
    <ul className="space-y-2.5">
      {data.map((d) => (
        <li key={d.label}>
          <div className="mb-1 flex justify-between gap-3 text-xs">
            <span className="truncate text-fg/90" title={d.label}>{d.label}</span>
            <span className="font-mono text-muted">{d.value}</span>
          </div>
          <div className="h-2 rounded-full bg-white/[0.05]">
            <div className="h-2 rounded-full transition-all duration-700"
              style={{ width: `${(d.value / max) * 100}%`, background: d.color || color, boxShadow: `0 0 10px ${(d.color || color)}66` }} />
          </div>
        </li>
      ))}
    </ul>
  );
}

/** Stacked severity strip for tables. */
export function SeverityStrip({ counts }: { counts: Partial<Record<Severity, number>> }) {
  const total = SEVERITIES.reduce((a, s) => a + (counts[s] || 0), 0);
  if (!total) return <div className="h-1.5 w-28 rounded-full bg-accent/40" title="No findings" />;
  return (
    <div className="flex h-1.5 w-28 overflow-hidden rounded-full bg-white/5" title={SEVERITIES.map((s) => `${s}: ${counts[s] || 0}`).join(", ")}>
      {SEVERITIES.map((s) => (counts[s] ? <div key={s} style={{ width: `${((counts[s] || 0) / total) * 100}%`, background: SEV_STYLE[s].color }} /> : null))}
    </div>
  );
}
