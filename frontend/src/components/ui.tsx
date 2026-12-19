import type { ReactNode } from "react";
import { SEV_STYLE, type Severity } from "@/lib/api";

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return (
    <div className={`rounded-2xl border border-white/[0.07] bg-panel/80 p-5 shadow-[0_0_0_1px_rgba(255,255,255,0.02),0_20px_40px_-24px_rgba(0,0,0,0.8)] backdrop-blur ${className}`}>
      {children}
    </div>
  );
}

export function SectionTitle({ children, hint }: { children: ReactNode; hint?: ReactNode }) {
  return (
    <div className="mb-4 flex items-baseline justify-between gap-3">
      <h2 className="text-sm font-semibold uppercase tracking-[0.18em] text-muted">{children}</h2>
      {hint && <div className="text-xs text-muted">{hint}</div>}
    </div>
  );
}

export function SeverityBadge({ severity, score }: { severity: Severity; score?: number }) {
  const s = SEV_STYLE[severity];
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full px-2.5 py-0.5 text-xs font-semibold ring-1 ${s.bg} ${s.ring}`}
      style={{ color: s.color }}
    >
      <span className="h-1.5 w-1.5 rounded-full" style={{ background: s.color }} />
      {s.label}
      {score !== undefined && score > 0 && <span className="font-mono opacity-80">{score.toFixed(1)}</span>}
    </span>
  );
}

export function StatusPill({ status }: { status: string }) {
  const map: Record<string, string> = {
    completed: "text-accent bg-accent/10 ring-accent/30",
    running: "text-cyan bg-cyan/10 ring-cyan/30 animate-pulse",
    queued: "text-cyan bg-cyan/10 ring-cyan/30",
    partial: "text-amber bg-amber/10 ring-amber/30",
    failed: "text-danger bg-danger/10 ring-danger/30",
    cancelled: "text-muted bg-white/5 ring-white/10",
  };
  return (
    <span className={`rounded-full px-2.5 py-0.5 text-xs font-medium capitalize ring-1 ${map[status] || map.cancelled}`}>
      {status}
    </span>
  );
}

export function Button({
  children, onClick, variant = "primary", disabled, type = "button", className = "",
}: {
  children: ReactNode;
  onClick?: () => void;
  variant?: "primary" | "ghost" | "danger";
  disabled?: boolean;
  type?: "button" | "submit";
  className?: string;
}) {
  const v = {
    primary: "bg-accent text-ink hover:bg-accent/90 shadow-[0_0_24px_-6px_rgba(46,230,166,0.6)]",
    ghost: "bg-white/[0.04] text-fg ring-1 ring-white/10 hover:bg-white/[0.08]",
    danger: "bg-danger/15 text-danger ring-1 ring-danger/30 hover:bg-danger/25",
  }[variant];
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={`inline-flex items-center justify-center gap-2 rounded-xl px-4 py-2 text-sm font-semibold transition disabled:cursor-not-allowed disabled:opacity-40 ${v} ${className}`}
    >
      {children}
    </button>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="rounded-xl border border-danger/30 bg-danger/10 px-4 py-3 text-sm text-danger">{message}</div>
  );
}

export function Empty({ children }: { children: ReactNode }) {
  return <div className="rounded-xl border border-dashed border-white/10 p-8 text-center text-sm text-muted">{children}</div>;
}
