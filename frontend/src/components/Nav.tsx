"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { api, type Health } from "@/lib/api";

const LINKS = [
  { href: "/", label: "Dashboard" },
  { href: "/history", label: "History" },
  { href: "/compare", label: "Compare" },
  { href: "/audit", label: "Audit log" },
  { href: "/ethics", label: "Rules of engagement" },
];

export function Logo() {
  return (
    <svg width="30" height="30" viewBox="0 0 32 32" aria-hidden>
      <defs>
        <linearGradient id="lg" x1="0" x2="1" y1="0" y2="1">
          <stop offset="0" stopColor="#2ee6a6" />
          <stop offset="1" stopColor="#4cc9f0" />
        </linearGradient>
      </defs>
      <path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7L16 2Z" fill="none" stroke="url(#lg)" strokeWidth="2" />
      <path d="M8 17h4l2-5 3 9 2-6 1.5 2H24" fill="none" stroke="url(#lg)" strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

export default function Nav() {
  const path = usePathname();
  const [health, setHealth] = useState<Health | null>(null);
  const [down, setDown] = useState(false);

  useEffect(() => {
    let alive = true;
    const ping = () =>
      api.health().then((h) => { if (alive) { setHealth(h); setDown(false); } }).catch(() => alive && setDown(true));
    ping();
    const t = setInterval(ping, 15000);
    return () => { alive = false; clearInterval(t); };
  }, []);

  return (
    <header className="sticky top-0 z-20 border-b border-white/5 bg-bg/80 backdrop-blur-xl">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center gap-x-6 gap-y-2 px-4 py-3 sm:px-6">
        <Link href="/" className="flex items-center gap-2.5">
          <Logo />
          <span className="text-lg font-bold tracking-tight">
            Securi<span className="text-accent">Pulse</span>
          </span>
        </Link>
        <nav className="flex flex-wrap gap-1 text-sm">
          {LINKS.map((l) => {
            const active = l.href === "/" ? path === "/" : path.startsWith(l.href);
            return (
              <Link key={l.href} href={l.href}
                className={`rounded-lg px-3 py-1.5 transition ${active ? "bg-white/[0.07] text-fg" : "text-muted hover:text-fg"}`}>
                {l.label}
              </Link>
            );
          })}
        </nav>
        <div className="ml-auto flex items-center gap-3 text-xs">
          {down && <span className="rounded-full bg-danger/15 px-2.5 py-1 text-danger ring-1 ring-danger/30">API offline</span>}
          {health && (
            <>
              <span className={`rounded-full px-2.5 py-1 ring-1 ${health.ai_enabled ? "bg-accent/10 text-accent ring-accent/30" : "bg-white/5 text-muted ring-white/10"}`}
                title={health.ai_enabled ? `Model: ${health.ai_model}` : "Set GEMINI_API_KEY on the backend to enable AI remediation"}>
                {health.ai_enabled ? "Gemini AI on" : "AI: offline knowledge base"}
              </span>
              <span className="font-mono text-muted">v{health.version}</span>
            </>
          )}
        </div>
      </div>
    </header>
  );
}
