"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { api, ApiError, type ScopeResult, type Verification } from "@/lib/api";
import { Button, ErrorBox } from "./ui";

const PRESETS = [
  { label: "OWASP Juice Shop", url: "http://juice-shop:3000" },
  { label: "DVWA", url: "http://dvwa" },
  { label: "VulnShop test app", url: "http://vulnapp:5000" },
  { label: "SafeShop (hardened)", url: "http://hardenedapp:5000" },
];

function Toggle({ checked, onChange, label, hint }: { checked: boolean; onChange: (v: boolean) => void; label: string; hint: string }) {
  return (
    <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-white/[0.06] bg-white/[0.02] p-3 hover:border-white/10">
      <input type="checkbox" checked={checked} onChange={(e) => onChange(e.target.checked)} className="mt-0.5 h-4 w-4 accent-[#2ee6a6]" />
      <span>
        <span className="block text-sm font-medium">{label}</span>
        <span className="block text-xs text-muted">{hint}</span>
      </span>
    </label>
  );
}

export default function NewScanForm() {
  const router = useRouter();
  const [target, setTarget] = useState("");
  const [authorized, setAuthorized] = useState(false);
  const [portScan, setPortScan] = useState(true);
  const [active, setActive] = useState(true);
  const [post, setPost] = useState(false);
  const [maxPages, setMaxPages] = useState(40);
  const [cookie, setCookie] = useState("");
  const [showAdvanced, setShowAdvanced] = useState(false);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [scope, setScope] = useState<ScopeResult | null>(null);
  const [verification, setVerification] = useState<Verification | null>(null);

  async function checkScope() {
    setError(null); setScope(null); setVerification(null);
    if (!target.trim()) return;
    try {
      const r = await api.checkScope(target.trim());
      setScope(r);
      if (r.verification) setVerification(r.verification);
    } catch (e) {
      setError((e as Error).message);
    }
  }

  async function submit(e: React.FormEvent) {
    e.preventDefault();
    setError(null); setVerification(null);
    if (!authorized) {
      setError("Please confirm that you own the target or have written permission to test it.");
      return;
    }
    setBusy(true);
    try {
      const options: Record<string, unknown> = {
        port_scan: portScan, active_tests: active, test_post_forms: post, max_pages: maxPages,
      };
      if (cookie.trim()) options.extra_headers = { Cookie: cookie.trim() };
      const r = await api.startScan(target.trim(), true, options);
      router.push(`/scans/${r.id}`);
    } catch (e) {
      const err = e as ApiError;
      setError(err.message);
      const d = err.detail as { verification?: Verification } | undefined;
      if (d?.verification) setVerification(d.verification);
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-4">
      <div>
        <label htmlFor="target" className="mb-1.5 block text-sm font-medium">Target URL</label>
        <div className="flex gap-2">
          <div className="relative flex-1">
            <span className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 font-mono text-accent">❯</span>
            <input
              id="target" value={target} onChange={(e) => { setTarget(e.target.value); setScope(null); }}
              placeholder="http://juice-shop:3000" required autoComplete="off" spellCheck={false}
              className="w-full rounded-xl border border-white/10 bg-ink/70 py-2.5 pl-8 pr-3 font-mono text-sm outline-none ring-accent/40 placeholder:text-muted/60 focus:border-accent/50 focus:ring-2"
            />
          </div>
          <Button variant="ghost" onClick={checkScope}>Check scope</Button>
        </div>
        <div className="mt-2 flex flex-wrap gap-1.5">
          {PRESETS.map((p) => (
            <button key={p.url} type="button" onClick={() => { setTarget(p.url); setScope(null); }}
              className="rounded-lg bg-white/[0.04] px-2.5 py-1 text-xs text-muted ring-1 ring-white/[0.06] hover:text-fg">
              {p.label}
            </button>
          ))}
        </div>
      </div>

      {scope && (
        <div className={`rounded-xl px-4 py-3 text-sm ring-1 ${scope.allowed ? "bg-accent/10 text-accent ring-accent/30" : "bg-amber/10 text-amber ring-amber/30"}`}>
          <strong>{scope.allowed ? "In scope" : "Not in scope"}</strong> · {scope.reason}
          {scope.addresses?.length > 0 && <span className="ml-1 font-mono text-xs opacity-80">({scope.addresses.join(", ")})</span>}
        </div>
      )}

      <button type="button" onClick={() => setShowAdvanced((v) => !v)} className="text-xs text-muted hover:text-fg">
        {showAdvanced ? "▾" : "▸"} Scan options
      </button>
      {showAdvanced && (
        <div className="space-y-3">
          <div className="grid gap-2 sm:grid-cols-3">
            <Toggle checked={active} onChange={setActive} label="Active tests" hint="Harmless XSS canary and SQL error probes" />
            <Toggle checked={portScan} onChange={setPortScan} label="Port check" hint="24 common service ports on the host" />
            <Toggle checked={post} onChange={setPost} label="Test POST forms" hint="Off by default: forms can change data" />
          </div>
          <div className="grid gap-3 sm:grid-cols-2">
            <label className="text-sm">
              <span className="mb-1 block">Max pages to crawl: <span className="font-mono text-accent">{maxPages}</span></span>
              <input type="range" min={5} max={200} step={5} value={maxPages} onChange={(e) => setMaxPages(+e.target.value)} className="w-full accent-[#2ee6a6]" />
            </label>
            <label className="text-sm">
              <span className="mb-1 block">Session cookie (optional, for logged-in scans)</span>
              <input value={cookie} onChange={(e) => setCookie(e.target.value)} placeholder="PHPSESSID=...; security=low"
                className="w-full rounded-lg border border-white/10 bg-ink/70 px-3 py-2 font-mono text-xs outline-none focus:border-accent/50" />
            </label>
          </div>
        </div>
      )}

      <label className="flex cursor-pointer items-start gap-3 rounded-xl border border-amber/25 bg-amber/[0.06] p-3.5">
        <input type="checkbox" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} className="mt-0.5 h-4 w-4 accent-[#ffd166]" />
        <span className="text-sm">
          <strong className="text-amber">I own this target or have written permission to test it.</strong>
          <span className="block text-xs text-muted">
            Unauthorised scanning is illegal in most countries (in Pakistan under PECA 2016). Every request is recorded in the audit log.
          </span>
        </span>
      </label>

      {error && <ErrorBox message={error} />}
      {verification && (
        <div className="space-y-2 rounded-xl border border-cyan/25 bg-cyan/[0.06] p-4 text-sm">
          <p className="font-semibold text-cyan">Prove you own {verification.host}</p>
          <p className="text-muted">Publish this token in <em>one</em> of these places, then start the scan again:</p>
          <p>1. File <code className="text-fg">{verification.file.example}</code> containing:</p>
          <pre className="overflow-x-auto rounded-lg bg-ink/80 p-2 text-xs text-accent">{verification.file.content}</pre>
          <p>2. DNS TXT record on <code className="text-fg">{verification.dns.name}</code>:</p>
          <pre className="overflow-x-auto rounded-lg bg-ink/80 p-2 text-xs text-accent">{verification.dns.value}</pre>
        </div>
      )}

      <Button type="submit" disabled={busy || !target.trim()} className="w-full py-3 text-base">
        {busy ? "Starting scan…" : "Start security scan"}
      </Button>
    </form>
  );
}
