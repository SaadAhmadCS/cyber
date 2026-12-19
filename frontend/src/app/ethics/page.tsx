import { Card, SectionTitle } from "@/components/ui";

const DOES = [
  "Reads pages, headers, cookies and TLS settings the way a browser does.",
  "Sends a random harmless marker (e.g. sp8k2…<spxq…>) to see if input is reflected without encoding.",
  "Adds a single quote to a parameter and looks for a database error message; never runs SQL of its own.",
  "Requests well-known file paths (.env, .git/HEAD, backups) and checks the content before reporting.",
  "Connects to 24 common ports only long enough to see if they are open.",
];
const DOES_NOT = [
  "No exploitation, data extraction, file upload or command execution.",
  "No password guessing or brute forcing; login forms are skipped.",
  "No denial of service: rate limited (default 15 req/s), 6 parallel requests, 1,500 request budget.",
  "Never follows links that look destructive (logout, delete, reset, drop, …).",
  "POST forms are not submitted unless you switch that on.",
];
const GUARDS = [
  ["Authorisation checkbox", "Every scan requires explicit confirmation of ownership or written permission."],
  ["Scope guard", "Only lab hosts (allow-list, loopback, private networks) are accepted without proof. Public domains must publish a per-install token at /.well-known/securipulse.txt or in a DNS TXT record."],
  ["Always blocked", "Cloud metadata endpoints, link-local, multicast and reserved addresses are refused."],
  ["Pinned resolution", "The scanner connects only to the IPs approved at scope-check time and only follows redirects to the same host, blocking DNS-rebinding tricks."],
  ["Audit log", "Every request (allowed or denied) is stored with time, client address and reason."],
  ["Data minimisation", "Only the path, parameter name and a short evidence excerpt are sent to Gemini, never cookies or query values."],
];

export default function Ethics() {
  return (
    <div className="space-y-6">
      <div>
        <p className="font-mono text-xs uppercase tracking-[0.3em] text-accent">Rules of engagement</p>
        <h1 className="mt-1 text-3xl font-bold">Ethical by design</h1>
        <p className="mt-2 max-w-3xl text-muted">
          SecuriPulse is built for authorised testing only. Scanning systems without permission is an offence under the
          Prevention of Electronic Crimes Act 2016 (Pakistan) sections 3–5 and similar laws elsewhere.
        </p>
      </div>
      <div className="grid gap-6 md:grid-cols-2">
        <Card>
          <SectionTitle>What the scanner does</SectionTitle>
          <ul className="space-y-2 text-sm">{DOES.map((d) => <li key={d} className="flex gap-2"><span className="text-accent">✓</span>{d}</li>)}</ul>
        </Card>
        <Card>
          <SectionTitle>What it never does</SectionTitle>
          <ul className="space-y-2 text-sm">{DOES_NOT.map((d) => <li key={d} className="flex gap-2"><span className="text-danger">✕</span>{d}</li>)}</ul>
        </Card>
      </div>
      <Card>
        <SectionTitle>Built-in safeguards</SectionTitle>
        <dl className="grid gap-4 sm:grid-cols-2 lg:grid-cols-3">
          {GUARDS.map(([t, d]) => (
            <div key={t} className="rounded-xl bg-white/[0.02] p-4 ring-1 ring-white/5">
              <dt className="font-semibold text-cyan">{t}</dt>
              <dd className="mt-1 text-sm text-muted">{d}</dd>
            </div>
          ))}
        </dl>
      </Card>
    </div>
  );
}
