"""Draw the figures used in the paper, slides and README.

Reads the measured numbers from backend/benchmarks/results/benchmark_results.json
(run backend/benchmarks/benchmark.py first) and writes PNGs to docs/figures/.
"""

from __future__ import annotations

import json
from pathlib import Path

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
from matplotlib.patches import FancyArrowPatch, FancyBboxPatch  # noqa: E402

ROOT = Path(__file__).resolve().parents[2]
OUT = ROOT / "docs" / "figures"
RESULTS = ROOT / "backend" / "benchmarks" / "results" / "benchmark_results.json"

SEV = ["critical", "high", "medium", "low", "info"]
SEV_COLORS = {"critical": "#d62f4b", "high": "#ee7b30", "medium": "#e9b52b", "low": "#2c9ed1", "info": "#8b95a7"}
INK, ACCENT, CYAN = "#0d1b2a", "#13a47a", "#2c9ed1"

plt.rcParams.update({"font.family": "DejaVu Sans", "font.size": 10, "axes.spines.top": False,
                     "axes.spines.right": False, "axes.titleweight": "bold", "figure.dpi": 200})

SHORT = {"VulnShop (test app)": "VulnShop", "SafeShop (hardened app)": "SafeShop",
         "OWASP Juice Shop": "Juice Shop", "DVWA (security=low, logged in)": "DVWA"}


def box(ax, x, y, w, h, title, lines, color):
    ax.add_patch(FancyBboxPatch((x, y), w, h, boxstyle="round,pad=0.02,rounding_size=0.08",
                                fc=color + "18", ec=color, lw=1.6))
    ax.text(x + w / 2, y + h - 0.22, title, ha="center", va="top", fontsize=10.5, fontweight="bold", color=INK)
    for i, ln in enumerate(lines):
        ax.text(x + w / 2, y + h - 0.62 - i * 0.3, ln, ha="center", va="top", fontsize=8.2, color="#33415c")


def arrow(ax, a, b, text=None, color="#5c677d"):
    ax.add_patch(FancyArrowPatch(a, b, arrowstyle="-|>", mutation_scale=14, lw=1.4, color=color))
    if text:
        ax.text((a[0] + b[0]) / 2, (a[1] + b[1]) / 2 + 0.12, text, ha="center", fontsize=7.6, color="#5c677d")


def architecture():
    fig, ax = plt.subplots(figsize=(10, 5.6))
    ax.set_xlim(0, 10)
    ax.set_ylim(0, 5.6)
    ax.axis("off")
    box(ax, 0.1, 3.4, 2.2, 1.9, "Dashboard", ["Next.js 16 + TypeScript", "Tailwind CSS", "live progress (SSE)"], CYAN)
    box(ax, 0.1, 0.5, 2.2, 1.9, "CLI", ["python -m securipulse", "scan URL --pdf", "CI exit codes"], CYAN)
    box(ax, 3.0, 2.25, 2.6, 3.05, "FastAPI service", ["authorisation + scope guard", "rate limits, audit log",
                                                      "scan manager (asyncio)", "PDF / JSON export", "compare scans"], ACCENT)
    box(ax, 3.0, 0.2, 2.6, 1.45, "Database", ["SQLAlchemy: SQLite", "or PostgreSQL / Supabase"], "#7b61ff")
    box(ax, 6.3, 1.9, 3.5, 3.4, "Scan engine (aiohttp)", ["fingerprint, headers, TLS, ports", "sensitive files, crawler + JS routes",
                                                          "cookies, CORS", "XSS canary, error-based SQLi",
                                                          "CVSS v3.1 + risk score"], "#d62f4b")
    box(ax, 6.3, 0.2, 1.65, 1.45, "Gemini API", ["structured JSON", "stack-specific fix"], "#ee7b30")
    box(ax, 8.15, 0.2, 1.65, 1.45, "Fix library", ["offline fallback", "7 stacks"], "#ee7b30")
    arrow(ax, (2.3, 4.3), (3.0, 4.3), "REST + SSE")
    arrow(ax, (2.3, 1.95), (6.3, 1.95), "CLI runs the engine directly")
    arrow(ax, (5.6, 3.8), (6.3, 3.8), "jobs")
    arrow(ax, (4.3, 2.25), (4.3, 1.65))
    arrow(ax, (7.1, 1.9), (7.1, 1.65))
    arrow(ax, (9.0, 1.9), (9.0, 1.65))
    ax.text(5, 5.5, "SecuriPulse architecture", ha="center", fontsize=13, fontweight="bold", color=INK)
    fig.savefig(OUT / "fig_architecture.png", bbox_inches="tight")
    plt.close(fig)


def detection(rows):
    labs = [r for r in rows if r["expected"]]
    names = [SHORT.get(r["target"], r["target"]) for r in labs]
    exp = [r["expected"] for r in labs]
    det = [r["detected"] for r in labs]
    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    x = range(len(labs))
    ax.bar([i - 0.18 for i in x], exp, 0.36, label="Known in-scope flaws", color="#c5ccd6")
    ax.bar([i + 0.18 for i in x], det, 0.36, label="Detected by SecuriPulse", color=ACCENT)
    for i, (e, d) in enumerate(zip(exp, det)):
        ax.text(i + 0.18, d + 0.3, f"{d}/{e}", ha="center", fontsize=9, fontweight="bold")
    ax.set_xticks(list(x), names)
    ax.set_ylabel("Vulnerabilities")
    ax.set_title("Detection of known vulnerabilities")
    ax.legend(frameon=False, fontsize=8.5, loc="upper right")
    ax.set_ylim(0, max(exp) + 4)
    fig.savefig(OUT / "fig_detection.png", bbox_inches="tight")
    plt.close(fig)


def severity(rows):
    names = [SHORT.get(r["target"], r["target"]) for r in rows]
    fig, ax = plt.subplots(figsize=(6.4, 3.4))
    left = [0] * len(rows)
    for s in SEV:
        vals = [r["counts"].get(s, 0) for r in rows]
        ax.barh(names, vals, left=left, color=SEV_COLORS[s], label=s.title(), height=0.55)
        for i, v in enumerate(vals):
            if v:
                ax.text(left[i] + v / 2, i, str(v), ha="center", va="center", fontsize=8, color="white", fontweight="bold")
        left = [a + b for a, b in zip(left, vals)]
    ax.invert_yaxis()
    ax.set_xlabel("Findings")
    ax.set_title("Findings by CVSS severity")
    ax.legend(frameon=False, fontsize=8, ncol=5, loc="lower center", bbox_to_anchor=(0.5, -0.38))
    fig.savefig(OUT / "fig_severity.png", bbox_inches="tight")
    plt.close(fig)


def performance(rows):
    names = [SHORT.get(r["target"], r["target"]) for r in rows]
    fig, ax1 = plt.subplots(figsize=(6.4, 3.2))
    ax1.bar(names, [r["time_mean_s"] for r in rows], color=CYAN, width=0.5)
    for i, r in enumerate(rows):
        ax1.text(i, r["time_mean_s"] + 0.12, f"{r['time_mean_s']:.2f}s\n{r['requests']} req", ha="center", fontsize=8)
    ax1.set_ylabel("Mean scan time (s, 3 runs)")
    ax1.set_ylim(0, max(r["time_mean_s"] for r in rows) + 1.6)
    ax1.set_title("Scan time and request count (15 req/s limit)")
    fig.savefig(OUT / "fig_performance.png", bbox_inches="tight")
    plt.close(fig)


def main():
    OUT.mkdir(parents=True, exist_ok=True)
    rows = json.loads(RESULTS.read_text())["targets"]
    architecture()
    detection(rows)
    severity(rows)
    performance(rows)
    print("figures written to", OUT)


if __name__ == "__main__":
    main()
