"use client";

import { FormEvent, useMemo, useState } from "react";
import {
  AlertTriangle,
  CheckCircle2,
  ClipboardCopy,
  Loader2,
  Shield,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import { previewUrlOnly } from "@/lib/checks";
import type { Finding, ScanResult, Severity } from "@/lib/types";

const EXAMPLES = [
  {
    label: "Public page",
    url: "https://example.com",
    mode: "scan" as const,
  },
  {
    label: "Ethereum docs",
    url: "https://ethereum.org/en/developers/docs/",
    mode: "scan" as const,
  },
  {
    label: "Suspicious URL pattern",
    url: "https://secure-metamask-airdrop-claim.vercel.app/connect-wallet",
    mode: "preview" as const,
  },
];

function verdictLabel(severity: Severity): string {
  return severity === "HIGH_RISK" ? "HIGH RISK" : severity;
}

function verdictClasses(severity: Severity): string {
  if (severity === "SAFE") return "border-emerald-400/40 bg-emerald-500/15 text-emerald-300";
  if (severity === "WARN") return "border-amber-400/40 bg-amber-500/15 text-amber-200";
  return "border-rose-400/40 bg-rose-500/15 text-rose-300";
}

function findingAccent(severity: Severity): string {
  if (severity === "SAFE") return "border-emerald-500/30";
  if (severity === "WARN") return "border-amber-500/30";
  return "border-rose-500/30";
}

function scoreToSeverity(score: number): Severity {
  if (score <= 19) return "SAFE";
  if (score <= 49) return "WARN";
  return "HIGH_RISK";
}

export default function HomePage() {
  const [url, setUrl] = useState("");
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<ScanResult | null>(null);
  const [previewOnly, setPreviewOnly] = useState(false);
  const [copied, setCopied] = useState(false);

  const verdict = useMemo(() => (result ? scoreToSeverity(result.score) : null), [result]);

  async function scan(target: string) {
    setLoading(true);
    setError(null);
    setCopied(false);
    setPreviewOnly(false);
    try {
      const response = await fetch("/api/scan", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ url: target }),
      });
      const data = (await response.json()) as ScanResult & { error?: string };
      if (!response.ok) {
        setResult(null);
        setError(data.error || "Scan failed.");
        return;
      }
      setResult(data);
    } catch {
      setResult(null);
      setError("Could not reach the scan service.");
    } finally {
      setLoading(false);
    }
  }

  function onSubmit(event: FormEvent) {
    event.preventDefault();
    const target = url.trim();
    if (!target) {
      setError("Enter a URL to scan.");
      return;
    }
    void scan(target);
  }

  function runExample(example: (typeof EXAMPLES)[number]) {
    setUrl(example.url);
    setError(null);
    setCopied(false);
    if (example.mode === "preview") {
      setPreviewOnly(true);
      setResult(previewUrlOnly(example.url));
      return;
    }
    void scan(example.url);
  }

  async function copyReport() {
    if (!result) return;
    await navigator.clipboard.writeText(result.markdownReport);
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  }

  return (
    <main className="mx-auto flex min-h-screen w-full max-w-5xl flex-col gap-8 px-4 py-10 sm:px-6">
      <header className="flex flex-col gap-3">
        <div className="inline-flex w-fit items-center gap-2 rounded-full border border-cyan-400/20 bg-cyan-400/10 px-3 py-1 text-xs font-medium uppercase tracking-[0.18em] text-cyan-200">
          <Shield className="h-3.5 w-3.5" />
          Static heuristic scanner
        </div>
        <h1 className="text-3xl font-semibold tracking-tight text-white sm:text-4xl">Web3 Phish Triage</h1>
        <p className="max-w-2xl text-sm leading-6 text-zinc-400 sm:text-base">
          Paste an unfamiliar dApp URL and get a SAFE / WARN / HIGH RISK report covering hosting patterns,
          headers, redirects, and wallet-drainer markers. JavaScript on the target page is never executed.
        </p>
      </header>

      <section className="rounded-2xl border border-white/10 bg-ink-900/80 p-4 shadow-2xl shadow-black/30 sm:p-6">
        <form onSubmit={onSubmit} className="flex flex-col gap-3 sm:flex-row">
          <label className="sr-only" htmlFor="scan-url">
            dApp URL
          </label>
          <input
            id="scan-url"
            type="url"
            inputMode="url"
            autoComplete="off"
            spellCheck={false}
            placeholder="https://unfamiliar-dapp.example/connect"
            value={url}
            onChange={(event) => setUrl(event.target.value)}
            className="h-12 flex-1 rounded-xl border border-white/10 bg-ink-950 px-4 text-sm text-white outline-none ring-cyan-400/40 placeholder:text-zinc-600 focus:ring-2"
          />
          <button
            type="submit"
            disabled={loading}
            className="inline-flex h-12 items-center justify-center gap-2 rounded-xl bg-cyan-400 px-5 text-sm font-semibold text-ink-950 transition hover:bg-cyan-300 disabled:cursor-not-allowed disabled:opacity-60"
          >
            {loading ? <Loader2 className="h-4 w-4 animate-spin" /> : <ShieldAlert className="h-4 w-4" />}
            {loading ? "Scanning…" : "Scan URL"}
          </button>
        </form>

        <div className="mt-4 flex flex-wrap gap-2">
          {EXAMPLES.map((example) => (
            <button
              key={example.url}
              type="button"
              onClick={() => runExample(example)}
              className="rounded-full border border-white/10 bg-white/5 px-3 py-1.5 text-xs text-zinc-300 transition hover:border-cyan-400/40 hover:text-white"
            >
              {example.label}
            </button>
          ))}
        </div>
      </section>

      {error ? (
        <div className="rounded-xl border border-rose-400/30 bg-rose-500/10 px-4 py-3 text-sm text-rose-200">
          {error}
        </div>
      ) : null}

      {result && verdict ? (
        <section className="flex flex-col gap-5">
          {previewOnly ? (
            <p className="rounded-xl border border-amber-400/20 bg-amber-500/10 px-4 py-3 text-sm text-amber-100">
              URL-pattern preview only. This example is not fetched, so no live host is contacted.
            </p>
          ) : null}

          <div className="flex flex-col gap-4 rounded-2xl border border-white/10 bg-ink-900/80 p-5 sm:flex-row sm:items-center sm:justify-between">
            <div className="flex items-start gap-3">
              {verdict === "SAFE" ? (
                <ShieldCheck className="mt-0.5 h-8 w-8 text-emerald-300" />
              ) : verdict === "WARN" ? (
                <AlertTriangle className="mt-0.5 h-8 w-8 text-amber-300" />
              ) : (
                <ShieldAlert className="mt-0.5 h-8 w-8 text-rose-300" />
              )}
              <div>
                <div className={`inline-flex rounded-full border px-3 py-1 text-xs font-semibold tracking-wide ${verdictClasses(verdict)}`}>
                  {verdictLabel(verdict)}
                </div>
                <p className="mt-2 text-sm text-zinc-400">
                  Risk score <span className="font-semibold text-white">{result.score}</span>
                  {result.status ? ` · HTTP ${result.status}` : " · URL preview"}
                </p>
                <p className="mt-1 break-all font-mono text-xs text-zinc-500">{result.finalUrl}</p>
              </div>
            </div>
            <button
              type="button"
              onClick={() => void copyReport()}
              className="inline-flex h-11 items-center justify-center gap-2 rounded-xl border border-white/10 bg-white/5 px-4 text-sm font-medium text-white transition hover:border-cyan-400/40"
            >
              {copied ? <CheckCircle2 className="h-4 w-4 text-emerald-300" /> : <ClipboardCopy className="h-4 w-4" />}
              {copied ? "Copied" : "Copy Markdown Report"}
            </button>
          </div>

          <div className="rounded-2xl border border-white/10 bg-ink-900/80 p-5">
            <h2 className="text-sm font-semibold uppercase tracking-[0.16em] text-zinc-400">Redirect chain</h2>
            <ol className="mt-3 space-y-2">
              {result.redirectChain.map((hop, index) => (
                <li key={`${hop}-${index}`} className="flex gap-3 text-sm">
                  <span className="mt-0.5 inline-flex h-5 w-5 shrink-0 items-center justify-center rounded-full bg-white/10 text-[11px] text-zinc-300">
                    {index + 1}
                  </span>
                  <span className="break-all font-mono text-xs text-zinc-300">{hop}</span>
                </li>
              ))}
            </ol>
          </div>

          <div className="grid gap-3">
            <h2 className="text-sm font-semibold uppercase tracking-[0.16em] text-zinc-400">Findings</h2>
            {result.findings.map((finding: Finding) => (
              <article
                key={finding.id}
                className={`rounded-xl border bg-ink-900/70 p-4 ${findingAccent(finding.severity)}`}
              >
                <div className="flex flex-wrap items-center gap-2">
                  <span className={`rounded-full border px-2 py-0.5 text-[11px] font-semibold ${verdictClasses(finding.severity)}`}>
                    {verdictLabel(finding.severity)}
                  </span>
                  <h3 className="text-sm font-medium text-white">{finding.title}</h3>
                </div>
                <p className="mt-2 text-sm leading-6 text-zinc-400">{finding.detail}</p>
              </article>
            ))}
          </div>
        </section>
      ) : null}

      <footer className="mt-auto rounded-xl border border-white/10 bg-white/5 px-4 py-3 text-xs leading-5 text-zinc-500">
        Disclaimer: these static heuristic checks do not guarantee a site is safe. A clean report can still
        miss a live phishing kit, and a warning can fire on a legitimate page. Verify the registrable domain
        before connecting a wallet or signing a transaction.
      </footer>
    </main>
  );
}
