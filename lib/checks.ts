import type { Finding, ScanResult, Severity } from "./types";

export const FREE_HOST_SUFFIXES = [
  "vercel.app",
  "sites.google.com",
  "netlify.app",
  "pages.dev",
  "github.io",
] as const;

export const CRYPTO_BRAND_KEYWORDS = [
  "metamask",
  "phantom",
  "airdrop",
  "claim",
  "uniswap",
  "opensea",
  "wallet",
  "connect",
  "bridge",
  "reward",
] as const;

export const OFFICIAL_BRAND_HOSTS = [
  "metamask.io",
  "phantom.app",
  "uniswap.org",
  "app.uniswap.org",
  "opensea.io",
  "walletconnect.com",
  "walletconnect.org",
  "ethereum.org",
  "bitcoin.org",
] as const;

const LOOKALIKE_BRANDS = ["metamask", "phantom", "uniswap", "opensea", "walletconnect", "coinbase", "binance"];

const DRAINER_PATTERNS: Array<{ id: string; needle: string; title: string; points: number }> = [
  { id: "js-eth-sign", needle: "eth_sign", title: "eth_sign wallet request", points: 22 },
  { id: "js-set-approval-for-all", needle: "setApprovalForAll", title: "setApprovalForAll approval pattern", points: 28 },
  { id: "js-permit2", needle: "Permit2", title: "Permit2 signature pattern", points: 24 },
  { id: "js-increase-allowance", needle: "increaseAllowance", title: "increaseAllowance pattern", points: 22 },
  {
    id: "js-switch-chain",
    needle: "wallet_switchEthereumChain",
    title: "wallet_switchEthereumChain request",
    points: 12,
  },
];

export const SCORE_SAFE_MAX = 19;
export const SCORE_WARN_MAX = 49;

export interface HeaderMap {
  get(name: string): string | null;
}

export interface CheckInput {
  inputUrl: string;
  finalUrl: string;
  status: number;
  redirectChain: string[];
  headers: HeaderMap;
  html: string;
}

export function scoreToSeverity(score: number): Severity {
  if (score <= SCORE_SAFE_MAX) return "SAFE";
  if (score <= SCORE_WARN_MAX) return "WARN";
  return "HIGH_RISK";
}

function hostnameOf(url: string): string {
  try {
    return new URL(url).hostname.replace(/\.$/, "").toLowerCase();
  } catch {
    return "";
  }
}

function registrableHint(hostname: string): string {
  const host = hostname.replace(/^www\./, "");
  return host;
}

function isOfficialHost(hostname: string): boolean {
  const host = registrableHint(hostname);
  return OFFICIAL_BRAND_HOSTS.some((official) => host === official || host.endsWith(`.${official}`));
}

function isFreeHost(hostname: string): string | null {
  const host = hostname.toLowerCase();
  for (const suffix of FREE_HOST_SUFFIXES) {
    if (host === suffix || host.endsWith(`.${suffix}`)) return suffix;
  }
  return null;
}

function levenshtein(a: string, b: string): number {
  const rows = a.length + 1;
  const cols = b.length + 1;
  const matrix: number[][] = Array.from({ length: rows }, () => Array(cols).fill(0));
  for (let i = 0; i < rows; i += 1) matrix[i][0] = i;
  for (let j = 0; j < cols; j += 1) matrix[0][j] = j;
  for (let i = 1; i < rows; i += 1) {
    for (let j = 1; j < cols; j += 1) {
      const cost = a[i - 1] === b[j - 1] ? 0 : 1;
      matrix[i][j] = Math.min(matrix[i - 1][j] + 1, matrix[i][j - 1] + 1, matrix[i - 1][j - 1] + cost);
    }
  }
  return matrix[a.length][b.length];
}

function foldLookalikes(value: string): string {
  return value
    .normalize("NFKD")
    .replace(/[\u0300-\u036f]/g, "")
    .replace(/0/g, "o")
    .replace(/1/g, "l")
    .replace(/3/g, "e")
    .replace(/4/g, "a")
    .replace(/5/g, "s")
    .replace(/\$/g, "s")
    .replace(/[^a-z]/g, "");
}

export function detectLookalike(hostname: string): string | null {
  const host = hostname.toLowerCase();
  if (host.includes("xn--")) return "punycode";
  if (isOfficialHost(host)) return null;

  const labels = host.split(".").filter(Boolean);
  for (const label of labels) {
    const folded = foldLookalikes(label);
    for (const brand of LOOKALIKE_BRANDS) {
      if (folded === brand && label !== brand) return brand;
      if (folded.includes(brand) && label !== brand && !label.includes(brand)) return brand;
      const distance = levenshtein(folded, brand);
      if (folded.length >= 5 && distance > 0 && distance <= 2 && Math.abs(folded.length - brand.length) <= 2) {
        return brand;
      }
    }
  }
  return null;
}

function matchedKeywords(haystack: string): string[] {
  const lower = haystack.toLowerCase();
  return CRYPTO_BRAND_KEYWORDS.filter((keyword) => lower.includes(keyword));
}

function countHexEscapes(html: string): number {
  const matches = html.match(/\\x[0-9a-fA-F]{2}/g);
  return matches ? matches.length : 0;
}

function extractHardcodedAddresses(html: string): string[] {
  const matches = html.match(/0x[a-fA-F0-9]{40}/g) ?? [];
  return [...new Set(matches.map((item) => item.toLowerCase()))];
}

function headerValue(headers: HeaderMap, name: string): string {
  return headers.get(name) ?? headers.get(name.toLowerCase()) ?? "";
}

export function analyzeUrlHeuristics(url: string): { findings: Finding[]; score: number } {
  const findings: Finding[] = [];
  let score = 0;
  const hostname = hostnameOf(url);
  const freeHost = hostname ? isFreeHost(hostname) : null;
  const keywords = matchedKeywords(`${url} ${hostname}`);
  const official = hostname ? isOfficialHost(hostname) : false;

  if (freeHost && keywords.length > 0 && !official) {
    score += 55;
    findings.push({
      id: "host-free-brand",
      title: "Free hosting combined with crypto keywords",
      severity: "HIGH_RISK",
      detail: `${hostname} is on ${freeHost} and contains crypto lure terms: ${keywords.join(", ")}.`,
    });
  } else if (freeHost && !official) {
    score += 12;
    findings.push({
      id: "host-free",
      title: "Free or static hosting domain",
      severity: "WARN",
      detail: `${hostname} is hosted on ${freeHost}, a common platform for disposable phishing pages.`,
    });
  } else if (keywords.length > 0 && !official) {
    score += 8;
    findings.push({
      id: "url-brand-keywords",
      title: "Crypto brand or claim keywords in the URL",
      severity: "WARN",
      detail: `The URL contains: ${keywords.join(", ")}. Confirm the registrable domain before connecting a wallet.`,
    });
  }

  const lookalike = hostname ? detectLookalike(hostname) : null;
  if (lookalike === "punycode") {
    score += 25;
    findings.push({
      id: "host-punycode",
      title: "Punycode hostname",
      severity: "HIGH_RISK",
      detail: `${hostname} uses punycode (xn--), which is frequently used for homograph phishing.`,
    });
  } else if (lookalike) {
    score += 40;
    findings.push({
      id: "host-lookalike",
      title: "Lookalike brand domain",
      severity: "HIGH_RISK",
      detail: `${hostname} resembles the ${lookalike} brand after folding digits, punctuation, or confusable characters.`,
    });
  }

  return { findings, score };
}

export function analyzeRedirects(inputUrl: string, finalUrl: string, redirectChain: string[]): { findings: Finding[]; score: number } {
  const findings: Finding[] = [];
  let score = 0;
  const hops = Math.max(0, redirectChain.length - 1);
  const startHost = hostnameOf(inputUrl);
  const endHost = hostnameOf(finalUrl);

  if (hops >= 4) {
    score += 18;
    findings.push({
      id: "redirect-hops",
      title: "Excessive redirect hops",
      severity: "WARN",
      detail: `The request followed ${hops} redirects before landing on the final page.`,
    });
  }

  if (startHost && endHost && startHost !== endHost) {
    score += 12;
    findings.push({
      id: "redirect-cross-domain",
      title: "Cross-domain redirect",
      severity: "WARN",
      detail: `The URL redirected from ${startHost} to ${endHost}.`,
    });
  }

  try {
    const start = new URL(inputUrl);
    const end = new URL(finalUrl);
    if (start.protocol === "https:" && end.protocol === "http:") {
      score += 40;
      findings.push({
        id: "redirect-https-downgrade",
        title: "HTTPS downgrade",
        severity: "HIGH_RISK",
        detail: "The chain redirected from HTTPS to HTTP, which can expose wallet sessions to interception.",
      });
    }
  } catch {
    // URL parsing is handled upstream.
  }

  for (let i = 1; i < redirectChain.length; i += 1) {
    try {
      const prev = new URL(redirectChain[i - 1]);
      const next = new URL(redirectChain[i]);
      if (prev.protocol === "https:" && next.protocol === "http:") {
        if (!findings.some((finding) => finding.id === "redirect-https-downgrade")) {
          score += 40;
          findings.push({
            id: "redirect-https-downgrade",
            title: "HTTPS downgrade",
            severity: "HIGH_RISK",
            detail: "A hop in the redirect chain moved from HTTPS to HTTP.",
          });
        }
        break;
      }
    } catch {
      // Ignore malformed hops; SSRF validation already ran.
    }
  }

  return { findings, score };
}

export function analyzeHeaders(headers: HeaderMap, finalUrl: string): { findings: Finding[]; score: number } {
  const findings: Finding[] = [];
  let score = 0;
  const https = finalUrl.startsWith("https:");
  const hsts = headerValue(headers, "strict-transport-security");
  const csp = headerValue(headers, "content-security-policy");
  const xfo = headerValue(headers, "x-frame-options");
  const cspFrameAncestors = /frame-ancestors/i.test(csp);

  if (https && !hsts) {
    score += 6;
    findings.push({
      id: "header-hsts",
      title: "Missing HSTS header",
      severity: "WARN",
      detail: "Strict-Transport-Security is absent, so browsers may still attempt HTTP on later visits.",
    });
  }

  if (!csp) {
    score += 8;
    findings.push({
      id: "header-csp",
      title: "Missing Content-Security-Policy",
      severity: "WARN",
      detail: "No CSP header was returned, which makes injected wallet scripts harder to contain.",
    });
  } else if (/unsafe-eval/i.test(csp) || (/unsafe-inline/i.test(csp) && !/nonce-|sha256-|sha384-|sha512-/i.test(csp))) {
    score += 4;
    findings.push({
      id: "header-csp-weak",
      title: "Weak Content-Security-Policy",
      severity: "WARN",
      detail: "CSP allows unsafe-inline or unsafe-eval without a nonce or hash.",
    });
  }

  if (!xfo && !cspFrameAncestors) {
    score += 5;
    findings.push({
      id: "header-xfo",
      title: "Missing clickjacking protection",
      severity: "WARN",
      detail: "Neither X-Frame-Options nor CSP frame-ancestors is set.",
    });
  }

  return { findings, score };
}

export function analyzeHtml(html: string): { findings: Finding[]; score: number } {
  const findings: Finding[] = [];
  let score = 0;
  const source = html;

  if (/\beval\s*\(/.test(source)) {
    score += 18;
    findings.push({
      id: "js-eval",
      title: "eval() usage",
      severity: "HIGH_RISK",
      detail: "The HTML or inline script contains eval(, a common obfuscation and payload marker.",
    });
  }

  if (/\batob\s*\(/.test(source)) {
    score += 10;
    findings.push({
      id: "js-atob",
      title: "atob() decoding",
      severity: "WARN",
      detail: "The page calls atob(, which is often used to hide wallet-drainer payloads.",
    });
  }

  if (/\bFunction\s*\(/.test(source) || /\bnew\s+Function\s*\(/.test(source)) {
    score += 14;
    findings.push({
      id: "js-function",
      title: "Function() constructor",
      severity: "HIGH_RISK",
      detail: "The page builds functions dynamically with Function(, a frequent obfuscation pattern.",
    });
  }

  const hexCount = countHexEscapes(source);
  if (hexCount >= 8) {
    score += 16;
    findings.push({
      id: "js-hex-escapes",
      title: "Heavy hex escape obfuscation",
      severity: "HIGH_RISK",
      detail: `Found ${hexCount} \\xNN hex escapes in the document source.`,
    });
  }

  const lowerSource = source.toLowerCase();
  for (const pattern of DRAINER_PATTERNS) {
    if (lowerSource.includes(pattern.needle.toLowerCase())) {
      score += pattern.points;
      findings.push({
        id: pattern.id,
        title: pattern.title,
        severity: pattern.points >= 20 ? "HIGH_RISK" : "WARN",
        detail: `The page source contains ${pattern.needle}, a wallet interaction often abused by drainers.`,
      });
    }
  }

  const addresses = extractHardcodedAddresses(source);
  if (addresses.length > 0) {
    const points = addresses.length >= 3 ? 16 : 8;
    score += points;
    findings.push({
      id: "js-hardcoded-addresses",
      title: "Hardcoded Ethereum addresses",
      severity: addresses.length >= 3 ? "HIGH_RISK" : "WARN",
      detail: `Found ${addresses.length} hardcoded 0x address${addresses.length === 1 ? "" : "es"}: ${addresses.slice(0, 5).join(", ")}${addresses.length > 5 ? "…" : ""}.`,
    });
  }

  return { findings, score };
}

function mergeScoredFindings(
  primary: { findings: Finding[]; score: number },
  extra: { findings: Finding[]; score: number },
): { findings: Finding[]; score: number } {
  const findings = [...primary.findings];
  let score = primary.score;
  const seen = new Set(findings.map((finding) => finding.id));
  let added = false;
  for (const finding of extra.findings) {
    if (!seen.has(finding.id)) {
      findings.push(finding);
      seen.add(finding.id);
      added = true;
    }
  }
  if (added) score += extra.score;
  return { findings, score };
}

export function runChecks(input: CheckInput): { findings: Finding[]; score: number; severity: Severity } {
  const finalUrlChecks = analyzeUrlHeuristics(input.finalUrl || input.inputUrl);
  const inputUrlChecks =
    input.inputUrl !== input.finalUrl ? analyzeUrlHeuristics(input.inputUrl) : { findings: [], score: 0 };
  const url = mergeScoredFindings(finalUrlChecks, inputUrlChecks);

  const redirects = analyzeRedirects(input.inputUrl, input.finalUrl, input.redirectChain);
  const headers = analyzeHeaders(input.headers, input.finalUrl);
  const html = analyzeHtml(input.html);

  const findings = [...url.findings, ...redirects.findings, ...headers.findings, ...html.findings];
  const score = url.score + redirects.score + headers.score + html.score;

  if (findings.length === 0) {
    findings.push({
      id: "no-static-indicators",
      title: "No high-risk static indicators",
      severity: "SAFE",
      detail: "URL, headers, redirects, and HTML heuristics did not raise a warning. This is not a guarantee of safety.",
    });
  }

  return { findings, score, severity: scoreToSeverity(score) };
}

export function buildMarkdownReport(result: Omit<ScanResult, "markdownReport">): string {
  const verdict = result.findings.length
    ? scoreToSeverity(result.score)
    : "SAFE";
  const label = verdict === "HIGH_RISK" ? "HIGH RISK" : verdict;
  const lines = [
    `# Web3 Phish Triage — ${label}`,
    "",
    `**Score:** ${result.score}`,
    `**Input URL:** ${result.inputUrl}`,
    `**Final URL:** ${result.finalUrl}`,
    `**HTTP status:** ${result.status}`,
    `**Checked at:** ${result.checkedAt}`,
    "",
    "## Redirect chain",
    ...result.redirectChain.map((hop, index) => `${index + 1}. ${hop}`),
    "",
    "## Findings",
    ...result.findings.map((finding) => {
      const findingLabel = finding.severity === "HIGH_RISK" ? "HIGH RISK" : finding.severity;
      return `- **[${findingLabel}] ${finding.title}** — ${finding.detail}`;
    }),
    "",
    "_Static heuristic checks do not guarantee a site is safe. Always verify the registrable domain before connecting a wallet._",
  ];
  return lines.join("\n");
}

export function buildScanResult(input: CheckInput): ScanResult {
  const { findings, score } = runChecks(input);
  const checkedAt = new Date().toISOString();
  const base = {
    inputUrl: input.inputUrl,
    finalUrl: input.finalUrl,
    status: input.status,
    score,
    redirectChain: input.redirectChain,
    findings,
    checkedAt,
  };
  return {
    ...base,
    markdownReport: buildMarkdownReport(base),
  };
}

export function previewUrlOnly(url: string): ScanResult {
  const parsed = url.trim();
  const { findings, score } = analyzeUrlHeuristics(parsed);
  const checkedAt = new Date().toISOString();
  const resultFindings =
    findings.length > 0
      ? findings
      : [
          {
            id: "url-preview-clean",
            title: "No URL-pattern indicators",
            severity: "SAFE" as const,
            detail: "This preview inspects the URL string only. It does not fetch the host.",
          },
        ];
  const base = {
    inputUrl: parsed,
    finalUrl: parsed,
    status: 0,
    score,
    redirectChain: [parsed],
    findings: resultFindings,
    checkedAt,
  };
  return {
    ...base,
    markdownReport: buildMarkdownReport(base),
  };
}
