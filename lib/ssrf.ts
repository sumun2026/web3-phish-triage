import { lookup } from "node:dns/promises";
import { isIP } from "node:net";

export const MAX_REDIRECTS = 5;
export const FETCH_TIMEOUT_MS = 6_000;
export const MAX_BODY_BYTES = 500 * 1024;

const BLOCKED_HOSTNAMES = new Set([
  "localhost",
  "localhost.localdomain",
  "ip6-localhost",
  "ip6-loopback",
  "metadata",
  "metadata.google.internal",
  "metadata.goog",
  "metadata.azure.com",
  "kubernetes",
  "kubernetes.default",
  "kubernetes.default.svc",
  "kubernetes.default.svc.cluster.local",
]);

const BLOCKED_HOST_SUFFIXES = [
  ".localhost",
  ".local",
  ".internal",
  ".intranet",
  ".lan",
  ".home",
  ".corp",
  ".localdomain",
];

export class SsrfError extends Error {
  readonly code = "SSRF_BLOCKED";

  constructor(message: string) {
    super(message);
    this.name = "SsrfError";
  }
}

export class InvalidUrlError extends Error {
  readonly code = "INVALID_URL";

  constructor(message: string) {
    super(message);
    this.name = "InvalidUrlError";
  }
}

function stripBrackets(hostname: string): string {
  if (hostname.startsWith("[") && hostname.endsWith("]")) {
    return hostname.slice(1, -1);
  }
  return hostname;
}

function normalizeHostname(hostname: string): string {
  return stripBrackets(hostname).replace(/\.+$/, "").toLowerCase();
}

function parseIpv4Part(part: string): number | null {
  if (!part) return null;
  if (/^0x[0-9a-f]+$/i.test(part)) {
    const value = Number.parseInt(part, 16);
    return Number.isFinite(value) ? value : null;
  }
  if (/^0[0-7]+$/.test(part)) {
    const value = Number.parseInt(part, 8);
    return Number.isFinite(value) ? value : null;
  }
  if (/^[0-9]+$/.test(part)) {
    const value = Number.parseInt(part, 10);
    return Number.isFinite(value) ? value : null;
  }
  return null;
}

function octetsFromUint32(value: number): [number, number, number, number] | null {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) return null;
  return [(value >>> 24) & 255, (value >>> 16) & 255, (value >>> 8) & 255, value & 255];
}

/**
 * Parse IPv4 using inet_aton-style encodings:
 * dotted decimal/octal/hex, mixed forms, and 32-bit integer hosts.
 */
export function parseLooseIpv4(hostname: string): [number, number, number, number] | null {
  const host = normalizeHostname(hostname);
  if (!host || host.includes(":")) return null;

  if (!host.includes(".")) {
    let value: number | null = null;
    if (/^0x[0-9a-f]+$/i.test(host)) {
      value = Number.parseInt(host, 16);
    } else if (/^0[0-7]+$/.test(host)) {
      value = Number.parseInt(host, 8);
    } else if (/^[0-9]+$/.test(host)) {
      value = Number.parseInt(host, 10);
    }
    return value === null ? null : octetsFromUint32(value);
  }

  const parts = host.split(".");
  if (parts.length < 2 || parts.length > 4) return null;

  const nums = parts.map(parseIpv4Part);
  if (nums.some((n) => n === null)) return null;
  const values = nums as number[];

  if (values.some((n) => n < 0)) return null;

  if (values.length === 4) {
    if (values.some((n) => n > 255)) return null;
    return [values[0], values[1], values[2], values[3]];
  }

  if (values.length === 3) {
    if (values[0] > 255 || values[1] > 255 || values[2] > 0xffff) return null;
    return [values[0], values[1], (values[2] >>> 8) & 255, values[2] & 255];
  }

  if (values[0] > 255 || values[1] > 0xffffff) return null;
  return [values[0], (values[1] >>> 16) & 255, (values[1] >>> 8) & 255, values[1] & 255];
}

function ipv4ToString(octets: [number, number, number, number]): string {
  return octets.join(".");
}

function parseIpv6(address: string): number[] | null {
  const raw = normalizeHostname(address).split("%")[0];
  if (!raw.includes(":")) return null;

  let head = raw;
  let ipv4Tail: number[] | null = null;
  const lastColon = raw.lastIndexOf(":");
  const maybeV4 = raw.slice(lastColon + 1);
  if (maybeV4.includes(".")) {
    const parsed = parseLooseIpv4(maybeV4);
    if (!parsed) return null;
    ipv4Tail = parsed;
    head = raw.slice(0, lastColon + 1) + "0:0";
  }

  const halves = head.split("::");
  if (halves.length > 2) return null;

  const parseHalf = (half: string): number[] | null => {
    if (!half) return [];
    const groups = half.split(":");
    const out: number[] = [];
    for (const group of groups) {
      if (!/^[0-9a-f]{1,4}$/i.test(group)) return null;
      out.push(Number.parseInt(group, 16));
    }
    return out;
  };

  const left = parseHalf(halves[0] ?? "");
  const right = halves.length === 2 ? parseHalf(halves[1] ?? "") : [];
  if (!left || !right) return null;

  const missing = 8 - (left.length + right.length);
  if (halves.length === 1 && missing !== 0) return null;
  if (halves.length === 2 && missing < 0) return null;

  const groups = [...left, ...Array(halves.length === 2 ? missing : 0).fill(0), ...right];
  if (groups.length !== 8) return null;

  if (ipv4Tail) {
    groups[6] = (ipv4Tail[0] << 8) | ipv4Tail[1];
    groups[7] = (ipv4Tail[2] << 8) | ipv4Tail[3];
  }

  return groups;
}

function ipv4FromMappedIpv6(groups: number[]): [number, number, number, number] | null {
  const isMapped =
    groups[0] === 0 &&
    groups[1] === 0 &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    (groups[5] === 0xffff || groups[5] === 0);
  if (!isMapped) return null;
  if (groups[5] === 0 && groups[6] === 0 && groups[7] <= 1) return null;
  return [(groups[6] >>> 8) & 255, groups[6] & 255, (groups[7] >>> 8) & 255, groups[7] & 255];
}

export function isBlockedIpv4(octets: [number, number, number, number]): boolean {
  const [a, b] = octets;
  if (a === 0) return true; // 0.0.0.0/8
  if (a === 10) return true; // RFC1918
  if (a === 127) return true; // loopback
  if (a === 169 && b === 254) return true; // link-local + cloud metadata
  if (a === 172 && b >= 16 && b <= 31) return true; // RFC1918
  if (a === 192 && b === 168) return true; // RFC1918
  if (a === 100 && b >= 64 && b <= 127) return true; // CGNAT
  if (a >= 224) return true; // multicast, reserved, broadcast
  return false;
}

export function isBlockedIpv6(address: string): boolean {
  const groups = parseIpv6(address);
  if (!groups) return true;

  const mapped = ipv4FromMappedIpv6(groups);
  if (mapped) return isBlockedIpv4(mapped);

  const first = groups[0];
  if (groups.every((g) => g === 0)) return true; // ::
  if (groups.slice(0, 7).every((g) => g === 0) && groups[7] === 1) return true; // ::1
  if ((first & 0xfe00) === 0xfc00) return true; // unique local fc00::/7
  if ((first & 0xffc0) === 0xfe80) return true; // link-local fe80::/10
  if ((first & 0xff00) === 0xff00) return true; // multicast
  if (first === 0x2001 && groups[1] === 0x0db8) return true; // documentation
  if (first === 0x0100 && groups[1] === 0 && groups[2] === 0 && groups[3] === 0) return true; // discard
  // NAT64 well-known prefix 64:ff9b::/96 wrapping IPv4
  if (
    first === 0x0064 &&
    groups[1] === 0xff9b &&
    groups[2] === 0 &&
    groups[3] === 0 &&
    groups[4] === 0 &&
    groups[5] === 0
  ) {
    return isBlockedIpv4([
      (groups[6] >>> 8) & 255,
      groups[6] & 255,
      (groups[7] >>> 8) & 255,
      groups[7] & 255,
    ]);
  }
  return false;
}

export function isBlockedAddress(address: string): boolean {
  const host = normalizeHostname(address);
  const loose = parseLooseIpv4(host);
  if (loose) return isBlockedIpv4(loose);

  const version = isIP(host);
  if (version === 4) {
    const parts = host.split(".").map((p) => Number.parseInt(p, 10)) as [
      number,
      number,
      number,
      number,
    ];
    return isBlockedIpv4(parts);
  }
  if (version === 6 || host.includes(":")) return isBlockedIpv6(host);
  return false;
}

function hostnameLooksInternal(hostname: string): boolean {
  const host = normalizeHostname(hostname);
  if (!host) return true;
  if (BLOCKED_HOSTNAMES.has(host)) return true;
  if (BLOCKED_HOST_SUFFIXES.some((suffix) => host.endsWith(suffix))) return true;
  if (host === "0" || host === "0.0.0.0") return true;
  return false;
}

export function parseHttpUrl(input: string): URL {
  const trimmed = input.trim();
  if (!trimmed) {
    throw new InvalidUrlError("URL is required.");
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new InvalidUrlError("Enter a valid absolute http or https URL.");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new InvalidUrlError("Only http and https URLs are allowed.");
  }

  if (parsed.username || parsed.password) {
    throw new SsrfError("URLs with embedded credentials are not allowed.");
  }

  if (!parsed.hostname) {
    throw new InvalidUrlError("URL is missing a hostname.");
  }

  return parsed;
}

export function assertHostnameSafeSync(hostname: string): void {
  const host = normalizeHostname(hostname);
  if (hostnameLooksInternal(host)) {
    throw new SsrfError("Local, metadata, and internal hostnames are blocked.");
  }

  const loose = parseLooseIpv4(host);
  if (loose) {
    if (isBlockedIpv4(loose)) {
      throw new SsrfError(`Blocked address ${ipv4ToString(loose)}.`);
    }
    return;
  }

  if (isIP(host) || host.includes(":")) {
    if (isBlockedAddress(host)) {
      throw new SsrfError("Private, loopback, link-local, and metadata addresses are blocked.");
    }
  }
}

export async function resolveAndAssertPublic(hostname: string): Promise<string[]> {
  assertHostnameSafeSync(hostname);

  const host = normalizeHostname(hostname);
  const loose = parseLooseIpv4(host);
  if (loose) {
    return [ipv4ToString(loose)];
  }
  if (isIP(host)) {
    return [host];
  }

  let records: Array<{ address: string; family: number }>;
  try {
    records = await lookup(host, { all: true, verbatim: true });
  } catch {
    throw new InvalidUrlError("Hostname could not be resolved.");
  }

  if (!records.length) {
    throw new InvalidUrlError("Hostname could not be resolved.");
  }

  const addresses = records.map((record) => record.address);
  for (const address of addresses) {
    if (isBlockedAddress(address)) {
      throw new SsrfError("Hostname resolves to a private or reserved address.");
    }
  }
  return addresses;
}

export async function assertSafeUrl(input: string): Promise<URL> {
  const parsed = parseHttpUrl(input);
  await resolveAndAssertPublic(parsed.hostname);
  return parsed;
}

export function assertSafeUrlSync(input: string): URL {
  const parsed = parseHttpUrl(input);
  assertHostnameSafeSync(parsed.hostname);
  return parsed;
}

export interface SafeFetchResult {
  inputUrl: string;
  finalUrl: string;
  status: number;
  headers: Headers;
  body: string;
  contentType: string;
  redirectChain: string[];
  truncated: boolean;
}

function isRedirectStatus(status: number): boolean {
  return status === 301 || status === 302 || status === 303 || status === 307 || status === 308;
}

async function readLimitedBody(response: Response, maxBytes: number): Promise<{ body: string; truncated: boolean }> {
  if (!response.body) {
    const text = await response.text();
    const encoded = new TextEncoder().encode(text);
    if (encoded.byteLength <= maxBytes) {
      return { body: text, truncated: false };
    }
    return { body: new TextDecoder("utf-8", { fatal: false }).decode(encoded.slice(0, maxBytes)), truncated: true };
  }

  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let received = 0;
  let truncated = false;

  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value) continue;
    if (received + value.byteLength > maxBytes) {
      const remain = maxBytes - received;
      if (remain > 0) chunks.push(value.slice(0, remain));
      truncated = true;
      await reader.cancel();
      break;
    }
    chunks.push(value);
    received += value.byteLength;
  }

  const total = chunks.reduce((sum, chunk) => sum + chunk.byteLength, 0);
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    merged.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return { body: new TextDecoder("utf-8", { fatal: false }).decode(merged), truncated };
}

export async function fetchWithSsrfGuard(inputUrl: string): Promise<SafeFetchResult> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), FETCH_TIMEOUT_MS);
  const redirectChain: string[] = [];

  try {
    let current = (await assertSafeUrl(inputUrl)).href;

    for (let hop = 0; hop <= MAX_REDIRECTS; hop += 1) {
      const safeUrl = await assertSafeUrl(current);
      current = safeUrl.href;
      redirectChain.push(current);

      let response: Response;
      try {
        response = await fetch(current, {
          method: "GET",
          redirect: "manual",
          signal: controller.signal,
          headers: {
            Accept: "text/html,application/xhtml+xml;q=0.9,text/plain;q=0.5,*/*;q=0.1",
            "User-Agent": "Web3PhishTriage/1.0 (+https://vercel.com; static heuristic scanner)",
          },
        });
      } catch (error) {
        if (controller.signal.aborted) {
          throw error;
        }
        throw new Error("Failed to fetch the target URL.");
      }

      if (isRedirectStatus(response.status)) {
        const location = response.headers.get("location");
        if (!location) {
          throw new Error("Redirect response was missing a Location header.");
        }
        if (hop === MAX_REDIRECTS) {
          throw new SsrfError("Too many redirects.");
        }
        current = new URL(location, current).href;
        continue;
      }

      const contentType = response.headers.get("content-type") ?? "";
      const { body, truncated } = await readLimitedBody(response, MAX_BODY_BYTES);
      return {
        inputUrl,
        finalUrl: current,
        status: response.status,
        headers: response.headers,
        body,
        contentType,
        redirectChain,
        truncated,
      };
    }

    throw new SsrfError("Too many redirects.");
  } finally {
    clearTimeout(timer);
  }
}

export function looksLikeHtml(contentType: string, body: string): boolean {
  const type = contentType.toLowerCase();
  if (type.includes("text/html") || type.includes("application/xhtml+xml")) return true;
  if (type.includes("text/plain") || type === "") {
    const sample = body.slice(0, 512).trim().toLowerCase();
    return sample.startsWith("<!doctype html") || sample.startsWith("<html") || sample.includes("<html");
  }
  return false;
}
