import { describe, expect, it } from "vitest";
import {
  analyzeHtml,
  analyzeUrlHeuristics,
  buildMarkdownReport,
  buildScanResult,
  runChecks,
  scoreToSeverity,
} from "../lib/checks";
import {
  assertSafeUrlSync,
  isBlockedAddress,
  parseLooseIpv4,
  SsrfError,
  InvalidUrlError,
} from "../lib/ssrf";

describe("SSRF blocking", () => {
  it("allows public http and https URLs", () => {
    expect(assertSafeUrlSync("https://example.com/path").hostname).toBe("example.com");
    expect(assertSafeUrlSync("http://example.com").protocol).toBe("http:");
  });

  it("rejects non-http schemes and embedded credentials", () => {
    expect(() => assertSafeUrlSync("file:///etc/passwd")).toThrow(InvalidUrlError);
    expect(() => assertSafeUrlSync("javascript:alert(1)")).toThrow(InvalidUrlError);
    expect(() => assertSafeUrlSync("https://user:pass@example.com")).toThrow(SsrfError);
  });

  it("blocks localhost, loopback, and metadata hosts", () => {
    expect(() => assertSafeUrlSync("http://localhost")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://127.0.0.1")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://[::1]/")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://169.254.169.254/latest/meta-data")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://metadata.google.internal/")).toThrow(SsrfError);
  });

  it("blocks private IPv4 ranges and encoded loopback addresses", () => {
    expect(() => assertSafeUrlSync("http://10.0.0.8")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://192.168.1.20")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://172.16.4.4")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://2130706433")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://0x7f000001")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://0177.0.0.1")).toThrow(SsrfError);
    expect(parseLooseIpv4("2130706433")).toEqual([127, 0, 0, 1]);
    expect(isBlockedAddress("127.0.0.1")).toBe(true);
  });

  it("blocks IPv4-mapped IPv6, unique-local, and link-local addresses", () => {
    expect(isBlockedAddress("::ffff:127.0.0.1")).toBe(true);
    expect(isBlockedAddress("::ffff:169.254.169.254")).toBe(true);
    expect(isBlockedAddress("fc00::1")).toBe(true);
    expect(isBlockedAddress("fd12:3456:789a::1")).toBe(true);
    expect(isBlockedAddress("fe80::1")).toBe(true);
    expect(() => assertSafeUrlSync("http://[::ffff:127.0.0.1]/")).toThrow(SsrfError);
    expect(() => assertSafeUrlSync("http://[fd00:ec2::254]/")).toThrow(SsrfError);
  });
});

describe("hosting and brand-keyword flagging", () => {
  it("flags free hosting combined with crypto lure keywords", () => {
    const result = analyzeUrlHeuristics("https://secure-metamask-airdrop-claim.vercel.app/connect-wallet");
    expect(result.findings.some((finding) => finding.id === "host-free-brand")).toBe(true);
    expect(result.score).toBeGreaterThanOrEqual(50);
    expect(scoreToSeverity(result.score)).toBe("HIGH_RISK");
  });

  it("flags lookalike and punycode domains", () => {
    const lookalike = analyzeUrlHeuristics("https://metam4sk-login.example/wallet");
    expect(lookalike.findings.some((finding) => finding.id === "host-lookalike")).toBe(true);

    const puny = analyzeUrlHeuristics("https://xn--metamask-9za.example/claim");
    expect(puny.findings.some((finding) => finding.id === "host-punycode")).toBe(true);
  });

  it("does not treat official brand hosts as free-host phishing", () => {
    const official = analyzeUrlHeuristics("https://metamask.io/download");
    expect(official.findings.some((finding) => finding.id === "host-free-brand")).toBe(false);
  });
});

describe("JS drainer pattern detection", () => {
  it("detects obfuscation markers and wallet-drainer APIs", () => {
    const html = `
      <script>
        eval(atob("cGF5bG9hZA=="));
        const steal = new Function("return 1");
        ethereum.request({ method: "eth_sign" });
        token.setApprovalForAll(attacker, true);
        permit2.permit();
        token.increaseAllowance(spender, amount);
        wallet_switchEthereumChain;
        const sink = "0x1111111111111111111111111111111111111111";
      </script>
    `;
    const result = analyzeHtml(html);
    const ids = result.findings.map((finding) => finding.id);
    expect(ids).toEqual(
      expect.arrayContaining([
        "js-eval",
        "js-atob",
        "js-function",
        "js-eth-sign",
        "js-set-approval-for-all",
        "js-permit2",
        "js-increase-allowance",
        "js-switch-chain",
        "js-hardcoded-addresses",
      ]),
    );
    expect(result.score).toBeGreaterThan(50);
  });

  it("matches mixed-case wallet substrings once and reports their canonical spelling", () => {
    const result = analyzeHtml("myPERMIT2Helper myPERMIT2Helper eth_\u017Fign");
    expect(result.score).toBe(24);
    expect(result.findings.map((finding) => finding.id)).toEqual(["js-permit2"]);
    expect(result.findings[0].detail).toContain("contains Permit2,");
  });

  it("detects heavy hex escape obfuscation", () => {
    const html = Array.from({ length: 10 }, (_, i) => `\\x${(60 + i).toString(16)}`).join("");
    const result = analyzeHtml(`<script>var s = "${html}";</script>`);
    expect(result.findings.some((finding) => finding.id === "js-hex-escapes")).toBe(true);
  });
});

describe("risk scoring", () => {
  it("maps score bands to SAFE, WARN, and HIGH_RISK", () => {
    expect(scoreToSeverity(0)).toBe("SAFE");
    expect(scoreToSeverity(19)).toBe("SAFE");
    expect(scoreToSeverity(20)).toBe("WARN");
    expect(scoreToSeverity(49)).toBe("WARN");
    expect(scoreToSeverity(50)).toBe("HIGH_RISK");
  });

  it("scores a clean public page as SAFE when headers are present", () => {
    const headers = new Headers({
      "strict-transport-security": "max-age=63072000",
      "content-security-policy": "default-src 'self'",
      "x-frame-options": "DENY",
    });
    const result = runChecks({
      inputUrl: "https://example.com/",
      finalUrl: "https://example.com/",
      status: 200,
      redirectChain: ["https://example.com/"],
      headers,
      html: "<html><body>Example Domain</body></html>",
    });
    expect(result.severity).toBe("SAFE");
    expect(result.score).toBeLessThanOrEqual(19);
  });

  it("scores a shared lookalike only once when a redirect drops the claim keyword", () => {
    const inputUrl = "https://metam4sk.example/claim";
    const finalUrl = "https://metam4sk.example/";
    const result = buildScanResult({
      inputUrl,
      finalUrl,
      status: 200,
      redirectChain: [inputUrl, finalUrl],
      headers: new Headers({
        "strict-transport-security": "max-age=63072000",
        "content-security-policy": "default-src 'self'",
        "x-frame-options": "DENY",
      }),
      html: "<html><body>Example</body></html>",
    });
    expect(result.findings.map((finding) => finding.id)).toEqual(["host-lookalike", "url-brand-keywords"]);
    expect(result.score).toBe(48);
    expect(result.markdownReport).toContain("# Web3 Phish Triage — WARN");
  });

  it("scores a drainer page on free hosting as HIGH_RISK", () => {
    const result = runChecks({
      inputUrl: "https://claim-reward.vercel.app/",
      finalUrl: "https://claim-reward.vercel.app/",
      status: 200,
      redirectChain: ["https://claim-reward.vercel.app/"],
      headers: new Headers(),
      html: `<script>ethereum.request({method:"eth_sign"}); token.setApprovalForAll(x,true);</script>`,
    });
    expect(result.severity).toBe("HIGH_RISK");
    expect(result.score).toBeGreaterThanOrEqual(50);
  });

  it("builds a markdown report with verdict and findings", () => {
    const markdown = buildMarkdownReport({
      inputUrl: "https://example.com/",
      finalUrl: "https://example.com/",
      status: 200,
      score: 0,
      redirectChain: ["https://example.com/"],
      findings: [
        {
          id: "no-static-indicators",
          title: "No high-risk static indicators",
          severity: "SAFE",
          detail: "None",
        },
      ],
      checkedAt: "2026-12-23T00:00:00.000Z",
    });
    expect(markdown).toContain("Web3 Phish Triage");
    expect(markdown).toContain("SAFE");
    expect(markdown).toContain("https://example.com/");
  });
});
