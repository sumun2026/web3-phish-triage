# Web3 Phish Triage

Zero-database Next.js app that triages unfamiliar Web3 dApp URLs with static heuristics. Paste a URL and get a **SAFE / WARN / HIGH RISK** report plus a Markdown alert you can copy to Discord or X.

No API keys, databases, or paid services. The scanner never executes JavaScript from the target page.

## Features

- SSRF-safe fetches for Vercel serverless: http/https only, private and metadata addresses blocked, every redirect hop revalidated
- Heuristics for free hosting (`vercel.app`, `sites.google.com`, `netlify.app`, `pages.dev`, `github.io`) plus crypto lure keywords
- Lookalike and punycode domain checks
- HTTP header checks (HSTS, CSP, X-Frame-Options)
- Redirect checks (cross-domain hops, excessive redirects, HTTPS downgrade)
- HTML / inline JS markers: `eval(`, `atob(`, `Function(`, hex escapes, `eth_sign`, `setApprovalForAll`, `Permit2`, `increaseAllowance`, `wallet_switchEthereumChain`, hardcoded `0x` addresses
- One-click Markdown report for Discord / X warnings

## Local development

```bash
npm install
npm run dev
```

Open [http://localhost:3000](http://localhost:3000).

```bash
npm test
npm run build
```

## Deploy to Vercel

1. Push this repository to GitHub (or import the project folder in the Vercel dashboard).
2. Import the repo in Vercel. Framework preset: **Next.js**. Leave environment variables empty.
3. Click **Deploy**. The `/api/scan` route runs as a Node.js serverless function with no extra configuration.

## Disclaimer

Static heuristic checks do not guarantee a site is safe. Always verify the registrable domain before connecting a wallet or signing a transaction.

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for the full text.
