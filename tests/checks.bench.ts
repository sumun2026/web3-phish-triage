import { bench } from "vitest";
import { analyzeHtml } from "../lib/checks";

const section = "<section><h2>Liquidity Pool Analytics</h2><p>Protocol metrics and pool history.</p></section>";
const html = `<html><body>${section.repeat(5000)}<script>token.increaseAllowance(x, y)</script></body></html>`;

bench("analyze large HTML with a late wallet marker", () => {
  analyzeHtml(html);
});
