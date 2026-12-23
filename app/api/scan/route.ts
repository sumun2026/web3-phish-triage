import { NextResponse } from "next/server";
import { buildScanResult } from "@/lib/checks";
import {
  fetchWithSsrfGuard,
  InvalidUrlError,
  looksLikeHtml,
  SsrfError,
} from "@/lib/ssrf";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function jsonError(message: string, status: number) {
  return NextResponse.json({ error: message }, { status });
}

export async function POST(request: Request) {
  let payload: unknown;
  try {
    payload = await request.json();
  } catch {
    return jsonError("Request body must be JSON with a url field.", 400);
  }

  if (!payload || typeof payload !== "object" || !("url" in payload) || typeof payload.url !== "string") {
    return jsonError("Request body must include a string url.", 400);
  }

  const url = payload.url.trim();
  if (!url) {
    return jsonError("URL is required.", 400);
  }

  try {
    const fetched = await fetchWithSsrfGuard(url);

    if (!looksLikeHtml(fetched.contentType, fetched.body)) {
      return jsonError(
        `Target returned a non-HTML response (${fetched.contentType || "unknown content type"}).`,
        415,
      );
    }

    const result = buildScanResult({
      inputUrl: url,
      finalUrl: fetched.finalUrl,
      status: fetched.status,
      redirectChain: fetched.redirectChain,
      headers: fetched.headers,
      html: fetched.body,
    });

    return NextResponse.json(result);
  } catch (error) {
    if (error instanceof InvalidUrlError) {
      return jsonError(error.message, 400);
    }
    if (error instanceof SsrfError) {
      return jsonError(error.message, 400);
    }
    if (error instanceof Error && (error.name === "AbortError" || error.message.includes("aborted"))) {
      return jsonError("The scan timed out after 6 seconds.", 504);
    }
    if (error instanceof Error && error.message === "Hostname could not be resolved.") {
      return jsonError(error.message, 400);
    }
    if (error instanceof Error && error.message === "Failed to fetch the target URL.") {
      return jsonError(error.message, 502);
    }
    if (error instanceof Error && error.message === "Too many redirects.") {
      return jsonError(error.message, 400);
    }
    return jsonError("Scan failed.", 500);
  }
}

export async function GET() {
  return jsonError("Use POST with { url: string }.", 405);
}
