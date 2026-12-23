// Localhost Telegram Bot API token-isolation proxy (runs as dedicated User=architect, UID 999).
// ONLY User=architect can read /etc/architect-secrets/private/telegram-bot.token (0600).
// sapfir-architect (User=claude) sends requests to http://127.0.0.1:47301/bot<PLACEHOLDER>/<method>;
// this proxy substitutes the real @BotFather token upstream and scrubs the token from all responses.
import { existsSync, readFileSync } from "node:fs";

const TOKEN_FILE = process.env.TG_PROXY_TOKEN_FILE ?? "/etc/architect-secrets/private/telegram-bot.token";
const PORT = Number(process.env.TG_PROXY_PORT ?? "47301");
const UPSTREAM = (process.env.TG_PROXY_UPSTREAM ?? "https://api.telegram.org").replace(/\/+$/, "");

if (!existsSync(TOKEN_FILE)) {
  console.error(`tg-proxy: missing token file ${TOKEN_FILE}`);
  process.exit(78);
}
const REAL_TOKEN = readFileSync(TOKEN_FILE, "utf8").trim();
if (!/^\d{5,}:[\w-]{30,}$/.test(REAL_TOKEN)) {
  console.error("tg-proxy: invalid token format");
  process.exit(78);
}

function scrubToken(text: string): string {
  return text.replaceAll(REAL_TOKEN, "<REDACTED_BOT_TOKEN>");
}

const BLOCKED_METHODS = new Set(["setwebhook", "deletewebhook", "logout", "close"]);

function forbidden(description: string): Response {
  return new Response(JSON.stringify({ ok: false, description }), {
    status: 403,
    headers: { "content-type": "application/json" },
  });
}

Bun.serve({
  hostname: "127.0.0.1",
  port: PORT,
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    // Strict single-segment ASCII method matching blocks percent-encoding (%73etWebhook) and path traversal (../)
    let targetPath: string | null = null;
    const mBot = url.pathname.match(/^\/bot[A-Za-z0-9:_-]+\/([A-Za-z][A-Za-z0-9]{1,63})$/);
    const mFile = url.pathname.match(/^\/file\/bot[A-Za-z0-9:_-]+(\/.+)$/);
    if (mBot) {
      const method = mBot[1];
      if (BLOCKED_METHODS.has(method.toLowerCase())) {
        return forbidden("method blocked by frontier tg-proxy");
      }
      targetPath = `/bot${REAL_TOKEN}/${method}${url.search}`;
    } else if (mFile) {
      if (req.method !== "GET" && req.method !== "HEAD") {
        return forbidden("file endpoint allows GET/HEAD only");
      }
      let decoded = "";
      try {
        decoded = decodeURIComponent(mFile[1]);
      } catch {
        return forbidden("invalid file path encoding");
      }
      if (
        decoded.includes("..") ||
        decoded.includes("\\") ||
        decoded.includes("\0") ||
        decoded.includes("\r") ||
        decoded.includes("\n")
      ) {
        return forbidden("invalid file path");
      }
      targetPath = `/file/bot${REAL_TOKEN}${mFile[1]}${url.search}`;
    } else {
      return forbidden("forbidden path");
    }

    const headers = new Headers(req.headers);
    headers.delete("host");
    try {
      const upstreamRes = await fetch(`${UPSTREAM}${targetPath}`, {
        method: req.method,
        headers,
        body: req.method === "GET" || req.method === "HEAD" ? undefined : req.body,
        signal: AbortSignal.timeout(90_000),
      });
      const outHeaders = new Headers(upstreamRes.headers);
      outHeaders.delete("content-encoding");
      outHeaders.delete("content-length");
      const ct = upstreamRes.headers.get("content-type") ?? "";
      if (ct.includes("json") || ct.startsWith("text/") || upstreamRes.status >= 400) {
        const body = scrubToken(await upstreamRes.text());
        return new Response(body, { status: upstreamRes.status, headers: outHeaders });
      }
      return new Response(upstreamRes.body, { status: upstreamRes.status, headers: outHeaders });
    } catch (e) {
      return new Response(JSON.stringify({ ok: false, description: scrubToken(String(e)) }), {
        status: 502,
        headers: { "content-type": "application/json" },
      });
    }
  },
});

console.log(`sapfir-tg-proxy listening on 127.0.0.1:${PORT} (token isolated under UID architect)`);
