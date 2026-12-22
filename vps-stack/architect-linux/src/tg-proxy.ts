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

Bun.serve({
  hostname: "127.0.0.1",
  port: PORT,
  idleTimeout: 120,
  async fetch(req) {
    const url = new URL(req.url);
    // Rewrite /bot<placeholder>/... or /file/bot<placeholder>/...
    let targetPath: string | null = null;
    const mBot = url.pathname.match(/^\/bot[^/]+(\/([^/?]+).*)$/);
    const mFile = url.pathname.match(/^\/file\/bot[^/]+(\/.*)$/);
    if (mBot) {
      if (BLOCKED_METHODS.has(mBot[2].toLowerCase())) {
        return new Response(JSON.stringify({ ok: false, description: "method blocked by frontier tg-proxy" }), {
          status: 403,
          headers: { "content-type": "application/json" },
        });
      }
      targetPath = `/bot${REAL_TOKEN}${mBot[1]}${url.search}`;
    } else if (mFile) {
      targetPath = `/file/bot${REAL_TOKEN}${mFile[1]}${url.search}`;
    } else {
      return new Response("forbidden path", { status: 403 });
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
      if (ct.includes("json") || ct.startsWith("text/")) {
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
