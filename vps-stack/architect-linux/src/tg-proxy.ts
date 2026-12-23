// Localhost Telegram Bot API token-isolation proxy (runs as dedicated User=architect, UID 999).
// ONLY User=architect can read /etc/architect-secrets/private/telegram-bot.token (0600).
// sapfir-architect (User=claude) sends requests to http://127.0.0.1:47301/bot<PLACEHOLDER>/<method>;
// this proxy substitutes the real @BotFather token upstream, scrubs the token from all responses,
// and pins outgoing messages strictly to the single locked owner chat_id.
import { chmodSync, existsSync, readFileSync, renameSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const TOKEN_FILE = process.env.TG_PROXY_TOKEN_FILE ?? "/etc/architect-secrets/private/telegram-bot.token";
const PORT = Number(process.env.TG_PROXY_PORT ?? "47301");
const UPSTREAM = (process.env.TG_PROXY_UPSTREAM ?? "https://api.telegram.org").replace(/\/+$/, "");
const LOCKED_OWNER_FILE =
  process.env.ARCH_LOCKED_OWNER_FILE !== undefined
    ? process.env.ARCH_LOCKED_OWNER_FILE
    : TOKEN_FILE.startsWith("/etc/architect-secrets/")
      ? "/etc/architect-secrets/owner.json"
      : "";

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
const OUTGOING_CHAT_METHOD_RE = /^(send|edit|forward|copy|delete|pin|unpin|setmessagereaction)/i;
const NUMERIC_CHAT_ID_RE = /^-?\d{1,20}$/;

function loadLockedOwnerId(): string | null {
  if (!LOCKED_OWNER_FILE || !existsSync(LOCKED_OWNER_FILE)) return null;
  try {
    const raw = JSON.parse(readFileSync(LOCKED_OWNER_FILE, "utf8")) as Record<string, unknown>;
    const val = raw.id ?? raw.chatId ?? raw.chat_id;
    const s = val !== undefined && val !== null ? String(val).trim() : "";
    return NUMERIC_CHAT_ID_RE.test(s) ? s : null;
  } catch {
    return null;
  }
}

let lockedOwnerId: string | null = loadLockedOwnerId();

function persistLockedOwnerId(chatId: string): boolean {
  if (!LOCKED_OWNER_FILE) return true;
  try {
    const dir = dirname(LOCKED_OWNER_FILE);
    const tmp = join(dir, `.owner.${process.pid}.${Date.now()}.tmp`);
    const payload = JSON.stringify({ id: Number(chatId), lockedAtUtc: new Date().toISOString() }, null, 2) + "\n";
    writeFileSync(tmp, payload, { mode: 0o640 });
    chmodSync(tmp, 0o640);
    renameSync(tmp, LOCKED_OWNER_FILE);
    lockedOwnerId = chatId;
    return true;
  } catch (e) {
    console.error(`tg-proxy: failed to lock owner chat_id in ${LOCKED_OWNER_FILE}: ${String(e)}`);
    return false;
  }
}

function extractChatId(url: URL, contentType: string, bodyBytes: Uint8Array | null): string | null {
  const fromQuery = url.searchParams.get("chat_id");
  if (fromQuery !== null) return fromQuery.trim();
  if (!bodyBytes || bodyBytes.byteLength === 0) return null;
  const ct = contentType.toLowerCase();
  if (ct.includes("application/json")) {
    try {
      const obj = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>;
      if (obj && typeof obj === "object" && obj.chat_id !== undefined && obj.chat_id !== null) {
        return String(obj.chat_id).trim();
      }
    } catch {
      return "";
    }
  } else if (ct.includes("application/x-www-form-urlencoded")) {
    const params = new URLSearchParams(new TextDecoder().decode(bodyBytes));
    const v = params.get("chat_id");
    if (v !== null) return v.trim();
  } else if (ct.includes("multipart/form-data")) {
    const head = new TextDecoder("latin1").decode(bodyBytes.subarray(0, Math.min(bodyBytes.byteLength, 65536)));
    const m = head.match(/name="chat_id"\r?\n(?:\s*[^\r\n]+\r?\n)*\r?\n([^\r\n]+)/);
    if (m) return m[1].trim();
  }
  return null;
}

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
    let botMethod = "";
    const mBot = url.pathname.match(/^\/bot[A-Za-z0-9:_-]+\/([A-Za-z][A-Za-z0-9]{1,63})$/);
    const mFile = url.pathname.match(/^\/file\/bot[A-Za-z0-9:_-]+(\/.+)$/);
    if (mBot) {
      botMethod = mBot[1];
      if (BLOCKED_METHODS.has(botMethod.toLowerCase())) {
        return forbidden("method blocked by frontier tg-proxy");
      }
      targetPath = `/bot${REAL_TOKEN}/${botMethod}${url.search}`;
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

    let forwardBody: Uint8Array | ReadableStream | undefined = undefined;
    let bodyBytes: Uint8Array | null = null;
    const isOutgoingChatCall = Boolean(botMethod && LOCKED_OWNER_FILE && OUTGOING_CHAT_METHOD_RE.test(botMethod));
    if (req.method !== "GET" && req.method !== "HEAD") {
      if (isOutgoingChatCall) {
        bodyBytes = new Uint8Array(await req.arrayBuffer());
        forwardBody = bodyBytes;
      } else {
        forwardBody = req.body ?? undefined;
      }
    }

    if (isOutgoingChatCall) {
      const chatId = extractChatId(url, req.headers.get("content-type") ?? "", bodyBytes);
      if (chatId === null || !NUMERIC_CHAT_ID_RE.test(chatId)) {
        return forbidden("missing or non-numeric chat_id blocked by frontier tg-proxy");
      }
      // Reload in case owner.json was created externally before first call
      if (lockedOwnerId === null) {
        lockedOwnerId = loadLockedOwnerId();
      }
      if (lockedOwnerId === null) {
        if (!persistLockedOwnerId(chatId)) {
          return forbidden("unable to lock owner chat_id");
        }
      } else if (chatId !== lockedOwnerId) {
        return forbidden("chat_id mismatch blocked by frontier tg-proxy owner lock");
      }
    }

    const headers = new Headers(req.headers);
    headers.delete("host");
    try {
      const upstreamRes = await fetch(`${UPSTREAM}${targetPath}`, {
        method: req.method,
        headers,
        body: forwardBody,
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
