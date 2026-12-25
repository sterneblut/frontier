// Localhost Telegram Bot API token-isolation proxy (runs as dedicated User=architect, UID 999).
// ONLY User=architect can read /etc/architect-secrets/private/telegram-bot.token (0600).
// sapfir-architect (User=claude) sends requests to http://127.0.0.1:47301/bot<PLACEHOLDER>/<method>;
// this proxy substitutes the real @BotFather token upstream, enforces a strict Bot API method allowlist,
// scrubs the token from all responses and headers, and pins chat-scoped calls strictly to the locked owner chat_id.
import { createHash } from "node:crypto";
import { chmodSync, existsSync, readFileSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";

const TOKEN_FILE = process.env.TG_PROXY_TOKEN_FILE ?? "/etc/architect-secrets/private/telegram-bot.token";
const PORT = Number(process.env.TG_PROXY_PORT ?? "47301");
const UPSTREAM = (process.env.TG_PROXY_UPSTREAM ?? "https://api.telegram.org").replace(/\/+$/, "");
const MAX_BODY_BYTES = Number(process.env.TG_PROXY_MAX_BODY_BYTES ?? String(25 * 1024 * 1024));
const IS_PROD_SECRETS = TOKEN_FILE.startsWith("/etc/architect-secrets/");
const LOCKED_OWNER_FILE =
  process.env.ARCH_LOCKED_OWNER_FILE !== undefined
    ? process.env.ARCH_LOCKED_OWNER_FILE
    : IS_PROD_SECRETS
      ? "/etc/architect-secrets/owner.json"
      : "";
const PAIR_FILE =
  process.env.ARCH_LOCKED_PAIR_FILE !== undefined
    ? process.env.ARCH_LOCKED_PAIR_FILE
    : IS_PROD_SECRETS
      ? "/etc/architect-secrets/pair.json"
      : "";
const ALLOW_TOFU =
  process.env.TG_PROXY_ALLOW_TOFU === "1" ||
  (!IS_PROD_SECRETS && !PAIR_FILE);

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

// Strict Bot API method allowlist derived directly from architect-linux/src/telegram.ts
const GLOBAL_ALLOWED_METHODS = new Set([
  "getme",
  "getupdates",
  "getfile",
  "setmycommands",
  "answercallbackquery",
]);

const CHAT_SCOPED_ALLOWED_METHODS = new Set([
  "sendmessage",
  "sendrichmessage",
  "sendmessagedraft",
  "sendrichmessagedraft",
  "editmessagetext",
  "editmessagereplymarkup",
  "deletemessage",
  "sendphoto",
  "senddocument",
  "sendmediagroup",
  "sendchataction",
  "pinchatmessage",
  "unpinallchatmessages",
  "createforumtopic",
]);

const NUMERIC_CHAT_ID_RE = /^-?\d{1,20}$/;

let lockedOwnerId: string | null = null;
let lockedOwnerSig = "";

function refreshLockedOwnerId(): string | null {
  if (!LOCKED_OWNER_FILE) return null;
  try {
    const st = statSync(LOCKED_OWNER_FILE);
    const sig = `${st.ino}:${st.mtimeMs}:${st.size}`;
    if (sig === lockedOwnerSig) return lockedOwnerId;
    const raw = JSON.parse(readFileSync(LOCKED_OWNER_FILE, "utf8")) as Record<string, unknown>;
    const val = raw.id ?? raw.chatId ?? raw.chat_id;
    const s = val !== undefined && val !== null ? String(val).trim() : "";
    lockedOwnerId = NUMERIC_CHAT_ID_RE.test(s) ? s : null;
    lockedOwnerSig = sig;
    return lockedOwnerId;
  } catch {
    lockedOwnerId = null;
    lockedOwnerSig = "";
    return null;
  }
}

refreshLockedOwnerId();

function persistLockedOwnerId(chatId: string): boolean {
  if (!LOCKED_OWNER_FILE) return true;
  try {
    const dir = dirname(LOCKED_OWNER_FILE);
    const tmp = join(dir, `.owner.${process.pid}.${Date.now()}.tmp`);
    const payload = JSON.stringify({ id: Number(chatId), lockedAtUtc: new Date().toISOString() }, null, 2) + "\n";
    // Mode 0644 so User=claude (sapfir-architect) can read the authoritative owner chat_id
    // without ever having write permission on /etc/architect-secrets/owner.json.
    writeFileSync(tmp, payload, { mode: 0o644 });
    chmodSync(tmp, 0o644);
    renameSync(tmp, LOCKED_OWNER_FILE);
    lockedOwnerSig = "";
    refreshLockedOwnerId();
    return true;
  } catch (e) {
    console.error(`tg-proxy: failed to lock owner chat_id in ${LOCKED_OWNER_FILE}: ${String(e)}`);
    return false;
  }
}

function tryPinOwnerFromGetUpdates(bodyText: string): void {
  if (!LOCKED_OWNER_FILE || !PAIR_FILE || !existsSync(PAIR_FILE)) return;
  // A fresh root-created pair.json (0640 root:architect, unreadable/unwritable by claude) explicitly
  // authorizes both initial pairing and intentional re-pairing even when owner.json already exists.
  let pair: { hash?: string; expires?: number; attempts?: number; lastUpdateId?: number };
  try {
    pair = JSON.parse(readFileSync(PAIR_FILE, "utf8")) as {
      hash?: string;
      expires?: number;
      attempts?: number;
      lastUpdateId?: number;
    };
  } catch {
    return;
  }
  if (!pair.hash || typeof pair.expires !== "number" || Date.now() > pair.expires || (pair.attempts ?? 0) >= 5) {
    return;
  }
  let parsed: {
    ok?: boolean;
    result?: Array<{
      update_id?: number;
      message?: { chat?: { id?: number; type?: string }; from?: { id?: number }; text?: string };
    }>;
  };
  try {
    parsed = JSON.parse(bodyText);
  } catch {
    return;
  }
  if (!parsed.ok || !Array.isArray(parsed.result)) return;
  const prevSeenUpdateId = typeof pair.lastUpdateId === "number" ? pair.lastUpdateId : 0;
  let maxSeenUpdateId = prevSeenUpdateId;
  for (const upd of parsed.result) {
    const uid = typeof upd?.update_id === "number" ? upd.update_id : undefined;
    if (uid !== undefined && uid <= prevSeenUpdateId) continue;
    if (uid !== undefined && uid > maxSeenUpdateId) maxSeenUpdateId = uid;
    const msg = upd?.message;
    if (!msg || msg.chat?.type !== "private" || typeof msg.from?.id !== "number") continue;
    const rawText = (msg.text ?? "").replace(/\s+/g, " ").trim();
    const mCode = rawText.match(/^(?:\/(?:start|pair)(?:@\w+)?\s*)?([0-9]{6}|[0-9a-fA-F]{16,64})$/);
    if (!mCode) continue;
    const candidate = mCode[1].length === 6 ? mCode[1] : mCode[1].toLowerCase();
    const digest = createHash("sha256").update(candidate).digest("hex");
    if (digest === pair.hash) {
      const uidStr = String(msg.from.id);
      if (NUMERIC_CHAT_ID_RE.test(uidStr) && persistLockedOwnerId(uidStr)) {
        try {
          rmSync(PAIR_FILE, { force: true });
        } catch {}
      }
      return;
    }
    pair.attempts = (pair.attempts ?? 0) + 1;
    pair.lastUpdateId = maxSeenUpdateId;
    if (pair.attempts >= 5) {
      try {
        rmSync(PAIR_FILE, { force: true });
      } catch {}
      return;
    }
    try {
      const dir = dirname(PAIR_FILE);
      const tmp = join(dir, `.pair.${process.pid}.${Date.now()}.tmp`);
      writeFileSync(tmp, JSON.stringify(pair, null, 2) + "\n", { mode: 0o640 });
      chmodSync(tmp, 0o640);
      renameSync(tmp, PAIR_FILE);
    } catch {}
  }
}

async function readBoundedBody(req: Request): Promise<{ ok: true; bytes: Uint8Array } | { ok: false; status: number; reason: string }> {
  const cl = req.headers.get("content-length");
  if (cl && Number(cl) > MAX_BODY_BYTES) {
    return { ok: false, status: 413, reason: "request body exceeds tg-proxy size limit" };
  }
  if (!req.body) return { ok: true, bytes: new Uint8Array(0) };
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (value) {
      total += value.byteLength;
      if (total > MAX_BODY_BYTES) {
        try {
          await reader.cancel();
        } catch {}
        return { ok: false, status: 413, reason: "request body exceeds tg-proxy size limit" };
      }
      chunks.push(value);
    }
  }
  const merged = new Uint8Array(total);
  let offset = 0;
  for (const c of chunks) {
    merged.set(c, offset);
    offset += c.byteLength;
  }
  return { ok: true, bytes: merged };
}

type ChatIdResult =
  | { ok: true; chatId: string | null; normalizedBody?: Uint8Array | FormData; dropContentType?: boolean }
  | { ok: false; reason: string };

async function inspectChatId(
  req: Request,
  url: URL,
  bodyBytes: Uint8Array | null,
  requireChatId: boolean,
): Promise<ChatIdResult> {
  const candidates: string[] = [];
  for (const q of url.searchParams.getAll("chat_id")) {
    candidates.push(q.trim());
  }

  let normalizedBody: Uint8Array | FormData | undefined = undefined;
  let dropContentType = false;
  if (bodyBytes && bodyBytes.byteLength > 0) {
    const ct = (req.headers.get("content-type") ?? "").toLowerCase();
    if (ct.includes("application/json")) {
      try {
        const obj = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>;
        if (!obj || typeof obj !== "object" || Array.isArray(obj)) {
          return { ok: false, reason: "invalid JSON body on tg-proxy method" };
        }
        if (obj.chat_id !== undefined && obj.chat_id !== null) {
          candidates.push(String(obj.chat_id).trim());
        }
        // Re-serialize canonical JSON to eliminate duplicate-key parser differentials
        normalizedBody = new TextEncoder().encode(JSON.stringify(obj));
      } catch {
        return { ok: false, reason: "malformed JSON body on tg-proxy method" };
      }
    } else if (ct.includes("application/x-www-form-urlencoded")) {
      const params = new URLSearchParams(new TextDecoder().decode(bodyBytes));
      for (const v of params.getAll("chat_id")) {
        candidates.push(v.trim());
      }
      normalizedBody = new TextEncoder().encode(params.toString());
    } else if (ct.includes("multipart/form-data")) {
      try {
        const fd = await new Response(bodyBytes, { headers: { "content-type": req.headers.get("content-type") ?? "" } }).formData();
        const cleanFd = new FormData();
        for (const [k, v] of fd.entries()) {
          if (k === "chat_id") {
            if (typeof v !== "string") {
              return { ok: false, reason: "non-string multipart chat_id blocked" };
            }
            candidates.push(v.trim());
          }
          cleanFd.append(k, v);
        }
        // Rebuild clean multipart payload with fresh boundary so parser differentials cannot reach Telegram
        normalizedBody = cleanFd;
        dropContentType = true;
      } catch {
        return { ok: false, reason: "malformed multipart body on tg-proxy method" };
      }
    } else if (requireChatId) {
      return { ok: false, reason: "unsupported content-type on outgoing chat method" };
    }
  }

  if (candidates.length === 0) {
    if (requireChatId) {
      return { ok: false, reason: "missing chat_id blocked by frontier tg-proxy" };
    }
    return { ok: true, chatId: null, normalizedBody, dropContentType };
  }
  const unique = new Set(candidates);
  if (unique.size !== 1) {
    return { ok: false, reason: "conflicting chat_id parameters blocked by frontier tg-proxy" };
  }
  const chatId = candidates[0];
  if (!NUMERIC_CHAT_ID_RE.test(chatId)) {
    return { ok: false, reason: "non-numeric chat_id blocked by frontier tg-proxy" };
  }
  return { ok: true, chatId, normalizedBody, dropContentType };
}

function errorJson(status: number, description: string): Response {
  return new Response(JSON.stringify({ ok: false, description }), {
    status,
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
    let botMethodLower = "";
    const mBot = url.pathname.match(/^\/bot[A-Za-z0-9:_-]+\/([A-Za-z][A-Za-z0-9]{1,63})$/);
    const mFile = url.pathname.match(/^\/file\/bot[A-Za-z0-9:_-]+(\/.+)$/);
    if (mBot) {
      botMethod = mBot[1];
      botMethodLower = botMethod.toLowerCase();
      if (!GLOBAL_ALLOWED_METHODS.has(botMethodLower) && !CHAT_SCOPED_ALLOWED_METHODS.has(botMethodLower)) {
        return errorJson(403, "method blocked by frontier tg-proxy allowlist");
      }
      targetPath = `/bot${REAL_TOKEN}/${botMethod}${url.search}`;
    } else if (mFile) {
      if (req.method !== "GET" && req.method !== "HEAD") {
        return errorJson(403, "file endpoint allows GET/HEAD only");
      }
      let decoded = "";
      try {
        decoded = decodeURIComponent(mFile[1]);
      } catch {
        return errorJson(403, "invalid file path encoding");
      }
      if (
        decoded.includes("..") ||
        decoded.includes("\\") ||
        decoded.includes("\0") ||
        decoded.includes("\r") ||
        decoded.includes("\n")
      ) {
        return errorJson(403, "invalid file path");
      }
      targetPath = `/file/bot${REAL_TOKEN}${mFile[1]}${url.search}`;
    } else {
      return errorJson(403, "forbidden path");
    }

    let forwardBody: Uint8Array | FormData | undefined = undefined;
    let bodyBytes: Uint8Array | null = null;
    const isChatScoped = Boolean(botMethodLower && CHAT_SCOPED_ALLOWED_METHODS.has(botMethodLower));
    if (req.method !== "GET" && req.method !== "HEAD") {
      const readRes = await readBoundedBody(req);
      if (!readRes.ok) {
        return errorJson(readRes.status, readRes.reason);
      }
      bodyBytes = readRes.bytes;
      forwardBody = bodyBytes;
    }

    let dropContentType = false;
    if (botMethod && LOCKED_OWNER_FILE) {
      const checked = await inspectChatId(req, url, bodyBytes, isChatScoped);
      if (!checked.ok) {
        return errorJson(403, checked.reason);
      }
      if (checked.normalizedBody !== undefined) {
        forwardBody = checked.normalizedBody;
      }
      dropContentType = Boolean(checked.dropContentType);
      if (checked.chatId !== null) {
        const currentOwner = refreshLockedOwnerId();
        if (currentOwner === null) {
          if (!ALLOW_TOFU) {
            return errorJson(403, "owner chat_id not paired yet (complete pairing with 'frontier telegram pair')");
          }
          if (!persistLockedOwnerId(checked.chatId)) {
            return errorJson(403, "unable to lock owner chat_id");
          }
        } else if (checked.chatId !== currentOwner) {
          return errorJson(403, "chat_id mismatch blocked by frontier tg-proxy owner lock");
        }
      }
    }

    const headers = new Headers(req.headers);
    headers.delete("host");
    if (forwardBody !== undefined) {
      headers.delete("content-length");
    }
    if (dropContentType) {
      headers.delete("content-type");
    }
    try {
      const upstreamRes = await fetch(`${UPSTREAM}${targetPath}`, {
        method: req.method,
        headers,
        body: forwardBody,
        redirect: "manual",
        signal: AbortSignal.timeout(90_000),
      });
      const outHeaders = new Headers();
      upstreamRes.headers.forEach((v, k) => {
        const kl = k.toLowerCase();
        if (kl === "content-encoding" || kl === "content-length") return;
        outHeaders.set(k, scrubToken(v));
      });
      const ct = upstreamRes.headers.get("content-type") ?? "";
      if (ct.includes("json") || ct.startsWith("text/") || upstreamRes.status >= 400) {
        const body = scrubToken(await upstreamRes.text());
        if (botMethodLower === "getupdates" && upstreamRes.status === 200) {
          tryPinOwnerFromGetUpdates(body);
        }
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
