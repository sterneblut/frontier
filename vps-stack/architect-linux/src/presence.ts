// Is the owner actively at the terminal?
// - macOS: HIDIdleTime via ioreg -c IOHIDSystem.
// - Linux VPS: inspects attached tmux client activity (`tmux list-clients -F '#{client_activity}'`)
//   or honours ARCH_VPS_PRESENCE_MODE ("telegram" = always route cards to Telegram; "auto" = 180s idle).
//   Never uses /dev/pts mtime because detached tmux panes update mtime on agent stdout.
import { lstatSync, readdirSync } from "node:fs";
import { join } from "node:path";
import { IS_PROD_FRONTIER } from "./config";
import { run } from "./util";

let cache = { at: 0, idle: 0 };

export const AWAY_AFTER_S = 180;

async function linuxTmuxIdleSeconds(): Promise<number | null> {
  const nowSec = Math.floor(Date.now() / 1000);
  let bestIdle: number | null = null;

  // Inspect ONLY our own UID's tmux directory (/tmp/tmux-<uid>) to avoid untrusted cross-user sockets
  const sockets: string[] = [];
  const myUid = typeof process.getuid === "function" ? process.getuid() : 1001;
  const dir = join("/tmp", `tmux-${myUid}`);
  try {
    const dirSt = lstatSync(dir);
    if (dirSt.isDirectory() && !dirSt.isSymbolicLink() && dirSt.uid === myUid) {
      for (const sock of readdirSync(dir)) {
        if (!sock || sock.startsWith("-")) continue;
        const full = join(dir, sock);
        try {
          const st = lstatSync(full);
          if (st.isSocket() && st.uid === myUid) sockets.push(full);
        } catch {}
      }
    }
  } catch {}

  const cmds: string[][] = sockets.length
    ? sockets.map((s) => ["tmux", "-S", s, "list-clients", "-F", "#{client_activity}"])
    : [["tmux", "list-clients", "-F", "#{client_activity}"]];

  for (const cmd of cmds) {
    const r = await run(cmd, { timeoutMs: 2500 });
    if (r.code !== 0) continue;
    for (const line of r.stdout.split("\n")) {
      const ts = Number(line.trim());
      if (Number.isFinite(ts) && ts > 0) {
        const idle = Math.max(0, nowSec - ts);
        if (bestIdle === null || idle < bestIdle) bestIdle = idle;
      }
    }
  }
  return bestIdle;
}

export async function computeLinuxIdleSeconds(): Promise<number> {
  if (process.env.ARCH_VPS_PRESENCE_MODE === "telegram") return 999_999;
  const tmuxIdle = await linuxTmuxIdleSeconds();
  if (tmuxIdle !== null) return tmuxIdle;
  // Never fall back to /dev/pts mtime (detached tmux panes update mtime on agent stdout!).
  // Zero attached tmux clients => owner is away => route cards to Telegram.
  return 999_999;
}

export async function idleSeconds(): Promise<number> {
  if (Date.now() - cache.at < 4000) return cache.idle;
  let idle: number;
  if (process.platform === "darwin") {
    const r = await run(["/bin/sh", "-c", "ioreg -c IOHIDSystem -d 4 | awk '/HIDIdleTime/ {print int($NF/1000000000); exit}'"], { timeoutMs: 5000 });
    const n = Number(r.stdout.trim());
    idle = Number.isFinite(n) ? n : 0;
  } else {
    idle = await computeLinuxIdleSeconds();
  }
  cache = { at: Date.now(), idle };
  return cache.idle;
}

export function resetPresenceCache() {
  cache = { at: 0, idle: 0 };
}

export async function ownerAway(): Promise<boolean> {
  if (!IS_PROD_FRONTIER && process.env.ARCH_FORCE_PRESENCE) return process.env.ARCH_FORCE_PRESENCE === "away"; // tests
  return (await idleSeconds()) >= AWAY_AFTER_S;
}

const returnCbs: (() => void)[] = [];
let wasAway = false;

export function onReturn(cb: () => void) {
  returnCbs.push(cb);
}

export function fireReturn() {
  for (const cb of returnCbs) cb();
}

export function startPresenceWatch() {
  let inFlight = false;
  setInterval(async () => {
    if (inFlight) return;
    inFlight = true;
    try {
      const idle = await idleSeconds();
      if (idle >= AWAY_AFTER_S) wasAway = true;
      else if (wasAway && idle < 20) {
        wasAway = false;
        fireReturn();
      }
    } catch {
      // transient tmux probe failure; retry on next tick
    } finally {
      inFlight = false;
    }
  }, 5000);
}
