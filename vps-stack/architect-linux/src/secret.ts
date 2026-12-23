// Host secrets (bot token, hook secret, manager key).
// - macOS: Keychain via /usr/bin/security (tests with ARCH_STATE_DIR use files in STATE).
// - Linux VPS: strict permission-separated files in ARCH_SECRETS_DIR (/etc/architect-secrets):
//     * private/telegram-bot.token (architect:architect 0600 — unreadable by `claude`!)
//     * hook.secret                (architect:claude    0640 — shared localhost hook auth)
import { chmodSync, chownSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { STATE, config, tr } from "./config";

const SERVICE = `${config.keychainService}-hook`;
export const MANAGER_SERVICE = `${config.keychainService}-manager`;
const SECURITY = "/usr/bin/security";

function linuxSecretPath(service: string, fileName: string): string | null {
  const dir = process.env.ARCH_SECRETS_DIR || (process.platform === "linux" && !process.env.ARCH_STATE_DIR ? "/etc/architect-secrets" : "");
  if (!dir) return null;
  if (service === SERVICE || fileName === "hook-secret") return join(dir, "hook.secret");
  if (service === config.keychainService || service === "sapfir-architect-vps") return join(dir, "private", "telegram-bot.token");
  return join(dir, "private", fileName.replace(/[^A-Za-z0-9._-]/g, "_"));
}

const fileBackedPath = (service: string, fileName: string): string | null => {
  const lp = linuxSecretPath(service, fileName);
  if (lp) return lp;
  if (process.env.ARCH_STATE_DIR) return join(STATE, fileName);
  if (process.platform !== "darwin") return join(STATE, fileName);
  return null;
};

export function readSecret(service: string, fileName = `${service}.secret`): string {
  // In Linux VPS token-isolation mode (sapfir-tg-proxy on 127.0.0.1:47301), User=claude never
  // reads the real @BotFather token; returns a format-valid placeholder when proxy is configured.
  if (
    service === config.keychainService &&
    process.env.ARCH_TG_API?.startsWith("http://127.0.0.1:") &&
    !process.env.ARCH_STATE_DIR
  ) {
    const dir = process.env.ARCH_SECRETS_DIR || "/etc/architect-secrets";
    if (existsSync(join(dir, "tg-enabled"))) return "000000000:PROXY_MANAGED_TOKEN_000000000000000";
  }
  const f = fileBackedPath(service, fileName);
  if (f) return existsSync(f) ? readFileSync(f, "utf8").trim() : "";
  const p = Bun.spawnSync([SECURITY, "find-generic-password", "-a", config.keychainAccount, "-s", service, "-w"], { stdout: "pipe", stderr: "ignore" });
  return p.exitCode === 0 ? p.stdout.toString().trim() : "";
}

export function writeSecret(service: string, value: string, fileName = `${service}.secret`) {
  const f = fileBackedPath(service, fileName);
  if (f) {
    mkdirSync(dirname(f), { recursive: true, mode: 0o700 });
    const mode = f.endsWith("hook.secret") ? 0o640 : 0o600;
    writeFileSync(f, value.trim(), { mode });
    try {
      chmodSync(f, mode);
    } catch {}
    // When invoked as root on Linux VPS, preserve architect:architect (token) or architect:claude (hook.secret) ownership
    if (process.platform === "linux" && typeof process.getuid === "function" && process.getuid() === 0 && f.startsWith("/etc/architect-secrets/")) {
      const archUid = Number(Bun.spawnSync(["id", "-u", "architect"]).stdout.toString().trim());
      const archGid = Number(Bun.spawnSync(["id", "-g", "architect"]).stdout.toString().trim());
      const claudeGid = Number(Bun.spawnSync(["id", "-g", "claude"]).stdout.toString().trim());
      if (Number.isInteger(archUid) && archUid > 0 && Number.isInteger(archGid)) {
        const targetGid = f.endsWith("hook.secret") && Number.isInteger(claudeGid) ? claudeGid : archGid;
        try {
          chownSync(f, archUid, targetGid);
        } catch {}
      }
    }
    return;
  }
  const p = Bun.spawnSync([SECURITY, "add-generic-password", "-a", config.keychainAccount, "-s", service, "-U", "-w", value], { stdout: "ignore", stderr: "pipe" });
  if (p.exitCode !== 0) throw new Error(`could not save the secret to the Keychain: ${p.stderr.toString().trim()}`);
}

export function deleteSecret(service: string, fileName = `${service}.secret`) {
  const f = fileBackedPath(service, fileName);
  if (f) return rmSync(f, { force: true });
  Bun.spawnSync([SECURITY, "delete-generic-password", "-a", config.keychainAccount, "-s", service], { stdout: "ignore", stderr: "ignore" });
}

export const readHookSecret = () => readSecret(SERVICE, "hook-secret");

export function ensureHookSecret(): string {
  const have = readHookSecret();
  if (have.length >= 32) return have;
  const fresh = Buffer.from(crypto.getRandomValues(new Uint8Array(32))).toString("hex");
  writeSecret(SERVICE, fresh, "hook-secret");
  return fresh;
}

if (import.meta.main) {
  const cmd = process.argv[2];
  if (cmd === "has") {
    const f = fileBackedPath(config.keychainService, `${config.keychainService}.secret`);
    const has = f
      ? existsSync(f) && readFileSync(f, "utf8").trim().length > 10
      : Bun.spawnSync([SECURITY, "find-generic-password", "-a", config.keychainAccount, "-s", config.keychainService], { stdout: "ignore", stderr: "ignore" }).exitCode === 0;
    console.log(has ? "yes" : "no");
  } else if (cmd === "token") {
    let token = "";
    if (process.platform === "darwin") {
      const ask = tr("Вставьте токен бота от @BotFather", "Paste the bot token from @BotFather");
      const r = Bun.spawnSync(["/usr/bin/osascript", "-e", `text returned of (display dialog "${ask}" default answer "" with hidden answer with title "Architect" buttons {"${tr("Отмена", "Cancel")}", "OK"} default button "OK")`], { stdout: "pipe", stderr: "ignore" });
      token = r.exitCode === 0 ? r.stdout.toString().trim() : "";
    } else {
      const r = Bun.spawnSync(["/bin/bash", "-c", 'read -r -s -p "Paste @BotFather token (hidden): " tok && echo "" >&2 && printf "%s" "$tok"'], { stdin: "inherit", stdout: "pipe", stderr: "inherit" });
      token = r.exitCode === 0 ? r.stdout.toString().trim() : "";
    }
    if (!token) {
      console.log(tr("Ввод отменён — токен не сохранён.", "Input cancelled — token was not saved."));
      process.exit(1);
    }
    if (!/^\d{5,}:[\w-]{30,}$/.test(token)) {
      console.log(tr("Это не похоже на токен бота: он выглядит как 123456789:AAHf… — скопируйте его из @BotFather целиком.", "That doesn’t look like a bot token: copy it from @BotFather in full."));
      process.exit(1);
    }
    writeSecret(config.keychainService, token);
    console.log(tr("Токен сохранён в защищённом хранилище.", "Token saved in protected secret store."));
  } else if (cmd === "forget") {
    deleteSecret(config.keychainService);
    deleteSecret(SERVICE, "hook-secret");
    deleteSecret(`${config.keychainService}-relay`, "relay-key");
    if (process.platform === "linux" && !process.env.ARCH_STATE_DIR) {
      const dir = process.env.ARCH_SECRETS_DIR || "/etc/architect-secrets";
      for (const extra of ["tg-enabled", "owner.json", "pair.json"]) {
        try {
          rmSync(join(dir, extra), { force: true });
        } catch {}
      }
    }
    console.log(tr("Токен бота, секрет хуков и ключ дежурного удалены.", "Bot token, hook secret and relay key removed."));
  }
}
