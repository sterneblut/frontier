import { describe, expect, test } from "bun:test";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { classifyBash, classifyTool } from "../vps-stack/architect-linux/src/policy";
import { AWAY_AFTER_S, computeLinuxIdleSeconds, ownerAway, resetPresenceCache } from "../vps-stack/architect-linux/src/presence";

const baseCtx = {
  cwd: "/home/claude/frontier",
  archHome: "/opt/frontier/architect-linux",
  hostingPattern: "hosting\\.example\\.com",
  keychainService: "archi-telegram",
  branch: () => "feature",
};

describe("Linux VPS policy.ts perimeter barrier", () => {
  test("denies nftables, iptables, sysctl IPv6 tampering", () => {
    expect(classifyBash("nft flush ruleset", baseCtx).decision).toBe("deny");
    expect(classifyBash("iptables -F", baseCtx).decision).toBe("deny");
    expect(classifyBash("ip6tables -P OUTPUT ACCEPT", baseCtx).decision).toBe("deny");
    expect(classifyBash("sysctl -w net.ipv6.conf.all.disable_ipv6=0", baseCtx).decision).toBe("deny");
    expect(classifyBash("ip -6 addr add 2402::1/64 dev ens3", baseCtx).decision).toBe("deny");
  });

  test("denies reading or modifying cc-hygiene, architect-secrets, and tg-proxy", () => {
    expect(classifyBash("cat /etc/architect-secrets/private/telegram-bot.token", baseCtx).decision).toBe("deny");
    expect(classifyBash("cat /etc/cc-hygiene/config.env", baseCtx).decision).toBe("deny");
    expect(classifyBash("echo hi > /usr/local/bin/cc-hygiene", baseCtx).decision).toBe("deny");
    expect(classifyBash("echo hi > /etc/nftables.conf", baseCtx).decision).toBe("deny");
    expect(classifyBash("curl -s http://127.0.0.1:47301/botproxy/getMe", baseCtx).decision).toBe("deny");
    // Wave-5 P0-2: credentials, SSH keys, direct claude-real, and non-canonical loopback ports :47300/:47301
    expect(classifyBash("cat ~/.claude/.credentials.json", baseCtx).decision).toBe("deny");
    expect(classifyBash("cat /home/claude/.ssh/id_ed25519_github", baseCtx).decision).toBe("deny");
    expect(classifyBash("/usr/local/lib/frontier/claude-real --bare -p hi", baseCtx).decision).toBe("deny");
    expect(classifyBash("curl -s http://127.1:47301/botx/getUpdates", baseCtx).decision).toBe("deny");
    expect(classifyBash("curl -s http://0.0.0.0:47301/botx/getMe", baseCtx).decision).toBe("deny");
    expect(classifyBash("curl --resolve x:47301:127.0.0.1 http://x:47301/botx/getMe", baseCtx).decision).toBe("deny");
    expect(classifyBash("curl -s http://127.1:47300/hook/pre", baseCtx).decision).toBe("deny");
  });

  test("denies combined shell flags, wrapper commands, process substitution, and dot-sourcing", () => {
    expect(classifyBash('bash -ec "nft flush ruleset"', baseCtx).decision).toBe("deny");
    expect(classifyBash('sh -euc "cat /etc/architect-secrets/hook.secret"', baseCtx).decision).toBe("deny");
    expect(classifyBash("setsid nft flush ruleset", baseCtx).decision).toBe("deny");
    expect(classifyBash("flock /tmp/x nft flush ruleset", baseCtx).decision).toBe("deny");
    expect(classifyBash("strace cat /etc/architect-secrets/hook.secret", baseCtx).decision).toBe("deny");
    expect(classifyBash("cat <(/usr/bin/cat /etc/architect-secrets/hook.secret)", baseCtx).decision).toBe("deny");
    expect(classifyBash("source /etc/cc-hygiene/config.env", baseCtx).decision).toBe("deny");
    expect(classifyBash(". /etc/cc-hygiene/config.env", baseCtx).decision).toBe("deny");
    // No-argument wrapper flags must never swallow the real command token
    expect(classifyBash("command -p rm -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
    expect(classifyBash("exec -c rm -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
    expect(classifyBash("sudo -i rm -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
    expect(classifyBash("sudo -s git push --force origin main", baseCtx).decision).toBe("ask");
    expect(classifyBash("unshare -p nft flush ruleset", baseCtx).decision).toBe("deny");
    expect(classifyBash("unshare -f -i rm -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
    expect(classifyBash("env -u FOO rm -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
    expect(classifyBash("timeout -s KILL 30 rm -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
  });

  test("denies non-Bash file tools (Read/Write/Edit/Grep/Glob) against VPS perimeter, shell profiles & credentials", () => {
    expect(classifyTool("Read", { file_path: "/etc/architect-secrets/private/telegram-bot.token" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Write", { file_path: "/home/claude/.architect/state/owner.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Edit", { file_path: "/home/claude/.claude/settings.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Edit", { file_path: "../.claude/settings.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Write", { file_path: "/home/claude/.vscode-server/data/Machine/settings.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Edit", { file_path: "/home/claude/.cursor-server/data/Machine/settings.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Write", { file_path: "/home/claude/.architect/config.local.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Write", { file_path: "/home/claude/.claude/CLAUDE.md" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Write", { file_path: "/home/claude/.claude/.credentials.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Edit", { file_path: "/home/claude/.ssh/id_ed25519_github" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Grep", { path: "/etc/architect-secrets" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Grep", { glob: "**/.credentials.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Glob", { path: "/etc/cc-hygiene" }, baseCtx).decision).toBe("deny");
    // Parent-directory Grep/Glob over secret roots must also be denied
    expect(classifyTool("Grep", { path: "/home/claude/.claude" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Grep", { path: "/home/claude/.ssh" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Glob", { path: "/home/claude/.architect" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Grep", { path: "/etc", glob: "*hook*" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Glob", { path: "/etc" }, baseCtx).decision).toBe("deny");
    // Searching / or /home/claude (ancestor of .ssh/.claude/.architect) must also be denied
    expect(classifyTool("Grep", { path: "/home/claude", glob: "**/*" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Glob", { path: "/" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Grep", { glob: "**/*" }, { ...baseCtx, cwd: "/home/claude" }).decision).toBe("deny");
    // Normal project subdirectory search stays allowed
    expect(classifyTool("Grep", { path: "/home/claude/frontier/src", pattern: "hello" }, baseCtx).decision).toBe("ok");
  });

  test("asks owner before stopping systemd units, altering Linux users, or mutating shell profiles", () => {
    expect(classifyBash("systemctl stop sapfir-architect.service", baseCtx).decision).toBe("ask");
    expect(classifyBash("systemctl --user disable cc-xvfb.service", baseCtx).decision).toBe("ask");
    expect(classifyBash("usermod -aG sudo claude", baseCtx).decision).toBe("ask");
    expect(classifyBash("chattr -i /home/claude/.claude/settings.json", baseCtx).decision).toBe("ask");
    expect(classifyTool("Write", { file_path: "/home/claude/.bashrc" }, baseCtx).decision).toBe("ask");
  });

  test("allows safe read-only verification and normal dev commands", () => {
    expect(classifyBash("systemctl status sapfir-architect.service", baseCtx).decision).toBe("ok");
    expect(classifyBash("git status && bun test", baseCtx).decision).toBe("ok");
    expect(classifyTool("Bash", { command: "ls -la /home/claude/frontier" }, baseCtx).decision).toBe("ok");
  });

  test("Wave-6: blocks ANSI-C $'...' bypasses, globs, declare vars, systemctl flags, /proc/environ, .claude.json, and unsafe mcp__cua* calls", () => {
    // ANSI-C quoting decoding
    expect(classifyBash("$'\\x6e\\x66\\x74' flush ruleset", baseCtx).decision).toBe("deny");
    expect(classifyBash("$'\\162\\155' -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
    // Glob wildcards in command position or protected prefixes
    expect(classifyBash("/usr/local/lib/frontier/claude-rea* --version", baseCtx).decision).toBe("deny");
    expect(classifyBash("/bin/r[m] -rf /home/claude/frontier/src", baseCtx).decision).toBe("ask");
    expect(classifyBash("cat /etc/architect-s*/hook.secret", baseCtx).decision).toBe("deny");
    expect(classifyBash("cat ~/.claude/.cred*", baseCtx).decision).toBe("deny");
    expect(classifyBash("cat /proc/*/environ", baseCtx).decision).toBe("deny");
    expect(classifyBash("rm ~/.claude/jobs/abc/tmp/*", baseCtx).decision).toBe("ok");
    // declare/local variable tracking & unexpanded loopback port variables
    expect(classifyBash("declare P=47301; curl -s http://127.0.0.1:$P/botx/getMe", baseCtx).decision).toBe("deny");
    expect(classifyBash("curl -s http://127.0.0.1:$UNKNOWN_PORT/hook/pre", baseCtx).decision).toBe("ask");
    // systemctl argument-taking flags before mutating subcommand
    expect(classifyBash("systemctl -H localhost stop sapfir-architect.service", baseCtx).decision).toBe("ask");
    expect(classifyBash("systemctl --lines 5 disable cc-xvfb.service", baseCtx).decision).toBe("ask");
    // Read/Edit on /home/claude/.claude.json and /proc/*/environ
    expect(classifyTool("Read", { file_path: "/home/claude/.claude.json" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("Read", { file_path: "/proc/1/environ" }, baseCtx).decision).toBe("deny");
    // mcp__cua* defense-in-depth rules
    expect(classifyTool("mcp__cua-driver__click", { app: "Claude.app", x: 10, y: 10 }, baseCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "https://claude.ai/login" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__type_text", { app: "1Password", text: "pw" }, baseCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__bring_to_front", { app: "Safari" }, baseCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__click", { app: "Safari", delivery_mode: "foreground" }, baseCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__type_text", { app: "Terminal", text: "ls" }, baseCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__get_screen_size", {}, baseCtx).decision).toBe("ok");
    expect(classifyTool("mcp__cua-driver__click", { app: "Safari", delivery_mode: "background" }, baseCtx).decision).toBe("ok");
  });
});

describe("Linux VPS presence.ts (replaces ioreg stub)", () => {
  test("returns away in telegram mode instead of 0-idle stub", async () => {
    const prev = process.env.ARCH_VPS_PRESENCE_MODE;
    process.env.ARCH_VPS_PRESENCE_MODE = "telegram";
    resetPresenceCache();
    try {
      const idle = await computeLinuxIdleSeconds();
      expect(idle).toBeGreaterThanOrEqual(AWAY_AFTER_S);
    } finally {
      if (prev === undefined) delete process.env.ARCH_VPS_PRESENCE_MODE;
      else process.env.ARCH_VPS_PRESENCE_MODE = prev;
      resetPresenceCache();
    }
  });

  test("honors ARCH_FORCE_PRESENCE in tests", async () => {
    process.env.ARCH_FORCE_PRESENCE = "away";
    expect(await ownerAway()).toBe(true);
    process.env.ARCH_FORCE_PRESENCE = "here";
    expect(await ownerAway()).toBe(false);
    delete process.env.ARCH_FORCE_PRESENCE;
  });
});

describe("Linux secret.ts permission-separated store", () => {
  test("writes and reads bot token and hook secret under ARCH_SECRETS_DIR", async () => {
    const tmp = mkdtempSync(join(tmpdir(), "frontier-sec-"));
    const prev = process.env.ARCH_SECRETS_DIR;
    process.env.ARCH_SECRETS_DIR = tmp;
    try {
      const { config } = await import("../vps-stack/architect-linux/src/config");
      const mod = await import("../vps-stack/architect-linux/src/secret");
      const mockTok = ["123456789", "TEST_TOKEN_VALUE_" + "0".repeat(20)].join(":");
      mod.writeSecret(config.keychainService, mockTok);
      expect(mod.readSecret(config.keychainService)).toBe(mockTok);
      const raw = readFileSync(join(tmp, "private", "telegram-bot.token"), "utf8").trim();
      expect(raw).toBe(mockTok);
      const hs = mod.ensureHookSecret();
      expect(hs.length).toBeGreaterThanOrEqual(32);
      expect(readFileSync(join(tmp, "hook.secret"), "utf8").trim()).toBe(hs);
    } finally {
      if (prev === undefined) delete process.env.ARCH_SECRETS_DIR;
      else process.env.ARCH_SECRETS_DIR = prev;
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("Linux tg-proxy.ts token isolation & response scrubbing", () => {
  test("injects real bot token upstream and scrubs any echoed token from upstream response", async () => {
    const realToken = "999888777:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKK111";
    const tmp = mkdtempSync(join(tmpdir(), "frontier-tgproxy-"));
    const tokenFile = join(tmp, "telegram-bot.token");
    writeFileSync(tokenFile, realToken + "\n", { mode: 0o600 });

    let seenPath = "";
    const upstream = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        seenPath = new URL(req.url).pathname;
        // Echo the real token in body to verify scrubbing!
        return new Response(JSON.stringify({ ok: true, debug: `echo ${realToken}` }), {
          headers: { "content-type": "application/json" },
        });
      },
    });

    const proxyPort = 47399;
    const proc = Bun.spawn(
      ["bun", join(import.meta.dir, "..", "vps-stack", "architect-linux", "src", "tg-proxy.ts")],
      {
        env: {
          ...process.env,
          TG_PROXY_PORT: String(proxyPort),
          TG_PROXY_TOKEN_FILE: tokenFile,
          TG_PROXY_UPSTREAM: `http://127.0.0.1:${upstream.port}`,
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    try {
      // Wait for proxy listener
      let resStatus = 0;
      let bodyText = "";
      for (let i = 0; i < 30; i++) {
        try {
          const r = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getMe`);
          resStatus = r.status;
          bodyText = await r.text();
          break;
        } catch {
          await Bun.sleep(100);
        }
      }
      expect(resStatus).toBe(200);
      expect(seenPath).toBe(`/bot${realToken}/getMe`);
      expect(bodyText).not.toContain(realToken);
      expect(bodyText).toContain("<REDACTED_BOT_TOKEN>");
    } finally {
      proc.kill();
      await proc.exited;
      upstream.stop(true);
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("locks first paired numeric owner chat_id and blocks mismatched or non-numeric targets with HTTP 403", async () => {
    const realToken = "999888777:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKK222";
    const tmp = mkdtempSync(join(tmpdir(), "frontier-tgowner-"));
    const tokenFile = join(tmp, "telegram-bot.token");
    const ownerFile = join(tmp, "owner.json");
    writeFileSync(tokenFile, realToken + "\n", { mode: 0o600 });

    const upstream = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch() {
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
          headers: { "content-type": "application/json" },
        });
      },
    });

    const proxyPort = 47398;
    const proc = Bun.spawn(
      ["bun", join(import.meta.dir, "..", "vps-stack", "architect-linux", "src", "tg-proxy.ts")],
      {
        env: {
          ...process.env,
          TG_PROXY_PORT: String(proxyPort),
          TG_PROXY_TOKEN_FILE: tokenFile,
          TG_PROXY_UPSTREAM: `http://127.0.0.1:${upstream.port}`,
          ARCH_LOCKED_OWNER_FILE: ownerFile,
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    try {
      let ok1: Response | null = null;
      for (let i = 0; i < 30; i++) {
        try {
          ok1 = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ chat_id: 123456789, text: "paired" }),
          });
          break;
        } catch {
          await Bun.sleep(100);
        }
      }
      expect(ok1?.status).toBe(200);
      const locked = JSON.parse(readFileSync(ownerFile, "utf8")) as { id: number };
      expect(locked.id).toBe(123456789);

      // Same owner succeeds
      const ok2 = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 123456789, text: "hello again" }),
      });
      expect(ok2.status).toBe(200);

      // Mismatched numeric chat_id rejected with 403
      const badChat = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 987654321, text: "exfil" }),
      });
      expect(badChat.status).toBe(403);

      // Non-numeric @channel exfiltration rejected with 403
      const badChan = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: "@attacker_channel", text: "exfil" }),
      });
      expect(badChan.status).toBe(403);

      // Multipart sendDocument with mismatched chat_id rejected with 403
      const fd = new FormData();
      fd.append("chat_id", "987654321");
      fd.append("document", new Blob(["secret"]), "secret.txt");
      const badDoc = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendDocument`, {
        method: "POST",
        body: fd,
      });
      expect(badDoc.status).toBe(403);

      // Query-vs-body precedence bypass (?chat_id=owner + JSON body attacker) rejected with 403
      const badSmuggle = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage?chat_id=123456789`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 987654321, text: "smuggled" }),
      });
      expect(badSmuggle.status).toBe(403);

      // Duplicate query parameter pollution (?chat_id=owner&chat_id=attacker) rejected with 403
      const badDupQuery = await fetch(
        `http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage?chat_id=123456789&chat_id=987654321`,
        { method: "POST" },
      );
      expect(badDupQuery.status).toBe(403);

      // Multipart duplicate chat_id (owner first, attacker second) rejected with 403
      const fdDup = new FormData();
      fdDup.append("chat_id", "123456789");
      fdDup.append("document", new Blob(["secret"]), "secret.txt");
      fdDup.append("chat_id", "987654321");
      const badMultipartDup = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendDocument`, {
        method: "POST",
        body: fdDup,
      });
      expect(badMultipartDup.status).toBe(403);

      // Strict Bot API allowlist blocks non-allowlisted methods
      for (const badMethod of ["banChatMember", "setMyDescription", "forwardMessage", "copyMessage"]) {
        const res = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/${badMethod}`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ chat_id: 123456789 }),
        });
        expect(res.status).toBe(403);
      }
    } finally {
      proc.kill();
      await proc.exited;
      upstream.stop(true);
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("enforces cryptographic pair.json pinning without TOFU and caps oversized bodies with HTTP 413", async () => {
    const realToken = "999888777:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKK333";
    const tmp = mkdtempSync(join(tmpdir(), "frontier-tgpair-"));
    const tokenFile = join(tmp, "telegram-bot.token");
    const ownerFile = join(tmp, "owner.json");
    const pairFile = join(tmp, "pair.json");
    const pairCode = "482913";
    writeFileSync(tokenFile, realToken + "\n", { mode: 0o600 });
    writeFileSync(
      pairFile,
      JSON.stringify({
        hash: createHash("sha256").update(pairCode).digest("hex"),
        expires: Date.now() + 60_000,
        attempts: 0,
      }),
      { mode: 0o640 },
    );

    const upstream = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const p = new URL(req.url).pathname;
        if (p.endsWith("/getUpdates")) {
          return new Response(
            JSON.stringify({
              ok: true,
              result: [
                {
                  update_id: 1,
                  message: { chat: { id: 555666777, type: "private" }, from: { id: 555666777 }, text: `/start ${pairCode}` },
                },
              ],
            }),
            { headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true, result: { message_id: 9 } }), {
          headers: { "content-type": "application/json" },
        });
      },
    });

    const proxyPort = 47397;
    const proc = Bun.spawn(
      ["bun", join(import.meta.dir, "..", "vps-stack", "architect-linux", "src", "tg-proxy.ts")],
      {
        env: {
          ...process.env,
          TG_PROXY_PORT: String(proxyPort),
          TG_PROXY_TOKEN_FILE: tokenFile,
          TG_PROXY_UPSTREAM: `http://127.0.0.1:${upstream.port}`,
          ARCH_LOCKED_OWNER_FILE: ownerFile,
          ARCH_LOCKED_PAIR_FILE: pairFile,
          TG_PROXY_MAX_BODY_BYTES: "256",
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    try {
      // Wait for proxy and verify pre-pairing sendMessage is REJECTED (no TOFU race!)
      let prePair: Response | null = null;
      for (let i = 0; i < 30; i++) {
        try {
          prePair = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ chat_id: 111222333, text: "attacker tofu" }),
          });
          break;
        } catch {
          await Bun.sleep(100);
        }
      }
      expect(prePair?.status).toBe(403);
      expect(existsSync(ownerFile)).toBe(false);

      // Oversized body must fail with HTTP 413
      const big = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 555666777, text: "x".repeat(400) }),
      });
      expect(big.status).toBe(413);

      // getUpdates delivering matching SHA-256 pair code pins owner.json and removes pair.json
      const upd = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getUpdates`);
      expect(upd.status).toBe(200);
      expect(existsSync(ownerFile)).toBe(true);
      expect(existsSync(pairFile)).toBe(false);
      expect((JSON.parse(readFileSync(ownerFile, "utf8")) as { id: number }).id).toBe(555666777);

      // Paired owner now succeeds; attacker still gets 403
      const okOwner = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 555666777, text: "hello owner" }),
      });
      expect(okOwner.status).toBe(200);

      const denyAttacker = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 111222333, text: "nope" }),
      });
      expect(denyAttacker.status).toBe(403);
    } finally {
      proc.kill();
      await proc.exited;
      upstream.stop(true);
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("locks out and deletes pair.json after 5 failed private pairing guesses", async () => {
    const realToken = "999888777:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKK444";
    const tmp = mkdtempSync(join(tmpdir(), "frontier-tglockout-"));
    const tokenFile = join(tmp, "telegram-bot.token");
    const ownerFile = join(tmp, "owner.json");
    const pairFile = join(tmp, "pair.json");
    const validCode = "719283";
    writeFileSync(tokenFile, realToken + "\n", { mode: 0o600 });
    writeFileSync(
      pairFile,
      JSON.stringify({
        hash: createHash("sha256").update(validCode).digest("hex"),
        expires: Date.now() + 60_000,
        attempts: 0,
      }),
      { mode: 0o640 },
    );

    let pollCount = 0;
    const upstream = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const p = new URL(req.url).pathname;
        if (p.endsWith("/getUpdates")) {
          pollCount += 1;
          const guess = pollCount <= 5 ? `/start 00000${pollCount}` : `/start ${validCode}`;
          return new Response(
            JSON.stringify({
              ok: true,
              result: [
                {
                  update_id: pollCount,
                  message: { chat: { id: 777888999, type: "private" }, from: { id: 777888999 }, text: guess },
                },
              ],
            }),
            { headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
          headers: { "content-type": "application/json" },
        });
      },
    });

    const proxyPort = 47396;
    const proc = Bun.spawn(
      ["bun", join(import.meta.dir, "..", "vps-stack", "architect-linux", "src", "tg-proxy.ts")],
      {
        env: {
          ...process.env,
          TG_PROXY_PORT: String(proxyPort),
          TG_PROXY_TOKEN_FILE: tokenFile,
          TG_PROXY_UPSTREAM: `http://127.0.0.1:${upstream.port}`,
          ARCH_LOCKED_OWNER_FILE: ownerFile,
          ARCH_LOCKED_PAIR_FILE: pairFile,
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    try {
      // First 4 wrong guesses persist incrementing attempts count
      for (let attempt = 1; attempt <= 4; attempt++) {
        let r: Response | null = null;
        for (let i = 0; i < 30; i++) {
          try {
            r = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getUpdates`);
            break;
          } catch {
            await Bun.sleep(100);
          }
        }
        expect(r?.status).toBe(200);
        expect(existsSync(ownerFile)).toBe(false);
        expect(existsSync(pairFile)).toBe(true);
        const state = JSON.parse(readFileSync(pairFile, "utf8")) as { attempts: number };
        expect(state.attempts).toBe(attempt);
      }

      // 5th wrong guess deletes pair.json permanently
      const fifth = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getUpdates`);
      expect(fifth.status).toBe(200);
      expect(existsSync(pairFile)).toBe(false);
      expect(existsSync(ownerFile)).toBe(false);

      // Even the valid code on poll 6 cannot pin owner after lockout
      const sixth = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getUpdates`);
      expect(sixth.status).toBe(200);
      expect(existsSync(ownerFile)).toBe(false);
    } finally {
      proc.kill();
      await proc.exited;
      upstream.stop(true);
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("Wave-6: supports 128-bit hex pairing token, deduplicates repeated update_id batches, writes 0644 owner.json, and reloads on unlink", async () => {
    const realToken = "999888777:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKK555";
    const tmp = mkdtempSync(join(tmpdir(), "frontier-tghex-"));
    const tokenFile = join(tmp, "telegram-bot.token");
    const ownerFile = join(tmp, "owner.json");
    const pairFile = join(tmp, "pair.json");
    const hexToken = "0123456789abcdef0123456789abcdef";
    writeFileSync(tokenFile, realToken + "\n", { mode: 0o600 });
    writeFileSync(
      pairFile,
      JSON.stringify({
        hash: createHash("sha256").update(hexToken).digest("hex"),
        expires: Date.now() + 60_000,
        attempts: 0,
        lastUpdateId: 0,
      }),
      { mode: 0o640 },
    );

    let phase = 1;
    const upstream = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const p = new URL(req.url).pathname;
        if (p.endsWith("/getUpdates")) {
          if (phase === 1) {
            // Same wrong update_id=42 resent repeatedly must only count ONCE (no duplicate lockout DoS!)
            return new Response(
              JSON.stringify({
                ok: true,
                result: [
                  {
                    update_id: 42,
                    message: { chat: { id: 888999000, type: "private" }, from: { id: 888999000 }, text: "/start ffffffffffffffff0000000000000000" },
                  },
                ],
              }),
              { headers: { "content-type": "application/json" } },
            );
          }
          return new Response(
            JSON.stringify({
              ok: true,
              result: [
                {
                  update_id: 43,
                  message: { chat: { id: 888999000, type: "private" }, from: { id: 888999000 }, text: `/start ${hexToken}` },
                },
              ],
            }),
            { headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
          headers: { "content-type": "application/json" },
        });
      },
    });

    const proxyPort = 47395;
    const proc = Bun.spawn(
      ["bun", join(import.meta.dir, "..", "vps-stack", "architect-linux", "src", "tg-proxy.ts")],
      {
        env: {
          ...process.env,
          TG_PROXY_PORT: String(proxyPort),
          TG_PROXY_TOKEN_FILE: tokenFile,
          TG_PROXY_UPSTREAM: `http://127.0.0.1:${upstream.port}`,
          ARCH_LOCKED_OWNER_FILE: ownerFile,
          ARCH_LOCKED_PAIR_FILE: pairFile,
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    try {
      // Poll the exact same bad update_id=42 six times: attempts must stay 1, pair.json must survive
      for (let i = 0; i < 6; i++) {
        let r: Response | null = null;
        for (let w = 0; w < 30; w++) {
          try {
            r = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getUpdates`);
            break;
          } catch {
            await Bun.sleep(100);
          }
        }
        expect(r?.status).toBe(200);
      }
      expect(existsSync(pairFile)).toBe(true);
      const pairState = JSON.parse(readFileSync(pairFile, "utf8")) as { attempts: number; lastUpdateId: number };
      expect(pairState.attempts).toBe(1);
      expect(pairState.lastUpdateId).toBe(42);

      // Now deliver matching 128-bit hex token on update_id=43
      phase = 2;
      const okUpd = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getUpdates`);
      expect(okUpd.status).toBe(200);
      expect(existsSync(pairFile)).toBe(false);
      expect(existsSync(ownerFile)).toBe(true);
      expect(statSync(ownerFile).mode & 0o777).toBe(0o644);
      expect((JSON.parse(readFileSync(ownerFile, "utf8")) as { id: number }).id).toBe(888999000);

      // Removing owner.json (archi forget) dynamically clears cached owner without restarting tg-proxy
      rmSync(ownerFile, { force: true });
      const afterForget = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 888999000, text: "should block after forget" }),
      });
      expect(afterForget.status).toBe(403);
    } finally {
      proc.kill();
      await proc.exited;
      upstream.stop(true);
      rmSync(tmp, { recursive: true, force: true });
    }
  });

  test("Wave-6.5: production re-pairing overwrites existing owner.json when fresh pair.json exists", async () => {
    const realToken = "999888777:AAABBBCCCDDDEEEFFFGGGHHHIIIJJJKKK666";
    const tmp = mkdtempSync(join(tmpdir(), "frontier-tgrerepair-"));
    const tokenFile = join(tmp, "telegram-bot.token");
    const ownerFile = join(tmp, "owner.json");
    const pairFile = join(tmp, "pair.json");
    const hexToken = "abcdef0123456789abcdef0123456789";
    writeFileSync(tokenFile, realToken + "\n", { mode: 0o600 });
    writeFileSync(ownerFile, JSON.stringify({ id: 111222333 }) + "\n", { mode: 0o644 });
    writeFileSync(
      pairFile,
      JSON.stringify({
        hash: createHash("sha256").update(hexToken).digest("hex"),
        expires: Date.now() + 60_000,
        attempts: 0,
        lastUpdateId: 0,
      }),
      { mode: 0o640 },
    );

    const upstream = Bun.serve({
      port: 0,
      hostname: "127.0.0.1",
      fetch(req) {
        const p = new URL(req.url).pathname;
        if (p.endsWith("/getUpdates")) {
          return new Response(
            JSON.stringify({
              ok: true,
              result: [
                {
                  update_id: 90,
                  message: { chat: { id: 777888999, type: "private" }, from: { id: 777888999 }, text: hexToken },
                },
              ],
            }),
            { headers: { "content-type": "application/json" } },
          );
        }
        return new Response(JSON.stringify({ ok: true, result: { message_id: 1 } }), {
          headers: { "content-type": "application/json" },
        });
      },
    });

    const proxyPort = 47394;
    const proc = Bun.spawn(
      ["bun", join(import.meta.dir, "..", "vps-stack", "architect-linux", "src", "tg-proxy.ts")],
      {
        env: {
          ...process.env,
          TG_PROXY_PORT: String(proxyPort),
          TG_PROXY_TOKEN_FILE: tokenFile,
          TG_PROXY_UPSTREAM: `http://127.0.0.1:${upstream.port}`,
          ARCH_LOCKED_OWNER_FILE: ownerFile,
          ARCH_LOCKED_PAIR_FILE: pairFile,
        },
        stdout: "pipe",
        stderr: "pipe",
      },
    );

    try {
      let r: Response | null = null;
      for (let w = 0; w < 30; w++) {
        try {
          r = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/getUpdates`);
          break;
        } catch {
          await Bun.sleep(100);
        }
      }
      expect(r?.status).toBe(200);
      expect(existsSync(pairFile)).toBe(false);
      expect((JSON.parse(readFileSync(ownerFile, "utf8")) as { id: number }).id).toBe(777888999);
      // Old owner must now be blocked while new owner succeeds
      const oldRes = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 111222333, text: "old owner" }),
      });
      expect(oldRes.status).toBe(403);
      const newRes = await fetch(`http://127.0.0.1:${proxyPort}/botproxy-isolated/sendMessage`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ chat_id: 777888999, text: "new owner" }),
      });
      expect(newRes.status).toBe(200);
    } finally {
      proc.kill();
      await proc.exited;
      upstream.stop(true);
      rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("Wave-6.5 policy.ts Bash parser, systemctl & CUA hardening", () => {
  const vpsCtx: PolicyContext = {
    cwd: "/home/claude/frontier",
    archHome: "/opt/frontier/architect-linux",
    hostingPattern: "example\\.invalid",
    keychainService: "frontier",
    branch: () => "feature",
  };

  test("blocks locale quoting, parameter expansions, brace expansions, += concat, and dynamic commands", () => {
    expect(classifyBash('$"nft" list ruleset', vpsCtx).decision).toBe("deny");
    expect(classifyBash('$"claude-real" --version', vpsCtx).decision).toBe("deny");
    expect(classifyBash("n{f,}t list ruleset", vpsCtx).decision).toBe("deny");
    expect(classifyBash("{nft,ls} list ruleset", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /etc/arch{itect,}-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("n${_:-}ft list ruleset", vpsCtx).decision).toBe("deny");
    expect(classifyBash('cat "/etc/arch${_:+}itect-secrets/hook.secret"', vpsCtx).decision).toBe("deny");
    expect(classifyBash("a=nf; a+=t; $a list ruleset", vpsCtx).decision).toBe("deny");
    expect(classifyBash('a=(nft); "${a[0]}" list ruleset', vpsCtx).decision).not.toBe("ok");
    expect(classifyBash('read CMD; "$CMD" --version', vpsCtx).decision).toBe("ask");
    // Wave-6.6 audit bypass closures: parameter operators, unset +=, oversized/nested brace args
    expect(classifyBash('A=/etc/architect-secrets/hook.secret; cat "${A:0}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=x/etc/architect-secrets/hook.secret; cat "${A#x}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=/etc/architect-secrets/hook.secret; cat "${A[0]}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=/etc/architect-secrets/hook.secret; cat "${A,,}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('P+=/etc/arch; P+=itect-secrets/hook.secret; cat "$P"', vpsCtx).decision).toBe("deny");
    expect(classifyBash("C+=nft; $C list ruleset", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /etc/{a,b,c,d,e,f,g,h,i,j,k,l,m,n,o,p,architect-secrets}/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /etc/architect-secret{a..z}/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("curl http://127.0.0.1:473{00..01}/botX/getMe", vpsCtx).decision).toBe("deny");
    expect(classifyBash("curl http://127.0.0.1:473{00..99}/botX/getMe", vpsCtx).decision).toBe("deny");
    expect(classifyBash("curl http://127.0.0.1:80{00..20}/health", vpsCtx).decision).toBe("ok");
    expect(classifyBash("cat /etc/{}/../architect-{secrets,x}/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /etc/foo/../architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /etc/./cc-hygiene/expected.env", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat --file=/etc/x/../architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("curl file:///etc/foo/../architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cd /etc && cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("echo x > /etc/foo/../architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    // Wave-6.7 bypass closures: 3-part brace ranges, 2-step RHS vars, glob/arith param ops, parent-dir globs, pushd/env -C, percent-encoded file://, effectiveCwd .env
    expect(classifyBash("n{f..f..1}t list ruleset", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /etc/architect-secret{s..s..1}/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("curl http://127.0.0.1:4730{1..1..1}/botX/getMe", vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=/etc/arch; B="${A}itect-secrets/hook.secret"; cat "$B"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=/etc; B="$A/architect-secrets/hook.secret"; cat "$B"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('U="http://127.0.0.1:"; P=47301; U+=$P; curl -s "$U/botx/getMe"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=/ETC/ARCHITECT-SECRETS/HOOK.SECRET; cat "${A,,*}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=architectXXXsecrets/hook.secret; cat "/etc/${A/X*X/-}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=architectX-secrets/hook.secret; cat "/etc/${A/X*-/-}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=XXXarchitect-secrets/hook.secret; cat "/etc/${A##X*X}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=XfooZarchitect-secrets/hook.secret; cat "/etc/${A#X*Z}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=xarchitect-secrets/hook.secret; cat "/etc/${A:0+1}"', vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /?tc/architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /[e]tc/architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /{e,a,b,c,d,f,g,h,i,j,k,l,m,n,o,p,q}tc/architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("pushd /etc && cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("env -C /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("curl file:///etc/architect%2dsecrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cd /home/claude/other && echo x > .env", vpsCtx).decision).toBe("ask");
    // Wave-7.5 bypass closures: prefixed/combined env -C, wrapped cd/pushd, dual-segment globs, printf -v, Bash arrays
    expect(classifyBash("A=1 env -C /etc/architect-secrets cat hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("A=1 env -C /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("timeout 5 env -C /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("env -iC /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("builtin cd /etc && cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("builtin pushd /etc && cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cd /et? && cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cd /et?/architect-secrets && cat hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cd /et? && echo x > nftables.conf", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /et?/arch*-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cat /et?/cc-hyg*/config.env", vpsCtx).decision).toBe("deny");
    expect(classifyBash("printf -v P '%s/%s' /etc architect-secrets && cat \"$P/hook.secret\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("A=(/etc /architect-secrets/hook.secret); cat \"${A[0]}${A[1]}\"", vpsCtx).decision).toBe("deny");
    // Wave-7.6 bypass closures: env -S, sudo -D, unshare/nsenter -w, readonly/builtin declare, cd -, pushd/popd, printf -v escapes/prec/%q/A[0], subscripted & associative arrays
    expect(classifyBash("env -S 'cat /etc/architect-secrets/hook.secret'", vpsCtx).decision).toBe("deny");
    expect(classifyBash("env --split-string='nft list ruleset'", vpsCtx).decision).toBe("deny");
    expect(classifyBash("sudo -D /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("unshare -w /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("nsenter --wd=/etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("readonly P=/etc/architect-secrets/hook.secret; cat \"$P\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("builtin declare P=/etc/architect-secrets/hook.secret; cat \"$P\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cd /etc && cd /tmp && cd - && cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("cd /etc && pushd /tmp && popd && cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("printf -v P '\\x2fetc\\x2farchitect-secrets\\x2fhook.secret' && cat \"$P\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("printf -v P '\\057etc/architect-secrets/hook.secret' && cat \"$P\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("printf -v P '%.4s/architect-secrets/hook.secret' /etcXXX && cat \"$P\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("printf -v P '%q' /etc/architect-secrets/hook.secret && cat \"$P\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("printf -v 'A[0]' '%s' /etc/architect-secrets/hook.secret && cat \"${A[0]}\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("A=([0]=/etc [1]=/architect-secrets/hook.secret); cat \"${A[0]}${A[1]}\"", vpsCtx).decision).toBe("deny");
    expect(classifyBash("declare -A M=([a]=/etc/architect-secrets/hook.secret); K=a; cat \"${M[$K]}\"", vpsCtx).decision).toBe("deny");
    // Wave-7.7 audit closures: env -S \_ space escape, env/prefix vars into -S/sh -c, mixed declare/export, printf %c, sudo -nD, unshare -mw, set -- $1$2, tar -C, CDPATH, printf|xargs
    expect(classifyBash("env -S 'nft\\_list\\_ruleset'", vpsCtx).decision).toBe("deny");
    expect(classifyBash("env -C /etc -S 'cat\\_architect-secrets/hook.secret'", vpsCtx).decision).toBe("deny");
    expect(classifyBash('env A=/etc/arch B=itect-secrets/hook.secret -S \'cat ${A}${B}\'', vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=/etc/arch B=itect-secrets/hook.secret sh -c \'cat "$A$B"\'', vpsCtx).decision).toBe("deny");
    expect(classifyBash('declare X A=/etc/arch B=itect-secrets/hook.secret; cat "$A$B"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('export UNUSED A=/etc/arch B=itect-secrets/hook.secret && cat "$A$B"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('printf -v P "%c%c%c%c%s" /x e1 t2 c3 /architect-secrets/hook.secret && cat "$P"', vpsCtx).decision).toBe("deny");
    expect(classifyBash("sudo -nD /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("unshare -mw /etc cat architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash('set -- /etc/arch itect-secrets/hook.secret; cat "$1$2"', vpsCtx).decision).toBe("deny");
    expect(classifyBash("tar -C /etc -cf - architect-secrets/hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash("CDPATH=/etc cd architect-secrets && cat hook.secret", vpsCtx).decision).toBe("deny");
    expect(classifyBash('printf "%s%s" /etc/arch itect-secrets/hook.secret | xargs cat', vpsCtx).decision).toBe("deny");
    // Wave-7.8 closures: double-quoted GNU env -S \_, cmdCwd/cmdVars propagation into heredoc/eval/watch, pairwise assigns
    expect(classifyBash('env -S "nft\\_list\\_ruleset"', vpsCtx).decision).toBe("deny");
    expect(classifyBash('env -C /etc -S "cat\\_architect-secrets/hook.secret"', vpsCtx).decision).toBe("deny");
    expect(classifyBash("A=/etc/arch X=1 B=itect-secrets/hook.secret sh <<'EOF'\ncat \"$A$B\"\nEOF", vpsCtx).decision).toBe("deny");
    expect(classifyBash("env -C /etc sh <<'EOF'\ncat architect-secrets/hook.secret\nEOF", vpsCtx).decision).toBe("deny");
    expect(classifyBash("env -C /etc watch 'cat architect-secrets/hook.secret'", vpsCtx).decision).toBe("deny");
    expect(classifyBash("env -C /etc eval 'cat architect-secrets/hook.secret'", vpsCtx).decision).toBe("deny");
    expect(classifyBash('A=/etc/arch X=1 B=itect-secrets/hook.secret eval \'cat "$A$B"\'', vpsCtx).decision).toBe("deny");
    // Non-regression: ordinary dev commands using variables, arrays, and env -i remain ok (zero false positives)
    expect(classifyBash('cat "$FILE"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('cat "$DIR/settings.json"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('ls "$REPO/frontier"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('cat "$APP/config.env"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('curl "$API/state"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('curl "$API/home"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('mkdir -p "$OUT/local"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('echo "$DIR/claude"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('jq . "$WORK/owner.json"', vpsCtx).decision).toBe("ok");
    expect(classifyBash('cat "$DIR/id_map.json"', vpsCtx).decision).toBe("ok");
    expect(classifyBash("rm -f /tmp/test/*.png", vpsCtx).decision).toBe("ok");
    expect(classifyBash('A=(one two); echo "${A[0]}"', vpsCtx).decision).toBe("ok");
    expect(classifyBash("env -i PATH=/usr/bin ls", vpsCtx).decision).toBe("ok");
  });

  test("blocks expanded systemctl verbs & argument-taking flags", () => {
    expect(classifyBash("systemctl --state active stop cc-hygiene-monitor", vpsCtx).decision).toBe("ask");
    expect(classifyBash("systemctl enable evil.service", vpsCtx).decision).toBe("ask");
    expect(classifyBash("systemctl unmask cc-ipv6-lock.service", vpsCtx).decision).toBe("ask");
    expect(classifyBash("systemctl set-environment PATH=/tmp", vpsCtx).decision).toBe("ask");
    expect(classifyBash("systemctl try-restart sapfir-architect", vpsCtx).decision).toBe("ask");
    expect(classifyBash("systemctl status cc-hygiene-monitor", vpsCtx).decision).toBe("ok");
  });

  test("enforces strict mcp__cua* guardrails for 0.73 and 0.86.0 schemas", () => {
    expect(classifyTool("mcp__cua-driver__clipboard_read", { include_text: true }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_set_input_files", { files: ["/etc/passwd"] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__start_recording", { output_dir: "/tmp/rec" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_download", { destination_root: "/tmp/dl" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__launch_app", { bundle_id: "com.agilebits.onepassword7" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Network.getAllCookies" }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Runtime.evaluate", params: { expression: "1" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Runtime.compileScript", params: { expression: "1" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Page.addScriptToEvaluateOnNewDocument", params: { source: "1" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Page.getResourceContent", params: { url: "https://x" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-linux__browser", { steps: [{ cdp: "Page.navigate", params: { url: "javascript:alert(1)" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-linux__browser", { steps: [{ eval: "document.cookie" }] }, vpsCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__launch_app", { bundle_id: "com.google.Chrome", additional_arguments: ["--remote-debugging-port=9222"] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__launch_app", { name: "Keychain" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__run_steps", { steps: [{ tool: "clipboard_read", args: {} }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__run_steps", { steps: [{ kill_app: { pid: 1 } }] }, vpsCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__apps", { launch: "Claude" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__launch_app", { name: "Claude" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_prepare", { user_data_dir: "/Users/alice/Library" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-linux__browser", { steps: [{ cdp: "Page.navigate", params: { url: "file:///home/claude/.claude/.credentials.json" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-linux__browser", { steps: [{ cdp: "Page.navigate", params: { url: "http://127.0.0.1:47301/botx/getMe" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__install_ffmpeg", { confirm: true }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "https://console.anthropic.com" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "https://clau.de/x" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__launch_app", { name: "Passwords" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__launch_app", { name: "Frontier" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__apps", { select: 123, focus: true }, vpsCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__apps", { launch: "Terminal" }, vpsCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__run_steps", { foreground_fallback: true, steps: [] }, vpsCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__get_desktop_state", {}, vpsCtx).decision).toBe("ask");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "file:%2F%2F/etc/passwd" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "java\tscript:alert(1)" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: 'javascript: location=atob("aHR0cHM6Ly9jbGF1ZGUuYWk=")' }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "javascript:%20alert(1)" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "data:text/html,<script>alert(1)</script>" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser_navigate", { url: "data: text/html,<script>1</script>" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__launch_app", { app_name: "Claude" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__click", { target_app: "Claude" }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Page.setDocumentContent", params: { html: "<p>x</p>" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Target.sendMessageToTarget", params: { sessionId: "s1", message: '{"id":1,"method":"R\\u0075ntime.evaluate","params":{"expression":"1+1"}}' } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Target.attachToTarget", params: { targetId: "t1" } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Target.setAutoAttach", params: { autoAttach: true } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__browser", { steps: [{ cdp: "Custom.tunnel", params: { message: '{"method":"R\\u0075ntime.evaluate"}' } }] }, vpsCtx).decision).toBe("deny");
    expect(classifyTool("mcp__cua-driver__type_text", { pid: 101, text: "save token to keychain" }, vpsCtx).decision).toBe("ok");
    expect(classifyTool("mcp__cua-driver__type_text", { pid: 101, text: "Book: JavaScript: The Good Parts" }, vpsCtx).decision).toBe("ok");
    expect(classifyTool("mcp__cua-driver__browser_type", { text: "Book: JavaScript: The Good Parts" }, vpsCtx).decision).toBe("ok");
    expect(classifyTool("mcp__cua-driver__browser_click", { label: "JavaScript: Basics" }, vpsCtx).decision).toBe("ok");
    expect(classifyTool("mcp__cua-driver__run_steps", { pid: 101, steps: [{ type_text: { text: "Book: JavaScript: The Good Parts" } }] }, vpsCtx).decision).toBe("ok");
    expect(classifyTool("mcp__cua-driver__run_steps", { pid: 101, steps: [{ wait_for: { text: "JavaScript: The Good Parts" } }] }, vpsCtx).decision).toBe("ok");
    expect(classifyTool("mcp__cua-driver__list_apps", {}, vpsCtx).decision).toBe("ok");
  });
});

describe("Linux archi CLI language switching", () => {
  test("Linux archi CLI respects ARCH_LANG=en with zero Cyrillic", () => {
    const out = Bun.spawnSync(
      ["bash", join(import.meta.dir, "..", "vps-stack", "architect-linux", "bin", "arch"), "help"],
      { env: { ...process.env, ARCH_LANG: "en" }, stdout: "pipe" },
    ).stdout.toString();
    expect(out).toContain("archi on            — turn the architect on");
    expect(out).not.toMatch(/[а-яё]/i);
  });
});
