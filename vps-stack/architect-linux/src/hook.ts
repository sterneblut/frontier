// Hook of the sessions the architect starts. On PreToolUse the policy gate runs right here, without the host,
// so irreversible steps still ask while the host is off. From the host come the owner's answers to
// AskUserQuestion and messages for a busy session.
import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { ARCH_HOME, IS_PROD_FRONTIER, STATE, config } from "./config";
import { readHookSecret } from "./secret";
import { classifyTool, gitBranchSync } from "./policy";
import { stopsNow } from "./procs";

type HookInput = { session_id: string; cwd: string; tool_name: string; tool_input: Record<string, unknown>; hook_event_name: string };
type HostReply = { additionalContext?: string; answers?: Record<string, string>; allow?: boolean };

function isWorkerSession(sid: string): boolean {
  try {
    const workers = JSON.parse(readFileSync(join(STATE, "workers.json"), "utf8")) as Record<string, unknown>;
    return !!workers[sid];
  } catch {
    return false;
  }
}

function print(o: unknown) {
  if (o) process.stdout.write(JSON.stringify(o));
  process.exit(0);
}

async function askHost(input: HookInput, waitMs: number, endpoint = "/hook/pre"): Promise<HostReply> {
  try {
    if (!existsSync(join(STATE, "host.pid"))) return {};
    const secret = readHookSecret();
    if (!secret) return {};
    const res = await fetch(`http://127.0.0.1:${config.hookPort}${endpoint}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-arch-secret": secret },
      body: JSON.stringify(input),
      signal: AbortSignal.timeout(waitMs),
    });
    return res.ok ? ((await res.json()) as HostReply) : {};
  } catch {
    return {};
  }
}

const input = (await Bun.stdin.json()) as HookInput;

// Other events (permissions, auto mode refusals, turn ends, failures, notifications) go to the host as they are; no
// answer, no effect
if (input.hook_event_name !== "PreToolUse") {
  const route = ({ PermissionRequest: "permission", PermissionDenied: "denied", Stop: "stop", StopFailure: "stopfail", Notification: "notify" } as Record<string, string>)[input.hook_event_name];
  if (!route) print(null);
  const wait = route === "permission" ? 6 * 3600_000 - 60_000 : route === "stop" ? 55_000 : 10_000;
  setTimeout(() => print(null), wait + 5000);
  try {
    const res = await fetch(`http://127.0.0.1:${config.hookPort}/hook/${route}`, {
      method: "POST",
      headers: { "content-type": "application/json", "x-arch-secret": readHookSecret() },
      body: JSON.stringify(input),
      signal: AbortSignal.timeout(wait),
    });
    print(res.ok ? await res.json() : null);
  } catch {
    print(null);
  }
}

const isQuestion = input.tool_name === "AskUserQuestion";
setTimeout(() => print(null), isQuestion ? 6 * 3600_000 : 20_000); // never hang the session

// Fail-closed hygiene check on Linux VPS production so direct claude-real calls cannot bypass cc-hygiene.
// Always invoke `cc-hygiene preflight` (which uses root preflight.ok only to skip slow external curl
// while still checking process env vars, settings integrity, and local settings on every call).
if (
  process.platform === "linux" &&
  ARCH_HOME.startsWith("/opt/frontier/") &&
  existsSync("/etc/cc-hygiene/config.env") &&
  existsSync("/usr/local/bin/cc-hygiene")
) {
  const spawnOpts: { cwd?: string; stdout: "pipe"; stderr: "pipe" } = { stdout: "pipe", stderr: "pipe" };
  if (input.cwd && existsSync(input.cwd)) spawnOpts.cwd = input.cwd;
  const r = Bun.spawnSync(["/usr/local/bin/cc-hygiene", "preflight"], spawnOpts);
  if (r.exitCode !== 0) {
    const why = (r.stderr.toString() || r.stdout.toString() || `exit ${r.exitCode}`).trim().slice(0, 240);
    print({
      hookSpecificOutput: {
        hookEventName: "PreToolUse",
        permissionDecision: "deny",
        permissionDecisionReason: `Frontier fail-closed hygiene guard blocked tool call: ${why}`,
      },
    });
  }
}

const verdict = classifyTool(input.tool_name, input.tool_input ?? {}, {
  cwd: input.cwd,
  archHome: ARCH_HOME,
  hostingPattern: config.hostingPattern,
  spendPattern: config.spendPattern,
  keychainService: config.keychainService,
  branch: gitBranchSync,
  ask: config.ask,
  stops: stopsNow,
});
const out = (o: Record<string, unknown>) => ({ hookSpecificOutput: { hookEventName: "PreToolUse", ...o } });
const isRuLocale = (process.env.ARCH_LANG ?? process.env.LANG ?? "").toLowerCase().startsWith("ru");
const tgConfigured =
  existsSync("/etc/architect-secrets/tg-enabled") ||
  (!IS_PROD_FRONTIER && Boolean(process.env.ARCH_HOOK_URL)) ||
  existsSync(join(STATE, "host.pid"));

if (verdict.decision === "deny") {
  const denyMsg = isRuLocale
    ? `Шлагбаум архитектора: ${verdict.reason}. Не обходи и не проси других сделать это.`
    : `Frontier policy barrier: ${verdict.reason}. Do not bypass this restriction.`;
  print(out({ permissionDecision: "deny", permissionDecisionReason: denyMsg }));
}

// When Telegram Architect is not configured/running, let `ask` verdicts fall through to Claude Code's native terminal prompt
if (!tgConfigured) {
  print(null);
}

// For interactive (non-worker) AskUserQuestion, route via /hook/any/question so active terminal sessions never hang!
if (isQuestion && !isWorkerSession(input.session_id)) {
  const anyReply = await askHost(input, 6 * 3600_000 - 60_000, "/hook/any/question");
  print(Object.keys(anyReply).length ? anyReply : null);
}

const host = await askHost(input, isQuestion ? 6 * 3600_000 - 60_000 : 5000);

if (isQuestion && host.answers) print(out({ permissionDecision: "allow", updatedInput: { ...input.tool_input, answers: host.answers } }));
// the owner said yes to exactly this with a button: allow from the hook gets it past auto mode's classifier
if (host.allow) print(out({ permissionDecision: "allow", ...(host.additionalContext ? { additionalContext: host.additionalContext } : {}) }));
if (verdict.decision === "ask") {
  const askMsg = isRuLocale
    ? `Нужно «да» владельца в Telegram: ${verdict.reason}`
    : `Owner confirmation required in Telegram: ${verdict.reason}`;
  print(out({ permissionDecision: "ask", permissionDecisionReason: askMsg, ...(host.additionalContext ? { additionalContext: host.additionalContext } : {}) }));
}
if (host.additionalContext) print(out({ additionalContext: host.additionalContext }));
print(null);
