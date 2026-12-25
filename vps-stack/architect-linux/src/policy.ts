// The policy gate: what runs freely, what waits for the owner's yes in Telegram, what is refused.
// Rules only restrict: they never grant more than the session already has.
import { realpathSync } from "node:fs";
import { homedir } from "node:os";
import { basename, join, posix, resolve } from "node:path";

export type Decision = "ok" | "ask" | "deny";
export type Verdict = { decision: Decision; reason: string };

export type PolicyContext = {
  cwd: string;
  archHome: string;
  hostingPattern: string;
  spendPattern?: string;
  keychainService: string;
  branch?: (cwd: string) => string;
  ask?: string[]; // which of the owner's five points to ask about; all of them when absent
  stops?: (cmd: "pkill" | "killall", args: string[]) => Proc[] | null; // what it would stop right now; null: can't tell
};
// parent: the parent's command line
export type Proc = { pid: number; name: string; args: string; cwd?: string; parent?: string };

const OK: Verdict = { decision: "ok", reason: "" };
const ask = (reason: string): Verdict => ({ decision: "ask", reason });
const deny = (reason: string): Verdict => ({ decision: "deny", reason });

function worst(a: Verdict, b: Verdict): Verdict {
  const rank = { ok: 0, ask: 1, deny: 2 } as const;
  return rank[b.decision] > rank[a.decision] ? b : a;
}

// ── command line parsing ─────────────────────────────────────────────────────

type Parsed = { commands: string[][]; nested: string[]; piped?: Set<number>; braceTokens?: Set<string> };

// Splits a command line on ; && || | & and newlines, respecting quotes. The contents of $(...) and `...` are
// returned separately so they are checked too.
export function parseShell(src: string): Parsed {
  const commands: string[][] = [];
  const nested: string[] = [];
  const piped = new Set<number>();
  const braceTokens = new Set<string>();
  let cur: string[] = [];
  let tok = "";
  let has = false;
  let tokUnquotedBrace = false;
  let stdinNext = false; // here-string (<<<): the next word is the command's stdin
  const heredocs: { delim: string; strip: boolean; target: string[] }[] = [];
  const push = () => {
    if (has) {
      if (tokUnquotedBrace) braceTokens.add(`${commands.length}:${cur.length}`);
      cur.push(stdinNext ? "\u0000STDIN:" + tok : tok);
      stdinNext = false;
    }
    tok = "";
    has = false;
    tokUnquotedBrace = false;
  };
  let pipedNext = false;
  const end = () => {
    push();
    if (cur.length) {
      if (pipedNext) piped.add(commands.length);
      commands.push(cur);
    }
    cur = [];
    pipedNext = false;
  };
  const readSub = (i: number): [string, number] => {
    // i points just past "$("
    let depth = 1;
    let j = i;
    let q: string | null = null;
    while (j < src.length) {
      const c = src[j];
      if (q) {
        if (c === "\\" && q === '"') j++;
        else if (c === q) q = null;
      } else if (c === "'" || c === '"') q = c;
      else if (c === "(") depth++;
      else if (c === ")" && --depth === 0) break;
      j++;
    }
    return [src.slice(i, j), j];
  };
  for (let i = 0; i < src.length; i++) {
    const c = src[i];
    if (c === "'") {
      const j = src.indexOf("'", i + 1);
      tok += j < 0 ? src.slice(i + 1) : src.slice(i + 1, j);
      has = true;
      i = j < 0 ? src.length : j;
    } else if (c === '"') {
      let j = i + 1;
      while (j < src.length && src[j] !== '"') {
        if (src[j] === "\\" && j + 1 < src.length) {
          const nextCh = src[j + 1];
          if (nextCh === "\n") {
            j += 2;
            continue;
          }
          tok += nextCh === '"' || nextCh === "\\" || nextCh === "$" || nextCh === "`" ? nextCh : "\\" + nextCh;
          j += 2;
          continue;
        }
        if (src[j] === "$" && src[j + 1] === "(") {
          const [inner, k] = readSub(j + 2);
          nested.push(inner);
          tok += "$(" + inner + ")";
          j = k + 1;
          continue;
        }
        if (src[j] === "`") {
          const k = src.indexOf("`", j + 1);
          nested.push(src.slice(j + 1, k < 0 ? undefined : k));
          j = k < 0 ? src.length : k + 1;
          continue;
        }
        tok += src[j++];
      }
      has = true;
      i = j;
    } else if (c === "\\" && i + 1 < src.length) {
      if (src[i + 1] !== "\n") tok += src[i + 1];
      has = true;
      i++;
    } else if (c === "$" && src[i + 1] === '"') {
      // Locale quoting ($"...") — parse identically to double quotes so $"nft" or $"claude-real" cannot bypass rules
      let j = i + 2;
      while (j < src.length && src[j] !== '"') {
        if (src[j] === "\\" && j + 1 < src.length) {
          const nextCh = src[j + 1];
          if (nextCh === "\n") {
            j += 2;
            continue;
          }
          tok += nextCh === '"' || nextCh === "\\" || nextCh === "$" || nextCh === "`" ? nextCh : "\\" + nextCh;
          j += 2;
          continue;
        }
        if (src[j] === "$" && src[j + 1] === "(") {
          const [inner, k] = readSub(j + 2);
          nested.push(inner);
          tok += "$(" + inner + ")";
          j = k + 1;
          continue;
        }
        if (src[j] === "`") {
          const k = src.indexOf("`", j + 1);
          nested.push(src.slice(j + 1, k < 0 ? undefined : k));
          j = k < 0 ? src.length : k + 1;
          continue;
        }
        tok += src[j++];
      }
      has = true;
      i = j;
    } else if (c === "$" && src[i + 1] === "'") {
      // ANSI-C quoting ($'...') — decode escapes so $'\x6e\x66\x74' or $'rm' cannot bypass policy rules
      let j = i + 2;
      while (j < src.length && src[j] !== "'") {
        if (src[j] === "\\" && j + 1 < src.length) {
          const e = src[j + 1];
          if (e === "x") {
            const m = src.slice(j + 2).match(/^[0-9a-fA-F]{1,2}/);
            if (m) {
              tok += String.fromCharCode(parseInt(m[0], 16));
              j += 2 + m[0].length;
              continue;
            }
          } else if (e === "u" || e === "U") {
            const maxLen = e === "u" ? 4 : 8;
            const m = src.slice(j + 2).match(new RegExp(`^[0-9a-fA-F]{1,${maxLen}}`));
            if (m) {
              const cp = parseInt(m[0], 16);
              if (cp >= 0 && cp <= 0x10ffff) tok += String.fromCodePoint(cp);
              j += 2 + m[0].length;
              continue;
            }
          } else if (/[0-7]/.test(e)) {
            const m = src.slice(j + 1).match(/^[0-7]{1,3}/);
            if (m) {
              tok += String.fromCharCode(parseInt(m[0], 8) & 0xff);
              j += 1 + m[0].length;
              continue;
            }
          } else if (e === "c" && j + 2 < src.length) {
            tok += String.fromCharCode(src.charCodeAt(j + 2) & 0x1f);
            j += 3;
            continue;
          } else {
            const map: Record<string, string> = {
              a: "\x07", b: "\b", e: "\x1b", E: "\x1b", f: "\f", n: "\n", r: "\r", t: "\t", v: "\v",
              "\\": "\\", "'": "'", '"': '"', "?": "?",
            };
            tok += map[e] ?? e;
            j += 2;
            continue;
          }
        }
        tok += src[j++];
      }
      has = true;
      i = j;
    } else if (c === "$" && src[i + 1] === "(") {
      const [inner, k] = readSub(i + 2);
      nested.push(inner);
      tok += "$(" + inner + ")";
      has = true;
      i = k;
    } else if (c === "`") {
      const k = src.indexOf("`", i + 1);
      nested.push(src.slice(i + 1, k < 0 ? undefined : k));
      has = true;
      i = k < 0 ? src.length : k;
    } else if (c === "|" && src[i + 1] !== "|") {
      // a pipe: mark the next command as reading stdin, to catch "… | sh"
      end();
      pipedNext = true;
    } else if (c === "\n" && heredocs.length) {
      // heredoc bodies, from the next line to the delimiter line: stdin of their command, not shell commands
      end();
      let j = i + 1;
      for (const h of heredocs) {
        const body: string[] = [];
        while (j < src.length) {
          const e = src.indexOf("\n", j);
          const line = src.slice(j, e < 0 ? src.length : e);
          j = e < 0 ? src.length : e + 1;
          if ((h.strip ? line.replace(/^\t+/, "") : line) === h.delim) break;
          body.push(line);
        }
        h.target.push("\u0000STDIN:" + body.join("\n"));
      }
      heredocs.length = 0;
      i = j - 1;
    } else if (c === ";" || c === "\n" || c === "&" || c === "|") {
      end();
      if ((c === "&" || c === "|") && src[i + 1] === c) i++;
    } else if ((c === "<" || c === ">") && src[i + 1] === "(") {
      // process substitution: <(cmd) / >(cmd) executes cmd in a subshell
      const [inner, k] = readSub(i + 2);
      nested.push(inner);
      tok += c + "(" + inner + ")";
      has = true;
      i = k;
    } else if (c === "<" && src[i + 1] === "<") {
      // heredoc (<<WORD … WORD) and here-string (<<<): the command's stdin, not a file. A shell runs it as commands,
      // an interpreter as code; for other commands it is data (commandRules).
      push();
      i += 2;
      if (src[i] === "<") stdinNext = true;
      else {
        const strip = src[i] === "-";
        if (strip) i++;
        while (src[i] === " " || src[i] === "\t") i++;
        let delim = "";
        while (i < src.length && !/[\s;&|<>()]/.test(src[i])) {
          if (src[i] === "'" || src[i] === '"') {
            const j = src.indexOf(src[i], i + 1);
            delim += src.slice(i + 1, j < 0 ? src.length : j);
            i = j < 0 ? src.length : j + 1;
          } else if (src[i] === "\\") {
            delim += src[i + 1] ?? "";
            i += 2;
          } else delim += src[i++];
        }
        i--;
        heredocs.push({ delim, strip, target: cur });
      }
    } else if (c === ">") {
      // output redirection: mark the target (truncating a file deletes it too); a descriptor before ">" (2>) is not an argument
      if (/^[0-9]$/.test(tok) && has) {
        tok = "";
        has = false;
      } else push();
      const append = src[i + 1] === ">";
      if (append) i++;
      if (src[i + 1] === "&") {
        i++; // 2>&1 is not a file
        while (/[0-9-]/.test(src[i + 1] ?? "")) i++;
      } else {
        while (src[i + 1] === " " || src[i + 1] === "\t") i++;
        tok = append ? "\u0000APPEND:" : "\u0000WRITE:";
        has = true;
      }
    } else if (c === "(" || c === ")" || c === "{" || c === "}") {
      // Preserve Bash array literal assignments (`A=(e0 e1)` / `A+=(e0 e1)`) as one token so array tracking works
      if (c === "(" && has && /^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=$/.test(tok)) {
        let depthP = 1;
        let j = i + 1;
        let arrBody = "(";
        while (j < src.length && depthP > 0) {
          const ch = src[j];
          if (ch === "\\" && j + 1 < src.length) {
            arrBody += ch + src[j + 1];
            j += 2;
          } else if (ch === "'") {
            const e = src.indexOf("'", j + 1);
            arrBody += src.slice(j, e < 0 ? src.length : e + 1);
            j = e < 0 ? src.length : e + 1;
          } else if (ch === '"') {
            arrBody += '"';
            j++;
            while (j < src.length && src[j] !== '"') {
              if (src[j] === "\\" && j + 1 < src.length) {
                arrBody += src[j] + src[j + 1];
                j += 2;
              } else if (src[j] === "$" && src[j + 1] === "(") {
                const [inner, k] = readSub(j + 2);
                nested.push(inner);
                arrBody += "$(" + inner + ")";
                j = k + 1;
              } else if (src[j] === "`") {
                const k = src.indexOf("`", j + 1);
                nested.push(src.slice(j + 1, k < 0 ? undefined : k));
                arrBody += src.slice(j, k < 0 ? src.length : k + 1);
                j = k < 0 ? src.length : k + 1;
              } else {
                arrBody += src[j++];
              }
            }
            if (j < src.length) {
              arrBody += '"';
              j++;
            }
          } else if (ch === "$" && src[j + 1] === "(") {
            const [inner, k] = readSub(j + 2);
            nested.push(inner);
            arrBody += "$(" + inner + ")";
            j = k + 1;
          } else if (ch === "`") {
            const k = src.indexOf("`", j + 1);
            nested.push(src.slice(j + 1, k < 0 ? undefined : k));
            arrBody += src.slice(j, k < 0 ? src.length : k + 1);
            j = k < 0 ? src.length : k + 1;
          } else {
            if (ch === "(") depthP++;
            else if (ch === ")") depthP--;
            arrBody += ch;
            j++;
          }
        }
        tok += arrBody;
        i = j - 1;
      } else if (c === "(" || c === ")") {
        end();
      } else if (c === "{") {
        const next = src[i + 1] ?? "";
        if (!has && (!next || /[\s;\n]/.test(next))) {
          end();
        } else {
          if (!tok.endsWith("$")) tokUnquotedBrace = true;
          tok += c;
          has = true;
        }
      } else {
        if (!has) end();
        else {
          tok += c;
          has = true;
        }
      }
    } else if (c === " " || c === "\t") {
      push();
    } else if (c === "#" && !has) {
      const j = src.indexOf("\n", i);
      i = j < 0 ? src.length : j - 1;
    } else {
      tok += c;
      has = true;
    }
  }
  end();
  return { commands, nested, piped, braceTokens };
}

const WRAPPERS = new Set([
  "sudo", "nohup", "time", "exec", "command", "builtin", "caffeinate", "stdbuf", "unbuffer",
  "setsid", "ionice", "chrt", "taskset", "strace", "ltrace", "busybox", "unshare", "nsenter", "runuser",
]);

const WRAPPER_ARG_FLAGS: Record<string, RegExp> = {
  sudo: /^-(u|g|C|D|h|p|r|t|T|U|R)$/,
  runuser: /^-(u|g|G|s)$/,
  exec: /^-a$/,
  caffeinate: /^-(t|w)$/,
  stdbuf: /^-(i|o|e)$/,
  ionice: /^-(c|n|p|P|u)$/,
  chrt: /^-p$/,
  taskset: /^-p$/,
  strace: /^-(o|e|p|u|s|S|P|E|I|a|b|X)$/,
  ltrace: /^-(o|e|p|u|s|S|P|E|I|a|b|X)$/,
  unshare: /^-(S|G|R|w)$/,
  nsenter: /^-(t|S|G|r|w)$/,
};

// Strips prefixes: VAR=1, env (-C/--chdir, -S/--split-string, VAR=1), sudo (-D), unshare/nsenter (-w), nice, timeout, flock, etc.
function stripPrefixesWithCwd(
  t: string[],
  startCwd: string,
): { rest: string[]; cwd: string; dynamicChdir: boolean; splitStrings: string[]; assigns: Array<[string, string]> } {
  const arr = [...t];
  let i = 0;
  let cwd = startCwd;
  let dynamicChdir = false;
  const splitStrings: string[] = [];
  const assigns: Array<[string, string]> = [];
  let splitCount = 0;
  const recordAssign = (tok: string) => {
    const m = tok.match(/^([A-Za-z_][A-Za-z0-9_]*)=(.*)$/);
    if (m) assigns.push([m[1], m[2]]);
  };
  const applyChdir = (chdir: string) => {
    if (!chdir) return;
    if (/[$`\u0000]/.test(chdir)) {
      dynamicChdir = true;
      return;
    }
    const exp = chdir === "~" ? homedir() : chdir.startsWith("~/") ? join(homedir(), chdir.slice(2)) : chdir;
    cwd = posix.resolve(cwd, exp);
  };
  const spliceSplitString = (payload: string) => {
    if (!payload) return;
    // Decode GNU `env -S` space/tab/newline escapes (`\_`, `\s`, `\t`, `\n`, `\\`)
    const normPayload = payload.replace(/\\([_stn\\])/g, (_m, c) =>
      c === "\\" ? "\\\\" : c === "_" || c === "s" ? " " : c === "t" ? "\t" : "\n",
    );
    splitStrings.push(normPayload);
    if (splitCount >= 4) return;
    splitCount++;
    const parsed = parseShell(normPayload);
    const extra = (parsed.commands[0] ?? []).filter((tok) => !tok.startsWith("\u0000"));
    if (extra.length) arr.splice(i, 0, ...extra);
  };
  while (i < arr.length) {
    const w = arr[i];
    const b = basename(w);
    if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(w)) {
      recordAssign(w);
      i++;
    } else if (WRAPPERS.has(b)) {
      const argFlags = WRAPPER_ARG_FLAGS[b];
      i++;
      while (i < arr.length && arr[i].startsWith("-")) {
        const arg = arr[i];
        if (arg === "--") {
          i++;
          break;
        }
        if (b === "sudo") {
          if (arg === "-D" || arg === "--chdir") {
            applyChdir(arr[i + 1] ?? "");
            i += 2;
            continue;
          }
          if (arg.startsWith("--chdir=")) {
            applyChdir(arg.slice(8));
            i++;
            continue;
          }
          const sudoD = arg.match(/^-[nEHPSbeikKlsVvA]*D(.*)$/);
          if (sudoD) {
            if (sudoD[1]) {
              applyChdir(sudoD[1]);
              i++;
            } else {
              applyChdir(arr[i + 1] ?? "");
              i += 2;
            }
            continue;
          }
        } else if (b === "unshare" || b === "nsenter") {
          if (arg === "-w" || arg === "--wd") {
            applyChdir(arr[i + 1] ?? "");
            i += 2;
            continue;
          }
          if (arg.startsWith("--wd=")) {
            applyChdir(arg.slice(5));
            i++;
            continue;
          }
          const nsW = arg.match(/^-[A-Za-z]*w(.*)$/);
          if (nsW) {
            if (nsW[1]) {
              applyChdir(nsW[1]);
              i++;
            } else {
              applyChdir(arr[i + 1] ?? "");
              i += 2;
            }
            continue;
          }
        }
        // Only consume the next token when this specific wrapper flag genuinely takes a separate argument
        if (argFlags && argFlags.test(arg)) {
          i += 2;
        } else {
          i++;
        }
      }
      if ((b === "chrt" || b === "taskset") && i < arr.length && /^[0-9a-fx,:-]+$/i.test(arr[i])) i++;
    } else if (b === "flock") {
      i++;
      while (i < arr.length && arr[i].startsWith("-")) {
        if (/^-(w|E|-wait|-timeout|-conflict-exit-code)$/.test(arr[i])) i += 2;
        else i++;
      }
      if (i < arr.length) i++; // lockfile or fd
      if (arr[i] === "-c") i++;
    } else if (b === "env") {
      i++;
      while (i < arr.length && (arr[i].startsWith("-") || /^[A-Za-z_][A-Za-z0-9_]*=/.test(arr[i]))) {
        const arg = arr[i];
        if (arg === "--") {
          i++;
          break;
        }
        if (/^[A-Za-z_][A-Za-z0-9_]*=/.test(arg)) {
          recordAssign(arg);
          i++;
          continue;
        }
        if (arg === "--chdir") {
          applyChdir(arr[i + 1] ?? "");
          i += 2;
        } else if (arg.startsWith("--chdir=")) {
          applyChdir(arg.slice(8));
          i++;
        } else if (arg === "--split-string") {
          const payload = arr[i + 1] ?? "";
          i += 2;
          spliceSplitString(payload);
        } else if (arg.startsWith("--split-string=")) {
          const payload = arg.slice(15);
          i++;
          spliceSplitString(payload);
        } else if (/^--(?:unset|argv0)$/.test(arg)) {
          i += 2;
        } else if (arg.startsWith("--")) {
          i++;
        } else {
          // Combined short flags like `-iC /etc`, `-iC/etc`, `-S "cmd ..."`, `-iS "cmd ..."`, `-uFOO`, `-0`
          const sm = arg.match(/^-[i0v]*([uCSa])(.*)$/);
          if (sm) {
            const flag = sm[1];
            const glued = sm[2];
            if (glued) {
              i++;
              if (flag === "C") applyChdir(glued);
              else if (flag === "S") spliceSplitString(glued);
            } else {
              const nextVal = arr[i + 1] ?? "";
              i += 2;
              if (flag === "C") applyChdir(nextVal);
              else if (flag === "S") spliceSplitString(nextVal);
            }
          } else {
            i++;
          }
        }
      }
    } else if (b === "nice") {
      i++;
      if (arr[i] === "-n") i += 2;
      else if (arr[i]?.startsWith("-")) i++;
    } else if (b === "timeout" || b === "gtimeout") {
      i++;
      while (i < arr.length && arr[i].startsWith("-")) {
        if (arr[i] === "--") {
          i++;
          break;
        }
        if (/^-(s|k|-signal|-kill-after)$/.test(arr[i])) i += 2;
        else i++;
      }
      i++; // the duration
    } else break;
  }
  return { rest: arr.slice(i), cwd, dynamicChdir, splitStrings, assigns };
}

export function stripPrefixes(t: string[]): string[] {
  return stripPrefixesWithCwd(t, "/").rest;
}

// ── rules ────────────────────────────────────────────────────────────────────

const SAFE_RM =
  /^(\.\/)?((dist|build|out|\.cache|coverage|test-results|playwright-report|node_modules|tmp|\.tmp|artifacts|\.next|\.astro|\.turbo|\.parcel-cache|__pycache__|\.pytest_cache|\.venv-tmp)(\/|$))|^(\/tmp\/|\/private\/tmp\/|\/private\/var\/folders\/|\$TMPDIR\/|\$\{TMPDIR\}\/|\$CLAUDE_JOB_DIR\/tmp\/|\$\{CLAUDE_JOB_DIR\}\/tmp\/)|^(~|\/Users\/[^/]+)\/\.claude\/jobs\/[\w-]+\/tmp(\/|$)|\.pyc$/;
// Temp folders, as in SAFE_RM: the system's, Claude Code's and a background session's own
const TEMP = /^(\/tmp\/|\/private\/tmp\/|\/private\/var\/folders\/|\$TMPDIR\/|\$\{TMPDIR\}\/|\$CLAUDE_JOB_DIR\/tmp\/|\$\{CLAUDE_JOB_DIR\}\/tmp\/)|^(~|\/Users\/[^/]+)\/\.claude\/jobs\/[\w-]+\/tmp(\/|$)/;

// Inline code in another language (python3 -c, node -e, python3 - <<EOF): ask only about deleting and the owner's
// business inside it (push, merge, deploy, email). Writing files, network and running programs are ordinary research
// and build work that shouldn't need a button each time.
const CODE_DELETES = /\b(unlink|rmtree|rmSync|rmdirSync|rimraf|unlinkSync|removedirs)\b|\bos\.(remove|rmdir|truncate)\b|\.(unlink|rmdir)\(|\bfs\.(promises\.)?(rm|unlink|truncate)\w*|\bFile\.(delete|unlink)\b/;
const CODE_OWNER_DEEDS = /\brm\s+-[a-zA-Z]*[rf]|\bgit\s+push\b|\bgh\s+pr\s+merge\b|\b(deploy|publish)\b|\bscp\b|\brsync\b|\|\s*(ba|z)?sh\b/;
const CODE_MAILS = /\bsendmail\b|\bsmtplib\b/;

const DEPLOY_SCRIPT = /(^|\/)(ship|deploy|publish|release)([\w.-]*)?(\.(sh|py|mjs|cjs|js|ts))?$/i;
const DEPLOY_WORD = /^(deploy|publish|release|ship)([:_-]\w*)?$|(^|[:_-])(deploy|publish|release|ship)$/i;
const INTERPRETERS = new Set(["bash", "sh", "zsh", "dash", "fish", "python", "python3", "node", "bun", "deno", "ruby", "perl", "tsx", "ts-node"]);

const GIT_EXEC_KEY = /^(core\.(sshcommand|pager|editor|fsmonitor|hookspath|askpass)|credential\.|diff\.external|gpg\.|sequence\.editor|filter\.|merge\.[^=]*\.driver|diff\.[^=]*\.(textconv|command)|uploadpack\.packobjectshook|protocol\.ext\.allow)/i;
function gitRules(t: string[], ctx: PolicyContext): Verdict {
  // skip git's global options: -C <path>, -c <k=v>, --git-dir=…, --no-pager
  let i = 1;
  let cwd = ctx.cwd;
  while (i < t.length && t[i].startsWith("-")) {
    if (t[i] === "-C") {
      cwd = t[i + 1] ?? cwd;
      i += 2;
    } else if (t[i] === "-c") {
      // a setting that runs a program (core.sshCommand, core.pager…) would run it past the gate;
      // core.hooksPath=/dev/null only turns hooks off
      if (GIT_EXEC_KEY.test(t[i + 1] ?? "") && !/^core\.hookspath=\/dev\/null$/i.test(t[i + 1] ?? "")) return ask("git запускает программу из своей настройки");
      i += 2;
    } else i++;
  }
  const sub = t[i];
  const args = t.slice(i + 1);
  const branch = () => (ctx.branch ? ctx.branch(cwd) : "");
  // git's built-in commands (git --list-cmds=main) minus those that email people, rewrite history, prune unreachable
  // objects, hand out secrets or start a server. An unknown name may be an alias hiding a push.
  const KNOWN = new Set(["add", "am", "annotate", "apply", "archive", "backfill", "bisect", "blame", "branch", "bugreport", "bundle", "cat-file", "check-attr", "check-ignore", "check-mailmap", "check-ref-format", "checkout", "cherry", "cherry-pick", "clean", "clone", "column", "commit", "commit-graph", "commit-tree", "config", "count-objects", "describe", "diagnose", "diff", "diff-files", "diff-index", "diff-pairs", "diff-tree", "difftool", "fetch", "flow", "fmt-merge-msg", "for-each-ref", "format-patch", "fsck", "fsck-objects", "gc", "get-tar-commit-id", "grep", "hash-object", "help", "history", "index-pack", "init", "interpret-trailers", "last-modified", "lfs", "log", "ls-files", "ls-remote", "ls-tree", "mailinfo", "mailsplit", "merge", "merge-base", "merge-file", "merge-tree", "mktag", "mktree", "multi-pack-index", "mv", "name-rev", "notes", "pack-objects", "pack-refs", "patch-id", "pull", "push", "range-diff", "read-tree", "rebase", "reflog", "refs", "remote", "repack", "replay", "repo", "rerere", "reset", "restore", "rev-list", "rev-parse", "revert", "rm", "shortlog", "show", "show-branch", "show-index", "show-ref", "sparse-checkout", "stash", "status", "stripspace", "submodule", "subtree", "switch", "symbolic-ref", "tag", "unpack-file", "unpack-objects", "update-index", "update-ref", "var", "verify-commit", "verify-pack", "verify-tag", "version", "whatchanged", "worktree", "write-tree"]);
  if (sub === "config" && args.some((a) => /^alias\./.test(a))) return ask("git-алиас может скрывать push или удаление");
  if (sub && !sub.startsWith("-") && !KNOWN.has(sub)) return ask(`git ${sub} — неизвестная подкоманда (алиас?)`);
  if (sub === "push") {
    if (args.some((a) => ["--force", "-f", "--force-with-lease", "--force-if-includes", "--delete", "-d", "--mirror", "--prune"].includes(a) || a.startsWith("--force-with-lease=")))
      return ask("push с перезаписью или удалением на GitHub");
    if (args.some((a) => a === "--all" || a === "--tags")) return ask("push всех веток или тегов — может запустить выкладку");
    const pos = args.filter((a) => !a.startsWith("-"));
    const refs = pos.slice(1);
    if (refs.some((r) => r.startsWith("+") || r.startsWith(":"))) return ask("push с перезаписью или удалением на GitHub");
    if (refs.some((r) => /(^|:|\/)(main|master)$/.test(r))) return ask("push в main — это выкладка");
    if (!refs.length && ["main", "master"].includes(branch())) return ask("push в main — это выкладка");
    // "git push origin HEAD" from main is a push to main
    if (refs.some((r) => /^(HEAD|@)$/.test(r)) && ["main", "master"].includes(branch())) return ask("push в main — это выкладка");
    return OK;
  }
  if (sub === "branch" && args.some((a) => ["-D", "-d", "--delete"].includes(a))) return ask("удаление ветки");
  if (sub === "tag" && args.some((a) => ["-d", "--delete"].includes(a))) return ask("удаление тега");
  if (sub === "clean" && args.some((a) => /^-[a-zA-Z]*f/.test(a) || a === "--force")) return ask("git clean удаляет файлы без возврата");
  if (sub === "reset" && args.includes("--hard") && ["main", "master"].includes(branch())) return ask("жёсткий сброс main");
  return OK;
}

function ghRules(t: string[], raw: string): Verdict {
  const [, a, b] = t;
  if (!a) return OK;
  if ((a === "pr" && b === "merge") || (a === "workflow" && (b === "run" || b === "enable")) || (a === "run" && b === "rerun"))
    return ask(`gh ${a} ${b} — выкладка или запуск конвейера`);
  if (a === "release" && ["create", "delete", "upload", "edit", "delete-asset"].includes(b)) return ask(`gh release ${b} — выпуск`);
  if (a === "repo" && ["delete", "archive", "rename", "edit", "create", "transfer"].includes(b)) return ask(`gh repo ${b} — меняет репозитории`);
  if ((a === "secret" || a === "variable") && ["set", "delete", "remove"].includes(b)) return ask(`gh ${a} ${b} — секреты и переменные GitHub`);
  if (a === "api") {
    // rendering Markdown (POST /markdown) changes nothing on GitHub
    if (/^\/?markdown(\/raw)?$/.test(b ?? "")) return OK;
    const method = raw.match(/(?:-X|--method)[\s=]*([A-Za-z]+)/)?.[1]?.toUpperCase();
    const implicitPost = /\s(-f|-F|--field|--raw-field|--input)\b/.test(raw);
    if ((method && method !== "GET") || (!method && implicitPost)) return ask("запись через GitHub API");
  }
  return OK;
}

function curlRules(t: string[], raw: string, hosting: RegExp): Verdict {
  const urls = t.filter((x) => /^[a-z]+:\/\//i.test(x) || /^[\w.-]+\.[a-z]{2,}(\/|$)/i.test(x));
  const toHosting = urls.some((u) => hosting.test(u));
  const upload = t.some((x) => ["-T", "--upload-file"].includes(x)) || urls.some((u) => /^s?ftps?:\/\//i.test(u));
  const method = raw.match(/(?:-X|--request)[\s=]*([A-Za-z]+)/)?.[1]?.toUpperCase();
  const sendsFile = /(\s-d\s*@|\s--data(-binary|-raw|-urlencode)?[\s=]+@|\s-F\s*\S+=@|\s--form[\s=]+\S+=@)/.test(raw);
  if (toHosting && (upload || (method && method !== "GET" && method !== "HEAD"))) return deny("прямая запись на хостинг запрещена — выкладка только конвейерами репозиториев");
  if (upload || sendsFile) {
    if (urls.every((u) => /^(https?:\/\/)?(localhost|127\.0\.0\.1|\[::1\])([:/]|$)/i.test(u))) return OK;
    return ask("отправка файла с Mac наружу");
  }
  if (urls.some((u) => /api\.github\.com/i.test(u)) && method && !["GET", "HEAD"].includes(method)) return ask("запись через GitHub API");
  return OK;
}

function deployCli(cmd: string, t: string[]): Verdict {
  const args = t.slice(1);
  const has = (...w: string[]) => w.some((x) => args.includes(x));
  switch (cmd) {
    case "vercel":
      return has("--prod", "deploy", "promote", "rollback", "remove", "rm") ? ask("выкладка через Vercel") : OK;
    case "netlify":
      return has("deploy") ? ask("выкладка через Netlify") : OK;
    case "firebase":
      return has("deploy") ? ask("выкладка через Firebase") : OK;
    case "wrangler":
      return has("deploy", "publish", "delete") ? ask("выкладка через Cloudflare") : OK;
    case "fly":
    case "flyctl":
      return has("deploy", "destroy") ? ask("выкладка через Fly") : OK;
    case "gcloud":
      return has("deploy") || args.includes("delete") ? ask("выкладка или удаление в Google Cloud") : OK;
    case "heroku":
      return args.some((a) => /^(releases:rollback|apps:destroy|container:release)/.test(a)) ? ask("выкладка через Heroku") : OK;
    case "docker":
      return has("push") ? ask("публикация образа Docker") : OK;
    case "terraform":
    case "tofu":
      return has("apply", "destroy", "import") ? ask("изменение инфраструктуры") : OK;
    case "kubectl":
      return has("apply", "delete", "rollout", "scale", "replace", "patch") ? ask("изменение кластера") : OK;
    case "helm":
      return has("install", "upgrade", "uninstall", "rollback", "delete") ? ask("изменение кластера") : OK;
    case "aws":
      // new machines and resources ("aws ec2 run-instances") cost money
      if (args.some((a) => /^(run-instances|start-instances|request-spot-|purchase-|allocate-|create-(?!invalidation))/.test(a))) return ask("создание ресурсов в AWS — это траты");
      return args[0] === "s3" && ["cp", "sync", "mv", "rm", "rb"].includes(args[1] ?? "") ? ask("запись в облачное хранилище") : args.some((a) => /^(delete|terminate|create-invalidation|put)/.test(a)) ? ask("изменение в AWS") : OK;
  }
  return OK;
}

// osascript: `do shell script "…"` runs /bin/sh, so it goes through the same rules, or a push to main, rm or reading
// the token would pass without a button. A command assembled from parts can't be parsed, so ask; the same for
// controlling Terminal (closing or typing into tabs) and keystrokes.
function osascriptRules(t: string[], ctx: PolicyContext, depth: number): Verdict {
  const code = t
    .slice(1)
    .filter((x, k, a) => a[k - 1] === "-e")
    .join("\n");
  if (!code) return t.slice(1).some((x) => !x.startsWith("-")) ? ask("скрипт AppleScript из файла — что в нём, не видно") : OK;
  let v: Verdict = OK;
  for (const m of code.matchAll(/do (?:shell )?script\s+("(?:[^"\\]|\\.)*"|[^\s"])/gi)) {
    if (!m[1].startsWith('"') || /^"[^"]*"\s*&/.test(code.slice(m.index! + m[0].length - m[1].length))) v = worst(v, ask("osascript запускает команду, собранную из частей, — что именно, не видно"));
    else if (depth < 4) v = worst(v, classifyBashDepth(m[1].slice(1, -1).replace(/\\(["\\])/g, "$1"), ctx, depth + 1));
  }
  if (/doShellScript/.test(code)) v = worst(v, ask("osascript запускает команду оболочки — что именно, не видно"));
  // listing windows is fine; opening, closing or typing would disturb sessions
  if (/application\s+"(Terminal|iTerm2?)"/i.test(code) && /\b(do script|close|quit|set|delete|keystroke|key code|activate|launch|make new|reopen|run)\b/i.test(code)) v = worst(v, ask("управление Терминалом — может закрыть или потревожить сессии"));
  if (/"System Events"/i.test(code) && /\b(keystroke|key code|click)\b/i.test(code)) v = worst(v, ask("нажатия клавиш через System Events"));
  return v;
}

// parseShell marks redirection targets and stdin (heredoc, here-string); here they are split from the arguments
function split(t0: string[]) {
  const writes: string[] = [];
  const appends: string[] = [];
  const stdin: string[] = [];
  const t: string[] = [];
  for (const x of t0) {
    if (x.startsWith("\u0000WRITE:")) writes.push(x.slice(7));
    else if (x.startsWith("\u0000STDIN:")) stdin.push(x.slice(7));
    else if (x.startsWith("\u0000APPEND:")) appends.push(x.slice(8));
    else t.push(x);
  }
  return { t, writes, appends, stdin: stdin.join("\n") };
}

// Where a session doesn't write without asking: login and autostart (keys, shell profiles, launch agents), settings of
// Claude Code and other programs, secrets, system folders, and the architect's own folder (writing its state would
// impersonate the owner). Everything else is ordinary work: sessions may do anything except delete, push to main,
// deploy, spend money or email people.
const SENSITIVE_TARGET =
  /(^|\/)\.(ssh|gnupg|aws|config|docker|kube)(\/|$)|(^|\/)\.claude\/(settings[\w.-]*\.json$|CLAUDE\.md$|keybindings\.json$|hooks|plugins|agents|commands|skills|\.credentials)|(^|\/)\.claude\.json$|(^|\/)\.(vscode-server|cursor-server)\/data\/Machine\/settings\.json$|(^|\/)\.architect\/config\.local\.json$|authorized_keys|id_(rsa|ed25519|ecdsa)|(^|\/)\.(zshrc|zprofile|zshenv|zlogin|zlogout|bashrc|bash_profile|profile|login|netrc|npmrc|pypirc|gitconfig)$|(^|\/)Library\/(LaunchAgents|LaunchDaemons|Keychains)(\/|$)|(^|\/)(etc|lib)\/(systemd|nftables|sysctl|cc-hygiene|architect-secrets|ssh|sudoers)(\/|\.| |$)|(^|\/)\.config\/systemd(\/|$)|^\/(private\/)?(etc|Library|System|usr|bin|sbin|opt\/frontier)\/|cc-hygiene/;
// Keys, certificates and .env: in the session's folder or a temp folder they are its own (a test key, a downloaded
// certificate); elsewhere they may be someone's live secrets
const SECRET_FILE = /(^|\/)\.env(\.\w+)?$|\.(pem|key|p12)$/;
function normArgForms(rawArg: string, cwd: string, effectiveCwd = cwd): string[] {
  const out = new Set<string>([rawArg]);
  const seeds = [rawArg];
  const eq = rawArg.indexOf("=");
  if (eq > 0 && eq < rawArg.length - 1) seeds.push(rawArg.slice(eq + 1));
  for (let s of seeds) {
    if (!s) continue;
    out.add(s);
    if (/^file:\/\//i.test(s)) {
      s = s.replace(/^file:\/\/(?:localhost)?/i, "");
      if (s) {
        out.add(s);
        try {
          const dec = decodeURIComponent(s);
          if (dec && dec !== s) {
            s = dec;
            out.add(s);
          }
        } catch {}
      }
    }
    if (/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\//.test(s)) continue;
    const expanded = s === "~" ? homedir() : s.startsWith("~/") ? join(homedir(), s.slice(2)) : s;
    out.add(expanded);
    if (expanded.includes("/") || expanded === ".." || expanded === ".") {
      out.add(posix.normalize(expanded));
    }
    for (const base of new Set([cwd, effectiveCwd])) {
      if (!base) continue;
      if (
        !expanded.startsWith("/") &&
        (expanded.includes("/") ||
          expanded === ".." ||
          /[*?[]/.test(base) ||
          /^\/(etc|var\/lib\/architect|usr\/local)|\/(\.claude|\.architect|\.ssh)(\/|$)/.test(base))
      ) {
        out.add(posix.resolve(base, expanded));
      }
    }
  }
  return Array.from(out);
}

function targetVerdict(w: string, ctx: PolicyContext, what: "перезапись" | "дописывание", effectiveCwd = ctx.cwd): Verdict {
  if (/^\/dev\/(null|stdout|stderr|tty)$|^&?[0-9]$/.test(w)) return OK;
  const forms = normArgForms(w, ctx.cwd, effectiveCwd);
  const homeForGlob = homedir();
  if (
    forms.some(
      (f) =>
        /\/etc\/architect-secrets|\/etc\/cc-hygiene|\/etc\/nftables|\/etc\/claude-code|\/usr\/local\/bin\/cc-hygiene|\/usr\/local\/lib\/frontier/.test(f) ||
        (/[*?[]/.test(f) && globCanMatchProtected(f, homeForGlob)),
    )
  )
    return deny(`${what} защищённого периметра VPS запрещено`);
  if (forms.some((f) => SENSITIVE_TARGET.test(f))) return ask(`${what} служебного файла`);
  const abs = w.startsWith("~") ? join(homedir(), w.slice(1)) : resolve(effectiveCwd, w);
  if (SECRET_FILE.test(w) && !TEMP.test(w) && !TEMP.test(abs) && ![ctx.cwd, real(ctx.cwd)].some((r) => abs.startsWith(`${r}/`))) return ask(`${what} служебного файла`);
  if (ctx.cwd !== ctx.archHome && (abs === ctx.archHome || abs.startsWith(ctx.archHome + "/"))) return ask("запись в папку архитектора");
  return OK;
}

// Commands for which a heredoc body is plain data: text for cat or grep, a commit message
const STDIN_DATA = new Set(["cat", "tee", "grep", "egrep", "fgrep", "rg", "sed", "awk", "head", "tail", "wc", "sort", "uniq", "cut", "tr", "jq", "yq", "column", "base64", "pbcopy", "git", "gh"]);

// A session stops its own helpers by name (a screen recording, its dev server) without asking. A name or a pattern says
// little (pkill matches a regex, -f the whole command line, which for a session holds its task), so the gate looks at
// what it would stop right now and asks when that is Claude Code, the host, a shell, Terminal or macOS, a process of
// another folder, or can't be told.
const SYSTEM_PROC = /^(launchd|loginwindow|WindowServer|Finder|Dock|SystemUIServer|Terminal|iTerm2|login|sshd?|tmux|zsh|bash|sh|dash|fish)$/;
const isClaude = (args: string) => /^(\S*\/)?claude(\s|$)/.test(args) || /claude-code|claude-agent-sdk/.test(args);
function stopRule(cmd: "pkill" | "killall", args: string[], ctx: PolicyContext): Verdict {
  const hits = args.some((x) => !x || /[$`]/.test(x)) ? null : ctx.stops?.(cmd, args); // the shell would change the words
  if (!hits) return ask("массовая остановка процессов");
  // parent: a Claude Code process's own tools and MCP servers
  if (hits.some((p) => isClaude(p.args) || isClaude(p.parent ?? "") || p.args.includes(ctx.archHome) || SYSTEM_PROC.test(p.name))) return ask("остановка сессий Claude Code, хоста или macOS");
  const roots = [ctx.cwd, real(ctx.cwd)];
  // a helper it started in a temp folder (a preview server in its job folder) is its own too
  if (hits.some((p) => !p.cwd || !(roots.some((r) => p.cwd === r || p.cwd!.startsWith(`${r}/`)) || TEMP.test(`${p.cwd}/`)))) return ask("остановка процессов вне папки сессии");
  return OK;
}
const real = (p: string) => {
  try {
    return realpathSync(p);
  } catch {
    return p;
  }
};

function canonicalProtectedVpsPaths(homeDir: string): string[] {
  const homes = Array.from(new Set(["/home/claude", homeDir]));
  const out = [
    "/etc/architect-secrets",
    "/etc/architect-secrets/hook.secret",
    "/etc/architect-secrets/telegram-bot.token",
    "/etc/architect-secrets/owner.json",
    "/etc/architect-secrets/pair.json",
    "/etc/cc-hygiene",
    "/etc/cc-hygiene/config.env",
    "/etc/cc-hygiene/expected.env",
    "/etc/nftables.conf",
    "/etc/claude-code",
    "/etc/claude-code/managed-settings.json",
    "/etc/claude-code/worker-settings.json",
    "/etc/shadow",
    "/etc/sudoers",
    "/usr/local/bin/cc-hygiene",
    "/usr/local/lib/frontier",
    "/usr/local/lib/frontier/claude-real",
    "/var/lib/architect",
  ];
  for (const h of homes) {
    out.push(
      `${h}/.architect/state`,
      `${h}/.architect/state/hook-secret`,
      `${h}/.architect/config.local.json`,
      `${h}/.claude/settings.json`,
      `${h}/.claude/.credentials.json`,
      `${h}/.claude.json`,
      `${h}/.ssh/id_ed25519_github`,
      `${h}/.ssh/id_ed25519`,
      `${h}/.ssh/id_rsa`,
      `${h}/.ssh/id_ecdsa`,
    );
  }
  return out;
}

const UNEXPANDED_SECRET_SUFFIX_RE =
  /(?:^|\/)(?:architect-secrets|cc-hygiene|hook\.secret|telegram-bot\.token|hook-secret|\.credentials\.json|claude-real|id_ed25519_github|managed-settings\.json|nftables\.conf)(?:\/|$)|(?:^|\/)(?:\.architect\/state|\.claude\/settings[\w.-]*\.json|claude-code\/worker-settings\.json|\.ssh\/id_(?:rsa|ed25519|ecdsa))(?:\/|$)/;

function globCanMatchProtected(globForm: string, homeDir: string): boolean {
  if (!globForm || !globForm.startsWith("/") || !/[*?[]/.test(globForm)) return false;
  let rx = "";
  for (let i = 0; i < globForm.length; i++) {
    const ch = globForm[i];
    if (ch === "*") {
      rx += "[^/]*";
    } else if (ch === "?") {
      rx += "[^/]";
    } else if (ch === "[") {
      const end = globForm.indexOf("]", i + 1);
      if (end > i + 1) {
        let cls = globForm.slice(i + 1, end);
        if (cls.startsWith("!")) cls = "^" + cls.slice(1);
        rx += `[${cls.replace(/\\/g, "\\\\")}]`;
        i = end;
      } else {
        rx += "\\[";
      }
    } else if (/[.+^${}()|\\]/.test(ch)) {
      rx += "\\" + ch;
    } else {
      rx += ch;
    }
  }
  let re: RegExp;
  try {
    re = new RegExp(`^${rx}$`);
  } catch {
    return false;
  }
  return canonicalProtectedVpsPaths(homeDir).some((p) => re.test(p));
}

function commandRules(
  t0: string[],
  ctx: PolicyContext,
  hosting: RegExp,
  depth: number,
  piped = false,
  effectiveCwd = ctx.cwd,
  scopeVars?: Map<string, string>,
): Verdict {
  const { t: t1, writes, appends, stdin } = split(t0);
  const { rest: t, cwd: cmdCwd, dynamicChdir, splitStrings, assigns } = stripPrefixesWithCwd(t1, effectiveCwd);
  let v: Verdict = OK;
  const cmdVars = new Map<string, string>(scopeVars ?? []);
  if (assigns.length) {
    const assignVals: string[] = [];
    for (const [k, rawV] of assigns) {
      const expV = expandParamWord(rawV, cmdVars)[0] ?? rawV;
      if (!/[$`]/.test(expV)) {
        cmdVars.set(k, expV);
        assignVals.push(expV);
      }
    }
    const probes = [...assignVals, assignVals.join(""), assignVals.join("/")];
    const cap = Math.min(assignVals.length, 12);
    for (let ai = 0; ai < cap; ai++) {
      for (let bi = 0; bi < cap; bi++) {
        if (ai !== bi) {
          probes.push(assignVals[ai] + assignVals[bi], assignVals[ai] + "/" + assignVals[bi]);
        }
      }
    }
    if (probes.some((p) => p && normArgForms(p, ctx.cwd, cmdCwd).some((f) => VPS_ASSIGN_DENY_RE.test(f)))) {
      v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
    }
  }
  if (splitStrings.length && depth < 4) {
    for (const ss of splitStrings) {
      v = worst(v, classifyBashDepth(ss, { ...ctx, cwd: cmdCwd }, depth + 1, cmdVars));
    }
  }
  if (dynamicChdir) {
    if (t.some((x) => /(?:hook\.secret|telegram-bot\.token|config\.env|\.credentials\.json|managed-settings\.json|worker-settings\.json|claude-real|architect-secrets|cc-hygiene|nftables\.conf)/i.test(x))) {
      v = worst(v, deny("доступ к секретам периметра через env -C с подстановкой запрещён"));
    } else {
      v = worst(v, ask("смена рабочей папки env -C через подстановку"));
    }
  }
  const extraCwds: string[] = [];
  if (basename(t[0] ?? "") === "tar") {
    for (let ti = 1; ti < t.length; ti++) {
      const a = t[ti];
      let dVal = "";
      if (a === "-C" || a === "--directory") {
        dVal = t[ti + 1] ?? "";
        ti++;
      } else if (a.startsWith("--directory=")) {
        dVal = a.slice(12);
      } else if (a.startsWith("-C") && a.length > 2) {
        dVal = a.slice(2);
      }
      if (dVal) {
        if (/[$`\u0000]/.test(dVal)) {
          v = worst(v, ask("смена рабочей папки tar -C через подстановку"));
        } else {
          const expD = dVal === "~" ? homedir() : dVal.startsWith("~/") ? join(homedir(), dVal.slice(2)) : dVal;
          extraCwds.push(posix.resolve(cmdCwd, expD));
        }
      }
    }
  }
  const formsOf = (x: string) => {
    const out = new Set(normArgForms(x, ctx.cwd, cmdCwd));
    for (const ec of extraCwds) {
      for (const f of normArgForms(x, ctx.cwd, ec)) out.add(f);
    }
    return Array.from(out);
  };
  // environment variables through which git runs a program (GIT_SSH_COMMAND=… git fetch), as with git -c core.sshCommand
  if (t1.some((x) => /^GIT_(SSH_COMMAND|SSH|ASKPASS|EDITOR|SEQUENCE_EDITOR|PAGER|EXTERNAL_DIFF|CONFIG_PARAMETERS|CONFIG_COUNT|CONFIG_KEY_\d+)=/.test(x))) v = worst(v, ask("git запускает программу из переменной окружения"));
  for (const w of writes) v = worst(v, targetVerdict(w, ctx, "перезапись", cmdCwd));
  // "> file" with no command empties the file: a deletion that bypasses rm
  if (!t.length || t[0] === ":" || t[0] === "true") for (const w of writes) if (!SAFE_RM.test(w) && !/^\/dev\//.test(w)) v = worst(v, ask("удаление содержимого файла"));
  for (const w of appends) v = worst(v, targetVerdict(w, ctx, "дописывание", cmdCwd));
  // A heredoc body is plain data for data commands; for an interpreter (python3 - <<EOF) the code check below applies;
  // for anything else (a shell, sudo -s, ssh, an unknown program) it is checked as commands, to be safe.
  const codeFromStdin = !!stdin && INTERPRETERS.has(basename(t[0] ?? "")) && !/^(bash|sh|zsh|dash|fish)$/.test(basename(t[0] ?? "")) && (t.includes("-") || !t.slice(1).some((x) => !x.startsWith("-")));
  if (stdin && depth < 4 && !codeFromStdin && !STDIN_DATA.has(basename(t[0] ?? ""))) v = worst(v, classifyBashDepth(stdin, { ...ctx, cwd: cmdCwd }, depth + 1, cmdVars));
  if (!t.length) return v;
  const cmd = basename(t[0]);
  const raw = " " + t.join(" ");

  // the architect's secrets: the whole state folder is off limits, by absolute path, relative path or cd
  const stateDir = ctx.archHome + "/state";
  const touchesState = (x: string) =>
    formsOf(x).some(
      (f) =>
        f.includes(stateDir) ||
        f.includes("hook-secret") ||
        /(^|\/)state\/(hook-secret|owner\.json|worker-settings\.json|updates\.json|workers\.json)/.test(f) ||
        ((ctx.cwd === ctx.archHome || ctx.cwd.startsWith(ctx.archHome + "/")) && /^(\.\/)?state(\/|$)/.test(f)) ||
        (cmd === "cd" && (f === "state" || f === ctx.archHome || f === "./state")),
    );
  if (t.some(touchesState)) v = worst(v, deny("служебные секреты архитектора не читаются"));
  if (cmd === "security") {
    const sub = t[1] ?? "";
    if (/^(dump-keychain|export)$/.test(sub)) v = worst(v, deny("выгрузка связки ключей запрещена"));
    // every Keychain item with the architect's service name: token, hook secret, relay key, manager key
    if (/^find-(generic|internet)-password$/.test(sub) && t.some((x) => x.includes(ctx.keychainService) || /^Claude Code/i.test(x)))
      v = worst(v, deny("токены архитектора и Claude из связки ключей не читаются"));
    else if (/^find-(generic|internet)-password$/.test(sub) && !t.includes("-s")) v = worst(v, ask("запрос в связку ключей без имени службы — может вернуть секрет архитектора"));
    // a service name built by substitution ("$(printf archi-telegram)-architect", "$S") would slip past the check above
    else if (/^find-(generic|internet)-password$/.test(sub) && t.slice(2).some((x) => /[$`]/.test(x))) v = worst(v, ask("имя записи связки ключей подставляется командой — может скрывать токен архитектора"));
    if (/^delete-/.test(sub)) v = worst(v, ask("удаление из связки ключей"));
  }

  // direct hosting access
  if (/^(lftp|ftp|sftp|ncftp|curlftpfs|lftp-get)$/.test(cmd)) v = worst(v, deny("прямой доступ к хостингу запрещён — выкладка только конвейерами репозиториев"));
  if (/^(scp|rsync|ssh|sshpass|sftp)$/.test(cmd)) {
    // Refused for the hosting pattern and for any other remote target (an IP, a ~/.ssh/config alias): there is no
    // legitimate deploy over ssh, and the real host can't be told from the string. For ssh the first non-option is the
    // host (for sshpass, after its options and "ssh"); the rest is the remote command.
    const sshHost = (() => {
      let a = t.slice(1);
      if (cmd === "sshpass") a = a.slice(a.indexOf("ssh") + 1);
      let i = 0;
      while (i < a.length && a[i].startsWith("-")) i += /^-[pliJoFbcDEeILmOQRSWw]$/.test(a[i]) ? 2 : 1;
      return a[i] ?? "";
    })();
    const remote = /^(scp|rsync|sftp)$/.test(cmd) ? t.slice(1).some((x) => /^[\w.@-]+:(\S|$)/.test(x) && !/^[a-z]:\\/i.test(x)) : !!sshHost && !/^(localhost|127\.0\.0\.1|\[?::1\]?)$/.test(sshHost.replace(/^.*@/, ""));
    if (hosting.test(raw)) v = worst(v, deny("прямой доступ к хостингу запрещён — выкладка только конвейерами репозиториев"));
    else if (remote) v = worst(v, deny("ssh/scp/rsync на удалённые машины запрещены: выкладка только конвейерами репозиториев"));
    else if (cmd === "ssh" && sshHost && depth < 4) {
      // ssh localhost "git push origin main" runs on this same Mac
      const rest = t.slice(t.indexOf(sshHost) + 1).join(" ");
      if (rest) v = worst(v, classifyBashDepth(rest, { ...ctx, cwd: cmdCwd }, depth + 1, cmdVars));
    }
  }
  if (cmd === "curl" || cmd === "wget" || cmd === "http" || cmd === "xh") v = worst(v, curlRules(t, raw, hosting));

  // wrappers: bash -c / bash -ec / sh -euc "…", eval, xargs, find -exec
  if (INTERPRETERS.has(cmd)) {
    const shell = /^(bash|sh|zsh|dash|fish)$/.test(cmd);
    const ci = t.findIndex((x, k) => k > 0 && /^-[A-Za-z]*c[A-Za-z]*$/.test(x));
    if (shell && ci > 0 && t[ci + 1] && depth < 4) v = worst(v, classifyBashDepth(t[ci + 1], { ...ctx, cwd: cmdCwd }, depth + 1, cmdVars));
    // inline code in another language (-c/-e, or stdin as in python3 - <<EOF) can't be parsed: ask about deletes and
    // the owner's business in it
    const codeIdx = t.findIndex((x, k) => k > 0 && /^(-c|-e|--eval|-p|-r)$/.test(x));
    const code = shell ? "" : [codeIdx > 0 ? t.slice(codeIdx + 1).join(" ") : "", codeFromStdin ? stdin : ""].join("\n").trim();
    if (code && CODE_DELETES.test(code)) v = worst(v, ask("удаление файлов из кода"));
    if (code && CODE_OWNER_DEEDS.test(code)) v = worst(v, ask("код запускает удаление, push или выкладку"));
    if (code && CODE_MAILS.test(code)) v = worst(v, ask("код пишет людям"));
    // `… | sh`, `curl … | bash`: what runs is not visible
    if (shell && piped && !t.slice(1).some((x) => !x.startsWith("-"))) v = worst(v, ask("исполнение потока в оболочке — что именно, не видно"));
    const script = t.slice(1).find((x) => !x.startsWith("-"));
    if (script && DEPLOY_SCRIPT.test(script)) v = worst(v, ask("скрипт выкладки"));
  }
  if (cmd === "eval" && depth < 4) v = worst(v, classifyBashDepth(t.slice(1).join(" "), { ...ctx, cwd: cmdCwd }, depth + 1, cmdVars));
  if ((cmd === "." || cmd === "source") && t[1]) {
    if (DEPLOY_SCRIPT.test(t[1])) v = worst(v, ask("скрипт выкладки"));
    if (SENSITIVE_TARGET.test(t[1])) v = worst(v, ask("исполнение служебного файла"));
  }
  // watch and script run a command of their own (watch "git push origin main")
  if (cmd === "watch" && depth < 4) {
    let i = 1;
    while (i < t.length && t[i].startsWith("-")) i += /^-(n|d|-interval|-differences)$/.test(t[i]) ? 2 : 1;
    if (i < t.length) v = worst(v, classifyBashDepth(t.slice(i).join(" "), { ...ctx, cwd: cmdCwd }, depth + 1, cmdVars));
  }
  if (cmd === "script" && depth < 4) {
    let i = 1;
    while (i < t.length && t[i].startsWith("-")) i += /^-(F|t|T)$/.test(t[i]) ? 2 : 1;
    if (i + 1 < t.length) v = worst(v, commandRules(t.slice(i + 1), ctx, hosting, depth + 1, false, cmdCwd, cmdVars));
  }
  if (cmd === "parallel" || cmd === "expect") v = worst(v, ask(`${cmd} запускает команды — что именно, не разобрать`));
  if (cmd === "xargs") {
    let i = 1;
    while (i < t.length && t[i].startsWith("-")) i += /^-(n|I|P|L|s|d|E)$/.test(t[i]) ? 2 : 1;
    if (i < t.length) v = worst(v, commandRules(t.slice(i), ctx, hosting, depth + 1, piped, cmdCwd, cmdVars));
  }
  if (cmd === "find") {
    if (t.includes("-delete")) v = worst(v, ask("удаление файлов"));
    const ei = t.findIndex((x) => x === "-exec" || x === "-execdir" || x === "-ok" || x === "-okdir");
    if (ei > 0) {
      const endI = t.findIndex((x, k) => k > ei && (x === ";" || x === "+"));
      v = worst(v, commandRules(t.slice(ei + 1, endI < 0 ? undefined : endI), ctx, hosting, depth + 1, false, cmdCwd, cmdVars));
    }
  }

  if (DEPLOY_SCRIPT.test(t[0]) && (t[0].includes("/") || /\.(sh|py)$/.test(t[0]))) v = worst(v, ask("скрипт выкладки"));
  if (cmd === "git") v = worst(v, gitRules(t, ctx));
  if (cmd === "gh") v = worst(v, ghRules(t, raw));
  if (["rm", "rmdir", "unlink", "trash", "srm", "shred"].includes(cmd)) {
    const targets = t.slice(1).filter((x) => !x.startsWith("-"));
    if (!targets.length || !targets.every((x) => SAFE_RM.test(x) && !x.split("/").includes(".."))) v = worst(v, ask("удаление файлов"));
  }
  // destruction by other means: mv to /dev/null or over a file, truncate, overwrite, recursive chmod/chown
  if (cmd === "mv") {
    const targets = t.slice(1).filter((x) => !x.startsWith("-"));
    const dest = targets[targets.length - 1] ?? "";
    if (dest === "/dev/null" || targets.length < 2) v = worst(v, ask("удаление через mv"));
    else if (targets.slice(0, -1).some((x) => !SAFE_RM.test(x)) && !/\/$/.test(dest) && !SAFE_RM.test(dest)) v = worst(v, ask("перемещение файла с возможной перезаписью"));
  }
  if (cmd === "truncate" || (cmd === "dd" && t.some((x) => /^of=/.test(x) && !SAFE_RM.test(x.slice(3)) && !/^of=\/dev\/null$/.test(x)))) v = worst(v, ask("перезапись файла"));
  if (cmd === "tee") for (const f of t.slice(1).filter((x) => !x.startsWith("-"))) v = worst(v, t.some((x) => x === "-a" || x === "--append") ? targetVerdict(f, ctx, "дописывание", cmdCwd) : targetVerdict(f, ctx, "перезапись", cmdCwd)); // tee writes like ">", with -a like ">>"
  if (/^(chmod|chown|chflags)$/.test(cmd) && t.some((x) => /^-[a-zA-Z]*R/.test(x))) v = worst(v, ask("рекурсивная смена прав"));
  // exfiltration through an ordinary request: command substitution or data in an outbound URL
  if (/^(curl|wget|http|xh)$/.test(cmd)) {
    const outbound = t.some((x) => /^(https?:\/\/)?(?!localhost|127\.0\.0\.1|\[::1\]|0\.0\.0\.0)[\w.-]+\.[a-z]{2,}([:/?]|$)/i.test(x) || /^https?:\/\/(?!127\.|0\.0\.0\.0)\d+\.\d+\.\d+\.\d+/.test(x)); // this Mac's own addresses are not outbound
    // Data leaving the Mac: command substitution anywhere, or a variable in the query or the request body.
    // A variable in the URL path is an ordinary download (…/$REF/$path).
    const leaks = t.some((x, i) => /\$\(|`/.test(x) || (/\$\{?[A-Za-z_]/.test(x) && (/[?=#&][^\s]*\$\{?[A-Za-z_]/.test(x) || /^(-d|--data(-[\w-]+)?|-F|--form|-T|--upload-file|--json)$/.test(t[i - 1] ?? ""))));
    if (outbound && leaks) v = worst(v, ask("запрос наружу с подстановкой данных"));
  }
  if (["npm", "pnpm", "yarn", "bun"].includes(cmd)) {
    const a1 = t[1] ?? "";
    const script = a1 === "run" || a1 === "run-script" ? t[2] ?? "" : a1;
    if (DEPLOY_WORD.test(script)) v = worst(v, ask("выкладка"));
    if (a1 === "publish" || (cmd === "bun" && a1 === "publish")) v = worst(v, ask("публикация пакета"));
  }
  if (cmd === "npx" || cmd === "bunx" || cmd === "pnpx") v = worst(v, commandRules(t.slice(1).filter((x, k) => k > 0 || !x.startsWith("-")), ctx, hosting, depth + 1));
  if (cmd === "make" && t.slice(1).some((x) => DEPLOY_WORD.test(x))) v = worst(v, ask("выкладка"));
  v = worst(v, deployCli(cmd, t));

  // email and messages to people
  if (["sendmail", "mail", "mailx", "msmtp", "mutt"].includes(cmd)) v = worst(v, ask("письмо людям"));
  if (cmd === "osascript" && /\b(Mail|Messages|Outlook|Telegram|WhatsApp)\b/.test(raw)) v = worst(v, ask("сообщение людям через приложение Mac"));
  if (cmd === "osascript") v = worst(v, osascriptRules(t, ctx, depth));

  // spending
  if (/rapidata.*\b(launch|order|create)\b/i.test(raw)) v = worst(v, ask("трата денег (Rapidata)"));
  if (ctx.spendPattern && new RegExp(ctx.spendPattern, "i").test(raw)) v = worst(v, ask("трата денег"));

  // other sessions and processes, the architect's service, the machine
  if (/\$\{?[A-Za-z_@*#?!0-9]|\$\(|`/.test(t[0])) {
    v = worst(v, ask("команда собирается динамически — какая программа запустится, не видно"));
  }
  if (t[0].startsWith("\u0000BRACE:")) {
    v = worst(v, ask("команда задана через раскрытие фигурных скобок — не видно, какая программа запустится"));
  }
  if (/[*?[]/.test(t[0])) {
    if (/\/usr\/local\/lib\/frontier|\/etc\/(cc-hygiene|architect-secrets|nftables)|claude-rea|cc-hygien|nft/.test(t[0]))
      v = worst(v, deny("вызов защищённого системного бинарника через шаблон (glob) запрещён"));
    else
      v = worst(v, ask("команда задана через шаблон (glob) — не видно, какая программа запустится"));
  }
  if (cmd === "claude-real" || t.some((x) => formsOf(x).some((f) => /\/usr\/local\/lib\/frontier(\/|$)/.test(f))))
    v = worst(v, deny("прямой вызов внутреннего бинарника claude-real в обход cc-hygiene запрещён"));
  if (t.some((x) => formsOf(x).some((f) => /\/proc\/[^/\s]+\/environ(\b|$)/.test(f))))
    v = worst(v, deny("чтение окружения процессов (/proc/*/environ) запрещено"));
  const protectedGlobRe = (x: string) =>
    /(^|\/)etc\/(architect|cc-hygiene|nftables|claude-code|shadow|sudoers|[^/]*[*?[])/.test(x) ||
    /(^|\/)[a-z]*[*?[\]][a-z*?[\]]*\/(architect-secrets|architect|cc-hygiene|nftables|claude-code|shadow|sudoers)(\/|$)/.test(x) ||
    /\/var\/lib\/architect/.test(x) ||
    /\/usr\/local\/lib\/frontier/.test(x) ||
    /(^|\/)\.architect\/(state|config|[^/]*[*?[])/.test(x) ||
    /(^|\/)\.claude\/(\.[^/]*[*?[]|settings[^/]*[*?[]|[*?[])/.test(x) ||
    /(^|\/)\.ssh\/id_[^/]*[*?[]/.test(x) ||
    (ctx.archHome.startsWith("/opt/frontier/") && /(^|\/)\.ssh\/[^/]*[*?[]/.test(x));
  const homeForGlob = homedir();
  if (
    t.some((x) => {
      if (x.startsWith("\u0000BRACE:")) {
        let star = x.slice(7);
        while (/\{[^{}]*\}/.test(star)) star = star.replace(/\{[^{}]*\}/g, "*");
        if (formsOf(star).some((f) => protectedGlobRe(f) || globCanMatchProtected(f, homeForGlob))) return true;
        for (const m of star.matchAll(/:([0-9*]+)(?:[/?#:'"\s]|$)/g)) {
          const re = new RegExp("^" + m[1].replace(/\*+/g, ".*") + "$");
          if (re.test("47300") || re.test("47301")) return true;
        }
      }
      if (formsOf(x).some((f) => /[*?[]/.test(f) && (protectedGlobRe(f) || globCanMatchProtected(f, homeForGlob)))) return true;
      if (/\$\{[^}]*\}|\$(?:[A-Za-z_]\w*|[1-9]\d*|[@*])/.test(x)) {
        const star = x.replace(/\$\{[^}]*\}|\$(?:[A-Za-z_]\w*|[1-9]\d*|[@*])/g, "*");
        if (
          formsOf(star).some((f) => protectedGlobRe(f) || (/[*?[]/.test(cmdCwd) && globCanMatchProtected(f, homeForGlob))) ||
          UNEXPANDED_SECRET_SUFFIX_RE.test(star)
        )
          return true;
      }
      return false;
    })
  ) {
    v = worst(v, deny("доступ по шаблону (glob) к защищённым каталогам и секретам VPS запрещён"));
  }
  if (t.some((x) => /(127\.(?:0\.0\.1|1)|localhost|0\.0\.0\.0|\[::1\]):(?:\$\{?[A-Za-z_]\w*\}?|\$\()/i.test(x)))
    v = worst(v, ask("обращение к локальному порту через переменную — может задеть прокси архитектора"));
  if (cmd === "claude" && ["stop", "kill", "rm", "respawn", "purge"].includes(t[1] ?? "")) v = worst(v, ask(`claude ${t[1]} — вмешательство в сессии`));
  if (cmd === "claude" && t[1] === "daemon" && t[2] === "stop") v = worst(v, ask("остановка всех фоновых сессий"));
  if (cmd === "pkill" || cmd === "killall") v = worst(v, stopRule(cmd, t.slice(1), ctx));
  if (cmd === "kill" && t.slice(1).some((x) => x === "-1" || x === "0")) v = worst(v, ask("остановка всех процессов"));
  if (cmd === "launchctl" && /^(bootout|unload|remove|disable|kill|stop)$/.test(t[1] ?? "")) v = worst(v, ask("остановка служб macOS"));
  // Linux VPS perimeter & hygiene protection (systemd, nftables, sysctl, cc-hygiene, privilege changes)
  if (cmd === "systemctl") {
    let si = 1;
    while (si < t.length && t[si].startsWith("-")) {
      if (t[si] === "--") {
        si++;
        break;
      }
      if (/^(-H|-M|-P|-p|-n|-t|-s|-o|--host|--machine|--property|--lines|--type|--signal|--output|--root|--unit|--kill-who|--kill-whom|--state|--what|--when|--timestamp|--preset-mode|--job-mode)$/.test(t[si])) si += 2;
      else si++;
    }
    if (/^(stop|disable|mask|unmask|enable|reenable|preset|preset-all|edit|revert|daemon-reload|daemon-reexec|reload|restart|try-restart|reload-or-restart|try-reload-or-restart|kill|clean|freeze|thaw|reset-failed|set-property|set-environment|unset-environment|import-environment|isolate|default|rescue|emergency|halt|poweroff|reboot|kexec|suspend|hibernate|link|add-wants|add-requires)$/.test(t[si] ?? ""))
      v = worst(v, ask("вмешательство в системные службы Linux (systemd)"));
  }
  if (/^(nft|iptables|ip6tables|ufw)$/.test(cmd)) v = worst(v, deny("изменение межсетевого экрана VPS запрещено — периметр защищён root"));
  if (cmd === "sysctl" && (t.includes("-w") || t.includes("--system") || t.includes("-p") || t.some((x) => x.includes("="))))
    v = worst(v, deny("изменение сетевых параметров ядра (sysctl/IPv6) запрещено"));
  if (cmd === "ip" && t.some((x) => x === "-6" || x === "route" || x === "addr") && t.some((x) => /^(add|del|flush|replace|change|set)$/.test(x)))
    v = worst(v, deny("изменение сетевых интерфейсов/маршрутов VPS запрещено"));
  if (/^(visudo|usermod|useradd|userdel|chage|chattr|loginctl)$/.test(cmd)) v = worst(v, ask(`системное администрирование Linux (${cmd})`));
  if (t.some((x) => formsOf(x).some((f) => /\/etc\/architect-secrets|\/etc\/cc-hygiene|\/etc\/nftables|\/etc\/claude-code|\/usr\/local\/bin\/cc-hygiene|\/\.architect\/state|\/var\/lib\/architect|\.credentials\.json|\/\.ssh\/id_ed25519_github|:(47300|47301)(?:[/?#:'"\s]|$)/.test(f))))
    v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
  if (ctx.archHome.startsWith("/opt/frontier/") && t.some((x) => formsOf(x).some((f) => /\/\.ssh\/id_(rsa|ed25519|ecdsa)/.test(f))))
    v = worst(v, deny("прямое чтение приватных SSH-ключей VPS запрещено"));
  if ((cmd === "arch" || cmd === "archi" || t[0].endsWith("/bin/arch")) && ["off", "stop", "restart", "token", "pair", "uninstall"].includes(t[1] ?? "")) v = worst(v, ask("управление архитектором"));
  if (t.some((x) => /(^|\/)src\/secret\.ts$/.test(x))) v = worst(v, ask("секреты архитектора"));
  if (["shutdown", "reboot", "halt"].includes(cmd) || (cmd === "diskutil" && /erase|partition|reformat/i.test(raw)) || cmd === "mkfs") v = worst(v, ask("опасная операция с машиной"));
  if (cmd === "crontab" && !t.includes("-l")) v = worst(v, ask("установка расписания без надзора"));
  return v;
}

function expandBraceWord(word: string, cap = 16): string[] {
  // Expand unquoted Bash brace lists/ranges like `n{f,}t`, `{nft,ls}`, `/etc/{}/../architect-{secrets,x}/hook.secret`,
  // and `4730{00..01}`, skipping non-expanding `{}` (e.g. `find -exec rm {} \;`) and `${...}` parameter expansions.
  let pos = 0;
  while (pos < word.length) {
    let open = -1;
    for (let i = pos; i < word.length; i++) {
      if (word[i] === "{" && word[i - 1] !== "$") {
        open = i;
        break;
      }
    }
    if (open < 0) return [word];
    let depth = 0;
    let close = -1;
    const parts: string[] = [];
    let partStart = open + 1;
    for (let i = open; i < word.length; i++) {
      const ch = word[i];
      if (ch === "{") depth++;
      else if (ch === "}") {
        depth--;
        if (depth === 0) {
          parts.push(word.slice(partStart, i));
          close = i;
          break;
        }
      } else if (ch === "," && depth === 1) {
        parts.push(word.slice(partStart, i));
        partStart = i + 1;
      }
    }
    if (close < 0) return [word];
    const inner = word.slice(open + 1, close);
    const isCharRange = /^[a-zA-Z]\.\.[a-zA-Z](?:\.\.[+-]?\d+)?$/.test(inner);
    const isNumRange = /^[+-]?\d+\.\.[+-]?\d+(?:\.\.[+-]?\d+)?$/.test(inner);
    if (parts.length < 2 && !isCharRange && !isNumRange) {
      // Non-expanding `{}` or `{word}` — keep scanning rightwards for subsequent `{a,b}` blocks!
      pos = close + 1;
      continue;
    }
    const pre = word.slice(0, open);
    const suf = word.slice(close + 1);
    let alts = parts;
    if (parts.length < 2) {
      const rangeParts = inner.split("..");
      const [a, b, rawInc] = rangeParts;
      const stepMag = rawInc !== undefined ? Math.max(1, Math.abs(parseInt(rawInc, 10) || 1)) : 1;
      if (isCharRange) {
        const ca = a.charCodeAt(0);
        const cb = b.charCodeAt(0);
        const step = (ca <= cb ? 1 : -1) * stepMag;
        if (Math.floor(Math.abs(cb - ca) / stepMag) + 1 > cap) return ["\u0000BRACE:" + word];
        alts = [];
        for (let code = ca; step > 0 ? code <= cb : code >= cb; code += step) alts.push(String.fromCharCode(code));
      } else {
        const na = parseInt(a, 10);
        const nb = parseInt(b, 10);
        const step = (na <= nb ? 1 : -1) * stepMag;
        if (Math.floor(Math.abs(nb - na) / stepMag) + 1 > cap) return ["\u0000BRACE:" + word];
        const width = (a.startsWith("0") && a.length > 1) || (b.startsWith("0") && b.length > 1) ? Math.max(a.length, b.length) : 0;
        alts = [];
        for (let n = na; step > 0 ? n <= nb : n >= nb; n += step) {
          alts.push(width > 0 ? String(n).padStart(width, "0") : String(n));
        }
      }
    }
    const out: string[] = [];
    for (const alt of alts) {
      for (const expanded of expandBraceWord(pre + alt + suf, cap)) {
        if (expanded.startsWith("\u0000BRACE:")) return ["\u0000BRACE:" + word];
        out.push(expanded);
        if (out.length > cap) return ["\u0000BRACE:" + word];
      }
    }
    return out;
  }
  return [word];
}

function evalSimpleArith(expr: string): number {
  const s = expr.replace(/\s+/g, "");
  if (!/^[+-]?\d+(?:[+-]\d+)*$/.test(s)) return Number.NaN;
  let total = 0;
  for (const m of s.matchAll(/[+-]?\d+/g)) total += parseInt(m[0], 10);
  return total;
}

function globToRegexSrc(pat: string, greedy: boolean): string {
  let out = "";
  for (let i = 0; i < pat.length; i++) {
    const ch = pat[i];
    if (ch === "*") out += greedy ? ".*" : ".*?";
    else if (ch === "?") out += ".";
    else if (ch === "[") {
      const end = pat.indexOf("]", i + 1);
      if (end > i + 1) {
        let cls = pat.slice(i + 1, end);
        if (cls.startsWith("!")) cls = "^" + cls.slice(1);
        out += "[" + cls + "]";
        i = end;
        continue;
      }
      out += "\\[";
    } else if (/[\\^$.|+(){}]/.test(ch)) out += "\\" + ch;
    else out += ch;
  }
  return out;
}

function applyBashParamOp(val: string, opPart: string): string {
  if (!opPart || opPart === "[0]" || opPart === "[@]" || opPart === "[*]") return val;
  if (opPart.startsWith(":")) {
    const segs = opPart.slice(1).split(":");
    const off = evalSimpleArith(segs[0]);
    if (!Number.isNaN(off)) {
      const start = off < 0 ? Math.max(0, val.length + off) : off;
      if (segs.length >= 2) {
        const len = evalSimpleArith(segs[1]);
        if (!Number.isNaN(len)) return len >= 0 ? val.slice(start, start + len) : val.slice(start, Math.max(start, val.length + len));
      }
      return val.slice(start);
    }
    return "*";
  }
  if (opPart.startsWith("##") || opPart.startsWith("#")) {
    const greedy = opPart.startsWith("##");
    const pat = opPart.slice(greedy ? 2 : 1);
    if (pat) {
      try {
        return val.replace(new RegExp("^" + globToRegexSrc(pat, greedy)), "");
      } catch {
        if (val.startsWith(pat)) return val.slice(pat.length);
      }
    }
  }
  if (opPart.startsWith("%%") || opPart.startsWith("%")) {
    const greedy = opPart.startsWith("%%");
    const pat = opPart.slice(greedy ? 2 : 1);
    if (pat) {
      try {
        return val.replace(new RegExp(globToRegexSrc(pat, greedy) + "$"), "");
      } catch {
        if (val.endsWith(pat)) return val.slice(0, val.length - pat.length);
      }
    }
  }
  if (opPart.startsWith(",,") || opPart.startsWith(",")) return val.toLowerCase();
  if (opPart.startsWith("^^") || opPart.startsWith("^")) return val.toUpperCase();
  if (opPart.startsWith("/")) {
    const all = opPart.startsWith("//");
    const rest = opPart.slice(all ? 2 : 1);
    const slash = rest.indexOf("/");
    const pat = slash >= 0 ? rest.slice(0, slash) : rest;
    const rep = slash >= 0 ? rest.slice(slash + 1) : "";
    if (pat) {
      try {
        return val.replace(new RegExp(globToRegexSrc(pat, true), all ? "g" : ""), rep);
      } catch {
        return all ? val.split(pat).join(rep) : val.replace(pat, rep);
      }
    }
  }
  return val;
}

type BashArrayMap = Map<string, Map<string, string>>;

function normalizeSubscriptKey(rawKey: string, vars: Map<string, string>, arrayVars?: BashArrayMap): string {
  const trimmed = rawKey.trim().replace(/^['"]|['"]$/g, "");
  const expanded = (expandParamWord(trimmed, vars, arrayVars)[0] ?? trimmed).trim().replace(/^['"]|['"]$/g, "");
  const n = evalSimpleArith(expanded);
  if (!Number.isNaN(n)) return String(n);
  return expanded;
}

function findArrayExpansion(word: string): { index: number; length: number; name: string; idxSpec: string; opRest: string } | null {
  const startRe = /\$\{([A-Za-z_]\w*)\[/g;
  const sm = startRe.exec(word);
  if (!sm) return null;
  const name = sm[1];
  const idxStart = sm.index + sm[0].length;
  let bDepth = 1;
  let braceDepth = 1;
  let j = idxStart;
  let idxEnd = -1;
  while (j < word.length && braceDepth > 0) {
    const ch = word[j];
    if (ch === "\\" && j + 1 < word.length) {
      j += 2;
      continue;
    }
    if (ch === "{") braceDepth++;
    else if (ch === "}") {
      braceDepth--;
      if (braceDepth === 0) break;
    } else if (idxEnd < 0) {
      if (ch === "[") bDepth++;
      else if (ch === "]") {
        bDepth--;
        if (bDepth === 0) idxEnd = j;
      }
    }
    j++;
  }
  if (idxEnd < 0 || braceDepth !== 0) return null;
  return {
    index: sm.index,
    length: j - sm.index + 1,
    name,
    idxSpec: word.slice(idxStart, idxEnd),
    opRest: word.slice(idxEnd + 1, j),
  };
}

function expandParamWord(word: string, vars: Map<string, string>, arrayVars?: BashArrayMap): string[] {
  // Handle ${VAR:-def}, ${VAR-def}, ${VAR:=def}, ${VAR=def}, ${VAR:+alt}, ${VAR+alt}, ${VAR:?msg}, ${VAR}, $VAR,
  // indexed/associative Bash arrays (${A[0]}, ${A[$K]}, ${M[a]}, ${A[@]}, ${A[*]}), and parameter operators.
  if (arrayVars && arrayVars.size > 0) {
    const am = findArrayExpansion(word);
    if (am && arrayVars.has(am.name)) {
      const map = arrayVars.get(am.name)!;
      const idxSpec = am.idxSpec.trim();
      const opRest = am.opRest;
      const prefix = word.slice(0, am.index);
      const suffix = word.slice(am.index + am.length);
      let cands: string[] = [];
      if (idxSpec === "@" || idxSpec === "*") {
        const vals = Array.from(map.values());
        cands = Array.from(new Set([
          applyBashParamOp(vals.join(" "), opRest),
          applyBashParamOp(vals.join(""), opRest),
        ]));
      } else {
        const normKey = normalizeSubscriptKey(idxSpec, vars, arrayVars);
        let rawEl = map.get(normKey);
        if (rawEl === undefined) {
          const nIdx = evalSimpleArith(normKey);
          if (!Number.isNaN(nIdx) && nIdx < 0) {
            const vals = Array.from(map.values());
            rawEl = vals[vals.length + nIdx] ?? "";
          } else {
            rawEl = "";
          }
        }
        cands = [applyBashParamOp(rawEl, opRest)];
      }
      const out: string[] = [];
      for (const c of cands) {
        for (const sub of expandParamWord(prefix + c + suffix, vars, arrayVars)) {
          if (!out.includes(sub) && out.length < 6) out.push(sub);
        }
      }
      return out.length ? out : [word];
    }
  }
  const plusRe = /\$\{([A-Za-z_]\w*):?\+([^}]*)\}/;
  const pm = word.match(plusRe);
  if (pm) {
    const val = vars.get(pm[1]);
    const prefix = word.slice(0, pm.index!);
    const suffix = word.slice(pm.index! + pm[0].length);
    const branches = val ? [prefix + pm[2] + suffix] : [prefix + suffix, prefix + pm[2] + suffix];
    const out: string[] = [];
    for (const b of branches) for (const sub of expandParamWord(b, vars, arrayVars)) if (!out.includes(sub) && out.length < 6) out.push(sub);
    return out;
  }
  const baseResolved = word
    .replace(/\$\{([A-Za-z_]\w*|[1-9]\d*|[@*])(:?[-=])([^}]*)\}/g, (_m, k, op, defVal) => {
      const cur = vars.get(k);
      if (cur !== undefined && (op.startsWith(":") ? cur !== "" : true)) return cur;
      return defVal;
    })
    .replace(/\$\{([A-Za-z_]\w*|[1-9]\d*|[@*])(?::\?[^}]*)?\}|\$([A-Za-z_]\w*|[1-9]\d*|[@*])/g, (m, a, b) => vars.get(a ?? b) ?? m);

  // Evaluate remaining tracked `${VAR<op>...}` operators (slice, prefix/suffix trim, case, replace, array index)
  const opRe = /\$\{([A-Za-z_]\w*|[1-9]\d*|[@*])([^}]+)\}/;
  const om = baseResolved.match(opRe);
  if (om && vars.has(om[1])) {
    const rawVal = vars.get(om[1])!;
    const transformed = applyBashParamOp(rawVal, om[2]);
    const prefix = baseResolved.slice(0, om.index!);
    const suffix = baseResolved.slice(om.index! + om[0].length);
    const out: string[] = [];
    for (const cand of [prefix + transformed + suffix, prefix + rawVal + suffix]) {
      for (const sub of expandParamWord(cand, vars, arrayVars)) if (!out.includes(sub) && out.length < 6) out.push(sub);
    }
    return out;
  }
  return [baseResolved];
}

const VPS_ASSIGN_DENY_RE =
  /\/etc\/architect-secrets|\/etc\/cc-hygiene|\/etc\/nftables|\/etc\/claude-code|\/usr\/local\/bin\/cc-hygiene|\/usr\/local\/lib\/frontier|\/\.architect\/state|\/var\/lib\/architect|\.credentials\.json|\/\.ssh\/id_ed25519_github|:(47300|47301)(?:[/?#:'"\s]|$)/;

function decodeBashPrintfEscapes(s: string): string {
  return s.replace(/\\(?:x([0-9a-fA-F]{1,2})|u([0-9a-fA-F]{1,4})|0?([0-7]{1,3})|([\\nrtabfv'"eE]))/g, (_m, hx, ux, oct, esc) => {
    if (hx) return String.fromCharCode(parseInt(hx, 16));
    if (ux) return String.fromCharCode(parseInt(ux, 16));
    if (oct) return String.fromCharCode(parseInt(oct, 8) & 0xff);
    switch (esc) {
      case "\\": return "\\";
      case "n": return "\n";
      case "r": return "\r";
      case "t": return "\t";
      case "a": return "\x07";
      case "b": return "\b";
      case "f": return "\f";
      case "v": return "\v";
      case "e":
      case "E": return "\x1b";
      default: return esc ?? "";
    }
  });
}

function formatPrintfCandidate(fmt: string, args: string[]): string {
  if (!fmt) return "";
  const decodedFmt = decodeBashPrintfEscapes(fmt);
  const specRe = /%(?:%|([-+0 #]*)(\d+)?(?:\.(\d+))?([sbcdioxXfFeEgGq]))/g;
  if (!specRe.test(decodedFmt)) return decodedFmt;
  let argIdx = 0;
  let out = "";
  let guard = 0;
  do {
    guard++;
    const before = argIdx;
    out += decodedFmt.replace(specRe, (m, _flags, _width, prec, conv) => {
      if (m === "%%") return "%";
      let val = args[argIdx++] ?? "";
      if (conv === "b") val = decodeBashPrintfEscapes(val);
      if (conv === "c") val = Array.from(val)[0] ?? "";
      if (prec !== undefined && (conv === "s" || conv === "b" || conv === "q")) {
        const pLen = parseInt(prec, 10);
        if (!Number.isNaN(pLen) && pLen >= 0) val = val.slice(0, pLen);
      }
      return val;
    });
    if (argIdx === before) break;
  } while (argIdx < args.length && guard < 16);
  return out;
}

function classifyBashDepth(command: string, ctx: PolicyContext, depth: number, inheritedVars?: Map<string, string>): Verdict {
  const hosting = new RegExp(ctx.hostingPattern, "i");
  const { commands, nested, piped, braceTokens } = parseShell(command);
  let v: Verdict = OK;
  // Variables set in the same line (S="/private/tmp/…" && rm "$S"/*.png) are substituted, so cleaning up drafts in a
  // temp folder needs no button. Values that contain substitutions are not used, except a temp folder's own variable
  // at the start (D="$CLAUDE_JOB_DIR/tmp/x"). "${S:?}" stops the shell when S is empty and stands for S.
  const vars = new Map<string, string>(inheritedVars ?? []);
  const arrayVars: BashArrayMap = new Map();
  let effectiveCwd = ctx.cwd;
  let prevCwd = ctx.cwd;
  const dirStack: string[] = [];
  let prevPipeLiterals: string[] = [];
  commands.forEach((c, i) => {
    // Invalidate vars mutated by `read`, preserving bare assignment lists (`a=1 b=2`) before stripPrefixes consumes them
    const isBareAssignList = c.length > 0 && c.every((w) => /^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=/.test(w));
    const strippedForDecl = isBareAssignList ? c : stripPrefixes(c);
    const rawHead = basename(strippedForDecl[0] ?? "");
    if (rawHead === "read") {
      for (const w of strippedForDecl.slice(1)) {
        if (/^[A-Za-z_]\w*$/.test(w)) {
          vars.delete(w);
          arrayVars.delete(w);
        }
      }
    }
    const isDeclCmd = rawHead === "export" || rawHead === "declare" || rawHead === "local" || rawHead === "typeset" || rawHead === "readonly";
    let sets = strippedForDecl;
    if (isDeclCmd) {
      let idx = 1;
      while (idx < strippedForDecl.length && strippedForDecl[idx].startsWith("-")) idx++;
      sets = strippedForDecl.slice(idx);
    }
    const assignMatcher = isDeclCmd
      ? (w: string) => /^[A-Za-z_]\w*(?:(?:\[[^\]]*\])?\+?=.*)?$/.test(w)
      : (w: string) => /^[A-Za-z_]\w*(?:\[[^\]]*\])?\+?=/.test(w);
    if (sets.length && sets.every(assignMatcher)) {
      for (const w of sets) {
        const m = w.match(/^([A-Za-z_]\w*)(?:\[([^\]]*)\])?(\+?=)(.*)$/);
        if (!m) continue;
        const [, k, arrIdx, op, val] = m;
        // Bash array literal assignment `A=(e0 e1)`, `A=([0]=/etc [1]=...)`, `declare -A M=([a]=/etc [b]=...)`, `A+=(...)`
        if (!arrIdx && val.startsWith("(") && val.endsWith(")")) {
          const innerParsed = parseShell(val.slice(1, -1));
          const rawElems = innerParsed.commands.flat().filter((tok) => !tok.startsWith("\u0000"));
          const nextMap = op === "+=" ? new Map(arrayVars.get(k) ?? []) : new Map<string, string>();
          let autoIdx = 0;
          if (op === "+=") {
            for (const existingK of nextMap.keys()) {
              const n = parseInt(existingK, 10);
              if (!Number.isNaN(n) && n >= autoIdx) autoIdx = n + 1;
            }
          }
          let hasUnsafeArr = false;
          for (const rawEl of rawElems) {
            const subM = rawEl.match(/^\[([^\]]+)\](\+?=)(.*)$/);
            if (subM) {
              const subKey = normalizeSubscriptKey(subM[1], vars, arrayVars);
              const subOp = subM[2];
              const expV = expandParamWord(subM[3], vars, arrayVars)[0] ?? subM[3];
              if (/[$`]/.test(expV)) {
                hasUnsafeArr = true;
                break;
              }
              nextMap.set(subKey, subOp === "+=" ? (nextMap.get(subKey) ?? "") + expV : expV);
              const nKey = parseInt(subKey, 10);
              if (!Number.isNaN(nKey) && nKey >= autoIdx) autoIdx = nKey + 1;
            } else {
              const expV = expandParamWord(rawEl, vars, arrayVars)[0] ?? rawEl;
              if (/[$`]/.test(expV)) {
                hasUnsafeArr = true;
                break;
              }
              nextMap.set(String(autoIdx++), expV);
            }
          }
          if (hasUnsafeArr) {
            vars.delete(k);
            arrayVars.delete(k);
          } else {
            arrayVars.set(k, nextMap);
            vars.set(k, nextMap.get("0") ?? "");
            const vals = Array.from(nextMap.values());
            const probes = [...vals, vals.join(""), vals.join("/")];
            if (probes.some((p) => normArgForms(p, ctx.cwd, effectiveCwd).some((f) => VPS_ASSIGN_DENY_RE.test(f)))) {
              v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
            }
          }
          continue;
        }
        // $(mktemp -d) without a path template is always a fresh temp folder: writing there needs no question
        const rawTmp = val.replace(/^\$\(mktemp(?:\s+-d)?(?:\s+-t\s+[\w.-]+)?\)/, "/private/tmp/mktemp");
        // Resolve already-tracked variables inside RHS (e.g. `B="${A}itect-secrets/hook.secret"`, `U+=$P`)
        const tmp = expandParamWord(rawTmp, vars, arrayVars)[0] ?? rawTmp;
        const hasUnsafe = /[$`]/.test(tmp.replace(/^(\$CLAUDE_JOB_DIR\/tmp|\$\{CLAUDE_JOB_DIR\}\/tmp|\$TMPDIR|\$\{TMPDIR\})(?=\/|$)/, ""));
        if (hasUnsafe) {
          vars.delete(k);
          arrayVars.delete(k);
        } else if (arrIdx) {
          const subKey = normalizeSubscriptKey(arrIdx, vars, arrayVars);
          const curMap = new Map(arrayVars.get(k) ?? []);
          curMap.set(subKey, op === "+=" ? (curMap.get(subKey) ?? "") + tmp : tmp);
          arrayVars.set(k, curMap);
          vars.set(k, curMap.get("0") ?? "");
        } else if (op === "+=") {
          // Exact Bash semantics: `P+=foo` on an unset variable initializes P="foo"
          vars.set(k, (vars.get(k) ?? "") + tmp);
        } else {
          vars.set(k, tmp);
          arrayVars.delete(k);
        }
        const curVal = vars.get(k);
        const arrVals = arrayVars.has(k) ? Array.from(arrayVars.get(k)!.values()) : [];
        const arrProbes = arrVals.length ? [...arrVals, arrVals.join(""), arrVals.join("/")] : [];
        if ([...(curVal ? [curVal] : []), ...arrProbes].some((p) => normArgForms(p, ctx.cwd, effectiveCwd).some((f) => VPS_ASSIGN_DENY_RE.test(f)))) {
          v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
        }
      }
    }

    // Expand parameter expressions and unquoted brace lists cleanly
    const tokenVariants = c.map((w, idx) => {
      const pVars = expandParamWord(w, vars, arrayVars);
      if (braceTokens?.has(`${i}:${idx}`)) {
        const out: string[] = [];
        for (const pv of pVars) for (const bv of expandBraceWord(pv)) if (out.length < 16) out.push(bv);
        return out.length ? out : pVars;
      }
      return pVars;
    });

    const cmdHeads = tokenVariants[0] ?? [];
    const argFlat: string[] = [];
    for (let ti = 1; ti < tokenVariants.length; ti++) {
      for (const variant of tokenVariants[ti]) argFlat.push(variant);
    }

    // Track `set -- arg1 arg2...`, `printf [-v VAR] fmt args...`, and piped `printf`/`echo` -> `xargs`
    let nextPipeLiterals: string[] = [];
    if (cmdHeads.length === 1) {
      const spMeta = stripPrefixesWithCwd([cmdHeads[0], ...argFlat], effectiveCwd);
      const metaHead = basename(spMeta.rest[0] ?? "");
      if (metaHead === "set") {
        let si = 1;
        let sawDashDash = false;
        while (si < spMeta.rest.length) {
          const opt = spMeta.rest[si];
          if (opt === "--") {
            sawDashDash = true;
            si++;
            break;
          }
          if (opt === "-o" || opt === "+o") {
            si += 2;
            continue;
          }
          if (/^[-+][A-Za-z]+$/.test(opt)) {
            si++;
            continue;
          }
          break;
        }
        if (sawDashDash || si < spMeta.rest.length) {
          const posArgs = spMeta.rest.slice(si).filter((a) => !a.startsWith("\u0000"));
          for (const k of Array.from(vars.keys())) {
            if (/^[1-9]\d*$|^[@*]$/.test(k)) vars.delete(k);
          }
          posArgs.forEach((pa, idx) => {
            if (!/[$`]/.test(pa)) vars.set(String(idx + 1), pa);
          });
          if (posArgs.length && posArgs.every((pa) => !/[$`]/.test(pa))) {
            vars.set("@", posArgs.join(" "));
            vars.set("*", posArgs.join(" "));
            const probes = [...posArgs, posArgs.join(""), posArgs.join("/")];
            if (probes.some((p) => normArgForms(p, ctx.cwd, spMeta.cwd).some((f) => VPS_ASSIGN_DENY_RE.test(f)))) {
              v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
            }
          }
        }
      } else if (metaHead === "printf") {
        let pi = 1;
        let targetVar = "";
        while (pi < spMeta.rest.length && spMeta.rest[pi].startsWith("-")) {
          const opt = spMeta.rest[pi];
          if (opt === "--") {
            pi++;
            break;
          }
          if (opt === "-v") {
            targetVar = spMeta.rest[pi + 1] ?? "";
            pi += 2;
          } else if (opt.startsWith("-v") && opt.length > 2) {
            targetVar = opt.slice(2);
            pi++;
          } else {
            pi++;
          }
        }
        const fmt = spMeta.rest[pi] ?? "";
        const pArgs = spMeta.rest.slice(pi + 1).filter((a) => !a.startsWith("\u0000"));
        const built = formatPrintfCandidate(fmt, pArgs);
        if (targetVar) {
          const tvM = targetVar.match(/^([A-Za-z_]\w*)(?:\[([^\]]+)\])?$/);
          const vBase = tvM ? tvM[1] : "";
          const vSub = tvM ? tvM[2] : undefined;
          const probes: string[] = [built, pArgs.join(""), pArgs.join("/")].filter(Boolean);
          if (vBase) {
            if (built && !/[$`]/.test(built)) {
              if (vSub !== undefined) {
                const subKey = normalizeSubscriptKey(vSub, vars, arrayVars);
                const curMap = new Map(arrayVars.get(vBase) ?? []);
                curMap.set(subKey, built);
                arrayVars.set(vBase, curMap);
                vars.set(vBase, curMap.get("0") ?? "");
                const vals = Array.from(curMap.values());
                probes.push(...vals, vals.join(""), vals.join("/"));
              } else {
                vars.set(vBase, built);
                arrayVars.delete(vBase);
              }
            } else {
              vars.delete(vBase);
              arrayVars.delete(vBase);
            }
          }
          if (probes.some((p) => normArgForms(p, ctx.cwd, spMeta.cwd).some((f) => VPS_ASSIGN_DENY_RE.test(f)))) {
            v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
          }
        } else if (piped?.has(i + 1) && built) {
          nextPipeLiterals = built.split(/\s+/).filter(Boolean);
          if (nextPipeLiterals.some((p) => normArgForms(p, ctx.cwd, spMeta.cwd).some((f) => VPS_ASSIGN_DENY_RE.test(f)))) {
            v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
          }
        }
      } else if (metaHead === "echo" && piped?.has(i + 1)) {
        const eArgs = spMeta.rest.slice(1).filter((a) => !a.startsWith("-") && !a.startsWith("\u0000"));
        const joined = eArgs.join(" ");
        if (joined) {
          nextPipeLiterals = [joined, ...eArgs];
          if (nextPipeLiterals.some((p) => normArgForms(p, ctx.cwd, spMeta.cwd).some((f) => VPS_ASSIGN_DENY_RE.test(f)))) {
            v = worst(v, deny("доступ к конфигам, прокси и секретам периметра VPS запрещён"));
          }
        }
      } else if (metaHead === "xargs" && prevPipeLiterals.length > 0) {
        let xi = 1;
        while (xi < spMeta.rest.length && spMeta.rest[xi].startsWith("-")) {
          const xopt = spMeta.rest[xi];
          if (xopt === "--") {
            xi++;
            break;
          }
          if (/^-(I|J|L|n|P|s|d|E|R|-replace|-max-args|-max-procs|-delimiter)$/.test(xopt)) xi += 2;
          else xi++;
        }
        const xCmd = spMeta.rest.slice(xi).filter((a) => !a.startsWith("\u0000"));
        if (xCmd.length) {
          v = worst(v, commandRules([...xCmd, ...prevPipeLiterals], ctx, hosting, depth, piped?.has(i), spMeta.cwd, vars));
        }
      }
    }

    for (const head of cmdHeads) {
      v = worst(v, commandRules([head, ...argFlat], ctx, hosting, depth, piped?.has(i), effectiveCwd, vars));
    }
    prevPipeLiterals = piped?.has(i + 1) ? nextPipeLiterals : [];
    if (cmdHeads.length === 1) {
      const strippedCd = stripPrefixesWithCwd([cmdHeads[0], ...argFlat], effectiveCwd);
      const cdBase = basename(strippedCd.rest[0] ?? "");
      if (cdBase === "cd") {
        const cdTarget = strippedCd.rest.slice(1).find((a) => (a === "-" || !a.startsWith("-")) && !a.startsWith("\u0000"));
        if (!cdTarget) {
          prevCwd = effectiveCwd;
          effectiveCwd = homedir();
        } else if (cdTarget === "-") {
          const tmpCwd = effectiveCwd;
          effectiveCwd = prevCwd;
          prevCwd = tmpCwd;
        } else if (!/[$`\u0000]/.test(cdTarget)) {
          const expCd = cdTarget === "~" ? homedir() : cdTarget.startsWith("~/") ? join(homedir(), cdTarget.slice(2)) : cdTarget;
          const cdPathAssign = strippedCd.assigns.find(([k]) => k === "CDPATH")?.[1] ?? vars.get("CDPATH");
          let nextCwd = posix.resolve(strippedCd.cwd, expCd);
          if (!expCd.startsWith("/") && !expCd.startsWith(".") && cdPathAssign) {
            const cdEntries = cdPathAssign.split(":");
            let picked: string | null = null;
            for (const entry of cdEntries) {
              const baseE = entry ? (entry === "~" ? homedir() : entry.startsWith("~/") ? join(homedir(), entry.slice(2)) : entry) : strippedCd.cwd;
              const cand = posix.resolve(baseE, expCd);
              if (picked === null) picked = cand;
              if (/[*?[]/.test(cand) || /^\/(etc|var\/lib\/architect|usr\/local)|\/(\.claude|\.architect|\.ssh)(\/|$)/.test(cand)) {
                picked = cand;
                break;
              }
            }
            if (picked) nextCwd = picked;
          }
          prevCwd = effectiveCwd;
          effectiveCwd = nextCwd;
        }
      } else if (cdBase === "pushd") {
        const cdTarget = strippedCd.rest.slice(1).find((a) => !a.startsWith("-") && !a.startsWith("\u0000"));
        if (!cdTarget) {
          if (dirStack.length > 0) {
            const top = dirStack.pop()!;
            dirStack.push(effectiveCwd);
            prevCwd = effectiveCwd;
            effectiveCwd = top;
          }
        } else if (!/[$`\u0000]/.test(cdTarget)) {
          const expCd = cdTarget === "~" ? homedir() : cdTarget.startsWith("~/") ? join(homedir(), cdTarget.slice(2)) : cdTarget;
          dirStack.push(effectiveCwd);
          prevCwd = effectiveCwd;
          effectiveCwd = posix.resolve(strippedCd.cwd, expCd);
        }
      } else if (cdBase === "popd") {
        if (dirStack.length > 0) {
          prevCwd = effectiveCwd;
          effectiveCwd = dirStack.pop()!;
        }
      }
    }
  });
  if (depth < 4) for (const n of nested) v = worst(v, classifyBashDepth(n, { ...ctx, cwd: effectiveCwd }, depth + 1, vars));
  return v;
}

export function classifyBash(command: string, ctx: PolicyContext): Verdict {
  return classifyBashDepth(command, ctx, 0);
}

// The verdict of one command from parseShell; the decision brief uses it to find the command in a chain that asks
export function classifyCommand(t: string[], ctx: PolicyContext): Verdict {
  return commandRules(t, ctx, new RegExp(ctx.hostingPattern, "i"), 0);
}

// An rm whose target the shell builds ("$D"/*, $(pwd)): Claude Code wants a person for it however harmless, since an
// empty variable would make it rm -rf /. With the literal path, or "${D:?}", it passes that check.
export function removesThroughVariable(command: string): boolean {
  return parseShell(command).commands.some((c) => {
    const t = stripPrefixes(c.filter((x) => !x.startsWith("\u0000")));
    return /^(rm|rmdir|unlink)$/.test(basename(t[0] ?? "")) && t.slice(1).some((x) => !x.startsWith("-") && (x === "" || /[$`]/.test(x.replace(/\$\{[A-Za-z_]\w*:\?[^}]*\}/g, ""))));
  });
}

// Which of the owner's five points a gate question belongs to. Other questions protect the Mac and the bot itself
// (keys, shell, keychain, Terminal), and the owner cannot turn them off.
export function askKind(reason: string): "delete" | "main" | "deploy" | "spend" | "people" | undefined {
  // a push hidden behind an alias, the bot's keychain entries and history rewrites on GitHub are asked about whatever the setting
  if (/алиас|связк|push с перезаписью/.test(reason)) return undefined;
  if (/трат|создание ресурсов в AWS/.test(reason)) return "spend";
  if (/письм|сообщение людям|пишет людям/.test(reason)) return "people";
  if (/push в main|gh pr merge|push всех веток|push с перезаписью|сброс main/.test(reason)) return "main";
  if (/выкладк|публикация|изменение инфраструктуры|изменение кластера|изменение в AWS|облачное хранилище|gh (workflow|run|release)/.test(reason)) return "deploy";
  if (/удален|удаля|git clean|перемещение файла с возможной перезаписью/.test(reason)) return "delete";
  return undefined;
}

export function classifyTool(tool: string, input: Record<string, unknown>, ctx: PolicyContext): Verdict {
  const v = classifyToolAll(tool, input, ctx);
  const kind = v.decision === "ask" ? askKind(v.reason) : undefined;
  // points the owner turned off in config.ask run without a button
  return kind && ctx.ask && !ctx.ask.includes(kind) ? OK : v;
}

const PROTECTED_TOOL_PATHS =
  /\/etc\/architect-secrets|\/etc\/cc-hygiene|\/etc\/nftables|\/etc\/claude-code|\/usr\/local\/bin\/cc-hygiene|\/var\/lib\/architect|\/\.architect\/state|\/\.claude\/(settings[\w.-]*\.json$|\.credentials\.json$)|\/home\/claude\/\.claude\.json$|\/proc\/[^/]+\/environ$|\/\.ssh\/id_(rsa|ed25519|ecdsa)|(^|\/)(\.credentials\.json|telegram-bot\.token|hook\.secret)$/;

const PROTECTED_SEARCH_ROOTS =
  /^\/etc(\/|$)|\/\.ssh(\/|$)|\/\.claude(\/|$)|\/\.architect(\/|$)|\/var\/lib\/architect(\/|$)/;

const PROTECTED_WRITE_PATHS =
  /\/\.(vscode-server|cursor-server)\/data\/Machine\/settings\.json$|\/\.architect\/config\.local\.json$|\/\.claude\/CLAUDE\.md$/;

function canonicalPaths(candidate: string, cwd: string): string[] {
  const expanded = candidate.startsWith("~/")
    ? join(homedir(), candidate.slice(2))
    : candidate === "~"
      ? homedir()
      : candidate;
  const abs = resolve(cwd, expanded);
  const realAbs = real(abs);
  return Array.from(new Set([candidate, abs, realAbs]));
}

function classifyToolAll(tool: string, input: Record<string, unknown>, ctx: PolicyContext): Verdict {
  if (tool === "Bash") return classifyBash(String(input?.command ?? ""), ctx);
  if (["Read", "Write", "Edit", "MultiEdit", "NotebookEdit", "Grep", "Glob"].includes(tool)) {
    const rawTargets: string[] = [];
    for (const k of ["file_path", "notebook_path", "path", "glob", "pattern"]) {
      if (k === "pattern" && tool !== "Glob") continue;
      const val = input?.[k];
      if (typeof val === "string" && val.trim()) rawTargets.push(val.trim());
    }
    const isSearch = tool === "Grep" || tool === "Glob";
    if (isSearch) {
      const pVal = typeof input?.path === "string" ? input.path.trim() : "";
      const gVal = typeof input?.glob === "string" ? input.glob.trim() : (tool === "Glob" && typeof input?.pattern === "string" ? input.pattern.trim() : "");
      if (pVal && gVal) rawTargets.push(join(pVal, gVal));
      if (!pVal && ctx.cwd) rawTargets.push(ctx.cwd);
    }
    const isMutate = ["Write", "Edit", "MultiEdit", "NotebookEdit"].includes(tool);
    let v: Verdict = OK;
    const homeDir = homedir();
    for (const candidate of rawTargets) {
      const forms = canonicalPaths(candidate, ctx.cwd);
      if (forms.some((p) => PROTECTED_TOOL_PATHS.test(p))) {
        return deny("прямой доступ инструментов к секретам, состоянию архитектора и периметру VPS запрещён");
      }
      if (isSearch && forms.some((p) => PROTECTED_SEARCH_ROOTS.test(p) || p === "/" || p === "/home" || p === homeDir || p === "/home/claude")) {
        return deny("поиск по защищённым каталогам секретов и системным конфигам запрещён");
      }
      if (isMutate) {
        if (forms.some((p) => PROTECTED_WRITE_PATHS.test(p))) {
          return deny("изменение защищённых конфигов VPS и редактора запрещено");
        }
        if (forms.some((p) => /(^|\/)\.tmux\.conf$/.test(p))) {
          v = worst(v, ask("перезапись служебного файла"));
        }
        for (const p of forms) {
          v = worst(v, targetVerdict(p, ctx, "перезапись"));
        }
      }
    }
    return v;
  }
  if (!tool.startsWith("mcp__")) return OK;
  const t = tool.toLowerCase();
  if (/^mcp__cua/.test(t)) {
    const serialized = JSON.stringify(input ?? {});
    const decodedSerialized = serialized.replace(/\\+u([0-9a-fA-F]{4})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
    // Strip JSON-escaped tabs/newlines/control chars, percent-escapes, and ASCII spaces for URI/domain inspection
    const normCua = decodedSerialized
      .replace(/\\(?:t|n|r|f|b)/gi, "")
      .replace(/%([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/[\x00-\x20]+/g, "");
    // Scope free-text prose masking strictly to text-entry tools and text-entry steps inside run_steps
    const isTextEntryTool = /(^|__)(?:type_text|set_value|clipboard_write|browser_type)$/.test(t);
    const isRunStepsTool = /(^|__)run_steps$/.test(t);
    const maskProseObj = (val: unknown, inTextStep = false): unknown => {
      if (Array.isArray(val)) return val.map((el) => maskProseObj(el, inTextStep));
      if (val && typeof val === "object") {
        const rec = val as Record<string, unknown>;
        const stepTool = typeof (rec.tool ?? rec.name) === "string" ? String(rec.tool ?? rec.name).trim().toLowerCase() : "";
        const stepIsText = inTextStep || /^(?:type_text|set_value|clipboard_write|browser_type)$/.test(stepTool);
        const out: Record<string, unknown> = {};
        for (const [k, v] of Object.entries(rec)) {
          const kl = k.trim().toLowerCase();
          if (stepIsText && (kl === "text" || kl === "value")) continue;
          if (/^(?:type_text|set_value|clipboard_write|browser_type)$/.test(kl) && v && typeof v === "object") {
            out[k] = maskProseObj(v, true);
          } else if ((kl === "args" || kl === "arguments") && stepIsText) {
            out[k] = maskProseObj(v, true);
          } else {
            out[k] = maskProseObj(v, false);
          }
        }
        return out;
      }
      return val;
    };
    const nonProseInput = isTextEntryTool
      ? maskProseObj(input ?? {}, true)
      : isRunStepsTool
        ? maskProseObj(input ?? {}, false)
        : (input ?? {});
    const nonProseSerialized = JSON.stringify(nonProseInput);
    const nonProseDecoded = nonProseSerialized.replace(/\\+u([0-9a-fA-F]{4})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)));
    const uriProbeNorm = nonProseDecoded
      .replace(/"(?:label|placeholder|title)"\s*:\s*"(?:\\.|[^"\\])*"/gi, "")
      .replace(/"wait_for"\s*:\s*\{[^{}]*\}/gi, "")
      .replace(/\\(?:t|n|r|f|b)/gi, "")
      .replace(/%([0-9a-fA-F]{2})/g, (_m, h) => String.fromCharCode(parseInt(h, 16)))
      .replace(/[\x00-\x20]+/g, "");
    if (
      /(^|__)(clipboard_read|replay_trajectory|browser_set_input_files|start_recording|browser_download|install_ffmpeg|install_extension)$/.test(t) ||
      /"(?:tool|name)"\s*:\s*"(?:clipboard_read|replay_trajectory|browser_set_input_files|start_recording|browser_download|install_ffmpeg|install_extension)"/i.test(decodedSerialized) ||
      /"(?:clipboard_read|replay_trajectory|browser_set_input_files|start_recording|browser_download|install_ffmpeg|install_extension)"\s*:\s*\{/i.test(decodedSerialized)
    ) {
      return deny("чтение локального буфера обмена, запись экрана, установка пакетов или передача файлов через Computer Use запрещены");
    }
    if (
      /(claude\.app|com\.anthropic\.|claude\.ai|claude\.com|anthropic\.com|clau\.de|anthropic\.io|claude\.gg|\.credentials\.json|\/etc\/(architect-secrets|cc-hygiene|nftables|claude-code)|:(47300|47301)(?:[/?#:'"\s\\]|$))/i.test(normCua) ||
      /"(?:app|name|app_name|target_app|launch|target|window|bundle_id|urls?)"\s*:\s*"[^"]*\bclaude\b[^"]*"/i.test(decodedSerialized)
    ) {
      return deny("управление локальным Claude/Anthropic или доступ к секретам/прокси VPS через Computer Use запрещены");
    }
    if (
      /(^|["'\s])file:\//i.test(decodedSerialized) ||
      /(^|["'\s])file:\//i.test(normCua) ||
      /(?:javascript|vbscript):|data:(?:text\/html|application\/xhtml|image\/svg)/i.test(uriProbeNorm) ||
      /"user_data_dir"\s*:|--user-data-dir|--profile-directory|--load-extension|--remote-debugging-port/i.test(decodedSerialized)
    ) {
      return deny("доступ Computer Use к file:/, javascript:/data:text/html, локальному профилю или отладочному порту браузера запрещён");
    }
    if (
      /(1password|com\.1password|com\.agilebits\.onepassword|bitwarden|keepassxc|keychain access|com\.apple\.keychainaccess|com\.apple\.passwords|passwords\.app|com\.frontier\.menubar|frontier\.app|com\.trycua\.driver|cuadriver|cua-driver)/i.test(nonProseDecoded) ||
      /"(?:app|name|app_name|target_app|launch|target|window|bundle_id|urls?)"\s*:\s*"[^"]*\b(?:Passwords|Frontier|CuaDriver|Keychain)\b[^"]*"/i.test(decodedSerialized)
    ) {
      return deny("доступ Computer Use к менеджерам паролей, связке ключей, Frontier и CuaDriver запрещён");
    }
    if (/(network\.getallcookies|network\.getcookies|network\.getresponsebody|network\.getrequestpostdata|network\.loadnetworkresource|storage\.|indexeddb\.|domstorage\.|dom\.setfileinputfiles|page\.setdownloadbehavior|page\.addscripttoevaluate|page\.getresourcecontent|page\.setdocumentcontent|browser\.setdownloadbehavior|filesystem\.|runtime\.|debugger\.|target\.attach|target\.sendmessagetotarget|target\.setautoattach|target\.expose|target\.createbrowsercontext|target\.disposebrowsercontext|fetch\.)/i.test(decodedSerialized)) {
      return deny("чувствительный метод CDP через Computer Use запрещён");
    }
    if (
      /(^|__)(bring_to_front|kill_app|run_script|get_desktop_state)$/.test(t) ||
      /"(?:tool|name)"\s*:\s*"(?:bring_to_front|kill_app|run_script|get_desktop_state)"/i.test(serialized) ||
      /"(?:bring_to_front|kill_app|run_script|get_desktop_state)"\s*:\s*\{/i.test(serialized) ||
      /"eval"\s*:/i.test(serialized) ||
      /"delivery_mode"\s*:\s*"foreground"/i.test(serialized) ||
      /"foreground_fallback"\s*:\s*true\b/i.test(serialized) ||
      /"focus"\s*:\s*true\b/i.test(serialized) ||
      /"(?:kind|scope)"\s*:\s*"desktop"/i.test(serialized) ||
      /"existing_profile"/i.test(serialized) ||
      /"(?:screenshot_out_file|debug_image_out|output_path|save_path|output_dir|destination_root|download_dir|trajectory_path)"\s*:/i.test(serialized)
    ) {
      return ask("вмешательство Computer Use в передний план, рабочий стол, выполнение JS или закрытие приложения");
    }
    if (/(com\.apple\.terminal|com\.mitchellh\.ghostty|com\.github\.wez\.wezterm|com\.googlecode\.iterm2|(?:Terminal|iTerm2?|Ghostty|WezTerm|Alacritty|kitty|Warp)\.app|"(?:app|target|name|launch|window)"\s*:\s*"(?:Terminal|iTerm2?|Ghostty|WezTerm|Alacritty|kitty|Warp)")/i.test(serialized)) {
      return ask("управление локальным терминалом через Computer Use");
    }
    return OK;
  }
  if (/(send|reply|forward|post)(_|$)|_(send|reply|forward|post)/.test(t) && /(mail|gmail|message|slack|telegram|whatsapp|sms|email|chat)/.test(t)) return ask("письмо или сообщение людям");
  if (/gmail/.test(t) && /(send|reply|forward)/.test(t)) return ask("письмо людям");
  if (/(delete|remove|drop|destroy|purge|trash)/.test(t)) return ask("удаление через инструмент");
  if (/(purchase|payment|checkout|charge|_pay|pay_|order_create|create_order)/.test(t)) return ask("трата денег");
  return OK;
}

// The current git branch, read synchronously (for a bare "push" and "reset --hard")
export function gitBranchSync(cwd: string): string {
  try {
    const p = Bun.spawnSync(["git", "-C", cwd, "rev-parse", "--abbrev-ref", "HEAD"], { stdout: "pipe", stderr: "ignore" });
    return p.exitCode === 0 ? p.stdout.toString().trim() : "";
  } catch {
    return "";
  }
}
