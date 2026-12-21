#!/usr/bin/env node
// Ronin Sudoers Audit — a read-only sudo privilege-escalation auditor.
//
// Ronin-authored replacement for the Sudo_Killer capability (owner ruling
// 2026-12-09: "scan their functions and recreate them without the security
// flaws"). Sudo_Killer finds sudo misconfigurations and then EXPLOITS them
// with bundled prebuilt payloads (a credential harvester, an LD_PRELOAD
// shared object, a sudo-token injector, CVE exploit binaries). This module
// keeps the defensive half and designs the rest out:
//
//   - It only READS sudoers files. It never runs sudo, never asks for a
//     password, never escalates, and never writes anything.
//   - It ships no binaries and no payloads. Every check is readable source.
//   - It reports each finding with why it matters and how to fix it, so the
//     owner can harden their own machine. It does not exploit anything.
//
// Authorized use: audit sudoers on a machine you own or are permitted to
// assess. It reads only the files it is pointed at (default: the system
// sudoers and its include directory).
import fs from 'node:fs';
import path from 'node:path';

// Detection data lives in sudoers-rules.json beside this file (a data pack,
// the convention Scripture Armor's own scanner uses for its patterns), so
// the lists can be reviewed and extended without touching the logic.
const RULES = JSON.parse(fs.readFileSync(new URL('./sudoers-rules.json', import.meta.url), 'utf8'));
if (RULES.schema !== 'ronin.sudoers-audit.rules/1') throw new Error('sudoers-rules.json: unexpected schema');
// Binaries that hand out a shell or arbitrary file write when run under sudo.
export const SHELL_ESCAPE_BINARIES = Object.freeze([...RULES.shellEscapeBinaries.names]);
// Variables that make a privileged program load attacker code (DYLD_* is the
// macOS analog of Linux LD_PRELOAD, which Sudo_Killer's Env_exploit.so abused).
export const LOADER_ENV_VARS = Object.freeze([...RULES.loaderEnvVars.names]);

const SEVERITY_ORDER = { critical: 4, high: 3, medium: 2, low: 1, info: 0 };

// Join backslash continuations, strip comments (but keep #include /
// #includedir, which are directives that happen to start with '#').
export function logicalLines(text) {
  const out = [];
  const raw = String(text).split(/\r?\n/);
  let buf = '', start = 0;
  for (let i = 0; i < raw.length; i++) {
    let line = raw[i];
    if (!buf) start = i + 1;
    const directive = /^\s*[#@]include(dir)?\b/.test(line);
    if (!directive) {
      const hash = line.indexOf('#');
      if (hash >= 0) line = line.slice(0, hash);
    }
    if (/\\\s*$/.test(line)) { buf += line.replace(/\\\s*$/, ' '); continue; }
    buf += line;
    // sudoers treats any run of whitespace as one separator.
    const trimmed = buf.replace(/\s+/g, ' ').trim();
    if (trimmed) out.push({ line: start, text: trimmed });
    buf = '';
  }
  if (buf.trim()) out.push({ line: start, text: buf.replace(/\s+/g, ' ').trim() });
  return out;
}

// Split a comma list, ignoring escaped commas and commas inside a runas
// "(...)" group, so "(ALL, !root) /usr/bin/id" stays one entry.
function splitCommas(s) {
  const parts = [];
  let depth = 0, cur = '';
  for (let i = 0; i < s.length; i++) {
    const c = s[i];
    if (c === '\\' && i + 1 < s.length) { cur += c + s[++i]; continue; }
    if (c === '(') depth++;
    else if (c === ')') depth = Math.max(0, depth - 1);
    if (c === ',' && depth === 0) { parts.push(cur); cur = ''; continue; }
    cur += c;
  }
  parts.push(cur);
  return parts.map((x) => x.trim()).filter(Boolean);
}

// Parse sudoers text into Defaults, aliases, include directives and rules.
export function parseSudoers(text) {
  return parseSudoersLines(logicalLines(text));
}

export function parseSudoersLines(lines) {
  const result = { defaults: [], cmndAliases: {}, includes: [], rules: [] };
  for (const { line, text: t } of lines) {
    let m;
    if ((m = t.match(/^[#@](include|includedir)\s+(.+)$/))) {
      result.includes.push({ line, kind: m[1], target: m[2].trim() });
      continue;
    }
    if ((m = t.match(/^Defaults([:@!>][^\s]*)?\s+(.+)$/))) {
      for (const opt of splitCommas(m[2])) result.defaults.push({ line, scope: m[1] || '', option: opt });
      continue;
    }
    if ((m = t.match(/^Cmnd_Alias\s+(.+)$/))) {
      for (const def of m[1].split(/(?<!\\):/)) {
        const eq = def.indexOf('=');
        if (eq < 0) continue;
        result.cmndAliases[def.slice(0, eq).trim()] = splitCommas(def.slice(eq + 1));
      }
      continue;
    }
    if (/^(User|Runas|Host)_Alias\s/.test(t)) continue;
    // User spec: who host = (runas) TAG: cmd, cmd  [: host = ... more specs]
    if ((m = t.match(/^(\S+)\s+(\S+)\s*=\s*(.+)$/))) {
      result.rules.push({ line, who: m[1], host: m[2], spec: m[3] });
    }
  }
  return result;
}

// Expand one rule spec into command entries with their runas and tags.
export function expandRule(rule, cmndAliases) {
  const entries = [];
  let runas = '', tags = [];
  for (let part of splitCommas(rule.spec)) {
    const ra = part.match(/^\(([^)]*)\)\s*(.*)$/);
    if (ra) { runas = ra[1].trim(); part = ra[2]; tags = []; }
    let tm;
    while ((tm = part.match(/^([A-Z_]+):\s*(.*)$/)) && /^(NOPASSWD|PASSWD|NOEXEC|EXEC|SETENV|NOSETENV|LOG_INPUT|NOLOG_INPUT|LOG_OUTPUT|NOLOG_OUTPUT|MAIL|NOMAIL|FOLLOW|NOFOLLOW|INTERCEPT|NOINTERCEPT)$/.test(tm[1])) {
      tags = tags.filter((x) => x !== tm[1].replace(/^NO/, '') && x !== 'NO' + tm[1]);
      tags.push(tm[1]);
      part = tm[2];
    }
    const cmd = part.trim();
    if (!cmd) continue;
    const negated = cmd.startsWith('!');
    const bare = negated ? cmd.slice(1).trim() : cmd;
    const expanded = cmndAliases[bare] ? cmndAliases[bare] : [bare];
    for (const c of expanded) entries.push({ runas, tags: [...tags], command: c, negated });
  }
  return entries;
}

const baseName = (cmd) => path.basename(cmd.split(/\s+/)[0] || '');

// Audit parsed sudoers. `file` names the source for locations; `stat` (if
// given) is used for the ownership/permission check.
export function auditParsed(parsed, { file = '<sudoers>' } = {}) {
  const findings = [];
  const add = (severity, rule, line, detail, fix) => findings.push({ severity, rule, location: `${file}:${line}`, detail, fix });

  for (const d of parsed.defaults) {
    const opt = d.option.replace(/\s+/g, '');
    if (opt === '!env_reset') add('high', 'env-reset-disabled', d.line, 'Defaults !env_reset keeps the caller\'s whole environment for privileged commands, so loader variables reach root.', 'Remove "!env_reset"; sudo resets the environment by default.');
    if (opt === '!authenticate') add('high', 'authenticate-disabled', d.line, 'Defaults !authenticate lets every covered rule run with no password, like NOPASSWD everywhere.', 'Remove "!authenticate".');
    let km;
    if ((km = d.option.match(/^env_keep\s*[+-]?=\s*(.*)$/))) {
      const kept = km[1].replace(/^"|"$/g, '').split(/[\s,]+/).filter(Boolean);
      for (const v of kept) if (LOADER_ENV_VARS.includes(v.replace(/\*$/, ''))) add('high', 'env-keep-loader', d.line, `env_keep preserves ${v}, a variable that makes a privileged program load attacker-chosen code${v.startsWith('DYLD_') ? ' (the macOS analog of LD_PRELOAD)' : ''}.`, `Drop ${v} from env_keep.`);
    }
    if ((km = opt.match(/^timestamp_timeout=(-?\d+)/)) && (Number(km[1]) < 0 || Number(km[1]) > 60)) add('low', 'long-timestamp', d.line, `timestamp_timeout=${km[1]} keeps a sudo session authenticated ${Number(km[1]) < 0 ? 'forever' : 'for a long time'}, widening the window to reuse it.`, 'Use the default (5 minutes) or less.');
  }
  if (!parsed.defaults.some((d) => /^secure_path=/.test(d.option.replace(/\s+/g, '')))) {
    findings.push({ severity: 'low', rule: 'no-secure-path', location: file, detail: 'No Defaults secure_path: privileged commands inherit the caller\'s PATH, so a writable directory early in PATH can shadow a system binary.', fix: 'Add Defaults secure_path="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin".' });
  }

  for (const rule of parsed.rules) {
    for (const e of expandRule(rule, parsed.cmndAliases)) {
      if (e.negated) continue;
      const nopasswd = e.tags.includes('NOPASSWD');
      const who = rule.who;
      const bin = baseName(e.command);
      if (e.command === 'ALL') {
        if (who === 'root') continue; // root already is root; the stock rule grants nothing new
        if (nopasswd) {
          add('critical', 'nopasswd-all', rule.line, `${who} may run ANY command as ${e.runas || 'root'} with no password.`, 'Remove NOPASSWD, or narrow the rule to the exact commands needed.');
        } else {
          // A password-protected "may run anything" rule is the normal admin
          // grant (macOS ships "%admin ALL = (ALL) ALL"). Reported, not alarmed.
          add('info', 'all-commands', rule.line, `${who} may run any command as ${e.runas || 'root'} after entering a password (the standard admin grant).`, 'Expected for admins; narrow it only if this account should not be a full admin.');
        }
      } else if (SHELL_ESCAPE_BINARIES.includes(bin)) {
        add(nopasswd ? 'high' : 'medium', nopasswd ? 'nopasswd-shell-escape' : 'shell-escape', rule.line,
          `${who} may run ${e.command} as ${e.runas || 'root'}${nopasswd ? ' with no password' : ''}; ${bin} can spawn a root shell or write any file, defeating the narrow rule.`,
          `Do not grant ${bin} through sudo; use a purpose-built wrapper or sudoedit for file edits.`);
      }
      if (/\*/.test(e.command) && e.command !== 'ALL') add('medium', 'wildcard-command', rule.line, `${who} rule "${e.command}" uses a wildcard; extra arguments or path tricks can widen what it allows.`, 'Spell out exact arguments; avoid * in command specs.');
      if (/^sudoedit\b/.test(e.command) && /\*|\.\./.test(e.command)) add('high', 'sudoedit-wildcard', rule.line, `sudoedit target "${e.command}" uses a wildcard or "..", which older sudo let escape to arbitrary files (CVE-2015-5602, CVE-2023-22809).`, 'Name exact files; keep sudo current.');
      if (/(^|,)\s*ALL\s*,\s*!\s*root\b/.test(e.runas) || /^\s*ALL\s*,\s*!root\s*$/.test(e.runas)) add('high', 'runas-negation-root', rule.line, `${who} runas "(${e.runas})" excludes root by negation; sudo before 1.8.28 runs it as root via user id -1 (CVE-2019-14287).`, 'List allowed target users explicitly instead of ALL, !root; keep sudo current.');
      if (e.tags.includes('SETENV')) add('medium', 'setenv-tag', rule.line, `${who} rule ${e.command} carries SETENV, letting the caller set loader variables for the privileged command.`, 'Remove the SETENV tag.');
    }
  }
  return findings;
}

// Ownership / permission check on a sudoers file or include directory.
export function permissionFindings(file, st) {
  const out = [];
  if (!st) return out;
  const groupOrOtherWrite = (st.mode & 0o022) !== 0;
  if (st.uid !== 0) out.push({ severity: 'critical', rule: 'sudoers-not-root-owned', location: file, detail: `${file} is owned by uid ${st.uid}, not root, so its owner can grant themselves root.`, fix: `chown root:wheel ${file}` });
  if (groupOrOtherWrite) out.push({ severity: 'critical', rule: 'sudoers-writable', location: file, detail: `${file} is writable by group or others (mode ${(st.mode & 0o777).toString(8)}), so a non-root user can add a rule granting root.`, fix: `chmod ${st.isDirectory() ? '755' : '440'} ${file}` });
  return out;
}

// Collect the default sudoers targets (resolving the include directory).
export function defaultTargets() {
  const base = fs.existsSync('/private/etc/sudoers') ? '/private/etc' : '/etc';
  const targets = [path.join(base, 'sudoers')];
  const dir = path.join(base, 'sudoers.d');
  if (fs.existsSync(dir)) targets.push(dir);
  return targets;
}

// Audit a list of files/directories. Read-only: unreadable files (sudoers is
// usually root-only) are reported as such, never escalated around.
export function auditPaths(paths) {
  const findings = [], audited = [], unreadable = [];
  const visit = (p) => {
    let st;
    try { st = fs.statSync(p); } catch (e) { unreadable.push({ path: p, reason: e.code || 'missing' }); return; }
    findings.push(...permissionFindings(p, st));
    if (st.isDirectory()) {
      let names = [];
      try { names = fs.readdirSync(p); } catch (e) { unreadable.push({ path: p, reason: e.code || 'unreadable' }); return; }
      // sudo skips names with a dot or ending in ~ inside an include dir.
      for (const n of names.sort()) if (!n.includes('.') && !n.endsWith('~')) visit(path.join(p, n));
      return;
    }
    let text;
    try { text = fs.readFileSync(p, 'utf8'); } catch (e) { unreadable.push({ path: p, reason: e.code || 'unreadable' }); return; }
    audited.push(p);
    findings.push(...auditParsed(parseSudoers(text), { file: p }));
  };
  for (const p of paths) visit(p);
  findings.sort((a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity]);
  return { audited, unreadable, findings };
}

const USAGE = `Ronin Sudoers Audit — read-only sudo privilege-escalation auditor

Usage: sudoers-audit.mjs [path ...] [--json]

  path     sudoers file(s) or include directories to audit
           (default: the system sudoers and its sudoers.d directory)
  --json   print machine-readable JSON
  --help   show this help

Reads sudoers only. Never runs sudo, never asks for a password, never
writes. Sudoers is usually readable only by root: to audit it fully run
"sudo node sudoers-audit.mjs" yourself; this tool will not escalate.`;

function main(argv) {
  if (argv.includes('--help') || argv.includes('-h')) { console.log(USAGE); return 0; }
  const json = argv.includes('--json');
  const paths = argv.filter((a) => !a.startsWith('--'));
  const report = auditPaths(paths.length ? paths : defaultTargets());
  if (json) { console.log(JSON.stringify(report, null, 2)); return 0; }
  console.log(`Ronin Sudoers Audit — ${report.audited.length} file(s) read, ${report.findings.length} finding(s)`);
  for (const u of report.unreadable) console.log(`  not read: ${u.path} (${u.reason}) — run with sudo yourself to audit it`);
  for (const f of report.findings) console.log(`  [${f.severity.toUpperCase()}] ${f.rule} @ ${f.location}\n      ${f.detail}\n      fix: ${f.fix}`);
  return 0;
}

if (process.argv[1] && path.resolve(process.argv[1]) === new URL(import.meta.url).pathname) process.exitCode = main(process.argv.slice(2));
