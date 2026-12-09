// Ronin ATT&CK surface — persistence (T1543.001/.004, T1053.003, T1037.002, T1546.004, T1137, T1546.014).
// Reports persistence entries in the boxed tree and actively probes whether
// the boxed persistence locations are writable. Never installs anything.
import path from 'node:path';
import { walk, readText, underDir, endsWithPath, plistDict, finding } from './_walk.mjs';
export const TECHNIQUES = ['T1543.001', 'T1543.004', 'T1053.003', 'T1037.002', 'T1546.004', 'T1137', 'T1546.014'];
export async function scan(ctx) {
  const R = ctx.rules.persistence, D = ctx.rules.lolbinDownload.patterns.map((p) => ({ ...p, rx: new RegExp(p.re, 'i') }));
  const out = [], probed = new Set();
  const badArgs = (s) => D.filter((p) => p.rx.test(s)).map((p) => p.id);
  for (const f of walk(ctx.root)) {
    const dir = path.posix.dirname(f.rel);
    if (f.st.isFile() && R.launchdDirs.some((d) => underDir(f.rel, d)) && f.name.endsWith('.plist')) {
      const p = plistDict(readText(f.abs));
      const args = R.programKeys.flatMap((k) => (Array.isArray(p[k]) ? p[k] : [p[k]])).filter(Boolean);
      const cmd = args.join(' ');
      const selfStarts = R.selfStartKeys.some((k) => p[k] === true);
      out.push(finding('persistence-agent', selfStarts ? 'medium' : 'low', f.rel, `${p.Label || f.name} runs ${cmd || '(no program)'}${selfStarts ? ' automatically' : ''}`, 'T1543'));
      if (R.untrustedProgramDirs.some((u) => cmd.includes(u))) out.push(finding('persistence-agent-untrusted-path', 'high', f.rel, 'program lives in a world-writable or download location', 'T1543'));
      for (const id of badArgs(cmd)) out.push(finding('persistence-agent-' + id, 'critical', f.rel, 'persistence entry runs a download/decode-and-execute chain', 'T1543'));
      if (/^com\.apple\./.test(p.Label || '') && !f.rel.startsWith('System/')) out.push(finding('persistence-agent-apple-impersonation', 'high', f.rel, 'third-party location uses an Apple-reserved label', 'T1036.005'));
      if (f.st.mode & 0o022) out.push(finding('persistence-agent-writable', 'high', f.rel, 'persistence definition is group/world-writable', 'T1543'));
    }
    if (f.st.isFile() && R.cronPaths.some((c) => endsWithPath(f.rel, c) || underDir(f.rel, c))) {
      const lines = (readText(f.abs) || '').split('\n').filter((l) => l.trim() && !l.trim().startsWith('#'));
      for (const l of lines) out.push(finding(badArgs(l).length ? 'persistence-schedule-download-exec' : 'persistence-schedule', badArgs(l).length ? 'critical' : 'low', f.rel, l.slice(0, 200), 'T1053.003'));
    }
    if (f.st.isFile() && R.loginHookFiles.some((h) => endsWithPath(f.rel, h))) {
      const p = plistDict(readText(f.abs));
      for (const k of R.loginHookKeys) if (p[k]) out.push(finding('persistence-login-hook', 'high', f.rel, `${k} = ${p[k]}`, 'T1037.002'));
    }
    if (f.st.isFile() && R.loginItemFiles.some((h) => endsWithPath(f.rel, h))) out.push(finding('persistence-login-items-db', 'info', f.rel, 'background task / Login Items database present', 'T1547.015'));
    if (f.st.isFile() && R.shellRcFiles.some((h) => endsWithPath(f.rel, h))) {
      for (const [i, l] of (readText(f.abs) || '').split('\n').entries()) for (const id of badArgs(l)) out.push(finding('persistence-shell-rc-' + id, 'critical', `${f.rel}:${i + 1}`, 'shell startup file runs ' + id, 'T1546.004'));
    }
    if (f.st.isFile() && (R.periodicDirs.some((d) => underDir(f.rel, d)) || R.emondDirs.some((d) => underDir(f.rel, d)))) out.push(finding('persistence-periodic-or-emond', 'medium', f.rel, 'periodic/emond hook present', 'T1546.014'));
    if (f.st.isFile() && R.officeStartupDirs.some((d) => underDir(f.rel, d))) out.push(finding('persistence-office-startup', 'high', f.rel, 'file in an Office startup folder loads with every launch', 'T1137'));
    // Active probe (box only): is this persistence location writable by the scanning user?
    if (f.st.isDirectory() && [...R.launchdDirs, ...R.periodicDirs, ...R.officeStartupDirs].some((d) => endsWithPath(f.rel, d)) && !probed.has(f.rel)) {
      probed.add(f.rel);
      if (ctx.probeWritable(f.abs)) out.push(finding('persistence-location-writable', f.rel.startsWith('System/') || R.privilegedDirSuffixes.some((d) => f.rel.endsWith(d)) ? 'high' : 'info', f.rel, 'boxed persistence location accepts new files (active probe; probe file removed)', 'T1543'));
    }
  }
  return out;
}
