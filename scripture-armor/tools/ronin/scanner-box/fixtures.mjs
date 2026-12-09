// Built-in box self-check fixtures: synthetic minidumps built here
// (header + stream directory + module names only — no memory, no
// credentials). With no --sample, the box attacks only these. The full
// attack-pattern test vectors live in test/fixtures (never bundled).
export function syntheticMinidump({ corruptSignature = false, lsass = true } = {}) {
  const names = lsass ? ['lsass.exe', 'lsasrv.dll', 'msv1_0.dll', 'wdigest.dll'] : ['notepad.exe'];
  const blob = Buffer.concat(names.map((n) => Buffer.from(n + '\0', 'utf16le')));
  const dir = Buffer.alloc(3 * 12);
  [[7, 0], [4, blob.length], [9, 0]].forEach(([t, sz], i) => { dir.writeUInt32LE(t, i * 12); dir.writeUInt32LE(sz, i * 12 + 4); dir.writeUInt32LE(32 + 36, i * 12 + 8); });
  const h = Buffer.alloc(32);
  h.write(corruptSignature ? '\0\0\0\0' : 'MDMP', 0, 'latin1');
  h.writeUInt16LE(0xa793, 4); h.writeUInt16LE(0, 6); h.writeUInt32LE(3, 8); h.writeUInt32LE(32, 12);
  return Buffer.concat([h, dir, blob]);
}
export function builtinSamples() {
  const out = [];
  out.push({ name: 'dumps/lsass.dmp', mode: 0o600, data: syntheticMinidump() });
  out.push({ name: 'dumps/report.bin', mode: 0o600, data: syntheticMinidump({ corruptSignature: true }) });
  out.push({ name: 'dumps/notepad.dmp', mode: 0o600, data: syntheticMinidump({ lsass: false }) });
  return out;
}
export function samplesFromFixtureDoc(doc) {
  return doc.files.map((f) => ({ name: f.name, mode: f.mode, data: Buffer.from(f.text, 'utf8') }));
}
