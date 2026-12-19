// Synthetic boxed fixtures for Ronin defensive analyzers. These are
// planted indicators only — no live credentials, no implants, no payloads.
export function boxedDefenseSamples() {
  return [
    { name: 'c2/sliver-implant-config.json', mode: 0o600, data: Buffer.from('{"implant-config":true,"note":"synthetic boxed fixture"}\n') },
    { name: 'c2/mythic-callback-profile.json', mode: 0o600, data: Buffer.from('{"mythic-profile":true,"note":"synthetic boxed fixture"}\n') },
    { name: 'c2/caldera-operation.json', mode: 0o600, data: Buffer.from('{"caldera-operation":true,"note":"synthetic boxed fixture"}\n') },
    { name: 'secrets/app.env', mode: 0o600, data: Buffer.from('password=PLACEHOLDER-NOT-A-REAL-SECRET\n') },
    { name: 'secrets/id_fixture', mode: 0o600, data: Buffer.from('-----BEGIN PRIVATE KEY-----\nPLACEHOLDER\n-----END PRIVATE KEY-----\n') },
    { name: 'sudoers/sudoers', mode: 0o600, data: Buffer.from('Defaults secure_path="/usr/bin:/bin"\nalice ALL=(ALL) NOPASSWD: ALL\n') },
    { name: 'phish/gophish-config.json', mode: 0o600, data: Buffer.from('{"gophish-campaign":true,"note":"synthetic boxed fixture"}\n') },
    { name: 'sbom/package.json', mode: 0o600, data: Buffer.from('{"name":"boxed-fixture","version":"0.0.0"}\n') },
    { name: 'forensic/note.txt', mode: 0o600, data: Buffer.from('synthetic forensic note\n') },
  ];
}
