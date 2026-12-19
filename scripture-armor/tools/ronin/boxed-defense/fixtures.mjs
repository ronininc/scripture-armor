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
    { name: 'attack/T1059.yaml', mode: 0o600, data: Buffer.from('attack_technique: T1059\ndisplay_name: synthetic technique definition\n') },
    { name: 'ghostwriter/report-template.md', mode: 0o600, data: Buffer.from('# report-template\nfinding template fixture\n') },
    { name: 'lsass/indicator.txt', mode: 0o600, data: Buffer.from('lsass indicator fixture — no dump bytes\n') },
    { name: 'graphql/schema.graphql', mode: 0o600, data: Buffer.from('type Query { ping: String }\n# introspection fixture __schema\n') },
    { name: 'ike/ipsec.conf', mode: 0o600, data: Buffer.from('conn boxed-fixture\n  ikev2=yes\n  keyexchange=ike\n') },
    { name: 'snmp/snmpd.conf', mode: 0o600, data: Buffer.from('rocommunity PLACEHOLDER-NOT-A-REAL-COMMUNITY\n') },
  ];
}
