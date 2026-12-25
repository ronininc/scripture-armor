// Files that are not plain text, built in memory: flawed ones and safe look-alikes.
// The certificates are made for this test; their private keys were never kept.
import crypto from 'node:crypto';
import zlib from 'node:zlib';

const CERT = {
  root: 'MIIDETCCAfmgAwIBAgIUYrOyA9SvhRbeYFjXjtzszAEhtOAwDQYJKoZIhvcNAQEFBQAwFzEVMBMGA1UEAwwMRXhhbXBsZSBSb290MCAXDTI2MTIyNTA1NTIxMFoYDzIxMjYxMjAxMDU1MjEwWjAXMRUwEwYDVQQDDAxFeGFtcGxlIFJvb3QwggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC1aSxYYtUO99ur23W0AUllziL2DjQew6ZsEAVwQNo6rDCPf4HsorPirmg1zMDOJUFo/PQb5kapZyGPwFpSidzVO73RO4WjM0XHoV+/uSzHLzYtQg4RkAv8u/NnJAJ1/c81nGubU4ocwAqyBKUtZO8yt5Mn2tuqgOQZO1CM2r9fRQmlSqLdUGnz5NrPIv4IOhUZF/5g6MKFLW/n0+pFQ8PKx6Y3KQ0760Eb2AvLGIbH82+UteMPkOOCiXmDKhNZJEI7oGxiUcUSP4RUexZERM/LWTlMeQ6Lt5uvVVEtjmx8sfqgUAHP97XOizZzDJ/wfpqYbF7NFP8x2EuM8VSvNQSRAgMBAAGjUzBRMB0GA1UdDgQWBBRxhoIY00RdeS7cGIc8zomHsD7nsjAfBgNVHSMEGDAWgBRxhoIY00RdeS7cGIc8zomHsD7nsjAPBgNVHRMBAf8EBTADAQH/MA0GCSqGSIb3DQEBBQUAA4IBAQCNDg9Xsk2YpSPMM9Exa1Btv7R+fftjBHg93ZCfSGJlNMNpjLJwlYjUWziyuRJ6aXkFq14TyME4EVEC4PHNldI1+8LWXEmYIIymIGcur1iEyHM8ULdS0DEQVF44gPGJyHhJ2cr/l75WueBhrzBEBuf0Fuadkjvz+RZoc2UuvYC1Ije8nesbGRyredYifyQB291RRKpkOS3n+ilb4C15oq8QmBI0OVVy+YzFR6W9VcIB14rKu8vCYFF6jtWuHSQ0LoVtGHVoWq/VzYor+HzruejFLAk/U4vpKixev3iewbQQJm2A5oqNgWmCKSuQAcVMcGsc85n8HmedeAyFiEHsN53P',
  short: 'MIICNjCCAR4CFBlwvnFxdVjguhFL270nF2N3y8aDMA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDEV4YW1wbGUgUm9vdDAgFw0yNjEyMjUwNTUyMTBaGA8yMTI2MTIwMTA1NTIxMFowGjEYMBYGA1UEAwwPYXBpLmV4YW1wbGUuY29tMIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQCh49gw78rsRskeN8qVJKHewxwirEU5n6AqcmBy7ZTIXFWeeIZ/91ujPG0NHed2KeO6B7kpY9imCKTYaSExybEo2c2MemihpqSIUbdvGjS51yWD9t5LB58GemM4Dl7sj04iRt7FpPCG0g01NYO/kWpb1UT7qrqYA5lvkZw7GwS46wIDAQABMA0GCSqGSIb3DQEBCwUAA4IBAQBdDXjeGZzf+KXRNsaxZM/KLw9nUFGxxQ/056dzdJRtfRXUCZVj4Nnl4JghVpf+l3d3TrTkoYCbU3PtsfvqXbOB3Y4s5astgX2t9CBVr0JVUy0wek/rRHpjN/T61U0S/UfKhJnKmct28uPG1/9D/Ed9t6sokc+dBWecnQkkC4T870liWTr4Gsn2MJFGjo0jKpLK6Ri+yCXH64W2Spe48fW+U9I1I8M5oSPZPcaKO5aP0nyTUm+sQtzuLbq4NVmcmMwf8p+83fyIYJ2xNb+lfgjNxAuQMtkcwrNdVtDM4p32A/k8If8ON90lHphrVPM5RdR/4Oy4zhB/BwhTw9D3FBuw',
  sha1: 'MIICuzCCAaMCFBlwvnFxdVjguhFL270nF2N3y8aEMA0GCSqGSIb3DQEBBQUAMBcxFTATBgNVBAMMDEV4YW1wbGUgUm9vdDAgFw0yNjEyMjUwNTUyMTBaGA8yMTI2MTIwMTA1NTIxMFowGzEZMBcGA1UEAwwQc2hvcC5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM3ea09SmseaZqFgT7OZQzW7jtFEEsJ34+mMkhhf+mV+m180yojWt0PMqFmCVStrtbV3XWGJskqm7phTXyBDHNUjgx/HgH9yQwrJkKXv1LeloxSbX79nIQThw0dLMLHjSoR2vxYyTCLapsSfK9gGlTG2ZDf0Hh6EEa3MbEg61sUGWNkC+UVrLWcTsSmNM10lYD64lDXnvmEPz9ZTl+JfCUTrnbDAd89rrZ3Z48vG6/638RpBkSR0r/hbnfWKPByEMICtC0raHNK8ozJpun6tF/YvIIyHPNTTkfXL0Cc9QPSlRGKfvB22QsiX9bJzW5VUKVihE2wYAbSUnNi9xEFYsikCAwEAATANBgkqhkiG9w0BAQUFAAOCAQEAsXUHexLFF6ph8zQery8kXiazFNNbPfgYLwXQDK4N4/razorBcp+2/DnQGtw1wlV+yNESV3xeW0wOP1sykA+nvOxbswPcjUn4hh5WW39j9Z8H9vOFoTmSBJYhYVbUYKfwbkPovVWO9igSXbIGlsg48OE/Z/PuOwMU12gM1NjPVvzb05NQ2RtMlGcJT+2IJY2UKiSQMOFRb5eFNqaiZqI8as/6qEy6tDXBNMhaJ2RGg2ZW/2dE9W3r/TuXUf/lg2++v30J6gKGkSczJ7zc83HE/XGqP79TsnuDPdDob0K/wPKzK0BH5nqM0HadR/9QFJM8GUb2kanAYMi6OFQP/2cAxA==',
  fine: 'MIICuzCCAaMCFBlwvnFxdVjguhFL270nF2N3y8aFMA0GCSqGSIb3DQEBCwUAMBcxFTATBgNVBAMMDEV4YW1wbGUgUm9vdDAgFw0yNjEyMjUwNTUyMTBaGA8yMTI2MTIwMTA1NTIxMFowGzEZMBcGA1UEAwwQc2hvcC5leGFtcGxlLmNvbTCCASIwDQYJKoZIhvcNAQEBBQADggEPADCCAQoCggEBAM3ea09SmseaZqFgT7OZQzW7jtFEEsJ34+mMkhhf+mV+m180yojWt0PMqFmCVStrtbV3XWGJskqm7phTXyBDHNUjgx/HgH9yQwrJkKXv1LeloxSbX79nIQThw0dLMLHjSoR2vxYyTCLapsSfK9gGlTG2ZDf0Hh6EEa3MbEg61sUGWNkC+UVrLWcTsSmNM10lYD64lDXnvmEPz9ZTl+JfCUTrnbDAd89rrZ3Z48vG6/638RpBkSR0r/hbnfWKPByEMICtC0raHNK8ozJpun6tF/YvIIyHPNTTkfXL0Cc9QPSlRGKfvB22QsiX9bJzW5VUKVihE2wYAbSUnNi9xEFYsikCAwEAATANBgkqhkiG9w0BAQsFAAOCAQEAIzilpnXMKxSenwpOW8I3cQQWXH3Kgapmqav2t/tadae75uhe4nREQ9VNgnwjyTvsqHV0c4y0WNysZX3y1Rchs+Eh+MzdXIKvaLcFSh3yHZFd7Ee8O81tW2eH+auAFLfkue+EpDvg1Uj0DvLhXsc4MbQIPSLdhlY+cjz+BIo/lw96Ab5PvVCRPT768r4hyUEKwyzEjBBUbgXxkP91hjFTTIruhf8cFIWT6SRHt0GUh3Me1Vd1SlFxfADHbe4YRQfLd3290G/OqfnRORBuVae6qS41ipganm8rZmt+krVq40lyvDqfgGzfOHlJFswcorJy2rC0j93EVxHKFh2iO6Thjg==',
  curve: 'MIIB7TCB1gIUGXC+cXF1WOC6EUvbvScXY3fLxoYwDQYJKoZIhvcNAQELBQAwFzEVMBMGA1UEAwwMRXhhbXBsZSBSb290MCAXDTI2MTIyNTA1NTIxMFoYDzIxMjYxMjAxMDU1MjEwWjAZMRcwFQYDVQQDDA5lYy5leGFtcGxlLmNvbTBZMBMGByqGSM49AgEGCCqGSM49AwEHA0IABAF5+4o85MoS3t5QcW2X/kADeuIhqhumNIFSDDmRj9CVqNQbclZFqZ0lHtz/Fr1BynRqEGaxS3qyeloT/RQbNUYwDQYJKoZIhvcNAQELBQADggEBABk0BlZ8Fk1se9dWv+OB7ILJcpEyDBboE5TjWhAmz17oYN+dMTYETT/MAvZ8yvbztU7YHmIvt0YN1qhJQh2t4/UwVA0gY9b6gn7u5lN+Qt9C3cE8slnag3UYZGtCrr7YHOdiN4zzTRToilTvmCl0e0R2Xv66xoR3dIXRQ9CI5IHO2iz60tTG8jpTEG0RAZL1GVj0pPOETYsOTC1ZLmeTMpG0ArtLFkZh7/zdTneIYRhtPR+7lXiA7ZhA8qQRby+JyhVtkbNWc7RFC8HIcb4yKtyqOCJn7L1Aa5CE5lP0AXFZmMujEPnB8Muio6Ad8oIhkWH4wrnWpAwM7yxIDnzQsPo=',
};
const pem = (k) => `-----BEGIN CERTIFICATE-----\n${CERT[k].match(/.{1,64}/g).join('\n')}\n-----END CERTIFICATE-----\n`;
const hex = (s) => Buffer.from(s.replace(/\s/g, ''), 'hex'), cat = (...parts) => Buffer.concat(parts.map((p) => (Buffer.isBuffer(p) ? p : Buffer.from(p, 'latin1')))), pad = (b, n) => cat(b, Buffer.alloc(Math.max(0, n - b.length)));
const le = (n, size) => { const b = Buffer.alloc(size); b.writeUIntLE(n, 0, size); return b; }, be = (n, size) => { const b = Buffer.alloc(size); b.writeUIntBE(n, 0, size); return b; };

// entries: [name, data, { flags, method }]
export function zip(entries) {
  const parts = [], list = []; let at = 0;
  for (const [name, data = '', { flags = 0, method = 8, attrs = 0 } = {}] of entries) {
    const raw = Buffer.from(data, 'latin1'), packed = method === 8 ? zlib.deflateRawSync(raw) : raw, n = Buffer.from(name), mid = [le(flags, 2), le(method, 2), le(0, 4), le(zlib.crc32(raw), 4), le(packed.length, 4), le(raw.length, 4), le(n.length, 2)];
    const local = cat(hex('504b0304 1400'), ...mid, le(0, 2), n, packed); parts.push(local);
    list.push(cat(hex('504b0102 1403 1400'), ...mid, le(0, 2), le(0, 2), le(0, 2), le(0, 2), le(attrs, 4), le(at, 4), n)); at += local.length;
  }
  const dir = cat(...list); return cat(...parts, dir, hex('504b0506 0000 0000'), le(entries.length, 2), le(entries.length, 2), le(dir.length, 4), le(at, 4), le(0, 2));
}
// entries: [name, data, { mode, type, link }]
export function tar(entries) {
  return cat(...entries.map(([name, data = '', { mode = 0o644, type = '0', link = '' } = {}]) => {
    const h = Buffer.alloc(512), oct = (n, w) => n.toString(8).padStart(w - 1, '0') + '\0'; h.write(name); h.write(oct(mode, 8), 100); h.write(oct(0, 8), 108); h.write(oct(0, 8), 116); h.write(oct(data.length, 12), 124); h.write(oct(0, 12), 136); h.write('        ', 148); h.write(type, 156); h.write(link, 157); h.write('ustar\0' + '00', 257);
    let sum = 0; for (const b of h) sum += b; h.write(sum.toString(8).padStart(6, '0') + '\0 ', 148); return pad(cat(h, data), 512 + Math.ceil(data.length / 512) * 512);
  }), Buffer.alloc(1024));
}
const office = (...more) => zip([['[Content_Types].xml', '<Types/>'], ['word/document.xml', '<w:document>Offer</w:document>'], ...more]);
const rels = (type, target) => `<Relationships><Relationship Id="r1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/${type}" Target="${target}" TargetMode="External"/></Relationships>`;
const pdf = (objects) => `%PDF-1.7\n${objects}\ntrailer\n<< /Root 1 0 R >>\n%%EOF\n`;
const photo = (gps) => { // a JPEG with an Exif block; its first folder points to the place, or not
  const n = gps ? 1 : 0, tiff = cat('II*\0', le(8, 4), le(1 + n, 2), hex('1201 0300 01000000 01000000'), gps ? cat(hex('2588 0400 01000000'), le(26 + 12, 4)) : '', le(0, 4)), place = cat(le(2, 2), hex('0200 0500 03000000'), le(80, 4), hex('0400 0500 03000000'), le(104, 4), le(0, 4)), numbers = cat(...[33, 27, 4, 112, 4, 26].map((v) => cat(le(v, 4), le(1, 4))));
  const body = gps ? cat(pad(tiff, 38), pad(place, 42), numbers) : tiff; return cat(hex('ffd8 ffe1'), be(body.length + 8, 2), 'Exif\0\0', body, hex('ffdb 0004 0000 ffd9'));
};
const png = (more = '') => cat(hex('89504e47 0d0a1a0a 0000000d 49484452 00000001 00000001 08020000 00907753 de'), more, hex('00000000 49454e44 ae426082'));
const sqlite = (sql, rows = '') => pad(cat('SQLite format 3\0', Buffer.alloc(84), hex('0d'), Buffer.alloc(200), sql, Buffer.alloc(300), rows), 8192);
const elf = (type, more = '') => pad(cat(hex('7f454c46 020101 00 0000000000000000'), le(type, 2), le(62, 2), more), 400);
const pcap = (text) => cat(hex('d4c3b2a1 0200 0400 00000000 00000000 ffff0000 01000000'), Buffer.alloc(16), text);
const pickled = (module, name) => cat(hex('8004 95 2000000000000000 8c'), be(module.length, 1), module, hex('94 8c'), be(name.length, 1), name, hex('94 93 94 8c 02 6964 94 85 94 52 94 2e'));
const key = () => crypto.generateKeyPairSync('ec', { namedCurve: 'P-256' }).privateKey, awsKey = 'AK' + 'IA' + 'QQQQ7777ZZZZ2222', users = 'CREATE TABLE users (id INTEGER PRIMARY KEY, email TEXT, password_hash TEXT)';
const bcrypt = '$2b$12$' + 'abcdefghijklmnopqrstuv'.repeat(3).slice(0, 53), pkcs12 = (oid) => pad(cat(hex('3082 0400 020103 3082 03c6 0609 2a864886f70d010701 a0820300 0482 02fc'), hex(oid)), 1028);

export const bad = () => [
  ['config/server.key.der', key().export({ format: 'der', type: 'pkcs8' }), 'hardcoded-secret'],
  ['deploy/signing.p12', pkcs12('060b2a864886f70d010c0106'), 'key-store-file'],
  ['android/app/release.jks', cat(hex('feedfeed 00000002 00000001 00000001'), 'release', Buffer.alloc(200)), 'key-store-file'],
  ['docs/team.kdbx', cat(hex('03d9a29a 67fb4bb5 01000400'), Buffer.alloc(300)), 'key-store-file'],
  ['backup/SAM', cat('regf', Buffer.alloc(4096)), 'key-store-file'],
  ['nginx/certs/api.crt', pem('short'), 'weak-certificate', 1], ['nginx/shop.pem', `# shop\n${pem('fine')}${pem('sha1')}`, 'weak-certificate', 19],
  ['release/plugin.zip', zip([['plugin/index.js', 'x'], ['../../../.bashrc', 'x']]), 'archive-escape'],
  ['release/site.tgz', zlib.gzipSync(tar([['site/uploads', '', { type: '2', link: '/etc' }], ['site/uploads/cron.d/x', 'x']])), 'archive-escape'],
  ['release/root.zip', zip([['readme.txt', 'x'], ['/home/user/.bashrc', 'x']]), 'archive-escape'], ['release/root.tar', tar([['/usr/local/bin/tool', 'x']]), 'archive-escape'], ['release/win.zip', zip([['\\\\Users\\\\Public\\\\start.bat', 'x']]), 'archive-escape'],
  ['install/agent.tar', tar([['agent/run', '#!/bin/sh\n', { mode: 0o4755 }]]), 'archive-setuid'], ['install/agent.zip', zip([['agent/run', '#!/bin/sh\n', { attrs: 0o104755 * 65536 }]]), 'archive-setuid'],
  ['dist/site.zip', zip([['index.html', '<p>hi</p>'], ['.env', 'DB_PASSWORD=Example-Passw0rd-1\nPORT=80\n']]), 'secrets-in-archive'],
  ['dist/app.tar.gz', zlib.gzipSync(tar([['app/.git/HEAD', 'ref: refs/heads/main\n'], ['app/.git/config', '[core]\n']])), 'secrets-in-archive'],
  ['handover/customers.zip', zip([['customers.xlsx', 'x', { flags: 1, method: 0 }]]), 'archive-weak-lock'],
  ['templates/offer.docx', office(['word/_rels/settings.xml.rels', rels('attachedTemplate', 'https://files.example.com/normal.dotm')]), 'document-runs-code'],
  ['templates/prices.docm', office(['word/vbaProject.bin', '\0\0Attribut\0e VB_Name\0Document_Open\0Shell']), 'document-runs-code'],
  ['forms/request.pdf', pdf('1 0 obj << /Type /Catalog /OpenAction 2 0 R >> endobj\n2 0 obj << /S /JavaScript /JS (app.alert(1)) >> endobj'), 'document-runs-code'],
  ['public/img/logo.png', png('<?php echo 1; ?>'), 'disguised-file'],
  ['docs/readme.txt', pad(cat('MZ', Buffer.alloc(58), le(64, 4), 'PE\0\0'), 600), 'disguised-file'],
  ['public/team/anna.jpg', photo(true), 'photo-location'],
  ['data/app.sqlite3', sqlite(users, `anna@example.com${bcrypt}`), 'data-in-project'],
  ['ops/nightly.dump', cat('PGDMP', hex('010e00'), Buffer.alloc(3000)), 'data-in-project'],
  ['core.4711', elf(4), 'memory-dump'], ['logs/heap.hprof', cat('JAVA PROFILE 1.0.2\0', Buffer.alloc(400)), 'memory-dump'],
  ['debug/login.pcap', pcap('GET /admin HTTP/1.1\r\nHost: intranet.example.com\r\nAuthorization: Basic YWRtaW46RXhhbXBsZQ==\r\n\r\n'), 'memory-dump'],
  ['models/rank.pkl', pickled('posix', 'system'), 'saved-object-runs-code'], ['models/late.pkl', cat(hex('8004 8c02'), 'os', hex('94 8c06'), 'system', hex('94 93 94 30 6802 8c02'), 'id', hex('85 52 2e')), 'saved-object-runs-code'], ['models/old.pkl', cat('cos\nsystem\n(S\'id\'\ntR.'), 'saved-object-runs-code'], ['models/net.pt', zip([['net/data.pkl', pickled('subprocess', 'Popen'), { method: 0 }], ['net/data/0', '\0\0\0\0']]), 'saved-object-runs-code'],
  ['models/clean.keras', zip([['config.json', '{"module": "keras.layers", "class_name": "Lambda", "config": {"function": "4wEAAA"}}']]), 'saved-object-runs-code'],
  ['build/app.jar', zip([['com/example/Upload.class', cat(hex('cafebabe 00000034 01 0014'), awsKey, '\0\0')]]), 'hardcoded-secret'],
  ['firmware/board.bin', cat(Buffer.alloc(900, 1), '\0' + '-----BEGIN RSA PRIVATE ' + 'KEY-----\n' + 'MIIEpAIBAAKCAQEA'.repeat(8) + '\n', Buffer.alloc(900)), 'hardcoded-secret'],
];
export const good = () => [
  ['android/app/debug.keystore', cat(hex('feedfeed 00000002 00000001 00000001'), Buffer.alloc(200))], ['config/truststore.jks', cat(hex('feedfeed 00000002 00000001 00000002'), Buffer.alloc(200))], ['keys/public.der', crypto.createPublicKey(key()).export({ format: 'der', type: 'spki' })],
  ['test/fixtures/server.p12', pkcs12('060b2a864886f70d010c0106')], ['certs/shop.crt', pem('fine') + pem('root')], ['certs/ec.crt', pem('curve')], ['certs/ca-bundle.crt', pem('root').repeat(4) + pem('sha1').repeat(4)],
  ['release/plugin.zip', zip([['plugin/index.js', 'x'], ['plugin/..notes', 'x'], ['plugin/.env.example', 'DB_PASSWORD=\n']])], ['release/site.tgz', zlib.gzipSync(tar([['site/current', '', { type: '2', link: 'v2' }], ['site/v2/a.txt', 'x'], ['site/run.sh', 'x', { mode: 0o755 }]]))],
  ['images/rootfs.tar', tar([['etc/passwd', 'root:x:0:0::/root:/bin/sh\n'], ['usr/bin/sudo', 'x', { mode: 0o4755 }], ['etc/mtab', '', { type: '2', link: '/proc/mounts' }]])], ['handover/customers.zip', zip([['customers.xlsx', 'x', { flags: 1, method: 99 }]])],
  ['templates/offer.docx', office(['word/_rels/document.xml.rels', rels('hyperlink', 'https://www.example.com/')])], ['guide.pdf', pdf('1 0 obj << /Type /Catalog /OpenAction [3 0 R /FitH 800] >> endobj\n4 0 obj << /S /URI /URI (https://www.example.com) >> endobj')], ['form.pdf', pdf('1 0 obj << /Type /Catalog >> endobj\n(How to use /JavaScript in a form)')],
  ['public/img/logo.png', png()], ['public/img/shop.png', png('\x9c<?=k\x01<%=9')], ['lib/client.jar', zip([['com/example/api/roots.p12', 'x'], ['com/example/testing/Keys.class', cat(hex('cafebabe 00000034 01 0014'), awsKey, '\0\0')]])], ['public/team/anna.jpg', photo(false)], ['bin/tool.exe', pad(cat('MZ', Buffer.alloc(58), le(64, 4), 'PE\0\0'), 600)],
  ['data/settings.sqlite3', sqlite('CREATE TABLE settings (name TEXT, value TEXT)', 'theme dark')], ['data/empty.sqlite3', sqlite(users)], ['bin/agent', elf(2)], ['lib/libssl.so', elf(3, '-----BEGIN RSA PRIVATE ' + 'KEY-----\0-----END RSA PRIVATE KEY-----\0')],
  ['debug/dns.pcap', pcap('\x07example\x03com')], ['models/rank.pkl', pickled('numpy.core.multiarray', '_reconstruct')], ['models/names.pkl', cat(hex('8004 95 1000000000000000 8c02'), 'os', hex('94 8c06'), 'getcwd', hex('94 93 94 2e'))], ['models/mixed.pkl', cat(hex('8004 5d 94 28 8c02'), 'os', hex('94 8c06'), 'getcwd', hex('94 93 94 8c08'), 'datetime', hex('94 8c04'), 'date', hex('94 93 94 4304 07e80101 85 52 65 2e'))], ['models/net.pt', zip([['net/data.pkl', pickled('torch._utils', '_rebuild_tensor_v2'), { method: 0 }]])], ['pkg/tls_test.go', `var cert = ${pem('short')}`], ['plugins/test-fixtures/tls/server.p12', pkcs12('060b2a864886f70d010c0106')], ['lib/urls.py', `DUMMY_CA = b"""${pem('short')}"""`], ['lib/libgnutls.so.30', elf(3, '-----BEGIN RSA PRIVATE ' + 'KEY-----\n' + 'MIIEpAIBAAKCAQEA'.repeat(8))], ['notes.txt', 'MZ is how Windows programs begin.\n'], ['odd.bin', Buffer.from([0x30, 0x82])], ['short.zip', hex('504b0304 1400')], ['short.jpg', hex('ffd8 ffe1 00')],
];
