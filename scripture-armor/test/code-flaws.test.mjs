// The code reader. Each case is one small piece of source with a known flaw,
// or its safe twin. Everything here is text; nothing is executed.
import test from 'node:test';
import assert from 'node:assert/strict';
import { readFlaws, crossFileFlaws, CLASSES } from '../tools/ronin/code-flaws/code-flaws.mjs';

const at = (name, lines, opts = {}) => readFlaws(lines.join('\n'), name, { depth: 2, ...opts });

const FLAWED = [
  ['sql-injection', 'a.js', ['const id = req.params.id;', 'const q = "SELECT * FROM t WHERE id=" + id;', 'db.query(q);']],
  ['sql-injection', 'a.js', ['const { id } = req.query;', 'db.query(', '  `SELECT * FROM t WHERE id=${id}`,', ');']],
  ['sql-injection', 'a.py', ['uid = request.args.get("id")', 'cur.execute(f"SELECT * FROM t WHERE id={uid}")']],
  ['sql-injection', 'a.php', ['<?php', '$id = $_GET["id"];', 'mysqli_query($c, "SELECT * FROM t WHERE id=$id");']],
  ['command-injection', 'a.js', ['const host = req.query.host;', 'exec("ping " + host, cb);']],
  ['command-injection', 'a.py', ['h = request.args["h"]', 'subprocess.run("ping " + h, shell=True)']],
  ['command-injection', 'a.go', ['h := r.URL.Query().Get("h")', 'exec.Command("sh", "-c", "ping "+h).Run()']],
  ['path-traversal', 'a.js', ['const p = path.join(ROOT, req.params.name);', 'res.sendFile(p);']],
  ['path-traversal', 'a.py', ['name = request.args["f"]', 'return open("/data/" + name).read()']],
  ['ssrf', 'a.js', ['const u = req.body.url;', 'const r = await fetch(u);']],
  ['ssrf', 'a.py', ['r = requests.get(request.args["url"])']],
  ['xss', 'a.js', ['const n = req.query.n;', 'res.send("<h1>" + n + "</h1>");']],
  ['xss', 'a.js', ['el.innerHTML = location.hash.slice(1);']],
  ['open-redirect', 'a.js', ['res.redirect(req.query.next);']],
  ['open-redirect', 'a.js', ['window.location.href = req.query.next;']],
  ['template-injection', 'a.py', ['t = request.form["t"]', 'return render_template_string(t)']],
  ['code-execution', 'a.js', ['eval(req.body.code);']],
  ['nosql-injection', 'a.js', ['const u = await User.findOne({ email: req.body.email, password: req.body.password });']],
  ['mass-assignment', 'a.js', ['Object.assign(user, req.body);']],
  ['xxe', 'a.py', ['p = etree.XMLParser(resolve_entities=True)']],
  ['weak-hash', 'a.js', ["const h = crypto.createHash('md5').update(password).digest('hex');"]],
  ['weak-cipher', 'a.js', ["crypto.createCipheriv('aes-128-ecb', key, null);"]],
  ['weak-cipher', 'A.java', ['Cipher c = Cipher.getInstance("DES");']],
  ['static-iv', 'a.js', ['const iv = Buffer.alloc(16, 0);']],
  ['weak-random', 'a.js', ['const token = Math.random().toString(36);']],
  ['weak-random', 'a.py', ['reset_token = "".join(random.choice(chars) for _ in range(20))']],
  ['tls-off', 'a.js', ['const a = new https.Agent({ rejectUnauthorized: false });']],
  ['tls-off', 'a.py', ['requests.get(url, verify=False)']],
  ['tls-off', 'a.go', ['c := &tls.Config{InsecureSkipVerify: true}']],
  ['old-tls', 'nginx.conf', ['ssl_protocols TLSv1 TLSv1.1 TLSv1.2;']],
  ['hardcoded-secret', 'a.js', ["const dbPassword = 'Winter-2024-prod';"]],
  ['jwt', 'a.js', ["jwt.verify(t, key, { algorithms: ['none'] });"]],
  ['jwt', 'a.py', ['jwt.decode(t, options={"verify_signature": False})']],
  ['timing-compare', 'a.js', ['if (signature === expectedSignature) ok();']],
  ['cors', 'a.js', ["app.use(cors({ origin: '*', credentials: true }));"]],
  ['cookie', 'a.js', ["res.cookie('sid', id, { httpOnly: false });"]],
  ['debug-on', 'a.py', ['app.run(host="0.0.0.0", debug=True)']],
  ['unpinned-dependency', 'package.json', ['{"dependencies":{', '"left":"*","b":"1.0.0"}}']],
  ['container-config', 'Dockerfile', ['FROM node:latest', 'USER root']],
  ['k8s-config', 'd.yaml', ['spec:', '  containers:', '    - securityContext:', '        privileged: true']],
  ['cloud-config', 'm.tf', ['ingress {', '  cidr_blocks = ["0.0.0.0/0"]', '}']],
  ['ci-config', '.github/workflows/a.yml', ['permissions: write-all']],
  ['memory-safety', 'a.c', ['char b[8];', 'strcpy(b, argv[1]);']],
  ['format-string', 'a.c', ['printf(user);']],
  ['use-after-free', 'a.c', ['free(p);', 'log_it();', 'p->n = 1;']],
  ['quantum-crypto', 'a.js', ["const e = crypto.createECDH('prime256v1');"]],
  ['quantum-crypto', 'a.py', ['k = X25519PrivateKey.generate()']],
  ['quantum-crypto', 'a.js', ["crypto.generateKeyPairSync('ed25519');"]],
  ['quantum-crypto', 'a.go', ['k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)']],
  ['quantum-crypto', 'a.py', ['k = rsa.generate_private_key(public_exponent=65537, key_size=2048)']],
];

const SAFE = [
  ['sql-injection', 'a.js', ["db.query('SELECT * FROM t WHERE id=?', [req.params.id]);"]],
  ['sql-injection', 'a.py', ['uid = request.args.get("id")', 'cur.execute("SELECT * FROM t WHERE id=%s", (uid,))']],
  ['sql-injection', 'a.js', ['const id = parseInt(req.params.id, 10);', 'db.query("SELECT * FROM t WHERE id=" + id);']],
  ['command-injection', 'a.js', ["execFile('ping', ['-c', '1', req.query.host]);"]],
  ['command-injection', 'a.py', ['subprocess.run(["ping", request.args["h"]])']],
  ['path-traversal', 'a.js', ['const n = path.basename(req.params.name);', 'res.sendFile(path.join(ROOT, n));']],
  ['path-traversal', 'a.js', ['const full = path.resolve(ROOT, req.params.name);', 'if (!full.startsWith(ROOT + path.sep)) return res.sendStatus(400);', 'res.sendFile(full);']],
  ['ssrf', 'a.js', ["await fetch('https://api.example.com/v1');"]],
  ['xss', 'a.js', ['res.send(escapeHtml(req.query.n));']],
  ['open-redirect', 'a.js', ['const go = () => (x ? window.location.href = `${BASE}/a` : window.location.href = `${BASE}/b`);']],
  ['weak-hash', 'a.js', ["const etag = crypto.createHash('md5').update(body).digest('hex');"]],
  ['weak-random', 'a.js', ['const jitter = Math.random() * 100;']],
  ['static-iv', 'a.js', ['const iv = crypto.randomBytes(12);']],
  ['hardcoded-secret', 'a.js', ['const dbPassword = process.env.DB_PASSWORD;']],
  ['hardcoded-secret', 'a.js', ["const passwordLabel = 'Enter your password';"]],
  ['timing-compare', 'a.js', ['if (crypto.timingSafeEqual(a, b)) ok();']],
  ['use-after-free', 'a.c', ['free(p);', 'p = NULL;', 'if (p) p->n = 1;']],
  ['code-execution', 'a.js', ['// eval(req.body.code) was removed', 'const m = re.exec(req.body.code);']],
  ['memory-safety', 'a.c', ['strncpy(b, argv[1], sizeof(b) - 1);']],
];

for (const [cls, name, lines] of FLAWED) {
  test(`finds ${cls} in ${name}: ${lines.at(-1).slice(0, 60)}`, () => {
    const found = at(name, lines);
    assert.ok(found.some((f) => f.cls === cls), JSON.stringify(found));
    assert.ok(CLASSES.includes(cls));
  });
}
for (const [cls, name, lines] of SAFE) {
  test(`leaves the safe twin of ${cls} alone: ${lines.at(-1).slice(0, 60)}`, () => {
    const found = at(name, lines);
    assert.ok(!found.some((f) => f.cls === cls), JSON.stringify(found));
  });
}

test('a deeper setting follows a value through variables; the first pass does not', () => {
  const lines = ['const id = req.params.id;', 'const q = "SELECT * FROM t WHERE id=" + id;', 'run(1);', 'db.query(q);'];
  assert.ok(!at('a.js', lines, { depth: 1 }).some((f) => f.line === 4));
  assert.ok(at('a.js', lines, { depth: 2 }).some((f) => f.cls === 'sql-injection' && f.line === 4));
});

test('low-confidence rules stay quiet unless asked for', () => {
  const lines = ['try { go(); } catch (e) {}'];
  assert.equal(at('a.js', lines).length, 0);
  assert.ok(at('a.js', lines, { low: true }).some((f) => f.confidence === 'low'));
});

test('a flaw that crosses files is found when both files are read together', () => {
  const lib = { name: 'lib/run.js', text: 'const { exec } = require("child_process");\nfunction ping(count, host) {\n  exec("ping " + host);\n}\nmodule.exports = { ping };' };
  const app = { name: 'app.js', text: 'const { ping } = require("./lib/run");\napp.get("/p", (req, res) => {\n  ping(1, req.query.host);\n});' };
  const out = crossFileFlaws([lib, app]);
  assert.ok(out.some((f) => f.cls === 'command-injection' && f.file === 'app.js' && f.line === 3), JSON.stringify(out));
  app.text = app.text.replace('req.query.host', '"example.com"');
  assert.deepEqual(crossFileFlaws([lib, app]), []);
});

test('hybrid post-quantum code is rated low, and a secret value is never repeated', () => {
  const hybrid = at('a.js', ["const a = crypto.createECDH('prime256v1');", "const k = 'ml-kem-768';"], { low: true });
  assert.ok(hybrid.length && hybrid.filter((f) => f.cls === 'quantum-crypto').every((f) => f.severity === 'low'));
  assert.ok(!JSON.stringify(at('a.js', ["const dbPassword = 'Winter-2024-prod';"])).includes('Winter'));
});

test('odd or hostile input cannot stall the reader', () => {
  const t0 = Date.now();
  for (const c of ['(', 'a=', '`${', '{', '"', ' ', 'x.', '$_GET[']) at('a.js', [c.repeat(60000)]);
  at('a.py', Array(5000).fill('x = request.args'));
  assert.ok(Date.now() - t0 < 10000, `${Date.now() - t0} ms`);
});
