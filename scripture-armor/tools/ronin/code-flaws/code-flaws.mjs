// Ronin code reader: finds security flaws by reading source, dependencies,
// configuration and crypto use. It is given text and returns findings. It has
// no imports, so it cannot open a file, start a program or use a network.
//
//   depth 1  rules that need one line
//   depth 2  statements split over lines, values followed through variables,
//            and helpers in the same file
//   low      also report weak signals (the scan loop asks for these only next
//            to something already found)

const EXT = {
  js: 'js', mjs: 'js', cjs: 'js', jsx: 'js', ts: 'js', tsx: 'js', mts: 'js', cts: 'js', vue: 'js', svelte: 'js', html: 'js', htm: 'js', ejs: 'js',
  py: 'py', pyw: 'py', php: 'php', phtml: 'php', rb: 'rb', erb: 'rb', go: 'go', java: 'java', kt: 'java', scala: 'java', groovy: 'java',
  c: 'c', h: 'c', cc: 'c', cpp: 'c', cxx: 'c', hpp: 'c', m: 'c', cs: 'cs', rs: 'rs', swift: 'swift', sh: 'sh', bash: 'sh', zsh: 'sh',
  yml: 'yaml', yaml: 'yaml', tf: 'tf', hcl: 'tf', json: 'json', toml: 'conf', ini: 'conf', cfg: 'conf', conf: 'conf', properties: 'conf', env: 'conf',
};
export function langOf(name) {
  const base = String(name).split('/').pop().toLowerCase();
  if (/^(dockerfile|containerfile)(\.|$)|\.dockerfile$/.test(base)) return 'docker';
  if (/^\.env(\.|$)/.test(base) || /^(sshd?_config|nginx\.conf)$/.test(base)) return 'conf';
  if (base === 'requirements.txt') return 'pyreq';
  if (base === 'gemfile') return 'rb';
  return EXT[base.split('.').pop()] || 'text';
}

const CODE = ['js', 'py', 'php', 'rb', 'go', 'java', 'c', 'cs', 'rs', 'swift'];
const HASH_COMMENT = new Set(['py', 'rb', 'sh', 'yaml', 'tf', 'docker', 'conf', 'pyreq', 'php']);
const SLASH_COMMENT = new Set(['js', 'php', 'go', 'java', 'c', 'cs', 'rs', 'swift', 'tf']);

// Blank comments, keeping every line where it was.
function stripComments(text, lang) {
  const hash = HASH_COMMENT.has(lang), slash = SLASH_COMMENT.has(lang);
  if (!hash && !slash) return text;
  let out = '', quote = '';
  for (let i = 0; i < text.length; i++) {
    const c = text[i];
    if (quote) {
      out += c;
      if (c === '\\') { out += text[++i] ?? ''; continue; }
      if (c === quote || (c === '\n' && quote !== '`')) quote = '';
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quote = c; out += c; continue; }
    if (slash && c === '/' && text[i + 1] === '/' && text[i - 1] !== ':' && text[i - 1] !== '\\') { while (i < text.length && text[i] !== '\n') i++; out += text[i] ?? ''; continue; }
    if (slash && c === '/' && text[i + 1] === '*') {
      i += 2;
      while (i < text.length && !(text[i] === '*' && text[i + 1] === '/')) { if (text[i] === '\n') out += '\n'; i++; }
      i++; continue;
    }
    if (hash && c === '#' && (i === 0 || /\s/.test(text[i - 1])) && !(lang === 'php' && text[i + 1] === '[')) { while (i < text.length && text[i] !== '\n') i++; out += text[i] ?? ''; continue; }
    out += c;
  }
  return out;
}

const MAX_LINE = 4000;
// Long runs of blanks carry no meaning and make patterns slow.
const toLines = (text, lang) => stripComments(String(text), lang).split(/\r?\n/).map((l) => (l.length > 40 ? l.replace(/[^\S\n]{17,}/g, ' '.repeat(16)) : l));
const PER_RULE = 40;

// One entry per line: the line, plus following lines while a call is open.
function statements(lines, window) {
  return lines.map((first, i) => {
    let text = first, depth = balance(first), j = i;
    while (depth > 0 && j + 1 < lines.length && j - i < window && text.length < MAX_LINE && !/(=>|\)|\bdo|\bthen)\s*\{\s*$|:\s*$/.test(lines[j])) {
      j++; text += '\n' + lines[j]; depth += balance(lines[j]);
    }
    return { line: i + 1, first, text: text.slice(0, MAX_LINE) };
  });
}
function balance(s) {
  let n = 0, q = '';
  for (let i = 0; i < s.length && i < MAX_LINE; i++) {
    const c = s[i];
    if (q) { if (c === '\\') i++; else if (c === q) q = ''; } else if (c === '"' || c === "'" || c === '`') q = c;
    else if (c === '(' || c === '[') n++; else if (c === ')' || c === ']') n--;
  }
  return n;
}

// Blank string contents, but keep values dropped into them (${x}, {x}, #{x}, $x).
function codeOnly(s, lang) {
  return s.replace(/([frbuFRBU]{0,2})("(?:[^"\\\n]|\\.)*"|'(?:[^'\\\n]|\\.)*'|`(?:[^`\\]|\\.)*`)/g, (m, prefix, str) => {
    const body = str.slice(1, -1);
    let keep = [];
    if (str[0] === '`' && lang === 'js') keep = body.match(/\$\{[^}]*\}/g) || [];
    else if (lang === 'py' && /f/i.test(prefix)) keep = body.match(/\{[^}]*\}/g) || [];
    else if (lang === 'rb' && str[0] === '"') keep = body.match(/#\{[^}]*\}/g) || [];
    else if (lang === 'php' && str[0] === '"') keep = body.match(/\{?\$\w+(?:\[[^\]]*\]|->\w+)?\}?/g) || [];
    return `"${keep.map((k) => ` ${k.replace(/^[$#]?\{|\}$/g, '')} `).join('+')}"`;
  });
}

// --------------------------------------------------------------- single rules
const R = (cls, severity, langs, re, detail, fix, extra = {}) => ({ cls, severity, langs, re, detail, fix, ...extra });
const SECRETISH = /passw|pwd|token|secret|sess|otp|\bpin\b|nonce|salt|csrf|reset|invite|unlock|_code\b|Code\b|api_?key|signature|credential|voucher|coupon/i;
const QFIX = 'Use a hybrid: keep the classical algorithm and add ML-KEM-768 for key exchange or ML-DSA-65 for signatures.';

const RULES = [
  // crypto a quantum computer breaks
  R('quantum-crypto', 'medium', CODE, /createECDH\s*\(|createDiffieHellman|getDiffieHellman|diffieHellman\s*\(|X25519PrivateKey|X448PrivateKey|\bcurve25519\.|ecdh\.(?:P\d+|X25519)|KeyAgreement\.getInstance|dh\.generate_parameters|\bEVP_PKEY_(?:DH|X25519)|ECDiffieHellman|generateKeyPair(?:Sync)?\s*\(\s*['"](?:x25519|x448|dh)|PKey::DH|openssl_dh_|DH_generate|ECDH_compute|\bec\.ECDH\(/i, 'Key exchange a future quantum computer can undo. Traffic recorded today can be opened later.', QFIX, { kex: true }),
  R('quantum-crypto', 'medium', CODE, /generateKeyPair(?:Sync)?\s*\(\s*['"](?:rsa|rsa-pss|dsa)|rsa\.generate_private_key|RSA\.generate\s*\(|rsa\.GenerateKey|KeyPairGenerator\.getInstance\(\s*"(?:RSA|DSA|EC|DH)|RSA_generate_key|EVP_PKEY_RSA|RSACryptoServiceProvider|RSA\.Create\(|OpenSSL::PKey::RSA|OPENSSL_KEYTYPE_(?:RSA|EC)|publicEncrypt\s*\(|RSA-OAEP|rsa\.EncryptOAEP|rsa\.EncryptPKCS1v15|\bnew NodeRSA/i, 'RSA or similar public-key use that a future quantum computer breaks.', QFIX),
  R('quantum-crypto', 'low', CODE, /generateKeyPair(?:Sync)?\s*\(\s*['"](?:ec|ed25519|ed448)|ecdsa\.GenerateKey|ed25519\.GenerateKey|ec\.generate_private_key|Ed25519PrivateKey|SigningKey\.generate|\bECDsa\.Create|new\s+(?:EC|elliptic\.ec)\s*\(\s*['"]secp|EC_KEY_new|PKey::EC|algorithm\s*[:=]\s*['"](?:RS|ES|PS)(?:256|384|512)['"]/i, 'Signature scheme a future quantum computer can forge.', QFIX),
  // classical crypto
  R('weak-hash', 'medium', CODE, /createHash\(\s*['"](?:md5|sha-?1|md4)['"]|hashlib\.(?:md5|sha1)\s*\(|\bmd5\s*\(|\bsha1\s*\(|md5\.(?:New|Sum)|sha1\.(?:New|Sum)|MessageDigest\.getInstance\(\s*"(?:MD5|SHA-?1)"|Digest::(?:MD5|SHA1)|\b(?:MD5|SHA1)\.Create|\b(?:MD5|SHA1)(?:_Init)?\s*\(/, 'Weak hash (MD5 or SHA-1) used around a secret.', 'Use Argon2id, scrypt or bcrypt for passwords and SHA-256 or better elsewhere.', { need: SECRETISH, not: /etag|cache|checksum|dedup|gravatar|fingerprint|content_?hash|usedforsecurity\s*=\s*False/i, wide: true }),
  R('weak-cipher', 'high', CODE, /createCipheriv?\(\s*['"][^'"]*(?:ecb|des|rc4|rc2|bf-|blowfish)|\bcreateCipher\s*\(|Cipher\.getInstance\(\s*"(?:DES|DESede|RC4|ARCFOUR|Blowfish|AES"|[^"]*\/ECB)|\bAES\.MODE_ECB|\bmodes\.ECB|\bDES3?\.new|\bARC4\b|\bdes\.New(?:TripleDES)?Cipher|rc4\.NewCipher|openssl_encrypt\([^;]*(?:ecb|des|rc4)|Cipher\.new\(\s*['"][^'"]*(?:ecb|des|rc4)|CipherMode\.ECB|EVP_(?:des|rc4|\w+_ecb)|DES_ecb_encrypt/i, 'Broken or pattern-leaking cipher (DES, RC4 or ECB mode).', 'Use AES-256-GCM or ChaCha20-Poly1305 with a fresh random nonce.'),
  R('static-iv', 'medium', CODE, /\b(?:iv|nonce|IV)\w*\s*(?::[^=]+)?:?=\s*(?:Buffer\.(?:alloc|from)\s*\(\s*(?:\d+|['"])|b?['"][^'"]{8,}['"]|b?['"]\\x00['"]\s*\*|bytes\s*\(\s*\d+\s*\)|\[\]byte\(\s*"|new\s+byte\s*\[\s*\d+\s*\]\s*;|new\s+(?:Uint8Array|IvParameterSpec)\s*\(\s*(?:\d+|"|new byte))/, 'Fixed initialization vector. Reusing it exposes patterns or the key stream.', 'Generate a new random nonce for every message.'),
  R('weak-random', 'medium', CODE, /Math\.random\s*\(|\brandom\.(?:choice|choices|randint|random|randrange|sample|getrandbits)\s*\(|\bmt_rand\s*\(|\brand\s*\(\s*\)|\buniqid\s*\(|\brand\.(?:Int|Intn|Int63|Read)\s*\(|new\s+(?:java\.util\.)?Random\s*\(|\brand\s*\(\s*\d/, 'Predictable random numbers used for something secret.', 'Use the platform cryptographic random source.', { need: SECRETISH, wide: true, not: /SystemRandom|crypto\/rand/ }),
  R('tls-off', 'high', ['*'], /rejectUnauthorized['"]?\s*[:=]\s*false|NODE_TLS_REJECT_UNAUTHORIZED['"\]]*\s*[:=]\s*['"]?0|\bverify\s*=\s*False|InsecureSkipVerify\s*:\s*true|_create_unverified_context|CERT_NONE|CURLOPT_SSL_VERIFY(?:PEER|HOST)\s*(?:,|=>)\s*(?:false|0)|VERIFY_NONE|check_hostname\s*=\s*False|ALLOW_ALL_HOSTNAME|NoopHostnameVerifier|\bcurl\b[^\n|]*\s(?:-k|--insecure)\b|ServerCertificateValidationCallback[^\n]*true|strict-ssl\s*=\s*false|validate_certs\s*:\s*(?:false|no)\b/i, 'Certificate checking is turned off, so anyone on the network path can read or change the traffic.', 'Remove the override. Trust a private CA explicitly if you need one.'),
  R('old-tls', 'medium', ['*'], /ssl_protocols[^;\n]*\b(?:SSLv[23]|TLSv1(?:\.1)?(?![.\d]))|PROTOCOL_(?:SSLv\w+|TLSv1(?:_1)?)\b(?!_2)|minVersion['"]?\s*[:=]\s*['"]?(?:TLSv1(?:\.1)?['"]|tls\.VersionTLS1[01]\b|tls\.VersionSSL)|SSLContext\.getInstance\(\s*"(?:SSL|TLSv1(?:\.1)?)"|secureProtocol\s*:\s*['"](?:SSLv|TLSv1(?:_1)?_)|SslProtocols\.(?:Ssl|Tls\b|Tls11)|minimum_protocol_version\s*=\s*"(?:SSLv3|TLSv1(?:_2016|\.1_2016)?)"|min_tls_version\s*=\s*"(?:1\.[01]|TLS1_[01])"|ssl_policy\s*=\s*"ELBSecurityPolicy-(?:2016|TLS-1-[01])/i, 'Outdated TLS version is allowed.', 'Allow TLS 1.2 and 1.3 only.'),
  R('hardcoded-secret', 'high', ['*'], /\b\w*(?:passw(?:or)?d|passwd|pwd|secret|api_?key|access_?key|auth_?token|private_?key|jwt_?key|signing_?key)\w*['"]?\]?\s*(?::\s*(?:string|str)\s*)?(?::=|=>|[:=])\s*(?:os\.getenv\([^,)]+,\s*|process\.env\.\w+\s*(?:\|\||\?\?)\s*)?(?:"[^"\s${}<>]{6,}"|'[^'\s${}<>]{6,}')/i, 'Password or key written into the code. Anyone who can read the source can use it.', 'Move it to a secret store and change the exposed value.', { secret: true, not: /example|placeholder|change_?me|your[_-]|xxx|\*\*\*|label|_?(?:field|name|header|param|url|path|regex|pattern|type|error|message)['"]?\]?\s*[:=]/i }),
  R('hardcoded-secret', 'high', ['yaml', 'conf', 'docker', 'tf'], /^\s*-?\s*(?:ENV\s+|ARG\s+)?\w*(?:PASSWORD|PASSWD|SECRET(?:_KEY)?|API_?KEY|TOKEN)\w*\s*[:= ]\s*(?!["']?(?:\$|\{|%|null|true|false|<|\/|\d+\s*$))["']?[^\s"'#]{6,}/i, 'Password or key written into a configuration file.', 'Move it to a secret store and change the exposed value.', { secret: true, not: /example|placeholder|change_?me|your[_-]|secretKeyRef|secretName|_FILE\b|valueFrom|var\.|data\.|\$\{\{/i }),
  R('jwt', 'high', CODE, /algorithms?['"]?\s*[:=]\s*\[?\s*['"]none['"]|verify_signature['"]?\s*[:=]\s*False|jwt\.decode\s*\([^)]*verify\s*=\s*False|\bignoreExpiration\s*:\s*true|ParseUnverified\s*\(|setSkipSignatureVerification|JWT\.decode\([^)]*,\s*nil\s*,\s*false/i, 'Login token is accepted without a proper signature or expiry check.', 'Verify the signature with a fixed algorithm list and keep the expiry check on.'),
  R('timing-compare', 'medium', CODE, /\b\w*(?:signature|hmac|digest|mac|api_?key|secret|token)\w*(?:\.\w+|\(\))?\s*(?:===?|!==?)\s*(?!null|undefined|None|nil|true|false|['"\d])[\w$.]*(?:sig|hmac|digest|expected|secret|token|computed|key|hash)\w*/i, 'Secret compared with a normal equality check, which leaks how much of it matched.', 'Use a constant-time comparison.', { not: /typeof|\.length|\.type\b|\bkind\b/ }),
  // code and data handling
  R('code-execution', 'medium', ['js'], /(?:^|[^\w$.])eval\s*\(\s*[^'")\s]|\bnew\s+Function\s*\(\s*[^)'"\s]/, 'Runs text as code.', 'Parse the data instead of running it.'),
  R('code-execution', 'medium', ['py', 'rb', 'php'], /(?<![\w.>$])(?:eval|exec)\s*\(\s*[^'")\s]/, 'Runs text as code.', 'Parse the data instead of running it.', { not: /literal_eval|\bexec\s*\(\s*\$?(?:cmd|command)/ }),
  R('deserialization', 'high', CODE, /\b(?:pickle|cPickle|dill|shelve|marshal)\.loads?\s*\(|\byaml\.(?:unsafe_load|full_load)\s*\(|\byaml\.load\s*\((?!.*Safe)|\bunserialize\s*\(|\bMarshal\.load\b|\bYAML\.(?:unsafe_)?load\s*\(|new\s+ObjectInputStream\s*\(|\bXMLDecoder\s*\(|\bjsonpickle\.decode|\bBinaryFormatter\b|TypeNameHandling\.(?:All|Auto|Objects)|serialize\.unserialize/, 'Rebuilds objects from data. Crafted data can run code.', 'Use a plain data format such as JSON and check its shape.', { not: /allowed_classes|permitted_classes|setObjectInputFilter/ }),
  R('xxe', 'high', CODE, /resolve_entities\s*=\s*True|noent\s*:\s*true|LIBXML_NOENT|libxml_disable_entity_loader\s*\(\s*false|\bno_network\s*=\s*False|XML_PARSE_NOENT|Nokogiri::XML\([^)]*noent|DtdProcessing\.Parse/i, 'XML reader follows external entities, which can expose files on the server.', 'Turn off DTDs and external entities.'),
  R('cors', 'medium', CODE, /Access-Control-Allow-Origin['"]?\s*[,:)\]=]+\s*(?:['"]\*['"]|req\.headers\.origin|request\.headers)|origin\s*:\s*(?:['"]\*['"]|true)\s*,[^}]*credentials\s*:\s*true|credentials\s*:\s*true\s*,[^}]*origin\s*:\s*(?:['"]\*['"]|true)|CORS_(?:ORIGIN_)?ALLOW_ALL(?:_ORIGINS)?\s*=\s*True|CORS\([^)]*origins\s*=\s*['"]\*['"]|allow_origins\s*=\s*\[\s*['"]\*/i, 'Any website may call this service from a visitor’s browser.', 'List the exact sites that are allowed.'),
  R('cors', 'high', ['js'], /origin\s*:\s*(?:\(\s*\w+\s*,\s*(\w+)\s*\)\s*=>|function\s*\(\s*\w+\s*,\s*(\w+)\s*\)\s*\{\s*(?:return\s+)?)\s*\w+\s*\(\s*null\s*,\s*(?:true|\w*[oO]rigin)\s*\)/, 'Every website is accepted as a trusted origin, so any site can act as a signed-in visitor.', 'List the exact sites that are allowed.'),
  R('cookie', 'medium', CODE, /httpOnly\s*:\s*false|\bsecure\s*:\s*false|(?:SESSION|CSRF)_COOKIE_(?:SECURE|HTTPONLY)['"\]]*\s*=\s*False|set_cookie\([^)]*(?:httponly|secure)\s*=\s*False|HttpOnly\s*:\s*false|setHttpOnly\(\s*false|setSecure\(\s*false/, 'Login cookie can be read by scripts or sent without encryption.', 'Set HttpOnly, Secure and SameSite.'),
  R('debug-on', 'medium', [...CODE, 'conf', 'yaml', 'docker'], /\bapp\.run\([^)]*debug\s*=\s*True|\b(?:FastAPI|Starlette|Sanic)\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True|^\s*(?:FLASK_DEBUG|APP_DEBUG|DJANGO_DEBUG)\s*[:=]\s*['"]?(?:1|true)|ENV\s+FLASK_(?:DEBUG[= ]1|ENV[= ]development)|display_errors['"]?\s*[,=]\s*['"]?(?:1|on)|errorhandler\(\s*\)/i, 'Debug mode is on, which shows internals and can allow code execution.', 'Turn debug off outside development.'),
  R('csrf-off', 'medium', CODE, /@csrf_exempt|csrf\(\)\.disable|csrf\s*:\s*false|skip_before_action\s+:verify_authenticity_token|WTF_CSRF_ENABLED\s*=\s*False/i, 'Protection against forged requests is turned off.', 'Turn it back on for anything that changes data.'),
  R('nosql-injection', 'high', ['js', 'py'], /\$where['"]?\s*:\s*(?:`|['"][^'"]*['"]\s*\+|\w)/, 'Database filter built from text that runs as code.', 'Avoid $where. Use plain field filters.'),
  R('path-traversal', 'medium', ['py', 'java'], /\bextractall\s*\((?![^)]*(?:filter\s*=\s*['"](?:data|tar)|members\s*=))/, 'Unpacks an archive without checking where its files land.', 'Check each path stays inside the target folder.'),
  R('jwt', 'medium', ['js'], /\b(?:jwt|jsonwebtoken|JWT)\.decode\s*\(|\bjwtDecode\s*\(|\bjwt_decode\s*\(/, 'Login token is read without checking its signature, so anyone can write their own.', 'Use verify() with a fixed algorithm list.'),
  R('old-tls', 'medium', ['py'], /TLSVersion\.(?:SSLv3|TLSv1|TLSv1_1)\b/, 'Outdated TLS version is allowed.', 'Allow TLS 1.2 and 1.3 only.'),
  R('timing-compare', 'medium', CODE, /\b\w*(?:digest|hmac|signature|sign)\w*\s*\([^=!<>]*\)\s*[!=]==?\s*(?!null|None|nil|undefined|['"\d])|\w\s*[!=]==?\s*\w*(?:digest|hmac|signature|sign)\w*\s*\(/i, 'Secret compared with a normal equality check, which leaks how much of it matched.', 'Use a constant-time comparison.'),
  R('mass-assignment', 'high', ['rb'], /\.permit!/, 'Every field a visitor sends is accepted. An attacker can set fields you never offered, such as an admin flag.', 'List the allowed fields with permit(:name, ...).'),
  R('prototype-pollution', 'medium', ['js'], /\b(\w+)\[(\w+)\]\s*=\s*\w+\(\s*\1\[\2\]/, 'Merges nested objects key by key. If the keys come from a request, __proto__ changes shared object defaults.', 'Refuse the keys __proto__, constructor and prototype.', { fileNot: /__proto__|Object\.create\(null\)/ }),
  R('cors', 'high', ['js'], /origin\s*:\s*\(?\s*\w+\s*\)?\s*=>\s*[\w.]+(?:\.get\(\s*['"]origin['"]\s*\)|\.headers?\.origin)/i, 'Every website is accepted as a trusted origin, so any site can act as a signed-in visitor.', 'List the exact sites that are allowed.'),
  R('timing-compare', 'medium', CODE, /\b\w+\s*[!=]==?\s*expected\w*\b|\bexpected\w*\s*[!=]==?\s*\w+/i, 'Secret compared with a normal equality check, which leaks how much of it matched.', 'Use a constant-time comparison.', { need: /signature|hmac|digest|\bmac\b|api_?key|token/i, not: /\.length|typeof|null|undefined/ }),
  R('xss', 'medium', ['js'], /dangerouslySetInnerHTML\s*=\s*\{(?!\s*\{\s*__html\s*:\s*(?:["'`]|\w*\.?sanitize|DOMPurify))(?![^}]*sanitize)/, 'Page inserts raw HTML. If that text can come from another user, it can run script as the visitor.', 'Sanitize it, or render it as text.'),
  R('file-permissions', 'medium', ['yaml', 'py', 'js', 'go', 'php', 'rb', 'sh'], /\bmode\s*:\s*["']?0?777\b|\bchmod(?:Sync)?\s*\([^)]*0o?777|\bchmod\s+(?:-R\s+)?0?777\b/, 'Anyone on the machine can change this file or folder.', 'Give access only to the account that needs it.'),
  R('path-traversal', 'high', ['conf'], /^\s*alias\s+\S+\/\s*;/, 'The location has no trailing slash but its alias does, so ../ reaches the folder above.', 'End the location with a slash.', { prev: /location\s+\/[^\s{]*[^/\s{]\s*\{\s*$/ }),
  R('memory-safety', 'low', ['c'], /=\s*\w+\s*\*\s*sizeof\s*[( ]|alloc\s*\(\s*\w+\s*\*\s*\w+/, 'Size is multiplied without an overflow check. A huge count can make a tiny buffer.', 'Check the count first, or use calloc.', { low: true }),
  R('prototype-pollution', 'medium', ['js'], /\b\w+\[(\w+)\]\s*=\s*\w+\[\1\]/, 'Copies every key from one object to another. If the keys come from a request, __proto__ changes shared object defaults.', 'Refuse the keys __proto__, constructor and prototype.', { fileNeed: /(?:function\s+|const\s+)\w*(?:merge|extend|deep|assign)\w*/i, fileNot: /__proto__|hasOwn|Object\.create\(null\)|constructor/ }),
  R('xxe', 'high', ['java'], /\.newDocumentBuilder\s*\(|\.newSAXParser\s*\(|\.createXML(?:Stream|Event)Reader\s*\(|new\s+SAXBuilder\s*\(|new\s+SAXReader\s*\(/, 'XML reader uses Java’s default settings, which follow external entities and can expose files on the server.', 'Turn on disallow-doctype-decl before parsing.', { context: { bad: /disallow-doctype-decl|SUPPORT_DTD|external-general-entities|ACCESS_EXTERNAL_DTD/, lines: 10 } }),
  // C memory
  R('memory-safety', 'high', ['c'], /(?<![\w.>])(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\((?!\s*\w+\s*,\s*"[^"%]*"\s*\))|\bscanf\s*\(\s*"[^"]*%s/, 'Copies text with no size limit and can overwrite memory.', 'Use a bounded copy and check the length.'),
  R('format-string', 'high', ['c'], /(?<![\w.>])(?:printf|syslog)\s*\(\s*(?:LOG_\w+\s*,\s*)?[a-zA-Z_]\w*\s*\)|(?<![\w.>])fprintf\s*\(\s*\w+\s*,\s*[a-zA-Z_]\w*\s*\)|(?<![\w.>])snprintf\s*\([^,]+,[^,]+,\s*[a-zA-Z_]\w*\s*\)/, 'Outside text is used as a format string, which can read or write memory.', 'Print it with a fixed format: printf("%s", text).'),
  // dependencies, infrastructure, CI
  R('unpinned-dependency', 'low', ['json'], /"[@\w./-]+"\s*:\s*"(?:\*|latest|x|>=?\s*\d[^"<]*)"/, 'Dependency version is open-ended, so a bad release installs itself.', 'Pin a version and commit the lock file.', { file: /(^|\/)(package|composer)\.json$/ }),
  R('unpinned-dependency', 'low', ['pyreq'], /^\s*[A-Za-z][\w.\-[\]]*\s*(?:$|>=?[^,<]*$)/, 'Dependency version is open-ended, so a bad release installs itself.', 'Pin exact versions with hashes.'),
  R('container-config', 'medium', ['docker'], /^\s*USER\s+(?:root|0)\b|^\s*FROM\s+(?!scratch)(?:[^\s:@]+|\S+:latest)(?:\s|$)|\bchmod\s+(?:-R\s+)?0?777\b|^\s*ADD\s+https?:|\b(?:curl|wget)\b[^\n]*\|\s*(?:ba)?sh\b/i, 'Container runs with more power, or less certainty about its contents, than it needs.', 'Pin the base image by digest, verify downloads and run as a normal user.'),
  R('k8s-config', 'high', ['yaml'], /^\s*-?\s*(?:privileged|hostNetwork|hostPID|hostIPC|allowPrivilegeEscalation)\s*:\s*true|^\s*-?\s*runAsUser\s*:\s*0\b|\/var\/run\/docker\.sock|^\s*-?\s*(?:SYS_ADMIN|ALL)\s*$|network_mode\s*:\s*["']?host|^\s*verbs\s*:\s*\[\s*["']\*/, 'Container can reach or control its host.', 'Remove the setting and run as a normal user.'),
  R('cloud-config', 'high', ['tf', 'json', 'yaml'], /(?:cidr_blocks|source_ranges|CidrIp)["']?\s*[:=]\s*\[?\s*["'](?:0\.0\.0\.0\/0|::\/0)|\bacl\s*=\s*"public-read|publicly_accessible\s*=\s*true|(?:block_public_\w+|restrict_public_buckets|storage_encrypted|encrypted|enable_key_rotation)\s*=\s*false|["']?Actions?["']?\s*[:=]\s*\[?\s*["']\*["']/, 'Cloud resource is open to the internet, unencrypted or over-permitted.', 'Limit who can reach it and turn protection on.', { context: { bad: /egress\b|from_port\s*=\s*(?:80|443)\b/i, lines: 6 } }),
  R('ci-config', 'high', ['yaml'], /permissions\s*:\s*write-all|\$\{\{\s*github\.(?:event\.(?:issue|pull_request|comment|review|discussion)\.(?:title|body|head\.ref|head\.label)|head_ref)[^}]*\}\}|^\s*-?\s*pull_request_target\b|ref:\s*\$\{\{\s*github\.event\.pull_request\.head/, 'A stranger’s pull request or issue text can influence this build.', 'Pass the text through an environment variable and give the job read-only access.', { file: /\.github\/workflows\/|gitlab-ci|\.ya?ml$/ }),
  R('ci-config', 'low', ['yaml'], /^\s*-?\s*uses\s*:\s*(?!actions\/|\.\/|docker:)[\w.-]+\/[\w./-]+@(?![0-9a-f]{40}\b)\S+/, 'Third-party build step can change without notice.', 'Pin it to a full commit.', { file: /\.github\/workflows\// }),
  R('server-config', 'medium', ['conf'], /^\s*PermitRootLogin\s+yes|^\s*PasswordAuthentication\s+yes|^\s*PermitEmptyPasswords\s+yes|^\s*autoindex\s+on|^\s*server_tokens\s+on|^\s*(?:Ciphers|MACs|KexAlgorithms)\s[^\n]*(?:3des|arcfour|-cbc|hmac-md5|group1-sha1)/i, 'Server setting makes break-in or information leaks easier.', 'Turn the setting off or use the current safe value.'),
  // weak signals
  R('hidden-error', 'low', CODE, /catch\s*(?:\([^)]*\))?\s*\{\s*\}|except(?:\s+\w+)?\s*:\s*pass\b|rescue\s*(?:=>\s*\w+)?\s*;?\s*nil/, 'An error is swallowed. A failed check may look like success.', 'Handle or report the error.', { low: true }),
  R('container-config', 'low', ['yaml'], /^\s*image\s*:\s*["']?[^\s"':@]+(?::latest)?["']?\s*$/, 'Image version is not fixed.', 'Pin the image by digest.', { low: true }),
  R('weak-hash', 'low', CODE, /createHash\(\s*['"](?:md5|sha1)['"]|hashlib\.(?:md5|sha1)\s*\(/, 'Weak hash. Harmless for cache keys, unsafe for security.', 'Use SHA-256 if this protects anything.', { low: true, not: /usedforsecurity\s*=\s*False|etag|cache/i }),
  R('exposed-listener', 'low', CODE, /['"]0\.0\.0\.0['"]/, 'Listens on every network interface.', 'Bind to the address you need.', { low: true }),
];

// ---------------------------------------------------------- following a value
const SOURCES = {
  js: /\b(?:req|request|ctx(?:\.request)?|event)\s*\.\s*(?:query|params|param|body|headers|cookies|files?|queryStringParameters|pathParameters|originalUrl|url)\b|\bprocess\.argv\b|\blocation\.(?:search|hash|href)\b|\bdocument\.(?:referrer|cookie)\b|searchParams\.get\s*\(|new URLSearchParams\(|\buse(?:SearchParams|Params)\s*\(|\bctx\.get\s*\(|\bc\.req\.(?:query|param|json|parseBody|header)\s*\(/,
  py: /\brequest\.(?:args|form|values|json|get_json|get_data|data|cookies|headers|files|GET|POST|FILES|query_params|body)\b|\binput\s*\(|\bsys\.argv\b/,
  php: /\$_(?:GET|POST|REQUEST|COOKIE|FILES)\b|php:\/\/input|(?:\$request|\brequest\(\))->(?:input|query|get|post|all|json|cookie|header|route|string)\s*\(/,
  rb: /@?\bparams\s*\[|\bparams\.(?:require|permit|fetch)|\brequest\.(?:params|query_string|headers)\b|\bcookies\s*\[/,
  go: /\b(?:r|req|request)\.(?:URL\.Query\(\)|FormValue|PostFormValue|URL\.Path|Header\.Get|PathValue)|mux\.Vars\(|\bc\.(?:Query|Param|PostForm)\(/,
  java: /\.getParameter\s*\(|\.getHeader\s*\(|\.getQueryString\s*\(|\.getPathInfo\s*\(/,
  c: /\bargv\s*\[|\bgetenv\s*\(/,
  cs: /\bRequest\.(?:Query|Form|Headers|Cookies|QueryString)\b/,
};
const CLEAN_ALL = /\b(?:parseInt|parseFloat|Number|Boolean|intval|floatval|int|float|UUID|Atoi|ParseInt|ParseUint|ParseBool|to_i|fromString)\s*\(|\(int\)|\.to_i\b|\.length\b/;
const CLEAN = {
  'path-traversal': /basename\s*\(|secure_filename|filepath\.Base|File\.basename|safe_join|getName\s*\(/,
  'command-injection': /shlex\.quote|escapeshellarg|shellescape|shell-quote/,
  xss: /escape|encodeURIComponent|sanitize|htmlspecialchars|htmlentities|DOMPurify|bleach|JSON\.stringify|jsonify|textContent/i,
  'open-redirect': /encodeURIComponent|url_for/,
  'sql-injection': /real_escape_string|\bescape\s*\(|quote_ident|sanitize_sql|Prisma\.sql/,
  'nosql-injection': /\bString\s*\(|\.toString\s*\(|\bstr\s*\(|sanitize/,
};
// [class, languages, call, how to judge its arguments, severity, detail, fix]
const SINKS = [
  ['sql-injection', ['*'], /(?:\.\s*(?:query|execute|executemany|raw|exec|executeQuery|executeUpdate|prepareStatement|createQuery|createNativeQuery|Query|QueryRow|QueryContext|Exec|ExecContext|find_by_sql|whereRaw|orderByRaw|selectRaw|havingRaw|groupByRaw|all|get|run|where|order)|\b(?:mysqli?_query|pg_query|sqlite3_exec|text)|->\s*(?:query|exec|prepare|select|selectRaw|whereRaw|orderByRaw|havingRaw)|\bDB::(?:select|raw|statement|unprepared))\s*\(/, 'sql', 'critical', 'Outside input is placed into a database query. An attacker can change the query to read or alter other data.', 'Pass values as query parameters.'],
  ['sql-injection', ['js', 'py', 'go', 'java', 'php'], /(?<![\w$])(?!(?:console|log|logger|logging|print|fmt|String|res|response|reply|JSON|Math)\b)[A-Za-z_$][\w$]*(?:(?:\.|->)\w+)+\s*\(/, 'anysql', 'critical', 'Outside input is placed into a database query. An attacker can change the query to read or alter other data.', 'Pass values as query parameters.'],
  ['command-injection', ['js'], /(?:^|[^\w$.]|\b(?:child_process|cp|childProcess)\.)(?:exec|execSync)\s*\(|\bexeca\.command(?:Sync)?\s*\(|\bshelljs?\.exec\s*\(/, 'any', 'critical', 'Outside input reaches a system command. An attacker can add their own command and run it on the server.', 'Call the program directly with an argument list, without a shell.'],
  ['command-injection', ['js'], /\b(?:spawn|spawnSync|execFile|execFileSync)\s*\(/, 'spawn', 'critical', 'Outside input reaches a system command. An attacker can add their own command and run it on the server.', 'Use a fixed program name and no shell.'],
  ['command-injection', ['py'], /\bos\.(?:system|popen)\s*\(|\bcreate_subprocess_shell\s*\(|\bcommands\.getoutput\s*\(/, 'any', 'critical', 'Outside input reaches a system command. An attacker can add their own command and run it on the server.', 'Use subprocess with an argument list and no shell.'],
  ['command-injection', ['py'], /\bsubprocess\.\w+\s*\(/, 'shell', 'critical', 'Outside input reaches a system command. An attacker can add their own command and run it on the server.', 'Use an argument list and no shell.'],
  ['command-injection', ['php', 'rb', 'c'], /(?<![\w>.$])(?:system|exec|shell_exec|passthru|popen|proc_open|spawn|IO\.popen|Open3\.\w+)\s*\(/, 'cmd', 'critical', 'Outside input reaches a system command. An attacker can add their own command and run it on the server.', 'Call the program directly with separate arguments.'],
  ['command-injection', ['go', 'java', 'cs'], /\bexec\.Command(?:Context)?\s*\(|getRuntime\(\)\s*\.\s*exec\s*\(|new\s+ProcessBuilder\s*\(|Process\.Start\s*\(/, 'goexec', 'critical', 'Outside input reaches a system command. An attacker can add their own command and run it on the server.', 'Use a fixed program and pass values as separate arguments.'],
  ['path-traversal', ['*'], /\b(?:fs|fsp|promises)\s*\.\s*\w+\s*\(|\.download\s*\(|\b(?:readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink|sendFile|sendfile|send_file|send_from_directory|file_get_contents|file_put_contents|readfile|fopen|FileResponse|FileInputStream|FileReader|FileOutputStream)\s*\(|(?<![\w.])open\s*\(|\bos\.(?:Open|Create|ReadFile|WriteFile|Remove|remove|unlink|OpenFile)\s*\(|\bioutil\.ReadFile\s*\(|\bhttp\.ServeFile\s*\(|new\s+File\s*\(|\bPaths\.get\s*\(|\bFile\.(?:read|open|new|ReadAllText)\s*\(|\b(?:include|require)(?:_once)?\s*\(?\s*(?=[$"'])/, 'path', 'high', 'Outside input chooses which file is opened. An attacker can walk out of the folder with ../ and reach other files.', 'Strip the path to a file name, or check the resolved path stays inside the folder.'],
  ['ssrf', ['*'], /(?<![\w.$])(?:fetch|got|axios|urlopen|curl_init|needle|request)\s*\(|\b\w*[cC]lient\.(?:Get|Post|Head|get|post|head|request)\s*\(|\baxios\.\w+\s*\(|\bhttps?\.(?:get|request|Get|Post|Head|NewRequest|NewRequestWithContext)\s*\(|\brequests\.\w+\s*\(|\bhttpx\.\w+\s*\(|urllib\.request\.\w+\s*\(|Net::HTTP\.\w+\s*\(|URI\.open\s*\(|HTTParty\.\w+\s*\(|new\s+URL\s*\((?=[^;]*\)\s*\.open(?:Connection|Stream))|HttpRequest\.newBuilder\s*\(|CURLOPT_URL\s*,/, 'first', 'high', 'Outside input chooses the address the server connects to. An attacker can point it at internal systems.', 'Allow only a fixed list of hosts and block internal addresses.'],
  ['xss', ['js'], /\bres(?:ponse)?\s*\.\s*(?:send|write|end)\s*\(|\bdocument\.write(?:ln)?\s*\(|\.insertAdjacentHTML\s*\(|\.html\s*\(|dangerouslySetInnerHTML\s*=\s*\{|\.(?:innerHTML|outerHTML)\s*\+?=(?!=)/, 'html', 'high', 'Outside input is written into a page as HTML. An attacker’s link can run script as the visitor.', 'Escape the value or set it as text.'],
  ['xss', ['py', 'php', 'go', 'java', 'rb'], /\b(?:Markup|mark_safe|make_response|HttpResponse|HTMLResponse)\s*\(|\bfmt\.Fprint(?:f|ln)?\s*\(\s*w\b|\btemplate\.HTML\s*\(|getWriter\(\)\s*\.\s*\w+\s*\(|(?:^|[\s;{])(?:echo|print)\s+(?=\S)|<\?=|\braw\s*\(|\breturn\s+(?=f?["'][^\n]*<\w)|\brender\s+(?:html|inline):/, 'html', 'high', 'Outside input is written into a page as HTML. An attacker’s link can run script as the visitor.', 'Escape the value before output.'],
  ['open-redirect', ['*'], /\bredirect(?:_to)?\s*\(|\bredirect_to\s+(?=\w)|\bHttpResponseRedirect\s*\(|\bhttp\.Redirect\s*\(|sendRedirect\s*\(|\bheader\s*\(\s*["']Location|(?<!(?:const|let|var|String|str)\s+)\blocation(?:\.href)?\s*=(?!=)|\blocation\.(?:assign|replace)\s*\(/, 'location', 'medium', 'Outside input decides where the visitor is sent. An attacker can use your address to lead people to a fake page.', 'Allow only local paths or a fixed list of sites.'],
  ['template-injection', ['*'], /\brender_template_string\s*\(|\bfrom_string\s*\(|(?<![\w.])Template\s*\(|\b(?:ejs|pug|nunjucks|Handlebars|handlebars|mustache|_)\.(?:render|compile|renderString|template)\s*\(|\bERB\.new\s*\(|\bVelocity\.evaluate\s*\(/, 'first', 'critical', 'Outside input is used as a page template. Template code can run on the server.', 'Keep templates fixed and pass the input as a value.'],
  ['code-execution', ['js', 'py', 'php', 'rb'], /(?<![\w.$>])(?:eval|exec|assert|create_function|instance_eval|class_eval)\s*\(|\bnew\s+Function\s*\(|\bvm\.runIn\w+\s*\(|\bset(?:Timeout|Interval)\s*\(\s*(?=["'`])/, 'code', 'critical', 'Outside input is run as code on this system.', 'Never run input. Parse it instead.'],
  ['code-execution', ['java', 'rb', 'cs'], /\bparseExpression\s*\(|\bgetValue\s*\(\s*(?=")|\bMVEL\.eval\s*\(|\bOgnl\.\w+\s*\(|\bengine\.eval\s*\(|\bGroovyShell\(\)\.evaluate\s*\(|\b(?:public_send|send|constantize|const_get|instance_variable_get)\s*\(/, 'first', 'critical', 'Outside input chooses what code runs on this system.', 'Pick from a fixed list instead.'],
  ['nosql-injection', ['js', 'py'], /\.\s*(?:find|findOne|find_one|findOneAndUpdate|updateOne|updateMany|deleteOne|deleteMany|countDocuments|aggregate)\s*\(/, 'object', 'high', 'Outside input goes straight into a database filter. An attacker can send an object such as {"$ne": null} to match any record.', 'Convert each value to text or check its type first.'],
  ['mass-assignment', ['js', 'py', 'rb', 'php'], /\bObject\.assign\s*\(\s*(?!\{\s*\}\s*,\s*\w+\s*\))|\b(?:_|lodash)\.(?:merge|extend|assign|defaultsDeep)\s*\(|\.\s*(?:create|update|insert|insertOne|updateOne|findByIdAndUpdate|update_attributes|assign_attributes|fill|set)\s*\(|(?:->|::)(?:fill|forceFill|create|update|insert)\s*\(|\bnew\s+[A-Z]\w*\s*\(|\b[A-Z]\w*\.(?:new|create)\s*\(|\b[A-Z]\w*\s*\(\s*(?=\*\*)/, 'whole', 'high', 'A whole request is copied onto a record. An attacker can set fields you never offered, such as an admin flag.', 'Copy only the fields you expect.'],
  ['prototype-pollution', ['js'], /\b(?:merge|deepMerge|extend|defaultsDeep|deepExtend|setPath|mergeDeep)\s*\(/, 'whole', 'high', 'Request data is merged deeply into an object. An attacker can change shared object defaults through __proto__.', 'Refuse the keys __proto__, constructor and prototype.'],
  ['deserialization', ['*'], /\b(?:pickle|cPickle|dill|marshal|jsonpickle)\.\w+\s*\(|\bunserialize\s*\(|\bMarshal\.load\s*\(|\bObjectInputStream\s*\(/, 'any', 'critical', 'Outside input is rebuilt into objects. Crafted data can run code on the server.', 'Use JSON and check its shape.'],
  ['regex-injection', ['js', 'py'], /\bnew\s+RegExp\s*\(|\bre\.(?:compile|match|search)\s*\(/, 'first', 'low', 'Outside input is used as a search pattern and can freeze the server.', 'Escape the input first.'],
];
const SQLWORD = /\b(?:SELECT\b[\s\S]*\bFROM|INSERT\s+INTO|UPDATE\s+\S+\s+SET|DELETE\s+FROM|ORDER\s+BY|WHERE\b|DROP\s+TABLE|LIMIT\s)/i;
const SHELL_ARGS = /^\s*(?:\[\s*)?["'](?:\S*\/)?(?:(?:ba|z|k|da)?sh|cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh)["']/;
const REDIRECTISH = new Set(['path-traversal', 'ssrf', 'open-redirect']);

export const CLASSES = Object.freeze([...new Set([...RULES.map((r) => r.cls), ...SINKS.map((s) => s[0]), 'use-after-free', 'access-check'])].sort());

function callArgs(text, from) {
  // Text after the match up to the bracket that closes it, split at top-level commas.
  const args = ['']; let depth = 0, q = '';
  for (let i = from; i < text.length; i++) {
    const c = text[i];
    if (q) { args[args.length - 1] += c; if (c === '\\') args[args.length - 1] += text[++i] ?? ''; else if (c === q) q = ''; continue; }
    if (c === '"' || c === "'" || c === '`') q = c;
    if ('([{'.includes(c)) depth++;
    if (')]}'.includes(c)) { if (depth === 0) break; depth--; }
    if (c === ',' && depth === 0) { args.push(''); continue; }
    if (c === ';' && depth === 0) break;
    args[args.length - 1] += c;
  }
  return args.map((a) => a.trim());
}
const escapeRe = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');

class Flow {
  constructor(lang, seeds = [], builders = null) {
    this.builders = builders; this.lang = lang; this.vars = new Map(); this.source = SOURCES[lang];
    for (const s of seeds) this.set(s, {});
  }
  set(name, info) { if (this.vars.size < 400) this.vars.set(name, { re: new RegExp(`(?<![\\w$.])${escapeRe(name)}(?![\\w$])`), clean: new Set(), sql: false, built: false, whole: false, ...info }); }
  // table[input] picks one of the table's own values, so the input itself is gone.
  lookups(code) {
    return code.replace(/([\w$]+)\[([^[\]]*)\]/g, (m, base, i) => (!/^(?:args|form|values|cookies|headers|files|GET|POST|FILES|query|params|body|json|argv|_\w+)$/.test(base) && !this.vars.has(base) && (this.source?.test(i) || [...this.vars.values()].some((v) => v.re.test(i))) ? base : m));
  }
  // Which tracked values does this expression carry for a given class?
  carries(expr, cls) {
    const code = this.lookups(codeOnly(expr, this.lang));
    return this.weigh(code, cls);
  }
  weigh(whole, cls) {
    // In `check ? a : b` the check decides, it is not carried along.
    if (REDIRECTISH.has(cls) && /(?:\.test|startsWith|startswith|includes|has|HasPrefix)\s*\([^?]*\)\s*\?\s/.test(whole)) return null;
    const code = /^[^?]*[^?\s]\s+\?\s[^?]*:/.test(whole) ? whole.slice(whole.search(/\s\?\s/) + 3) : whole;
    if (CLEAN_ALL.test(code) && !/[+]/.test(code.replace(/\([^()]*\)/g, ''))) return null;
    if (CLEAN[cls]?.test(code)) return null;
    if (this.source?.test(code)) return { direct: true };
    for (const [name, v] of this.vars) if (!v.clean.has(cls) && v.re.test(code)) return { name, ...v };
    return null;
  }
  see(st) {
    const { lang } = this;
    // A check on a tracked value (allow-list, startsWith) clears it from here on.
    if (/\b(?:if|unless|assert|elif|when)\b|&&|\?/.test(st.first)) {
      for (const [name, v] of this.vars) {
        if (!v.re.test(st.first)) continue;
        const n = escapeRe(name);
        if (new RegExp(`${n}\\)?\\.(?:startsWith|startswith|start_with\\?)|(?:includes|has|contains|indexOf|HasPrefix|in_array|test|match|isMember|url_has_allowed_host_and_scheme|is_safe_url)\\s*\\(\\s*[^)]*${n}|${n}\\s+(?:not\\s+)?in\\s+|\\[\\s*${n}\\s*\\]`, 'i').test(st.first)) for (const c of REDIRECTISH) v.clean.add(c);
      }
    }
    for (const m of st.first.matchAll(/@(?:RequestParam|PathVariable|RequestHeader|RequestBody|Query|Param|Body)\b(?:\([^)]*\))?\s*(?:final\s+)?(?:(\w+)\s*:|[\w<>.]+\s+(\w+))/g)) this.set(m[1] || m[2], { whole: /Body/.test(m[0]) });
    if (lang === 'py') {
      if (/^\s*@\w+\.(?:route|get|post|put|patch|delete|api_route|websocket)\s*\(/.test(st.first)) this.route = true;
      else if (this.route && /^\s*(?:async\s+)?def\s/.test(st.first)) {
        this.route = false;
        for (const p of callArgs(st.text, st.text.indexOf('(') + 1)) {
          const m = /^(\w+)\s*(?::\s*([^=]+))?(?:=\s*([\s\S]*))?$/.exec(p);
          if (m && !/^(?:self|cls|request|req|response|db|session)$/.test(m[1]) && !/\b(?:int|float|bool|UUID|Request|Response|Session|BackgroundTasks|date|datetime|Decimal|Literal|Enum)\b/.test(m[2] || '') && !/Depends|Security/.test(p)) this.set(m[1], {});
        }
      }
    }
    if (lang === 'c') { const m = /\b(?:fgets|gets|scanf|recv|read)\s*\(\s*(?:"[^"]*"\s*,\s*|\w+\s*,\s*)?&?([a-zA-Z_]\w*)/.exec(st.first); if (m) this.set(m[1], {}); const p = /\b(?:sn?printf|str(?:n?cpy|n?cat))\s*\(\s*(\w+)\s*,([\s\S]*)/.exec(st.text); if (p && this.carries(p[2], 'any')) this.set(p[1], { built: true }); }
    if (!st.text.includes('=')) return;
    const hook = /^\s*const\s*\[\s*(\w+)[^\]]*\]\s*=\s*useSearchParams\s*\(/.exec(st.first); if (hook) { this.set(hook[1], {}); return; }
    const a = /^\s*(?:export\s+)?(?:const|let|var|val|final|static|my|auto|char|String|string|int|byte\[\])?\s*([^=!<>()]{1,200}?|[\w$.<>[\]\s]{1,120}?)\s*(\+|\.|\|\||\?\?)?:?=(?![=>~])\s*([\s\S]+)$/.exec(st.text);
    if (!a || /["'`]/.test(a[1].replace(/\[['"]\w+['"]\]/g, ''))) return;
    const names = a[1].includes('{') ? a[1].replace(/[{}]/g, '').split(',').map((x) => x.split(':').pop().split('=')[0].replace('...', '').trim())
      : a[1].replace(/:\s*[\w<>[\]| .]+$/, '').split(',').map((x) => x.trim().split(/\s+/).pop().replace(/^\*/, ''));
    const append = !!a[2];
    const got = this.carries(a[3], 'any');
    for (const name of names.slice(0, 12)) {
      if (!/^[$@]?[A-Za-z_][\w$.]*$/.test(name)) continue;
      if (!got) { if (!append) this.vars.delete(name); else if (this.vars.has(name) && SQLWORD.test(a[3])) this.vars.get(name).sql = true; if (SQLWORD.test(a[3]) && /["'`]/.test(a[3])) this.sqlVars = (this.sqlVars || new Set()).add(name); continue; }
      const clean = new Set(got.clean || []);
      for (const [c, re] of Object.entries(CLEAN)) if (re.test(a[3])) clean.add(c);
      // The rows a query returns are not the query.
      const rows = /^\s*(?:await\s+)?[\w$]+(?:(?:\.|->)\w+)+\s*\(/.test(a[3]) && !/^\s*(?:fmt\.Sprintf|String\.format|[\w.]*\.(?:format|concat|join)\s*\()/.test(a[3]) && !this.builders?.test(a[3]);
      const built = rows ? false : !!this.builders?.test(a[3]) || /\+|\$\{|#\{|%|format|\.\s|f["']|Sprintf|concat|join/.test(a[3]) || !!got.built;
      this.set(name, { clean, built, sql: !rows && (SQLWORD.test(a[3]) || !!got.sql || !!this.builders?.test(a[3]) || (append && this.sqlVars?.has(name))), whole: /^\{\s*\.\.\.(?:req|request|ctx|c)\.[\w.]*body\s*\}/.test(a[3]) || /\b(?:body|query|json|get_json\(\)|_POST|_GET|_REQUEST|params|all\(\))\s*;?\s*$/.test(a[3]) && !a[1].includes('{') });
    }
  }
  judge(mode, cls, st, at) {
    const args = callArgs(st.text, at), all = args.join(', '), first = args[0] || '', { lang } = this;
    const hit = (e) => this.carries(e, cls);
    switch (mode) {
      case 'sql': {
        const e = /^(?:ctx|context|c$|[\w.]+\.Context\(\)|\$\w*(?:conn|db|link|c)\b)/i.test(first) && args[1] ? args[1] : first;
        const got = hit(e); if (!got) return null;
        const inline = /["'`]/.test(e) && /\+|\$\{|#\{|%|\.format|f["']|\$\w|Sprintf|\.\s*\$/.test(e);
        if (inline && (SQLWORD.test(e) || /(?:\.|->|::)\s*(?:where|order|raw|\w+Raw)\s*\($/.test(st.text.slice(0, at)))) return got;
        return got.name && got.built && got.sql ? got : null;
      }
      case 'anysql': {
        const e = /Context\(\)$|^(?:ctx|c)$/.test(first) && args[1] ? args[1] : first, got = hit(e);
        return got && ((got.name && got.built && got.sql) || (SQLWORD.test(e) && /\bSELECT\b|\bINSERT\b|\bUPDATE\b|\bDELETE\b/.test(e) && /\+|\$\{|#\{|f["']/.test(e))) ? got : null;
      }
      case 'spawn': return hit(first) || (/shell\s*:\s*true/.test(all) || SHELL_ARGS.test(all) ? hit(all) : null);
      case 'shell': return /shell\s*=\s*True/.test(all) || SHELL_ARGS.test(all) ? hit(all) : null;
      case 'cmd': return lang === 'rb' && args.length > 1 ? hit(first) : hit(first);
      case 'goexec': return hit(first) || (SHELL_ARGS.test(/Context\(\)$|^(?:ctx|c)$/.test(first) ? args.slice(1).join(', ') : all) ? hit(all) : null) || (/getRuntime/.test(st.text) ? hit(all) : null);
      case 'path': if (/\b(?:fs|fsp|promises)\s*\.\s*\w*(?:mkdtemp|constants)/.test(st.text)) return null; return hit(/ServeFile|send_from_directory/.test(st.text) ? all : first);
      case 'first': return hit(/NewRequest|curl_setopt|CURLOPT_URL/.test(st.text.slice(0, at)) ? all : first);
      case 'html': if (/\.json\s*\(|application\/json/.test(st.text)) return null; return hit(all);
      case 'object': return /\{/.test(first) || /^\w+$/.test(first) ? hit(first) : null;
      case 'whole': {
        if (/createH(?:ash|mac)|digest|hmac/i.test(st.text)) return null;
        const e = args.find((x) => /^(?:\.\.\.|\*\*)?(?:[\w$.]*\b(?:body|query|json|POST)|request\.get_json\(\)|\$request->all\(\)|params(?:\[:\w+\])?(?:\.permit!)?|\$_(?:POST|GET|REQUEST))$/.test(x) || (/^(?:\.\.\.|\*\*)?[\w$]+$/.test(x) && this.vars.get(x.replace(/^\W+/, ''))?.whole) || /\{\s*\.\.\.(?:req|request|ctx)\.\w*body/.test(x));
        return e && (hit(e) || null);
      }
      case 'code': return hit(/new\s+Function/.test(st.text) ? all : first);
      case 'location': // An assignment's own left side is not outside input: drop every
        // `location =` sink from the text before looking for a source, so a chain
        // such as `a ? location.href = X : location.href = Y` stays quiet unless X or Y carries input.
        return hit(st.text.slice(at).replace(/\b[\w$.]*location(?:\.href)?\s*=(?!=)/g, ' '));
      default: return hit(all);
    }
  }
}

// Functions that put a parameter into SQL text and return it.
function sqlBuilders(stmts, lines, lang) {
  const names = [];
  for (const f of functionsIn(lines, lang).slice(0, 200)) {
    const flow = new Flow(lang, f.params.filter((p) => /^\$?\w+$/.test(p)));
    for (const st of stmts.slice(f.at + 1, f.end)) {
      const m = /^\s*return\s+([\s\S]+)$/.exec(st.text);
      if (m) { const got = flow.carries(m[1], 'sql-injection'); if (got && ((SQLWORD.test(m[1]) && /\+|\$\{|\{|%/.test(m[1])) || (got.built && got.sql))) names.push(f.name); }
      flow.see(st);
    }
  }
  return names;
}
const builderRe = (names) => (names.length ? new RegExp(`\\b(?:${[...new Set(names)].slice(0, 100).map(escapeRe).join('|')})\\s*\\(`) : null);

function flowFindings(stmts, lang, seeds = [], builders = null) {
  if (!SOURCES[lang]) return [];
  const flow = new Flow(lang, seeds, builders), out = [];
  const sinks = SINKS.filter((s) => s[1].includes('*') || s[1].includes(lang));
  for (const st of stmts) {
    if (st.first.length > MAX_LINE) continue;
    if (st.first.trim()) {
      for (const [cls, , re, mode, severity, detail, fix] of sinks) {
        const m = re.exec(st.text);
        if (!m || m.index >= st.first.length + 1) continue;
        const got = flow.judge(mode, cls, st, m.index + m[0].length);
        if (got) out.push({ cls, severity, line: st.line, detail, fix, confidence: 'high', via: got.direct ? 'the request directly' : got.name });
      }
      if (lang === 'php' || lang === 'rb') { const b = /`([^`]*)`/.exec(st.first); if (b && flow.carries(`"${b[1]}"`, 'command-injection')) out.push({ cls: 'command-injection', severity: 'critical', line: st.line, detail: SINKS[1][5], fix: SINKS[1][6], confidence: 'high' }); }
    }
    flow.see(st);
    // Values a route hands to a handler.
    const r = lang === 'py' && /@\w+\.(?:route|get|post|put|delete)\([^\n]*<([^\n]+)/.exec(st.first);
    if (r) for (const m of r[0].matchAll(/<(?:(\w+):)?(\w+)>/g)) if (m[1] !== 'int' && m[1] !== 'float' && m[1] !== 'uuid') flow.set(m[2], {});
  }
  return out;
}

function functionsIn(lines, lang) {
  const re = { js: /(?:function\s+(\w+)\s*\(([^)]*)\)|(?:const|let|var|exports\.|module\.exports\.)\s*(\w+)\s*=\s*(?:async\s*)?(?:function\s*)?\(([^)]*)\)|^\s*(?:async\s+|static\s+)*(\w+)\s*\(([^)]*)\)\s*\{)/, py: /^\s*(?:async\s+)?def\s+(\w+)\s*\(([^)]*)\)/, php: /function\s+(\w+)\s*\(([^)]*)\)/, rb: /^\s*def\s+(?:self\.)?(\w+)\s*\(?([^)\n]*)\)?/, go: /^func\s+(?:\([^)]*\)\s*)?(\w+)\s*\(([^)]*)\)/, java: /(?:public|private|protected|static)[\w<>[\]\s]*\s(\w+)\s*\(([^)]*)\)/, c: /^[\w*\s]+?\b(\w+)\s*\(([^);]*)\)\s*\{?\s*$/ }[lang];
  if (!re) return [];
  const heads = [];
  lines.forEach((l, i) => {
    if (l.length > MAX_LINE) return;
    const m = re.exec(l); if (!m) return;
    const name = m[1] || m[3] || m[5], raw = m[2] ?? m[4] ?? m[6] ?? '';
    if (!name || /^(?:if|for|while|switch|catch|return|function)$/.test(name)) return;
    const params = raw.split(',').map((p) => { const t = p.trim().split('=')[0].replace(/:.*$/, '').trim(); return (lang === 'go' ? t.split(/\s+/)[0] : t.split(/\s+/).pop() || '').replace(/^[*&]+/, ''); }).filter(Boolean);
    heads.push({ name, params, at: i, method: lang === 'py' && params[0] === 'self' });
  });
  return heads.map((h, k) => ({ ...h, end: Math.min(heads[k + 1]?.at ?? lines.length, h.at + 80) }));
}

function helpers(stmts, lines, lang) {
  const out = [];
  for (const f of functionsIn(lines, lang).slice(0, 200)) f.params.slice(0, 6).forEach((p, index) => {
    if (!/^[$@]?\w+$/.test(p) || /^(?:self|req|res|request|response|ctx|w|r|next|cb|callback)$/.test(p)) return;
    const flow = flowFindings(stmts.slice(f.at + 1, f.end), lang, [p]).find((x) => x.via === p || x.via !== 'the request directly');
    if (flow) out.push({ name: f.name, index: f.method ? index - 1 : index, cls: flow.cls, severity: flow.severity, fix: flow.fix, sinkLine: flow.line, from: f.at + 1, to: f.end });
  });
  return out;
}

function callsTo(helpersList, stmts, lang) {
  const out = [], flow = new Flow(lang);
  const known = helpersList.map((h) => ({ ...h, re: new RegExp(`(?<!function\\s|def\\s|func\\s)(?<![\\w$])${escapeRe(h.name)}\\s*\\(`) }));
  for (const st of stmts) {
    for (const h of known) {
      const m = h.re.exec(st.text);
      if (!m || m.index > st.first.length) continue;
      const arg = callArgs(st.text, m.index + m[0].length)[h.index];
      if (arg && flow.carries(arg, h.cls)) out.push({ h, line: st.line });
    }
    flow.see(st);
  }
  return out;
}

function useAfterFree(lines) {
  const out = [];
  lines.forEach((l, i) => {
    const m = /\b(?:free|kfree)\s*\(\s*(\w+)\s*\)/.exec(l); if (!m) return;
    const v = m[1], end = Math.min(lines.length, i + 25), use = new RegExp(`\\b${v}\\s*(?:->|\\[)|\\*\\s*${v}\\b|[(,]\\s*${v}\\s*[,)]`), set = new RegExp(`\\b${v}\\s*=(?!=)`);
    if (/\breturn\b/.test(l)) return;
    for (let j = i + 1; j < end; j++) {
      if (set.test(lines[j]) || /^\}|^\s*(?:return|break|goto)\b(?![^;]*\b\w+\s*->)/.test(lines[j]) && !use.test(lines[j])) return;
      if (use.test(lines[j])) { out.push({ cls: 'use-after-free', severity: 'high', line: j + 1, detail: `“${v}” is used after its memory was released on line ${i + 1}. An attacker may control what is there.`, fix: 'Set the pointer to NULL after freeing and do not use it again.', confidence: 'high' }); return; }
    }
  });
  return out;
}

// `const MODE = 'des-ecb'` used later as createCipheriv(MODE, ...).
const CRYPTO_CALL = /\b(createCipheriv|createHash|createHmac|createECDH|getInstance|openssl_encrypt|Cipher\.new|hashlib\.new)\s*\(\s*([A-Za-z_][\w.]*)\s*([,)])/;
function resolveConstants(stmts, lines, lang) {
  if (!SOURCES[lang]) return;
  const consts = new Map();
  for (const l of lines) { const m = l.length < MAX_LINE && /(?:^|\s)([A-Za-z_]\w*)\s*(?::\s*\w+\s*)?:?=\s*(["'][^"'\s]{2,60}["'])\s*;?\s*$/.exec(l); if (m) consts.set(m[1], m[2]); }
  if (consts.size) for (const st of stmts) st.text = st.text.replace(CRYPTO_CALL, (m, fn, id, end) => { const v = consts.get(id.split('.').pop()); return v ? `${fn}(${v}${end}` : m; });
}
function fixedIv(stmts, lines) {
  const fixed = new Set();
  for (const l of lines) { const m = l.length < MAX_LINE && /(?:^|\s)([A-Za-z_]\w*)\s*(?::\s*[\w[\]]+\s*)?:?=\s*(?:Buffer\.(?:from|alloc)\s*\(\s*(?:["']|\d)|b?["'][^"']{8,}["']\s*(?:;|\.getBytes|$)|\[\]byte\s*\(\s*"|bytes\s*\(\s*\d+\s*\)|new\s+byte\s*\[)/.exec(l); if (m) fixed.add(m[1]); }
  const out = [];
  if (fixed.size) for (const st of stmts) {
    const m = /\bcreate(?:Cipheriv)\s*\([^,]+,[^,]+,\s*(\w+)|\b(?:IvParameterSpec|GCMParameterSpec|modes\.(?:CBC|CTR|GCM|OFB|CFB)|New(?:CBCEncrypter|CTR|OFB|CFBEncrypter))\s*\((?:[^,()]+,\s*)?(\w+)|\biv\s*=\s*(\w+)/.exec(st.text);
    if (m && m.index <= st.first.length && fixed.has(m[1] || m[2] || m[3])) out.push({ cls: 'static-iv', severity: 'medium', line: st.line, detail: 'Fixed initialization vector. Reusing it exposes patterns or the key stream.', fix: 'Generate a new random nonce for every message.', confidence: 'medium' });
  }
  return out;
}

// Weak signal: a route looks a record up by an id from the address and nothing
// nearby mentions who is asking. Often fine, sometimes the best bug in the app.
function missingAccessCheck(lines, lang) {
  const route = { js: /\b\w+\.(?:get|post|put|patch|delete)\s*\(\s*['"`]\//, py: /@\w+\.(?:route|get|post|put|patch|delete)\s*\(/ }[lang];
  if (!route) return [];
  const out = [], starts = lines.flatMap((l, i) => (l.length < MAX_LINE && route.test(l) ? [i] : []));
  starts.forEach((at, k) => {
    const body = lines.slice(at, Math.min(starts[k + 1] ?? lines.length, at + 40)).join('\n').slice(0, 20000);
    const changes = /\.(?:delete|post|put|patch)\s*\(|methods\s*=\s*\[[^\]]*(?:POST|PUT|DELETE|PATCH)/.test(lines[at]);
    if (!/:\w*[iI]d\b|<(?:\w+:)?\w*id>|params\.\w*[iI]d\b/.test(body) && !(changes && /admin|refund|role|delete/i.test(body))) return;
    if (/(?:user|session|owner|account|member|customer)_?[iI]d\b[\s\S]{0,60}(?:req\.|request\.|session|current_user|\bg\.)|(?:req\.user|ctx\.state\.user|current_user|session\[|g\.user|req\.session|req\.auth)|require(?:Auth|Admin|Role|Login)|login_required|permission|authoriz|isAdmin|can\(/i.test(body)) return;
    out.push({ cls: 'access-check', severity: 'medium', line: at + 1, detail: 'This route uses an id or changes data, and nothing here checks who is asking. Check by hand whether another account’s id works.', fix: 'Check that the signed-in user owns the record.', confidence: 'low' });
  });
  return out;
}

const HYBRID = /ml-?_?kem|ml-?_?dsa|slh-?_?dsa|kyber|dilithium|sphincs|sntrup/i;

export function readFlaws(text, name, { depth = 2, low = false, window = 8 } = {}) {
  const lang = langOf(name);
  const lines = toLines(text, lang), clean = lines.join('\n');
  const stmts = depth >= 2 ? statements(lines, window) : lines.map((first, i) => ({ line: i + 1, first, text: first.slice(0, MAX_LINE) }));
  const out = [], hybrid = HYBRID.test(text);
  resolveConstants(stmts, lines, lang);
  out.push(...fixedIv(stmts, lines));
  for (const rule of RULES) {
    if (rule.low && !low) continue;
    if (!rule.langs.includes('*') && !rule.langs.includes(lang)) continue;
    if (rule.file && !rule.file.test(name)) continue;
    let n = 0;
    for (const st of stmts) {
      if (st.first.length > MAX_LINE || n >= PER_RULE) continue;
      const m = rule.re.exec(st.text);
      if (!m || m.index > st.first.length || (m.index === st.first.length && st.first.length)) continue;
      const near = rule.wide ? lines.slice(Math.max(0, st.line - 6), st.line + 1).join('\n') : st.text;
      if (rule.need && !rule.need.test(near)) continue;
      if (rule.not && rule.not.test(st.text)) continue;
      if (rule.prev && !rule.prev.test(lines[st.line - 2] || '')) continue;
      if (rule.fileNeed && !rule.fileNeed.test(clean)) break;
      if (rule.fileNot && rule.fileNot.test(clean)) break;
      if (rule.context && rule.context.bad.test(lines.slice(Math.max(0, st.line - rule.context.lines), st.line).join('\n'))) continue;
      const q = rule.kex && hybrid;
      if (q && !low) continue;
      n++;
      out.push({ cls: rule.cls, severity: q ? 'low' : rule.severity, line: st.line, detail: q ? `${rule.detail} Post-quantum code is also in this file; check the two are combined.` : rule.detail, fix: rule.fix, confidence: rule.low ? 'low' : 'medium' });
    }
  }
  out.push(...flowFindings(stmts, lang, [], depth >= 2 ? builderRe(sqlBuilders(stmts, lines, lang)) : null).filter((f) => depth >= 2 || f.via === 'the request directly'));
  if (low) out.push(...missingAccessCheck(lines, lang));
  if (depth >= 2) {
    if (lang === 'c') out.push(...useAfterFree(lines));
    for (const { h, line } of callsTo(helpers(stmts, lines, lang), stmts, lang)) if (line < h.from || line > h.to) out.push({ cls: h.cls, severity: h.severity, line, detail: `Outside input is passed to ${h.name}(), which uses it unsafely on line ${h.sinkLine}.`, fix: h.fix, confidence: 'high' });
  }
  const best = new Map(), rank = { low: 0, medium: 1, high: 2, critical: 3 };
  for (const f of out) { const k = `${f.cls}:${f.line}`, old = best.get(k); if (!old || rank[f.severity] > rank[old.severity]) best.set(k, f); }
  return [...best.values()].map(({ via, ...f }) => (via && f.confidence === 'high' ? { ...f, via } : f)).sort((a, b) => a.line - b.line);
}

// Helpers in one file, called with outside input from another.
export function crossFileFlaws(files, { window = 8 } = {}) {
  const parsed = files.filter((f) => SOURCES[langOf(f.name)]).map((f) => { const lang = langOf(f.name), lines = toLines(f.text, lang); return { ...f, lang, lines, stmts: statements(lines, window) }; });
  const out = [];
  for (const lib of parsed) {
    const built = builderRe(sqlBuilders(lib.stmts, lib.lines, lib.lang));
    const hs = helpers(lib.stmts, lib.lines, lib.lang); if (!hs.length && !built) continue;
    const stem = lib.name.split('/').pop().replace(/\.\w+$/, ''), dir = lib.name.split('/').slice(-2, -1)[0] || stem;
    const names = new RegExp(`\\b(?:${escapeRe(stem)}|${escapeRe(dir)})\\b`);
    for (const user of parsed) {
      if (user === lib || user.lang !== lib.lang || !names.test(user.text)) continue;
      if (built) for (const f of flowFindings(user.stmts, user.lang, [], built)) if (f.cls === 'sql-injection') out.push({ ...f, file: user.name });
      for (const { h, line } of callsTo(hs, user.stmts, user.lang)) out.push({ file: user.name, cls: h.cls, severity: h.severity, line, detail: `Outside input is passed to ${h.name}() in ${lib.name}, which uses it unsafely on line ${h.sinkLine}.`, fix: h.fix, confidence: 'high', sink: { file: lib.name, line: h.sinkLine } });
    }
  }
  return out;
}
