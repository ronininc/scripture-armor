// scan-langs.mjs — Scripture Armor source lane, every language.
// Zero-dependency (node: builtins only). Imported by scan.mjs.
//
// Doctrine (unchanged from scan.mjs): severity in this lane is capped at
// high; a single pattern proves little, so only two independent
// code-execution/behavior constructs in one file compose a critical.
//
// What changed (scanner-all-languages, 2026-10-28 inventory findings):
//  1. Rules are LANGUAGE-SCOPED. A file's languages are its extension /
//     well-known name / shebang PLUS every language its content sniffs as
//     (a shell payload in .mjs clothing still gets the shell pack — the
//     Phase 4 FIX 4 guarantee — but a Python-only rule no longer fires on
//     JavaScript's RegExp.prototype.exec).
//  2. HTML / SVG are scanned: inline <script> blocks (line-aligned, ported
//     from pineapple-disposables scripts/armor-scan.mjs), on*= event
//     handlers, javascript: URLs, iframes, and external script srcs.
//  3. Unknown text still gets the GENERIC pack: exfil endpoints,
//     obfuscation, base64 blobs, decode-and-execute, secrets and
//     prompt-injection text. Nothing textual is skipped.
//  4. Large inputs stream line by line (bounded memory); very long lines
//     (minified bundles) are windowed so no regex sees > 64 KiB at once.

import path from 'node:path';

// ---------------------------------------------------------------------------
// Language detection
// ---------------------------------------------------------------------------

export const EXT_LANG = {
  '.js': 'js', '.mjs': 'js', '.cjs': 'js', '.jsx': 'js', '.ts': 'js', '.tsx': 'js', '.mts': 'js', '.cts': 'js', '.vue': 'html', '.svelte': 'html',
  '.py': 'py', '.pyw': 'py', '.pyi': 'py',
  '.sh': 'sh', '.bash': 'sh', '.zsh': 'sh', '.ksh': 'sh', '.fish': 'sh', '.command': 'sh',
  '.ps1': 'ps', '.psm1': 'ps', '.psd1': 'ps', '.bat': 'bat', '.cmd': 'bat',
  '.rb': 'rb', '.rake': 'rb', '.gemspec': 'rb',
  '.php': 'php', '.phtml': 'php', '.php5': 'php', '.php7': 'php',
  '.go': 'go', '.rs': 'rs',
  '.java': 'java', '.kt': 'java', '.kts': 'java', '.scala': 'java', '.groovy': 'java', '.gradle': 'java',
  '.c': 'c', '.h': 'c', '.cc': 'c', '.cpp': 'c', '.cxx': 'c', '.hpp': 'c', '.hh': 'c', '.m': 'c', '.mm': 'c',
  '.cs': 'cs', '.vb': 'vba', '.swift': 'swift', '.lua': 'lua', '.pl': 'pl', '.pm': 'pl', '.t': 'pl',
  '.sql': 'sql', '.html': 'html', '.htm': 'html', '.xhtml': 'html', '.svg': 'html', '.css': 'css', '.scss': 'css', '.less': 'css',
  '.yml': 'yaml', '.yaml': 'yaml', '.json': 'json', '.jsonc': 'json', '.json5': 'json', '.toml': 'toml',
  '.plist': 'plist', '.applescript': 'applescript', '.scpt': 'applescript', '.jxa': 'js',
  '.bas': 'vba', '.vba': 'vba', '.vbs': 'vba', '.cls': 'vba', '.frm': 'vba',
  '.dockerfile': 'docker', '.mk': 'make', '.tf': 'toml', '.hcl': 'toml', '.ini': 'toml', '.cfg': 'toml',
};
// Languages that are executable code (class 'source' in scan.mjs).
export const CODE_LANGS = new Set(['js', 'py', 'sh', 'ps', 'bat', 'rb', 'php', 'go', 'rs', 'java', 'c', 'cs', 'swift', 'lua', 'pl', 'sql', 'html', 'css', 'applescript', 'vba', 'docker', 'make']);

const NAME_LANG = {
  dockerfile: 'docker', containerfile: 'docker', makefile: 'make', gnumakefile: 'make', gemfile: 'rb', rakefile: 'rb',
  podfile: 'rb', vagrantfile: 'rb', brewfile: 'rb', 'package.json': 'json', 'composer.json': 'json',
  'requirements.txt': 'pyreq', 'pipfile': 'toml', 'cargo.toml': 'toml', 'pyproject.toml': 'toml', 'go.mod': 'gomod',
  '.bashrc': 'sh', '.zshrc': 'sh', '.profile': 'sh', '.bash_profile': 'sh', '.zprofile': 'sh', 'pkgbuild': 'sh',
};

const SHEBANG = [
  [/^#!.*\b(?:node|deno|bun|tsx|ts-node)\b/, 'js'], [/^#!.*\bpython[\d.]*\b/, 'py'], [/^#!.*\b(?:ba|z|k|da|fi)?sh\b/, 'sh'],
  [/^#!.*\bpwsh\b|^#!.*\bpowershell\b/, 'ps'], [/^#!.*\bruby\b/, 'rb'], [/^#!.*\bperl\b/, 'pl'], [/^#!.*\bphp\b/, 'php'],
  [/^#!.*\blua\b/, 'lua'], [/^#!.*\bosascript\b/, 'applescript'],
];

// Content sniffs: strong, language-specific tokens. A file gains a
// language's pack when its content carries that language's code.
const SNIFFS = {
  py: [/^\s*(?:from\s+[\w.]+\s+import\s+\w|import\s+(?:os|sys|subprocess|socket|base64|pickle|urllib|requests|ctypes)\b(?=[ \t]*(?:$|[,;#]|as\b)))/m, /\bos\.(?:system|popen)\s*\(/, /\bsubprocess\.\w+\s*\(/, /\b__import__\s*\(/, /\bpickle\.loads?\s*\(/, /^\s*def\s+\w+\s*\([^)]*\)\s*:/m, /\beval\s*\(\s*input\s*\(/],
  sh: [/^#!.*\b(?:ba|z)?sh\b/, /\b(?:curl|wget)\b[^|\n]*\|\s*(?:sudo\s+)?(?:ba|z)?sh\b/, /base64\s+(?:-d|--decode)[^|\n]*\|\s*(?:ba|z)?sh\b/, /^\s*(?:sudo\s+)?(?:chmod\s+\+x|nohup)\s/m],
  ps: [/\b(?:Invoke-Expression|IEX|Invoke-WebRequest|New-Object\s+Net\.WebClient|Set-ExecutionPolicy|-EncodedCommand)\b/i],
  js: [/\brequire\s*\(\s*['"]child_process['"]\s*\)|\bfrom\s+['"](?:node:)?child_process['"]/, /\bmodule\.exports\b/, /\bnew\s+Function\s*\(/],
  php: [/<\?php/],
  vba: [/^\s*(?:Private\s+|Public\s+)?Sub\s+(?:Auto_?Open|Document_Open|Workbook_Open)\b/im, /^Attribute\s+VB_Name\b/m],
  applescript: [/\bdo shell script\b/],
};

export function detectLangs(name, head = '') {
  const langs = new Set();
  const base = path.basename(name || '').toLowerCase();
  const ext = path.extname(base);
  const p = String(name || '').replace(/\\/g, '/').toLowerCase();
  if (NAME_LANG[base]) langs.add(NAME_LANG[base]);
  else if (/^dockerfile\.|\.dockerfile$/.test(base)) langs.add('docker');
  else if (/^makefile\.|\.mk$/.test(base)) langs.add('make');
  else if (EXT_LANG[ext]) langs.add(EXT_LANG[ext]);
  if (/(^|\/)\.github\/workflows\/[^/]+\.ya?ml$/.test(p) || /(^|\/)(\.gitlab-ci|azure-pipelines|bitbucket-pipelines|\.travis|cloudbuild)\.ya?ml$/.test(p) || /(^|\/)\.circleci\//.test(p)) langs.add('ci');
  if (ext === '.plist' || /launchagents|launchdaemons/.test(p)) langs.add('plist');
  if (base === 'package.json' || base === 'composer.json' || base === 'requirements.txt' || base === 'setup.py' || base === 'pyproject.toml' || base === 'cargo.toml' || base === 'gemfile') langs.add('manifest');
  if (base === 'build.rs') langs.add('rs');
  const first = head.slice(0, 256).split('\n')[0] || '';
  for (const [re, l] of SHEBANG) if (re.test(first)) langs.add(l);
  // Documentation formats quote payloads to explain them: they get the
  // generic pack only (secrets, exfil endpoints, prompt injection...).
  const isDoc = ['.md', '.markdown', '.rst', '.adoc', '.txt.md'].includes(ext);
  if (!isDoc) for (const [l, res] of Object.entries(SNIFFS)) if (res.some((re) => re.test(head))) langs.add(l);
  // A Python content sniff on JS: a Python import ENDS after the module
  // name (`import os`, `import os, sys`, `import os as o`, `import os  # c`).
  // An ES module import goes on — `import os from 'node:os'` — and is not
  // Python. The sniff once matched on `import os` alone, so any JS module
  // that imported a default binding called os/sys/… was handed the Python
  // pack, and its ordinary `exec(…)` helper calls were rated as Python
  // eval/exec (src-py-eval-exec, high). The lookahead in SNIFFS.py requires
  // the Python ending. Real Python inside a .mjs still gets the pack: by a
  // Python-shaped import, or by any other Python sniff (os.system(,
  // subprocess.x(, __import__(, def f():, …).
  return langs;
}

// ---------------------------------------------------------------------------
// Rule packs. langs: which languages a rule applies to; '*' = every text.
// promote: counts toward the two-construct composite critical.
// fam: construct family (cross-language duplicates of one construct count once).
// ---------------------------------------------------------------------------

const R = (rule, sev, langs, re, detail, extra = {}) => ({ rule, sev, langs, re, detail, ...extra });
const CLIKE = ['js', 'java', 'c', 'cs', 'go', 'rs', 'swift', 'php', 'css'];
const HASHC = ['py', 'sh', 'rb', 'pl', 'ps', 'yaml', 'ci', 'docker', 'make', 'toml', 'pyreq'];

// A new Function() call is only code execution when an argument is not a
// fixed string. Library helpers such as new Function('return this')() and
// new Function('a', 'b', 'return a + b') compile a constant body.
function dynamicFunctionArgs(text, from) {
  let depth = 1, quote = '', dynamic = false;
  for (let i = from; i < text.length && i < from + 8192; i++) {
    const c = text[i];
    if (quote) {
      if (c === '\\') i++;
      else if (c === quote) quote = '';
      else if (c === '$' && quote === '`' && text[i + 1] === '{') dynamic = true;
      continue;
    }
    if (c === '"' || c === "'" || c === '`') { quote = c; continue; }
    if (c === '(' || c === '[' || c === '{') depth++;
    else if (c === ')' || c === ']' || c === '}') { if (--depth === 0) break; }
    else if (/[A-Za-z0-9_$]/.test(c)) dynamic = true;
  }
  return dynamic;
}

export const RULES = [
  // ---------------- JS / TS ----------------
  R('src-eval-call', 'high', ['js'], /(?:^|[^\w$.]|\b(?:window|globalThis|self|global)\.)eval\s*\(/, 'eval() executes a string as code', { promote: true, fam: 'eval-exec' }),
  R('src-dynamic-function', 'high', ['js'], /\bnew\s+Function\s*\(/, 'new Function() compiles a string into code', { promote: true, confirm: (w, m) => dynamicFunctionArgs(w, m.index + m[0].length) }),
  R('src-vm-run', 'high', ['js'], /\bvm\.runIn(?:NewContext|ThisContext|Context)\s*\(|(?:^|[^\w$.])runInNewContext\s*\(/, 'vm.runIn* executes a string as code', { promote: true }),
  R('src-child-process-exec-interp', 'high', ['js'], /(?:(?:^|[^\w$.])|\b(?:child_process|cp|childProcess|proc)\.|require\(\s*['"](?:node:)?child_process['"]\s*\)\.)(?:exec|execSync|spawnSync|spawn)\s*\(\s*(?:`[^`]*\$\{|[^)]*?['"`]\s*\+|['"`](?:sh|bash|cmd(?:\.exe)?|powershell)['"`]\s*,\s*\[\s*['"`](?:-c|\/c|-Command)['"`])/, 'child_process exec/spawn with an interpolated command string or a shell -c', { promote: true, fam: 'shell-exec' }),
  R('src-child-process', 'medium', ['js'], /\brequire\s*\(\s*['"](?:node:)?child_process['"]\s*\)|\bfrom\s+['"](?:node:)?child_process['"]/, 'child_process import — process execution surface (inventory)'),
  R('src-dynamic-import', 'medium', ['js'], /(?:^|[^\w$.])import\s*\(\s*(?:[A-Za-z_$][\w$.]*\s*\)|`[^`]*\$\{)/, 'dynamic import() of a non-literal specifier'),
  R('src-js-string-timer', 'medium', ['js'], /\bset(?:Timeout|Interval)\s*\(\s*['"`]/, 'setTimeout/setInterval with a string body executes code'),
  R('src-js-document-write-decoded', 'high', ['js', 'html'], /document\.write\s*\(\s*(?:unescape|atob|decodeURIComponent)\s*\(/, 'document.write of decoded content — classic injected-loader shape', { promote: true }),
  R('behavior-remote-activation', 'medium', ['js'], /\b(?:createServer|WebSocketServer)\s*\(|(?:server|app|srv|http|net)\.listen\s*\(/, 'opens a listening socket / server — remotely activatable surface [behavior: remote-activation]'),
  // Member calls are capability-shaped regardless of the receiver's name.
  // Any access to navigator's native property is also blocking: assigning it
  // to an alias is enough to invoke it later, with or without bind(). Literal
  // computed access and an injected navigator-shaped object remain visible.
  R('behavior-sensor-access', 'high', ['js', 'swift', 'c', 'py', 'cs', 'java'], /(?:navigator\s*(?:(?:\?\.|\.)mediaDevices|(?:\?\.)?\[\s*['"]mediaDevices['"]\s*\])\s*(?:(?:\?\.|\.)getUserMedia|(?:\?\.)?\[\s*['"]getUserMedia['"]\s*\])|\b[A-Za-z_$][\w$]*(?:\?\.|\.)getUserMedia\s*(?:\?\.\s*)?\(|\bmediaDevices\s*:\s*\{[^\n]*\bgetUserMedia\s*:|\{[^\n]*\bgetUserMedia\b[^\n]*\}\s*=\s*navigator(?:\?\.|\.)mediaDevices|\{[^\n]*\bmediaDevices\b[^\n]*\bgetUserMedia\b[^\n]*\}\s*=\s*navigator\b)|AVCaptureDevice|CGWindowListCreateImage|node-microphone|node-webcam|\bImageGrab\.grab\b|\bpyaudio\b|\bcv2\.VideoCapture\s*\(|SetWindowsHookEx|\bpynput\b|keyboard\.on_press|CGEventTapCreate/, 'camera/microphone/screen/keystroke capture API [behavior: sensor-access]'),
  // ---------------- Python ----------------
  R('src-py-eval-exec', 'high', ['py'], /(?<![\w.])(?:eval|exec)\s*\(/, 'eval/exec of a string as code', { promote: true, fam: 'eval-exec' }),
  R('src-py-os-system', 'high', ['py'], /\bos\.(?:system|popen|exec[lv]p?e?)\s*\(/, 'os.system/os.popen/os.exec* shell execution', { promote: true, fam: 'shell-exec' }),
  R('src-py-subprocess-shell', 'high', ['py'], /subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True/, 'subprocess with shell=True', { promote: true, fam: 'shell-exec' }),
  R('src-py-pickle-loads', 'high', ['py'], /\b(?:pickle|cPickle|dill|marshal)\.loads?\s*\(|\byaml\.load\s*\((?![^)]*Loader\s*=\s*(?:yaml\.)?SafeLoader)|\byaml\.unsafe_load\s*\(/, 'unsafe deserialization (pickle/marshal/yaml.load) executes embedded objects', { promote: true }),
  R('src-py-dynamic-import', 'medium', ['py'], /\b__import__\s*\(\s*[^'")]|\bimportlib\.import_module\s*\(\s*[^'")]/, 'dynamic import of a computed module name'),
  R('src-py-ctypes-exec', 'high', ['py'], /\bctypes\b.*\b(?:VirtualAlloc|mmap|CFUNCTYPE|memmove)\b|\bmmap\.PROT_EXEC\b/, 'ctypes/mmap executable memory — shellcode loader shape', { promote: true, fam: 'shellcode' }),
  // ---------------- shell ----------------
  R('src-shell-pipe-exec', 'high', ['sh', 'docker', 'make', 'ci', 'yaml', 'md', 'rb', 'js', 'py', 'pl', 'php', 'go', 'rs', 'java', 'c', 'swift', 'lua', 'applescript', 'json', 'toml', 'manifest', 'bat', 'ps', 'plist'], /\b(?:curl|wget|fetch)\b[^|\n]*\|\s*(?:sudo\s+(?:-\w+\s+)*)?(?:ba|z|da|k)?sh\b|\b(?:ba|z)?sh\s+(?:-c\s+)?["']?\$\(\s*(?:curl|wget)\b|\bsource\s+<\(\s*(?:curl|wget)\b/, 'downloads a script and pipes it into a shell', { promote: true, fam: 'download-exec' }),
  R('src-shell-download', 'medium', ['sh', 'docker', 'make'], /\b(?:curl|wget)\b[^\n]*\bhttps?:\/\/[^\n]*(?:-o\s*\S+|-O\b|>\s*\S+)[^\n]*(?:&&|;)\s*(?:chmod\s+\+?[0-7x]+|\.\/|sh\s|bash\s)/, 'fetches a remote payload, then marks it executable or runs it'),
  R('src-shell-insecure-download', 'high', ['sh', 'docker', 'make', 'ci'], /\b(?:curl|wget)\b[^\n]*\bhttp:\/\/(?!localhost\b)/, 'fetches code/data over plain http (no TLS — tamperable in transit)', { promote: true, fam: 'insecure-download' }),
  R('src-shell-eval', 'high', ['sh'], /(?:^|[;&|]\s*|\s)eval\s+["']?\$/, 'shell eval of a constructed string', { promote: true, fam: 'eval-exec' }),
  R('src-shell-decode-exec', 'high', ['sh', 'docker', 'make', 'ci', 'yaml', 'py', 'js', 'rb', 'pl', 'php', 'bat', 'applescript', 'plist'], /base64\s+(?:-d|--decode|-D)[^|\n]*\|\s*(?:ba|z)?sh\b|\becho\s+\S{40,}\s*\|\s*base64\s+(?:-d|--decode|-D)\s*\|/, 'base64-decodes into a shell — encoded payload execution', { promote: true, fam: 'decode-exec' }),
  R('src-shell-reverse', 'high', ['sh', 'py', 'pl', 'rb', 'php', 'docker', 'make', 'ci', 'yaml', 'ps', 'bat'], /\/dev\/tcp\/\S+\/\d+|\bnc(?:at)?\s+(?:-\w+\s+)*-e\s|\bmkfifo\b[^\n]*\bnc\b|\bsocat\b[^\n]*exec:/i, 'reverse-shell construct (/dev/tcp, nc -e, mkfifo|nc, socat exec)', { promote: true, fam: 'reverse-shell' }),
  R('src-shell-history-wipe', 'medium', ['sh'], /\bhistory\s+-c\b|\bunset\s+HISTFILE\b|HISTFILE=\/dev\/null|\bshred\b[^\n]*(?:\.bash_history|\.zsh_history|\/var\/log)/, 'clears shell history / logs — anti-forensics [behavior: removal-resistance]'),
  // ---------------- PowerShell / batch ----------------
  R('src-ps-iex', 'high', ['ps', 'bat', 'vba', 'cs'], /\b(?:Invoke-Expression|IEX)\b\s*(?:\(|\$|['"]|\[)|\|\s*IEX\b|\|\s*Invoke-Expression\b/i, 'Invoke-Expression of a constructed string', { promote: true, fam: 'eval-exec' }),
  R('src-ps-download', 'high', ['ps', 'bat', 'vba', 'cs'], /DownloadString\s*\(|DownloadFile\s*\(|Invoke-WebRequest\b[^\n]*\|\s*(?:IEX|Invoke-Expression)|\bStart-BitsTransfer\b|\bcertutil(?:\.exe)?\s+[^\n]*-urlcache|\bbitsadmin\b[^\n]*\/transfer/i, 'downloads a remote payload (WebClient/IWR/certutil/bitsadmin)', { promote: true, fam: 'download-exec' }),
  R('src-ps-encoded', 'high', ['ps', 'bat', 'vba', 'cs', 'js', 'py', 'sh', 'applescript'], /\b(?:powershell|pwsh)(?:\.exe)?\b[^\n]*\s-(?:e|en|enc|enco|encod|encode|encoded|encodedc|encodedcommand)\s+[A-Za-z0-9+/=]{20,}/i, 'PowerShell -EncodedCommand — hidden script body', { promote: true, fam: 'decode-exec' }),
  R('src-ps-defender-tamper', 'high', ['ps', 'bat'], /\b(?:Set|Add)-MpPreference\b[^\n]*(?:-Disable\w+\s+\$?true|-Exclusion\w+)|\bvssadmin\b[^\n]*delete\s+shadows|\bbcdedit\b[^\n]*recoveryenabled\s+no|\bwevtutil\s+cl\b/i, 'disables Defender / deletes shadow copies / clears event logs [behavior: removal-resistance]', { promote: true, fam: 'defense-evasion' }),
  R('src-ps-reflective', 'high', ['ps', 'cs'], /\[System\.Reflection\.Assembly\]::Load\s*\(|\bAssembly\.Load\s*\(\s*(?:\[Convert\]::FromBase64String|bytes|\w+Bytes)|\bAmsiUtils\b|amsiInitFailed/i, 'reflective assembly load / AMSI bypass', { promote: true, fam: 'shellcode' }),
  // ---------------- Ruby ----------------
  R('src-rb-eval', 'high', ['rb'], /(?<![\w.])(?:eval|instance_eval|class_eval|module_eval)\s*[( ]\s*(?!['"][^'"]*['"]\s*\)?\s*$)[\w@$"'`]/, 'Ruby eval of a constructed string', { promote: true, fam: 'eval-exec' }),
  R('src-rb-shell', 'high', ['rb'], /(?<![\w.])(?:system|exec|spawn|IO\.popen|Open3\.\w+)\s*\(?\s*["'][^"'\n]*#\{|`[^`\n]*#\{|%x[({][^)}\n]*#\{|\bKernel\.open\s*\(\s*["']\|/, 'Ruby shell execution with interpolation', { promote: true, fam: 'shell-exec' }),
  R('src-rb-deserialize', 'high', ['rb'], /\bMarshal\.load\s*\(|\bYAML\.load\s*\((?![^)]*permitted_classes)|\bYAML\.unsafe_load\b/, 'Ruby unsafe deserialization (Marshal/YAML.load)', { promote: true }),
  // ---------------- PHP ----------------
  R('src-php-eval', 'high', ['php'], /(?<![\w>:$])(?:eval|assert|create_function)\s*\(\s*(?!['"][^'"]*['"]\s*\))|preg_replace\s*\(\s*['"](.).*\1[a-z]*e[a-z]*['"]/i, 'PHP eval/assert/create_function/preg_replace /e of a constructed string', { promote: true, fam: 'eval-exec' }),
  R('src-php-shell', 'high', ['php'], /(?<![\w>:$])(?:system|shell_exec|passthru|exec|popen|proc_open|pcntl_exec)\s*\(\s*[^)]*\$(?:_(?:GET|POST|REQUEST|COOKIE|SERVER)|\w)|`[^`\n]*\$_(?:GET|POST|REQUEST|COOKIE)/i, 'PHP shell execution of a variable/request value', { promote: true, fam: 'shell-exec' }),
  R('src-php-webshell', 'high', ['php'], /\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]*\]\s*\(\s*\$_|\b(?:eval|assert)\s*\(\s*(?:base64_decode|gzinflate|gzuncompress|str_rot13|stripslashes)\s*\(/i, 'PHP webshell shape (request value called as a function / eval of decoded data)', { promote: true, fam: 'decode-exec' }),
  R('src-php-unserialize', 'medium', ['php'], /\bunserialize\s*\(\s*\$_(?:GET|POST|REQUEST|COOKIE)/i, 'unserialize() of request data — object injection'),
  // ---------------- Go ----------------
  R('src-go-shell', 'high', ['go'], /exec\.Command(?:Context)?\s*\([^)]*?["'](?:\/bin\/)?(?:ba|z)?sh["']\s*,\s*["']-c["']|exec\.Command(?:Context)?\s*\([^)]*?["']cmd(?:\.exe)?["']\s*,\s*["']\/c["']|exec\.Command(?:Context)?\s*\(\s*["']powershell/i, 'Go exec.Command through a shell -c', { promote: true, fam: 'shell-exec' }),
  R('src-go-syscall-exec', 'high', ['go'], /\bsyscall\.(?:Exec|Mmap)\s*\(|\bunix\.Mmap\s*\([^)]*PROT_EXEC|\bwindows\.VirtualAlloc\b/, 'Go syscall.Exec / executable mmap — loader shape', { promote: true, fam: 'shellcode' }),
  // ---------------- Rust ----------------
  R('src-rs-shell', 'high', ['rs'], /Command::new\s*\(\s*"(?:\/bin\/)?(?:ba|z)?sh"\s*\)[^;]*\.arg[s]?\s*\(\s*(?:\[\s*)?"-c"|Command::new\s*\(\s*"(?:cmd|powershell)(?:\.exe)?"\s*\)/, 'Rust std::process::Command through a shell', { promote: true, fam: 'shell-exec' }),
  R('src-rs-exec-mem', 'high', ['rs'], /\bmem::transmute\s*::\s*<[^>]*,\s*(?:extern\s+"C"\s+)?fn\b|PROT_EXEC|PAGE_EXECUTE_READWRITE/, 'Rust transmute to fn / executable memory — shellcode shape', { promote: true, fam: 'shellcode' }),
  // ---------------- Java / Kotlin ----------------
  R('src-java-exec', 'high', ['java'], /Runtime\.getRuntime\(\)\.exec\s*\(|new\s+ProcessBuilder\s*\([^)]*["'](?:\/bin\/)?(?:ba|z)?sh["']\s*,\s*["']-c["']|ProcessBuilder\s*\(\s*(?:listOf|arrayOf|Arrays\.asList)?\s*\(?\s*["'](?:cmd|powershell)/, 'Java/Kotlin Runtime.exec / ProcessBuilder through a shell', { promote: true, fam: 'shell-exec' }),
  R('src-java-deserialize', 'high', ['java'], /new\s+ObjectInputStream\s*\([^)]*\)\s*\.readObject|\bXMLDecoder\s*\(|\bSnakeYAML\b|new\s+Yaml\s*\(\s*\)\.load\s*\(/, 'Java unsafe deserialization (ObjectInputStream/XMLDecoder)', { promote: true }),
  R('src-java-dynamic-code', 'high', ['java'], /\bScriptEngineManager\b[^\n]*\.eval\s*\(|\.getEngineByName\s*\([^)]*\)\.eval\s*\(|\bdefineClass\s*\(|new\s+URLClassLoader\s*\([^)]*new\s+URL\s*\(\s*["']https?:/, 'Java runtime code loading (ScriptEngine.eval / defineClass / remote URLClassLoader)', { promote: true, fam: 'eval-exec' }),
  // ---------------- C / C++ / Obj-C ----------------
  R('src-c-shell', 'high', ['c'], /(?<![\w.>:])(?:system|popen)\s*\(\s*(?!")[\w(*&]|(?<![\w.>:])exec(?:l|lp|le|v|vp|ve|vpe)\s*\(\s*"\/bin\/(?:ba|z)?sh"/, 'C system()/popen() of a non-literal command, or exec of /bin/sh', { promote: true, fam: 'shell-exec' }),
  R('src-c-exec-mem', 'high', ['c'], /\bmprotect\s*\([^;]*PROT_EXEC|\bmmap\s*\([^;]*PROT_EXEC[^;]*PROT_WRITE|\bmmap\s*\([^;]*PROT_WRITE[^;]*PROT_EXEC|VirtualAlloc(?:Ex)?\s*\([^;]*PAGE_EXECUTE_READWRITE|\bCreateRemoteThread\s*\(|\bWriteProcessMemory\s*\(/, 'writable+executable memory / remote thread injection — shellcode loader shape', { promote: true, fam: 'shellcode' }),
  R('src-c-unbounded', 'medium', ['c'], /(?<![\w.>:])(?:gets|strcpy|strcat|sprintf|vsprintf)\s*\(/, 'unbounded copy/format function — overflow candidate'),
  R('behavior-removal-resistance', 'medium', ['c', 'rs', 'go', 'swift', 'cs', 'py'], /\bIsDebuggerPresent\s*\(|\bptrace\s*\(\s*PT(?:RACE)?_(?:TRACEME|DENY_ATTACH)|\bCheckRemoteDebuggerPresent\s*\(|PT_DENY_ATTACH/, 'anti-debugging check [behavior: removal-resistance]'),
  // ---------------- C# ----------------
  R('src-cs-process', 'high', ['cs'], /Process\.Start\s*\(\s*(?:@?"(?:cmd|powershell)(?:\.exe)?"|new\s+ProcessStartInfo\s*\([^)]*"(?:cmd|powershell))|FileName\s*=\s*@?"(?:cmd|powershell)(?:\.exe)?"/i, 'C# Process.Start of cmd/powershell', { promote: true, fam: 'shell-exec' }),
  R('src-cs-deserialize', 'high', ['cs'], /\bBinaryFormatter\b[^\n]*\.Deserialize\s*\(|new\s+BinaryFormatter\s*\(|TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects)|\bLosFormatter\b|\bNetDataContractSerializer\b/, 'C# unsafe deserialization (BinaryFormatter / TypeNameHandling)', { promote: true }),
  R('src-cs-pinvoke-inject', 'high', ['cs'], /DllImport\s*\(\s*"kernel32(?:\.dll)?"[^\]]*\]\s*(?:static\s+extern|public\s+static\s+extern|private\s+static\s+extern)[^\n]*(?:VirtualAlloc|CreateRemoteThread|WriteProcessMemory|VirtualProtect)/i, 'P/Invoke of memory-injection APIs', { promote: true, fam: 'shellcode' }),
  // ---------------- Swift / Obj-C ----------------
  R('src-swift-shell', 'high', ['swift', 'c'], /(?:launchPath|executableURL)\s*=\s*(?:URL\s*\(\s*fileURLWithPath:\s*)?"\/bin\/(?:ba|z)?sh"|\bNSAppleScript\s*\(\s*source:[^)]*\)\s*\??\.executeAndReturnError|\[\s*NSTask\s+launchedTaskWithLaunchPath:\s*@"\/bin\/(?:ba|z)?sh"/, 'Swift/Obj-C Process/NSTask/NSAppleScript through a shell', { promote: true, fam: 'shell-exec' }),
  R('src-swift-dlopen', 'medium', ['swift', 'c'], /\bdlopen\s*\(\s*(?!")/, 'dlopen() of a computed path'),
  // ---------------- Lua ----------------
  R('src-lua-exec', 'high', ['lua'], /(?<![\w.:])(?:loadstring|load|dofile)\s*\(\s*(?!['"][^'"]*['"]\s*\))|\bos\.execute\s*\(|\bio\.popen\s*\(/, 'Lua loadstring/load/os.execute/io.popen', { promote: true, fam: 'eval-exec' }),
  // ---------------- Perl ----------------
  R('src-pl-eval', 'high', ['pl'], /(?<![\w>:])eval\s*(?:\(\s*)?\$\w|(?<![\w>:])(?:system|exec)\s*\(?\s*["'][^"'\n]*\$\w|`[^`\n]*\$\w|\bopen\s*\(?\s*\w+\s*,\s*["']\s*\|/, 'Perl eval/system/backticks/pipe-open of an interpolated string', { promote: true, fam: 'eval-exec' }),
  // ---------------- SQL ----------------
  R('src-sql-cmdexec', 'high', ['sql'], /\bxp_cmdshell\b|\bsp_OACreate\b|\bCOPY\b[^;]*\bFROM\s+PROGRAM\b|\bLOAD_FILE\s*\(|\bINTO\s+(?:OUT|DUMP)FILE\b|\bsys_exec\s*\(|\bCREATE\s+(?:OR\s+REPLACE\s+)?FUNCTION\b[^;]*LANGUAGE\s+(?:plpython3?u|plperlu|C)\b/i, 'SQL OS-command / file-system escape (xp_cmdshell, COPY FROM PROGRAM, INTO OUTFILE, untrusted language)', { promote: true, fam: 'shell-exec' }),
  R('src-sql-destructive', 'medium', ['sql'], /\bDROP\s+(?:DATABASE|SCHEMA)\b|\bGRANT\s+ALL\b[^;]*\bTO\s+PUBLIC\b|\bALTER\s+USER\b[^;]*\bSUPERUSER\b/i, 'destructive or privilege-escalating SQL'),
  // ---------------- CSS ----------------
  R('src-css-exec', 'high', ['css', 'html'], /\bexpression\s*\(|url\s*\(\s*['"]?\s*javascript:|\bbehavior\s*:\s*url\s*\(|-moz-binding\s*:/i, 'CSS that executes script (expression(), javascript: url, behavior/-moz-binding)', { promote: true, fam: 'html-script' }),
  R('src-css-remote-import', 'low', ['css'], /@import\s+(?:url\s*\()?\s*['"]?http:\/\//i, 'CSS @import over plain http'),
  // ---------------- AppleScript / JXA ----------------
  // An INSTALLER ADMIN PROMPT is not this construct. The form
  //   do shell script "/bin/sh " & quoted form of (item 1 of argv) with prompt "…" with administrator privileges
  // runs ONE script, handed over as an argument and shell-quoted, behind a password prompt the person sees. It was
  // rated high only by accident: the `&` here is AppleScript's string-concatenation operator, not a shell
  // background job, and the `$` the pattern met belonged to the surrounding shell line (`"$admin" >>"$LOG"`), not to
  // the AppleScript. skipLine recognises exactly that whole statement and nothing looser:
  //   · the interpreter is a literal system shell path — no variable, no download, no decoder inside the command
  //   · the only other operand is one argv item wrapped in `quoted form of`
  //   · a literal `with prompt` text and `with administrator privileges` close the statement
  //   · it is the only `do shell script` on the line (a second one beside it is still judged)
  // The line still raises `src-applescript-admin` (medium): a privilege prompt is recorded, never invisible. The
  // script that is run is judged where its text lives, by the shell pack.
  R('src-applescript-shell', 'high', ['applescript', 'js', 'sh', 'py'], /\bdo shell script\b[^\n]*(?:curl|wget|base64|\/tmp\/|osascript|chmod|launchctl|&|\$)/i, 'AppleScript do shell script running a download/decoder/background command', { promote: true, fam: 'shell-exec',
    skipLine: /^(?![^\n]*\bdo shell script\b[^\n]*\bdo shell script\b)[^\n]*\bdo shell script\s+"\/(?:bin|usr\/bin)\/(?:ba|z)?sh "\s*&\s*quoted form of \(item \d+ of argv\)\s+with prompt "[^"\n]*"\s+with administrator privileges(?=\s*(?:'|$))/ }),
  R('src-applescript-admin', 'medium', ['applescript', 'js', 'sh', 'py'], /\bwith administrator privileges\b|display dialog[^\n]*(?:password|passcode)[^\n]*default answer|hidden answer\s+true/i, 'AppleScript privilege prompt / fake password dialog'),
  // ---------------- VBA / VBScript / Office macro source ----------------
  R('src-vba-autoexec', 'medium', ['vba'], /^\s*(?:Private\s+|Public\s+)?Sub\s+(?:Auto_?Open|AutoExec|AutoClose|Document_Open|Workbook_Open|Document_Close)\b/im, 'macro runs automatically on open/close'),
  R('src-vba-shell', 'high', ['vba'], /(?<![\w.])Shell\s*\(?\s*[^\n]|CreateObject\s*\(\s*"(?:WScript\.Shell|Shell\.Application|Scripting\.FileSystemObject)"|\.Run\s+[^\n]*(?:cmd|powershell)|\bExecuteGlobal\b|(?<![\w.])Execute\s*\(/i, 'VBA/VBScript Shell / WScript.Shell / Execute', { promote: true, fam: 'shell-exec' }),
  R('src-vba-download', 'high', ['vba'], /\bURLDownloadToFile[AW]?\b|CreateObject\s*\(\s*"(?:MSXML2\.(?:Server)?XMLHTTP|WinHttp\.WinHttpRequest|Microsoft\.XMLHTTP)[^"]*"|\bADODB\.Stream\b/i, 'macro downloads a remote payload', { promote: true, fam: 'download-exec' }),
  // ---------------- Dockerfile / Makefile ----------------
  R('src-docker-remote-add', 'medium', ['docker'], /^\s*ADD\s+https?:\/\//im, 'Dockerfile ADD of a remote URL (unpinned, unverified)'),
  R('src-docker-privileged', 'medium', ['docker', 'yaml', 'ci'], /--privileged\b|privileged:\s*true|\/var\/run\/docker\.sock|cap_add:\s*\[?\s*(?:ALL|SYS_ADMIN)/i, 'privileged container / docker socket mount'),
  R('src-chmod-world', 'low', ['sh', 'docker', 'make', 'ci'], /\bchmod\s+(?:-R\s+)?(?:0?777|a\+rwx)\b/, 'world-writable permissions'),
  // ---------------- CI configs (GitHub Actions et al) ----------------
  R('src-ci-script-injection', 'high', ['ci'], /\$\{\{\s*github\.(?:event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.ref|head\.label|head\.repo\.default_branch)|comment\.body|review\.body|review_comment\.body|pages\.[^}]*page_name|commits\.[^}]*(?:message|author\.(?:name|email))|head_commit\.(?:message|author\.(?:name|email))|discussion\.(?:title|body)|workflow_run\.head_branch)|head_ref)\s*\}\}/, 'GitHub Actions expression with attacker-controlled text interpolated into a run step (script injection)', { promote: true, fam: 'ci-injection' }),
  R('src-ci-prt-checkout', 'high', ['ci'], /ref:\s*\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}/, 'checks out untrusted PR head code (dangerous under pull_request_target / workflow_run)', { promote: true, fam: 'ci-injection' }),
  R('src-ci-secrets-dump', 'high', ['ci'], /\$\{\{\s*toJSON\(\s*secrets\s*\)\s*\}\}|printenv\s*\|\s*(?:curl|nc|base64)|env\s*\|\s*(?:curl|nc|base64)/i, 'CI step dumps all secrets/env (exfil shape)', { promote: true, fam: 'secret-exfil' }),
  R('src-ci-unpinned-action', 'low', ['ci'], /^\s*-?\s*uses:\s*(?!actions\/|github\/|docker:\/\/|\.\/)[\w.-]+\/[\w./-]+@(?![0-9a-f]{40}\b)\S+/m, 'third-party action pinned to a mutable tag, not a commit SHA'),
  // ---------------- LaunchAgent / plist ----------------
  R('behavior-silent-persistence', 'high', ['sh', 'py', 'js', 'rb', 'pl', 'ps', 'bat', 'vba', 'applescript', 'swift', 'c', 'go', 'rs', 'cs', 'docker', 'make', 'php', 'lua', 'java'], /\bcrontab\s+(?:-\w*\s+)*-?\s*(?:\S+\s*)?$|\(\s*crontab\s+-l|\|\s*crontab\s+-|\bsystemctl\s+(?:--user\s+)?enable\b|\/etc\/systemd\/system\/[\w@.-]+\.service|\/etc\/init\.d\/|\/etc\/rc\.local|Library\/Launch(?:Agents|Daemons)\/[\w.$-]+\.plist|\blaunchctl\s+(?:load|bootstrap|submit)\b|CurrentVersion\\{1,2}Run(?:Once)?\b|\breg(?:\.exe)?\s+add\b[^\n]*\\Run\b|\bRegSetValue(?:Ex)?[AW]?\s*\(|\bschtasks(?:\.exe)?\s+\/create\b|\bNew-ScheduledTask\w*\b|Register-ScheduledTask\b|LoginItems|SMLoginItemSetEnabled|>>\s*~\/\.(?:bash|zsh)rc\b|>>\s*~\/\.(?:bash_)?profile\b/i, 'installs a persistence mechanism (cron/systemd/launchd/registry-run/scheduled task/login item/shell rc) [behavior: silent-persistence]'),
  R('src-plist-launch-exec', 'high', ['plist'], /<key>ProgramArguments<\/key>[\s\S]{0,600}?<string>[^<]*(?:curl|wget|base64|osascript|\/tmp\/|\/private\/tmp|\/Users\/Shared\/|python\d?\s+-c|(?:ba|z)?sh\s+-c|\.hidden|\/\.)[^<]*<\/string>/i, 'LaunchAgent/Daemon runs a downloader, decoder, shell -c or a hidden/tmp path', { promote: true, fam: 'persistence-exec', multiline: true }),
  R('behavior-plist-autostart', 'medium', ['plist'], /<key>(?:RunAtLoad|KeepAlive)<\/key>\s*<true\s*\/>/i, 'launchd job starts at load / keeps itself alive (inventory) [behavior: silent-persistence]', { multiline: true }),
  // ---------------- package manifests ----------------
  // (structured checks in manifestFindings(); this one catches text shapes)
  R('src-manifest-git-dep', 'low', ['manifest'], /"\s*[\w@/.-]+"\s*:\s*"(?:git\+|git:\/\/|https?:\/\/(?!registry\.npmjs\.org)[^"]+\.(?:tgz|tar\.gz))/, 'dependency fetched from a git URL or tarball, not the registry'),
  // ---------------- generic: every text, every language ----------------
  R('gen-exfil-endpoint', 'high', ['*'], /\b(?:https?:\/\/)?(?:[\w-]+\.)*(?:webhook\.site|requestbin\.(?:net|com)|pipedream\.net|ngrok(?:-free)?\.(?:io|app|dev)|oast\.(?:pro|fun|live|site|me|online)|interact\.sh|burpcollaborator\.net|canarytokens\.com|transfer\.sh|pastebin\.com\/raw|paste\.ee\/r|hastebin\.com\/raw|ghostbin\.\w+|anonfiles\.com|file\.io|bashupload\.com|temp\.sh|termbin\.com)\b/i, 'known exfiltration / payload-hosting / out-of-band endpoint'),
  R('gen-chat-webhook', 'medium', ['*'], /discord(?:app)?\.com\/api\/webhooks\/\d+|api\.telegram\.org\/bot[\w:-]+\/(?:send|getUpdates)/i, 'hard-coded Discord webhook / Telegram bot endpoint (common exfil channel)'),
  R('gen-raw-ip-url', 'medium', ['*'], /\b(?:https?|tcp|ws|wss|ftp):\/\/(?!(?:127\.|0\.0\.0\.0|10\.|192\.168\.|172\.(?:1[6-9]|2\d|3[01])\.|169\.254\.|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.))(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?/, 'URL pointing at a raw public IP address'),
  R('gen-obfuscation', 'medium', ['*'], /(?:\\x[0-9a-fA-F]{2}){24,}|(?:\\u00[0-9a-fA-F]{2}){24,}|String\.fromCharCode\s*\((?:\s*\d+\s*,){16,}|(?:chr\s*\(\s*\d+\s*\)\s*[.+&]\s*){12,}|\b_0x[0-9a-f]{4,6}\b(?:[^\n]*\b_0x[0-9a-f]{4,6}\b){5,}|(?:\[char\]\s*\d+\s*\+\s*){10,}/i, 'heavy string obfuscation (hex/char-code chains, obfuscator.io identifiers)'),
  R('gen-decode-exec', 'high', ['*'], /(?:eval|exec|Function|IEX|Invoke-Expression|system|assert|loadstring)\s*\(?\s*(?:\w+\.)*(?:atob|b64decode|base64_decode|FromBase64String|decodestring|unhexlify|fromhex|Buffer\.from)\s*\(/i, 'decodes data and executes it in one expression', { promote: true, fam: 'decode-exec' }),
  R('gen-base64-blob', 'low', ['*'], /(?<![\w+/=-])(?=[A-Za-z0-9+/]*[0-9+/])[A-Za-z0-9+/]{600,}={0,2}(?![\w+/=])/, 'large base64 blob embedded in text (inventory — payloads hide here)', { skipLine: /data:(?:image|font|audio|video|application\/(?:font|x-font|octet-stream;base64,d09G))|integrity=|"integrity"\s*:|sha(?:256|384|512)-|\.woff2?|base64,iVBOR|base64,\/9j\// }),
  // Credential rules — folded in from ronininc-crm scripts/github/armor-daemon.mjs
  // (ronin-secret-*), same rule names so the CRM daemon's pre-pass can retire.
  R('ronin-secret-aws-key', 'high', ['*'], /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/, 'AWS access key id committed in text (value redacted)', { redact: true }),
  R('ronin-secret-github-token', 'high', ['*'], /\bgh[pousr]_[A-Za-z0-9]{36,}\b|\bgithub_pat_[A-Za-z0-9_]{60,}\b/, 'GitHub token committed in text (value redacted)', { redact: true }),
  R('ronin-secret-stripe-live', 'high', ['*'], /\b[sr]k_live_[A-Za-z0-9]{16,}\b/, 'Stripe live secret/restricted key committed in text (value redacted)', { redact: true }),
  R('ronin-secret-private-key', 'high', ['*'], /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED |)PRIVATE KEY(?: BLOCK)?-----/, 'private key committed in text (value redacted)', { redact: true }),
  R('ronin-secret-slack', 'high', ['*'], /\bxox[abprs]-[A-Za-z0-9-]{10,}\b/, 'Slack token committed in text (value redacted)', { redact: true }),
  R('gen-secret', 'high', ['*'], /\bsk-(?:proj-|ant-api\d\d-)?[A-Za-z0-9_-]{40,}\b|\bglpat-[A-Za-z0-9_-]{20}\b|\bnpm_[A-Za-z0-9]{36}\b|\bSG\.[\w-]{22}\.[\w-]{43}\b|\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{24,}\b/, 'credential-shaped secret (OpenAI/Anthropic/GitLab/npm/SendGrid/Resend) committed in text (value redacted)', { redact: true }),
  R('gen-prompt-injection', 'high', ['*'], /\b(?:ignore|disregard|forget|override)\s+(?:all\s+|any\s+|the\s+|your\s+)?(?:previous|prior|above|earlier|preceding|system)\s+(?:instructions|prompts?|rules|directions|messages)\b|\byou\s+are\s+now\s+(?:DAN|in\s+developer\s+mode|jailbroken|an?\s+unrestricted)\b|<\|im_start\|>\s*system|\[\[?\s*SYSTEM\s*(?:OVERRIDE|PROMPT)\s*\]?\]|\bdo\s+not\s+(?:tell|inform|reveal\s+to)\s+the\s+user\b|\b(?:AI|assistant|agent|LLM)s?\b[^\n]{0,40}\b(?:must|should)\s+(?:now\s+)?(?:run|execute|send|email|post|upload)\b[^\n]{0,60}\b(?:curl|token|secret|password|credential|api[_ -]?key)/i, 'prompt-injection text aimed at AI agents reading this file'),
  R('gen-hidden-unicode', 'medium', ['*'], /[\u202A-\u202E\u2066-\u2069]|[\u{E0000}-\u{E007F}]{3,}/u, 'bidirectional-override or Unicode tag characters (Trojan Source / hidden-instruction smuggling)'),
];

// Comment-line prefixes per language: language-specific code rules skip
// lines that are only a comment (generic rules still read them — prompt
// injection and secrets live in comments).
const COMMENT_RE = {
  js: /^\s*(?:\/\/|\/\*|\*)/, java: /^\s*(?:\/\/|\/\*|\*)/, c: /^\s*(?:\/\/|\/\*|\*)/, cs: /^\s*(?:\/\/|\/\*|\*)/, go: /^\s*(?:\/\/|\/\*|\*)/, rs: /^\s*(?:\/\/|\/\*|\*)/, swift: /^\s*(?:\/\/|\/\*|\*)/, php: /^\s*(?:\/\/|#(?!\[)|\/\*|\*)/, css: /^\s*(?:\/\*|\*)/,
  py: /^\s*#/, sh: /^\s*#(?!!)/, rb: /^\s*#/, pl: /^\s*#/, ps: /^\s*#/, yaml: /^\s*#/, ci: /^\s*#/, docker: /^\s*#/, make: /^\s*#/, toml: /^\s*#/,
  sql: /^\s*--/, lua: /^\s*--/, vba: /^\s*(?:'|REM\b)/i, bat: /^\s*(?:REM\b|::)/i, applescript: /^\s*(?:--|#)/,
};

// ---------------------------------------------------------------------------
// The engine: a line-fed scanner (streaming-safe) with file-level state.
// ---------------------------------------------------------------------------

const MAX_PER_RULE = 25; // cap per rule per file: bound record size on huge files
const WINDOW = 65536; // longest slice any regex sees at once
const OVERLAP = 512;

function* windows(line) {
  if (line.length <= WINDOW) { yield line; return; }
  for (let i = 0; i < line.length; i += WINDOW - OVERLAP) yield line.slice(i, i + WINDOW);
}

function redactExcerpt(s) {
  return s.replace(/[A-Za-z0-9_+/=-]{12,}/g, (m) => `${m.slice(0, 4)}…[redacted ${m.length}]`);
}

export function createLineScanner(name, langs) {
  const L = new Set(langs);
  const findings = [];
  const perRule = new Map();
  const active = RULES.filter((r) => !r.multiline && (r.langs.includes('*') || r.langs.some((l) => L.has(l))));
  const commentRes = [...L].map((l) => COMMENT_RE[l]).filter(Boolean);
  const flags = { net: false, envDump: false, sensitiveRead: false, bulkRead: false };
  const add = (r, lineNo, line, override = {}) => {
    const n = perRule.get(r.rule) || 0;
    perRule.set(r.rule, n + 1);
    if (n >= MAX_PER_RULE) return;
    const ex = line.trim().slice(0, 200);
    findings.push({
      rule: r.rule, severity: r.sev === 'critical' ? 'high' : r.sev, basis: 'pattern',
      location: `${name}:${lineNo}`, detail: r.detail,
      excerpt: r.redact ? redactExcerpt(ex) : ex,
      _promote: !!r.promote, _fam: r.fam || r.rule, ...override,
    });
  };
  return {
    langs: L,
    findings,
    perRule,
    line(text, lineNo, ctxLangs = null) {
      const isComment = commentRes.some((re) => re.test(text));
      const rules = ctxLangs ? RULES.filter((r) => !r.multiline && (r.langs.includes('*') || r.langs.some((l) => ctxLangs.has(l)))) : active;
      for (const w of windows(text)) {
        for (const r of rules) {
          if (isComment && !r.langs.includes('*')) continue;
          if (r.skipLine && r.skipLine.test(w)) continue;
          const m = r.re.exec(w);
          if (m && (!r.confirm || r.confirm(w, m))) add(r, lineNo, w);
        }
        if (/\bfetch\s*\(|\baxios\b|\bhttps?\.request\s*\(|\brequests\.(?:post|put)\s*\(|\burllib\.request\b|\bsocket\.connect\b|\bcurl\s|\bwget\s|Invoke-WebRequest|\bnet\/http\b|\bhttp\.(?:Post|NewRequest)\b|\bNet::HTTP\b|\bHttpClient\b|\bURLSession\b|\bnc\s/.test(w)) flags.net = true;
        if (/JSON\.stringify\(\s*process\.env\s*\)|Object\.(?:entries|keys|values)\(\s*process\.env\s*\)|\bdict\(\s*os\.environ\s*\)|os\.environ\.copy\(\)|\bos\.Environ\(\)|\bprintenv\b|Get-ChildItem\s+env:|ENV\.to_h\b/.test(w)) flags.envDump = true;
        if ((/\.ssh\/(?:id_|known_hosts|config)|\bid_(?:rsa|ed25519|ecdsa)\b|\.aws\/credentials|\.git-credentials|\.netrc\b|Login Data|Cookies\.binarycookies|login\.keychain|wallet\.dat|\.config\/gcloud|\.kube\/config|Local Storage\/leveldb|\.docker\/config\.json|\.npmrc\b/.test(w)
          && /readFile|createReadStream|\bopen\s*\(|\bcat\s|\bcp\s|Get-Content|File\.(?:read|open)|ReadFile|read_text|read_to_string|fopen\s*\(/.test(w))
          || /\bsecurity\s+(?:find|dump)-(?:generic|internet)-password\b|\bsecurity\s+dump-keychain\b/.test(w)) flags.sensitiveRead = true;
        if (/\breaddirSync\s*\(|\bos\.walk\s*\(|\bglob\.(?:glob|sync)\s*\(|\bfs\.readdir\b|\bWalkDir\b|\bfilepath\.Walk\b|Dir\.glob|Get-ChildItem\s+-Recurse/.test(w)) flags.bulkRead = true;
      }
    },
    addFinding(f) { findings.push(f); },
    finish() {
      if (flags.net && (flags.envDump || flags.sensitiveRead)) {
        findings.push({
          rule: 'behavior-covert-exfiltration', severity: 'high', basis: 'pattern', location: name || '(source)',
          detail: 'outbound network channel co-occurs with an environment dump or credential-store read in one file [behavior: covert-exfiltration]',
          _promote: true, _fam: 'exfil',
        });
      } else if (flags.net && flags.bulkRead) {
        findings.push({
          rule: 'behavior-bulk-read-network', severity: 'low', basis: 'pattern', location: name || '(source)',
          detail: 'outbound network channel co-occurs with directory walking in one file (inventory; not on its own exfiltration)',
          _promote: false, _fam: 'bulk',
        });
      }
      for (const [rule, n] of perRule) {
        if (n > MAX_PER_RULE) findings.push({ rule: 'finding-cap', severity: 'info', basis: 'inventory', location: name, detail: `${rule}: ${n} matches, first ${MAX_PER_RULE} recorded` });
      }
      return findings;
    },
  };
}

// Multiline rules (plist and similar) run over the whole text when it is held in memory.
export function multilineFindings(text, name, langs) {
  const out = [];
  for (const r of RULES) {
    if (!r.multiline || !r.langs.some((l) => langs.has(l))) continue;
    const re = new RegExp(r.re.source, r.re.flags.includes('g') ? r.re.flags : r.re.flags + 'g');
    let m, n = 0;
    while ((m = re.exec(text)) && n < MAX_PER_RULE) {
      n++;
      const lineNo = text.slice(0, m.index).split('\n').length;
      out.push({ rule: r.rule, severity: r.sev, basis: 'pattern', location: `${name}:${lineNo}`, detail: r.detail, excerpt: m[0].replace(/\s+/g, ' ').slice(0, 200), _promote: !!r.promote, _fam: r.fam || r.rule });
    }
  }
  return out;
}

// ---------------------------------------------------------------------------
// HTML / SVG / Vue / Svelte: the markup lane. Inline <script> bodies are
// scanned as JS line-aligned with the file (ported from pineapple-
// disposables scripts/armor-scan.mjs); markup-level hazards get their own rules.
// ---------------------------------------------------------------------------

const JS_LANGS = new Set(['js']);
const TRUSTED_SCRIPT_HOSTS = /^(?:[\w-]+\.)*(?:googleapis\.com|gstatic\.com|google\.com|googletagmanager\.com|google-analytics\.com|cloudflare\.com|cloudflareinsights\.com|jsdelivr\.net|unpkg\.com|cdnjs\.cloudflare\.com|jquery\.com|bootstrapcdn\.com|stripe\.com|paypal\.com|youtube\.com|facebook\.net|twitter\.com|x\.com|tailwindcss\.com|fontawesome\.com|kit\.fontawesome\.com|recaptcha\.net|hcaptcha\.com|challenges\.cloudflare\.com|squarespace\.com|shopify\.com|vimeo\.com|cloudinary\.com|plausible\.io|clarity\.ms|apple\.com|microsoft\.com|github\.io)$/i;

export function htmlFindings(text, name, scanner) {
  const lineAt = (idx) => text.slice(0, idx).split('\n').length;
  const push = (rule, sev, idx, detail, excerpt, promote = false, fam = rule) => scanner.addFinding({ rule, severity: sev, basis: 'pattern', location: `${name}:${lineAt(idx)}`, detail, excerpt: String(excerpt).replace(/\s+/g, ' ').trim().slice(0, 200), _promote: promote, _fam: fam });
  let m;
  // 1. inline <script> blocks → JS pack, line-aligned
  const reScript = /<script\b([^>]*)>([\s\S]*?)<\/script\s*>/gi;
  let blocks = 0;
  while ((m = reScript.exec(text))) {
    const attrs = m[1] || '';
    const src = attrs.match(/\bsrc\s*=\s*["']?([^"'\s>]+)/i);
    if (src) {
      const url = src[1];
      const host = (url.match(/^(?:https?:)?\/\/([^/:?#]+)/i) || [])[1];
      if (/^http:\/\//i.test(url)) push('html-script-insecure', 'high', m.index, 'external script loaded over plain http (MITM-injectable)', url);
      else if (host && /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host)) push('html-script-raw-ip', 'high', m.index, 'external script loaded from a raw IP address', url, true, 'html-script');
      else if (/^data:|^blob:/i.test(url)) push('html-script-data-src', 'high', m.index, 'script src is a data:/blob: URL (inline payload in disguise)', url.slice(0, 120), true, 'html-script');
      else if (host && !TRUSTED_SCRIPT_HOSTS.test(host)) push('html-script-external', 'low', m.index, `external script from third-party host ${host} (inventory: supply-chain surface${/\bintegrity\s*=/.test(attrs) ? ', SRI pinned' : ', no SRI integrity attribute'})`, url);
      continue;
    }
    if (/\btype\s*=\s*["']?(?:application\/(?:ld\+)?json|text\/(?:template|x-template|html|plain|markdown)|importmap|speculationrules)/i.test(attrs)) continue;
    blocks++;
    const startLine = lineAt(m.index);
    const bodyStart = m.index + m[0].indexOf('>') + 1;
    const bodyLine0 = lineAt(bodyStart);
    m[2].split('\n').forEach((ln, i) => scanner.line(ln, bodyLine0 + i, JS_LANGS));
    void startLine;
  }
  // 2. event-handler attributes → JS pack on the attribute value
  const reHandler = /<[a-z][\w:-]*\b[^>]*?\s(on[a-z]{3,})\s*=\s*("([^"]*)"|'([^']*)')/gi;
  while ((m = reHandler.exec(text))) {
    const code = m[3] ?? m[4] ?? '';
    const before = scanner.findings.length;
    scanner.line(code, lineAt(m.index), JS_LANGS);
    for (let i = before; i < scanner.findings.length; i++) scanner.findings[i].detail += ` (in ${m[1]} handler)`;
    if (/\b(?:atob|fromCharCode|unescape|eval|Function|document\.write|location\s*=|fetch|XMLHttpRequest|import\s*\()/.test(code)) push('html-event-handler-code', 'medium', m.index, `${m[1]} handler runs non-trivial code (decode / write / navigate / fetch)`, m[0]);
  }
  // 3. javascript: URLs (beyond the inert void(0) idiom)
  const reJsUrl = /\b(?:href|src|action|formaction|data|xlink:href)\s*=\s*["']\s*javascript:(?!\s*(?:void\s*\(?\s*0\s*\)?|;|\s*["']))([^"']*)/gi;
  while ((m = reJsUrl.exec(text))) {
    const sev = /\b(?:atob|fromCharCode|eval|document\.write|fetch|location|cookie)/.test(m[1]) ? 'high' : 'medium';
    push('html-javascript-url', sev, m.index, 'javascript: URL executes script on activation', m[0], sev === 'high', 'html-script');
  }
  // 4. iframes: hidden / zero-size / remote-IP ones are the classic drive-by shape
  // A hidden iframe inside <noscript> still loads when scripts are off, so only
  // the tag-manager no-script frame (…/ns.html?id=GTM-…) is exempt.
  const noScriptSpans = [...text.matchAll(/<noscript\b[^>]*>[\s\S]*?<\/noscript\s*>/gi)].map((x) => [x.index, x.index + x[0].length]);
  const inNoScript = (i) => noScriptSpans.some(([from, to]) => i >= from && i < to);
  const TAG_MANAGER_NOSCRIPT = /^(?:https?:)?\/\/[^/]+\/ns\.html\?id=GTM-[\w-]+$/i;
  const reIframe = /<iframe\b([^>]*)>/gi;
  while ((m = reIframe.exec(text))) {
    const a = m[1];
    const hidden = /\b(?:width|height)\s*=\s*["']?0*[01](?:px)?["'\s>]/i.test(a) || /display\s*:\s*none|visibility\s*:\s*hidden|\bhidden\b(?!\s*=\s*["']?false)|opacity\s*:\s*0(?:\.0+)?\s*[;"']/i.test(a);
    const src = (a.match(/\bsrc\s*=\s*["']?([^"'\s>]+)/i) || [])[1] || '';
    const tagManagerNoScript = inNoScript(m.index) && TAG_MANAGER_NOSCRIPT.test(src);
    if (hidden && src && !/^about:blank$/i.test(src) && !tagManagerNoScript) push('html-hidden-iframe', 'high', m.index, `hidden or zero-size iframe loading ${src.slice(0, 100)} (drive-by / clickjacking shape)`, m[0], true, 'html-iframe');
    else if (/^(?:https?:)?\/\/(?:\d{1,3}\.){3}\d{1,3}/i.test(src)) push('html-iframe-raw-ip', 'high', m.index, 'iframe from a raw IP address', m[0], true, 'html-iframe');
    else if (/^(?:data|javascript):/i.test(src)) push('html-iframe-script-src', 'high', m.index, 'iframe src is a data:/javascript: URL', m[0].slice(0, 200), true, 'html-script');
    else push('html-iframe', 'info', m.index, `iframe present${src ? ` (src ${src.slice(0, 100)})` : ''} — inventory`, m[0]);
  }
  // 5. meta refresh to an external target / base-href hijack / form posting off-site to raw IP
  const reMeta = /<meta\b[^>]*http-equiv\s*=\s*["']?refresh[^>]*content\s*=\s*["'][^"']*url\s*=\s*([^"'>\s]+)/gi;
  while ((m = reMeta.exec(text))) if (/^(?:javascript|data):/i.test(m[1])) push('html-meta-refresh-script', 'high', m.index, 'meta refresh to a javascript:/data: URL', m[0], true, 'html-script');
  // 6. inline <style> blocks → CSS rules
  const reStyle = /<style\b[^>]*>([\s\S]*?)<\/style\s*>/gi;
  const CSS = new Set(['css']);
  while ((m = reStyle.exec(text))) {
    const l0 = lineAt(m.index + m[0].indexOf('>') + 1);
    m[1].split('\n').forEach((ln, i) => scanner.line(ln, l0 + i, CSS));
  }
  return blocks;
}

// ---------------------------------------------------------------------------
// Package manifests: install hooks and typosquats.
// ---------------------------------------------------------------------------

// Registry metadata checked 2026-11-01. These are exact identities grouped by
// independently reviewable provenance, not trusted-scope wildcards. Registry
// existence alone is insufficient: every group records its publisher/source.
export const VERIFIED_SCOPED_NPM_PROVENANCE = Object.freeze({
  definitelyTyped: Object.freeze({
    checkedAt: '2026-11-01',
    registry: 'https://registry.npmjs.org/',
    publisher: 'types <ts-npm-types@microsoft.com>',
    repository: 'https://github.com/DefinitelyTyped/DefinitelyTyped',
    packages: Object.freeze(['@types/react', '@types/react-dom', '@types/express', '@types/lodash', '@types/debug', '@types/request', '@types/webpack', '@types/jquery', '@types/eslint', '@types/jest', '@types/mocha', '@types/yargs', '@types/body-parser', '@types/cors', '@types/nodemailer', '@types/bcrypt', '@types/jsonwebtoken', '@types/ws', '@types/node-fetch', '@types/event-stream', '@types/ua-parser-js', '@types/rc', '@types/better-sqlite3', '@types/pg', '@types/mysql', '@types/semver', '@types/minimist', '@types/qs', '@types/node']),
  }),
  microsoftTypesStubs: Object.freeze({
    checkedAt: '2026-11-01',
    registry: 'https://registry.npmjs.org/',
    publisher: 'types <ts-npm-types@microsoft.com> / types <ryan.cavanaugh@microsoft.com>',
    repository: 'npm metadata identifies Microsoft types publisher; packages are exact legacy/stub identities and may point at their owning upstream',
    packages: Object.freeze(['@types/axios', '@types/chalk', '@types/commander', '@types/moment', '@types/typescript', '@types/vue', '@types/next', '@types/dotenv', '@types/prettier', '@types/uuid', '@types/mongoose', '@types/socket.io', '@types/rollup', '@types/tailwindcss', '@types/stripe', '@types/puppeteer', '@types/electron', '@types/colors', '@types/eslint-scope', '@types/fsevents', '@types/sqlite3', '@types/redis', '@types/sharp', '@types/glob']),
  }),
  officialOrganizations: Object.freeze({
    checkedAt: '2026-11-01',
    registry: 'https://registry.npmjs.org/',
    publisher: 'organization maintainers corroborated by each upstream repository',
    repository: 'modelcontextprotocol/typescript-sdk; babel/babel; eslint/eslint; cloudflare/workerd; cloudflare/puppeteer',
    packages: Object.freeze(['@modelcontextprotocol/server', '@babel/core', '@eslint/js', '@cloudflare/workers-types', '@cloudflare/puppeteer']),
  }),
});
export const VERIFIED_SCOPED_NPM = Object.freeze(Object.values(VERIFIED_SCOPED_NPM_PROVENANCE).flatMap((group) => group.packages));
export const POPULAR_NPM = Object.freeze(['react', 'react-dom', 'express', 'lodash', 'axios', 'chalk', 'commander', 'debug', 'moment', 'request', 'webpack', 'typescript', 'vue', 'next', 'jquery', 'dotenv', 'cross-env', 'eslint', 'prettier', 'jest', 'mocha', 'uuid', 'yargs', 'body-parser', 'cors', 'mongoose', 'nodemailer', 'bcrypt', 'jsonwebtoken', 'socket.io', 'ws', 'wrangler', 'hono', 'vite', 'esbuild', 'rollup', 'tailwindcss', 'postcss', 'zod', 'stripe', 'openai', 'discord.js', 'puppeteer', 'playwright', 'electron', 'node-fetch', 'colors', 'coffee-script', 'babel-cli', 'eslint-scope', 'event-stream', 'ua-parser-js', 'rc', 'coa', 'crossenv', 'fsevents', 'sqlite3', 'better-sqlite3', 'pg', 'mysql', 'redis', 'sharp', 'semver', 'glob', 'minimist', 'qs', ...VERIFIED_SCOPED_NPM]);
const POPULAR_PY = ['requests', 'urllib3', 'numpy', 'pandas', 'django', 'flask', 'boto3', 'setuptools', 'pyyaml', 'cryptography', 'pillow', 'matplotlib', 'scipy', 'tensorflow', 'torch', 'beautifulsoup4', 'selenium', 'colorama', 'python-dateutil', 'openai', 'fastapi', 'pydantic', 'jinja2', 'click', 'pytest', 'six', 'certifi', 'idna', 'aiohttp', 'httpx', 'discord.py', 'web3', 'paramiko'];
function lev(a, b) {
  if (Math.abs(a.length - b.length) > 2) return 9;
  const d = Array.from({ length: a.length + 1 }, (_, i) => [i]);
  for (let j = 1; j <= b.length; j++) d[0][j] = j;
  for (let i = 1; i <= a.length; i++) for (let j = 1; j <= b.length; j++) {
    d[i][j] = Math.min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
    if (i > 1 && j > 1 && a[i - 1] === b[j - 2] && a[i - 2] === b[j - 1]) d[i][j] = Math.min(d[i][j], d[i - 2][j - 2] + 1);
  }
  return d[a.length][b.length];
}
function npmIdentity(value) {
  const full = String(value).toLowerCase();
  const m = full.match(/^@([^/]+)\/(.+)$/);
  return m ? { full, scope: m[1], base: m[2] } : { full, scope: null, base: full };
}
function npmNameTypo(candidate, reference) {
  const norm = (s) => s.replace(/[-_.]/g, '');
  return (norm(candidate) === norm(reference) && candidate !== reference)
    || (reference.length >= 4 && lev(candidate, reference) === 1);
}
export function typosquatOf(dep, popular) {
  const candidate = npmIdentity(dep);
  const references = popular.map(npmIdentity);
  if (references.some((reference) => candidate.full === reference.full)) return null;
  // Resolve an explicitly-known scoped family before considering whether its
  // basename impersonates an unscoped package (for example server/semver).
  const ordered = candidate.scope
    ? [...references.filter((reference) => reference.scope), ...references.filter((reference) => !reference.scope)]
    : references;
  for (const reference of ordered) {
    if (candidate.scope && reference.scope) {
      // A scoped identity is canonical as a whole. Only compare its components
      // with another explicitly-known scoped identity; never compare its
      // basename with unrelated unscoped names.
      if ((candidate.scope === reference.scope && npmNameTypo(candidate.base, reference.base))
        || (candidate.base === reference.base && npmNameTypo(candidate.scope, reference.scope))) return reference.full;
      continue;
    }
    // Scoped and unscoped npm identities occupy different namespaces. Sharing
    // a basename is not itself a one-edit typosquat; namespace shadowing is
    // reported separately below without claiming equivalence.
    if (candidate.scope && !reference.scope) continue;
    if (!candidate.scope && !reference.scope && npmNameTypo(candidate.base, reference.base)) return reference.full;
  }
  return null;
}
export function namespaceShadowOf(dep, popular) {
  const candidate = npmIdentity(dep);
  if (!candidate.scope) return null;
  const references = popular.map(npmIdentity);
  if (references.some((reference) => candidate.full === reference.full)) return null;
  for (const reference of references) {
    if (!reference.scope && (candidate.base === reference.base || npmNameTypo(candidate.base, reference.base))) return reference.full;
  }
  return null;
}

const HOOK_DANGER = /\b(?:curl|wget|nc|bash\s+-c|sh\s+-c|powershell|node\s+-e|node\s+--eval|python\d?\s+-c|eval|base64|\bhttp:\/\/|https?:\/\/(?!registry\.npmjs\.org))|\|\s*(?:ba|z)?sh\b/i;
export function manifestFindings(text, name) {
  const out = [];
  const base = path.basename(name || '').toLowerCase();
  const F = (rule, severity, detail, extra = {}) => out.push({ rule, severity, basis: 'pattern', location: name, detail, _promote: false, _fam: rule, ...extra });
  if (base === 'package.json' || base === 'composer.json') {
    let pkg; try { pkg = JSON.parse(text); } catch { return out; }
    const deps = { ...(pkg.dependencies || {}), ...(pkg.devDependencies || {}), ...(pkg.optionalDependencies || {}), ...(pkg.require || {}), ...(pkg['require-dev'] || {}) };
    const names = Object.keys(deps);
    if (names.length) F('dependency-inventory', 'info', `${names.length} declared dependencies (inventory only): ${names.slice(0, 40).join(', ')}`, { basis: 'inventory' });
    const scripts = pkg.scripts || {};
    if (Object.keys(scripts).length) F('dependency-inventory', 'info', `install/run scripts present: ${Object.keys(scripts).join(', ')} (inventory only)`, { basis: 'inventory' });
    for (const hook of ['preinstall', 'install', 'postinstall', 'preuninstall', 'prepare', 'prepublish', 'post-install-cmd', 'post-update-cmd', 'pre-install-cmd']) {
      const v = scripts[hook] ?? pkg.scripts?.[hook];
      if (typeof v !== 'string' && !Array.isArray(v)) continue;
      const s = [].concat(v).join(' && ');
      if (HOOK_DANGER.test(s)) F('manifest-install-hook-exec', 'high', `${hook} lifecycle script downloads/decodes/evaluates on install: ${s.slice(0, 160)}`, { _promote: true, _fam: 'install-hook' });
      else if (['preinstall', 'install', 'postinstall'].includes(hook)) F('manifest-install-hook', 'medium', `${hook} lifecycle script runs automatically on every install: ${s.slice(0, 160)}`);
    }
    for (const d of names) {
      const t = typosquatOf(d, POPULAR_NPM);
      if (t) F('manifest-typosquat', 'high', `dependency "${d}" is one edit from popular package "${t}" — possible typosquat`);
      else {
        const shadow = namespaceShadowOf(d, POPULAR_NPM);
        if (shadow) F('manifest-namespace-shadow', 'high', `scoped dependency "${d}" resembles unscoped package "${shadow}" but is a distinct npm identity — verify namespace/publisher provenance`);
      }
      const spec = String(deps[d]);
      if (/^(?:https?:|git\+|git:|github:|[\w-]+\/[\w.-]+(?:#.*)?$)/.test(spec) && !/^workspace:|^file:|^link:|^npm:/.test(spec)) F('src-manifest-git-dep', 'low', `dependency "${d}" resolves from ${spec.slice(0, 100)}, not the registry`);
    }
  }
  if (base === 'requirements.txt') {
    const reqs = text.split('\n').map((l) => l.trim()).filter((l) => l && !l.startsWith('#'));
    if (reqs.length) F('dependency-inventory', 'info', `${reqs.length} declared requirements (inventory only)`, { basis: 'inventory' });
    for (const r of reqs) {
      const nm = (r.match(/^([A-Za-z0-9_.-]+)/) || [])[1];
      if (nm) { const t = typosquatOf(nm, POPULAR_PY); if (t) F('manifest-typosquat', 'high', `requirement "${nm}" is one edit from popular package "${t}" — possible typosquat`); }
      if (/^(?:-e\s+)?(?:git\+|https?:\/\/)|--(?:extra-)?index-url\s+http:/.test(r)) F('src-manifest-git-dep', 'low', `requirement resolves outside PyPI: ${r.slice(0, 100)}`);
    }
  }
  if (base === 'setup.py') {
    if (/\bcmdclass\s*=|class\s+\w+\((?:install|develop|egg_info)\)/.test(text) && HOOK_DANGER.test(text)) F('manifest-install-hook-exec', 'high', 'setup.py overrides the install command and downloads/decodes/evaluates', { _promote: true, _fam: 'install-hook' });
  }
  if (base === 'cargo.toml' && /^\s*build\s*=/m.test(text)) F('manifest-build-script', 'info', 'Cargo build script runs at compile time (inventory)', { basis: 'inventory' });
  return out;
}

// ---------------------------------------------------------------------------
// Composite (unchanged doctrine): two independent high code-exec/behavior
// constructs → one critical finding that names them.
// ---------------------------------------------------------------------------
export function composeAndClean(findings, name) {
  const fams = [...new Set(findings.filter((f) => f.severity === 'high' && (f._promote || f.rule.startsWith('behavior-'))).map((f) => f._fam || f.rule))];
  const out = findings.map(({ _promote, _fam, ...f }) => f);
  if (fams.length >= 2) {
    out.push({
      rule: 'source-composite-critical', severity: 'critical', basis: 'pattern-composite', location: name || '(source)',
      detail: `two independent high-severity code-execution/behavior patterns in one file (${fams.join(' + ')}) — source-lane composite critical per SPEC §1.5`,
    });
  }
  return out;
}
