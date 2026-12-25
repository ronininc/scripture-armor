// What a file is: by its name, and by its first lines where the name says nothing.
import { langOf } from '../code-flaws/code-flaws.mjs';

const table = (o) => Object.fromEntries(Object.entries(o).flatMap(([kind, names]) => names.split(' ').map((n) => [n, kind])));
const EXT = table({
  html: 'html htm vue svelte ejs xhtml cshtml jsp', ps: 'ps1 psm1 psd1', sol: 'sol', py: 'vy', sql: 'sql ddl psql pls', reg: 'reg inf', bat: 'bat cmd', vbs: 'vbs vba bas', json: 'jsonc json5', graphql: 'graphql gql graphqls', c: 'ino pde dts dtsi', java: 'gradle kts', tf: 'bicep tfvars', dart: 'dart', proto: 'proto', lua: 'lua', pl: 'pl pm', r: 'r', nix: 'nix', make: 'mk', st: 'st scl',
  xml: 'xml config plist csproj vbproj props targets nuspec xaml launch urdf mobileconfig entitlements admx resx wsdl xsd storyboard manifest', abap: 'abap', cobol: 'cbl cob cpy', jcl: 'jcl', rexx: 'rexx rex', netconf: 'ios nxos cisco', conf: 'service socket timer network cnf rules repo desktop ovpn rdp options', doc: 'md markdown rst adoc txt', data: 'csv tsv log lock map svg',
});
// Seldom, or not told by the ending alone. A check for plain text still reads these too.
const LATE = table({
  js: 'es6 astro', py: 'pyi pyx pxd ipynb', rb: 'rake gemspec podspec ru jbuilder', php: 'phtml php5 php7', cs: 'razor', java: 'groovy scala', c: 'mm hh hxx ipp inl', pl: 'cgi psgi', make: 'mak cmake', html: 'jspf jspx hbs handlebars mustache twig shtml asp hta aspx ascx master asax ashx asmx', sh: 'command ksh bats csh fish', vbs: 'cls frm vb', sql: 'pks pkb prc tsql pgsql',
  xml: 'adml vcxproj vcproj fsproj sqlproj wixproj filters wxs wxi wxl pubxml ruleset dtsx rdl xsl xslt rss kml jrxml xib nib mobileprovision gpx sitemap browser xcscheme xcprivacy policy wsf', json: 'tfstate babelrc eslintrc prettierrc swcrc code-workspace webmanifest', yaml: 'sls yamllint clang-format condarc', tf: 'tofu nomad tfbackend hcl',
  conf: 'nft vcl editorconfig pgpass xcconfig pbxproj local mount automount path target slice link netdev nspawn container pod kube volume build',
});
const SECTIONS = /^\s*\[[^\]\n]+\]/m, NEEDS_SECTION = new Set('local mount automount path target slice link netdev nspawn container pod kube volume build'.split(' '));
const NAMES = [
  [/(?:^|\/)named\.conf[^/]*$|(?:^|\/)(?:bind|named)\/[^/]*\.(?:conf|options|zones)[^/]*$|(?:^|\/)(?:bind|named)\/named[^/]*\.local$/, 'bind'], [/(?:^|\/)jenkinsfile[^/]*$/, 'java'],
  [/(?:^|\/)(?:vagrantfile|podfile|fastfile|rakefile|appfile|brewfile|guardfile|dangerfile|capfile)$/, 'rb'], [/(?:^|\/)scons(?:cript|truct)$/, 'py'], [/(?:^|\/)(?:gnu)?makefile(?:\.(?:am|in|inc|common|local))?$|(?:^|\/)cmakelists\.txt$/, 'make'],
  [/(?:^|\/)(?:docker|container)file[_-][\w.-]+$/, 'docker'],
  [/(?:^|\/)(?:mongod|mongos)\.conf$|(?:^|\/)kubernetes\/[\w-]+\.conf$|\.ebextensions\/[^/]+\.config$|(?:^|\/)\.kube\/config$|(?:^|\/)kubeconfig$|(?:^|\/)user-data$/, 'yaml'],
  [/(?:^|\/)(?:exports|sudoers|crontab|fstab|hosts\.equiv|\.rhosts|\.htaccess|\.npmrc|\.yarnrc|\.pypirc|\.netrc|\.gitconfig|caddyfile|torrc|config\.txt|kconfig|defconfig|sdkconfig|sdkconfig\.(?!h$|c$|cmake$)[^/]*|\.config|authorized_keys|known_hosts|robots\.txt|lighttpd\.conf|(?:main|master)\.cf|sources\.list|rules\.v[46]|login\.defs|hosts\.(?:allow|deny)|ipsec\.secrets|tnsnames\.ora|sqlnet\.ora|listener\.ora|inventory|php\.ini[^/]*)$|(?:^|\/)\.ssh\/config$|_defconfig$|(?:^|\/)\.git\/config$|(?:^|\/)\.aws\/(?:config|credentials)$|(?:^|\/)(?:sudoers|cron|sysctl|pam|modprobe|sshd_config|ssh_config|xinetd)\.d\/[^/]+$|(?:^|\/)(?:sites|mods|conf)-(?:available|enabled)\/[^/]+$|(?:^|\/)etc\/(?:default|sysconfig)\/[^/]+$|(?:^|\/)ansible\/hosts$/, 'conf'],
  [/(?:^|\/)\.(?:bashrc|bash_profile|bash_aliases|bash_login|zshrc|zshenv|zlogin|zprofile|profile|envrc)$|(?:^|\/)(?:rc\.local|entrypoint)$|(?:^|\/)etc\/(?:profile|bash\.bashrc|zshrc)$/, 'sh'],
  [/(?:^|\/)config$/, 'conf'], [/(?:^|\/)(?:requirements|constraints)[^/]*\.txt$|(?:^|\/)requirements\/[^/]+\.txt$/, 'pyreq'],
];
// Endings that say how a file is used. What stands before them says what it is.
const OUTER = /\.(?:j2|jinja2?|template|tmpl|tftpl|tpl|example|sample|dist|in|orig|bak|backup|old|erb|default|disabled|noload|save)$/;
// Switches and routers save their settings under any name.
const SWITCH = [/^hostname \S+/im, /^interface (?:\w*ethernet|vlan|loopback|port-channel|tunnel|gi|fa|te)\s*\d/im, /^router (?:bgp|ospf|eigrp|rip)\b/im, /^line (?:vty|con|console|aux) \d/im, /^(?:enable (?:secret|password)|snmp-server|spanning-tree|vtp|ip http server|aaa new-model)\b/im];
// "#!" names the program that reads a script.
const RUNS = [[/^(?:ba|da|a|k|z|c|tc|fi)?sh$|^busybox$|^bats$/, 'sh'], [/^python[\d.]*$|^pypy|^uv$/, 'py'], [/^(?:node|nodejs|deno|bun|ts-node|tsx)$/, 'js'], [/^perl/, 'pl'], [/^ruby/, 'rb'], [/^php/, 'php'], [/^lua/, 'lua'], [/^pwsh/, 'ps'], [/^rscript/, 'r'], [/^make$/, 'make']];

// What stands after the last dot; nothing for a name without one.
export const endingOf = (file) => { const base = file.split('/').pop(); return base.includes('.') ? base.split('.').pop() : ''; };
const byName = (file) => {
  const known = NAMES.find(([re]) => re.test(file)); if (known) return known[1];
  const ending = endingOf(file), lang = langOf(file);
  if (lang === 'pyreq' || (lang === 'docker' && !/file\.(?:go|js|ts|py|rb|rs|java|cs|c|h|php|json|md|sh)$/.test(file))) return lang;
  if (EXT[ending] || LATE[ending]) return EXT[ending] ?? LATE[ending];
  const own = langOf('x.' + file.split('/').pop()); // "r" alone is no R program, a Gemfile is Ruby
  return ending ? (lang === 'docker' ? langOf('x.' + ending) : lang) : own !== lang ? lang : 'text';
};
export const simple = (name) => String(name).replace(/\\/g, '/').toLowerCase();
/** The name that says what a file is: without .j2, .example and the like. */
export function innerName(file) {
  let f = file; while (OUTER.test(f) && !NAMES.some(([re]) => re.test(f))) { const shorter = f.replace(OUTER, ''); if (!endingOf(shorter) && byName(shorter) === 'text') break; f = shorter; }
  return f;
}
export function kindOf(name, text = '') {
  const file = simple(name), inner = innerName(file); let kind = byName(inner);
  if (kind === 'text' && file.endsWith('.erb')) kind = 'rb';
  const head = text.slice(0, 4000), first = /^[\ufeff\s]*(\S)/.exec(head)?.[1];
  if (first) { // what stands in it has the last word
    if (kind === 'xml' && first !== '<') return inner.endsWith('.config') ? (first === '{' ? 'json' : 'conf') : LATE[endingOf(inner)] ? 'text' : kind;
    if (kind === 'conf' && NEEDS_SECTION.has(endingOf(inner)) && !SECTIONS.test(head)) return 'text';
    if (kind === 'sql' && inner.endsWith('.prc') && head.startsWith('//')) return 'jcl';
    if (kind === 'text') { if (file.endsWith('.tpl')) return /\{\{-?\s*(?:define|include|template|\.(?:Values|Release|Chart))\b/.test(text.slice(0, 40000)) ? 'yaml' : first === '<' ? 'html' : 'text'; if (/^\ufeff?\s*<\?php\b/.test(head)) return 'php'; if (/^\ufeff?\s*<\?xml\b/.test(head)) return 'xml'; if (inner.endsWith('.m') && /^#import\b|^@(?:interface|implementation)\b/m.test(head)) return 'c'; }
  }
  if (kind === 'text' || (kind === 'conf' && !endingOf(inner))) {
    const run = /^\ufeff?#!\s*(\S+)(?:[ \t]+(?:-\S+[ \t]+)*(\S+))?/.exec(head), base = (s) => (s || '').split('/').pop().toLowerCase();
    if (run) { const program = base(run[1]) === 'env' ? base(run[2]) : base(run[1]), known = RUNS.find(([re]) => re.test(program)); if (known) return known[1]; }
    if (kind === 'text' && /^\ufeff?#cloud-config\b/.test(head)) return 'yaml';
  }
  if (kind === 'conf' && /\.rules$/.test(inner) && /\bpolkit\.addRule\s*\(/.test(text)) return 'js';
  if ((['conf', 'data', 'text'].includes(kind) || inner.endsWith('.txt')) && kind !== 'pyreq' && SWITCH.filter((re) => re.test(text.slice(0, 40000))).length > 1) return 'netconf';
  return kind;
}
/** A page also holds scripts, and the code of the language it is written in. */
export function kindsIn(name, kind) {
  const file = simple(name), old = NAMES.some(([re]) => re.test(file)) || EXT[endingOf(file)] || langOf(file) !== 'text', all = codeIn(file, kind);
  return old || all.includes('text') ? all : [...all, 'text'];
}
function codeIn(file, kind) {
  const page = ['html', 'js'];
  if (kind === 'php') return ['php', ...page];
  if (file.endsWith('.erb') && (kind === 'html' || kind === 'rb')) return ['rb', ...page];
  if (kind === 'cs' && file.endsWith('.razor')) return ['cs', ...page];
  if (kind !== 'html') return [kind];
  return [...page, ...(/\.jsp[fx]?$/.test(file) ? ['java'] : /\.(?:cshtml|aspx|ascx|master|as[amh]x)$/.test(file) ? ['cs'] : /\.(?:asp|hta)$/.test(file) ? ['vbs'] : [])];
}
