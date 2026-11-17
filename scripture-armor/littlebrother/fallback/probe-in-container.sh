#!/bin/sh
# Little Brother — per-tool execution evidence inside the MANAGED ISOLATED LINUX FALLBACK (NOT NATIVE).
# Runs INSIDE a container started with: --network none --read-only --cap-drop ALL --security-opt no-new-privileges
# --user 65534:65534 --tmpfs /tmp. Every target is a fixture on the container's own loopback (127.0.0.1). No external
# host can be reached (no network), nothing is downloaded, no payload is generated. One line per tool:
#   RESULT|<tool>|<ran|help-only|failed|missing>|<exit>|<evidence>
export HOME=/tmp/home TMPDIR=/tmp; mkdir -p $HOME /tmp/fx /tmp/w; cd /tmp/w
T() { timeout "$@"; }
ev() { tr '\n\033' '  ' | sed 's/\[[0-9;]*m//g' | cut -c1-160; }
res() { echo "RESULT|$1|$2|$3|$4"; }
# fixtures: an HTTP server on loopback with a known page and a known path
printf '<html><head><title>LB fixture</title></head><body>hello</body></html>' > /tmp/fx/index.html
mkdir -p /tmp/fx/admin; echo admin > /tmp/fx/admin/index.html
(cd /tmp/fx && python3 -m http.server 8000 --bind 127.0.0.1 >/tmp/http.log 2>&1 &) ; sleep 2
U=http://127.0.0.1:8000
printf 'admin\nmissing\nindex.html\n' > /tmp/w/words.txt

o=$(T 60 nmap -sT -Pn -p 8000 127.0.0.1 2>&1); res nmap ran $? "$(echo "$o" | grep -E '8000/tcp' | ev)"
cat > /tmp/w/t.yaml <<'Y'
id: lb-fixture-title
info: {name: LB fixture title, author: armor, severity: info}
http:
  - method: GET
    path: ["{{BaseURL}}/"]
    matchers: [{type: word, words: ["LB fixture"]}]
Y
o=$(T 90 nuclei -u $U -t /tmp/w/t.yaml -duc -silent -nc 2>&1); res nuclei ran $? "$(echo "$o" | ev)"
o=$(T 60 ffuf -u $U/FUZZ -w /tmp/w/words.txt -mc 200,301 -s 2>&1); res ffuf ran $? "$(echo "$o" | ev)"
o=$(T 60 gobuster dir -u $U -w /tmp/w/words.txt -q --no-color 2>&1); res gobuster ran $? "$(echo "$o" | ev)"
o=$(T 60 whatweb --color=never $U 2>&1); res whatweb ran $? "$(echo "$o" | ev)"
o=$(T 120 nikto -h $U -maxtime 60s -nointeractive -ask no 2>&1); res nikto ran $? "$(echo "$o" | grep -E 'Target|Server|items checked|host\(s\) tested' | ev)"
o=$(T 150 sqlmap -u "$U/?id=1" --batch --level 1 --risk 1 --smart --output-dir /tmp/w/sqlmap --disable-coloring 2>&1); res sqlmap ran $? "$(echo "$o" | grep -E 'testing|not injectable|all tested|might not be injectable' | tail -2 | ev)"
o=$(T 150 wapiti -u $U/ --scope url -m exec --max-scan-time 60 -f txt -o /tmp/w/wapiti.txt --flush-session 2>&1); res wapiti ran $? "$(echo "$o" | tail -2 | ev)"
o=$(T 30 httpx $U 2>&1); res httpx-python ran $? "$(echo "$o" | head -3 | ev)"
printf 'password\nletmein\n' > /tmp/w/pw.txt; echo 'lb:$1$abc$SlPbBc0lCZnQqHO1F2y8U0' > /tmp/w/hash.txt
o=$(T 60 john --wordlist=/tmp/w/pw.txt --format=md5crypt /tmp/w/hash.txt 2>&1; john --show --format=md5crypt /tmp/w/hash.txt 2>&1); res john ran $? "$(echo "$o" | tail -2 | ev)"
o=$(T 60 hashcat --version 2>&1; T 60 hashcat -I 2>&1 | head -3); res hashcat help-only $? "$(echo "$o" | ev) (CPU/OpenCL backend inside the container not assumed)"
o=$(T 60 hydra -l lb -P /tmp/w/pw.txt -s 8000 127.0.0.1 http-get /admin/ 2>&1); res hydra ran $? "$(echo "$o" | grep -E 'valid password|of 1 target|completed' | ev)"
printf 'rule lb { strings: $a = "LB fixture" condition: $a }\n' > /tmp/w/r.yar
o=$(T 30 yara /tmp/w/r.yar /tmp/fx/index.html 2>&1); res yara ran $? "$(echo "$o" | ev)"
o=$(T 60 binwalk /tmp/fx/index.html 2>&1); res binwalk ran $? "$(echo "$o" | grep -E 'HTML|DECIMAL' | ev)"
o=$(T 30 exiftool /tmp/fx/index.html 2>&1); res exiftool ran $? "$(echo "$o" | grep -E 'File Type|Title' | ev)"
printf 'LB-Fixture-Sig:0:*:4c42206669787475726521\n' > /tmp/w/lb.ndb; printf 'LB fixture!' > /tmp/w/sample.bin
o=$(T 60 clamscan --no-summary -d /tmp/w/lb.ndb /tmp/w/sample.bin 2>&1); res clamscan ran $? "$(echo "$o" | ev) (custom fixture signature; no ClamAV database is shipped)"
o=$(T 60 searchsploit --disable-colour apache 2>&1 | head -4); res searchsploit ran $? "$(echo "$o" | ev)"
o=$(T 30 testssl --version 2>&1 | head -3); res testssl help-only $? "$(echo "$o" | ev) (no TLS fixture in this probe)"
o=$(T 30 ssh-audit --help 2>&1 | head -2); res ssh-audit help-only $? "$(echo "$o" | ev) (no SSH fixture in this probe)"
o=$(T 180 msfconsole -q -n -x 'version; exit' 2>&1); res msfconsole ran $? "$(echo "$o" | grep -iE 'framework' | ev)"
o=$(T 120 msfvenom --list formats 2>&1 | head -3); res msfvenom help-only $? "$(echo "$o" | ev) (no payload generated)"
o=$(T 60 netexec --version 2>&1 | head -2); res netexec help-only $? "$(echo "$o" | ev) (needs SMB/WinRM/etc. targets)"
o=$(T 30 evil-winrm --version 2>&1 | head -2); res evil-winrm help-only $? "$(echo "$o" | ev) (needs a WinRM target)"
o=$(T 30 responder --help 2>&1 | head -2); res responder help-only $? "$(echo "$o" | ev) (needs root + a LAN interface; network poisoning)"
o=$(T 30 sh -c 'ls /usr/share/set/setoolkit /usr/bin/setoolkit 2>&1'); res setoolkit help-only $? "$(echo "$o" | ev) (interactive; social engineering)"
o=$(T 30 sh -c 'ls /usr/share/beef-xss/beef 2>&1'); res beef-xss help-only $? "$(echo "$o" | ev) (server; needs a configured service)"
o=$(T 30 sh -c 'ls /usr/bin/burpsuite /usr/share/burpsuite/*.jar 2>&1 | head -2'); res burpsuite help-only $? "$(echo "$o" | ev) (proprietary; GUI)"
for t in ghidraRun analyzeHeadless; do command -v $t >/dev/null 2>&1 && res $t present 0 "$(command -v $t)" || res $t missing 127 "not in this image (Ghidra ships inside Armor)"; done
echo "DONE|$(uname -m)|$(id -u)"
