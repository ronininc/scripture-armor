#!/bin/sh
# artex image: ProjectDiscovery tools + dalfox + bbot, same isolation and loopback-only fixture as probe-in-container.sh.
export HOME=/tmp/home TMPDIR=/tmp; mkdir -p $HOME /tmp/fx; cd /tmp
ev() { tr '\n\033' '  ' | sed 's/\[[0-9;]*m//g' | cut -c1-160; }
res() { echo "RESULT|$1|$2|$3|$4"; }
printf '<html><head><title>LB fixture</title></head><body><a href="/a?q=1">a</a></body></html>' > /tmp/fx/index.html; printf 'ok' > /tmp/fx/a
(cd /tmp/fx && python3 -m http.server 8000 --bind 127.0.0.1 >/tmp/http.log 2>&1 &); sleep 2; U=http://127.0.0.1:8000
for t in nmap nuclei sqlmap ffuf subfinder httpx katana dalfox bbot; do v=$(timeout 30 $t -version 2>&1 | head -2 | ev); [ -z "$v" ] && v=$(timeout 30 $t --version 2>&1 | head -1 | ev); echo "VERSION|$t|$(command -v $t)|$v"; done
o=$(timeout 60 httpx -u $U -title -silent -nc -duc 2>&1); res httpx-projectdiscovery ran $? "$(echo "$o" | ev)"
o=$(timeout 90 katana -u $U -silent -nc -d 2 -duc 2>&1); res katana ran $? "$(echo "$o" | ev)"
o=$(timeout 120 dalfox url "$U/a?q=1" --silence --no-color --skip-bav 2>&1); res dalfox ran $? "$(echo "$o" | tail -2 | ev)"
o=$(timeout 30 subfinder -h 2>&1 | head -2); res subfinder help-only $? "$(echo "$o" | ev) (passive DNS sources need internet)"
o=$(timeout 60 bbot --help 2>&1 | head -2); res bbot help-only $? "$(echo "$o" | ev) (recon framework; internet sources)"
echo "DONE|$(uname -m)|$(id -u)"
