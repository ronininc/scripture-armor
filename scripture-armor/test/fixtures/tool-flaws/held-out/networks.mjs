// Unseen samples for the networks tools. They were written from the one sentence each tool says about
// itself, before anyone looked at its checks, so the score they give is a fair one.
// bad:  [file name, text, line of the flaw], each a usual way the flaw is really written
// good: [file name, text], the repaired version or a harmless look-alike, which must stay quiet
// Every name, address, key and password in here is made up.
//
// Four samples were corrected after the first score (176 of 196 found, 142 of 144 left alone). Three were wrong
// themselves, in the fourth only the mark moved:
// - ufw with IPV6=no closes IPv6 completely, and Cowrie with forwarding = true only writes requests down. Both were
//   looked up in the programs' own code. They are safe and moved from bad to good.
// - OpenCanary shows its node name to nobody but its owner. The greeting it was shipped with is marked instead.
// - In the Go program that trusts a reverse name, the tool points at the line that asks for the name and the mark
//   stood four lines below, where the answer is used. Both are right, and the mark now stands on the first.
export default {
  'colosseum-j-001': {
    bad: [
      ['etc/ssh/sshd_config', `# This is the sshd server system-wide configuration file.
# See sshd_config(5) for more information.
Include /etc/ssh/sshd_config.d/*.conf

Port 22
HostKey /etc/ssh/ssh_host_ed25519_key
SyslogFacility AUTH
LogLevel INFO

PermitRootLogin no
PubkeyAuthentication yes
PasswordAuthentication no
AllowTcpForwarding yes
GatewayPorts yes
X11Forwarding no
PrintMotd no
Subsystem sftp /usr/lib/openssh/sftp-server
`, 14],
      ['deploy/reporting-tunnel.service', `[Unit]
Description=Tunnel to the reporting database
After=network-online.target
Wants=network-online.target

[Service]
User=tunnel
ExecStart=/usr/bin/ssh -NT -o ServerAliveInterval=60 -o ExitOnForwardFailure=yes -L 0.0.0.0:5432:db.internal:5432 tunnel@bastion.example.com
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, 8],
      ['squid/squid.conf', `# Forward proxy for the office
http_port 3128

acl SSL_ports port 443
acl Safe_ports port 80
acl Safe_ports port 443
acl CONNECT method CONNECT

http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow all

coredump_dir /var/spool/squid
refresh_pattern ^ftp: 1440 20% 10080
refresh_pattern . 0 20% 4320
`, 11],
      ['etc/danted.conf', `logoutput: syslog
user.privileged: root
user.unprivileged: nobody

internal: 0.0.0.0 port = 1080
external: eth0

clientmethod: none
socksmethod: none

client pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    log: error connect disconnect
}

socks pass {
    from: 0.0.0.0/0 to: 0.0.0.0/0
    command: connect udpassociate
    log: error connect disconnect
}
`, 9],
      ['services/cors-proxy/server.js', `// Listen on a specific host via the HOST environment variable
const host = process.env.HOST || '0.0.0.0';
const port = process.env.PORT || 8080;

const corsProxy = require('cors-anywhere');

corsProxy.createServer({
  originWhitelist: [], // Allow all origins
  requireHeader: ['origin', 'x-requested-with'],
  removeHeaders: ['cookie', 'cookie2'],
}).listen(port, host, () => {
  console.log('Running CORS Anywhere on ' + host + ':' + port);
});
`, 8],
      ['cmd/socks/main.go', `package main

import (
	"log"

	"github.com/armon/go-socks5"
)

func main() {
	server, err := socks5.New(&socks5.Config{})
	if err != nil {
		log.Fatal(err)
	}

	log.Println("SOCKS5 proxy listening on :1080")
	if err := server.ListenAndServe("tcp", "0.0.0.0:1080"); err != nil {
		log.Fatal(err)
	}
}
`, 10],
      ['roles/relay/tasks/main.yml', `---
- name: Install openssh server
  ansible.builtin.apt:
    name: openssh-server
    state: present

- name: Let remote forwards listen on all interfaces
  ansible.builtin.lineinfile:
    path: /etc/ssh/sshd_config
    regexp: '^#?GatewayPorts'
    line: 'GatewayPorts yes'
    validate: /usr/sbin/sshd -t -f %s
  notify: restart sshd
`, 11],
    ],
    good: [
      ['etc/ssh/sshd_config', `# Bastion host
Port 22
PermitRootLogin no
PasswordAuthentication no
# "GatewayPorts yes" would open remote forwards to strangers, so it stays off
GatewayPorts no
PermitTunnel no
AllowTcpForwarding local
PermitOpen db.internal:5432
X11Forwarding no
Subsystem sftp internal-sftp
`],
      ['squid/squid.conf', `http_port 3128

auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwords
auth_param basic realm Office proxy
acl authenticated proxy_auth REQUIRED

acl localnet src 192.168.10.0/24
acl SSL_ports port 443
acl Safe_ports port 80 443
acl CONNECT method CONNECT

http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localnet authenticated
http_access deny all
`],
      ['scripts/db-tunnel.sh', `#!/usr/bin/env bash
set -euo pipefail

# Opens the staging database on this laptop only
LOCAL_PORT="\${1:-5432}"

exec ssh -N \\
  -o ExitOnForwardFailure=yes \\
  -L "127.0.0.1:\${LOCAL_PORT}:db.internal:5432" \\
  tunnel@bastion.example.com
`],
      ['cmd/socks/main.go', `package main

import (
	"log"
	"os"

	"github.com/armon/go-socks5"
)

func main() {
	creds := socks5.StaticCredentials{
		os.Getenv("PROXY_USER"): os.Getenv("PROXY_PASSWORD"),
	}
	auth := socks5.UserPassAuthenticator{Credentials: creds}

	server, err := socks5.New(&socks5.Config{
		AuthMethods: []socks5.Authenticator{auth},
	})
	if err != nil {
		log.Fatal(err)
	}
	log.Fatal(server.ListenAndServe("tcp", "0.0.0.0:1080"))
}
`],
      ['apache/sites-available/app.conf', `<VirtualHost *:443>
    ServerName app.example.com

    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/app.pem
    SSLCertificateKeyFile /etc/ssl/private/app.key

    # Reverse proxy only
    ProxyRequests Off
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:3000/
    ProxyPassReverse / http://127.0.0.1:3000/
</VirtualHost>
`],
    ],
  },
  'colosseum-j-002': {
    bad: [
      ['docker-compose.yml', `version: "3.8"

services:
  tunnel:
    image: jpillora/chisel:1.9
    restart: unless-stopped
    command: server --port 8080 --reverse
    ports:
      - "8080:8080"

  web:
    image: nginx:1.27
    depends_on:
      - tunnel
`, 7],
      ['frp/frps.toml', `# Relay server for the branch offices
bindPort = 7000
vhostHTTPPort = 80
vhostHTTPSPort = 443

webServer.addr = "127.0.0.1"
webServer.port = 7500
webServer.user = "ops"
webServer.password = "Example-Passw0rd-1"

log.to = "/var/log/frps.log"
log.level = "info"
log.maxDays = 7
`, 2],
      ['.github/workflows/ci.yml', `name: CI
on: [push, workflow_dispatch]

jobs:
  build:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 20
      - run: npm ci
      - run: npm test
      - name: Setup tmate session
        if: \${{ failure() }}
        uses: mxschmitt/action-tmate@v3
        timeout-minutes: 15
`, 16],
      ['cloudflared/config.yml', `tunnel: office
credentials-file: /etc/cloudflared/office.json

ingress:
  - hostname: intranet.example.com
    service: http://localhost:8080
  - hostname: desk.example.com
    service: rdp://localhost:3389
  - service: http_status:404
`, 8],
      ['package.json', `{
  "name": "shop-api",
  "version": "1.4.0",
  "private": true,
  "scripts": {
    "start": "node server.js",
    "dev": "nodemon server.js",
    "test": "jest",
    "db:share": "ngrok tcp 5432"
  },
  "dependencies": {
    "express": "^4.19.2",
    "pg": "^8.11.5"
  }
}
`, 9],
      ['frp/frpc.toml', `serverAddr = "relay.example.com"
serverPort = 7000
auth.token = "{{ .Envs.FRP_TOKEN }}"

[[proxies]]
name = "intranet"
type = "http"
localPort = 8080
customDomains = ["intranet.example.com"]

[[proxies]]
name = "office-desktop"
type = "tcp"
localIP = "127.0.0.1"
localPort = 3389
remotePort = 6001
`, 15],
      ['deploy/chisel.service', `[Unit]
Description=Chisel tunnel server
After=network.target

[Service]
Type=simple
User=chisel
ExecStart=/usr/local/bin/chisel server -p 443 --tls-domain relay.example.com --socks5 --reverse
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 8],
    ],
    good: [
      ['docker-compose.yml', `services:
  tunnel:
    image: jpillora/chisel:1.9
    restart: unless-stopped
    command: server --port 8080 --reverse --authfile /etc/chisel/users.json
    volumes:
      - ./users.json:/etc/chisel/users.json:ro
    ports:
      - "8080:8080"
`],
      ['frp/frps.toml', `bindPort = 7000

auth.method = "token"
auth.token = "{{ .Envs.FRP_TOKEN }}"

webServer.addr = "127.0.0.1"
webServer.port = 7500
webServer.user = "ops"
webServer.password = "{{ .Envs.FRP_DASHBOARD_PASSWORD }}"

transport.tls.force = true
`],
      ['package.json', `{
  "name": "shop-web",
  "version": "2.1.0",
  "scripts": {
    "dev": "vite",
    "build": "vite build",
    "tunnel": "ngrok http 5173"
  },
  "devDependencies": {
    "vite": "^5.2.0"
  }
}
`],
      ['.github/workflows/debug.yml', `name: Debug build
on:
  workflow_dispatch:

jobs:
  debug:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - run: make
      - name: Setup tmate session
        uses: mxschmitt/action-tmate@v3
        with:
          limit-access-to-actor: true
        timeout-minutes: 10
`],
      ['cloudflared/config.yml', `tunnel: site
credentials-file: /etc/cloudflared/site.json

ingress:
  - hostname: www.example.com
    service: http://localhost:8080
  - hostname: api.example.com
    service: https://localhost:8443
    originRequest:
      originServerName: api.example.com
  - service: http_status:404
`],
    ],
  },
  'colosseum-j-003': {
    bad: [
      ['etc/wireguard/wg0.conf', `[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

# laptop
[Peer]
PublicKey = ZXhhbXBsZS1leGFtcGxlLWV4YW1wbGUtZXhhbXBsZTE=
AllowedIPs = 10.8.0.2/32

# contractor
[Peer]
PublicKey = ZXhhbXBsZS1leGFtcGxlLWV4YW1wbGUtZXhhbXBsZTI=
AllowedIPs = 0.0.0.0/0
`, 16],
      ['tailscale/policy.hujson', `{
  // Default policy of the tailnet
  "groups": {
    "group:dev": ["alice@example.com", "bob@example.com"],
  },
  "acls": [
    // Everyone may reach every machine on every port
    {"action": "accept", "src": ["*"], "dst": ["*:*"]},
  ],
  "tagOwners": {
    "tag:server": ["group:dev"],
  },
}
`, 8],
      ['home/backup/.ssh/authorized_keys', `# administrator
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx3 admin@example.com

# nightly backup from web01, may only run the receive script
command="/usr/local/bin/receive-backup" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx1 backup@web01.example.com
`, 5],
      ['etc/openvpn/server/server.conf', `port 1194
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh none
tls-crypt ta.key
server 10.9.0.0 255.255.255.0
keepalive 10 120
data-ciphers AES-256-GCM:CHACHA20-POLY1305
persist-key
persist-tun
status /var/log/openvpn/status.log
management 0.0.0.0 7505
verb 3
`, 15],
      ['vpn/docker-compose.yml', `services:
  wg-easy:
    image: ghcr.io/wg-easy/wg-easy:14
    container_name: wg-easy
    environment:
      - WG_HOST=vpn.example.com
      - WG_DEFAULT_DNS=192.0.2.53
    volumes:
      - ./data:/etc/wireguard
    ports:
      - "51820:51820/udp"
      - "51821:51821/tcp"
    cap_add:
      - NET_ADMIN
    restart: unless-stopped
`, 12],
      ['roles/backup/tasks/keys.yml', `---
- name: Create the backup user
  ansible.builtin.user:
    name: backup
    shell: /bin/sh

- name: Backup key may only run rrsync
  ansible.posix.authorized_key:
    user: backup
    key: "{{ lookup('file', 'files/backup.pub') }}"
    key_options: 'command="/usr/bin/rrsync /srv/backup"'
`, 11],
    ],
    good: [
      ['clients/laptop.conf', `[Interface]
Address = 10.8.0.2/32
PrivateKey = QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=
DNS = 10.8.0.1

[Peer]
PublicKey = ZXhhbXBsZS1leGFtcGxlLWV4YW1wbGUtZXhhbXBsZTM=
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`],
      ['tailscale/policy.hujson', `{
  "groups": {
    "group:dev": ["alice@example.com"],
    "group:ops": ["bob@example.com"],
  },
  "acls": [
    {"action": "accept", "src": ["group:dev"], "dst": ["tag:staging:22,443"]},
    {"action": "accept", "src": ["group:ops"], "dst": ["tag:prod:22"]},
  ],
  "tagOwners": {
    "tag:staging": ["group:ops"],
    "tag:prod": ["group:ops"],
  },
}
`],
      ['home/backup/.ssh/authorized_keys', `# nightly backup from web01
restrict,command="/usr/local/bin/receive-backup" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx1 backup@web01.example.com
command="/usr/bin/rrsync /srv/www",no-port-forwarding,no-agent-forwarding,no-X11-forwarding,no-pty ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx2 deploy@ci.example.com
# daily login of the administrator
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleExampleExampleExampleExampleExampleEx3 admin@example.com
`],
      ['etc/openvpn/server/server.conf', `port 1194
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh none
tls-crypt ta.key
server 10.9.0.0 255.255.255.0
data-ciphers AES-256-GCM:CHACHA20-POLY1305
management 127.0.0.1 7505 /etc/openvpn/management-password
status /var/log/openvpn/status.log
verb 3
`],
      ['etc/wireguard/wg0.conf', `[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWY=

[Peer]
# phone
PublicKey = ZXhhbXBsZS1leGFtcGxlLWV4YW1wbGUtZXhhbXBsZTE=
AllowedIPs = 10.8.0.2/32

[Peer]
# branch office
PublicKey = ZXhhbXBsZS1leGFtcGxlLWV4YW1wbGUtZXhhbXBsZTI=
AllowedIPs = 10.8.0.3/32, 192.168.20.0/24
`],
    ],
  },
  'colosseum-j-004': {
    bad: [
      ['configs/access-sw01.cfg', `version 15.2
hostname access-sw01
!
vlan 10
 name OFFICE
!
interface GigabitEthernet1/0/1
 description Meeting room
 switchport access vlan 10
 switchport mode dynamic desirable
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/24
 description Uplink
 switchport mode trunk
 switchport nonegotiate
!
end
`, 10],
      ['configs/dist-sw02.cfg', `hostname dist-sw02
!
interface Vlan10
 description Office gateway
 ip address 10.10.10.2 255.255.255.0
 standby version 2
 standby 10 ip 10.10.10.1
 standby 10 priority 110
 standby 10 preempt
 standby 10 authentication cisco
!
interface Vlan20
 no ip address
 shutdown
!
`, 10],
      ['etc/keepalived/keepalived.conf', `global_defs {
    router_id lb01
}

vrrp_script chk_haproxy {
    script "/usr/bin/killall -0 haproxy"
    interval 2
}

vrrp_instance VI_1 {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 150
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass 1111
    }
    virtual_ipaddress {
        192.168.1.100/24
    }
    track_script {
        chk_haproxy
    }
}
`, 17],
      ['configs/floor2-sw1.txt', `hostname floor2-sw1
!
spanning-tree mode rapid-pvst
spanning-tree extend system-id
!
interface GigabitEthernet1/0/3
 description Desk 2.14
 switchport access vlan 20
 switchport mode access
 switchport nonegotiate
 spanning-tree portfast
 no shutdown
!
interface Vlan1
 no ip address
 shutdown
!
`, 11],
      ['configs/core-sw01.cfg', `hostname core-sw01
!
vtp mode server
vtp domain CAMPUS
vtp version 2
!
spanning-tree mode rapid-pvst
spanning-tree vlan 1-4094 priority 4096
!
vlan 10
 name OFFICE
vlan 20
 name VOICE
!
`, 3],
      ['playbooks/access-ports.yml', `---
- name: Configure user ports
  hosts: access_switches
  gather_facts: false
  tasks:
    - name: Set the port mode
      cisco.ios.ios_config:
        parents: interface GigabitEthernet1/0/5
        lines:
          - description Reception
          - switchport access vlan 30
          - switchport mode dynamic auto
          - spanning-tree bpduguard enable
        save_when: modified
`, 12],
      ['configs/branch-rtr2.cfg', `hostname branch-rtr2
!
interface GigabitEthernet0/1
 description LAN
 ip address 10.40.0.3 255.255.255.0
 vrrp 40 ip 10.40.0.1
 vrrp 40 priority 90
 vrrp 40 authentication text Example1
 duplex auto
 speed auto
!
ip route 0.0.0.0 0.0.0.0 198.51.100.1
`, 8],
    ],
    good: [
      ['configs/access-sw01.cfg', `hostname access-sw01
!
interface GigabitEthernet1/0/1
 description Desk 1.01
 switchport access vlan 10
 switchport mode access
 switchport nonegotiate
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/24
 description Uplink to dist-sw01
 switchport trunk allowed vlan 10,20,30
 switchport mode trunk
 switchport nonegotiate
!
`],
      ['configs/dist-sw01.cfg', `hostname dist-sw01
!
key chain GATEWAY
 key 1
  key-string 7 0123456789ABCDEF
!
interface Vlan10
 ip address 10.10.10.3 255.255.255.0
 standby version 2
 standby 10 ip 10.10.10.1
 standby 10 priority 120
 standby 10 preempt
 standby 10 authentication md5 key-chain GATEWAY
!
`],
      ['configs/access-sw02.cfg', `hostname access-sw02
!
vtp mode transparent
vtp domain CAMPUS
!
spanning-tree mode rapid-pvst
spanning-tree portfast bpduguard default
!
interface range GigabitEthernet1/0/1 - 20
 description Desks
 switchport access vlan 10
 switchport mode access
 switchport nonegotiate
 spanning-tree portfast
!
`],
      ['etc/keepalived/keepalived.conf', `vrrp_instance VI_1 {
    state BACKUP
    interface eth0
    virtual_router_id 51
    priority 100
    advert_int 1
    unicast_src_ip 10.0.5.12
    unicast_peer {
        10.0.5.11
    }
    authentication {
        auth_type AH
        auth_pass \${VRRP_KEY}
    }
    virtual_ipaddress {
        10.0.5.10/24
    }
}
`],
    ],
  },
  'colosseum-j-005': {
    bad: [
      ['scripts/backup_router.py', `"""Saves the running configuration of the branch router."""
import getpass
import telnetlib

HOST = "192.0.2.10"

user = input("Username: ")
password = getpass.getpass()

tn = telnetlib.Telnet(HOST)
tn.read_until(b"Username: ")
tn.write(user.encode("ascii") + b"\\n")
tn.read_until(b"Password: ")
tn.write(password.encode("ascii") + b"\\n")
tn.write(b"show running-config\\n")
tn.write(b"exit\\n")
print(tn.read_all().decode("ascii"))
`, 10],
      ['jobs/upload_report.py', `import os
from ftplib import FTP


def upload(path):
    ftp = FTP("ftp.example.com")
    ftp.login(os.environ["FTP_USER"], os.environ["FTP_PASSWORD"])
    ftp.cwd("/reports")
    with open(path, "rb") as handle:
        ftp.storbinary("STOR " + os.path.basename(path), handle)
    ftp.quit()


if __name__ == "__main__":
    upload("out/daily.csv")
`, 6],
      ['public/login.html', `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Sign in</title>
</head>
<body>
  <h1>Sign in</h1>
  <form action="http://www.example.com/account/login" method="post">
    <label>Email <input type="email" name="email" required></label>
    <label>Password <input type="password" name="password" required></label>
    <button type="submit">Sign in</button>
  </form>
</body>
</html>
`, 9],
      ['src/live/feed.ts', `import { onMessage } from './handlers';

export function connectFeed(token: string): WebSocket {
  const socket = new WebSocket(\`ws://live.example.com/feed?token=\${token}\`);

  socket.addEventListener('message', (event) => {
    onMessage(JSON.parse(event.data));
  });
  socket.addEventListener('close', () => {
    setTimeout(() => connectFeed(token), 5000);
  });

  return socket;
}
`, 4],
      ['scripts/export.sh', `#!/bin/sh
# Pulls the nightly export from the partner system
set -eu

OUT=/var/lib/exports/$(date +%F).json

curl -fsS -u "$PARTNER_USER:$PARTNER_PASSWORD" http://partner.example.com/api/v1/export -o "$OUT"

gzip "$OUT"
find /var/lib/exports -name '*.gz' -mtime +30 -delete
`, 7],
      ['etc/dovecot/conf.d/10-auth.conf', `##
## Authentication processes
##

# Allow mail programs to log in without SSL/TLS
disable_plaintext_auth = no

auth_username_format = %Lu
auth_mechanisms = plain login

!include auth-system.conf.ext
`, 6],
      ['app/mailer.py', `import os
import smtplib
from email.message import EmailMessage


def send(to, subject, body):
    message = EmailMessage()
    message["From"] = "shop@example.com"
    message["To"] = to
    message["Subject"] = subject
    message.set_content(body)

    server = smtplib.SMTP("smtp.example.com", 587)
    server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
    server.send_message(message)
    server.quit()
`, 14],
      ['configs/lab-rtr1.cfg', `hostname lab-rtr1
!
username admin privilege 15 secret 9 $9$examplehash
!
line con 0
 logging synchronous
line vty 0 4
 exec-timeout 10 0
 login local
 transport input telnet
!
end
`, 10],
    ],
    good: [
      ['jobs/upload_report.py', `import os
from ftplib import FTP_TLS


def upload(path):
    ftp = FTP_TLS("ftp.example.com")
    ftp.login(os.environ["FTP_USER"], os.environ["FTP_PASSWORD"])
    ftp.prot_p()
    with open(path, "rb") as handle:
        ftp.storbinary("STOR " + os.path.basename(path), handle)
    ftp.quit()
`],
      ['app/mailer.py', `import os
import smtplib
import ssl
from email.message import EmailMessage


def send(message: EmailMessage) -> None:
    context = ssl.create_default_context()
    with smtplib.SMTP("smtp.example.com", 587) as server:
        server.starttls(context=context)
        server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        server.send_message(message)
`],
      ['src/live/feed.ts', `export function connectFeed(token: string): WebSocket {
  const base = import.meta.env.DEV ? 'ws://localhost:3000' : 'wss://live.example.com';
  const socket = new WebSocket(\`\${base}/feed\`);

  socket.addEventListener('open', () => {
    socket.send(JSON.stringify({ type: 'auth', token }));
  });
  return socket;
}
`],
      ['scripts/export.sh', `#!/bin/sh
set -eu

# wait until the local agent is up
until curl -fsS http://localhost:8080/healthz >/dev/null; do
  sleep 1
done

curl -fsS -u "$PARTNER_USER:$PARTNER_PASSWORD" \\
  https://partner.example.com/api/v1/export \\
  -o /var/lib/exports/today.json
`],
      ['configs/lab-rtr1.cfg', `hostname lab-rtr1
!
ip ssh version 2
!
line vty 0 4
 access-class MGMT in
 exec-timeout 10 0
 login local
 transport input ssh
 transport output none
!
end
`],
      ['public/login.html', `<!DOCTYPE html>
<html lang="en">
<body>
  <form action="/account/login" method="post">
    <label>Email <input type="email" name="email"></label>
    <label>Password <input type="password" name="password"></label>
    <button>Sign in</button>
  </form>
  <p>Read more about us at <a href="http://www.example.org/">example.org</a>.</p>
</body>
</html>
`],
    ],
  },
  'colosseum-j-006': {
    bad: [
      ['src/server.js', `const express = require('express');
const helmet = require('helmet');
const routes = require('./routes');

const app = express();

app.use(helmet({
  contentSecurityPolicy: false,
  hsts: false,
}));
app.use(express.json());
app.use('/api', routes);

app.listen(process.env.PORT || 3000);
`, 9],
      ['templates/base.html', `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>{% block title %}Shop{% endblock %}</title>
  <link rel="stylesheet" href="/static/css/site.css">
  <script src="http://cdn.example.com/libs/jquery-3.7.1.min.js"></script>
  <script src="/static/js/site.js" defer></script>
</head>
<body>
  {% block content %}{% endblock %}
</body>
</html>
`, 7],
      ['terraform/cdn.tf', `resource "aws_cloudfront_distribution" "site" {
  enabled             = true
  default_root_object = "index.html"
  aliases             = ["www.example.com"]

  origin {
    domain_name = aws_s3_bucket.site.bucket_regional_domain_name
    origin_id   = "site"
  }

  default_cache_behavior {
    allowed_methods        = ["GET", "HEAD"]
    cached_methods         = ["GET", "HEAD"]
    target_origin_id       = "site"
    viewer_protocol_policy = "allow-all"

    forwarded_values {
      query_string = false
      cookies {
        forward = "none"
      }
    }
  }
}
`, 15],
      ['etc/nginx/sites-available/shop.conf', `server {
    listen 80;
    listen 443 ssl;
    server_name shop.example.com;

    ssl_certificate     /etc/letsencrypt/live/shop.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;

    root /var/www/shop;
    index index.php;

    location / {
        try_files $uri $uri/ /index.php?$args;
    }
}
`, 2],
      ['config/settings/production.py', `from .base import *  # noqa

DEBUG = False
ALLOWED_HOSTS = ["www.example.com"]

SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 0
SECURE_CONTENT_TYPE_NOSNIFF = True
`, 9],
      ['terraform/alb.tf', `resource "aws_lb" "web" {
  name               = "web"
  load_balancer_type = "application"
  subnets            = var.public_subnets
  security_groups    = [aws_security_group.lb.id]
}

resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}
`, 11],
      ['haproxy/haproxy.cfg', `global
    log /dev/log local0
    maxconn 4096

defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend web
    bind *:80
    bind *:443 ssl crt /etc/haproxy/certs/site.pem
    default_backend app

backend app
    server app1 10.0.1.11:8080 check
    server app2 10.0.1.12:8080 check
`, 12],
    ],
    good: [
      ['etc/nginx/sites-available/shop.conf', `server {
    listen 80;
    listen [::]:80;
    server_name shop.example.com;
    return 301 https://$host$request_uri;
}

server {
    listen 443 ssl;
    server_name shop.example.com;

    ssl_certificate     /etc/letsencrypt/live/shop.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;
    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;

    root /var/www/shop;
}
`],
      ['config/settings/production.py', `from .base import *  # noqa

DEBUG = False
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 31536000
SECURE_HSTS_INCLUDE_SUBDOMAINS = True
SESSION_COOKIE_SECURE = True
SESSION_COOKIE_AGE = 0
`],
      ['terraform/alb.tf', `resource "aws_lb_listener" "http" {
  load_balancer_arn = aws_lb.web.arn
  port              = 80
  protocol          = "HTTP"

  default_action {
    type = "redirect"

    redirect {
      port        = "443"
      protocol    = "HTTPS"
      status_code = "HTTP_301"
    }
  }
}
`],
      ['templates/base.html', `<!DOCTYPE html>
<html lang="en" xmlns="http://www.w3.org/1999/xhtml">
<head>
  <meta charset="utf-8">
  <title>Shop</title>
  <script src="https://cdn.example.com/libs/jquery-3.7.1.min.js" integrity="sha384-example" crossorigin="anonymous"></script>
  <script src="/static/js/site.js" defer></script>
</head>
<body>
  <p>Photos by <a href="http://photos.example.org/">example.org</a></p>
</body>
</html>
`],
      ['frontend/nginx.conf', `# Used inside the container; the ingress in front of it ends TLS
server {
    listen 80;
    server_name localhost;

    root /usr/share/nginx/html;
    index index.html;

    location / {
        try_files $uri $uri/ /index.html;
    }

    location /healthz {
        access_log off;
        return 200 "ok";
    }
}
`],
    ],
  },
  'colosseum-j-007': {
    bad: [
      ['scripts/firewall.sh', `#!/bin/bash
# Firewall of the media room
iptables -F
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# the tablet of the front desk
iptables -A INPUT -p tcp --dport 8080 -m mac --mac-source 00:11:22:33:44:55 -j ACCEPT
ip6tables -P INPUT DROP
`, 12],
      ['etc/freeradius/3.0/mods-config/files/authorize', `# Printers and cameras that cannot speak 802.1X
001122aabbcc Cleartext-Password := "001122aabbcc"
	Tunnel-Type = VLAN,
	Tunnel-Medium-Type = IEEE-802,
	Tunnel-Private-Group-Id = "40"

DEFAULT Framed-Protocol == PPP
	Framed-Protocol = PPP,
	Framed-Compression = Van-Jacobson-TCP-IP
`, 2],
      ['etc/hostapd/hostapd.conf', `interface=wlan0
driver=nl80211
ssid=Workshop
hw_mode=g
channel=6
auth_algs=1
# only the devices in this list may join
macaddr_acl=1
accept_mac_file=/etc/hostapd/hostapd.accept
ignore_broadcast_ssid=0
`, 8],
      ['app/access.py', `from flask import Flask, abort, request
from getmac import get_mac_address

app = Flask(__name__)

TRUSTED_MACS = {
    "00:11:22:aa:bb:01",
    "00:11:22:aa:bb:02",
}


@app.before_request
def only_trusted_devices():
    mac = get_mac_address(ip=request.remote_addr)
    if mac not in TRUSTED_MACS:
        abort(403)


@app.get("/admin")
def admin():
    return "Welcome"
`, 15],
      ['configs/access-sw04.cfg', `hostname access-sw04
!
aaa new-model
aaa authentication dot1x default group radius
!
interface GigabitEthernet1/0/12
 description Printer corner
 switchport access vlan 40
 switchport mode access
 authentication port-control auto
 mab
 spanning-tree portfast
 spanning-tree bpduguard enable
!
`, 11],
      ['server/middleware/deviceAuth.js', `const allowedMacs = [
  'a4:cf:12:00:00:01',
  'a4:cf:12:00:00:02',
];

module.exports = function deviceAuth(req, res, next) {
  const mac = String(req.headers['x-device-mac'] || '').toLowerCase();

  if (allowedMacs.includes(mac)) {
    req.device = mac;
    return next();
  }
  return res.status(401).json({ error: 'unknown device' });
};
`, 9],
    ],
    good: [
      ['etc/dhcp/dhcpd.conf', `option domain-name "corp.example";
default-lease-time 600;
max-lease-time 7200;

subnet 192.168.10.0 netmask 255.255.255.0 {
  range 192.168.10.100 192.168.10.200;
  option routers 192.168.10.1;
}

host printer01 {
  hardware ethernet 00:11:22:33:44:55;
  fixed-address 192.168.10.20;
}
`],
      ['scripts/wake.py', `"""Wakes the build machine before the nightly run."""
import socket

BUILD_MAC = "00:11:22:33:44:55"


def wake(mac):
    raw = bytes.fromhex(mac.replace(":", ""))
    packet = b"\\xff" * 6 + raw * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, ("192.168.10.255", 9))


if __name__ == "__main__":
    wake(BUILD_MAC)
`],
      ['etc/hostapd/hostapd.conf', `interface=wlan0
driver=nl80211
ssid=Office
hw_mode=a
channel=36
macaddr_acl=0
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-EAP
rsn_pairwise=CCMP
ieee8021x=1
ieee80211w=2
auth_server_addr=192.168.10.5
`],
      ['etc/freeradius/3.0/mods-config/files/authorize', `# People log in with their own account
bob	Cleartext-Password := "Example-Passw0rd-1"
	Reply-Message := "Hello, %{User-Name}"

DEFAULT Framed-Protocol == PPP
	Framed-Protocol = PPP
`],
      ['Vagrantfile', `Vagrant.configure("2") do |config|
  config.vm.box = "debian/bookworm64"

  config.vm.define "node1" do |node|
    node.vm.hostname = "node1"
    node.vm.network "private_network", ip: "192.168.56.11", mac: "080027AABB01"
    node.vm.provider "virtualbox" do |vb|
      vb.memory = 2048
    end
  end
end
`],
    ],
  },
  'colosseum-j-008': {
    bad: [
      ['etc/sysctl.d/99-router.conf', `# Settings of the branch router
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.tcp_syncookies = 1
`, 3],
      ['postgres/pg_hba.conf', `# TYPE  DATABASE        USER            ADDRESS                 METHOD

# "local" is for Unix domain socket connections only
local   all             postgres                                peer
# IPv4 local connections:
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             0.0.0.0/0               trust
`, 7],
      ['etc/postfix/main.cf', `smtpd_banner = $myhostname ESMTP
biff = no
append_dot_mydomain = no
readme_directory = no

myhostname = mail.example.com
myorigin = /etc/mailname
mydestination = $myhostname, example.com, localhost
relayhost =
mynetworks = 0.0.0.0/0
mailbox_size_limit = 0
recipient_delimiter = +
inet_interfaces = all
`, 10],
      ['server/middleware/internalOnly.js', `module.exports = function internalOnly(req, res, next) {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;

  // requests from this machine may use the maintenance pages
  if (ip === '127.0.0.1' || ip === '::1') {
    req.isAdmin = true;
    return next();
  }

  return res.status(403).send('Forbidden');
};
`, 5],
      ['relay/udp_control.py', `"""Switches the pump when the control room sends a command."""
import socket

import RPi.GPIO as GPIO

CONTROL_ROOM = "192.168.5.10"
PUMP_PIN = 17

GPIO.setmode(GPIO.BCM)
GPIO.setup(PUMP_PIN, GPIO.OUT)

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("", 5005))

while True:
    data, addr = sock.recvfrom(64)
    if addr[0] == CONTROL_ROOM:
        if data == b"PUMP_ON":
            GPIO.output(PUMP_PIN, GPIO.HIGH)
        elif data == b"PUMP_OFF":
            GPIO.output(PUMP_PIN, GPIO.LOW)
`, 17],
      ['nginx/conf.d/real-ip.conf', `# Take the visitor address from the load balancer
real_ip_header X-Forwarded-For;
real_ip_recursive on;
set_real_ip_from 0.0.0.0/0;

limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;
`, 4],
      ['docker-compose.yml', `services:
  db:
    image: postgres:16
    environment:
      POSTGRES_DB: shop
      POSTGRES_USER: shop
      POSTGRES_HOST_AUTH_METHOD: trust
    ports:
      - "5432:5432"
    volumes:
      - db:/var/lib/postgresql/data

volumes:
  db:
`, 7],
    ],
    good: [
      ['etc/sysctl.d/99-router.conf', `net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
`],
      ['postgres/pg_hba.conf', `# "trust" lets anyone in, so it is not used here
local   all             postgres                                peer
local   all             all                                     scram-sha-256
host    all             all             127.0.0.1/32            scram-sha-256
hostssl all             all             10.0.0.0/8              scram-sha-256
`],
      ['etc/postfix/main.cf', `myhostname = mail.example.com
mydestination = $myhostname, example.com, localhost
mynetworks = 127.0.0.0/8 [::ffff:127.0.0.0]/104 [::1]/128
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
smtpd_sasl_auth_enable = yes
smtpd_tls_auth_only = yes
inet_interfaces = all
`],
      ['server/app.js', `const express = require('express');
const morgan = require('morgan');

const app = express();
app.set('trust proxy', 'loopback');

morgan.token('client', (req) => req.headers['x-forwarded-for'] || req.ip);
app.use(morgan(':client :method :url :status'));

app.get('/', (req, res) => res.send('ok'));

app.listen(3000, '127.0.0.1');
`],
      ['nginx/conf.d/real-ip.conf', `real_ip_header X-Forwarded-For;
real_ip_recursive on;
set_real_ip_from 10.0.0.0/16;
set_real_ip_from 192.0.2.10;
`],
    ],
  },
  'colosseum-j-009': {
    bad: [
      ['etc/ipsec.conf', `config setup
    charondebug="ike 1, knl 1, cfg 0"
    uniqueids=no

conn branch
    keyexchange=ikev1
    aggressive=yes
    authby=secret
    ike=aes256-sha256-modp2048!
    esp=aes256-sha256!
    left=%defaultroute
    leftid=@branch
    leftsubnet=192.168.20.0/24
    right=vpn.example.com
    rightsubnet=10.0.0.0/16
    auto=start
`, 7],
      ['configs/branch-rtr1.cfg', `hostname branch-rtr1
!
crypto isakmp policy 10
 encr 3des
 hash md5
 authentication pre-share
 group 2
 lifetime 28800
crypto isakmp key 6 examplehash address 203.0.113.10
!
crypto ipsec transform-set VPN esp-aes 256 esp-sha256-hmac
 mode tunnel
!
`, 4],
      ['etc/ipsec.secrets', `# This file holds shared secrets or RSA private keys for authentication.
include /var/lib/strongswan/ipsec.secrets.inc

vpn.example.com %any : PSK "office12"
`, 4],
      ['etc/openvpn/client.conf', `client
dev tun
proto udp
remote vpn.example.com 1194
resolv-retry infinite
nobind
persist-key
persist-tun
ca ca.crt
cert client.crt
key client.key
remote-cert-tls server
cipher none
auth SHA256
verb 3
`, 13],
      ['terraform/vpn.tf', `resource "aws_vpn_connection" "branch" {
  customer_gateway_id = aws_customer_gateway.branch.id
  transit_gateway_id  = aws_ec2_transit_gateway.main.id
  type                = "ipsec.1"

  tunnel1_ike_versions                 = ["ikev1"]
  tunnel1_phase1_encryption_algorithms = ["AES256"]
  tunnel1_phase1_integrity_algorithms  = ["SHA2-256"]
  tunnel1_phase1_dh_group_numbers      = [2]

  tags = {
    Name = "branch"
  }
}
`, 9],
      ['mikrotik/branch.rsc', `/ip pool
add name=vpn-pool ranges=192.168.89.10-192.168.89.50
/ppp profile
set *FFFFFFFE local-address=192.168.89.1 remote-address=vpn-pool
/interface pptp-server server
set enabled=yes authentication=mschap2
/ppp secret
add name=anna profile=default-encryption password=Example-Passw0rd-1
`, 6],
      ['fortigate/vpn.conf', `config vpn ipsec phase1-interface
    edit "branch-01"
        set interface "wan1"
        set ike-version 1
        set mode aggressive
        set peertype any
        set proposal aes256-sha256
        set dhgrp 14
        set remote-gw 198.51.100.20
        set psksecret ENC exampleexampleexample
    next
end
`, 5],
    ],
    good: [
      ['etc/swanctl/conf.d/branch.conf', `connections {
    branch {
        version = 2
        remote_addrs = vpn.example.com
        proposals = aes256gcm16-prfsha384-ecp384
        local {
            auth = pubkey
            certs = branch.pem
        }
        remote {
            auth = pubkey
            id = vpn.example.com
        }
        children {
            net {
                remote_ts = 10.0.0.0/16
                esp_proposals = aes256gcm16-ecp384
            }
        }
    }
}
`],
      ['configs/branch-rtr1.cfg', `hostname branch-rtr1
!
crypto isakmp policy 10
 encr aes 256
 hash sha256
 authentication pre-share
 group 14
 lifetime 28800
!
crypto ipsec transform-set VPN esp-aes 256 esp-sha256-hmac
 mode tunnel
!
crypto ipsec profile BRANCH
 set transform-set VPN
 set pfs group14
!
`],
      ['etc/openvpn/client.conf', `client
dev tun
proto udp
remote vpn.example.com 1194
nobind
ca ca.crt
cert client.crt
key client.key
tls-crypt ta.key
remote-cert-tls server
data-ciphers AES-256-GCM:CHACHA20-POLY1305
auth SHA256
verb 3
`],
      ['etc/ipsec.secrets', `# one long random key for each branch
vpn.example.com branch01.example.com : PSK "Example-0f3c9a7be1d24c5fa8b6e2d7c4a19b30-Example"
: RSA vpn-server.pem
`],
      ['fortigate/vpn.conf', `config vpn ipsec phase1-interface
    edit "branch-01"
        set interface "wan1"
        set ike-version 2
        set peertype one
        set peerid "branch-01"
        set proposal aes256-sha256 aes256gcm-prfsha384
        set dhgrp 20 14
        set remote-gw 198.51.100.20
        set psksecret ENC exampleexampleexample
    next
end
`],
    ],
  },
  'colosseum-j-010': {
    bad: [
      ['etc/snmp/snmpd.conf', `# Listen on all interfaces so the monitoring server can ask
agentAddress udp:161

sysLocation    Server room
sysContact     ops@example.com

rocommunity public default

includeAllDisks 10%
load 12 10 5
`, 7],
      ['configs/edge-rtr1.cfg', `hostname edge-rtr1
!
ip access-list standard NMS
 permit 192.0.2.50
!
snmp-server community Netops42 RW
snmp-server location Server room
snmp-server contact ops@example.com
snmp-server enable traps bgp
!
end
`, 6],
      ['scripts/Enable-Snmp.ps1', `# Installs SNMP and lets the monitoring server read this machine
Install-WindowsFeature -Name SNMP-Service -IncludeManagementTools

$base = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters'

New-ItemProperty -Path "$base\\ValidCommunities" -Name 'public' -Value 4 -PropertyType DWord -Force
New-ItemProperty -Path "$base\\PermittedManagers" -Name '1' -Value 'monitor.corp.example' -PropertyType String -Force

Restart-Service -Name SNMP
`, 6],
      ['monitoring/poll_switch.py', `from pysnmp.hlapi import (
    CommunityData, ContextData, ObjectIdentity, ObjectType,
    SnmpEngine, UdpTransportTarget, getCmd,
)


def uptime(host):
    iterator = getCmd(
        SnmpEngine(),
        CommunityData('public', mpModel=0),
        UdpTransportTarget((host, 161), timeout=2),
        ContextData(),
        ObjectType(ObjectIdentity('SNMPv2-MIB', 'sysUpTime', 0)),
    )
    error, status, index, values = next(iterator)
    if error:
        raise RuntimeError(error)
    return values[0][1].prettyPrint()
`, 10],
      ['telegraf/telegraf.d/switches.conf', `[[inputs.snmp]]
  agents = ["udp://192.0.2.21:161", "udp://192.0.2.22:161"]
  timeout = "5s"
  version = 2
  community = "public"

  [[inputs.snmp.field]]
    name = "hostname"
    oid = "RFC1213-MIB::sysName.0"
    is_tag = true

  [[inputs.snmp.table]]
    name = "interface"
    oid = "IF-MIB::ifTable"
`, 5],
      ['prometheus/snmp.yml', `auths:
  office_v2:
    community: private
    security_level: noAuthNoPriv
    auth_protocol: MD5
    priv_protocol: DES
    version: 2
modules:
  if_mib:
    walk:
      - 1.3.6.1.2.1.2
      - 1.3.6.1.2.1.31.1.1
`, 3],
    ],
    good: [
      ['etc/snmp/snmpd.conf', `agentAddress udp:192.0.2.21:161

# the user is made with net-snmp-create-v3-user
rouser monitor priv -V systemonly
view systemonly included .1.3.6.1.2.1.1
view systemonly included .1.3.6.1.2.1.25.1

sysLocation Server room
sysContact ops@example.com
`],
      ['configs/edge-rtr1.cfg', `hostname edge-rtr1
!
no snmp-server community public RO
no snmp-server community private RW
snmp-server view NMSVIEW iso included
snmp-server group NMS v3 priv read NMSVIEW access NMS-HOSTS
snmp-server location Server room
snmp-server host 192.0.2.50 version 3 priv monitor
!
`],
      ['telegraf/telegraf.d/switches.conf', `[[inputs.snmp]]
  agents = ["udp://192.0.2.21:161"]
  version = 3
  sec_name = "monitor"
  auth_protocol = "SHA256"
  auth_password = "\${SNMP_AUTH_PASSWORD}"
  sec_level = "authPriv"
  priv_protocol = "AES"
  priv_password = "\${SNMP_PRIV_PASSWORD}"
`],
      ['monitoring/poll_switch.py', `import os

from pysnmp.hlapi import (
    ContextData, ObjectIdentity, ObjectType, SnmpEngine, UdpTransportTarget,
    UsmUserData, getCmd, usmAesCfb128Protocol, usmHMACSHAAuthProtocol,
)

AUTH = UsmUserData(
    "monitor",
    authKey=os.environ["SNMP_AUTH"],
    privKey=os.environ["SNMP_PRIV"],
    authProtocol=usmHMACSHAAuthProtocol,
    privProtocol=usmAesCfb128Protocol,
)


def request(host, oid):
    return getCmd(SnmpEngine(), AUTH, UdpTransportTarget((host, 161)), ContextData(),
                  ObjectType(ObjectIdentity(oid)))
`],
    ],
  },
  'colosseum-j-011': {
    bad: [
      ['etc/sysctl.d/50-network.conf', `# Network settings
net.core.somaxconn = 1024
net.ipv4.tcp_fin_timeout = 15
net.ipv4.conf.all.accept_redirects = 1
net.ipv4.conf.all.log_martians = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
`, 4],
      ['terraform/vsphere-network.tf', `resource "vsphere_distributed_port_group" "servers" {
  name                            = "servers"
  distributed_virtual_switch_uuid = vsphere_distributed_virtual_switch.main.id
  vlan_id                         = 120
  number_of_ports                 = 32

  allow_promiscuous      = false
  allow_forged_transmits = true
  allow_mac_changes      = false
}
`, 8],
      ['configs/access-sw07.cfg', `hostname access-sw07
!
ip dhcp snooping vlan 10,20
ip dhcp snooping
ip arp inspection vlan 10,20
!
interface GigabitEthernet1/0/6
 description Desk 3.06
 switchport access vlan 10
 switchport mode access
 ip arp inspection trust
 spanning-tree portfast
!
interface TenGigabitEthernet1/1/1
 description Uplink
 switchport mode trunk
 ip arp inspection trust
 ip dhcp snooping trust
!
`, 11],
      ['configs/floor3-sw2.cfg', `hostname floor3-sw2
!
ip dhcp snooping vlan 30,40
no ip dhcp snooping information option
ip dhcp snooping
!
interface GigabitEthernet1/0/2
 description Desk 3.21
 switchport access vlan 30
 switchport mode access
 spanning-tree portfast
!
interface GigabitEthernet1/0/48
 description Uplink
 switchport mode trunk
 ip dhcp snooping trust
!
`, 3],
      ['roles/network/tasks/sysctl.yml', `---
- name: Tune the network settings of the kernel
  ansible.posix.sysctl:
    name: "{{ item.name }}"
    value: "{{ item.value }}"
    state: present
    reload: true
  loop:
    - { name: net.ipv4.ip_forward, value: 0 }
    - { name: net.ipv4.conf.all.accept_redirects, value: 1 }
    - { name: net.ipv4.conf.all.secure_redirects, value: 0 }
    - { name: net.ipv4.tcp_syncookies, value: 1 }
`, 10],
      ['scripts/Set-LabSwitch.ps1', `param(
    [string]$Server = 'vcenter.corp.example',
    [string]$SwitchName = 'vSwitch1'
)

Connect-VIServer -Server $Server

Get-VMHost | Get-VirtualSwitch -Name $SwitchName -Standard |
    Get-SecurityPolicy |
    Set-SecurityPolicy -AllowPromiscuous $false -ForgedTransmits $true -MacChanges $true

Disconnect-VIServer -Confirm:$false
`, 10],
    ],
    good: [
      ['etc/sysctl.d/50-network.conf', `net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.arp_accept = 0
net.ipv4.conf.all.arp_ignore = 1
net.ipv4.conf.all.arp_announce = 2
`],
      ['terraform/vsphere-network.tf', `resource "vsphere_host_port_group" "servers" {
  name                = "servers"
  host_system_id      = data.vsphere_host.esx01.id
  virtual_switch_name = vsphere_host_virtual_switch.main.name
  vlan_id             = 120

  allow_promiscuous      = false
  allow_forged_transmits = false
  allow_mac_changes      = false
}
`],
      ['configs/access-sw07.cfg', `hostname access-sw07
!
ip dhcp snooping vlan 10,20
ip dhcp snooping
ip arp inspection vlan 10,20
!
interface GigabitEthernet1/0/6
 description Desk 3.06
 switchport access vlan 10
 switchport mode access
 ip arp inspection limit rate 100
 spanning-tree portfast
!
interface TenGigabitEthernet1/1/1
 description Uplink to dist-sw01
 switchport mode trunk
 ip arp inspection trust
 ip dhcp snooping trust
!
`],
      ['roles/hardening/tasks/sysctl.yml', `---
- name: Refuse ICMP redirects
  ansible.posix.sysctl:
    name: "{{ item }}"
    value: "0"
    state: present
    sysctl_set: true
  loop:
    - net.ipv4.conf.all.accept_redirects
    - net.ipv4.conf.default.accept_redirects
    - net.ipv6.conf.all.accept_redirects
    - net.ipv4.conf.all.send_redirects
`],
    ],
  },
  'colosseum-j-012': {
    bad: [
      ['etc/bind/named.conf.local', `//
// Local zones of this server
//
zone "example.com" {
    type master;
    file "/etc/bind/zones/db.example.com";
    allow-transfer { any; };
    also-notify { 192.0.2.53; };
};

zone "2.0.192.in-addr.arpa" {
    type master;
    file "/etc/bind/zones/db.192.0.2";
    allow-transfer { 192.0.2.53; };
};
`, 7],
      ['etc/powerdns/pdns.conf', `launch=gpgsql
gpgsql-host=127.0.0.1
gpgsql-dbname=pdns
gpgsql-user=pdns

local-address=0.0.0.0
local-port=53
master=yes
daemon=yes
guardian=yes

disable-axfr=no
allow-axfr-ips=0.0.0.0/0,::/0
`, 13],
      ['coredns/Corefile', `example.com:53 {
    file /etc/coredns/zones/db.example.com
    transfer {
        to *
    }
    errors
    log
}

.:53 {
    forward . 192.0.2.53
    cache 30
}
`, 4],
      ['scripts/New-DnsZone.ps1', `Import-Module DnsServer

$zone = 'corp.example'

Add-DnsServerPrimaryZone -Name $zone -ZoneFile "$zone.dns"
Set-DnsServerPrimaryZone -Name $zone -SecureSecondaries TransferAnyServer -Notify NoNotify

Add-DnsServerResourceRecordA -ZoneName $zone -Name 'www' -IPv4Address '192.0.2.10'
`, 6],
      ['group_vars/dns_servers.yml', `---
bind_listen_ipv4: ["any"]
bind_allow_query: ["any"]
bind_allow_transfer: ["any"]
bind_recursion: false
bind_zones:
  - name: example.com
    primaries:
      - 192.0.2.53
    hosts:
      - name: www
        ip: 192.0.2.10
`, 4],
      ['etc/nsd/nsd.conf', `server:
    server-count: 2
    ip-address: 192.0.2.53
    hide-version: yes
    zonesdir: "/etc/nsd/zones"

zone:
    name: example.com
    zonefile: example.com.zone
    notify: 192.0.2.54 NOKEY
    provide-xfr: 0.0.0.0/0 NOKEY
`, 11],
    ],
    good: [
      ['etc/bind/named.conf.local', `key "xfer" {
    algorithm hmac-sha256;
    secret "RXhhbXBsZS1FeGFtcGxlLUV4YW1wbGU=";
};

zone "example.com" {
    type master;
    file "/etc/bind/zones/db.example.com";
    allow-query { any; };
    allow-transfer { key "xfer"; };
};

zone "example.net" {
    type master;
    file "/etc/bind/zones/db.example.net";
    allow-transfer { none; };
};
`],
      ['etc/powerdns/pdns.conf', `launch=gsqlite3
gsqlite3-database=/var/lib/powerdns/pdns.sqlite3
local-address=0.0.0.0
allow-axfr-ips=192.0.2.53/32
webserver=no
`],
      ['coredns/Corefile', `example.com:53 {
    file /etc/coredns/zones/db.example.com
    transfer {
        to 192.0.2.53 192.0.2.54
    }
    errors
}

.:53 {
    forward . 192.0.2.53
    cache 30
}
`],
      ['scripts/New-DnsZone.ps1', `Import-Module DnsServer

$zone = 'corp.example'

Add-DnsServerPrimaryZone -Name $zone -ReplicationScope Domain -DynamicUpdate Secure
Set-DnsServerPrimaryZone -Name $zone -SecureSecondaries TransferToSecureServers -SecondaryServers '192.0.2.53'
`],
      ['group_vars/dns_servers.yml', `---
bind_listen_ipv4: ["any"]
bind_allow_query: ["any"]
bind_allow_transfer: ["192.0.2.53"]
bind_recursion: false
`],
    ],
  },
  'colosseum-j-013': {
    bad: [
      ['etc/bind/named.conf.options', `options {
        directory "/var/cache/bind";

        forwarders {
                192.0.2.53;
        };

        recursion yes;
        allow-recursion { any; };
        dnssec-validation auto;
        listen-on-v6 { any; };
};
`, 9],
      ['etc/unbound/unbound.conf', `server:
    verbosity: 1
    interface: 0.0.0.0
    port: 53
    do-ip4: yes
    do-udp: yes
    do-tcp: yes
    access-control: 0.0.0.0/0 allow
    hide-identity: yes
    hide-version: yes
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
`, 8],
      ['zones/db.example.com', `$TTL 3600
@       IN  SOA ns1.example.com. hostmaster.example.com. (
            2024051201 ; serial
            7200       ; refresh
            3600       ; retry
            1209600    ; expire
            3600 )     ; minimum
        IN  NS  ns1.example.com.
        IN  NS  ns2.example.com.
        IN  MX  10 mail.example.com.
@       IN  A   192.0.2.10
www     IN  CNAME example.com.
mail    IN  A   192.0.2.25
db01    IN  A   10.0.4.21
ns1     IN  A   192.0.2.53
ns2     IN  A   198.51.100.53
`, 14],
      ['terraform/dns.tf', `data "aws_route53_zone" "public" {
  name         = "example.com."
  private_zone = false
}

resource "aws_route53_record" "www" {
  zone_id = data.aws_route53_zone.public.zone_id
  name    = "www.example.com"
  type    = "A"
  ttl     = 300
  records = ["192.0.2.10"]
}

resource "aws_route53_record" "jenkins" {
  zone_id = data.aws_route53_zone.public.zone_id
  name    = "jenkins.example.com"
  type    = "A"
  ttl     = 300
  records = ["10.0.12.5"]
}
`, 19],
      ['etc/powerdns/recursor.conf', `local-address=0.0.0.0
local-port=53
allow-from=0.0.0.0/0, ::/0
forward-zones=corp.example=192.0.2.53
max-cache-ttl=3600
quiet=yes
setuid=pdns
setgid=pdns
`, 3],
      ['mikrotik/home-router.rsc', `/interface bridge
add name=bridge-lan
/ip address
add address=192.168.88.1/24 interface=bridge-lan network=192.168.88.0
/ip dhcp-client
add interface=ether1
/ip dns
set allow-remote-requests=yes servers=192.0.2.53,198.51.100.53
/ip firewall nat
add action=masquerade chain=srcnat out-interface=ether1
`, 8],
    ],
    good: [
      ['etc/bind/named.conf.options', `acl inside {
        127.0.0.0/8;
        10.0.0.0/8;
};

options {
        directory "/var/cache/bind";
        recursion yes;
        allow-query { inside; };
        allow-recursion { inside; };
        allow-query-cache { inside; };
        dnssec-validation auto;
};
`],
      ['ns1/etc/bind/named.conf.options', `options {
        directory "/var/cache/bind";

        // this server only answers for our own zones
        recursion no;
        allow-recursion { none; };
        allow-query { any; };
        allow-transfer { none; };
        listen-on { any; };
};
`],
      ['etc/unbound/unbound.conf', `server:
    interface: 0.0.0.0
    access-control: 0.0.0.0/0 refuse
    access-control: ::0/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: 192.168.0.0/16 allow
    prefetch: yes
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
`],
      ['zones/db.corp.internal', `$TTL 3600
@       IN  SOA dc01.corp.internal. hostmaster.corp.internal. (
            2024051201 7200 3600 1209600 3600 )
        IN  NS  dc01.corp.internal.
dc01    IN  A   10.0.0.10
files   IN  A   10.0.0.21
print   IN  A   10.0.0.22
`],
      ['terraform/private-dns.tf', `resource "aws_route53_zone" "internal" {
  name = "internal.example.com"

  vpc {
    vpc_id = aws_vpc.main.id
  }
}

resource "aws_route53_record" "db" {
  zone_id = aws_route53_zone.internal.zone_id
  name    = "db.internal.example.com"
  type    = "A"
  ttl     = 60
  records = ["10.0.12.20"]
}
`],
    ],
  },
  'colosseum-j-014': {
    bad: [
      ['scripts/firewall.sh', `#!/bin/sh
# Firewall for the web server
iptables -F
iptables -X
iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m state --state ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -s 198.51.100.0/24 -j ACCEPT
iptables -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT

iptables-save > /etc/iptables/rules.v4
`, 5],
      ['terraform/bastion.tf', `resource "aws_security_group" "bastion" {
  name   = "bastion"
  vpc_id = aws_vpc.main.id

  ingress {
    description      = "SSH from the office"
    from_port        = 22
    to_port          = 22
    protocol         = "tcp"
    cidr_blocks      = ["198.51.100.0/24"]
    ipv6_cidr_blocks = ["::/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`, 11],
      ['etc/sysctl.d/60-ipv6.conf', `# IPv6 settings of the web servers
net.ipv6.conf.all.disable_ipv6 = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_ra = 1
net.ipv6.conf.all.forwarding = 0
`, 4],
      ['configs/edge-rtr2.cfg', `hostname edge-rtr2
!
ipv6 unicast-routing
!
interface GigabitEthernet0/0
 ip address 192.0.2.2 255.255.255.0
 ipv6 address 2001:DB8:0:1::2/64
!
ip access-list standard MGMT
 permit 198.51.100.0 0.0.0.255
!
line vty 0 4
 access-class MGMT in
 exec-timeout 10 0
 login local
 transport input ssh
!
end
`, 13],
      ['etc/nftables.conf', `#!/usr/sbin/nft -f
flush ruleset

table ip filter {
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		ct state established,related accept
		tcp dport { 80, 443 } accept
		ip saddr 198.51.100.0/24 tcp dport 22 accept
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
	}
	chain output {
		type filter hook output priority 0; policy accept;
	}
}
`, 4],
      ['cloudformation/database.yml', `AWSTemplateFormatVersion: "2010-09-09"
Description: Database of the shop
Resources:
  DatabaseSecurityGroup:
    Type: AWS::EC2::SecurityGroup
    Properties:
      GroupDescription: Access to PostgreSQL
      VpcId: !Ref Vpc
      SecurityGroupIngress:
        - IpProtocol: tcp
          FromPort: 5432
          ToPort: 5432
          CidrIp: 10.0.0.0/16
        - IpProtocol: tcp
          FromPort: 5432
          ToPort: 5432
          CidrIpv6: ::/0
`, 17],
    ],
    good: [
      ['etc/default/ufw', `# /etc/default/ufw
#

# Set to yes to apply rules to support IPv6 (no means only IPv6 on loopback
# accepted). You will need to 'disable' and then 'enable' the firewall for
# the changes to take affect.
IPV6=no

DEFAULT_INPUT_POLICY="DROP"
DEFAULT_OUTPUT_POLICY="ACCEPT"
DEFAULT_FORWARD_POLICY="DROP"
DEFAULT_APPLICATION_POLICY="SKIP"
MANAGE_BUILTINS=no
`],
      ['scripts/firewall.sh', `#!/bin/sh
for ipt in iptables ip6tables; do
  $ipt -F
  $ipt -P INPUT DROP
  $ipt -P FORWARD DROP
  $ipt -P OUTPUT ACCEPT
  $ipt -A INPUT -i lo -j ACCEPT
  $ipt -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  $ipt -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
done

iptables -A INPUT -p tcp --dport 22 -s 198.51.100.0/24 -j ACCEPT
ip6tables -A INPUT -p ipv6-icmp -j ACCEPT
ip6tables -A INPUT -p tcp --dport 22 -s 2001:db8:10::/48 -j ACCEPT
`],
      ['etc/nftables.conf', `#!/usr/sbin/nft -f
flush ruleset

table inet filter {
	chain input {
		type filter hook input priority 0; policy drop;
		iif "lo" accept
		ct state established,related accept
		meta l4proto ipv6-icmp accept
		tcp dport { 80, 443 } accept
	}
	chain forward {
		type filter hook forward priority 0; policy drop;
	}
}
`],
      ['terraform/web.tf', `resource "aws_security_group" "web" {
  name   = "web"
  vpc_id = aws_vpc.main.id

  ingress {
    description      = "HTTPS for everyone"
    from_port        = 443
    to_port          = 443
    protocol         = "tcp"
    cidr_blocks      = ["0.0.0.0/0"]
    ipv6_cidr_blocks = ["::/0"]
  }
}
`],
      ['etc/sysctl.d/60-ipv6.conf', `# The addresses of the servers are set by hand
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.autoconf = 0
net.ipv6.conf.all.accept_redirects = 0
`],
      ['configs/edge-rtr2.cfg', `hostname edge-rtr2
!
ipv6 unicast-routing
!
ipv6 access-list MGMT6
 permit ipv6 2001:DB8:10::/48 any
!
line vty 0 4
 access-class MGMT in
 ipv6 access-class MGMT6 in
 login local
 transport input ssh
!
end
`],
    ],
  },
  'colosseum-j-015': {
    bad: [
      ['etc/bind/named.conf.options', `options {
        directory "/var/cache/bind";

        forwarders {
                192.0.2.53;
                198.51.100.53;
        };

        dnssec-validation no;

        auth-nxdomain no;    # conform to RFC1035
        listen-on-v6 { any; };
        allow-recursion { localnets; localhost; };
};
`, 9],
      ['etc/systemd/resolved.conf', `#  This file is part of systemd.
#
# See resolved.conf(5) for details.

[Resolve]
DNS=192.0.2.53 198.51.100.53
FallbackDNS=
Domains=~.
DNSSEC=no
DNSOverTLS=no
Cache=yes
`, 9],
      ['etc/bind/named.conf.local', `zone "dyn.example.com" {
        type master;
        file "/var/lib/bind/db.dyn.example.com";
        allow-update { any; };
        allow-transfer { none; };
        notify yes;
};
`, 4],
      ['admin/index.php', `<?php
require_once __DIR__ . '/../lib/session.php';

$host = gethostbyaddr($_SERVER['REMOTE_ADDR']);

// people from the office do not have to log in
if (preg_match('/\\.corp\\.example$/', $host)) {
    $_SESSION['role'] = 'admin';
}

if (($_SESSION['role'] ?? '') !== 'admin') {
    header('Location: /login.php');
    exit;
}

include 'dashboard.php';
`, 7],
      ['etc/unbound/unbound.conf.d/office.conf', `server:
    interface: 192.168.10.1
    access-control: 192.168.10.0/24 allow
    # validation gave trouble with an old zone
    module-config: "iterator"
    cache-min-ttl: 60
    prefetch: yes

forward-zone:
    name: "."
    forward-addr: 192.0.2.53
`, 5],
      ['scripts/New-DynamicZone.ps1', `param([string]$ZoneName = 'lab.corp.example')

Import-Module DnsServer

Add-DnsServerPrimaryZone -Name $ZoneName -ReplicationScope 'Forest'
Set-DnsServerPrimaryZone -Name $ZoneName -DynamicUpdate 'NonsecureAndSecure'
Set-DnsServerZoneAging -Name $ZoneName -Aging $true

Get-DnsServerZone -Name $ZoneName | Format-List
`, 6],
      ['internal/auth/trusted.go', `package auth

import (
	"net"
	"net/http"
	"strings"
)

// TrustedHost lets requests from our own machines skip the login.
func TrustedHost(r *http.Request) bool {
	ip, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return false
	}
	names, err := net.LookupAddr(ip)
	if err != nil || len(names) == 0 {
		return false
	}
	return strings.HasSuffix(names[0], ".corp.example.")
}
`, 15],
    ],
    good: [
      ['etc/bind/named.conf.options', `options {
        directory "/var/cache/bind";
        forwarders { 192.0.2.53; };
        dnssec-validation auto;
        allow-recursion { localnets; localhost; };
        listen-on-v6 { ::1; };
};
`],
      ['etc/systemd/resolved.conf', `[Resolve]
DNS=192.0.2.53#dns.example.com
Domains=~.
DNSSEC=yes
DNSOverTLS=yes
Cache=yes
`],
      ['etc/bind/named.conf.local', `zone "dyn.example.com" {
        type master;
        file "/var/lib/bind/db.dyn.example.com";
        update-policy {
                grant ddns-key zonesub ANY;
        };
        allow-transfer { none; };
};

zone "example.com" {
        type master;
        file "/etc/bind/zones/db.example.com";
        allow-update { none; };
};
`],
      ['lib/access_log.php', `<?php

function write_access_line(string $file): void
{
    $ip = $_SERVER['REMOTE_ADDR'];
    $name = gethostbyaddr($ip);

    $line = sprintf("%s %s (%s) %s\\n", date('c'), $ip, $name, $_SERVER['REQUEST_URI']);
    file_put_contents($file, $line, FILE_APPEND | LOCK_EX);
}
`],
      ['etc/unbound/unbound.conf.d/office.conf', `server:
    interface: 192.168.10.1
    access-control: 192.168.10.0/24 allow
    module-config: "validator iterator"
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    val-permissive-mode: no
    harden-dnssec-stripped: yes
`],
    ],
  },
  'colosseum-j-016': {
    bad: [
      ['etc/bird/bird.conf', `log syslog all;
router id 192.0.2.2;

protocol device {
}

protocol kernel {
    ipv4 {
        export all;
    };
}

protocol bgp transit_a {
    description "Transit A";
    local 192.0.2.2 as 64500;
    neighbor 192.0.2.1 as 64496;

    ipv4 {
        import all;
        export where source = RTS_STATIC;
    };
}
`, 19],
      ['etc/frr/frr.conf', `frr version 9.1
frr defaults traditional
hostname edge01
log syslog informational
!
router bgp 64500
 bgp router-id 192.0.2.2
 no bgp ebgp-requires-policy
 neighbor 192.0.2.1 remote-as 64496
 neighbor 192.0.2.1 description transit
 neighbor 192.0.2.1 password Example-Passw0rd-1
 !
 address-family ipv4 unicast
  network 198.51.100.0/24
 exit-address-family
exit
!
`, 8],
      ['configs/border-rtr1.cfg', `hostname border-rtr1
!
router bgp 64500
 bgp log-neighbor-changes
 neighbor 203.0.113.1 remote-as 64496
 neighbor 203.0.113.1 description Provider A
 !
 address-family ipv4
  network 198.51.100.0 mask 255.255.255.0
  neighbor 203.0.113.1 activate
  neighbor 203.0.113.1 send-community
 exit-address-family
!
ip route 198.51.100.0 255.255.255.0 Null0
`, 5],
      ['docker-compose.yml', `services:
  gobgp:
    image: osrg/gobgp:3.26
    network_mode: host
    restart: unless-stopped
    volumes:
      - ./gobgpd.toml:/etc/gobgp/gobgpd.toml:ro
    command: gobgpd -f /etc/gobgp/gobgpd.toml --api-hosts 0.0.0.0:50051

  exporter:
    image: example/bgp-exporter:latest
    depends_on:
      - gobgp
`, 8],
      ['etc/frr/route-server.conf', `frr defaults datacenter
hostname rs01
!
router bgp 64501
 bgp router-id 10.0.0.1
 neighbor CLIENTS peer-group
 neighbor CLIENTS remote-as external
 bgp listen limit 200
 bgp listen range 0.0.0.0/0 peer-group CLIENTS
 !
 address-family ipv4 unicast
  neighbor CLIENTS route-map CLIENTS-IN in
  neighbor CLIENTS route-map CLIENTS-OUT out
 exit-address-family
!
`, 9],
      ['configs/border-rtr2.cfg', `hostname border-rtr2
!
router bgp 64500
 bgp log-neighbor-changes
 bgp rpki server tcp 192.0.2.40 port 3323 refresh 600
 bgp bestpath prefix-validate allow-invalid
 neighbor 203.0.113.5 remote-as 64497
 neighbor 203.0.113.5 password 7 examplehash
 !
 address-family ipv4
  neighbor 203.0.113.5 activate
  neighbor 203.0.113.5 prefix-list FROM-PROVIDER in
  neighbor 203.0.113.5 prefix-list OUR-NETS out
 exit-address-family
!
`, 6],
    ],
    good: [
      ['etc/bird/bird.conf', `router id 192.0.2.2;

define BOGONS = [ 10.0.0.0/8+, 172.16.0.0/12+, 192.168.0.0/16+ ];

roa4 table r4;

filter transit_in {
    if net ~ BOGONS then reject;
    if roa_check(r4, net, bgp_path.last) = ROA_INVALID then reject;
    accept;
}

protocol bgp transit_a {
    local 192.0.2.2 as 64500;
    neighbor 192.0.2.1 as 64496;
    password "Example-Passw0rd-1";
    ipv4 {
        import limit 1000000 action restart;
        import filter transit_in;
        export where source = RTS_STATIC;
    };
}
`],
      ['etc/frr/frr.conf', `frr defaults traditional
hostname edge01
!
router bgp 64500
 bgp router-id 192.0.2.2
 neighbor 192.0.2.1 remote-as 64496
 neighbor 192.0.2.1 password Example-Passw0rd-1
 neighbor 192.0.2.1 ttl-security hops 1
 !
 address-family ipv4 unicast
  network 198.51.100.0/24
  neighbor 192.0.2.1 route-map TRANSIT-IN in
  neighbor 192.0.2.1 route-map TRANSIT-OUT out
  neighbor 192.0.2.1 maximum-prefix 1000000
 exit-address-family
!
ip prefix-list OUR-NETS seq 5 permit 198.51.100.0/24
!
`],
      ['configs/core-rtr1.cfg', `hostname core-rtr1
!
router bgp 64500
 bgp log-neighbor-changes
 neighbor 10.255.0.2 remote-as 64500
 neighbor 10.255.0.2 description core-rtr2, inside our own network
 neighbor 10.255.0.2 update-source Loopback0
 neighbor 10.255.0.2 password 7 examplehash
 !
 address-family ipv4
  neighbor 10.255.0.2 activate
  neighbor 10.255.0.2 next-hop-self
 exit-address-family
!
`],
      ['docker-compose.yml', `services:
  gobgp:
    image: osrg/gobgp:3.26
    network_mode: host
    volumes:
      - ./gobgpd.toml:/etc/gobgp/gobgpd.toml:ro
    command: gobgpd -f /etc/gobgp/gobgpd.toml --api-hosts 127.0.0.1:50051
`],
    ],
  },
  'colosseum-k-001': {
    bad: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
driver=nl80211
ssid=Warehouse
hw_mode=g
channel=11
auth_algs=1
# the old hand scanners only know this
wep_default_key=0
wep_key0=1234567890
ignore_broadcast_ssid=0
`, 9],
      ['src/main.cpp', `#include <WiFi.h>
#include <WebServer.h>

WebServer server(80);

void handleRoot() {
  server.send(200, "text/html", "<h1>Set up your sensor</h1>");
}

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_AP);
  WiFi.softAP("Sensor-Setup");
  Serial.println(WiFi.softAPIP());

  server.on("/", handleRoot);
  server.begin();
}

void loop() {
  server.handleClient();
}
`, 13],
      ['esphome/plug.yaml', `esphome:
  name: plug

esp8266:
  board: esp01_1m

api:
  encryption:
    key: !secret api_key

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  ap:
    ssid: "Plug Fallback Hotspot"

captive_portal:
`, 15],
      ['etc/wpa_supplicant/wpa_supplicant.conf', `ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev
update_config=1
country=US

network={
    ssid="Office"
    psk="Example-long-Passw0rd-1"
    priority=10
}

network={
    ssid="Guest"
    key_mgmt=NONE
    priority=1
}
`, 13],
      ['etc/config/wireless', `config wifi-device 'radio0'
	option type 'mac80211'
	option channel '36'
	option band '5g'
	option htmode 'VHT80'

config wifi-iface 'default_radio0'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'OpenWrt'
	option encryption 'none'
`, 12],
      ['roles/accesspoint/templates/hostapd.conf.j2', `interface={{ ap_interface }}
bridge=br0
driver=nl80211
ssid={{ ap_ssid }}
hw_mode=g
channel={{ ap_channel }}
wpa=2
wpa_key_mgmt=WPA-PSK
wpa_passphrase={{ ap_passphrase }}
wpa_pairwise=TKIP
`, 10],
      ['main/softap_main.c', `#include <string.h>
#include "esp_wifi.h"
#include "esp_event.h"

void wifi_init_softap(void)
{
    wifi_init_config_t cfg = WIFI_INIT_CONFIG_DEFAULT();
    ESP_ERROR_CHECK(esp_wifi_init(&cfg));

    wifi_config_t wifi_config = {
        .ap = {
            .ssid = "ESP-Config",
            .ssid_len = strlen("ESP-Config"),
            .channel = 1,
            .max_connection = 4,
            .authmode = WIFI_AUTH_OPEN,
        },
    };

    ESP_ERROR_CHECK(esp_wifi_set_mode(WIFI_MODE_AP));
    ESP_ERROR_CHECK(esp_wifi_set_config(WIFI_IF_AP, &wifi_config));
    ESP_ERROR_CHECK(esp_wifi_start());
}
`, 16],
    ],
    good: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
driver=nl80211
ssid=Warehouse
hw_mode=a
channel=36
auth_algs=1
wpa=2
wpa_key_mgmt=SAE WPA-PSK-SHA256
rsn_pairwise=CCMP
wpa_passphrase=Example-long-Passw0rd-1
ieee80211w=2
`],
      ['src/main.cpp', `#include <WiFi.h>
#include "secrets.h"

const char *apName = "Sensor-Setup";

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_AP);
  WiFi.softAP(apName, SETUP_PASSWORD);
  Serial.println(WiFi.softAPIP());
}

void loop() {}
`],
      ['esphome/plug.yaml', `esphome:
  name: plug

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  ap:
    ssid: "Plug Fallback Hotspot"
    password: !secret fallback_password

captive_portal:
`],
      ['etc/config/wireless', `config wifi-iface 'default_radio0'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Home'
	option encryption 'sae'
	option key 'Example-long-Passw0rd-1'
	option ieee80211w '2'
`],
      ['main/scan.c', `#include "esp_log.h"
#include "esp_wifi.h"

static const char *TAG = "scan";

static const char *auth_name(wifi_auth_mode_t mode)
{
    switch (mode) {
    case WIFI_AUTH_OPEN:
        return "open";
    case WIFI_AUTH_WEP:
        return "WEP";
    case WIFI_AUTH_WPA2_PSK:
        return "WPA2";
    case WIFI_AUTH_WPA3_PSK:
        return "WPA3";
    default:
        return "other";
    }
}

void print_ap(const wifi_ap_record_t *ap)
{
    ESP_LOGI(TAG, "%s %d %s", ap->ssid, ap->rssi, auth_name(ap->authmode));
}
`],
    ],
  },
  'colosseum-k-002': {
    bad: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
driver=nl80211
ssid=PiSpot
hw_mode=g
channel=7
wmm_enabled=0
macaddr_acl=0
auth_algs=1
ignore_broadcast_ssid=0
wpa=2
wpa_passphrase=raspberry
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
`, 11],
      ['etc/config/wireless', `config wifi-iface 'default_radio0'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Home'
	option encryption 'psk2+ccmp'
	option key 'Example-long-Passw0rd-1'
	option wps_pushbutton '1'
`, 8],
      ['etc/hostapd/office.conf', `interface=wlan1
bridge=br-office
ssid=Office
hw_mode=a
channel=44
ieee80211n=1
ieee80211ac=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=Example-long-Passw0rd-1
ieee80211w=0
`, 12],
      ['etc/wpa_supplicant/wpa_supplicant-wlan0.conf', `ctrl_interface=/run/wpa_supplicant
update_config=1

network={
    ssid="CorpNet"
    scan_ssid=1
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="anna@corp.example"
    password="Example-Passw0rd-1"
    phase2="auth=MSCHAPV2"
}
`, 8],
      ['firmware/access_point/access_point.ino', `#include <ESP8266WiFi.h>
#include <ESP8266WebServer.h>

const char *ssid = "Greenhouse";
const char *password = "12345678";

ESP8266WebServer server(80);

void setup() {
  Serial.begin(115200);
  WiFi.softAP(ssid, password);
  Serial.println(WiFi.softAPIP());
  server.on("/", []() { server.send(200, "text/plain", "Greenhouse"); });
  server.begin();
}

void loop() {
  server.handleClient();
}
`, 5],
      ['app/src/main/java/com/example/wifi/CompanyWifi.kt', `package com.example.wifi

import android.net.wifi.WifiEnterpriseConfig
import android.net.wifi.WifiNetworkSuggestion

fun companyWifi(user: String, secret: String): WifiNetworkSuggestion {
    val enterprise = WifiEnterpriseConfig().apply {
        identity = user
        password = secret
        eapMethod = WifiEnterpriseConfig.Eap.PEAP
        phase2Method = WifiEnterpriseConfig.Phase2.MSCHAPV2
        caCertificate = null
    }

    return WifiNetworkSuggestion.Builder()
        .setSsid("CorpNet")
        .setWpa2EnterpriseConfig(enterprise)
        .build()
}
`, 12],
      ['etc/hostapd/lobby.conf', `interface=wlan0
ssid=Lobby
hw_mode=g
channel=1
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
wpa_passphrase=Example-long-Passw0rd-1
ieee80211w=1
eap_server=1
wps_state=2
ap_setup_locked=0
config_methods=label display push_button keypad
`, 11],
    ],
    good: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
ssid=Office
hw_mode=a
channel=44
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
sae_password=Example-long-Passw0rd-1
ieee80211w=2
wps_state=0
`],
      ['etc/wpa_supplicant/wpa_supplicant-wlan0.conf', `ctrl_interface=/run/wpa_supplicant

network={
    ssid="CorpNet"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="anna@corp.example"
    password="Example-Passw0rd-1"
    ca_cert="/etc/ssl/certs/corp-ca.pem"
    domain_suffix_match="radius.corp.example"
    phase2="auth=MSCHAPV2"
    ieee80211w=2
}
`],
      ['etc/netplan/50-wifi.yaml', `network:
  version: 2
  renderer: networkd
  wifis:
    wlan0:
      dhcp4: true
      access-points:
        "Office":
          password: "Example-long-Passw0rd-1"
`],
      ['app/src/main/java/com/example/wifi/CompanyWifi.kt', `package com.example.wifi

import android.net.wifi.WifiEnterpriseConfig
import android.net.wifi.WifiNetworkSuggestion
import java.security.cert.X509Certificate

fun companyWifi(user: String, secret: String, ca: X509Certificate): WifiNetworkSuggestion {
    val enterprise = WifiEnterpriseConfig().apply {
        identity = user
        password = secret
        eapMethod = WifiEnterpriseConfig.Eap.PEAP
        phase2Method = WifiEnterpriseConfig.Phase2.MSCHAPV2
        caCertificate = ca
        domainSuffixMatch = "radius.corp.example"
    }

    return WifiNetworkSuggestion.Builder()
        .setSsid("CorpNet")
        .setWpa2EnterpriseConfig(enterprise)
        .build()
}
`],
      ['etc/config/wireless', `config wifi-iface 'default_radio0'
	option device 'radio0'
	option mode 'ap'
	option ssid 'Home'
	option encryption 'sae-mixed'
	option key 'Example-long-Passw0rd-1'
	option ieee80211w '1'
	option wps_pushbutton '0'
`],
    ],
  },
  'colosseum-k-004': {
    bad: [
      ['gate_receiver/gate_receiver.ino', `#include <SPI.h>
#include <LoRa.h>

const int RELAY_PIN = 4;

void setup() {
  Serial.begin(9600);
  pinMode(RELAY_PIN, OUTPUT);
  LoRa.setPins(18, 14, 26);
  if (!LoRa.begin(868E6)) {
    Serial.println("Starting LoRa failed!");
    while (1);
  }
}

void loop() {
  int packetSize = LoRa.parsePacket();
  if (packetSize) {
    String message = "";
    while (LoRa.available()) {
      message += (char)LoRa.read();
    }
    if (message == "OPEN") {
      digitalWrite(RELAY_PIN, HIGH);
      delay(1000);
      digitalWrite(RELAY_PIN, LOW);
    }
  }
}
`, 23],
      ['pump_node/pump_node.ino', `#include <SPI.h>
#include <nRF24L01.h>
#include <RF24.h>

RF24 radio(7, 8);
const byte address[6] = "00001";
const int PUMP = 3;

void setup() {
  pinMode(PUMP, OUTPUT);
  radio.begin();
  radio.openReadingPipe(0, address);
  radio.setPALevel(RF24_PA_MIN);
  radio.startListening();
}

void loop() {
  if (radio.available()) {
    int command = 0;
    radio.read(&command, sizeof(command));
    if (command == 1) {
      digitalWrite(PUMP, HIGH);
    } else {
      digitalWrite(PUMP, LOW);
    }
  }
}
`, 21],
      ['nodes/mailbox/mailbox.ino', `#include <RFM69.h>
#include <SPI.h>

#define NODEID      2
#define NETWORKID   100
#define GATEWAYID   1
#define FREQUENCY   RF69_868MHZ
#define ENCRYPTKEY  "sampleEncryptKey" // exactly the same 16 characters on all nodes

RFM69 radio;

void setup() {
  radio.initialize(FREQUENCY, NODEID, NETWORKID);
  radio.setHighPower();
  radio.encrypt(ENCRYPTKEY);
}

void loop() {
  if (digitalRead(4) == LOW) {
    radio.sendWithRetry(GATEWAYID, "MAIL", 4);
    delay(5000);
  }
}
`, 8],
      ['scripts/create_device.py', `"""Registers a field sensor in the LoRaWAN server."""
import os

import grpc
from chirpstack_api import api

channel = grpc.insecure_channel("127.0.0.1:8080")
client = api.DeviceServiceStub(channel)
auth = [("authorization", "Bearer " + os.environ["CHIRPSTACK_API_TOKEN"])]

req = api.CreateDeviceRequest()
req.device.dev_eui = "0101010101010101"
req.device.name = "field-sensor-01"
req.device.application_id = os.environ["APPLICATION_ID"]
req.device.device_profile_id = os.environ["DEVICE_PROFILE_ID"]
req.device.skip_fcnt_check = True

client.Create(req, metadata=auth)
`, 16],
      ['lorawan_node/lorawan_node.ino', `#include <lmic.h>
#include <hal/hal.h>
#include <SPI.h>

// LoRaWAN NwkSKey, network session key
static const PROGMEM u1_t NWKSKEY[16] = { 0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C };

// LoRaWAN end-device address (DevAddr)
static const u4_t DEVADDR = 0x03FF0001;

void os_getArtEui (u1_t* buf) { }
void os_getDevEui (u1_t* buf) { }
void os_getDevKey (u1_t* buf) { }

void setup() {
  os_init();
  LMIC_reset();
}

void loop() {
  os_runloop_once();
}
`, 6],
      ['nodes/garage/garage.ino', `#include <RFM69.h>
#include <SPI.h>

#define RELAY 6
RFM69 radio;

void setup() {
  pinMode(RELAY, OUTPUT);
  radio.initialize(RF69_433MHZ, 3, 100);
  radio.encrypt(NULL);
}

void loop() {
  if (radio.receiveDone()) {
    if (radio.DATALEN == 4 && strncmp((char *)radio.DATA, "OPEN", 4) == 0) {
      digitalWrite(RELAY, HIGH);
      delay(500);
      digitalWrite(RELAY, LOW);
    }
    if (radio.ACKRequested()) radio.sendACK();
  }
}
`, 10],
    ],
    good: [
      ['nodes/mailbox/mailbox.ino', `#include <RFM69.h>
#include <SPI.h>
#include "secrets.h" // RADIO_KEY, 16 random bytes

RFM69 radio;

void setup() {
  radio.initialize(RF69_868MHZ, 2, 100);
  radio.setHighPower();
  radio.encrypt(RADIO_KEY);
}

void loop() {
  if (digitalRead(4) == LOW) {
    radio.sendWithRetry(1, "MAIL", 4);
    delay(5000);
  }
}
`],
      ['weather_sender/weather_sender.ino', `#include <SPI.h>
#include <LoRa.h>
#include <DHT.h>

DHT dht(4, DHT22);

void setup() {
  Serial.begin(9600);
  dht.begin();
  LoRa.begin(868E6);
}

void loop() {
  float temperature = dht.readTemperature();
  LoRa.beginPacket();
  LoRa.print("T:");
  LoRa.print(temperature);
  LoRa.endPacket();
  delay(60000);
}
`],
      ['gate_receiver/gate_receiver.ino', `#include <SPI.h>
#include <LoRa.h>
#include "crypto.h"
#include "secrets.h"

const int RELAY_PIN = 4;
uint32_t lastCounter = 0;

void loop() {
  int size = LoRa.parsePacket();
  if (size != sizeof(Packet)) return;

  Packet packet;
  LoRa.readBytes((uint8_t *)&packet, sizeof(packet));

  // only signed and fresh orders are obeyed
  if (!hmacVerify(packet.data, sizeof(packet.data), packet.mac, GATE_KEY)) return;
  if (packet.data.counter <= lastCounter) return;
  lastCounter = packet.data.counter;

  if (packet.data.command == CMD_OPEN) {
    digitalWrite(RELAY_PIN, HIGH);
    delay(1000);
    digitalWrite(RELAY_PIN, LOW);
  }
}
`],
      ['scripts/create_device.py', `import os

import grpc
from chirpstack_api import api

channel = grpc.insecure_channel("127.0.0.1:8080")
client = api.DeviceServiceStub(channel)

req = api.CreateDeviceRequest()
req.device.dev_eui = "0101010101010101"
req.device.name = "field-sensor-01"
req.device.skip_fcnt_check = False
client.Create(req, metadata=[("authorization", "Bearer " + os.environ["CHIRPSTACK_API_TOKEN"])])
`],
    ],
  },
  'colosseum-k-005': {
    bad: [
      ['gate/gate.ino', `#include <RCSwitch.h>

#define RELAY_PIN 5
RCSwitch mySwitch = RCSwitch();

void setup() {
  Serial.begin(9600);
  pinMode(RELAY_PIN, OUTPUT);
  mySwitch.enableReceive(digitalPinToInterrupt(2));
}

void loop() {
  if (mySwitch.available()) {
    unsigned long value = mySwitch.getReceivedValue();
    if (value == 5592332) {
      digitalWrite(RELAY_PIN, HIGH);  // open the gate
      delay(800);
      digitalWrite(RELAY_PIN, LOW);
    }
    mySwitch.resetAvailable();
  }
}
`, 15],
      ['subghz/garage.sub', `Filetype: Flipper SubGhz Key File
Version: 1
Frequency: 433920000
Preset: FuriHalSubGhzPresetOok650Async
Protocol: Princeton
Bit: 24
Key: 00 00 00 00 00 95 D5 D4
TE: 400
`, 5],
      ['homeassistant/automations.yaml', `- id: garage_remote
  alias: Garage remote opens the door
  trigger:
    - platform: mqtt
      topic: tele/rfbridge/RESULT
  condition:
    - condition: template
      value_template: "{{ trigger.payload_json.RfReceived.Data == 'A1B2C3' }}"
  action:
    - service: cover.open_cover
      target:
        entity_id: cover.garage_door
  mode: single
`, 8],
      ['esphome/gate.yaml', `esphome:
  name: gate

esp32:
  board: esp32dev

remote_receiver:
  pin: GPIO4
  dump: rc_switch

switch:
  - platform: gpio
    pin: GPIO12
    id: gate_relay

binary_sensor:
  - platform: remote_receiver
    name: "Gate remote"
    rc_switch_raw:
      code: "010101010101110100001100"
      protocol: 1
    on_press:
      - switch.turn_on: gate_relay
      - delay: 500ms
      - switch.turn_off: gate_relay
`, 20],
      ['rf/front_door.py', `#!/usr/bin/env python3
import time

from rpi_rf import RFDevice

from door import open_door

REMOTE_CODE = 1381717

rfdevice = RFDevice(27)
rfdevice.enable_rx()
timestamp = None

try:
    while True:
        if rfdevice.rx_code_timestamp != timestamp:
            timestamp = rfdevice.rx_code_timestamp
            if rfdevice.rx_code == REMOTE_CODE:
                open_door()
        time.sleep(0.01)
finally:
    rfdevice.cleanup()
`, 18],
    ],
    good: [
      ['lamps/lamps.ino', `#include <RCSwitch.h>

RCSwitch mySwitch = RCSwitch();

void setup() {
  mySwitch.enableTransmit(10);
  mySwitch.setPulseLength(320);
}

void loop() {
  // the lamp in the living room
  mySwitch.send(5393, 24);
  delay(60000);
  mySwitch.send(5396, 24);
  delay(60000);
}
`],
      ['gate/gate.ino', `#include <RFM69.h>
#include "rolling_code.h"
#include "secrets.h"

#define RELAY_PIN 5
RFM69 radio;
RollingCode remote(REMOTE_KEY);

void loop() {
  if (!radio.receiveDone()) return;

  // every press uses a new code; an old one is refused
  if (remote.verify(radio.DATA, radio.DATALEN)) {
    digitalWrite(RELAY_PIN, HIGH);
    delay(800);
    digitalWrite(RELAY_PIN, LOW);
  }
}
`],
      ['homeassistant/automations.yaml', `- id: doorbell
  alias: Doorbell rings
  trigger:
    - platform: mqtt
      topic: tele/rfbridge/RESULT
  condition:
    - condition: template
      value_template: "{{ trigger.payload_json.RfReceived.Data == 'D4E5F6' }}"
  action:
    - service: notify.family
      data:
        message: Somebody is at the front door
`],
      ['infrared/tv.ir', `Filetype: IR signals file
Version: 1
#
name: Power
type: parsed
protocol: NEC
address: 04 00 00 00
command: 08 00 00 00
`],
      ['weather/read_sensor.py', `import json
import subprocess


def readings():
    proc = subprocess.Popen(["rtl_433", "-R", "12", "-F", "json"], stdout=subprocess.PIPE, text=True)
    for line in proc.stdout:
        event = json.loads(line)
        if event.get("model") == "Oregon-THGR122N":
            yield event["temperature_C"], event["humidity"]


for temperature, humidity in readings():
    print(f"{temperature:.1f} C, {humidity} %")
`],
    ],
  },
  'colosseum-k-006': {
    bad: [
      ['templates/register.html', `{% extends "base.html" %}
{% block content %}
<h1>Create an account</h1>
<form method="post" action="{{ url_for('register') }}">
  <label for="email">Email</label>
  <input type="email" id="email" name="email" required>

  <label for="password">Password</label>
  <input type="text" id="password" name="password" required>

  <button type="submit">Create account</button>
</form>
{% endblock %}
`, 9],
      ['scripts/setup-db.sh', `#!/usr/bin/env bash
set -euo pipefail

read -p "Database host: " DB_HOST
read -p "Database user: " DB_USER
read -p "Database password: " DB_PASSWORD

mysql -h "$DB_HOST" -u "$DB_USER" --password="$DB_PASSWORD" < schema.sql
echo "Done."
`, 6],
      ['tools/login.py', `import requests


def main():
    username = input("Username: ")
    password = input("Password: ")

    response = requests.post(
        "https://api.example.com/login",
        json={"username": username, "password": password},
        timeout=10,
    )
    response.raise_for_status()
    print("Signed in as", username)


if __name__ == "__main__":
    main()
`, 6],
      ['Sources/App/LoginView.swift', `import SwiftUI

struct LoginView: View {
    @State private var email = ""
    @State private var password = ""

    var body: some View {
        Form {
            TextField("Email", text: $email)
                .textContentType(.username)
            TextField("Password", text: $password)
            Button("Sign in") {
                signIn()
            }
        }
    }

    private func signIn() {
        Session.shared.signIn(email: email, password: password)
    }
}
`, 11],
      ['keypad_lock/keypad_lock.ino', `#include <Keypad.h>
#include <LiquidCrystal_I2C.h>

LiquidCrystal_I2C lcd(0x27, 16, 2);
extern Keypad keypad;
String enteredPin = "";

void loop() {
  char key = keypad.getKey();
  if (!key) return;

  enteredPin += key;
  lcd.setCursor(0, 1);
  lcd.print(enteredPin);

  if (enteredPin.length() == 4) {
    checkPin(enteredPin);
    enteredPin = "";
  }
}
`, 14],
      ['src/screens/LoginScreen.tsx', `import React, { useState } from 'react';
import { Button, TextInput, View } from 'react-native';
import { signIn } from '../api';

export function LoginScreen() {
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');

  return (
    <View>
      <TextInput placeholder="Email" value={email} onChangeText={setEmail} autoCapitalize="none" />
      <TextInput placeholder="Password" value={password} onChangeText={setPassword} />
      <Button title="Sign in" onPress={() => signIn(email, password)} />
    </View>
  );
}
`, 12],
      ['src/wallet/BackupPage.jsx', `import { useWallet } from './context';

export default function BackupPage() {
  const { mnemonic, confirmBackup } = useWallet();

  return (
    <section>
      <h2>Your recovery phrase</h2>
      <p>Write these words down and keep them safe.</p>
      <p className="phrase">{mnemonic}</p>
      <button onClick={confirmBackup}>I wrote it down</button>
    </section>
  );
}
`, 10],
    ],
    good: [
      ['templates/register.html', `<form method="post" action="/register">
  <label for="username">User name</label>
  <input type="text" id="username" name="username" required>

  <label for="password">Password</label>
  <input type="password" id="password" name="password" autocomplete="new-password" required>

  <label for="password-hint">Password hint</label>
  <input type="text" id="password-hint" name="password_hint">

  <button type="submit">Create account</button>
</form>
`],
      ['scripts/setup-db.sh', `#!/usr/bin/env bash
set -euo pipefail

read -r -p "Database user: " DB_USER
read -r -s -p "Database password: " DB_PASSWORD
echo

mysql -u "$DB_USER" --password="$DB_PASSWORD" < schema.sql
`],
      ['tools/login.py', `import getpass

import requests


def main():
    username = input("Username: ")
    password = getpass.getpass("Password: ")

    response = requests.post(
        "https://api.example.com/login",
        json={"username": username, "password": password},
        timeout=10,
    )
    response.raise_for_status()
    print("Your password is correct, welcome", username)


if __name__ == "__main__":
    main()
`],
      ['Sources/App/LoginView.swift', `import SwiftUI

struct LoginView: View {
    @State private var email = ""
    @State private var password = ""

    var body: some View {
        Form {
            TextField("Email", text: $email)
            SecureField("Password", text: $password)
                .textContentType(.password)
            Button("Sign in") { }
        }
    }
}
`],
      ['src/components/PasswordField.tsx', `import { useState } from 'react';

type Props = { value: string; onChange: (value: string) => void };

export function PasswordField({ value, onChange }: Props) {
  const [visible, setVisible] = useState(false);

  return (
    <div>
      <input
        type={visible ? 'text' : 'password'}
        name="password"
        value={value}
        onChange={(event) => onChange(event.target.value)}
      />
      <button type="button" onClick={() => setVisible(!visible)}>
        {visible ? 'Hide password' : 'Show password'}
      </button>
    </div>
  );
}
`],
    ],
  },
  'colosseum-k-007': {
    bad: [
      ['ground/src/commander.c', `#include <csp/csp.h>
#include <stdio.h>

#define OBC_ADDR 1
#define CMD_PORT 10

int send_command(const void *data, uint16_t length)
{
    csp_conn_t *conn = csp_connect(CSP_PRIO_NORM, OBC_ADDR, CMD_PORT, 1000, CSP_O_NONE);
    if (conn == NULL) {
        printf("no connection\\n");
        return -1;
    }

    csp_packet_t *packet = csp_buffer_get(length);
    memcpy(packet->data, data, length);
    packet->length = length;
    csp_send(conn, packet);
    csp_close(conn);
    return 0;
}
`, 9],
      ['mission_defs/cpu1_cfe_es_startup.scr', `CFE_LIB, cfe_assert,  CFE_Assert_LibInit, ASSERT_LIB,    0,   0,     0x0, 0;
CFE_LIB, sample_lib,  SAMPLE_LIB_Init,    SAMPLE_LIB,    0,   0,     0x0, 0;
CFE_APP, sch_lab,     SCH_LAB_AppMain,    SCH_LAB_APP,   80,  16384, 0x0, 0;
CFE_APP, ci_lab,      CI_LAB_AppMain,     CI_LAB_APP,    60,  16384, 0x0, 0;
CFE_APP, radio_app,   RADIO_AppMain,      RADIO_APP,     70,  16384, 0x0, 0;
!
! Startup script fields:
! 1. Object Type      -- CFE_APP for an Application, or CFE_LIB for a library.
`, 4],
      ['cosmos/.env', `OPENC3_TAG=5.16.2
OPENC3_NAMESPACE=openc3inc
OPENC3_REDIS_HOSTNAME=openc3-redis
OPENC3_REDIS_PORT=6379
OPENC3_REDIS_USERNAME=openc3
OPENC3_REDIS_PASSWORD=openc3password
OPENC3_SCOPE=DEFAULT
OPENC3_CLOUD=local
`, 6],
      ['yamcs/etc/security.yaml', `# Security of the mission control server
authModules:
  - class: org.yamcs.security.DirectoryAuthModule

# people who are not signed in
guest:
  username: guest
  displayName: Guest
  superuser: true
`, 9],
      ['flight/CMakeLists.txt', `cmake_minimum_required(VERSION 3.20)
project(cubesat C)

set(CSP_USE_RDP ON CACHE BOOL "" FORCE)
set(CSP_USE_HMAC OFF CACHE BOOL "" FORCE)
set(CSP_USE_PROMISC OFF CACHE BOOL "" FORCE)
add_subdirectory(lib/libcsp)

add_executable(obc src/main.c src/commands.c)
target_link_libraries(obc PRIVATE csp)
`, 5],
    ],
    good: [
      ['ground/src/commander.c', `#include <csp/csp.h>
#include <csp/crypto/csp_hmac.h>

#include "keys.h"

int open_link(void)
{
    csp_hmac_set_key(link_key, sizeof(link_key));

    csp_conn_t *conn = csp_connect(CSP_PRIO_NORM, 1, 10, 1000, CSP_O_HMAC | CSP_O_CRC32);
    if (conn == NULL) {
        return -1;
    }
    csp_close(conn);
    return 0;
}
`],
      ['yamcs/etc/security.yaml', `authModules:
  - class: org.yamcs.security.DirectoryAuthModule

guest:
  username: guest
  displayName: Guest
  superuser: false
  privileges:
    ReadParameter: []
`],
      ['cosmos/.env', `OPENC3_TAG=5.16.2
OPENC3_NAMESPACE=openc3inc
OPENC3_REDIS_HOSTNAME=openc3-redis
OPENC3_REDIS_USERNAME=openc3
OPENC3_REDIS_PASSWORD=\${REDIS_SECRET}
OPENC3_BUCKET_PASSWORD=\${BUCKET_SECRET}
OPENC3_SERVICE_PASSWORD=\${SERVICE_SECRET}
`],
      ['mission_defs/cpu1_cfe_es_startup.scr', `CFE_LIB, crypto_lib,  Crypto_Init,        CRYPTO_LIB,    0,   0,     0x0, 0;
CFE_APP, sch,         SCH_AppMain,        SCH_APP,       80,  16384, 0x0, 0;
CFE_APP, ci,          CI_AppMain,         CI_APP,        60,  16384, 0x0, 0;
CFE_APP, to,          TO_AppMain,         TO_APP,        70,  16384, 0x0, 0;
CFE_APP, radio_app,   RADIO_AppMain,      RADIO_APP,     70,  16384, 0x0, 0;
!
! The lab apps are only used on the bench and are not loaded here
`],
    ],
  },
  'colosseum-k-008': {
    bad: [
      ['etc/systemd/system/rtl_tcp.service', `[Unit]
Description=RTL-SDR server
After=network.target

[Service]
Type=simple
User=rtl
ExecStart=/usr/bin/rtl_tcp -a 0.0.0.0 -p 1234 -s 2048000
Restart=always

[Install]
WantedBy=multi-user.target
`, 8],
      ['etc/default/gpsd', `# Default settings for the gpsd init script and the hotplug wrapper.

# Start the gpsd daemon automatically at boot time
START_DAEMON="true"

# Use USB hotplugging to add new USB devices automatically to the daemon
USBAUTO="true"

DEVICES="/dev/ttyAMA0"

# Other options you want to pass to gpsd
GPSD_OPTIONS="-n -G"
`, 12],
      ['docker-compose.yml', `services:
  dump1090:
    image: example/dump1090:latest
    restart: unless-stopped
    devices:
      - /dev/bus/usb
    command: dump1090 --net --net-bind-address 0.0.0.0 --net-ro-port 30002 --net-sbs-port 30003 --quiet
    ports:
      - "30002:30002"
      - "30003:30003"
`, 7],
      ['scripts/start-station.sh', `#!/bin/bash
# Starts the radio programs of the club station

export HAMLIB=/usr/local

rigctld -m 3073 -r /dev/ttyUSB0 -s 19200 -T 0.0.0.0 -t 4532 &
sleep 2

wsjtx &
wait
`, 6],
      ['flowgraphs/fm_receiver.py', `#!/usr/bin/env python3
import threading
from xmlrpc.server import SimpleXMLRPCServer

from gnuradio import analog, gr


class fm_receiver(gr.top_block):
    def __init__(self):
        gr.top_block.__init__(self, "FM Receiver")
        self.freq = 100e6

        self.xmlrpc_server_0 = SimpleXMLRPCServer(('0.0.0.0', 8080), allow_none=True)
        self.xmlrpc_server_0.register_instance(self)
        self.xmlrpc_server_0_thread = threading.Thread(target=self.xmlrpc_server_0.serve_forever)
        self.xmlrpc_server_0_thread.daemon = True
        self.xmlrpc_server_0_thread.start()

    def set_freq(self, freq):
        self.freq = freq
`, 13],
      ['etc/systemd/system/soapyremote.service', `[Unit]
Description=Remote access to the radio
After=network-online.target

[Service]
ExecStart=/usr/local/bin/SoapySDRServer --bind="0.0.0.0:55132"
Restart=on-failure
KillMode=process

[Install]
WantedBy=multi-user.target
`, 6],
    ],
    good: [
      ['etc/systemd/system/rtl_tcp.service', `[Unit]
Description=RTL-SDR server, reached through an SSH tunnel
After=network.target

[Service]
User=rtl
ExecStart=/usr/bin/rtl_tcp -a 127.0.0.1 -p 1234 -s 2048000
Restart=always

[Install]
WantedBy=multi-user.target
`],
      ['etc/default/gpsd', `START_DAEMON="true"
USBAUTO="false"
DEVICES="/dev/ttyAMA0 /dev/pps0"
# -G would open gpsd to the whole network
GPSD_OPTIONS="-n"
`],
      ['docker-compose.yml', `services:
  dump1090:
    image: example/dump1090:latest
    devices:
      - /dev/bus/usb
    command: dump1090 --net --net-bind-address 127.0.0.1 --quiet
    network_mode: host

  web:
    image: nginx:1.27
    ports:
      - "0.0.0.0:443:443"
`],
      ['flowgraphs/fm_receiver.py', `import threading
from xmlrpc.server import SimpleXMLRPCServer

from gnuradio import gr


class fm_receiver(gr.top_block):
    def __init__(self):
        gr.top_block.__init__(self, "FM Receiver")
        self.xmlrpc_server_0 = SimpleXMLRPCServer(('localhost', 8080), allow_none=True)
        self.xmlrpc_server_0.register_instance(self)
        threading.Thread(target=self.xmlrpc_server_0.serve_forever, daemon=True).start()
`],
    ],
  },
  'colosseum-k-009': {
    bad: [
      ['src/services/otp.js', `const twilio = require('twilio');

const client = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);

async function sendLoginCode(user, code) {
  await client.messages.create({
    body: \`Your login code is \${code}. It is valid for 10 minutes.\`,
    from: process.env.TWILIO_FROM,
    to: user.phone,
  });
}

module.exports = { sendLoginCode };
`, 7],
      ['accounts/reset.py', `import secrets

import boto3

sns = boto3.client("sns", region_name="eu-west-1")


def reset_password(user):
    password = secrets.token_urlsafe(9)
    user.set_password(password)
    user.save()

    sns.publish(
        PhoneNumber=user.phone_number,
        Message=f"Your new password is {password}",
    )
`, 15],
      ['terraform/cognito.tf', `resource "aws_cognito_user_pool" "customers" {
  name              = "customers"
  mfa_configuration = "ON"

  sms_authentication_message = "Your sign-in code is {####}"

  sms_configuration {
    external_id    = "customers"
    sns_caller_arn = aws_iam_role.cognito_sms.arn
  }

  password_policy {
    minimum_length = 12
  }
}
`, 5],
      ['config/settings.py', `INSTALLED_APPS = [
    "django.contrib.admin",
    "django.contrib.auth",
    "django_otp",
    "django_otp.plugins.otp_static",
    "django_otp.plugins.otp_totp",
    "two_factor",
    "two_factor.plugins.phonenumber",
]

LOGIN_URL = "two_factor:login"
TWO_FACTOR_SMS_GATEWAY = "two_factor.gateways.twilio.gateway.Twilio"
TWO_FACTOR_REMEMBER_COOKIE_AGE = 60 * 60 * 24
`, 12],
      ['app/Services/WelcomeSms.php', `<?php

namespace App\\Services;

use Twilio\\Rest\\Client;

class WelcomeSms
{
    public function __construct(private Client $twilio) {}

    public function send(string $phone, string $username, string $password): void
    {
        $this->twilio->messages->create($phone, [
            'from' => config('services.twilio.from'),
            'body' => "Welcome! Your user name is $username and your password is $password",
        ]);
    }
}
`, 15],
      ['remote_station/remote_station.ino', `#include <IridiumSBD.h>

#define IridiumSerial Serial3
IridiumSBD modem(IridiumSerial);

void sendAccessCode(const String &accessCode) {
  String text = "Station door code: " + accessCode;
  int err = modem.sendSBDText(text.c_str());
  if (err != ISBD_SUCCESS) {
    Serial.print("sendSBDText failed: error ");
    Serial.println(err);
  }
}

void setup() {
  Serial.begin(115200);
  IridiumSerial.begin(19200);
  modem.begin();
}

void loop() {}
`, 8],
    ],
    good: [
      ['src/services/notify.js', `const twilio = require('twilio');

const client = twilio(process.env.TWILIO_ACCOUNT_SID, process.env.TWILIO_AUTH_TOKEN);

async function sendDeliveryNotice(order) {
  await client.messages.create({
    body: \`Your order \${order.number} will arrive today between \${order.from} and \${order.to}.\`,
    from: process.env.TWILIO_FROM,
    to: order.phone,
  });
}

async function sendPasswordChanged(user) {
  await client.messages.create({
    body: 'Your password was changed. Was this not you? Call us right away.',
    from: process.env.TWILIO_FROM,
    to: user.phone,
  });
}

module.exports = { sendDeliveryNotice, sendPasswordChanged };
`],
      ['src/services/totp.js', `const { authenticator } = require('otplib');

function verifyLoginCode(user, code) {
  return authenticator.check(code, user.totpSecret);
}

function createSecret(user) {
  const secret = authenticator.generateSecret();
  return { secret, url: authenticator.keyuri(user.email, 'Shop', secret) };
}

module.exports = { verifyLoginCode, createSecret };
`],
      ['terraform/cognito.tf', `resource "aws_cognito_user_pool" "customers" {
  name              = "customers"
  mfa_configuration = "ON"

  software_token_mfa_configuration {
    enabled = true
  }

  password_policy {
    minimum_length = 12
  }
}
`],
      ['config/settings.py', `INSTALLED_APPS = [
    "django.contrib.auth",
    "django_otp",
    "django_otp.plugins.otp_static",
    "django_otp.plugins.otp_totp",
    "two_factor",
    "two_factor.plugins.webauthn",
]

LOGIN_URL = "two_factor:login"
TWO_FACTOR_WEBAUTHN_RP_NAME = "Shop"
`],
      ['remote_station/remote_station.ino', `#include <IridiumSBD.h>

IridiumSBD modem(Serial3);

void sendReading(float temperature, float voltage) {
  char text[40];
  snprintf(text, sizeof(text), "T=%.1f V=%.2f", temperature, voltage);
  int err = modem.sendSBDText(text);
  if (err != ISBD_SUCCESS) {
    Serial.println(err);
  }
}
`],
    ],
  },
  'colosseum-k-010': {
    bad: [
      ['tracker/ais_listener.py', `"""Puts the ships in range on the map."""
import socket

from pyais import decode

from .map import update_ship

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 10110))

while True:
    data, _ = sock.recvfrom(1024)
    for line in data.splitlines():
        message = decode(line).asdict()
        if "lat" in message:
            update_ship(message["mmsi"], message["lat"], message["lon"])
`, 9],
      ['traccar/conf/traccar.xml', `<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE properties SYSTEM 'http://java.sun.com/dtd/properties.dtd'>
<properties>
    <entry key='database.driver'>org.h2.Driver</entry>
    <entry key='database.url'>jdbc:h2:./data/database</entry>
    <entry key='database.user'>sa</entry>
    <entry key='database.registerUnknown'>true</entry>
    <entry key='web.port'>8082</entry>
</properties>
`, 7],
      ['boat/position.py', `import pynmea2
import serial

port = serial.Serial("/dev/ttyUSB0", 4800, timeout=1)


def positions():
    while True:
        line = port.readline().decode("ascii", errors="replace").strip()
        if not line.startswith("$GP"):
            continue
        message = pynmea2.parse(line, check=False)
        if message.sentence_type == "RMC":
            yield message.latitude, message.longitude
`, 12],
      ['scripts/start-adsb.sh', `#!/bin/sh
# Feeds the map with the aircraft around the airfield
cd /opt/dump1090 || exit 1

exec ./dump1090 --net --net-bind-address 127.0.0.1 --no-crc-check --quiet
`, 5],
      ['server/ais.js', `const dgram = require('node:dgram');
const { AisDecode } = require('ggencoder');
const { saveShip } = require('./store');

const server = dgram.createSocket('udp4');

server.on('message', (data) => {
  for (const line of data.toString('ascii').split('\\n')) {
    const ship = new AisDecode(line.trim());
    if (ship.valid) saveShip(ship.mmsi, ship.lat, ship.lon);
  }
});

server.bind(10110);
`, 14],
    ],
    good: [
      ['tracker/ais_listener.py', `import socket

from pyais import decode

from .map import update_ship

# the receiver runs on this machine
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 10110))

while True:
    data, _ = sock.recvfrom(1024)
    message = decode(data).asdict()
    if "lat" in message:
        update_ship(message["mmsi"], message["lat"], message["lon"])
`],
      ['traccar/conf/traccar.xml', `<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE properties SYSTEM 'http://java.sun.com/dtd/properties.dtd'>
<properties>
    <entry key='database.driver'>org.postgresql.Driver</entry>
    <entry key='database.url'>jdbc:postgresql://db:5432/traccar</entry>
    <entry key='database.registerUnknown'>false</entry>
    <entry key='web.port'>8082</entry>
</properties>
`],
      ['boat/position.py', `import pynmea2
import serial

port = serial.Serial("/dev/ttyUSB0", 4800, timeout=1)


def positions():
    while True:
        line = port.readline().decode("ascii", errors="replace").strip()
        try:
            message = pynmea2.parse(line, check=True)
        except pynmea2.ParseError:
            continue
        if message.sentence_type == "RMC":
            yield message.latitude, message.longitude
`],
      ['scripts/start-adsb.sh', `#!/bin/sh
cd /opt/dump1090 || exit 1

exec ./dump1090 --net --net-bind-address 127.0.0.1 --fix --quiet
`],
    ],
  },
  'colosseum-k-011': {
    bad: [
      ['mosquitto/config/mosquitto.conf', `persistence true
persistence_location /mosquitto/data/
log_dest file /mosquitto/log/mosquitto.log

listener 1883 0.0.0.0
allow_anonymous true
`, 6],
      ['docker-compose.yml', `services:
  mqtt:
    image: eclipse-mosquitto:2
    command: mosquitto -c /mosquitto-no-auth.conf
    ports:
      - "1883:1883"

  influxdb:
    image: influxdb:2.7
    volumes:
      - influx:/var/lib/influxdb2

volumes:
  influx:
`, 4],
      ['mosquitto/config/acl.conf', `# the hub may see everything
user hub
topic readwrite #

# every other device
user sensor
topic readwrite #
`, 7],
      ['zigbee2mqtt/configuration.yaml', `homeassistant: true
permit_join: true
mqtt:
  base_topic: zigbee2mqtt
  server: mqtt://localhost
serial:
  port: /dev/ttyACM0
frontend:
  port: 8080
  auth_token: !secret auth_token
advanced:
  network_key: !secret network_key
`, 2],
      ['meter/publish.py', `import json
import os

import paho.mqtt.client as mqtt

from .reader import read_meter

client = mqtt.Client(mqtt.CallbackAPIVersion.VERSION2, client_id="meter-01")
client.username_pw_set(os.environ["MQTT_USER"], os.environ["MQTT_PASSWORD"])
client.connect("mqtt.example.com", 1883, 60)
client.loop_start()

for reading in read_meter():
    client.publish("meters/01/usage", json.dumps(reading), qos=1)
`, 10],
      ['emqx/docker-compose.yml', `version: "3"
services:
  emqx:
    image: emqx/emqx:4.4.19
    environment:
      - EMQX_NAME=emqx
      - EMQX_ALLOW_ANONYMOUS=true
    ports:
      - "1883:1883"
      - "8083:8083"
      - "18083:18083"
`, 7],
    ],
    good: [
      ['mosquitto/config/mosquitto.conf', `persistence true
persistence_location /mosquitto/data/

listener 8883
cafile /mosquitto/certs/ca.crt
certfile /mosquitto/certs/server.crt
keyfile /mosquitto/certs/server.key

allow_anonymous false
password_file /mosquitto/config/passwd
acl_file /mosquitto/config/acl.conf
`],
      ['mosquitto/config/acl.conf', `user hub
topic readwrite home/#

pattern readwrite devices/%u/#
pattern read $SYS/broker/uptime
`],
      ['zigbee2mqtt/configuration.yaml', `homeassistant: true
permit_join: false
mqtt:
  base_topic: zigbee2mqtt
  server: mqtts://broker.example.com:8883
  user: !secret mqtt_user
  password: !secret mqtt_password
serial:
  port: /dev/ttyACM0
frontend:
  host: 127.0.0.1
  port: 8080
  auth_token: !secret auth_token
advanced:
  network_key: GENERATE
`],
      ['meter/publish.py', `import os

import paho.mqtt.client as mqtt

client = mqtt.Client(client_id="meter-01")
client.username_pw_set(os.environ["MQTT_USER"], os.environ["MQTT_PASSWORD"])
client.tls_set(ca_certs="/etc/ssl/certs/corp-ca.pem")
client.connect("mqtt.example.com", 8883, 60)
client.loop_forever()
`],
    ],
  },
  'colosseum-k-012': {
    bad: [
      ['homeassistant/automations.yaml', `- id: unlock_when_home
  alias: Unlock the front door when I come home
  trigger:
    - platform: zone
      entity_id: person.anna
      zone: zone.home
      event: enter
  condition: []
  action:
    - service: lock.unlock
      target:
        entity_id: lock.front_door
  mode: single
`, 10],
      ['etc/chrony/chrony.conf', `# Time comes from the satellite receiver on the roof
refclock SHM 0 refid GPS precision 1e-1 offset 0.2 delay 0.2

driftfile /var/lib/chrony/drift
makestep 1.0 3
rtcsync
allow 192.168.10.0/24
`, 2],
      ['src/attendance/clockIn.js', `import { getDistance } from 'geolib';
import { api } from '../api';

const OFFICE = { latitude: 52.0, longitude: 4.3 };

export function clockInButton(employee) {
  navigator.geolocation.getCurrentPosition(async ({ coords }) => {
    const distance = getDistance(coords, OFFICE);

    if (distance < 100) {
      await api.post('/attendance/clock-in', { employee: employee.id, at: new Date() });
    } else {
      alert('You are not at the office.');
    }
  });
}
`, 10],
      ['bike_lock/bike_lock.ino', `#include <TinyGPS++.h>
#include <Servo.h>

const double HOME_LAT = 52.000000;
const double HOME_LNG = 4.300000;

TinyGPSPlus gps;
Servo lock;

void loop() {
  while (Serial1.available()) {
    gps.encode(Serial1.read());
  }

  if (gps.location.isUpdated()) {
    double meters = TinyGPSPlus::distanceBetween(
        gps.location.lat(), gps.location.lng(), HOME_LAT, HOME_LNG);
    if (meters < 20) {
      lock.write(90);  // unlock
    } else {
      lock.write(0);
    }
  }
}
`, 18],
      ['app/src/main/java/com/example/home/GeofenceReceiver.kt', `package com.example.home

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.google.android.gms.location.Geofence
import com.google.android.gms.location.GeofencingEvent

class GeofenceReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val event = GeofencingEvent.fromIntent(intent) ?: return
        if (event.hasError()) return

        if (event.geofenceTransition == Geofence.GEOFENCE_TRANSITION_ENTER) {
            DoorLock(context).unlock()
        }
    }
}
`, 14],
      ['etc/ntp.conf', `driftfile /var/lib/ntp/ntp.drift

# GPS receiver on the first serial port
server 127.127.20.0 mode 17 minpoll 4 prefer
fudge 127.127.20.0 flag1 1 flag3 1 refid GPS

restrict default kod nomodify notrap nopeer noquery
restrict 127.0.0.1
`, 4],
    ],
    good: [
      ['homeassistant/automations.yaml', `- id: lights_when_home
  alias: Lights on when I come home
  trigger:
    - platform: zone
      entity_id: person.anna
      zone: zone.home
      event: enter
  action:
    - service: light.turn_on
      target:
        entity_id: light.hallway

- id: lock_at_night
  alias: Lock the door at night
  trigger:
    - platform: time
      at: "23:00:00"
  action:
    - service: lock.lock
      target:
        entity_id: lock.front_door
`],
      ['etc/chrony/chrony.conf', `# Satellite receiver, watched by four other clocks
refclock SHM 0 refid GPS precision 1e-1 offset 0.2 delay 0.2
server 192.0.2.123 iburst
server 198.51.100.123 iburst
pool pool.ntp.org iburst maxsources 4
minsources 3

driftfile /var/lib/chrony/drift
makestep 1.0 3
rtcsync
`],
      ['src/stores/nearest.js', `import { getDistance } from 'geolib';
import stores from './stores.json';

export function showNearestStore(render) {
  navigator.geolocation.getCurrentPosition(({ coords }) => {
    const sorted = stores
      .map((store) => ({ ...store, distance: getDistance(coords, store) }))
      .sort((a, b) => a.distance - b.distance);

    if (sorted[0].distance < 50000) {
      render(sorted[0]);
    }
  });
}
`],
      ['logger/logger.ino', `#include <TinyGPS++.h>
#include <SD.h>

TinyGPSPlus gps;

void loop() {
  while (Serial1.available()) {
    gps.encode(Serial1.read());
  }
  if (gps.location.isUpdated()) {
    File file = SD.open("track.csv", FILE_WRITE);
    file.print(gps.location.lat(), 6);
    file.print(",");
    file.println(gps.location.lng(), 6);
    file.close();
  }
}
`],
    ],
  },
  'colosseum-s-004': {
    bad: [
      ['etc/asterisk/sip.conf', `[general]
context=public
allowguest=yes
udpbindaddr=0.0.0.0
tcpenable=no
srvlookup=yes
alwaysauthreject=yes

[office-phone](!)
type=friend
host=dynamic
context=internal
`, 3],
      ['etc/asterisk/pjsip.conf', `[transport-udp]
type=transport
protocol=udp
bind=0.0.0.0

[101]
type=endpoint
context=internal
disallow=all
allow=ulaw
auth=101
aors=101

[101]
type=auth
auth_type=userpass
username=101
password=101

[101]
type=aor
max_contacts=1
`, 18],
      ['etc/asterisk/extensions.conf', `[general]
static=yes
writeprotect=no

[default]
exten => 100,1,Dial(PJSIP/100,20)
 same => n,Hangup()

; call out over the trunk
exten => _9X.,1,Dial(PJSIP/\${EXTEN:1}@provider)
 same => n,Hangup()

[internal]
include => default
`, 10],
      ['etc/asterisk/manager.conf', `[general]
enabled = yes
port = 5038
bindaddr = 0.0.0.0

[admin]
secret = amp111
deny=0.0.0.0/0.0.0.0
permit=127.0.0.1/255.255.255.0
read = system,call,log,verbose,command,agent,user,config
write = system,call,log,verbose,command,agent,user,config
`, 7],
      ['freeswitch/conf/vars.xml', `<include>
  <!-- Preprocessor Variables -->
  <X-PRE-PROCESS cmd="set" data="default_password=1234"/>
  <X-PRE-PROCESS cmd="set" data="sound_prefix=$\${sounds_dir}/en/us/callie"/>
  <X-PRE-PROCESS cmd="set" data="domain=$\${local_ip_v4}"/>
  <X-PRE-PROCESS cmd="set" data="domain_name=$\${domain}"/>
  <X-PRE-PROCESS cmd="set" data="internal_auth_calls=true"/>
</include>
`, 3],
      ['freeswitch/conf/sip_profiles/internal.xml', `<profile name="internal">
  <settings>
    <param name="context" value="public"/>
    <param name="sip-port" value="5060"/>
    <param name="sip-ip" value="0.0.0.0"/>
    <param name="rtp-ip" value="$\${local_ip_v4}"/>
    <param name="auth-calls" value="false"/>
    <param name="inbound-codec-prefs" value="OPUS,PCMU,PCMA"/>
    <param name="manage-presence" value="true"/>
  </settings>
</profile>
`, 7],
      ['kamailio/kamailio.cfg', `#!KAMAILIO
listen=udp:0.0.0.0:5060

loadmodule "tm.so"
loadmodule "sl.so"
loadmodule "rr.so"
loadmodule "usrloc.so"
loadmodule "registrar.so"

request_route {
    if (is_method("REGISTER")) {
        save("location");
        exit;
    }

    if (!lookup("location")) {
        sl_send_reply("404", "Not Found");
        exit;
    }
    t_relay();
}
`, 12],
    ],
    good: [
      ['etc/asterisk/sip.conf', `[general]
context=nowhere
allowguest=no
alwaysauthreject=yes
tlsenable=yes
tlsbindaddr=0.0.0.0
tlscertfile=/etc/asterisk/keys/asterisk.pem

[office-phone]
type=friend
host=dynamic
secret=Example-long-Passw0rd-1
context=internal
encryption=yes
deny=0.0.0.0/0.0.0.0
permit=192.168.10.0/255.255.255.0
`],
      ['etc/asterisk/pjsip.conf', `[transport-tls]
type=transport
protocol=tls
bind=0.0.0.0
cert_file=/etc/asterisk/keys/asterisk.crt
priv_key_file=/etc/asterisk/keys/asterisk.key

[101]
type=endpoint
context=internal
transport=transport-tls
media_encryption=sdes
auth=101
aors=101

[101]
type=auth
auth_type=userpass
username=101
password=Example-long-Passw0rd-1

[101]
type=aor
max_contacts=1
`],
      ['etc/asterisk/extensions.conf', `[default]
exten => _X.,1,Hangup()

[internal]
exten => _1XX,1,Dial(PJSIP/\${EXTEN},20)
 same => n,Hangup()

; people of the office may call out
exten => _9X.,1,Dial(PJSIP/\${EXTEN:1}@provider)
 same => n,Hangup()
`],
      ['etc/asterisk/manager.conf', `[general]
enabled = yes
port = 5038
bindaddr = 127.0.0.1

[monitoring]
secret = Example-long-Passw0rd-1
deny=0.0.0.0/0.0.0.0
permit=127.0.0.1/255.255.255.255
read = system,call
write =
`],
      ['kamailio/kamailio.cfg', `#!KAMAILIO
listen=tls:0.0.0.0:5061

loadmodule "tm.so"
loadmodule "auth.so"
loadmodule "auth_db.so"
loadmodule "registrar.so"

request_route {
    if (is_method("REGISTER")) {
        if (!www_authenticate("$td", "subscriber")) {
            www_challenge("$td", "1");
            exit;
        }
        consume_credentials();
        save("location");
        exit;
    }
    t_relay();
}
`],
    ],
  },
  'colosseum-u-003': {
    bad: [
      ['open5gs/amf.yaml', `logger:
  file:
    path: /var/log/open5gs/amf.log

amf:
  sbi:
    server:
      - address: 127.0.0.5
        port: 7777
  ngap:
    server:
      - address: 10.10.0.5
  plmn_support:
    - plmn_id:
        mcc: 999
        mnc: 70
      s_nssai:
        - sst: 1
  security:
    integrity_order : [ NIA2, NIA1 ]
    ciphering_order : [ NEA0, NEA1, NEA2 ]
  network_name:
    full: Example
`, 21],
      ['srsepc/epc.conf', `[mme]
mme_code = 0x1a
mme_group = 0x0001
tac = 0x0007
mcc = 001
mnc = 01
mme_bind_addr = 127.0.1.100
apn = srsapn
dns_addr = 192.0.2.53
encryption_algo = EEA0
integrity_algo = EIA2
paging_timer = 2

[hss]
db_file = user_db.csv
`, 10],
      ['srsepc/user_db.csv', `#
# .csv to store UE's information in HSS
# Kept in the following format: "Name,Auth,IMSI,Key,OP_Type,OP/OPc,AMF,SQN,QCI,IP_alloc"
#
ue1,mil,001010123456789,00112233445566778899aabbccddeeff,opc,63bfa50ee6523365ff14c1f45f88737d,9001,000000001234,7,dynamic
`, 5],
      ['open5gs/docker-compose.yml', `services:
  mongodb:
    image: mongo:6
    volumes:
      - mongo:/data/db

  webui:
    image: example/open5gs-webui:2.7
    depends_on:
      - mongodb
    environment:
      DB_URI: mongodb://mongodb/open5gs
      NODE_ENV: production
    ports:
      - "9999:9999"

volumes:
  mongo:
`, 15],
      ['free5gc/config/amfcfg.yaml', `info:
  version: 1.0.9
  description: AMF initial local configuration

configuration:
  amfName: AMF
  ngapIpList:
    - 10.100.200.16
  servedGuamiList:
    - plmnId:
        mcc: 208
        mnc: 93
      amfId: cafe00
  security:
    integrityOrder:
      - NIA2
    cipheringOrder:
      - NEA0
      - NEA2
`, 18],
      ['osmocom/osmo-msc.cfg', `!
! OsmoMSC configuration
!
log stderr
 logging filter all 1
!
network
 network country code 001
 mobile network code 01
 short name Example
 long name Example
 encryption a5 0
 authentication optional
 rrlp mode none
 mm info 1
!
msc
 assign-tmsi
!
`, 12],
    ],
    good: [
      ['open5gs/amf.yaml', `amf:
  sbi:
    server:
      - address: 127.0.0.5
        port: 7777
  ngap:
    server:
      - address: 10.10.0.5
  security:
    integrity_order : [ NIA2, NIA1 ]
    ciphering_order : [ NEA2, NEA1 ]
`],
      ['srsepc/epc.conf', `[mme]
mme_code = 0x1a
mcc = 001
mnc = 01
mme_bind_addr = 127.0.1.100
# EEA0 would switch the encryption off
encryption_algo = EEA2
integrity_algo = EIA2

[hss]
db_file = user_db.csv
`],
      ['open5gs/docker-compose.yml', `services:
  webui:
    image: example/open5gs-webui:2.7
    environment:
      DB_URI: mongodb://mongodb/open5gs
    ports:
      - "127.0.0.1:9999:9999"

  mongodb:
    image: mongo:6
`],
      ['osmocom/osmo-msc.cfg', `network
 network country code 001
 mobile network code 01
 short name Example
 long name Example
 encryption a5 3
 authentication required
 rrlp mode none
!
msc
 assign-tmsi
!
`],
    ],
  },
  'colosseum-u-004': {
    bad: [
      ['freeDiameter/smf.conf', `Identity = "smf.epc.example.com";
Realm = "epc.example.com";

TLS_Cred = "/etc/freeDiameter/smf.cert.pem", "/etc/freeDiameter/smf.key.pem";
TLS_CA = "/etc/freeDiameter/cacert.pem";

ListenOn = "192.0.2.30";
NoRelay;

LoadExtension = "dbg_msg_dumps.fdx" : "0x8888";
LoadExtension = "dict_rfc5777.fdx";

ConnectPeer = "pcrf.epc.example.net" { ConnectTo = "198.51.100.40"; No_TLS; };
`, 13],
      ['kannel/kannel.conf', `group = core
admin-port = 13000
smsbox-port = 13001
admin-password = bar
log-file = "/var/log/kannel/bearerbox.log"
log-level = 1
box-deny-ip = "*.*.*.*"
box-allow-ip = "127.0.0.1"

group = smsbox
bearerbox-host = 127.0.0.1
sendsms-port = 13013
`, 4],
      ['sms/sender.py', `import logging
import os

import smpplib.client
import smpplib.consts
import smpplib.gsm

log = logging.getLogger(__name__)


def connect():
    client = smpplib.client.Client("smpp.example.com", 2775)
    client.set_message_sent_handler(lambda pdu: log.info("sent %s", pdu.sequence))
    client.connect()
    client.bind_transceiver(
        system_id=os.environ["SMPP_USER"],
        password=os.environ["SMPP_PASSWORD"],
    )
    return client
`, 12],
      ['open5gs/upf.yaml', `logger:
  file:
    path: /var/log/open5gs/upf.log

upf:
  pfcp:
    server:
      - address: 0.0.0.0
  gtpu:
    server:
      - address: 10.11.0.7
  session:
    - subnet: 10.45.0.0/16
      gateway: 10.45.0.1
  metrics:
    server:
      - address: 127.0.0.7
        port: 9090
`, 8],
      ['osmocom/osmo-hlr.cfg', `!
! OsmoHLR configuration
!
log stderr
 logging filter all 1
 logging print category 1
!
line vty
 bind 127.0.0.1
ctrl
 bind 127.0.0.1
hlr
 database /var/lib/osmocom/hlr.db
 gsup
  bind ip 0.0.0.0
 ussd route prefix *#100# internal own-msisdn
`, 15],
      ['osmocom/osmo-stp.cfg', `!
! OsmoSTP configuration
!
line vty
 bind 127.0.0.1
!
cs7 instance 0
 xua rkm routing-key-allocation dynamic-permitted
 listen m3ua 2905
  accept-asp-connections dynamic-permitted
  local-ip 0.0.0.0
!
`, 11],
    ],
    good: [
      ['freeDiameter/smf.conf', `Identity = "smf.epc.example.com";
Realm = "epc.example.com";

TLS_Cred = "/etc/freeDiameter/smf.cert.pem", "/etc/freeDiameter/smf.key.pem";
TLS_CA = "/etc/freeDiameter/cacert.pem";

ListenOn = "192.0.2.30";
NoRelay;

LoadExtension = "dict_rfc5777.fdx";

# No_TLS is only for tests on one machine and is not used here
ConnectPeer = "pcrf.epc.example.net" { ConnectTo = "198.51.100.40"; };
`],
      ['kannel/kannel.conf', `group = core
admin-port = 13000
smsbox-port = 13001
admin-password = Example-long-Passw0rd-1
status-password = Example-long-Passw0rd-2
admin-deny-ip = "*.*.*.*"
admin-allow-ip = "127.0.0.1"
box-deny-ip = "*.*.*.*"
box-allow-ip = "127.0.0.1"
`],
      ['sms/sender.py', `import os
import ssl

import smpplib.client


def connect():
    context = ssl.create_default_context()
    client = smpplib.client.Client("smpp.example.com", 3550, ssl_context=context)
    client.connect()
    client.bind_transceiver(
        system_id=os.environ["SMPP_USER"],
        password=os.environ["SMPP_PASSWORD"],
    )
    return client
`],
      ['open5gs/upf.yaml', `upf:
  pfcp:
    server:
      - address: 127.0.0.7
    client:
      smf:
        - address: 127.0.0.4
  gtpu:
    server:
      - address: 10.11.0.7
  session:
    - subnet: 10.45.0.0/16
      gateway: 10.45.0.1
`],
      ['osmocom/osmo-hlr.cfg', `line vty
 bind 127.0.0.1
ctrl
 bind 127.0.0.1
hlr
 database /var/lib/osmocom/hlr.db
 gsup
  bind ip 127.0.0.1
`],
    ],
  },
  'colosseum-v-007': {
    bad: [
      ['cowrie/etc/cowrie.cfg', `[honeypot]
hostname = svr04
log_path = var/log/cowrie
download_path = \${honeypot:state_path}/downloads
contents_path = honeyfs
timezone = UTC

[ssh]
enabled = true
listen_endpoints = tcp:2222:interface=0.0.0.0
version = SSH-2.0-OpenSSH_9.2p1 Debian-2+deb12u3
`, 2],
      ['honeypot/docker-compose.yml', `services:
  cowrie:
    image: cowrie/cowrie:latest
    restart: unless-stopped
    privileged: true
    ports:
      - "22:2222"
      - "23:2223"
    volumes:
      - ./cowrie.cfg:/cowrie/cowrie-git/etc/cowrie.cfg:ro
      - cowrie-var:/cowrie/cowrie-git/var

volumes:
  cowrie-var:
`, 5],
      ['opencanary/opencanary.conf', `{
    "device.node_id": "opencanary-1",
    "ip.ignorelist": [],
    "ftp.enabled": true,
    "ftp.port": 21,
    "ftp.banner": "FTP server ready",
    "http.enabled": true,
    "http.port": 80,
    "http.skin": "nasLogin",
    "logger": {
        "class": "PyLogger",
        "kwargs": {
            "handlers": {
                "file": {
                    "class": "logging.FileHandler",
                    "filename": "/var/tmp/opencanary.log"
                }
            }
        }
    }
}
`, 6],
      ['etc/systemd/system/cowrie.service', `[Unit]
Description=Cowrie honeypot
After=network.target

[Service]
User=root
WorkingDirectory=/opt/cowrie
ExecStart=/opt/cowrie/bin/cowrie start -n
Restart=always

[Install]
WantedBy=multi-user.target
`, 6],
    ],
    good: [
      ['sensors/cowrie.cfg', `[honeypot]
hostname = files02
log_path = var/log/cowrie

[ssh]
enabled = true
listen_endpoints = tcp:22:interface=0.0.0.0
version = SSH-2.0-OpenSSH_8.9p1 Ubuntu-3ubuntu0.7
sftp_enabled = true
# requests for a connection are only written down, nothing leaves the decoy
forwarding = true
forward_redirect = false
`],
      ['cowrie/etc/cowrie.cfg', `[honeypot]
hostname = files02
log_path = var/log/cowrie
timezone = UTC

[ssh]
enabled = true
listen_endpoints = tcp:2222:interface=0.0.0.0
version = SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
forwarding = false
`],
      ['honeypot/docker-compose.yml', `services:
  cowrie:
    image: cowrie/cowrie:latest
    restart: unless-stopped
    read_only: true
    user: "1000:1000"
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "22:2222"
    networks:
      - decoy

networks:
  decoy:
    internal: true
`],
      ['opencanary/opencanary.conf', `{
    "device.node_id": "files02",
    "ftp.enabled": false,
    "http.enabled": true,
    "http.port": 80,
    "http.banner": "Apache/2.4.58 (Debian)",
    "ssh.enabled": true,
    "ssh.port": 22,
    "ssh.version": "SSH-2.0-OpenSSH_9.6p1 Debian-3"
}
`],
      ['ci/docker-compose.yml', `services:
  builder:
    image: docker:27-dind
    privileged: true
    environment:
      DOCKER_TLS_CERTDIR: /certs
    volumes:
      - certs:/certs/client

  runner:
    image: example/ci-runner:latest
    depends_on:
      - builder

volumes:
  certs:
`],
    ],
  },
};
