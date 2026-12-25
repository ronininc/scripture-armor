// Second blind round for the family "networks". Written from the one-sentence list only: the
// checks, the writer's samples and the first tester's samples had not been opened. Every flawed
// file names the line of its flaw. Nothing here is real: names, addresses and keys are made up.

export default {
  'colosseum-j-001': {
    bad: [
      ['ansible/roles/bastion/tasks/main.yml', `---
- name: Install the SSH server
  ansible.builtin.apt:
    name: openssh-server
    state: present
    update_cache: true

- name: Let the support machines publish their forwards
  ansible.builtin.lineinfile:
    path: /etc/ssh/sshd_config
    regexp: '^#?GatewayPorts'
    line: 'GatewayPorts yes'
    validate: '/usr/sbin/sshd -t -f %s'
  notify: Restart ssh

- name: Keep the login banner
  ansible.builtin.copy:
    src: issue.net
    dest: /etc/issue.net
    mode: '0644'
`, 12],
      ['k8s/egress-proxy/configmap.yaml', `apiVersion: v1
kind: ConfigMap
metadata:
  name: egress-proxy
  namespace: platform
data:
  squid.conf: |
    http_port 3128
    acl SSL_ports port 443
    acl Safe_ports port 80 443
    acl CONNECT method CONNECT
    http_access deny !Safe_ports
    http_access deny CONNECT !SSL_ports
    http_access allow all
    cache deny all
    access_log stdio:/dev/stdout
`, 14],
      ['docker/dante/sockd.conf', `logoutput: stderr
internal: eth0 port = 1080
external: eth0

clientmethod: none
socksmethod: none

user.privileged: root
user.unprivileged: nobody

client pass {
        from: 0.0.0.0/0 to: 0.0.0.0/0
        log: error connect disconnect
}

socks pass {
        from: 0.0.0.0/0 to: 0.0.0.0/0
        command: bind connect udpassociate
        log: error connect disconnect
}
`, 6],
      ['cmd/egress-proxy/main.go', `package main

import (
	"flag"
	"log"
	"net/http"

	"github.com/elazarl/goproxy"
)

func main() {
	verbose := flag.Bool("v", false, "log every request")
	flag.Parse()

	proxy := goproxy.NewProxyHttpServer()
	proxy.Verbose = *verbose

	log.Println("egress proxy listening on :8080")
	log.Fatal(http.ListenAndServe(":8080", proxy))
}
`, 15],
      ['deploy/systemd/camera-tunnel.service', `[Unit]
Description=Publish the site camera page on the relay
After=network-online.target
Wants=network-online.target

[Service]
User=tunnel
ExecStart=/usr/bin/ssh -N -o ServerAliveInterval=30 -o ExitOnForwardFailure=yes -R 0.0.0.0:8443:localhost:443 tunnel@relay.example.com
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
`, 8],
      ['conf/extra/httpd-proxy.conf', `# Forward proxy for the build machines
LoadModule proxy_module modules/mod_proxy.so
LoadModule proxy_http_module modules/mod_proxy_http.so
LoadModule proxy_connect_module modules/mod_proxy_connect.so

Listen 8080

<VirtualHost *:8080>
    ServerName proxy.example.com
    ProxyRequests On
    ProxyVia On
    AllowCONNECT 443

    <Proxy "*">
        Require all granted
    </Proxy>

    CustomLog logs/proxy_access.log combined
</VirtualHost>
`, 10],
    ],
    good: [
      ['etc/ssh/sshd_config', `# Bastion: people log in here and jump on, nothing else.
Port 22
PermitRootLogin no
PasswordAuthentication no
KbdInteractiveAuthentication no

# "GatewayPorts yes" would publish every forwarded port, so it stays off.
GatewayPorts no
PermitTunnel no
AllowTcpForwarding local
AllowAgentForwarding no
X11Forwarding no

AllowGroups ssh-users
ClientAliveInterval 300
`],
      ['docker/squid/squid.conf', `http_port 3128

auth_param basic program /usr/lib/squid/basic_ncsa_auth /etc/squid/passwd
auth_param basic realm Egress proxy
acl staff proxy_auth REQUIRED

acl SSL_ports port 443
acl Safe_ports port 80 443
acl CONNECT method CONNECT

http_access deny !Safe_ports
http_access deny CONNECT !SSL_ports
http_access allow localhost manager
http_access deny manager
http_access allow staff
http_access deny all
`],
      ['cmd/egress-proxy/main.go', `package main

import (
	"crypto/subtle"
	"log"
	"net/http"
	"os"

	"github.com/elazarl/goproxy"
	"github.com/elazarl/goproxy/ext/auth"
)

func main() {
	user, pass := os.Getenv("PROXY_USER"), os.Getenv("PROXY_PASS")
	if user == "" || pass == "" {
		log.Fatal("PROXY_USER and PROXY_PASS are required")
	}

	proxy := goproxy.NewProxyHttpServer()
	auth.ProxyBasic(proxy, "egress", func(u, p string) bool {
		return subtle.ConstantTimeCompare([]byte(u), []byte(user)) == 1 &&
			subtle.ConstantTimeCompare([]byte(p), []byte(pass)) == 1
	})

	log.Fatal(http.ListenAndServe(":8080", proxy))
}
`],
      ['scripts/db-tunnel.sh', `#!/usr/bin/env bash
# Opens the staging database on this laptop only.
set -euo pipefail

BASTION=\${BASTION:-deploy@bastion.example.com}
LOCAL_PORT=\${LOCAL_PORT:-5433}

ssh -N -o ExitOnForwardFailure=yes \\
  -L "127.0.0.1:\${LOCAL_PORT}:db.staging.corp.example:5432" \\
  "$BASTION"
`],
      ['conf/sites-available/app.conf', `<VirtualHost *:443>
    ServerName app.example.com
    SSLEngine on
    SSLCertificateFile /etc/ssl/certs/app.pem
    SSLCertificateKeyFile /etc/ssl/private/app.key

    # Reverse proxy only: no forward proxying for visitors.
    ProxyRequests Off
    ProxyPreserveHost On
    ProxyPass / http://127.0.0.1:3000/
    ProxyPassReverse / http://127.0.0.1:3000/

    <Location "/">
        Require all granted
    </Location>
</VirtualHost>
`],
    ],
  },
  'colosseum-j-002': {
    bad: [
      ['docker-compose.yml', `services:
  app:
    build: .
    expose:
      - "3000"

  tunnel:
    image: jpillora/chisel:1.10
    restart: unless-stopped
    command: server --port 8080 --reverse --socks5
    ports:
      - "8080:8080"
    depends_on:
      - app
`, 10],
      ['etc/frp/frps.toml', `# frp server for the branch offices
bindPort = 7000
kcpBindPort = 7000
vhostHTTPPort = 8080

webServer.addr = "127.0.0.1"
webServer.port = 7500
webServer.user = "ops"
webServer.password = "{{ .Envs.FRP_DASHBOARD_PASSWORD }}"

log.to = "/var/log/frps.log"
log.level = "info"
log.maxDays = 7
`, 2],
      ['ngrok.yml', `version: "2"
authtoken: \${NGROK_AUTHTOKEN}
region: eu
tunnels:
  shop:
    proto: http
    addr: 3000
  office-pc:
    proto: tcp
    addr: 3389
`, 10],
      ['.github/workflows/build.yml', `name: build
on: [push, pull_request]

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-node@v4
        with:
          node-version: 22
      - run: npm ci
      - run: npm test
      - name: Open a shell when the tests fail
        if: \${{ failure() }}
        uses: mxschmitt/action-tmate@v3
        timeout-minutes: 30
`, 16],
      ['cloudflared/config.yml', `tunnel: 00000000-0000-4000-8000-000000000000
credentials-file: /etc/cloudflared/tunnel.json

ingress:
  - hostname: www.example.com
    service: http://localhost:8080
  - hostname: db.example.com
    service: tcp://localhost:5432
  - service: http_status:404
`, 8],
      ['ansible/files/bore.service', `[Unit]
Description=bore tunnel server
After=network-online.target

[Service]
DynamicUser=yes
ExecStart=/usr/local/bin/bore server --min-port 20000 --max-port 21000
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 7],
    ],
    good: [
      ['deploy/chisel.service', `[Unit]
Description=chisel tunnel server
After=network-online.target

[Service]
User=chisel
ExecStart=/usr/local/bin/chisel server --port 8443 --reverse --authfile /etc/chisel/users.json --tls-domain tunnel.example.com
Restart=always

[Install]
WantedBy=multi-user.target
`],
      ['etc/frp/frps.toml', `bindPort = 7000
transport.tls.force = true

auth.method = "token"
auth.token = "{{ .Envs.FRP_TOKEN }}"

allowPorts = [
  { start = 6000, end = 6010 }
]

log.to = "/var/log/frps.log"
`],
      ['ngrok.yml', `version: "2"
authtoken: \${NGROK_AUTHTOKEN}
tunnels:
  shop:
    proto: http
    addr: 3000
    basic_auth:
      - "preview:\${PREVIEW_PASSWORD}"
  docs:
    proto: http
    addr: 8000
`],
      ['.github/workflows/debug.yml', `name: debug
on: workflow_dispatch

jobs:
  shell:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: mxschmitt/action-tmate@v3
        with:
          limit-access-to-actor: true
        timeout-minutes: 15
`],
      ['cloudflared/config.yml', `tunnel: 00000000-0000-4000-8000-000000000000
credentials-file: /etc/cloudflared/tunnel.json

ingress:
  - hostname: www.example.com
    service: http://localhost:8080
  - hostname: api.example.com
    service: http://localhost:9000
    originRequest:
      connectTimeout: 10s
  - service: http_status:404
`],
    ],
  },
  'colosseum-j-003': {
    bad: [
      ['etc/wireguard/wg0.conf', `# VPN server for staff laptops
[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = SERVER_PRIVATE_KEY
PostUp = iptables -A FORWARD -i wg0 -j ACCEPT; iptables -t nat -A POSTROUTING -o eth0 -j MASQUERADE
PostDown = iptables -D FORWARD -i wg0 -j ACCEPT; iptables -t nat -D POSTROUTING -o eth0 -j MASQUERADE

# laptop, front office
[Peer]
PublicKey = FRONT_OFFICE_PUBLIC_KEY
AllowedIPs = 0.0.0.0/0
`, 12],
      ['tailscale/policy.hujson', `{
  "groups": {
    "group:ops":   ["anna@example.com", "ben@example.com"],
    "group:sales": ["carla@example.com"],
  },
  "tagOwners": {
    "tag:server": ["group:ops"],
  },
  "acls": [
    // Allow all connections.
    {"action": "accept", "src": ["*"], "dst": ["*:*"]},
  ],
}
`, 11],
      ['home/backup/.ssh/authorized_keys', `# people
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEaa anna@example.com

# the storage box pulls the nightly dump, nothing else
command="/usr/local/bin/send-dump.sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEbb backup@store.example.com
`, 5],
      ['etc/openvpn/server/server.conf', `port 1194
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh none
server 10.9.0.0 255.255.255.0
keepalive 10 120
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-crypt tc.key
user nobody
group nogroup
persist-key
persist-tun
status /var/log/openvpn/status.log
management 0.0.0.0 7505
`, 17],
      ['docker-compose.yml', `services:
  wg-easy:
    image: ghcr.io/wg-easy/wg-easy:14
    container_name: wg-easy
    environment:
      - WG_HOST=vpn.example.com
      - WG_DEFAULT_DNS=1.1.1.1
    volumes:
      - wg:/etc/wireguard
    ports:
      - "51820:51820/udp"
      - "51821:51821/tcp"
    cap_add:
      - NET_ADMIN
      - SYS_MODULE
    restart: unless-stopped

volumes:
  wg:
`, 12],
      ['vpn/client_vpn.tf', `resource "aws_ec2_client_vpn_endpoint" "staff" {
  description            = "Staff VPN"
  server_certificate_arn = aws_acm_certificate.vpn.arn
  client_cidr_block      = "10.20.0.0/22"
  split_tunnel           = true

  authentication_options {
    type              = "federated-authentication"
    saml_provider_arn = aws_iam_saml_provider.sso.arn
  }

  connection_log_options {
    enabled = false
  }
}

resource "aws_ec2_client_vpn_authorization_rule" "everything" {
  client_vpn_endpoint_id = aws_ec2_client_vpn_endpoint.staff.id
  target_network_cidr    = "10.0.0.0/8"
  authorize_all_groups   = true
}
`, 20],
    ],
    good: [
      ['home/anna/wireguard/office.conf', `# Laptop: all traffic goes through the office while travelling
[Interface]
Address = 10.8.0.14/32
PrivateKey = LAPTOP_PRIVATE_KEY
DNS = 10.8.0.1

[Peer]
PublicKey = OFFICE_SERVER_PUBLIC_KEY
Endpoint = vpn.example.com:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
`],
      ['etc/wireguard/wg0.conf', `[Interface]
Address = 10.8.0.1/24
ListenPort = 51820
PrivateKey = SERVER_PRIVATE_KEY

# laptop, front office
[Peer]
PublicKey = FRONT_OFFICE_PUBLIC_KEY
AllowedIPs = 10.8.0.14/32

# branch router
[Peer]
PublicKey = BRANCH_PUBLIC_KEY
AllowedIPs = 10.8.0.20/32, 192.168.40.0/24
`],
      ['tailscale/policy.hujson', `{
  "groups": {
    "group:ops":   ["anna@example.com", "ben@example.com"],
    "group:sales": ["carla@example.com"],
  },
  "acls": [
    {"action": "accept", "src": ["group:ops"], "dst": ["tag:server:22,443"]},
    {"action": "accept", "src": ["group:sales"], "dst": ["tag:crm:443"]},
  ],
  "tests": [
    {"src": "carla@example.com", "accept": ["tag:crm:443"], "deny": ["tag:server:22"]},
  ],
}
`],
      ['home/backup/.ssh/authorized_keys', `# people
ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEaa anna@example.com

# the storage box pulls the nightly dump, nothing else
restrict,command="/usr/local/bin/send-dump.sh" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEEXAMPLEbb backup@store.example.com
`],
      ['etc/openvpn/server/server.conf', `port 1194
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh none
server 10.9.0.0 255.255.255.0
push "route 10.0.20.0 255.255.255.0"
keepalive 10 120
data-ciphers AES-256-GCM:CHACHA20-POLY1305
tls-crypt tc.key
user nobody
group nogroup
management /run/openvpn/server.sock unix
`],
    ],
  },
  'colosseum-j-004': {
    bad: [
      ['configs/access-sw-03.cfg', `version 15.2
hostname access-sw-03
!
vtp mode transparent
!
spanning-tree mode rapid-pvst
!
vlan 10
 name OFFICE
!
interface GigabitEthernet1/0/1
 description desk 101
 switchport access vlan 10
 switchport mode dynamic auto
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/48
 description uplink to core
 switchport mode trunk
 switchport nonegotiate
!
end
`, 14],
      ['configs/core-sw-01.cfg', `version 15.2
service password-encryption
hostname core-sw-01
!
no ip domain-lookup
ip routing
!
vtp domain CORP
vtp mode server
!
spanning-tree mode rapid-pvst
spanning-tree vlan 1-4094 priority 4096
!
interface TenGigabitEthernet1/1/1
 description access-sw-01
 switchport mode trunk
 switchport nonegotiate
!
end
`, 9],
      ['ansible/roles/access_switch/templates/desk_ports.j2', `{% for port in desk_ports %}
interface {{ port.name }}
 description {{ port.desk }}
 switchport mode access
 switchport access vlan {{ port.vlan }}
 switchport nonegotiate
 spanning-tree portfast
 no shutdown
!
{% endfor %}
`, 7],
      ['configs/dist-rtr-01.cfg', `hostname dist-rtr-01
!
interface GigabitEthernet0/0
 description to core
 ip address 10.0.0.2 255.255.255.252
!
interface Vlan10
 description office gateway
 ip address 192.0.2.2 255.255.255.0
 no ip redirects
 no ip proxy-arp
 standby 10 ip 192.0.2.1
 standby 10 priority 110
 standby 10 preempt
!
router ospf 1
 passive-interface Vlan10
 network 192.0.2.0 0.0.0.255 area 0
!
`, 12],
      ['etc/keepalived/keepalived.conf', `global_defs {
    router_id lb01
    enable_script_security
}

vrrp_script chk_haproxy {
    script "/usr/bin/pgrep haproxy"
    interval 2
    weight 2
}

vrrp_instance VI_1 {
    state MASTER
    interface eth0
    virtual_router_id 51
    priority 101
    advert_int 1
    authentication {
        auth_type PASS
        auth_pass 1111
    }
    virtual_ipaddress {
        192.0.2.10/24
    }
    track_script {
        chk_haproxy
    }
}
`, 20],
    ],
    good: [
      ['configs/access-sw-03.cfg', `version 15.2
hostname access-sw-03
!
vtp mode off
!
spanning-tree mode rapid-pvst
spanning-tree portfast default
spanning-tree portfast bpduguard default
!
interface GigabitEthernet1/0/1
 description desk 101
 switchport mode access
 switchport access vlan 10
 switchport nonegotiate
!
interface GigabitEthernet1/0/48
 description uplink to core
 switchport mode trunk
 switchport trunk allowed vlan 10,20
 switchport nonegotiate
!
end
`],
      ['configs/dist-rtr-01.cfg', `hostname dist-rtr-01
!
key chain GATEWAY
 key 1
  key-string 7 REMOVED
!
interface Vlan10
 description office gateway
 ip address 192.0.2.2 255.255.255.0
 standby version 2
 standby 10 ip 192.0.2.1
 standby 10 priority 110
 standby 10 preempt
 standby 10 authentication md5 key-chain GATEWAY
!
`],
      ['ansible/roles/lb/templates/keepalived.conf.j2', `vrrp_instance VI_1 {
    state {{ vrrp_state }}
    interface {{ vrrp_interface }}
    virtual_router_id 51
    priority {{ vrrp_priority }}
    advert_int 1
    unicast_src_ip {{ ansible_default_ipv4.address }}
    unicast_peer {
        {{ vrrp_peer }}
    }
    authentication {
        auth_type AH
        auth_pass {{ vault_vrrp_secret }}
    }
    virtual_ipaddress {
        {{ service_ip }}/24
    }
}
`],
      ['docs/switch-hardening.md', `# Desk ports

Many switches ship with \`switchport mode dynamic auto\`, which lets the
plugged-in machine turn the port into a trunk. Every desk port gets this block:

| Setting | Reason |
| --- | --- |
| \`switchport mode access\` | the port never becomes a trunk |
| \`switchport nonegotiate\` | no negotiation at all |
| \`spanning-tree bpduguard enable\` | a plugged-in switch closes the port |

Check a switch with \`show interfaces switchport | include Negotiation\`.
`],
    ],
  },
  'colosseum-j-005': {
    bad: [
      ['app/notifications/mailer.py', `import os
import smtplib
from email.message import EmailMessage


def send_receipt(to_address, order):
    message = EmailMessage()
    message["From"] = "shop@example.com"
    message["To"] = to_address
    message["Subject"] = f"Receipt for order {order.number}"
    message.set_content(order.as_text())

    with smtplib.SMTP("mail.example.com", 587) as server:
        server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        server.send_message(message)
`, 14],
      ['configs/branch-rtr-02.cfg', `version 15.7
service timestamps log datetime msec
hostname branch-rtr-02
!
username netadmin privilege 15 secret 9 REMOVED
!
access-list 10 permit 10.0.5.0 0.0.0.255
!
line con 0
 logging synchronous
 login local
line vty 0 4
 access-class 10 in
 login local
 transport input telnet
!
end
`, 15],
      ['src/SupplierUpload.php', `<?php

declare(strict_types=1);

final class SupplierUpload
{
    public function send(string $file): bool
    {
        $conn = ftp_connect('ftp.supplier.example', 21, 20);
        if ($conn === false) {
            return false;
        }

        if (!ftp_login($conn, getenv('FTP_USER'), getenv('FTP_PASS'))) {
            ftp_close($conn);
            return false;
        }

        ftp_pasv($conn, true);
        $ok = ftp_put($conn, basename($file), $file, FTP_BINARY);
        ftp_close($conn);

        return $ok;
    }
}
`, 14],
      ['public/members/index.html', `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Members</title>
  <link rel="stylesheet" href="/css/site.css">
</head>
<body>
  <h1>Members</h1>
  <form method="post" action="http://members.example.com/session">
    <label>E-mail <input type="email" name="email" required></label>
    <label>Password <input type="password" name="password" required></label>
    <button>Sign in</button>
  </form>
</body>
</html>
`, 10],
      ['src/services/live.ts', `import { getAccessToken } from './auth';

type Handler = (event: MessageEvent) => void;

export function openLiveFeed(onMessage: Handler): WebSocket {
  const token = getAccessToken();
  const socket = new WebSocket(\`ws://live.example.com/feed?token=\${token}\`);
  socket.addEventListener('message', onMessage);
  socket.addEventListener('close', () => {
    setTimeout(() => openLiveFeed(onMessage), 5000);
  });
  return socket;
}
`, 7],
      ['scripts/export-orders.sh', `#!/bin/sh
# Nightly export for the accountant
set -eu

OUT=/var/backups/orders-$(date +%F).csv
curl --fail --silent --user "$SHOP_USER:$SHOP_PASS" "http://shop.example.com/admin/export.csv" > "$OUT"
gzip -f "$OUT"
find /var/backups -name 'orders-*.csv.gz' -mtime +30 -delete
`, 6],
    ],
    good: [
      ['app/notifications/mailer.py', `import os
import smtplib
import ssl
from email.message import EmailMessage


def send_receipt(to_address, order):
    message = EmailMessage()
    message["From"] = "shop@example.com"
    message["To"] = to_address
    message["Subject"] = f"Receipt for order {order.number}"
    message.set_content(order.as_text())

    with smtplib.SMTP("mail.example.com", 587) as server:
        server.starttls(context=ssl.create_default_context())
        server.login(os.environ["SMTP_USER"], os.environ["SMTP_PASSWORD"])
        server.send_message(message)
`],
      ['configs/branch-rtr-02.cfg', `version 15.7
hostname branch-rtr-02
!
ip ssh version 2
!
line con 0
 logging synchronous
 login local
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
!
end
`],
      ['tools/fetch_prices.py', `import os
from ftplib import FTP_TLS


def fetch(target):
    with FTP_TLS("ftp.supplier.example", timeout=20) as ftp:
        ftp.login(os.environ["FTP_USER"], os.environ["FTP_PASS"])
        ftp.prot_p()
        with open(target, "wb") as out:
            ftp.retrbinary("RETR prices.csv", out.write)


if __name__ == "__main__":
    fetch("prices.csv")
`],
      ['src/services/live.ts', `import { getAccessToken } from './auth';

const base = import.meta.env.DEV
  ? 'ws://localhost:4000'
  : 'wss://live.example.com';

export async function openLiveFeed(onMessage: (event: MessageEvent) => void) {
  const socket = new WebSocket(\`\${base}/feed\`);
  socket.addEventListener('open', async () => {
    socket.send(JSON.stringify({ type: 'auth', token: await getAccessToken() }));
  });
  socket.addEventListener('message', onMessage);
  return socket;
}
`],
      ['docs/troubleshooting.md', `# The shop cannot send mail

1. Check that the port answers from the shop server:

   \`\`\`sh
   telnet mail.example.com 587
   \`\`\`

   You should see a line that starts with \`220\`. Close it with \`quit\`.
2. Look for \`STARTTLS\` in the answer to \`EHLO shop.example.com\`.
3. Check the login in the mail settings of the admin page.
`],
    ],
  },
  'colosseum-j-006': {
    bad: [
      ['config/settings/production.py', `from .base import *  # noqa: F403

DEBUG = False
ALLOWED_HOSTS = ["www.example.com"]

SECURE_PROXY_SSL_HEADER = ("HTTP_X_FORWARDED_PROTO", "https")
SECURE_SSL_REDIRECT = True
SECURE_HSTS_SECONDS = 0
SECURE_CONTENT_TYPE_NOSNIFF = True

SESSION_COOKIE_SECURE = True
CSRF_COOKIE_SECURE = True
`, 8],
      ['nginx/conf.d/shop.conf', `server {
    listen 80;
    listen 443 ssl;
    server_name shop.example.com;

    ssl_certificate     /etc/letsencrypt/live/shop.example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/shop.example.com/privkey.pem;

    root /var/www/shop;
    index index.html;

    location /api/ {
        proxy_pass http://127.0.0.1:3000;
        proxy_set_header Host $host;
    }
}
`, 2],
      ['infra/alb.tf', `resource "aws_lb" "web" {
  name               = "web"
  internal           = false
  load_balancer_type = "application"
  security_groups    = [aws_security_group.web.id]
  subnets            = var.public_subnets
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
`, 12],
      ['cloudformation/cdn.yaml', `AWSTemplateFormatVersion: "2010-09-09"
Description: Static site
Resources:
  Site:
    Type: AWS::CloudFront::Distribution
    Properties:
      DistributionConfig:
        Enabled: true
        Aliases:
          - www.example.com
        Origins:
          - Id: site
            DomainName: !GetAtt Bucket.RegionalDomainName
            S3OriginConfig: {}
        DefaultCacheBehavior:
          TargetOriginId: site
          ViewerProtocolPolicy: allow-all
          CachePolicyId: !Ref CachePolicy
        DefaultRootObject: index.html
`, 17],
      ['src/index.html', `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Garden shop</title>
  <link rel="stylesheet" href="css/style.css">
  <script src="http://cdn.example.com/jquery/3.7.1/jquery.min.js"></script>
  <script src="js/shop.js" defer></script>
</head>
<body>
  <main id="shop"></main>
</body>
</html>
`, 7],
      ['haproxy/haproxy.cfg', `global
    log /dev/log local0
    maxconn 4096

defaults
    mode http
    log global
    timeout connect 5s
    timeout client  30s
    timeout server  30s

frontend web
    bind *:80
    bind *:443 ssl crt /etc/haproxy/certs/site.pem alpn h2,http/1.1
    http-request set-header X-Forwarded-Proto https if { ssl_fc }
    default_backend app

backend app
    balance roundrobin
    server app1 10.0.1.11:8080 check
    server app2 10.0.1.12:8080 check
`, 13],
    ],
    good: [
      ['nginx/conf.d/shop.conf', `server {
    listen 80;
    server_name shop.example.com;

    location /.well-known/acme-challenge/ {
        root /var/www/acme;
    }

    location / {
        return 301 https://$host$request_uri;
    }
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
      ['infra/alb.tf', `resource "aws_lb_listener" "http" {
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

resource "aws_lb_listener" "https" {
  load_balancer_arn = aws_lb.web.arn
  port              = 443
  protocol          = "HTTPS"
  ssl_policy        = "ELBSecurityPolicy-TLS13-1-2-2021-06"
  certificate_arn   = aws_acm_certificate.web.arn

  default_action {
    type             = "forward"
    target_group_arn = aws_lb_target_group.web.arn
  }
}
`],
      ['src/index.html', `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Garden shop</title>
  <script src="https://cdn.example.com/jquery/3.7.1/jquery.min.js"></script>
  <script src="js/shop.js" defer></script>
</head>
<body>
  <svg xmlns="http://www.w3.org/2000/svg" width="16" height="16"><circle cx="8" cy="8" r="7"/></svg>
  <p>We are a member of the <a href="http://gardeners.example.org/">gardeners' guild</a>.</p>
  <main id="shop"></main>
</body>
</html>
`],
      ['server.js', `import express from 'express';
import helmet from 'helmet';

const app = express();

app.use(
  helmet({
    hsts: { maxAge: 31536000, includeSubDomains: true },
    contentSecurityPolicy: false,
  }),
);
app.use(express.static('public'));

app.listen(process.env.PORT || 3000);
`],
      ['haproxy/haproxy.cfg', `defaults
    mode http
    timeout connect 5s
    timeout client  30s
    timeout server  30s

frontend web
    bind *:80
    bind *:443 ssl crt /etc/haproxy/certs/site.pem alpn h2,http/1.1
    http-request redirect scheme https code 301 unless { ssl_fc }
    http-response set-header Strict-Transport-Security "max-age=31536000"
    default_backend app

backend app
    server app1 10.0.1.11:8080 check
`],
    ],
  },
  'colosseum-j-007': {
    bad: [
      ['gateway/app.py', `import subprocess

from flask import Flask, abort, request

app = Flask(__name__)

TRUSTED_MACS = {
    "02:00:5e:10:00:01",  # front desk tablet
    "02:00:5e:10:00:02",  # kitchen display
}


def mac_of(ip):
    out = subprocess.run(["ip", "neigh", "show", ip], capture_output=True, text=True).stdout
    return out.split("lladdr ")[1].split()[0] if "lladdr " in out else None


@app.before_request
def only_known_devices():
    if mac_of(request.remote_addr) not in TRUSTED_MACS:
        abort(403)


@app.get("/orders")
def orders():
    return {"open": 3}
`, 20],
      ['etc/firewall.sh', `#!/bin/sh
iptables -F INPUT
iptables -P INPUT DROP
iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT

# the admin laptop may log in
iptables -A INPUT -p tcp --dport 22 -m mac --mac-source 02:00:5e:10:00:0a -j ACCEPT

iptables -A INPUT -p tcp --dport 443 -j ACCEPT
`, 8],
      ['etc/config/wireless', `config wifi-device 'radio0'
	option type 'mac80211'
	option channel '6'
	option band '2g'
	option htmode 'HT20'

config wifi-iface 'warehouse'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Warehouse'
	option encryption 'none'
	option macfilter 'allow'
	list maclist '02:00:5e:10:00:11'
	list maclist '02:00:5e:10:00:12'
`, 13],
      ['etc/freeradius/3.0/mods-config/files/authorize', `# cameras in the car park
02005e100021 Cleartext-Password := "02005e100021"
	Tunnel-Type = VLAN,
	Tunnel-Medium-Type = IEEE-802,
	Tunnel-Private-Group-Id = 30

DEFAULT Auth-Type := Reject
	Reply-Message = "Unknown device"
`, 2],
      ['configs/access-sw-05.cfg', `hostname access-sw-05
!
aaa new-model
aaa authentication dot1x default group radius
aaa authorization network default group radius
!
interface GigabitEthernet1/0/12
 description printer room
 switchport mode access
 switchport access vlan 30
 authentication port-control auto
 mab
 spanning-tree portfast
 spanning-tree bpduguard enable
!
`, 12],
    ],
    good: [
      ['etc/dhcp/dhcpd.conf', `option domain-name "office.example.com";
option domain-name-servers 10.0.0.53;
default-lease-time 3600;
authoritative;

subnet 10.0.10.0 netmask 255.255.255.0 {
  range 10.0.10.100 10.0.10.200;
  option routers 10.0.10.1;
}

host front-desk-printer {
  hardware ethernet 02:00:5e:10:00:31;
  fixed-address 10.0.10.31;
}
`],
      ['scripts/wake.py', `"""Wake the build machine before the nightly run."""
import socket

BUILD_MACHINE = "02:00:5e:10:00:41"


def wake(mac):
    packet = b"\\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, ("10.0.10.255", 9))


if __name__ == "__main__":
    wake(BUILD_MACHINE)
`],
      ['etc/config/wireless', `config wifi-device 'radio0'
	option type 'mac80211'
	option channel '6'
	option band '2g'

config wifi-iface 'warehouse'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Warehouse'
	option encryption 'sae'
	option key 'REPLACE_ON_INSTALL'
	option ieee80211w '2'
`],
      ['configs/access-sw-05.cfg', `hostname access-sw-05
!
aaa new-model
aaa authentication dot1x default group radius
dot1x system-auth-control
!
interface GigabitEthernet1/0/12
 description desk 212
 switchport mode access
 switchport access vlan 30
 authentication port-control auto
 dot1x pae authenticator
 spanning-tree portfast
 spanning-tree bpduguard enable
!
`],
      ['etc/netplan/01-uplink.yaml', `network:
  version: 2
  renderer: networkd
  ethernets:
    uplink:
      match:
        macaddress: "02:00:5e:10:00:51"
      set-name: uplink
      addresses:
        - 192.0.2.10/24
      routes:
        - to: default
          via: 192.0.2.1
`],
    ],
  },
  'colosseum-j-008': {
    bad: [
      ['roles/router/tasks/sysctl.yml', `---
- name: Kernel settings for the router
  ansible.posix.sysctl:
    name: "{{ item.name }}"
    value: "{{ item.value }}"
    sysctl_file: /etc/sysctl.d/60-router.conf
    reload: true
  loop:
    - { name: net.ipv4.ip_forward, value: '1' }
    - { name: net.ipv4.conf.all.rp_filter, value: '0' }
    - { name: net.ipv4.tcp_syncookies, value: '1' }
`, 10],
      ['public/admin/index.php', `<?php

require __DIR__ . '/../../vendor/autoload.php';

// The admin page is only for the server itself.
$ip = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'];
if ($ip !== '127.0.0.1') {
    http_response_code(403);
    exit('Local access only');
}

echo render('admin/dashboard', ['stats' => load_stats()]);
`, 7],
      ['docker-compose.yml', `services:
  web:
    build: .
    environment:
      DATABASE_URL: postgres://shop@db/shop
    ports:
      - "8000:8000"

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
`, 14],
      ['gunicorn.conf.py', `import multiprocessing

bind = "0.0.0.0:8000"
workers = multiprocessing.cpu_count() * 2 + 1
worker_class = "uvicorn.workers.UvicornWorker"
forwarded_allow_ips = "*"
accesslog = "-"
timeout = 60
`, 6],
      ['etc/postfix/main.cf', `smtpd_banner = $myhostname ESMTP
biff = no
myhostname = mail.example.com
mydestination = $myhostname, localhost
relayhost =
mynetworks = 0.0.0.0/0
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
smtpd_tls_security_level = may
mailbox_size_limit = 0
`, 6],
      ['kiosk/control.py', `import socket
import subprocess

CONTROLLER = "192.0.2.20"

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("", 9999))

while True:
    data, addr = sock.recvfrom(1024)
    if addr[0] != CONTROLLER:
        continue
    command = data.decode().strip()
    if command == "restart":
        subprocess.run(["systemctl", "restart", "kiosk"], check=False)
    elif command == "reboot":
        subprocess.run(["systemctl", "reboot"], check=False)
`, 11],
    ],
    good: [
      ['etc/sysctl.d/60-router.conf', `# Forwarding is on: this machine is the router.
net.ipv4.ip_forward = 1

# Drop packets whose sender address cannot be right.
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_source_route = 0
net.ipv6.conf.all.accept_source_route = 0
net.ipv4.conf.all.log_martians = 1
`],
      ['etc/postgresql/16/main/pg_hba.conf', `# TYPE  DATABASE        USER            ADDRESS                 METHOD
# "trust" would let anybody in without a password.
local   all             postgres                                peer
local   all             all                                     peer
host    all             all             127.0.0.1/32            scram-sha-256
host    all             all             ::1/128                 scram-sha-256
hostssl shop            shop            10.0.2.0/24             scram-sha-256
`],
      ['server.js', `import express from 'express';
import morgan from 'morgan';

const app = express();

// nginx runs on this machine and sets the header itself.
app.set('trust proxy', 'loopback');

app.use(morgan(':remote-addr :method :url :status'));

app.get('/health', (req, res) => {
  res.json({ ok: true, seenFrom: req.ip });
});

app.listen(3000, '127.0.0.1');
`],
      ['etc/postfix/main.cf', `smtpd_banner = $myhostname ESMTP
myhostname = mail.example.com
mydestination = $myhostname, localhost
relayhost =
mynetworks = 127.0.0.0/8 [::1]/128
smtpd_relay_restrictions = permit_mynetworks permit_sasl_authenticated defer_unauth_destination
smtpd_tls_security_level = may
`],
      ['nginx/nginx.conf', `events {}

http {
    # only the load balancer may name the visitor
    set_real_ip_from 192.0.2.0/28;
    real_ip_header X-Forwarded-For;
    real_ip_recursive on;

    server {
        listen 8080;
        location / {
            proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
            proxy_pass http://127.0.0.1:3000;
        }
    }
}
`],
    ],
  },
  'colosseum-j-009': {
    bad: [
      ['etc/swanctl/conf.d/branch.conf', `connections {
    branch {
        version = 1
        aggressive = yes
        local_addrs = 192.0.2.1
        remote_addrs = 198.51.100.7
        proposals = aes256-sha256-modp2048

        local {
            auth = psk
            id = vpn.example.com
        }
        remote {
            auth = psk
        }
        children {
            lan {
                local_ts = 10.0.0.0/16
                remote_ts = 10.8.0.0/24
                esp_proposals = aes256-sha256-modp2048
            }
        }
    }
}
`, 4],
      ['configs/hq-rtr-01.cfg', `version 15.4
hostname hq-rtr-01
!
crypto isakmp policy 10
 authentication pre-share
 lifetime 3600
crypto isakmp key 6 REMOVED address 198.51.100.7
!
crypto ipsec transform-set STRONG esp-aes 256 esp-sha256-hmac
 mode tunnel
!
crypto map VPN 10 ipsec-isakmp
 set peer 198.51.100.7
 set transform-set STRONG
 match address 110
!
`, 4],
      ['infra/azure/vpn.tf', `resource "azurerm_virtual_network_gateway_connection" "branch" {
  name                = "branch"
  location            = azurerm_resource_group.net.location
  resource_group_name = azurerm_resource_group.net.name

  type                       = "IPsec"
  virtual_network_gateway_id = azurerm_virtual_network_gateway.hub.id
  local_network_gateway_id   = azurerm_local_network_gateway.branch.id
  shared_key                 = var.branch_shared_key

  ipsec_policy {
    dh_group         = "DHGroup2"
    ike_encryption   = "AES256"
    ike_integrity    = "SHA256"
    ipsec_encryption = "AES256"
    ipsec_integrity  = "SHA256"
    pfs_group        = "PFS14"
    sa_lifetime      = 3600
  }
}
`, 12],
      ['etc/ipsec.secrets', `# This file holds shared secrets or RSA private keys for authentication.

# RSA private key for this host
: RSA vpnHostKey.pem

# branch office
192.0.2.1 198.51.100.7 : PSK "office2019"
`, 7],
      ['etc/openvpn/site-to-site.conf', `# HQ <-> branch
remote branch.example.com 1194
dev tun
proto udp
ifconfig 10.9.9.1 10.9.9.2
route 192.168.40.0 255.255.255.0
secret /etc/openvpn/static.key
cipher AES-256-CBC
auth SHA256
keepalive 10 60
persist-tun
`, 7],
      ['scripts/New-OfficeVpn.ps1', `param(
    [string]$Server = 'vpn.example.com'
)

if (Get-VpnConnection -Name 'Office' -ErrorAction SilentlyContinue) {
    Remove-VpnConnection -Name 'Office' -Force
}

Add-VpnConnection -Name 'Office' -ServerAddress $Server -TunnelType Pptp -AuthenticationMethod MSChapv2 -RememberCredential
Add-VpnConnectionRoute -ConnectionName 'Office' -DestinationPrefix '10.0.0.0/16'
`, 9],
      ['configs/fw-branch-02.conf', `config vpn ipsec phase1-interface
    edit "hq"
        set interface "wan1"
        set ike-version 1
        set keylife 28800
        set peertype any
        set proposal 3des-md5 3des-sha1
        set dhgrp 14
        set remote-gw 192.0.2.1
        set psksecret ENC REMOVED
    next
end
config vpn ipsec phase2-interface
    edit "hq-lan"
        set phase1name "hq"
        set proposal aes256-sha256
        set dhgrp 14
    next
end
`, 7],
    ],
    good: [
      ['etc/swanctl/conf.d/branch.conf', `connections {
    branch {
        version = 2
        local_addrs = 192.0.2.1
        remote_addrs = 198.51.100.7
        proposals = aes256gcm16-prfsha384-ecp384

        local {
            auth = pubkey
            certs = vpn.example.com.pem
        }
        remote {
            auth = pubkey
            id = branch.example.com
        }
        children {
            lan {
                local_ts = 10.0.0.0/16
                remote_ts = 10.8.0.0/24
                esp_proposals = aes256gcm16-ecp384
            }
        }
    }
}
`],
      ['configs/hq-rtr-01.cfg', `version 15.4
hostname hq-rtr-01
!
crypto isakmp policy 10
 encryption aes 256
 hash sha256
 authentication rsa-sig
 group 19
 lifetime 28800
!
crypto ipsec transform-set STRONG esp-gcm 256
 mode tunnel
!
`],
      ['etc/openvpn/server/staff.conf', `port 1194
proto udp
dev tun
ca ca.crt
cert server.crt
key server.key
dh none
ecdh-curve secp384r1
server 10.9.0.0 255.255.255.0
data-ciphers AES-256-GCM:AES-128-GCM
data-ciphers-fallback AES-256-CBC
auth SHA256
tls-version-min 1.2
tls-crypt tc.key
remote-cert-tls client
`],
      ['etc/ipsec.secrets', `# This file holds shared secrets or RSA private keys for authentication.
# Example from the manual, not used here:
#   192.0.2.1 198.51.100.7 : PSK "secret"

: ECDSA vpnHostKey.pem
`],
      ['scripts/New-OfficeVpn.ps1', `param(
    [string]$Server = 'vpn.example.com'
)

Add-VpnConnection -Name 'Office' -ServerAddress $Server -TunnelType Ikev2 -AuthenticationMethod MachineCertificate -EncryptionLevel Maximum
Set-VpnConnectionIPsecConfiguration -ConnectionName 'Office' \`
    -AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 \`
    -EncryptionMethod AES256 -IntegrityCheckMethod SHA384 -DHGroup ECP384 -PfsGroup ECP384 -Force
`],
    ],
  },
  'colosseum-j-010': {
    bad: [
      ['etc/snmp/snmpd.conf', `agentaddress udp:161

sysLocation    Server room 2
sysContact     ops@example.com

view systemonly included .1.3.6.1.2.1.1
view systemonly included .1.3.6.1.2.1.25.1

rwcommunity netops-write 10.0.0.0/8

disk / 10%
load 12 10 5
`, 9],
      ['configs/branch-sw-04.cfg', `version 15.0
hostname branch-sw-04
!
logging host 10.0.0.60
!
snmp-server community public RO
snmp-server location Branch office, first floor
snmp-server contact ops@example.com
snmp-server host 10.0.0.60 version 2c public
!
line vty 0 4
 transport input ssh
!
end
`, 6],
      ['scripts/Enable-Snmp.ps1', `Install-WindowsFeature -Name SNMP-Service -IncludeManagementTools

$base = 'HKLM:\\SYSTEM\\CurrentControlSet\\Services\\SNMP\\Parameters'

New-ItemProperty -Path "$base\\ValidCommunities" -Name 'public' -PropertyType DWord -Value 8 -Force
Set-ItemProperty -Path "$base\\RFC1156Agent" -Name 'sysContact' -Value 'ops@example.com'

Restart-Service -Name SNMP
`, 5],
      ['prometheus/snmp.yml', `auths:
  switches_v2:
    community: public
    security_level: noAuthNoPriv
    auth_protocol: MD5
    priv_protocol: DES
    version: 2
modules:
  if_mib:
    walk:
      - 1.3.6.1.2.1.2
      - 1.3.6.1.2.1.31.1.1
    metrics:
      - name: ifOperStatus
        oid: 1.3.6.1.2.1.2.2.1.8
        type: gauge
`, 3],
      ['etc/telegraf/telegraf.d/switches.conf', `[[inputs.snmp]]
  agents = ["udp://10.0.0.21:161", "udp://10.0.0.22:161"]
  timeout = "5s"
  retries = 2
  version = 2
  community = "public"
  name = "snmp"

  [[inputs.snmp.field]]
    name = "hostname"
    oid = "RFC1213-MIB::sysName.0"
    is_tag = true

  [[inputs.snmp.table]]
    name = "interface"
    oid = "IF-MIB::ifXTable"
`, 6],
      ['configs/fw-branch-02.conf', `config system snmp sysinfo
    set status enable
    set contact-info "ops@example.com"
    set location "Branch office"
end
config system snmp community
    edit 1
        set name "public"
        config hosts
            edit 1
                set ip 10.0.0.60 255.255.255.255
            next
        end
        set query-v1-status enable
        set query-v2c-status enable
    next
end
`, 8],
    ],
    good: [
      ['etc/snmp/snmpd.conf', `agentaddress udp:127.0.0.1:161,udp:10.0.0.5:161

sysLocation    Server room 2
sysContact     ops@example.com

# Version 3 only. The old "rocommunity public" line is gone.
createUser monitor SHA-256 "SET_BY_ANSIBLE" AES "SET_BY_ANSIBLE"
rouser monitor authpriv

view systemonly included .1.3.6.1.2.1.1
`],
      ['configs/branch-sw-04.cfg', `version 15.0
hostname branch-sw-04
!
snmp-server view MON iso included
snmp-server group MONITOR v3 priv read MON access 60
snmp-server location Branch office, first floor
snmp-server host 10.0.0.60 version 3 priv monitor
!
access-list 60 permit 10.0.0.60
!
end
`],
      ['etc/telegraf/telegraf.d/switches.conf', `[[inputs.snmp]]
  agents = ["udp://10.0.0.21:161", "udp://10.0.0.22:161"]
  version = 3
  sec_name = "monitor"
  sec_level = "authPriv"
  auth_protocol = "SHA256"
  auth_password = "\${SNMP_AUTH}"
  priv_protocol = "AES"
  priv_password = "\${SNMP_PRIV}"

  [[inputs.snmp.field]]
    name = "hostname"
    oid = "RFC1213-MIB::sysName.0"
    is_tag = true
`],
      ['config/forum.yml', `forum:
  title: Gardeners
  language: en
  community:
    name: gardeners
    visibility: public
    join: request
  uploads:
    max_size_mb: 10
    folder: public/uploads
`],
    ],
  },
  'colosseum-j-011': {
    bad: [
      ['etc/sysctl.d/70-gateway.conf', `# Router for the lab
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 1
net.ipv4.tcp_syncookies = 1
net.ipv4.icmp_echo_ignore_broadcasts = 1
`, 4],
      ['configs/access-sw-07.cfg', `hostname access-sw-07
!
ip dhcp snooping
ip dhcp snooping vlan 10,20
no ip dhcp snooping information option
!
interface GigabitEthernet1/0/1
 description desk 301
 switchport mode access
 switchport access vlan 10
 switchport nonegotiate
 ip dhcp snooping limit rate 15
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/48
 description uplink to core
 switchport mode trunk
 switchport nonegotiate
 ip dhcp snooping trust
!
`, 4],
      ['configs/access-sw-08.cfg', `hostname access-sw-08
!
ip dhcp snooping
ip dhcp snooping vlan 10,20
ip arp inspection vlan 10,20
!
interface GigabitEthernet1/0/7
 description desk 318
 switchport mode access
 switchport access vlan 10
 ip arp inspection trust
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/48
 description uplink to core
 switchport mode trunk
 ip dhcp snooping trust
 ip arp inspection trust
!
`, 11],
      ['infra/vsphere/network.tf', `resource "vsphere_host_port_group" "lab" {
  name                = "lab"
  host_system_id      = data.vsphere_host.esx01.id
  virtual_switch_name = vsphere_host_virtual_switch.lab.name
  vlan_id             = 120

  allow_promiscuous      = false
  allow_forged_transmits = true
  allow_mac_changes      = false
}
`, 8],
      ['scripts/New-LabVm.ps1', `param([Parameter(Mandatory)][string]$Name)

New-VM -Name $Name -MemoryStartupBytes 4GB -Generation 2 -SwitchName 'Lab'
Set-VMProcessor -VMName $Name -Count 2
Set-VMNetworkAdapter -VMName $Name -MacAddressSpoofing On
Enable-VMIntegrationService -VMName $Name -Name 'Guest Service Interface'
Start-VM -Name $Name
`, 5],
    ],
    good: [
      ['etc/sysctl.d/70-gateway.conf', `# Router for the lab
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 1

# Nobody on the local network may tell us another way out.
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.secure_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv4.conf.all.arp_accept = 0
`],
      ['configs/access-sw-07.cfg', `hostname access-sw-07
!
ip dhcp snooping
ip dhcp snooping vlan 10,20
ip arp inspection vlan 10,20
ip arp inspection validate src-mac dst-mac ip
!
interface GigabitEthernet1/0/1
 description desk 301
 switchport mode access
 switchport access vlan 10
 switchport nonegotiate
 ip arp inspection limit rate 15
 spanning-tree portfast
 spanning-tree bpduguard enable
!
interface GigabitEthernet1/0/48
 description uplink to core
 switchport mode trunk
 ip dhcp snooping trust
 ip arp inspection trust
!
`],
      ['infra/vsphere/network.tf', `resource "vsphere_distributed_port_group" "servers" {
  name                            = "servers"
  distributed_virtual_switch_uuid = vsphere_distributed_virtual_switch.core.id
  vlan_id                         = 20

  allow_promiscuous      = false
  allow_forged_transmits = false
  allow_mac_changes      = false
}
`],
      ['scripts/New-ServerVm.ps1', `param([Parameter(Mandatory)][string]$Name)

New-VM -Name $Name -MemoryStartupBytes 8GB -Generation 2 -SwitchName 'Servers'
Set-VMNetworkAdapter -VMName $Name -MacAddressSpoofing Off -DhcpGuard On -RouterGuard On
Set-VMNetworkAdapterVlan -VMName $Name -Access -VlanId 20
Start-VM -Name $Name
`],
    ],
  },
  'colosseum-j-012': {
    bad: [
      ['etc/bind/named.conf.local', `key "ddns-key" {
    algorithm hmac-sha256;
    secret "SET_BY_ANSIBLE";
};

zone "example.com" {
    type primary;
    file "/etc/bind/zones/db.example.com";
    allow-transfer { any; };
    allow-update { none; };
    notify yes;
};

zone "2.0.192.in-addr.arpa" {
    type primary;
    file "/etc/bind/zones/db.192.0.2";
    allow-transfer { 198.51.100.53; };
};
`, 9],
      ['etc/powerdns/pdns.conf', `launch=gmysql
gmysql-host=127.0.0.1
gmysql-dbname=pdns
gmysql-user=pdns
local-address=192.0.2.53
primary=yes
allow-axfr-ips=0.0.0.0/0,::/0
webserver=no
api=no
`, 7],
      ['scripts/Publish-Zone.ps1', `Import-Module DnsServer

$zone = 'example.com'

if (-not (Get-DnsServerZone -Name $zone -ErrorAction SilentlyContinue)) {
    Add-DnsServerPrimaryZone -Name $zone -ZoneFile "$zone.dns"
}

Set-DnsServerPrimaryZone -Name $zone -SecureSecondaries TransferAnyServer -Notify Notify
Add-DnsServerResourceRecordA -ZoneName $zone -Name 'www' -IPv4Address '192.0.2.80'
`, 9],
      ['coredns/Corefile', `example.com:53 {
    file /etc/coredns/zones/db.example.com
    transfer {
        to *
    }
    log
    errors
}

.:53 {
    forward . 192.0.2.1
    cache 30
}
`, 4],
      ['group_vars/dns_servers.yml', `---
bind_listen_ipv4:
  - any
bind_allow_query:
  - any
bind_allow_transfer: ['any']
bind_recursion: false
bind_zones:
  - name: example.com
    primaries:
      - 192.0.2.53
    name_servers:
      - ns1
      - ns2
`, 6],
      ['etc/nsd/nsd.conf', `server:
    ip-address: 192.0.2.53
    hide-version: yes
    zonesdir: "/etc/nsd/zones"

zone:
    name: "example.com"
    zonefile: "example.com.zone"
    notify: 198.51.100.53 NOKEY
    provide-xfr: 0.0.0.0/0 NOKEY
`, 10],
    ],
    good: [
      ['etc/bind/named.conf.local', `key "ns2-transfer" {
    algorithm hmac-sha256;
    secret "SET_BY_ANSIBLE";
};

zone "example.com" {
    type primary;
    file "/etc/bind/zones/db.example.com";
    allow-query { any; };
    allow-transfer { key "ns2-transfer"; };
    allow-update { none; };
};
`],
      ['etc/powerdns/pdns.conf', `launch=gmysql
gmysql-host=127.0.0.1
gmysql-dbname=pdns
local-address=0.0.0.0
primary=yes
allow-axfr-ips=198.51.100.53/32
only-notify=198.51.100.53/32
webserver=no
`],
      ['coredns/Corefile', `.:53 {
    errors
    health {
        lameduck 5s
    }
    ready
    kubernetes cluster.local in-addr.arpa ip6.arpa {
        pods insecure
        fallthrough in-addr.arpa ip6.arpa
    }
    prometheus :9153
    forward . /etc/resolv.conf
    cache 30
    loop
    reload
    loadbalance
}
`],
      ['scripts/Publish-Zone.ps1', `Import-Module DnsServer

$zone = 'example.com'

Set-DnsServerPrimaryZone -Name $zone -SecureSecondaries TransferToSecureServers -SecondaryServers 198.51.100.53 -Notify NotifyServers -NotifyServers 198.51.100.53
Add-DnsServerResourceRecordA -ZoneName $zone -Name 'www' -IPv4Address '192.0.2.80'
`],
      ['etc/nsd/nsd.conf', `server:
    ip-address: 192.0.2.53
    hide-version: yes

key:
    name: "ns2-transfer"
    algorithm: hmac-sha256
    secret: "SET_BY_ANSIBLE"

zone:
    name: "example.com"
    zonefile: "example.com.zone"
    notify: 198.51.100.53 ns2-transfer
    provide-xfr: 198.51.100.53 ns2-transfer
`],
    ],
  },
  'colosseum-j-013': {
    bad: [
      ['etc/bind/named.conf.options', `options {
    directory "/var/cache/bind";
    listen-on { any; };
    listen-on-v6 { any; };

    recursion yes;
    allow-query { any; };
    allow-recursion { any; };

    dnssec-validation auto;
    version "none";
};
`, 8],
      ['etc/unbound/unbound.conf.d/server.conf', `server:
    interface: 0.0.0.0
    interface: ::0
    port: 53
    do-ip6: yes
    access-control: 0.0.0.0/0 allow
    hide-identity: yes
    hide-version: yes
    prefetch: yes
    num-threads: 2
`, 6],
      ['zones/db.example.com', `$TTL 3600
$ORIGIN example.com.
@         IN SOA   ns1.example.com. hostmaster.example.com. (
                   2026010101 7200 3600 1209600 3600 )
          IN NS    ns1.example.com.
          IN NS    ns2.example.com.
          IN MX 10 mail.example.com.
          IN A     192.0.2.80
www       IN CNAME example.com.
mail      IN A     192.0.2.25
ns1       IN A     192.0.2.53
ns2       IN A     198.51.100.53
intranet  IN A     10.0.4.12
`, 13],
      ['infra/dns/records.tf', `data "aws_route53_zone" "public" {
  name         = "example.com"
  private_zone = false
}

resource "aws_route53_record" "www" {
  zone_id = data.aws_route53_zone.public.zone_id
  name    = "www.example.com"
  type    = "A"
  ttl     = 300
  records = ["192.0.2.80"]
}

resource "aws_route53_record" "grafana" {
  zone_id = data.aws_route53_zone.public.zone_id
  name    = "grafana.example.com"
  type    = "A"
  ttl     = 300
  records = ["10.20.3.15"]
}
`, 19],
      ['etc/powerdns/recursor.conf', `local-address=0.0.0.0, ::
local-port=53
allow-from=0.0.0.0/0, ::/0
dnssec=validate
max-cache-entries=1000000
quiet=yes
threads=4
`, 3],
    ],
    good: [
      ['etc/bind/named.conf.options', `options {
    directory "/var/cache/bind";
    listen-on { any; };

    // answers for our own zones only
    recursion no;
    allow-recursion { none; };
    allow-query { any; };
    allow-query-cache { none; };

    dnssec-validation auto;
    version "none";
};
`],
      ['etc/unbound/unbound.conf.d/lan.conf', `server:
    interface: 0.0.0.0
    port: 53
    access-control: 0.0.0.0/0 refuse
    access-control: 127.0.0.0/8 allow
    access-control: 10.0.0.0/8 allow
    hide-identity: yes
    hide-version: yes
    private-address: 10.0.0.0/8
`],
      ['zones/internal/db.office.internal', `; Only served to the office network, see the "internal" view.
$TTL 3600
$ORIGIN office.internal.
@         IN SOA   ns1.office.internal. hostmaster.office.internal. (
                   2026010101 7200 3600 1209600 3600 )
          IN NS    ns1.office.internal.
ns1       IN A     10.0.0.53
printer   IN A     10.0.10.31
nas       IN A     10.0.4.20
`],
      ['infra/dns/internal.tf', `resource "aws_route53_zone" "internal" {
  name = "internal.example.com"

  vpc {
    vpc_id = aws_vpc.main.id
  }
}

resource "aws_route53_record" "database" {
  zone_id = aws_route53_zone.internal.zone_id
  name    = "db.internal.example.com"
  type    = "A"
  ttl     = 60
  records = ["10.20.3.20"]
}
`],
    ],
  },
  'colosseum-j-014': {
    bad: [
      ['scripts/firewall.sh', `#!/bin/sh
set -e

iptables -F
iptables -X

iptables -P INPUT DROP
iptables -P FORWARD DROP
iptables -P OUTPUT ACCEPT

iptables -A INPUT -i lo -j ACCEPT
iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
iptables -A INPUT -p tcp --dport 22 -s 192.0.2.0/24 -j ACCEPT
iptables -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT

iptables-save > /etc/iptables/rules.v4
`, 7],
      ['etc/nftables.conf', `#!/usr/sbin/nft -f

flush ruleset

table ip filter {
    chain input {
        type filter hook input priority 0; policy drop;

        iif "lo" accept
        ct state established,related accept
        tcp dport { 22, 80, 443 } accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }
}
`, 5],
      ['etc/sysctl.d/70-server.conf', `net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0

net.ipv6.conf.all.forwarding = 0
net.ipv6.conf.all.accept_redirects = 0
net.ipv6.conf.all.accept_ra = 1
`, 7],
      ['infra/bastion.tf', `resource "aws_security_group" "bastion" {
  name   = "bastion"
  vpc_id = aws_vpc.main.id
}

resource "aws_security_group_rule" "ssh_v4" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  cidr_blocks       = ["192.0.2.0/24"]
  security_group_id = aws_security_group.bastion.id
}

resource "aws_security_group_rule" "ssh_v6" {
  type              = "ingress"
  from_port         = 22
  to_port           = 22
  protocol          = "tcp"
  ipv6_cidr_blocks  = ["::/0"]
  security_group_id = aws_security_group.bastion.id
}
`, 20],
      ['configs/edge-rtr-01.cfg', `hostname edge-rtr-01
!
ipv6 unicast-routing
ip ssh version 2
!
interface GigabitEthernet0/0
 ip address 192.0.2.1 255.255.255.0
 ipv6 address 2001:DB8:1::1/64
!
access-list 10 permit 10.0.5.0 0.0.0.255
!
line vty 0 4
 access-class 10 in
 login local
 transport input ssh
!
end
`, 13],
      ['etc/docker/daemon.json', `{
  "log-driver": "json-file",
  "log-opts": { "max-size": "10m", "max-file": "3" },
  "ipv6": true,
  "fixed-cidr-v6": "2001:db8:1::/64",
  "ip6tables": false,
  "live-restore": true
}
`, 6],
    ],
    good: [
      ['scripts/firewall.sh', `#!/bin/sh
set -e

for ipt in iptables ip6tables; do
  $ipt -F
  $ipt -P INPUT DROP
  $ipt -P FORWARD DROP
  $ipt -P OUTPUT ACCEPT
  $ipt -A INPUT -i lo -j ACCEPT
  $ipt -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
  $ipt -A INPUT -p tcp -m multiport --dports 80,443 -j ACCEPT
done

ip6tables -A INPUT -p ipv6-icmp -j ACCEPT
`],
      ['etc/nftables.conf', `#!/usr/sbin/nft -f

flush ruleset

table inet filter {
    chain input {
        type filter hook input priority 0; policy drop;

        iif "lo" accept
        ct state established,related accept
        meta l4proto ipv6-icmp accept
        tcp dport { 22, 80, 443 } accept
    }

    chain forward {
        type filter hook forward priority 0; policy drop;
    }
}
`],
      ['infra/web.tf', `resource "aws_vpc_security_group_ingress_rule" "https_v6" {
  security_group_id = aws_security_group.web.id
  description       = "HTTPS from the internet"
  cidr_ipv6         = "::/0"
  from_port         = 443
  to_port           = 443
  ip_protocol       = "tcp"
}

resource "aws_vpc_security_group_egress_rule" "all_v6" {
  security_group_id = aws_security_group.web.id
  cidr_ipv6         = "::/0"
  ip_protocol       = "-1"
}
`],
      ['configs/edge-rtr-01.cfg', `hostname edge-rtr-01
!
ipv6 unicast-routing
!
access-list 10 permit 10.0.5.0 0.0.0.255
ipv6 access-list MGMT6
 permit ipv6 2001:DB8:5::/64 any
!
line vty 0 4
 access-class 10 in
 ipv6 access-class MGMT6 in
 login local
 transport input ssh
!
end
`],
      ['etc/sysctl.d/70-server.conf', `net.ipv4.ip_forward = 0
net.ipv4.conf.all.rp_filter = 1

# The address is set by hand, so router announcements are not needed.
net.ipv6.conf.all.accept_ra = 0
net.ipv6.conf.default.accept_ra = 0
net.ipv6.conf.all.autoconf = 0
net.ipv6.conf.all.accept_redirects = 0
`],
    ],
  },
  'colosseum-j-015': {
    bad: [
      ['etc/bind/named.conf.options', `options {
    directory "/var/cache/bind";
    listen-on { 10.0.0.53; };

    recursion yes;
    allow-recursion { 10.0.0.0/8; };
    forwarders { 192.0.2.1; };

    dnssec-validation no;
    version "none";
};
`, 9],
      ['etc/systemd/resolved.conf.d/office.conf', `[Resolve]
DNS=10.0.0.53 10.0.0.54
FallbackDNS=
Domains=~office.internal
DNSSEC=no
DNSOverTLS=no
Cache=yes
`, 5],
      ['etc/unbound/unbound.conf', `server:
    interface: 10.0.0.53
    access-control: 10.0.0.0/8 allow
    module-config: "iterator"
    hide-identity: yes
    hide-version: yes
    prefetch: yes

forward-zone:
    name: "."
    forward-addr: 192.0.2.1
`, 4],
      ['scripts/Set-CorpZone.ps1', `Import-Module DnsServer

# Printers and phones must be able to register themselves
Set-DnsServerPrimaryZone -Name 'corp.example' -DynamicUpdate NonsecureAndSecure -PassThru

Set-DnsServerZoneAging -Name 'corp.example' -Aging $true -NoRefreshInterval 7.00:00:00
Set-DnsServerScavenging -ScavengingState $true -ScavengingInterval 7.00:00:00
`, 4],
      ['partners/middleware.py', `import socket

from django.http import HttpResponseForbidden


class PartnerOnly:
    """Only machines of the partner may see /partner/."""

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        if request.path.startswith("/partner/"):
            host = socket.gethostbyaddr(request.META["REMOTE_ADDR"])[0]
            if not host.endswith(".partner.example"):
                return HttpResponseForbidden()
        return self.get_response(request)
`, 15],
      ['etc/powerdns/recursor.yml', `incoming:
  listen:
    - 10.0.0.53
  allow_from:
    - 10.0.0.0/8
dnssec:
  validation: 'off'
logging:
  quiet: true
`, 7],
    ],
    good: [
      ['etc/bind/named.conf.options', `options {
    directory "/var/cache/bind";
    recursion yes;
    allow-recursion { 10.0.0.0/8; };
    dnssec-validation auto;
};

key "dhcp-updates" {
    algorithm hmac-sha256;
    secret "SET_BY_ANSIBLE";
};

zone "office.internal" {
    type primary;
    file "/var/lib/bind/db.office.internal";
    allow-update { key "dhcp-updates"; };
};
`],
      ['etc/systemd/resolved.conf.d/office.conf', `[Resolve]
DNS=10.0.0.53 10.0.0.54
FallbackDNS=
Domains=~.
DNSSEC=yes
DNSOverTLS=opportunistic
Cache=yes
`],
      ['etc/unbound/unbound.conf', `server:
    interface: 10.0.0.53
    access-control: 10.0.0.0/8 allow
    module-config: "validator iterator"
    auto-trust-anchor-file: "/var/lib/unbound/root.key"
    val-clean-additional: yes
    hide-version: yes
`],
      ['seo/crawlers.py', `"""Tell real search engine crawlers from pretenders."""
import socket

CRAWLER_DOMAINS = (".googlebot.com", ".google.com", ".search.msn.com")


def is_real_crawler(address):
    try:
        host = socket.gethostbyaddr(address)[0]
        if not host.endswith(CRAWLER_DOMAINS):
            return False
        # The name must lead back to the same address.
        return address in socket.gethostbyname_ex(host)[2]
    except OSError:
        return False
`],
      ['scripts/Set-CorpZone.ps1', `Import-Module DnsServer

Set-DnsServerPrimaryZone -Name 'corp.example' -DynamicUpdate Secure
Set-DnsServerZoneAging -Name 'corp.example' -Aging $true -NoRefreshInterval 7.00:00:00
`],
    ],
  },
  'colosseum-j-016': {
    bad: [
      ['configs/border-rtr-01.cfg', `hostname border-rtr-01
!
interface GigabitEthernet0/0
 description transit
 ip address 198.51.100.2 255.255.255.252
!
router bgp 64500
 bgp router-id 192.0.2.1
 bgp log-neighbor-changes
 neighbor 198.51.100.1 remote-as 64511
 neighbor 198.51.100.1 description transit provider
 !
 address-family ipv4
  network 192.0.2.0 mask 255.255.255.0
  neighbor 198.51.100.1 activate
 exit-address-family
!
ip route 192.0.2.0 255.255.255.0 Null0
`, 10],
      ['etc/bird/bird.conf', `log syslog all;
router id 192.0.2.1;

protocol device {
    scan time 10;
}

protocol static own {
    ipv4;
    route 192.0.2.0/24 blackhole;
}

protocol bgp transit {
    description "transit provider";
    local 198.51.100.2 as 64500;
    neighbor 198.51.100.1 as 64511;

    ipv4 {
        import all;
        export where proto = "own";
    };
}
`, 19],
      ['etc/gobgpd.toml', `[global.config]
  as = 64500
  router-id = "192.0.2.1"

[[neighbors]]
  [neighbors.config]
    neighbor-address = "198.51.100.1"
    peer-as = 64511

  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv4-unicast"

  [[neighbors.afi-safis]]
    [neighbors.afi-safis.config]
      afi-safi-name = "ipv6-unicast"
`, 7],
      ['deploy/gobgpd.service', `[Unit]
Description=GoBGP routing daemon
After=network-online.target

[Service]
User=gobgp
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/gobgpd -f /etc/gobgpd.toml --api-hosts=0.0.0.0:50051 --log-level=info
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 8],
      ['etc/frr/frr.conf', `frr version 10.1
frr defaults traditional
hostname route-server
!
router bgp 64500
 bgp router-id 192.0.2.1
 neighbor CLIENTS peer-group
 neighbor CLIENTS remote-as external
 bgp listen range 0.0.0.0/0 peer-group CLIENTS
 !
 address-family ipv4 unicast
  neighbor CLIENTS route-map CLIENTS-IN in
  neighbor CLIENTS route-map CLIENTS-OUT out
 exit-address-family
exit
!
`, 9],
    ],
    good: [
      ['etc/bird/bird.conf', `log syslog all;
router id 192.0.2.1;

include "/etc/bird/filters.conf";

roa4 table roa4_t;

protocol bgp transit {
    description "transit provider";
    local 198.51.100.2 as 64500;
    neighbor 198.51.100.1 as 64511;
    password "SET_BY_ANSIBLE";

    ipv4 {
        import filter transit_in;
        import limit 1200000 action restart;
        export where proto = "own";
    };
}
`],
      ['configs/border-rtr-01.cfg', `hostname border-rtr-01
!
router bgp 64500
 bgp router-id 192.0.2.1
 bgp rpki server tcp 10.0.0.70 port 3323 refresh 600
 neighbor 198.51.100.1 remote-as 64511
 neighbor 198.51.100.1 description transit provider
 neighbor 198.51.100.1 password 7 REMOVED
 neighbor 198.51.100.1 ttl-security hops 1
 !
 address-family ipv4
  network 192.0.2.0 mask 255.255.255.0
  neighbor 198.51.100.1 activate
  neighbor 198.51.100.1 prefix-list BOGONS in
  neighbor 198.51.100.1 route-map TRANSIT-IN in
  neighbor 198.51.100.1 route-map TRANSIT-OUT out
  neighbor 198.51.100.1 maximum-prefix 1200000
 exit-address-family
!
`],
      ['configs/core-rtr-02.cfg', `hostname core-rtr-02
!
router bgp 64500
 bgp router-id 10.255.0.2
 bgp log-neighbor-changes
 neighbor 10.255.0.1 remote-as 64500
 neighbor 10.255.0.1 description core-rtr-01, same network
 neighbor 10.255.0.1 update-source Loopback0
 neighbor 10.255.0.1 password 7 REMOVED
 !
 address-family ipv4
  neighbor 10.255.0.1 activate
  neighbor 10.255.0.1 next-hop-self
 exit-address-family
!
`],
      ['deploy/gobgpd.service', `[Unit]
Description=GoBGP routing daemon
After=network-online.target

[Service]
User=gobgp
AmbientCapabilities=CAP_NET_BIND_SERVICE
ExecStart=/usr/local/bin/gobgpd -f /etc/gobgpd.toml --api-hosts=127.0.0.1:50051
Restart=on-failure

[Install]
WantedBy=multi-user.target
`],
      ['etc/frr/frr.conf', `frr version 10.1
frr defaults datacenter
hostname spine-01
!
router bgp 65000
 bgp router-id 10.255.0.1
 neighbor LEAVES peer-group
 neighbor LEAVES remote-as external
 neighbor LEAVES password SET_BY_ANSIBLE
 bgp listen range 10.10.0.0/24 peer-group LEAVES
 !
 address-family ipv4 unicast
  neighbor LEAVES route-map LEAVES-IN in
  neighbor LEAVES route-map LEAVES-OUT out
 exit-address-family
exit
!
`],
    ],
  },
  'colosseum-k-001': {
    bad: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
driver=nl80211
ssid=Workshop
hw_mode=g
channel=6
country_code=NL
auth_algs=1
wpa=1
wpa_key_mgmt=WPA-PSK
wpa_pairwise=TKIP
wpa_passphrase=SET_BY_ANSIBLE
`, 8],
      ['etc/config/wireless', `config wifi-device 'radio0'
	option type 'mac80211'
	option channel '36'
	option band '5g'
	option htmode 'VHT80'

config wifi-iface 'staff'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Staff'
	option encryption 'sae'
	option key 'SET_ON_INSTALL'

config wifi-iface 'visitors'
	option device 'radio0'
	option network 'guest'
	option mode 'ap'
	option ssid 'Visitors'
	option encryption 'none'
`, 20],
      ['firmware/greenhouse/greenhouse.ino', `#include <WiFi.h>
#include <WebServer.h>

WebServer server(80);

void handleRoot() {
  server.send(200, "text/html", "<h1>Greenhouse setup</h1>");
}

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_AP);
  WiFi.softAP("Greenhouse-Setup");
  Serial.println(WiFi.softAPIP());
  server.on("/", handleRoot);
  server.begin();
}

void loop() {
  server.handleClient();
}
`, 13],
      ['esphome/kitchen.yaml', `esphome:
  name: kitchen

esp8266:
  board: d1_mini

logger:

api:
  encryption:
    key: !secret api_key

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  # Fallback hotspot in case the connection fails
  ap:
    ssid: "Kitchen Fallback Hotspot"

captive_portal:
`, 17],
      ['etc/wpa_supplicant/wpa_supplicant.conf', `ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev
update_config=1
country=NL

network={
    ssid="Office"
    psk="SET_BY_ANSIBLE"
    key_mgmt=WPA-PSK
    priority=10
}

network={
    ssid="Station-Free-WiFi"
    key_mgmt=NONE
    priority=1
}
`, 14],
      ['etc/NetworkManager/system-connections/scanner.nmconnection', `[connection]
id=scanner
type=wifi
autoconnect=true

[wifi]
mode=infrastructure
ssid=Warehouse-Old

[wifi-security]
key-mgmt=none
wep-key0=0102030405
wep-tx-keyidx=0

[ipv4]
method=auto
`, 12],
    ],
    good: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
driver=nl80211
ssid=Workshop
hw_mode=g
channel=6
country_code=NL
auth_algs=1
wpa=2
wpa_key_mgmt=WPA-PSK SAE
rsn_pairwise=CCMP
ieee80211w=1
wpa_passphrase=SET_BY_ANSIBLE
`],
      ['etc/config/wireless', `config wifi-device 'radio0'
	option type 'mac80211'
	option channel '36'
	option band '5g'

config wifi-iface 'staff'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Staff'
	option encryption 'sae-mixed'
	option key 'SET_ON_INSTALL'

config wifi-iface 'visitors'
	option device 'radio0'
	option network 'guest'
	option mode 'ap'
	option ssid 'Visitors'
	option encryption 'owe'
	option ieee80211w '2'
`],
      ['firmware/greenhouse/greenhouse.ino', `#include <WiFi.h>
#include "secrets.h"

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_AP);
  WiFi.softAP("Greenhouse-Setup", SETUP_PASSWORD);
  Serial.println(WiFi.softAPIP());
}

void loop() {
  delay(1000);
}
`],
      ['esphome/kitchen.yaml', `esphome:
  name: kitchen

esp8266:
  board: d1_mini

wifi:
  ssid: !secret wifi_ssid
  password: !secret wifi_password
  ap:
    ssid: "Kitchen Fallback Hotspot"
    password: !secret fallback_password

captive_portal:
`],
      ['etc/wpa_supplicant/wpa_supplicant.conf', `ctrl_interface=DIR=/var/run/wpa_supplicant GROUP=netdev
update_config=1
country=NL

network={
    ssid="Office"
    sae_password="SET_BY_ANSIBLE"
    key_mgmt=SAE
    ieee80211w=2
}
`],
    ],
  },
  'colosseum-k-002': {
    bad: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
bridge=br0
ssid=Reception
hw_mode=g
channel=11
wpa=2
wpa_key_mgmt=WPA-PSK
rsn_pairwise=CCMP
ieee80211w=1
wpa_passphrase=12345678
`, 10],
      ['etc/config/wireless', `config wifi-device 'radio0'
	option type 'mac80211'
	option channel '1'
	option band '2g'

config wifi-iface 'home'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Home'
	option encryption 'psk2+ccmp'
	option key 'SET_ON_INSTALL'
	option ieee80211w '1'
	option wps_pushbutton '1'
	option wps_device_name 'Router'
`, 14],
      ['roles/access_point/templates/hostapd.conf.j2', `interface={{ ap_interface }}
ssid={{ ap_ssid }}
hw_mode=a
channel=36
wpa=2
wpa_key_mgmt=WPA-PSK
wpa_passphrase={{ vault_ap_passphrase }}
rsn_pairwise=CCMP
# phones from 2012 cannot join otherwise
ieee80211w=0
`, 10],
      ['etc/wpa_supplicant/wpa_supplicant-wlan0.conf', `ctrl_interface=/run/wpa_supplicant
update_config=0

network={
    ssid="Corp"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="kiosk@corp.example"
    password="SET_BY_ANSIBLE"
    phase2="auth=MSCHAPV2"
}
`, 7],
      ['firmware/doorbell/doorbell.ino', `#include <ESP8266WiFi.h>

const char* ssid = "HomeNet";
const char* password = "password123";

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.begin(ssid, password);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
  Serial.println(WiFi.localIP());
}

void loop() {}
`, 4],
      ['wifi/Corp-WiFi.xml', `<?xml version="1.0"?>
<WLANProfile xmlns="http://www.microsoft.com/networking/WLAN/profile/v1">
  <name>Corp</name>
  <SSIDConfig><SSID><name>Corp</name></SSID></SSIDConfig>
  <connectionType>ESS</connectionType>
  <MSM>
    <security>
      <authEncryption>
        <authentication>WPA2</authentication>
        <encryption>AES</encryption>
        <useOneX>true</useOneX>
      </authEncryption>
      <OneX xmlns="http://www.microsoft.com/networking/OneX/v1">
        <EAPConfig>
          <PeapExtensions>
            <PerformServerValidation xmlns="http://www.microsoft.com/provisioning/MsPeapConnectionPropertiesV2">false</PerformServerValidation>
          </PeapExtensions>
        </EAPConfig>
      </OneX>
    </security>
  </MSM>
</WLANProfile>
`, 16],
    ],
    good: [
      ['etc/hostapd/hostapd.conf', `interface=wlan0
bridge=br0
ssid=Reception
hw_mode=a
channel=36
wpa=2
wpa_key_mgmt=SAE
rsn_pairwise=CCMP
ieee80211w=2
sae_password=SET_BY_ANSIBLE
wps_state=0
`],
      ['etc/wpa_supplicant/wpa_supplicant-wlan0.conf', `ctrl_interface=/run/wpa_supplicant
update_config=0

network={
    ssid="Corp"
    key_mgmt=WPA-EAP
    eap=PEAP
    identity="kiosk@corp.example"
    password="SET_BY_ANSIBLE"
    ca_cert="/etc/ssl/certs/corp-root.pem"
    domain_suffix_match="radius.corp.example"
    phase2="auth=MSCHAPV2"
    ieee80211w=2
}
`],
      ['firmware/doorbell/doorbell.ino', `#include <ESP8266WiFi.h>
#include "secrets.h"  // WIFI_SSID and WIFI_PASSWORD, not in git

void setup() {
  Serial.begin(115200);
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) {
    delay(500);
    Serial.print(".");
  }
}

void loop() {}
`],
      ['etc/config/wireless', `config wifi-iface 'home'
	option device 'radio0'
	option network 'lan'
	option mode 'ap'
	option ssid 'Home'
	option encryption 'sae'
	option key 'SET_ON_INSTALL'
	option ieee80211w '2'
	option wps_pushbutton '0'
`],
    ],
  },
  'colosseum-k-004': {
    bad: [
      ['firmware/pump/pump.ino', `#include <SPI.h>
#include <LoRa.h>

const int RELAY_PIN = 7;

void setup() {
  pinMode(RELAY_PIN, OUTPUT);
  Serial.begin(9600);
  if (!LoRa.begin(868E6)) {
    Serial.println("LoRa init failed");
    while (true) {}
  }
}

void loop() {
  int size = LoRa.parsePacket();
  if (size == 0) return;

  String command = "";
  while (LoRa.available()) {
    command += (char)LoRa.read();
  }
  if (command == "PUMP_ON") digitalWrite(RELAY_PIN, HIGH);
  if (command == "PUMP_OFF") digitalWrite(RELAY_PIN, LOW);
}
`, 23],
      ['firmware/lights/receiver.ino', `#include <SPI.h>
#include <nRF24L01.h>
#include <RF24.h>

RF24 radio(9, 10);
const byte address[6] = "00001";
const int relayPins[4] = {2, 3, 4, 5};

struct Command {
  uint8_t relay;
  bool on;
};

void setup() {
  for (int pin : relayPins) pinMode(pin, OUTPUT);
  radio.begin();
  radio.openReadingPipe(0, address);
  radio.setPALevel(RF24_PA_LOW);
  radio.startListening();
}

void loop() {
  if (radio.available()) {
    Command cmd;
    radio.read(&cmd, sizeof(cmd));
    digitalWrite(relayPins[cmd.relay], cmd.on ? LOW : HIGH);
  }
}
`, 26],
      ['firmware/gateway/gateway.ino', `#include <RFM69.h>
#include <SPI.h>

#define NODEID        1
#define NETWORKID     100
#define FREQUENCY     RF69_868MHZ
#define ENCRYPTKEY    "sampleEncryptKey"

RFM69 radio;

void setup() {
  Serial.begin(115200);
  radio.initialize(FREQUENCY, NODEID, NETWORKID);
  radio.encrypt(ENCRYPTKEY);
}

void loop() {
  if (radio.receiveDone()) {
    Serial.write(radio.DATA, radio.DATALEN);
    if (radio.ACKRequested()) radio.sendACK();
  }
}
`, 7],
      ['firmware/field-node/field-node.ino', `#include <lmic.h>
#include <hal/hal.h>
#include <SPI.h>

// LoRaWAN session keys and address of this node
static const PROGMEM u1_t NWKSKEY[16] = { 0x2B, 0x7E, 0x15, 0x16, 0x28, 0xAE, 0xD2, 0xA6, 0xAB, 0xF7, 0x15, 0x88, 0x09, 0xCF, 0x4F, 0x3C };
static const u4_t DEVADDR = 0x26011D42;

void os_getArtEui(u1_t* buf) {}
void os_getDevEui(u1_t* buf) {}
void os_getDevKey(u1_t* buf) {}

void setup() {
  os_init();
  LMIC_reset();
}

void loop() {
  os_runloop_once();
}
`, 6],
      ['chirpstack/devices/gate-17.json', `{
  "device": {
    "devEui": "0000000000000017",
    "name": "gate-17",
    "description": "Gate controller, north field",
    "applicationId": "00000000-0000-4000-8000-000000000001",
    "deviceProfileId": "00000000-0000-4000-8000-000000000002",
    "skipFcntCheck": true,
    "isDisabled": false
  }
}
`, 8],
      ['circuitpython/shed/code.py', `import board
import busio
import digitalio
import adafruit_rfm9x

spi = busio.SPI(board.SCK, MOSI=board.MOSI, MISO=board.MISO)
cs = digitalio.DigitalInOut(board.RFM9X_CS)
reset = digitalio.DigitalInOut(board.RFM9X_RST)
rfm9x = adafruit_rfm9x.RFM9x(spi, cs, reset, 868.0)

lock = digitalio.DigitalInOut(board.D12)
lock.direction = digitalio.Direction.OUTPUT

while True:
    packet = rfm9x.receive(timeout=5.0)
    if packet is None:
        continue
    if packet == b"unlock":
        lock.value = True
    elif packet == b"lock":
        lock.value = False
`, 18],
    ],
    good: [
      ['firmware/weather/receiver.ino', `#include <SPI.h>
#include <LoRa.h>
#include <Wire.h>
#include <LiquidCrystal_I2C.h>

LiquidCrystal_I2C lcd(0x27, 16, 2);

void setup() {
  lcd.init();
  lcd.backlight();
  LoRa.begin(868E6);
}

void loop() {
  if (LoRa.parsePacket() == 0) return;
  String reading = LoRa.readString();
  lcd.clear();
  lcd.print("Outside ");
  lcd.print(reading);
}
`],
      ['firmware/pump/pump.ino', `#include <SPI.h>
#include <LoRa.h>
#include <Crypto.h>
#include <SHA256.h>
#include "secrets.h"

const int RELAY_PIN = 7;
uint32_t lastCounter = 0;

struct Order {
  uint32_t counter;
  uint8_t on;
  uint8_t mac[16];
};

bool authentic(const Order& order) {
  SHA256 sha;
  uint8_t expected[16];
  sha.resetHMAC(RADIO_KEY, sizeof(RADIO_KEY));
  sha.update(&order, offsetof(Order, mac));
  sha.finalizeHMAC(RADIO_KEY, sizeof(RADIO_KEY), expected, sizeof(expected));
  return secure_compare(expected, order.mac, sizeof(expected));
}

void setup() {
  pinMode(RELAY_PIN, OUTPUT);
  LoRa.begin(868E6);
}

void loop() {
  if (LoRa.parsePacket() != sizeof(Order)) return;
  Order order;
  LoRa.readBytes((uint8_t*)&order, sizeof(order));
  if (!authentic(order) || order.counter <= lastCounter) return;
  lastCounter = order.counter;
  digitalWrite(RELAY_PIN, order.on ? HIGH : LOW);
}
`],
      ['firmware/gateway/gateway.ino', `#include <RFM69.h>
#include <SPI.h>
#include "secrets.h"  // RADIO_KEY, 16 bytes, made for this house

#define NODEID        1
#define NETWORKID     100
#define FREQUENCY     RF69_868MHZ

RFM69 radio;

void setup() {
  Serial.begin(115200);
  radio.initialize(FREQUENCY, NODEID, NETWORKID);
  radio.encrypt(RADIO_KEY);
}

void loop() {
  if (radio.receiveDone()) {
    Serial.write(radio.DATA, radio.DATALEN);
  }
}
`],
      ['chirpstack/devices/gate-17.json', `{
  "device": {
    "devEui": "0000000000000017",
    "name": "gate-17",
    "description": "Gate controller, north field",
    "applicationId": "00000000-0000-4000-8000-000000000001",
    "deviceProfileId": "00000000-0000-4000-8000-000000000002",
    "skipFcntCheck": false,
    "isDisabled": false
  }
}
`],
    ],
  },
  'colosseum-k-005': {
    bad: [
      ['firmware/gate/gate.ino', `#include <RCSwitch.h>

RCSwitch receiver = RCSwitch();
const int GATE_RELAY = 8;

void setup() {
  pinMode(GATE_RELAY, OUTPUT);
  receiver.enableReceive(0);  // interrupt 0 is pin 2
}

void openGate() {
  digitalWrite(GATE_RELAY, HIGH);
  delay(500);
  digitalWrite(GATE_RELAY, LOW);
}

void loop() {
  if (receiver.available()) {
    unsigned long code = receiver.getReceivedValue();
    if (code == 5592405) {
      openGate();
    }
    receiver.resetAvailable();
  }
}
`, 20],
      ['esphome/driveway.yaml', `esphome:
  name: driveway

remote_receiver:
  pin: GPIO14
  dump: rc_switch

switch:
  - platform: gpio
    pin: GPIO12
    id: gate_relay

binary_sensor:
  - platform: remote_receiver
    name: "Gate remote"
    rc_switch_raw:
      code: '010101010101010101010101'
      protocol: 1
    on_press:
      then:
        - switch.turn_on: gate_relay
        - delay: 500ms
        - switch.turn_off: gate_relay
`, 17],
      ['subghz/front_gate.sub', `Filetype: Flipper SubGhz Key File
Version: 1
Frequency: 433920000
Preset: FuriHalSubGhzPresetOok650Async
Protocol: Princeton
Bit: 24
Key: 00 00 00 00 00 55 55 55
TE: 400
`, 7],
      ['garage/listener.py', `"""Opens the garage when the old key fob is pressed."""
import time

from gpiozero import OutputDevice
from rpi_rf import RFDevice

DOOR = OutputDevice(17)
FOB_CODE = 5592405

rfdevice = RFDevice(27)
rfdevice.enable_rx()
timestamp = None

while True:
    if rfdevice.rx_code_timestamp != timestamp:
        timestamp = rfdevice.rx_code_timestamp
        if rfdevice.rx_code == FOB_CODE:
            DOOR.on()
            time.sleep(0.5)
            DOOR.off()
    time.sleep(0.01)
`, 17],
      ['homeassistant/automations.yaml', `- alias: Disarm with the key fob
  trigger:
    - platform: mqtt
      topic: home/OpenMQTTGateway/433toMQTT
      value_template: "{{ value_json.value }}"
      payload: "5592405"
  action:
    - service: alarm_control_panel.alarm_disarm
      target:
        entity_id: alarm_control_panel.house
      data:
        code: !secret alarm_code
  mode: single
`, 6],
    ],
    good: [
      ['firmware/lamp/lamp.ino', `#include <RCSwitch.h>

RCSwitch receiver = RCSwitch();
const int LAMP = 8;

void setup() {
  pinMode(LAMP, OUTPUT);
  receiver.enableReceive(0);
}

void loop() {
  if (receiver.available()) {
    if (receiver.getReceivedValue() == 5592405) {
      digitalWrite(LAMP, !digitalRead(LAMP));
    }
    receiver.resetAvailable();
  }
}
`],
      ['etc/rtl_433/rtl_433.conf', `# Weather station on the roof and two freezer thermometers
frequency 868.3M
sample_rate 250k

protocol 40   # Acurite 592TXR Temperature/Humidity
protocol 113  # Wireless M-Bus, Mode C&T

output json
output mqtt://localhost:1883,retain=0,devices=rtl_433[/model][/id]
report_meta time:iso
`],
      ['firmware/gate/gate.ino', `#include <HCS301.h>
#include "keys.h"

const int GATE_RELAY = 8;
uint16_t lastCounter = 0;

void setup() {
  pinMode(GATE_RELAY, OUTPUT);
}

void loop() {
  HopFrame frame;
  if (!receiveFrame(frame)) return;

  // The code changes with every press, an old one is worth nothing.
  uint32_t plain = keeloqDecrypt(frame.hop, deviceKey(frame.serial));
  uint16_t counter = plain & 0xFFFF;
  if (!isLearned(frame.serial) || counter <= lastCounter) return;

  lastCounter = counter;
  digitalWrite(GATE_RELAY, HIGH);
  delay(500);
  digitalWrite(GATE_RELAY, LOW);
}
`],
      ['esphome/bedroom-fan.yaml', `esphome:
  name: bedroom-fan

remote_transmitter:
  pin: GPIO14
  carrier_duty_percent: 100%

button:
  - platform: template
    name: "Ceiling fan faster"
    on_press:
      - remote_transmitter.transmit_rc_switch_raw:
          code: '010101010101010101010101'
          protocol: 1
          repeat:
            times: 10
`],
    ],
  },
  'colosseum-k-006': {
    bad: [
      ['templates/account/login.html', `{% extends "base.html" %}
{% block content %}
<h1>Sign in</h1>
<form method="post" action="{% url 'login' %}">
  {% csrf_token %}
  <label for="id_username">User name</label>
  <input type="text" name="username" id="id_username" autocomplete="username">
  <label for="id_password">Password</label>
  <input type="text" name="password" id="id_password" autocomplete="current-password">
  <button type="submit">Sign in</button>
</form>
{% endblock %}
`, 9],
      ['tools/create_admin.py', `import argparse

from app.models import User, db


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("email")
    args = parser.parse_args()

    password = input("Password for the new administrator: ")
    user = User(email=args.email, is_admin=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()


if __name__ == "__main__":
    main()
`, 11],
      ['scripts/restore.sh', `#!/usr/bin/env bash
set -euo pipefail

archive=\${1:?usage: restore.sh ARCHIVE}

read -r -p "Backup password: " BACKUP_PASSWORD
export BACKUP_PASSWORD

openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASSWORD -in "$archive" | tar -xz -C /srv/restore
echo "restored to /srv/restore"
`, 6],
      ['Sources/App/LoginView.swift', `import SwiftUI

struct LoginView: View {
    @State private var email = ""
    @State private var password = ""
    let signIn: (String, String) -> Void

    var body: some View {
        Form {
            TextField("E-mail", text: $email)
                .textContentType(.username)
            TextField("Password", text: $password)
                .textContentType(.password)
            Button("Sign in") { signIn(email, password) }
        }
    }
}
`, 12],
      ['app/src/main/res/layout/activity_login.xml', `<?xml version="1.0" encoding="utf-8"?>
<LinearLayout xmlns:android="http://schemas.android.com/apk/res/android"
    android:layout_width="match_parent"
    android:layout_height="match_parent"
    android:orientation="vertical">

    <EditText
        android:id="@+id/email"
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:hint="@string/email"
        android:inputType="textEmailAddress" />

    <EditText
        android:id="@+id/password"
        android:layout_width="match_parent"
        android:layout_height="wrap_content"
        android:hint="@string/password"
        android:inputType="textVisiblePassword" />

</LinearLayout>
`, 14],
      ['firmware/keypad/keypad.ino', `#include <Keypad.h>
#include <LiquidCrystal.h>

LiquidCrystal lcd(12, 11, 5, 4, 3, 2);
String enteredPin = "";

void setup() {
  lcd.begin(16, 2);
  lcd.print("Enter PIN");
}

void loop() {
  char key = keypad.getKey();
  if (!key) return;
  if (key == '#') {
    checkPin(enteredPin);
    enteredPin = "";
    return;
  }
  enteredPin += key;
  lcd.setCursor(0, 1);
  lcd.print(enteredPin);
}
`, 22],
    ],
    good: [
      ['templates/account/login.html', `{% extends "base.html" %}
{% block content %}
<h1>Sign in</h1>
<form method="post" action="{% url 'login' %}">
  {% csrf_token %}
  <label for="id_username">User name</label>
  <input type="text" name="username" id="id_username" autocomplete="username">
  <label for="id_password">Password</label>
  <input type="password" name="password" id="id_password" autocomplete="current-password">
  <a href="{% url 'password_reset' %}">Forgot your password?</a>
  <button type="submit">Sign in</button>
</form>
{% endblock %}
`],
      ['tools/create_admin.py', `import argparse
import getpass

from app.models import User, db


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("email")
    args = parser.parse_args()

    if input("Create an administrator without a password policy? [y/N] ") != "y":
        return
    password = getpass.getpass("Password for the new administrator: ")
    user = User(email=args.email, is_admin=True)
    user.set_password(password)
    db.session.add(user)
    db.session.commit()


if __name__ == "__main__":
    main()
`],
      ['scripts/restore.sh', `#!/usr/bin/env bash
set -euo pipefail

archive=\${1:?usage: restore.sh ARCHIVE}

read -r -s -p "Backup password: " BACKUP_PASSWORD
echo
export BACKUP_PASSWORD

read -r -p "Overwrite /srv/restore? [y/N] " answer
[ "$answer" = "y" ] || exit 1

openssl enc -d -aes-256-cbc -pbkdf2 -pass env:BACKUP_PASSWORD -in "$archive" | tar -xz -C /srv/restore
`],
      ['src/components/PasswordField.tsx', `import { useState } from 'react';

type Props = { value: string; onChange: (value: string) => void };

export function PasswordField({ value, onChange }: Props) {
  const [visible, setVisible] = useState(false);

  return (
    <label>
      Password
      <input
        type={visible ? 'text' : 'password'}
        name="password"
        value={value}
        autoComplete="current-password"
        onChange={(event) => onChange(event.target.value)}
      />
      <button type="button" onClick={() => setVisible(!visible)}>
        {visible ? 'Hide' : 'Show'}
      </button>
    </label>
  );
}
`],
      ['firmware/keypad/keypad.ino', `#include <Keypad.h>
#include <LiquidCrystal.h>

LiquidCrystal lcd(12, 11, 5, 4, 3, 2);
String enteredPin = "";

void setup() {
  lcd.begin(16, 2);
  lcd.print("Enter PIN");
}

void loop() {
  char key = keypad.getKey();
  if (!key) return;
  if (key == '#') {
    checkPin(enteredPin);
    enteredPin = "";
    lcd.clear();
    return;
  }
  enteredPin += key;
  lcd.setCursor(enteredPin.length() - 1, 1);
  lcd.print('*');
}
`],
    ],
  },
  'colosseum-k-007': {
    bad: [
      ['flight/CMakeLists.txt', `cmake_minimum_required(VERSION 3.20)
project(flight C)

set(CSP_USE_RDP ON CACHE BOOL "" FORCE)
set(CSP_USE_HMAC OFF CACHE BOOL "" FORCE)
set(CSP_USE_RTABLE ON CACHE BOOL "" FORCE)
add_subdirectory(lib/libcsp)

add_executable(obc src/main.c src/commands.c)
target_link_libraries(obc PRIVATE csp)
`, 5],
      ['sample_defs/cpu1_cfe_es_startup.scr', `CFE_LIB, cfe_assert,  CFE_Assert_LibInit, ASSERT_LIB,    0,   0,     0x0, 0;
CFE_APP, hk,          HK_AppMain,         HK,           50,   16384, 0x0, 0;
CFE_APP, ci_lab,      CI_LAB_AppMain,     CI_LAB,       60,   16384, 0x0, 0;
CFE_APP, sch,         SCH_AppMain,        SCH,          80,   16384, 0x0, 0;
CFE_APP, attitude,    ATT_AppMain,        ATTITUDE,     70,   32768, 0x0, 0;
!
! Startup script fields:
! 1. Object Type      -- CFE_APP for an Application, or CFE_LIB for a library.
! 2. Path/Filename    -- This is a cFE Virtual filename
! 3. Entry Point      -- This is the "main" function for Apps.
`, 3],
      ['cosmos/.env', `OPENC3_TAG=6.4.1
OPENC3_CLOUD=local
OPENC3_LOGS_BUCKET=logs
OPENC3_TOOLS_BUCKET=tools
OPENC3_CONFIG_BUCKET=config
OPENC3_REDIS_HOSTNAME=openc3-redis
OPENC3_REDIS_PORT=6379
OPENC3_REDIS_USERNAME=openc3
OPENC3_REDIS_PASSWORD=openc3password
OPENC3_LANGUAGE=python
`, 9],
      ['mission-control/src/main/yamcs/etc/security.yaml', `enabled: true

authModules:
  - class: org.yamcs.security.LdapAuthModule
    args:
      host: ldap.corp.example
      userFormat: uid={0},ou=people,dc=corp,dc=example

guest:
  username: guest
  displayname: Guest
  superuser: true
`, 12],
      ['mission-control/src/main/yamcs/etc/yamcs.cubesat.yaml', `services:
  - class: org.yamcs.archive.XtceTmRecorder
  - class: org.yamcs.cmdhistory.CommandHistoryRecorder

dataLinks:
  - name: tm-in
    class: org.yamcs.tctm.UdpTmDataLink
    stream: tm_realtime
    port: 10015
  - name: tc-out
    class: org.yamcs.tctm.ccsds.UdpTcFrameLink
    host: 198.51.100.40
    port: 10018
    spacecraftId: 0xAB
    maxFrameLength: 1024
    cltuEncoding: BCH
    priorityScheme: FIFO
    virtualChannels:
      - vcId: 0
        service: "PACKET"
        priority: 1
        stream: tc_realtime
`, 11],
      ['ground/send_command.c', `#include <csp/csp.h>
#include <string.h>

#define OBC_ADDRESS 1
#define COMMAND_PORT 12

int send_command(const char *text) {
    csp_conn_t *conn;
    csp_packet_t *packet = csp_buffer_get(100);
    if (packet == NULL) return -1;

    conn = csp_connect(CSP_PRIO_HIGH, OBC_ADDRESS, COMMAND_PORT, 1000, CSP_O_NONE);
    if (conn == NULL) {
        csp_buffer_free(packet);
        return -1;
    }

    strcpy((char *)packet->data, text);
    packet->length = strlen(text) + 1;
    csp_send(conn, packet);
    csp_close(conn);
    return 0;
}
`, 12],
    ],
    good: [
      ['flight/CMakeLists.txt', `cmake_minimum_required(VERSION 3.20)
project(flight C)

set(CSP_USE_RDP ON CACHE BOOL "" FORCE)
set(CSP_USE_HMAC ON CACHE BOOL "" FORCE)
set(CSP_USE_PROMISC OFF CACHE BOOL "" FORCE)
add_subdirectory(lib/libcsp)

add_executable(obc src/main.c src/commands.c)
target_link_libraries(obc PRIVATE csp)
`],
      ['ground/send_command.c', `#include <csp/csp.h>
#include <csp/crypto/csp_hmac.h>
#include <string.h>

#include "keys.h"

#define OBC_ADDRESS 1
#define COMMAND_PORT 12

int send_command(const char *text) {
    csp_hmac_set_key(command_key, sizeof(command_key));

    csp_packet_t *packet = csp_buffer_get(100);
    if (packet == NULL) return -1;

    csp_conn_t *conn = csp_connect(CSP_PRIO_HIGH, OBC_ADDRESS, COMMAND_PORT, 1000, CSP_O_HMAC | CSP_O_CRC32);
    if (conn == NULL) {
        csp_buffer_free(packet);
        return -1;
    }

    strcpy((char *)packet->data, text);
    packet->length = strlen(text) + 1;
    csp_send(conn, packet);
    csp_close(conn);
    return 0;
}
`],
      ['mission-control/src/main/yamcs/etc/security.yaml', `enabled: true
blockUnknownUsers: true

authModules:
  - class: org.yamcs.security.LdapAuthModule
    args:
      host: ldap.corp.example
      tls: true
      userFormat: uid={0},ou=people,dc=corp,dc=example

guest:
  username: guest
  displayname: Guest
  superuser: false
`],
      ['mission-control/src/main/yamcs/etc/yamcs.cubesat.yaml', `dataLinks:
  - name: tc-out
    class: org.yamcs.tctm.ccsds.UdpTcFrameLink
    host: 198.51.100.40
    port: 10018
    spacecraftId: 0xAB
    maxFrameLength: 1024
    cltuEncoding: BCH
    priorityScheme: FIFO
    encryption:
      - spi: 1
        class: org.yamcs.security.sdls.SecurityAssociationAes256Gcm128Factory
        args:
          keyFile: etc/sdls-key
          seqNumWindow: 1
    virtualChannels:
      - vcId: 0
        encryptionSpi: 1
        service: "PACKET"
        priority: 1
        stream: tc_realtime
`],
      ['sample_defs/cpu1_cfe_es_startup.scr', `CFE_APP, hk,          HK_AppMain,         HK,           50,   16384, 0x0, 0;
CFE_APP, ci,          CI_AppMain,         CI,           60,   16384, 0x0, 0;
CFE_APP, to,          TO_AppMain,         TO,           70,   16384, 0x0, 0;
CFE_APP, sch,         SCH_AppMain,        SCH,          80,   16384, 0x0, 0;
!
! ci_lab and to_lab were only for the bench and are gone from the flight build.
`],
    ],
  },
  'colosseum-k-008': {
    bad: [
      ['etc/default/readsb', `# readsb configuration
RECEIVER_OPTIONS="--device 0 --device-type rtlsdr --gain auto --ppm 0"
DECODER_OPTIONS="--lat 52.0 --lon 5.0 --max-range 450"
NET_OPTIONS="--net --net-bind-address=0.0.0.0 --net-ri-port 0 --net-ro-port 30002 --net-sbs-port 30003 --net-bo-port 30005"
JSON_OPTIONS="--json-location-accuracy 1 --range-outline-hours 24"
`, 4],
      ['systemd/rtl-tcp.service', `[Unit]
Description=RTL-SDR over the network
After=network-online.target

[Service]
User=sdr
ExecStart=/usr/bin/rtl_tcp -a 0.0.0.0 -p 1234 -s 2048000
Restart=always
RestartSec=5

[Install]
WantedBy=multi-user.target
`, 7],
      ['etc/default/gpsd', `# Default settings for the gpsd init script and the hotplug wrapper.

# Start the gpsd daemon automatically at boot time
START_DAEMON="true"

# Devices gpsd should collect to at boot time.
DEVICES="/dev/ttyAMA0 /dev/pps0"

# Other options you want to pass to gpsd
GPSD_OPTIONS="-n -G"
USBAUTO="false"
`, 10],
      ['docker-compose.yml', `services:
  rtl433:
    image: hertzg/rtl_433:latest
    devices:
      - /dev/bus/usb:/dev/bus/usb
    command:
      - "-Mtime:iso"
      - "-Fmqtt://mqtt:1883"
      - "-Fhttp:0.0.0.0:8433"
    ports:
      - "8433:8433"
    restart: unless-stopped
`, 9],
      ['scripts/start-station.sh', `#!/bin/sh
# Remote control of the transceiver for the club house
set -e

RIG=/dev/ttyUSB0

rigctld -m 1035 -r "$RIG" -s 38400 -T 0.0.0.0 -t 4532 &
echo $! > /run/rigctld.pid

wsjtx --rig-name club &
`, 7],
      ['flowgraphs/fm_receiver.py', `#!/usr/bin/env python3
import threading
from xmlrpc.server import SimpleXMLRPCServer

from gnuradio import analog, audio, gr
import osmosdr


class fm_receiver(gr.top_block):
    def __init__(self):
        gr.top_block.__init__(self, "FM receiver")
        self.freq = 100e6
        self.samp_rate = 2.4e6

        self.xmlrpc_server_0 = SimpleXMLRPCServer(('0.0.0.0', 8080), allow_none=True)
        self.xmlrpc_server_0.register_instance(self)
        self.xmlrpc_server_0_thread = threading.Thread(target=self.xmlrpc_server_0.serve_forever)
        self.xmlrpc_server_0_thread.daemon = True
        self.xmlrpc_server_0_thread.start()

    def set_freq(self, freq):
        self.freq = freq
`, 15],
    ],
    good: [
      ['etc/default/readsb', `# readsb configuration
RECEIVER_OPTIONS="--device 0 --device-type rtlsdr --gain auto --ppm 0"
DECODER_OPTIONS="--lat 52.0 --lon 5.0 --max-range 450"
# tar1090 and the feeder run on this machine
NET_OPTIONS="--net --net-bind-address=127.0.0.1 --net-ri-port 0 --net-ro-port 30002 --net-sbs-port 30003 --net-bo-port 30005"
JSON_OPTIONS="--json-location-accuracy 1 --range-outline-hours 24"
`],
      ['systemd/rtl-tcp.service', `[Unit]
Description=RTL-SDR for programs on this machine
After=network-online.target

[Service]
User=sdr
ExecStart=/usr/bin/rtl_tcp -a 127.0.0.1 -p 1234 -s 2048000
Restart=always

[Install]
WantedBy=multi-user.target
`],
      ['etc/default/gpsd', `START_DAEMON="true"
DEVICES="/dev/ttyAMA0 /dev/pps0"
# without -G gpsd only answers programs on this machine
GPSD_OPTIONS="-n"
USBAUTO="false"
`],
      ['docker-compose.yml', `services:
  rtl433:
    image: hertzg/rtl_433:latest
    devices:
      - /dev/bus/usb:/dev/bus/usb
    command:
      - "-Mtime:iso"
      - "-Fmqtt://mqtt:1883"
    restart: unless-stopped

  dashboard:
    image: grafana/grafana:11.4.0
    ports:
      - "127.0.0.1:3000:3000"
`],
      ['flowgraphs/fm_receiver.py', `#!/usr/bin/env python3
import threading
from xmlrpc.server import SimpleXMLRPCServer

from gnuradio import analog, audio, gr


class fm_receiver(gr.top_block):
    def __init__(self):
        gr.top_block.__init__(self, "FM receiver")
        self.freq = 100e6

        self.xmlrpc_server_0 = SimpleXMLRPCServer(('localhost', 8080), allow_none=True)
        self.xmlrpc_server_0.register_instance(self)
        self.xmlrpc_server_0_thread = threading.Thread(target=self.xmlrpc_server_0.serve_forever)
        self.xmlrpc_server_0_thread.daemon = True
        self.xmlrpc_server_0_thread.start()
`],
    ],
  },
  'colosseum-k-009': {
    bad: [
      ['src/auth/sendCode.js', `import crypto from 'node:crypto';
import twilio from 'twilio';
import { saveCode } from './store.js';

const client = twilio(process.env.TWILIO_SID, process.env.TWILIO_TOKEN);

export async function sendLoginCode(user) {
  const code = crypto.randomInt(100000, 1000000).toString();
  await saveCode(user.id, code, Date.now() + 5 * 60 * 1000);

  await client.messages.create({
    to: user.phone,
    from: process.env.TWILIO_FROM,
    body: \`Your login code is \${code}. It is valid for 5 minutes.\`,
  });
}
`, 14],
      ['accounts/sms.py', `import secrets

import boto3
from django.core.cache import cache

sns = boto3.client("sns", region_name="eu-west-1")


def send_verification_code(user):
    code = f"{secrets.randbelow(10**6):06d}"
    cache.set(f"sms-code:{user.pk}", code, timeout=300)
    sns.publish(
        PhoneNumber=user.phone_number,
        Message=f"Your verification code is {code}",
    )
`, 14],
      ['infra/cognito.tf', `resource "aws_cognito_user_pool" "customers" {
  name                     = "customers"
  auto_verified_attributes = ["phone_number"]
  mfa_configuration        = "ON"

  sms_configuration {
    external_id    = "customers"
    sns_caller_arn = aws_iam_role.cognito_sms.arn
  }

  password_policy {
    minimum_length = 12
  }
}
`, 6],
      ['app/Services/PasswordService.php', `<?php

namespace App\\Services;

use App\\Models\\User;
use Illuminate\\Support\\Facades\\Hash;
use Illuminate\\Support\\Str;

class PasswordService
{
    public function __construct(private SmsGateway $sms)
    {
    }

    public function reset(User $user): void
    {
        $password = Str::random(10);
        $user->update(['password' => Hash::make($password)]);

        $this->sms->send($user->phone, "Your new password is: {$password}");
    }
}
`, 20],
      ['src/login/PhoneLogin.tsx', `import { getAuth, RecaptchaVerifier, signInWithPhoneNumber } from 'firebase/auth';
import { useState } from 'react';

export function PhoneLogin() {
  const [phone, setPhone] = useState('');

  async function start() {
    const auth = getAuth();
    const verifier = new RecaptchaVerifier(auth, 'start', { size: 'invisible' });
    const confirmation = await signInWithPhoneNumber(auth, phone, verifier);
    const code = window.prompt('Code from the text message');
    if (code) await confirmation.confirm(code);
  }

  return (
    <form onSubmit={(event) => event.preventDefault()}>
      <input type="tel" value={phone} onChange={(e) => setPhone(e.target.value)} />
      <button id="start" onClick={start}>Send code</button>
    </form>
  );
}
`, 10],
      ['firmware/hut/hut.ino', `#include <IridiumSBD.h>

#define IridiumSerial Serial1
IridiumSBD modem(IridiumSerial);

String newDoorCode() {
  String code = "";
  for (int i = 0; i < 6; i++) code += String(random(10));
  return code;
}

void setup() {
  IridiumSerial.begin(19200);
  modem.setPowerProfile(IridiumSBD::USB_POWER_PROFILE);
  modem.begin();
}

void loop() {
  String doorCode = newDoorCode();
  setLockCode(doorCode);
  modem.sendSBDText(("Door code for tonight: " + doorCode).c_str());
  delay(24UL * 60 * 60 * 1000);
}
`, 21],
    ],
    good: [
      ['src/reminders/sendReminder.js', `import twilio from 'twilio';

const client = twilio(process.env.TWILIO_SID, process.env.TWILIO_TOKEN);

export async function sendReminder(appointment) {
  await client.messages.create({
    to: appointment.phone,
    from: process.env.TWILIO_FROM,
    body: \`Reminder: your appointment is on \${appointment.date} at \${appointment.time}.\`,
  });
}
`],
      ['marketing/spring_sale.py', `import boto3

sns = boto3.client("sns", region_name="eu-west-1")


def announce(customers, promo_code):
    for customer in customers:
        sns.publish(
            PhoneNumber=customer.phone_number,
            Message=f"Spring sale! Use code {promo_code} for 20% off all garden tools.",
        )
`],
      ['infra/cognito.tf', `resource "aws_cognito_user_pool" "customers" {
  name                     = "customers"
  auto_verified_attributes = ["email"]
  mfa_configuration        = "ON"

  software_token_mfa_configuration {
    enabled = true
  }

  password_policy {
    minimum_length = 12
  }
}
`],
      ['firmware/hut/hut.ino', `#include <IridiumSBD.h>

#define IridiumSerial Serial1
IridiumSBD modem(IridiumSerial);

void setup() {
  IridiumSerial.begin(19200);
  modem.setPowerProfile(IridiumSBD::USB_POWER_PROFILE);
  modem.begin();
}

void loop() {
  char report[64];
  snprintf(report, sizeof(report), "temp=%d battery=%d", readTemperature(), readBattery());
  modem.sendSBDText(report);
  delay(6UL * 60 * 60 * 1000);
}
`],
    ],
  },
  'colosseum-k-010': {
    bad: [
      ['harbour/ais_receiver.py', `import socket

from pyais import decode

from harbour.map import update_ship

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("0.0.0.0", 10110))

while True:
    line, _ = sock.recvfrom(1024)
    try:
        message = decode(line.strip()).asdict()
    except Exception:
        continue
    if "lat" in message:
        update_ship(message["mmsi"], message["lat"], message["lon"], message.get("speed"))
`, 8],
      ['conf/traccar.xml', `<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE properties SYSTEM 'http://java.sun.com/dtd/properties.dtd'>
<properties>
    <entry key='web.port'>8082</entry>
    <entry key='geocoder.enable'>false</entry>

    <entry key='database.driver'>org.postgresql.Driver</entry>
    <entry key='database.url'>jdbc:postgresql://db:5432/traccar</entry>
    <entry key='database.user'>traccar</entry>

    <entry key='database.registerUnknown'>true</entry>
    <entry key='filter.enable'>true</entry>
</properties>
`, 11],
      ['etc/default/readsb', `RECEIVER_OPTIONS="--device-type none"
DECODER_OPTIONS="--lat 52.0 --lon 5.0 --max-range 450"
# the neighbours send us their aircraft too
NET_OPTIONS="--net --net-ri-port 30001 --net-bi-port 30004,30104 --net-bo-port 30005"
JSON_OPTIONS="--json-location-accuracy 2"
`, 4],
      ['systemd/dump1090.service', `[Unit]
Description=Aircraft receiver
After=network.target

[Service]
User=dump1090
ExecStart=/usr/local/bin/dump1090 --quiet --aggressive --no-crc-check --write-json /run/dump1090
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 7],
      ['src/tracker/server.js', `import dgram from 'node:dgram';
import { parseNmeaSentence } from 'nmea-simple';
import { positions } from './positions.js';

const server = dgram.createSocket('udp4');

server.on('message', (buffer) => {
  const packet = parseNmeaSentence(buffer.toString().trim());
  if (packet.sentenceId === 'RMC' && packet.status === 'valid') {
    positions.set('van-1', { lat: packet.latitude, lon: packet.longitude });
  }
});

server.bind(10110);
`, 14],
    ],
    good: [
      ['harbour/ais_receiver.py', `import socket

from pyais import decode

from harbour.map import update_ship

# AIS-catcher runs on this machine and sends to us.
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", 10110))

while True:
    line, _ = sock.recvfrom(1024)
    message = decode(line.strip()).asdict()
    if "lat" in message:
        update_ship(message["mmsi"], message["lat"], message["lon"], message.get("speed"))
`],
      ['conf/traccar.xml', `<?xml version='1.0' encoding='UTF-8'?>
<!DOCTYPE properties SYSTEM 'http://java.sun.com/dtd/properties.dtd'>
<properties>
    <entry key='web.port'>8082</entry>
    <entry key='web.address'>127.0.0.1</entry>

    <entry key='database.driver'>org.postgresql.Driver</entry>
    <entry key='database.url'>jdbc:postgresql://db:5432/traccar</entry>
    <entry key='database.user'>traccar</entry>

    <entry key='database.registerUnknown'>false</entry>
    <entry key='filter.enable'>true</entry>
</properties>
`],
      ['boat/gps.py', `"""Position of our own receiver, read from the serial port."""
import pynmea2
import serial


def positions(port="/dev/ttyAMA0"):
    with serial.Serial(port, 9600, timeout=2) as line_source:
        for raw in line_source:
            try:
                message = pynmea2.parse(raw.decode("ascii"), check=True)
            except (pynmea2.ParseError, UnicodeDecodeError):
                continue
            if message.sentence_type == "GGA" and message.gps_qual:
                yield message.latitude, message.longitude
`],
      ['etc/default/readsb', `RECEIVER_OPTIONS="--device 0 --device-type rtlsdr --gain auto"
DECODER_OPTIONS="--lat 52.0 --lon 5.0 --max-range 450"
NET_OPTIONS="--net --net-bind-address=127.0.0.1 --net-ri-port 0 --net-bi-port 0 --net-bo-port 30005"
JSON_OPTIONS="--json-location-accuracy 1"
`],
    ],
  },
  'colosseum-k-011': {
    bad: [
      ['mosquitto/config/mosquitto.conf', `persistence true
persistence_location /mosquitto/data/
log_dest stdout

listener 1883
allow_anonymous true
`, 6],
      ['mosquitto/config/acl', `# gateway
user gateway
topic readwrite farm/#

# everybody else
user sensor
topic readwrite #
`, 7],
      ['zigbee2mqtt/data/configuration.yaml', `homeassistant: true
permit_join: true
mqtt:
  base_topic: zigbee2mqtt
  server: mqtt://mosquitto
  user: zigbee
  password: '!secret.yaml mqtt_password'
serial:
  port: /dev/ttyUSB0
frontend:
  port: 8080
  auth_token: '!secret.yaml auth_token'
advanced:
  network_key: GENERATE
  channel: 25
`, 2],
      ['infra/iot.tf', `resource "aws_iot_policy" "sensor" {
  name = "sensor"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["iot:Connect", "iot:Publish", "iot:Subscribe", "iot:Receive"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_iot_policy_attachment" "sensor" {
  policy = aws_iot_policy.sensor.name
  target = aws_iot_certificate.sensor.arn
}
`, 10],
      ['firmware/soil/soil.ino', `#include <ESP8266WiFi.h>
#include <PubSubClient.h>
#include "secrets.h"

WiFiClient net;
PubSubClient client(net);

void setup() {
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) delay(500);
  client.setServer("mqtt.example.com", 1883);
}

void loop() {
  if (!client.connected()) {
    client.connect("soil-01");
  }
  client.publish("farm/soil/01", String(analogRead(A0)).c_str());
  client.loop();
  delay(60000);
}
`, 16],
      ['docker-compose.yml', `services:
  broker:
    image: emqx/emqx:4.4.19
    environment:
      EMQX_NAME: farm
      EMQX_ALLOW_ANONYMOUS: "true"
      EMQX_LISTENER__TCP__EXTERNAL: "1883"
    ports:
      - "1883:1883"
      - "127.0.0.1:18083:18083"
    volumes:
      - broker:/opt/emqx/data

volumes:
  broker:
`, 6],
    ],
    good: [
      ['mosquitto/config/mosquitto.conf', `persistence true
persistence_location /mosquitto/data/
log_dest stdout

# "allow_anonymous true" was only for the first test
per_listener_settings false
allow_anonymous false
password_file /mosquitto/config/passwd
acl_file /mosquitto/config/acl

listener 8883
cafile /mosquitto/certs/ca.crt
certfile /mosquitto/certs/server.crt
keyfile /mosquitto/certs/server.key
`],
      ['mosquitto/config/acl', `user gateway
topic readwrite farm/#

user dashboard
topic read farm/#

# every sensor may only write its own readings
pattern write farm/%u/reading
`],
      ['zigbee2mqtt/data/configuration.yaml', `homeassistant: true
permit_join: false
mqtt:
  base_topic: zigbee2mqtt
  server: mqtts://mosquitto:8883
  user: zigbee
  password: '!secret.yaml mqtt_password'
serial:
  port: /dev/ttyUSB0
frontend:
  port: 8080
  host: 127.0.0.1
  auth_token: '!secret.yaml auth_token'
advanced:
  network_key: GENERATE
`],
      ['firmware/soil/soil.ino', `#include <ESP8266WiFi.h>
#include <PubSubClient.h>
#include "secrets.h"

WiFiClientSecure net;
PubSubClient client(net);

void setup() {
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) delay(500);
  net.setTrustAnchors(&brokerCa);
  client.setServer("mqtt.example.com", 8883);
}

void loop() {
  if (!client.connected()) {
    client.connect("soil-01", MQTT_USER, MQTT_PASSWORD);
  }
  client.publish("farm/soil/01", String(analogRead(A0)).c_str());
  client.loop();
  delay(60000);
}
`],
    ],
  },
  'colosseum-k-012': {
    bad: [
      ['homeassistant/automations.yaml', `- alias: Open up when Anna comes home
  description: ""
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
    - service: light.turn_on
      target:
        entity_id: light.hall
  mode: single
`, 10],
      ['etc/chrony/chrony.conf', `# Time for the measuring station
driftfile /var/lib/chrony/chrony.drift
makestep 1.0 3
rtcsync

refclock SHM 0 refid GPS precision 1e-1 offset 0.2 delay 0.2

allow 10.0.0.0/24
local stratum 10
logdir /var/log/chrony
`, 6],
      ['attendance/views.py', `from math import asin, cos, radians, sin, sqrt

from rest_framework.response import Response
from rest_framework.views import APIView

from .models import Shift

SITE = (52.0000, 5.0000)


def distance_m(a, b):
    lat1, lon1, lat2, lon2 = map(radians, (*a, *b))
    h = sin((lat2 - lat1) / 2) ** 2 + cos(lat1) * cos(lat2) * sin((lon2 - lon1) / 2) ** 2
    return 12742000 * asin(sqrt(h))


class ClockIn(APIView):
    def post(self, request):
        here = (float(request.data["latitude"]), float(request.data["longitude"]))
        if distance_m(here, SITE) > 150:
            return Response({"error": "You are not at the site"}, status=403)
        shift = Shift.objects.create(employee=request.user)
        return Response({"started": shift.started_at})
`, 20],
      ['app/src/main/java/com/example/garage/GeofenceReceiver.kt', `package com.example.garage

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
            GarageDoor(context).open()
        }
    }
}
`, 15],
      ['src/depot/unlock.ts', `import { getDistance } from 'geolib';
import { lockApi } from './lockApi';

const DEPOT = { latitude: 52.0, longitude: 5.0 };

export function watchForDepot(lockId: string) {
  return navigator.geolocation.watchPosition(async ({ coords }) => {
    const metres = getDistance(
      { latitude: coords.latitude, longitude: coords.longitude },
      DEPOT,
    );
    if (metres < 50) {
      await lockApi.unlock(lockId);
    }
  });
}
`, 8],
    ],
    good: [
      ['homeassistant/automations.yaml', `- alias: Welcome home
  trigger:
    - platform: zone
      entity_id: person.anna
      zone: zone.home
      event: enter
  action:
    - service: light.turn_on
      target:
        entity_id: light.hall
    - service: climate.set_temperature
      target:
        entity_id: climate.living_room
      data:
        temperature: 20
  mode: single
`],
      ['etc/chrony/chrony.conf', `driftfile /var/lib/chrony/chrony.drift
makestep 1.0 3
rtcsync

# the receiver on the roof, checked against four servers
refclock SHM 0 refid GPS precision 1e-1 offset 0.2 delay 0.2
server ntp1.example.com iburst nts
server ntp2.example.com iburst nts
pool pool.ntp.example.org iburst maxsources 4
minsources 3

allow 10.0.0.0/24
`],
      ['src/stores/nearest.ts', `import { getDistance } from 'geolib';
import { stores, type Store } from './stores';

export async function nearestStores(limit = 5): Promise<Store[]> {
  const { coords } = await new Promise<GeolocationPosition>((resolve, reject) =>
    navigator.geolocation.getCurrentPosition(resolve, reject),
  );
  return [...stores]
    .map((store) => ({ ...store, metres: getDistance(coords, store.position) }))
    .sort((a, b) => a.metres - b.metres)
    .slice(0, limit);
}
`],
      ['app/src/main/java/com/example/list/GeofenceReceiver.kt', `package com.example.list

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.google.android.gms.location.Geofence
import com.google.android.gms.location.GeofencingEvent

class GeofenceReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val event = GeofencingEvent.fromIntent(intent) ?: return
        if (event.geofenceTransition == Geofence.GEOFENCE_TRANSITION_ENTER) {
            Notifications.show(context, "You are near the shop. Open your list?")
        }
    }
}
`],
    ],
  },
  'colosseum-u-003': {
    bad: [
      ['etc/open5gs/amf.yaml', `logger:
  file:
    path: /var/log/open5gs/amf.log

amf:
  sbi:
    server:
      - address: 127.0.0.5
        port: 7777
    client:
      scp:
        - uri: http://127.0.0.200:7777
  ngap:
    server:
      - address: 10.10.0.5
  guami:
    - plmn_id:
        mcc: 999
        mnc: 70
      amf_id:
        region: 2
        set: 1
  security:
    integrity_order : [ NIA2, NIA1 ]
    ciphering_order : [ NEA0 ]
  network_name:
    full: Campus
`, 25],
      ['srsepc/epc.conf', `[mme]
mme_code = 0x1a
mme_group = 0x0001
tac = 0x0007
mcc = 001
mnc = 01
mme_bind_addr = 10.10.0.2
apn = internet
dns_addr = 10.0.0.53
encryption_algo = EEA0
integrity_algo = EIA2
paging_timer = 2

[hss]
db_file = user_db.csv

[spgw]
gtpu_bind_addr   = 10.10.0.2
sgi_if_addr      = 172.16.0.1
`, 10],
      ['srsepc/user_db.csv', `#
# .csv to store UE's information in HSS
# Kept in the following format: "Name,Auth,IMSI,Key,OP_Type,OP/OPc,AMF,SQN,QCI,IP_alloc"
#
# Note: Lines starting by '#' are ignored and will be overwritten
forklift1,mil,001010123456780,00112233445566778899aabbccddeeff,opc,63bfa50ee6523365ff14c1f45f88737d,8000,000000001234,7,dynamic
`, 6],
      ['etc/osmocom/osmo-sgsn.cfg', `!
! OsmoSGSN configuration
!
log stderr
 logging color 1
 logging level set-all notice
!
line vty
 bind 127.0.0.1
!
sgsn
 gtp local-ip 10.10.0.3
 ggsn 0 remote-ip 10.10.0.4
 ggsn 0 gtp-version 1
 auth-policy accept-all
 gsup remote-ip 127.0.0.1
 gsup remote-port 4222
!
`, 15],
      ['docker-compose.yml', `services:
  mongo:
    image: mongo:7
    volumes:
      - mongo:/data/db

  webui:
    image: gradiant/open5gs-webui:2.7.5
    environment:
      DB_URI: mongodb://mongo/open5gs
    ports:
      - "9999:9999"
    depends_on:
      - mongo

volumes:
  mongo:
`, 12],
      ['scripts/add-phones.sh', `#!/bin/sh
# Adds the first test phones to the core
set -e

DB_URI=\${DB_URI:-mongodb://127.0.0.1/open5gs}
export DB_URI

open5gs-dbctl add 999700000000001 465B5CE8B199B49FAA5F0A2EE238A6BC E8ED289DEBA952E4283B54E88E6183CA
open5gs-dbctl showpretty
`, 8],
    ],
    good: [
      ['etc/open5gs/amf.yaml', `logger:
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
  security:
    integrity_order : [ NIA2, NIA1 ]
    ciphering_order : [ NEA2, NEA1 ]
  network_name:
    full: Campus
`],
      ['srsepc/epc.conf', `[mme]
mme_code = 0x1a
mme_group = 0x0001
tac = 0x0007
mcc = 001
mnc = 01
mme_bind_addr = 10.10.0.2
apn = internet
# EEA0 would mean no encryption at all
encryption_algo = EEA2
integrity_algo = EIA2

[hss]
db_file = user_db.csv
`],
      ['etc/osmocom/osmo-sgsn.cfg', `!
! OsmoSGSN configuration
!
line vty
 bind 127.0.0.1
!
sgsn
 gtp local-ip 10.10.0.3
 ggsn 0 remote-ip 10.10.0.4
 auth-policy remote
 authentication required
 encryption gea 3 4
 gsup remote-ip 127.0.0.1
 gsup remote-port 4222
!
`],
      ['docker-compose.yml', `services:
  mongo:
    image: mongo:7
    volumes:
      - mongo:/data/db

  webui:
    image: gradiant/open5gs-webui:2.7.5
    environment:
      DB_URI: mongodb://mongo/open5gs
    # reached through an SSH tunnel
    ports:
      - "127.0.0.1:9999:9999"
    depends_on:
      - mongo

volumes:
  mongo:
`],
      ['roles/core/templates/user_db.csv.j2', `#
# .csv to store UE's information in HSS
# Kept in the following format: "Name,Auth,IMSI,Key,OP_Type,OP/OPc,AMF,SQN,QCI,IP_alloc"
#
{% for sim in vault_sims %}
{{ sim.name }},mil,{{ sim.imsi }},{{ sim.ki }},opc,{{ sim.opc }},8000,000000000000,7,dynamic
{% endfor %}
`],
    ],
  },
  'colosseum-u-004': {
    bad: [
      ['etc/freeDiameter/hss.conf', `Identity = "hss.epc.example.com";
Realm = "epc.example.com";
ListenOn = "10.10.0.8";

TLS_Cred = "/etc/freeDiameter/hss.cert.pem", "/etc/freeDiameter/hss.key.pem";
TLS_CA = "/etc/freeDiameter/cacert.pem";
AppServThreads = 4;

LoadExtension = "dbg_msg_dumps.fdx" : "0x8888";
LoadExtension = "dict_rfc5777.fdx";
LoadExtension = "dict_s6a.fdx";

ConnectPeer = "mme.epc.example.com" { ConnectTo = "10.10.0.2"; No_TLS; };
`, 13],
      ['etc/open5gs/upf.yaml', `logger:
  file:
    path: /var/log/open5gs/upf.log

upf:
  pfcp:
    server:
      - address: 0.0.0.0
  gtpu:
    server:
      - address: 10.10.0.7
  session:
    - subnet: 10.45.0.0/16
      gateway: 10.45.0.1
  metrics:
    server:
      - address: 127.0.0.7
        port: 9090
`, 8],
      ['etc/osmocom/osmo-hlr.cfg', `!
! OsmoHLR configuration
!
log stderr
 logging level main notice
!
line vty
 bind 127.0.0.1
ctrl
 bind 127.0.0.1
hlr
 gsup
  bind ip 0.0.0.0
  ipa-name hlr-campus
 ussd route prefix *#100# internal own-msisdn
!
`, 13],
      ['etc/osmocom/osmo-stp.cfg', `!
! OsmoSTP configuration
!
log stderr
 logging level set-all notice
line vty
 bind 127.0.0.1
!
cs7 instance 0
 xua rkm routing-key-allocation static-only
 listen m3ua 2905
  accept-asp-connections pre-configured
  local-ip 0.0.0.0
 as as-msc m3ua
  routing-key 1 0.23.1
!
`, 13],
      ['sms/sender.py', `import logging
import os

import smpplib.client
import smpplib.consts
import smpplib.gsm

log = logging.getLogger(__name__)


def send(number, text):
    parts, encoding, message_class = smpplib.gsm.make_parts(text)
    client = smpplib.client.Client("smsc.example.com", 2775)
    client.connect()
    client.bind_transceiver(system_id=os.environ["SMPP_USER"], password=os.environ["SMPP_PASSWORD"])
    for part in parts:
        client.send_message(
            source_addr="SHOP",
            destination_addr=number,
            short_message=part,
            data_coding=encoding,
            esm_class=message_class,
        )
    client.unbind()
    client.disconnect()
`, 13],
      ['etc/kannel/kannel.conf', `group = core
admin-port = 13000
admin-password = bar
status-password = foo
admin-deny-ip = "*.*.*.*"
admin-allow-ip = "127.0.0.1;10.0.0.*"
smsbox-port = 13001
log-file = "/var/log/kannel/bearerbox.log"

group = smsbox
bearerbox-host = localhost
sendsms-port = 13013
log-file = "/var/log/kannel/smsbox.log"
`, 3],
    ],
    good: [
      ['etc/freeDiameter/hss.conf', `Identity = "hss.epc.example.com";
Realm = "epc.example.com";
ListenOn = "10.10.0.8";
SecPort = 5868;

TLS_Cred = "/etc/freeDiameter/hss.cert.pem", "/etc/freeDiameter/hss.key.pem";
TLS_CA = "/etc/freeDiameter/cacert.pem";

LoadExtension = "dict_rfc5777.fdx";
LoadExtension = "dict_s6a.fdx";

ConnectPeer = "mme.epc.example.com" { ConnectTo = "10.10.0.2"; Port = 5868; };
`],
      ['etc/open5gs/upf.yaml', `upf:
  pfcp:
    server:
      - address: 10.10.0.7
  gtpu:
    server:
      - address: 10.20.0.7
  session:
    - subnet: 10.45.0.0/16
      gateway: 10.45.0.1
  metrics:
    server:
      - address: 127.0.0.7
        port: 9090
`],
      ['etc/osmocom/osmo-hlr.cfg', `!
! OsmoHLR configuration
!
line vty
 bind 127.0.0.1
ctrl
 bind 127.0.0.1
hlr
 gsup
  bind ip 127.0.0.1
 ussd route prefix *#100# internal own-msisdn
!
`],
      ['src/sms/session.js', `import smpp from 'smpp';

export function openSession(onReady) {
  const session = smpp.connect({
    url: 'ssmpp://smsc.example.com:3550',
    auto_enquire_link_period: 10000,
  });

  session.on('connect', () => {
    session.bind_transceiver(
      { system_id: process.env.SMPP_USER, password: process.env.SMPP_PASSWORD },
      (pdu) => onReady(pdu.command_status === 0),
    );
  });
  return session;
}
`],
    ],
  },
  'colosseum-s-004': {
    bad: [
      ['etc/asterisk/sip.conf', `[general]
context=incoming
allowguest=yes
alwaysauthreject=yes
bindaddr=0.0.0.0
srvlookup=yes
tlsenable=yes
tlsbindaddr=0.0.0.0:5061
disallow=all
allow=ulaw
allow=alaw
`, 3],
      ['etc/asterisk/pjsip.conf', `[transport-tls]
type=transport
protocol=tls
bind=0.0.0.0:5061
cert_file=/etc/asterisk/keys/asterisk.crt
priv_key_file=/etc/asterisk/keys/asterisk.key

[1001]
type=endpoint
context=internal
disallow=all
allow=opus,alaw
auth=1001
aors=1001
media_encryption=sdes

[1001]
type=auth
auth_type=userpass
username=1001
password=1001

[1001]
type=aor
max_contacts=1
`, 21],
      ['etc/asterisk/extensions.conf', `[general]
static=yes
writeprotect=yes

[default]
; reception
exten => 100,1,Dial(PJSIP/1001,20)
 same => n,Hangup()

; anything that starts with 0 goes outside
exten => _0.,1,Dial(PJSIP/\${EXTEN}@provider,60)
 same => n,Hangup()

[internal]
exten => _1XXX,1,Dial(PJSIP/\${EXTEN},20)
`, 11],
      ['etc/asterisk/manager.conf', `[general]
enabled = yes
port = 5038
bindaddr = 0.0.0.0
displayconnects = no

[admin]
secret = amp111
deny = 0.0.0.0/0.0.0.0
permit = 127.0.0.1/255.255.255.0
read = system,call,log,verbose,command,agent,user
write = system,call,log,verbose,command,agent,user
`, 8],
      ['freeswitch/conf/autoload_configs/event_socket.conf.xml', `<configuration name="event_socket.conf" description="Socket Client">
  <settings>
    <param name="nat-map" value="false"/>
    <param name="listen-ip" value="127.0.0.1"/>
    <param name="listen-port" value="8021"/>
    <param name="password" value="ClueCon"/>
  </settings>
</configuration>
`, 6],
      ['etc/kamailio/kamailio.cfg', `#!KAMAILIO
listen=udp:192.0.2.60:5060
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "usrloc.so"
loadmodule "registrar.so"

request_route {
    if (is_method("REGISTER")) route(REGISTRAR);
    if (!lookup("location")) {
        sl_send_reply("404", "Not Found");
        exit;
    }
    t_relay();
}

route[REGISTRAR] {
    if (!save("location")) {
        sl_reply_error();
    }
    exit;
}
`, 18],
    ],
    good: [
      ['etc/asterisk/sip.conf', `[general]
context=nobody
allowguest=no
alwaysauthreject=yes
udpbindaddr=10.0.0.9
tcpenable=no
tlsenable=yes
tlsbindaddr=10.0.0.9:5061
transport=tls
encryption=yes
disallow=all
allow=alaw
`],
      ['roles/pbx/templates/pjsip.conf.j2', `[transport-tls]
type=transport
protocol=tls
bind=0.0.0.0:5061
cert_file=/etc/asterisk/keys/asterisk.crt
priv_key_file=/etc/asterisk/keys/asterisk.key
method=tlsv1_2

{% for phone in phones %}
[{{ phone.number }}]
type=endpoint
context=internal
auth={{ phone.number }}
aors={{ phone.number }}
media_encryption=sdes

[{{ phone.number }}]
type=auth
auth_type=userpass
username={{ phone.number }}
password={{ phone.vault_password }}

[{{ phone.number }}]
type=aor
max_contacts=1
{% endfor %}
`],
      ['etc/asterisk/extensions.conf', `[general]
static=yes
writeprotect=yes

[default]
; strangers end here
exten => _X.,1,Hangup(21)

[internal]
exten => _1XXX,1,Dial(PJSIP/\${EXTEN},20)
 same => n,Hangup()
exten => _0ZXXXXXXXX,1,Dial(PJSIP/\${EXTEN}@provider,60)
 same => n,Hangup()
`],
      ['etc/kamailio/kamailio.cfg', `#!KAMAILIO
listen=tls:192.0.2.60:5061
loadmodule "sl.so"
loadmodule "tm.so"
loadmodule "usrloc.so"
loadmodule "registrar.so"
loadmodule "auth.so"
loadmodule "auth_db.so"
loadmodule "pike.so"

request_route {
    if (!pike_check_req()) exit;
    if (is_method("REGISTER")) route(REGISTRAR);
    exit;
}

route[REGISTRAR] {
    if (!www_authorize("$td", "subscriber")) {
        www_challenge("$td", "1");
        exit;
    }
    consume_credentials();
    if (!save("location")) {
        sl_reply_error();
    }
    exit;
}
`],
    ],
  },
  'colosseum-v-007': {
    bad: [
      ['cowrie/etc/cowrie.cfg', `[honeypot]
hostname = svr04
log_path = var/log/cowrie
download_path = \${honeypot:state_path}/downloads
state_path = var/lib/cowrie
timezone = UTC

[ssh]
enabled = true
version = SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
listen_endpoints = tcp:2222:interface=0.0.0.0

[telnet]
enabled = false

[output_jsonlog]
enabled = true
logfile = \${honeypot:log_path}/cowrie.json
`, 2],
      ['docker-compose.yml', `services:
  dionaea:
    image: dinotools/dionaea:latest
    container_name: dionaea
    restart: unless-stopped
    privileged: true
    ports:
      - "21:21"
      - "445:445"
      - "1433:1433"
      - "3306:3306"
    volumes:
      - dionaea:/opt/dionaea

volumes:
  dionaea:
`, 6],
      ['opencanary/opencanary.conf', `{
    "device.node_id": "opencanary-1",
    "ip.ignorelist": [],
    "ftp.enabled": false,
    "http.enabled": true,
    "http.port": 80,
    "http.skin": "basicLogin",
    "ssh.enabled": true,
    "ssh.port": 22,
    "ssh.version": "SSH-2.0-OpenSSH_5.1p1 Debian-4",
    "logger": {
        "class": "PyLogger",
        "kwargs": {
            "handlers": {
                "file": {
                    "class": "logging.FileHandler",
                    "filename": "/var/log/opencanary.log"
                }
            }
        }
    }
}
`, 10],
      ['systemd/cowrie.service', `[Unit]
Description=Cowrie SSH honeypot
After=network.target

[Service]
Type=forking
User=root
WorkingDirectory=/opt/cowrie
ExecStart=/opt/cowrie/bin/cowrie start
ExecStop=/opt/cowrie/bin/cowrie stop
Restart=on-failure

[Install]
WantedBy=multi-user.target
`, 7],
      ['infra/honeypot.tf', `resource "aws_security_group" "honeypot" {
  name        = "honeypot"
  description = "Decoy SSH server"
  vpc_id      = aws_vpc.decoy.id

  ingress {
    description = "SSH from everywhere, that is the point"
    from_port   = 22
    to_port     = 2222
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`, 18],
      ['conpot/templates/plant/template.xml', `<core>
    <template>
        <entity name="unit">S7-200</entity>
        <entity name="vendor">Siemens</entity>
        <entity name="description">Pump station</entity>
        <entity name="protocols">HTTP, MODBUS, s7comm, SNMP</entity>
    </template>
    <databus>
        <key_value_mappings>
            <key name="FacilityName">
                <value type="value">"Pump station 4"</value>
            </key>
            <key name="SystemName">
                <value type="value">"Technodrome"</value>
            </key>
            <key name="Uptime">
                <value type="function">conpot.emulators.misc.uptime.Uptime</value>
            </key>
        </key_value_mappings>
    </databus>
</core>
`, 14],
    ],
    good: [
      ['cowrie/etc/cowrie.cfg', `[honeypot]
hostname = files-02
log_path = var/log/cowrie
state_path = var/lib/cowrie
timezone = Europe/Amsterdam

[shell]
kernel_version = 6.8.0-49-generic
kernel_build_string = #49-Ubuntu SMP PREEMPT_DYNAMIC Mon Nov 4 02:06:24 UTC 2026

[ssh]
enabled = true
version = SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5
listen_endpoints = tcp:2222:interface=0.0.0.0
forwarding = false
`],
      ['docker-compose.yml', `services:
  cowrie:
    image: cowrie/cowrie:latest
    restart: unless-stopped
    user: "2000:2000"
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    ports:
      - "22:2222"
    volumes:
      - ./etc:/cowrie/cowrie-git/etc:ro
      - var:/cowrie/cowrie-git/var
    networks:
      - decoy

networks:
  decoy:
    internal: true

volumes:
  var:
`],
      ['runner/docker-compose.yml', `# Build machine: needs its own Docker inside
services:
  runner:
    image: gitlab/gitlab-runner:v17.6.0
    restart: unless-stopped
    volumes:
      - config:/etc/gitlab-runner
    depends_on:
      - dind

  dind:
    image: docker:27-dind
    privileged: true
    environment:
      DOCKER_TLS_CERTDIR: /certs
    volumes:
      - certs:/certs

volumes:
  config:
  certs:
`],
      ['systemd/cowrie.service', `[Unit]
Description=Cowrie SSH honeypot
After=network.target

[Service]
Type=forking
User=cowrie
Group=cowrie
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/opt/cowrie/var
WorkingDirectory=/opt/cowrie
ExecStart=/opt/cowrie/bin/cowrie start
Restart=on-failure

[Install]
WantedBy=multi-user.target
`],
      ['opencanary/opencanary.conf', `{
    "device.node_id": "nas-floor2",
    "ip.ignorelist": ["10.0.0.60"],
    "ftp.enabled": true,
    "ftp.port": 21,
    "ftp.banner": "Welcome to the file server of floor 2",
    "ssh.enabled": true,
    "ssh.port": 22,
    "ssh.version": "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5",
    "logger": {
        "class": "PyLogger",
        "kwargs": {
            "handlers": {
                "file": {
                    "class": "logging.FileHandler",
                    "filename": "/var/log/nas/audit.log"
                }
            }
        }
    }
}
`],
    ],
  },
};
