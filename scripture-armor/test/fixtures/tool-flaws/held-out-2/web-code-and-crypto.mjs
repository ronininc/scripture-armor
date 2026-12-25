// Second blind round for web-code-and-crypto: samples written from each tool's one-sentence description only,
// before the checks, their samples or the first tester's samples had been opened.
// bad: [file name, text, line of the flaw]. good: [file name, text], must stay quiet.
export default {
  'colosseum-f-025': {
    bad: [
      ['conf/web.xml', `<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="http://xmlns.jcp.org/xml/ns/javaee" version="3.1">
  <servlet>
    <servlet-name>default</servlet-name>
    <servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>
    <init-param>
      <param-name>debug</param-name>
      <param-value>0</param-value>
    </init-param>
    <init-param>
      <param-name>listings</param-name>
      <param-value>true</param-value>
    </init-param>
    <load-on-startup>1</load-on-startup>
  </servlet>
  <servlet-mapping>
    <servlet-name>default</servlet-name>
    <url-pattern>/</url-pattern>
  </servlet-mapping>
</web-app>
`, 12],
      ['server/index.js', `const express = require('express');
const path = require('path');
const orders = require('./routes/orders');

const app = express();
app.use(express.json({ limit: '200kb' }));
app.use('/api/orders', orders);

// the front end lives next to the server folder
app.use(express.static(path.join(__dirname, '..')));

app.listen(process.env.PORT || 3000, () => {
  console.log('shop is running');
});
`, 10],
      ['Dockerfile', `FROM nginx:1.27-alpine
RUN rm -rf /usr/share/nginx/html/*
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY . /usr/share/nginx/html
EXPOSE 8080
CMD ["nginx", "-g", "daemon off;"]
`, 4],
      ['deploy/Caddyfile', `{
	email ops@example.com
}

files.example.com {
	root * /srv/share
	encode zstd gzip
	file_server browse
	log {
		output file /var/log/caddy/files.log
	}
}
`, 8],
      ['cmd/preview/main.go', `package main

import (
	"log"
	"net/http"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	})
	mux.Handle("/", http.FileServer(http.Dir(".")))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
`, 13],
    ],
    good: [
      ['etc/nginx/conf.d/downloads.conf', `server {
    listen 443 ssl;
    server_name downloads.example.com;
    root /srv/downloads;

    # autoindex on; would also show the releases that are not announced yet
    autoindex off;

    location / {
        try_files $uri =404;
    }
    location ~ /\\. {
        deny all;
    }
}
`],
      ['server/index.js', `const express = require('express');
const path = require('path');
const orders = require('./routes/orders');

const app = express();
app.use(express.json({ limit: '200kb' }));
app.use('/api/orders', orders);
app.use(express.static(path.join(__dirname, '..', 'public'), { dotfiles: 'ignore', index: 'index.html' }));

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, '..', 'public', 'index.html'));
});
app.listen(process.env.PORT || 3000);
`],
      ['Dockerfile', `FROM node:22-alpine AS build
WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
RUN npm run build

FROM nginx:1.27-alpine
COPY deploy/nginx.conf /etc/nginx/conf.d/default.conf
COPY --from=build /app/dist /usr/share/nginx/html
EXPOSE 8080
`],
      ['public/.htaccess', `Options -Indexes +FollowSymLinks
DirectoryIndex index.php

RewriteEngine On
RewriteCond %{REQUEST_FILENAME} !-f
RewriteCond %{REQUEST_FILENAME} !-d
RewriteRule ^ index.php [L]

<FilesMatch "^\\.">
    Require all denied
</FilesMatch>
`],
    ],
  },
  'colosseum-f-026': {
    bad: [
      ['zones/example.com.zone', `$ORIGIN example.com.
$TTL 3600
@           IN  SOA    ns1.example.com. hostmaster.example.com. ( 2026010101 7200 3600 1209600 3600 )
            IN  NS     ns1.example.com.
            IN  NS     ns2.example.com.
            IN  A      192.0.2.10
www         IN  CNAME  example.com.
*.preview   IN  CNAME  example-preview.herokuapp.com.
mail        IN  A      192.0.2.25
            IN  MX 10  mail.example.com.
`, 8],
      ['infra/dns.tf', `resource "google_dns_managed_zone" "main" {
  name     = "example-com"
  dns_name = "example.com."
}

resource "google_dns_record_set" "campaign" {
  name         = "campaign.\${google_dns_managed_zone.main.dns_name}"
  managed_zone = google_dns_managed_zone.main.name
  type         = "CNAME"
  ttl          = 300
  rrdatas      = ["example-campaign.azurewebsites.net."]
}
`, 11],
      ['cloudformation/dns.yaml', `AWSTemplateFormatVersion: "2010-09-09"
Description: Names of the public site
Resources:
  AssetsRecord:
    Type: AWS::Route53::RecordSet
    Properties:
      HostedZoneName: example.com.
      Name: assets.example.com.
      Type: CNAME
      TTL: "300"
      ResourceRecords:
        - assets.example.com.s3-website-eu-west-1.amazonaws.com
`, 12],
      ['dnsconfig.js', `var REG_NONE = NewRegistrar('none');
var DSP_R53 = NewDnsProvider('route53');

D('example.com', REG_NONE, DnsProvider(DSP_R53),
  A('@', '192.0.2.10'),
  CNAME('www', '@'),
  CNAME('status', 'example-status.ghost.io.'),
  MX('@', 10, 'mail.example.com.'),
  TXT('@', 'v=spf1 mx -all')
);
`, 7],
      ['public/index.html', `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Book a table</title>
  <link rel="stylesheet" href="/css/site.css">
  <script src="https://example-widgets.s3.eu-west-1.amazonaws.com/booking/v2/loader.js" defer></script>
</head>
<body>
  <main id="booking"></main>
</body>
</html>
`, 7],
    ],
    good: [
      ['zones/example.org.zone', `$ORIGIN example.org.
$TTL 3600
@               IN  SOA    ns1.example.org. hostmaster.example.org. ( 2026010101 7200 3600 1209600 3600 )
                IN  NS     ns1.example.org.
                IN  A      192.0.2.20
www             IN  CNAME  web-1.example.org.
web-1           IN  A      192.0.2.20
; blog          IN  CNAME  example-blog.herokuapp.com.   removed when the blog moved
k1._domainkey   IN  CNAME  k1.dkim.mail.example.net.
_dmarc          IN  TXT    "v=DMARC1; p=reject"
`],
      ['infra/app.tf', `resource "aws_elastic_beanstalk_environment" "app" {
  name                = "shop-prod"
  application         = aws_elastic_beanstalk_application.shop.name
  solution_stack_name = "64bit Amazon Linux 2023 v4.3.0 running Python 3.11"
}

resource "aws_route53_record" "app" {
  zone_id = aws_route53_zone.main.zone_id
  name    = "app.example.com"
  type    = "CNAME"
  ttl     = 300
  records = [aws_elastic_beanstalk_environment.app.cname]
}
`],
      ['public/index.html', `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8">
  <title>Book a table</title>
  <script src="https://example-widgets.s3.eu-west-1.amazonaws.com/booking/v2/loader.js"
          integrity="sha384-${'Ab3d'.repeat(16)}"
          crossorigin="anonymous" defer></script>
</head>
<body><main id="booking"></main></body>
</html>
`],
      ['docs/links.html', `<!doctype html>
<html lang="en">
<head><title>Useful links</title><script src="/js/menu.js"></script></head>
<body>
  <h1>Useful links</h1>
  <ul>
    <li><a href="https://example.github.io/handbook/">Handbook for new colleagues</a></li>
    <li><a href="https://example-shop.herokuapp.com/">Old demo shop</a></li>
  </ul>
  <img src="https://example-media.s3.amazonaws.com/office.jpg" alt="The office">
</body>
</html>
`],
    ],
  },
  'colosseum-f-027': {
    bad: [
      ['app/Http/Middleware/TrustProxies.php', `<?php

namespace App\\Http\\Middleware;

use Illuminate\\Http\\Middleware\\TrustProxies as Middleware;
use Illuminate\\Http\\Request;

class TrustProxies extends Middleware
{
    /**
     * The trusted proxies for this application.
     */
    protected $proxies = '*';

    protected $headers = Request::HEADER_X_FORWARDED_FOR | Request::HEADER_X_FORWARDED_PROTO;
}
`, 13],
      ['src/main/java/com/example/admin/OfficeOnlyFilter.java', `package com.example.admin;

import java.io.IOException;
import java.util.Set;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.web.filter.OncePerRequestFilter;

public class OfficeOnlyFilter extends OncePerRequestFilter {
    private static final Set<String> OFFICE = Set.of("192.0.2.10", "192.0.2.11");

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        String ip = request.getHeader("X-Forwarded-For");
        if (ip == null || !OFFICE.contains(ip)) {
            response.sendError(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        chain.doFilter(request, response);
    }
}
`, 17],
      ['infra/waf.tf', `resource "aws_wafv2_web_acl" "shop" {
  name  = "shop"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "sql-in-body"
    priority = 10
    action {
      block {}
    }
    statement {
      sqli_match_statement {
        field_to_match {
          body {
            oversize_handling = "CONTINUE"
          }
        }
        text_transformation {
          priority = 0
          type     = "URL_DECODE"
        }
      }
    }
  }
}
`, 19],
      ['nginx/conf.d/app.conf', `upstream app {
    server 10.0.4.12:8000;
}

server {
    listen 443 ssl;
    server_name app.example.com;

    location = /admin {
        allow 192.0.2.0/24;
        deny all;
        proxy_pass http://app;
    }

    location / {
        proxy_pass http://app;
    }
}
`, 9],
      ['app/limits.py', `from flask import Flask, request
from flask_limiter import Limiter

app = Flask(__name__)


def visitor():
    return request.headers.get("X-Forwarded-For", request.remote_addr)


limiter = Limiter(key_func=visitor, app=app, default_limits=["200 per hour"])


@app.post("/login")
@limiter.limit("5 per minute")
def login():
    return check_login(request.form["email"], request.form["password"])
`, 8],
    ],
    good: [
      ['server.js', `const express = require('express');
const rateLimit = require('express-rate-limit');

const app = express();
// only our own load balancers may say who the visitor is
app.set('trust proxy', ['127.0.0.1', '10.0.0.0/8']);

app.use('/login', rateLimit({
  windowMs: 15 * 60 * 1000,
  limit: 10,
  keyGenerator: (req) => req.ip,
}));
app.listen(3000);
`],
      ['nginx/conf.d/app.conf', `set_real_ip_from 10.10.0.0/16;
real_ip_header X-Forwarded-For;
real_ip_recursive on;

server {
    listen 443 ssl;
    server_name app.example.com;

    location ~* ^/admin(/|$) {
        allow 192.0.2.0/24;
        deny all;
        proxy_pass http://app;
    }
    location = /favicon.ico {
        access_log off;
    }
    location / {
        proxy_pass http://app;
    }
}
`],
      ['app/logging_setup.py', `import logging

from flask import request

log = logging.getLogger("shop.access")


def after_request(response):
    log.info(
        "%s %s %s forwarded=%s",
        request.method,
        request.path,
        response.status_code,
        request.headers.get("X-Forwarded-For", "-"),
    )
    return response
`],
      ['infra/waf.tf', `resource "aws_wafv2_web_acl" "shop" {
  name  = "shop"
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "sql-in-body"
    priority = 10
    action {
      block {}
    }
    statement {
      sqli_match_statement {
        field_to_match {
          body {
            oversize_handling = "MATCH"
          }
        }
        text_transformation {
          priority = 0
          type     = "URL_DECODE"
        }
      }
    }
  }
}
`],
    ],
  },
  'colosseum-f-028': {
    bad: [
      ['infra/frontdoor.bicep', `param location string = 'global'

resource wafPolicy 'Microsoft.Network/FrontDoorWebApplicationFirewallPolicies@2022-05-01' = {
  name: 'shopWaf'
  location: location
  sku: {
    name: 'Premium_AzureFrontDoor'
  }
  properties: {
    policySettings: {
      enabledState: 'Enabled'
      mode: 'Detection'
      requestBodyCheck: 'Enabled'
    }
    managedRules: {
      managedRuleSets: [
        {
          ruleSetType: 'Microsoft_DefaultRuleSet'
          ruleSetVersion: '2.1'
        }
      ]
    }
  }
}
`, 12],
      ['cloudformation/waf.yaml', `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ShopAcl:
    Type: AWS::WAFv2::WebACL
    Properties:
      Name: shop
      Scope: REGIONAL
      DefaultAction:
        Allow: {}
      Rules:
        - Name: common-rules
          Priority: 1
          OverrideAction:
            Count: {}
          Statement:
            ManagedRuleGroupStatement:
              VendorName: AWS
              Name: AWSManagedRulesCommonRuleSet
          VisibilityConfig:
            SampledRequestsEnabled: true
            CloudWatchMetricsEnabled: true
            MetricName: common-rules
`, 14],
      ['k8s/ingress.yaml', `apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
    nginx.ingress.kubernetes.io/enable-owasp-core-rules: "true"
    nginx.ingress.kubernetes.io/modsecurity-snippet: |
      SecRuleEngine DetectionOnly
      SecRequestBodyAccess On
spec:
  ingressClassName: nginx
  rules:
    - host: shop.example.com
      http:
        paths:
          - path: /
            pathType: Prefix
            backend:
              service:
                name: shop
                port:
                  number: 80
`, 9],
      ['policies/shop-policy.json', `{
  "policy": {
    "name": "shop",
    "template": { "name": "POLICY_TEMPLATE_RAPID_DEPLOYMENT" },
    "applicationLanguage": "utf-8",
    "enforcementMode": "transparent",
    "blocking-settings": {
      "violations": [
        { "name": "VIOL_ATTACK_SIGNATURE", "alarm": true, "block": true }
      ]
    }
  }
}
`, 6],
      ['infra/armor.tf', `resource "google_compute_security_policy" "edge" {
  name = "edge-policy"

  rule {
    action      = "deny(403)"
    priority    = 1000
    preview     = true
    description = "SQL injection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v33-stable')"
      }
    }
  }

  rule {
    action   = "allow"
    priority = 2147483647
    match {
      versioned_expr = "SRC_IPS_V1"
      config {
        src_ip_ranges = ["*"]
      }
    }
  }
}
`, 7],
    ],
    good: [
      ['modsecurity/modsecurity.conf', `# -- Rule engine --------------------------------------------------------
# Start with DetectionOnly while tuning; we finished tuning in March.
# SecRuleEngine DetectionOnly
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyLimitAction Reject
SecResponseBodyAccess Off
SecAuditEngine RelevantOnly
SecAuditLog /var/log/modsec_audit.log
`],
      ['infra/appgw.tf', `resource "azurerm_web_application_firewall_policy" "shop" {
  name                = "shop-waf"
  resource_group_name = azurerm_resource_group.main.name
  location            = azurerm_resource_group.main.location

  policy_settings {
    enabled                     = true
    mode                        = "Prevention"
    request_body_check          = true
    max_request_body_size_in_kb = 128
  }

  managed_rules {
    managed_rule_set {
      type    = "OWASP"
      version = "3.2"
    }
  }
}
`],
      ['cloudformation/waf.yaml', `AWSTemplateFormatVersion: "2010-09-09"
Resources:
  ShopAcl:
    Type: AWS::WAFv2::WebACL
    Properties:
      Name: shop
      Scope: REGIONAL
      DefaultAction:
        Allow: {}
      Rules:
        - Name: common-rules
          Priority: 1
          OverrideAction:
            None: {}
          Statement:
            ManagedRuleGroupStatement:
              VendorName: AWS
              Name: AWSManagedRulesCommonRuleSet
          VisibilityConfig:
            SampledRequestsEnabled: true
            CloudWatchMetricsEnabled: true
            MetricName: common-rules
`],
      ['infra/armor.tf', `resource "google_compute_security_policy" "edge" {
  name = "edge-policy"

  rule {
    action      = "deny(403)"
    priority    = 1000
    preview     = false
    description = "SQL injection"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('sqli-v33-stable')"
      }
    }
  }
}
`],
    ],
  },
  'colosseum-f-029': {
    bad: [
      ['Controllers/AccountController.cs', `using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;

namespace Shop.Controllers;

[Route("account")]
public class AccountController : Controller
{
    private readonly UserManager<AppUser> _users;
    private readonly IMailSender _mail;

    public AccountController(UserManager<AppUser> users, IMailSender mail) => (_users, _mail) = (users, mail);

    [HttpPost("forgot")]
    public async Task<IActionResult> Forgot(ForgotModel model)
    {
        var user = await _users.FindByEmailAsync(model.Email);
        if (user == null) return Ok();
        var token = await _users.GeneratePasswordResetTokenAsync(user);
        var link = $"{Request.Scheme}://{Request.Host}/account/reset?token={Uri.EscapeDataString(token)}";
        await _mail.SendAsync(user.Email, "Reset your password", $"Open {link} within one hour.");
        return Ok();
    }
}
`, 20],
      ['app/controllers/invitations_controller.rb', `class InvitationsController < ApplicationController
  before_action :authenticate_user!

  def create
    invitation = current_account.invitations.create!(invitation_params)
    link = "#{request.protocol}#{request.host_with_port}/invitations/#{invitation.token}"
    InvitationMailer.invite(invitation.email, link).deliver_later
    redirect_to team_path, notice: 'Invitation sent'
  end

  private

  def invitation_params
    params.require(:invitation).permit(:email, :role)
  end
end
`, 6],
      ['nginx/shop-cache.conf', `proxy_cache_path /var/cache/nginx/shop levels=1:2 keys_zone=shop:20m inactive=30m;

server {
    listen 443 ssl;
    server_name shop.example.com;

    location / {
        proxy_pass http://127.0.0.1:3000;
        proxy_cache shop;
        proxy_cache_valid 200 10m;
        proxy_ignore_headers Cache-Control Expires Set-Cookie;
        add_header X-Cache $upstream_cache_status;
    }
}
`, 11],
      ['nginx/news-cache.conf', `proxy_cache_path /var/cache/nginx/news keys_zone=news:10m max_size=1g;

server {
    listen 443 ssl;
    server_name news.example.com;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_cache news;
        proxy_cache_key "$scheme$host$uri";
        proxy_cache_valid 200 5m;
    }
}
`, 10],
      ['src/routes/profile.js', `const { Router } = require('express');
const { requireLogin } = require('../auth');
const db = require('../db');

const router = Router();

router.get('/profile', requireLogin, async (req, res) => {
  const user = await db.users.findById(req.session.userId);
  res.set('Cache-Control', 'public, max-age=300');
  res.render('profile', { user });
});

module.exports = router;
`, 9],
    ],
    good: [
      ['Controllers/AccountController.cs', `using Microsoft.AspNetCore.Identity;
using Microsoft.AspNetCore.Mvc;
using Microsoft.Extensions.Options;

namespace Shop.Controllers;

[Route("account")]
public class AccountController : Controller
{
    private readonly UserManager<AppUser> _users;
    private readonly IMailSender _mail;
    private readonly SiteOptions _site;

    public AccountController(UserManager<AppUser> users, IMailSender mail, IOptions<SiteOptions> site)
        => (_users, _mail, _site) = (users, mail, site.Value);

    [HttpPost("forgot")]
    public async Task<IActionResult> Forgot(ForgotModel model)
    {
        var user = await _users.FindByEmailAsync(model.Email);
        if (user == null) return Ok();
        var token = await _users.GeneratePasswordResetTokenAsync(user);
        var link = $"{_site.PublicUrl}/account/reset?token={Uri.EscapeDataString(token)}";
        await _mail.SendAsync(user.Email, "Reset your password", $"Open {link} within one hour.");
        return Ok();
    }
}
`],
      ['nginx/shop-cache.conf', `proxy_cache_path /var/cache/nginx/shop levels=1:2 keys_zone=shop:20m inactive=30m;

server {
    listen 443 ssl;
    server_name shop.example.com;

    location /assets/ {
        proxy_pass http://127.0.0.1:3000;
        proxy_cache shop;
        proxy_cache_key "$scheme$request_method$host$request_uri";
        proxy_cache_valid 200 1h;
        proxy_no_cache $cookie_session;
        proxy_cache_bypass $cookie_session;
    }
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`],
      ['src/routes/profile.js', `const { Router } = require('express');
const { requireLogin } = require('../auth');
const db = require('../db');

const router = Router();

router.get('/profile', requireLogin, async (req, res) => {
  const user = await db.users.findById(req.session.userId);
  res.set('Cache-Control', 'private, no-store');
  res.render('profile', { user });
});

router.get('/logo.svg', (req, res) => {
  res.set('Cache-Control', 'public, max-age=86400');
  res.sendFile('logo.svg', { root: 'public' });
});

module.exports = router;
`],
      ['app/passwords.py', `import logging

from flask import current_app, request

from .mail import send_mail

log = logging.getLogger(__name__)


def send_reset(user, token):
    log.info("password reset asked on host %s", request.host)
    link = f"{current_app.config['PUBLIC_URL']}/reset/{token}"
    send_mail(user.email, "Reset your password", f"Open {link} within one hour.")
`],
    ],
  },
  'colosseum-f-030': {
    bad: [
      ['vite.config.ts', `import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    allowedHosts: true,
    proxy: { '/api': 'http://localhost:8080' },
  },
});
`, 9],
      ['docker-compose.yml', `services:
  ollama:
    image: ollama/ollama:0.5.7
    ports:
      - "127.0.0.1:11434:11434"
    environment:
      - OLLAMA_ORIGINS=*
      - OLLAMA_KEEP_ALIVE=30m
    volumes:
      - models:/root/.ollama
volumes:
  models:
`, 7],
      ['jupyter_server_config.py', `c = get_config()

c.ServerApp.ip = "127.0.0.1"
c.ServerApp.port = 8888
c.ServerApp.open_browser = False
c.ServerApp.allow_origin = "*"
c.ServerApp.root_dir = "/home/analyst/notebooks"
`, 6],
      ['internal/bridge/socket.go', `package bridge

import (
	"net/http"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool { return true },
}

func Listen() error {
	http.HandleFunc("/bridge", serve)
	return http.ListenAndServe("127.0.0.1:7777", nil)
}
`, 12],
      ['scripts/dashboard.sh', `#!/usr/bin/env bash
set -euo pipefail

context="\${1:-staging}"
kubectl config use-context "$context"
echo "Dashboard on http://localhost:8001/"
kubectl proxy --port=8001 --address=0.0.0.0 --accept-hosts='.*'
`, 7],
    ],
    good: [
      ['vite.config.ts', `import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: '127.0.0.1',
    port: 5173,
    allowedHosts: ['dev.example.com'],
    proxy: { '/api': 'http://localhost:8080' },
  },
});
`],
      ['docker-compose.yml', `services:
  ollama:
    image: ollama/ollama:0.5.7
    ports:
      - "127.0.0.1:11434:11434"
    environment:
      - OLLAMA_ORIGINS=https://chat.example.com
      - OLLAMA_KEEP_ALIVE=30m
    volumes:
      - models:/root/.ollama
volumes:
  models:
`],
      ['internal/bridge/socket.go', `package bridge

import (
	"net/http"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		return r.Header.Get("Origin") == "https://app.example.com"
	},
}

func Listen() error {
	http.HandleFunc("/bridge", serve)
	return http.ListenAndServe("127.0.0.1:7777", nil)
}
`],
      ['config/elasticsearch.yml', `cluster.name: search
node.name: search-1
network.host: 127.0.0.1
http.port: 9200
http.cors.enabled: true
http.cors.allow-origin: "https://search.example.com"
http.cors.allow-headers: X-Requested-With,Content-Type,Content-Length
xpack.security.enabled: true
`],
    ],
  },
  'colosseum-f-031': {
    bad: [
      ['src/push.js', `export async function enablePush(vapidKey) {
  if (!('serviceWorker' in navigator)) return null;

  const params = new URLSearchParams(window.location.search);
  const reg = await navigator.serviceWorker.register(params.get('sw') || '/push-sw.js');

  return reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: vapidKey,
  });
}
`, 5],
      ['public/sw.js', `/* loads the shared push code for this customer */
const settings = new URL(self.location.href).searchParams;
importScripts(settings.get('lib'));

self.addEventListener('install', () => self.skipWaiting());
self.addEventListener('activate', (event) => event.waitUntil(self.clients.claim()));
`, 3],
      ['ngsw-config.json', `{
  "$schema": "./node_modules/@angular/service-worker/config/schema.json",
  "index": "/index.html",
  "assetGroups": [
    {
      "name": "app",
      "installMode": "prefetch",
      "resources": { "files": ["/favicon.ico", "/index.html", "/*.css", "/*.js"] }
    }
  ],
  "dataGroups": [
    {
      "name": "account",
      "urls": ["/api/account/**", "/api/invoices/**"],
      "cacheConfig": { "strategy": "performance", "maxSize": 100, "maxAge": "3d" }
    }
  ]
}
`, 14],
      ['src/service-worker.ts', `import { precacheAndRoute } from 'workbox-precaching';
import { registerRoute } from 'workbox-routing';
import { StaleWhileRevalidate } from 'workbox-strategies';

declare const self: ServiceWorkerGlobalScope;

precacheAndRoute(self.__WB_MANIFEST);

registerRoute(
  ({ url }) => url.pathname.startsWith('/api/me'),
  new StaleWhileRevalidate({ cacheName: 'account' }),
);
`, 10],
      ['static/js/app.js', `$(function () {
  var version = window.APP_VERSION || '1';

  if ('serviceWorker' in navigator) {
    navigator.serviceWorker.register(localStorage.getItem('workerUrl') || '/worker.js?v=' + version)
      .then(function (reg) { reg.update(); })
      .catch(function (err) { console.warn('worker not started', err); });
  }

  $('#menu').on('click', openMenu);
});
`, 5],
    ],
    good: [
      ['src/push.js', `export async function enablePush(vapidKey) {
  if (!('serviceWorker' in navigator)) return null;

  const params = new URLSearchParams(window.location.search);
  const campaign = params.get('campaign') || 'none';
  const reg = await navigator.serviceWorker.register('/push-sw.js', { scope: '/' });
  track('push-enabled', { campaign });

  return reg.pushManager.subscribe({
    userVisibleOnly: true,
    applicationServerKey: vapidKey,
  });
}
`],
      ['public/sw.js', `importScripts('/js/workbox/workbox-sw.js');

const STATIC = 'static-v7';
const FILES = ['/', '/css/site.css', '/js/app.js', '/img/logo.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(STATIC).then((cache) => cache.addAll(FILES)));
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (!FILES.includes(url.pathname)) return;
  event.respondWith(caches.match(event.request).then((hit) => hit || fetch(event.request)));
});
`],
      ['ngsw-config.json', `{
  "$schema": "./node_modules/@angular/service-worker/config/schema.json",
  "index": "/index.html",
  "assetGroups": [
    {
      "name": "app",
      "installMode": "prefetch",
      "resources": { "files": ["/favicon.ico", "/index.html", "/*.css", "/*.js"] }
    },
    {
      "name": "assets",
      "installMode": "lazy",
      "resources": { "files": ["/assets/**"] }
    }
  ]
}
`],
      ['src/service-worker.ts', `import { precacheAndRoute } from 'workbox-precaching';
import { registerRoute } from 'workbox-routing';
import { CacheFirst, NetworkOnly } from 'workbox-strategies';

declare const self: ServiceWorkerGlobalScope;

precacheAndRoute(self.__WB_MANIFEST);

registerRoute(({ url }) => url.pathname.startsWith('/api/'), new NetworkOnly());
registerRoute(({ request }) => request.destination === 'image', new CacheFirst({ cacheName: 'images' }));
`],
    ],
  },
  'colosseum-f-032': {
    bad: [
      ['src/main/resources/application.yml', `spring:
  application:
    name: orders
  kafka:
    bootstrap-servers: kafka.example.com:9093
    consumer:
      group-id: orders
      auto-offset-reset: earliest
      value-deserializer: org.springframework.kafka.support.serializer.JsonDeserializer
      properties:
        spring.json.trusted.packages: "*"
server:
  port: 8080
`, 11],
      ['src/main/java/com/example/session/RememberFilter.java', `package com.example.session;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.util.Base64;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletRequest;

public class RememberFilter {
    Remembered fromCookie(HttpServletRequest request) throws IOException, ClassNotFoundException {
        for (Cookie cookie : request.getCookies()) {
            if (!"remember".equals(cookie.getName())) continue;
            byte[] raw = Base64.getDecoder().decode(cookie.getValue());
            try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
                return (Remembered) in.readObject();
            }
        }
        return null;
    }
}
`, 16],
      ['src/main/java/com/example/config/ShiroConfig.java', `package com.example.config;

import org.apache.shiro.codec.Base64;
import org.apache.shiro.web.mgt.CookieRememberMeManager;
import org.apache.shiro.web.servlet.SimpleCookie;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class ShiroConfig {
    @Bean
    public CookieRememberMeManager rememberMeManager() {
        SimpleCookie cookie = new SimpleCookie("rememberMe");
        cookie.setHttpOnly(true);
        cookie.setMaxAge(604800);
        CookieRememberMeManager manager = new CookieRememberMeManager();
        manager.setCookie(cookie);
        manager.setCipherKey(Base64.decode("ZXhhbXBsZS1rZXktMTIzNA=="));
        return manager;
    }
}
`, 18],
      ['bin/setenv.sh', `#!/bin/sh
CATALINA_OPTS="$CATALINA_OPTS -Xms512m -Xmx2g"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.port=9010"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.rmi.port=9010"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.authenticate=false"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.ssl=false"
export CATALINA_OPTS
`, 5],
      ['src/main/kotlin/com/example/cache/CacheConfig.kt', `package com.example.cache

import com.fasterxml.jackson.databind.ObjectMapper
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator
import com.fasterxml.jackson.module.kotlin.jacksonObjectMapper
import org.springframework.context.annotation.Bean
import org.springframework.context.annotation.Configuration

@Configuration
class CacheConfig {
    @Bean
    fun cacheMapper(): ObjectMapper = jacksonObjectMapper().apply {
        activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.EVERYTHING)
    }
}
`, 13],
    ],
    good: [
      ['src/main/resources/application.yml', `spring:
  application:
    name: orders
  kafka:
    bootstrap-servers: kafka.example.com:9093
    consumer:
      group-id: orders
      value-deserializer: org.springframework.kafka.support.serializer.JsonDeserializer
      properties:
        spring.json.trusted.packages: "com.example.orders.events"
server:
  port: 8080
`],
      ['src/main/java/com/example/session/StateStore.java', `package com.example.session;

import java.io.IOException;
import java.io.InputStream;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

public class StateStore {
    private static final ObjectInputFilter ONLY_OURS =
            ObjectInputFilter.Config.createFilter("com.example.session.SavedState;java.base/*;!*");

    SavedState read(InputStream body) throws IOException, ClassNotFoundException {
        try (ObjectInputStream in = new ObjectInputStream(body)) {
            in.setObjectInputFilter(ONLY_OURS);
            return (SavedState) in.readObject();
        }
    }
}
`],
      ['src/main/java/com/example/imports/RuleImport.java', `package com.example.imports;

import com.fasterxml.jackson.databind.ObjectMapper;
import java.io.IOException;
import java.io.InputStream;
import java.util.Map;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public class RuleImport {
    private final ObjectMapper json = new ObjectMapper();

    Map<String, Object> yaml(InputStream upload) {
        return new Yaml(new SafeConstructor(new LoaderOptions())).load(upload);
    }

    Rule json(InputStream upload) throws IOException {
        return json.readValue(upload, Rule.class);
    }
}
`],
      ['bin/setenv.sh', `#!/bin/sh
CATALINA_OPTS="$CATALINA_OPTS -Xms512m -Xmx2g"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.port=9010"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.authenticate=true"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.password.file=/etc/tomcat/jmxremote.password"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.access.file=/etc/tomcat/jmxremote.access"
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.management.jmxremote.ssl=true"
export CATALINA_OPTS
`],
    ],
  },
  'colosseum-f-034': {
    bad: [
      ['src/Cart/CookieCart.php', `<?php

declare(strict_types=1);

namespace Shop\\Cart;

final class CookieCart
{
    public static function load(): array
    {
        if (empty($_COOKIE['cart'])) {
            return [];
        }
        $raw = base64_decode($_COOKIE['cart']);
        $cart = unserialize($raw);

        return is_array($cart) ? $cart : [];
    }
}
`, 15],
      ['config/packages/framework.yaml', `framework:
    secret: '${'3f1c9a7b' + 'e25d4860' + 'a1b2c3d4' + 'e5f60718'}'
    csrf_protection: true
    http_method_override: false
    session:
        handler_id: null
        cookie_secure: auto
        cookie_samesite: lax
    php_errors:
        log: true
`, 2],
      ['public/thumb.php', `<?php
require __DIR__ . '/../vendor/autoload.php';

$src = $_GET['src'] ?? '';
$info = getimagesize($src);
if ($info === false) {
    http_response_code(404);
    exit;
}
header('Content-Type: ' . $info['mime']);
echo Shop\\Thumb::render($src, 240, 240);
`, 5],
      ['config/web.php', `<?php

$db = require __DIR__ . '/db.php';

return [
    'id' => 'shop',
    'basePath' => dirname(__DIR__),
    'bootstrap' => ['log'],
    'components' => [
        'request' => [
            'cookieValidationKey' => '${'k3J8vQ2m' + 'Z7xN5pR1' + 'tY6wB4cD' + '9fG0hL2s'}',
        ],
        'user' => [
            'identityClass' => 'app\\models\\User',
            'enableAutoLogin' => true,
        ],
        'db' => $db,
    ],
];
`, 11],
      ['app/Http/Middleware/EncryptCookies.php', `<?php

namespace App\\Http\\Middleware;

use Illuminate\\Cookie\\Middleware\\EncryptCookies as Middleware;

class EncryptCookies extends Middleware
{
    /**
     * Indicates if cookies should be serialized.
     *
     * @var bool
     */
    protected static $serialize = true;

    protected $except = [
        'theme',
    ];
}
`, 14],
    ],
    good: [
      ['src/Cart/CookieCart.php', `<?php

declare(strict_types=1);

namespace Shop\\Cart;

final class CookieCart
{
    public static function load(): array
    {
        // used to be unserialize($_COOKIE['cart']); plain JSON cannot build objects
        $cart = json_decode($_COOKIE['cart'] ?? '[]', true);

        return is_array($cart) ? $cart : [];
    }

    public static function fromRow(array $row): array
    {
        return unserialize($row['items'], ['allowed_classes' => false]) ?: [];
    }
}
`],
      ['config/packages/framework.yaml', `framework:
    secret: '%env(APP_SECRET)%'
    csrf_protection: true
    http_method_override: false
    session:
        handler_id: null
        cookie_secure: auto
        cookie_samesite: lax
`],
      ['config/web.php', `<?php

return [
    'id' => 'shop',
    'basePath' => dirname(__DIR__),
    'components' => [
        'request' => [
            'cookieValidationKey' => getenv('COOKIE_VALIDATION_KEY'),
        ],
        'user' => [
            'identityClass' => 'app\\models\\User',
            'enableAutoLogin' => true,
        ],
    ],
];
`],
      ['src/Upload/PhotoCheck.php', `<?php

namespace Shop\\Upload;

use Symfony\\Component\\HttpFoundation\\File\\UploadedFile;

final class PhotoCheck
{
    public function accept(UploadedFile $photo): bool
    {
        $info = getimagesize($photo->getPathname());
        if ($info === false || !in_array($info['mime'], ['image/jpeg', 'image/png'], true)) {
            return false;
        }
        return file_exists(__DIR__ . '/../../var/uploads') && $photo->getSize() < 5_000_000;
    }
}
`],
    ],
  },
  'colosseum-f-035': {
    bad: [
      ['build.gradle.kts', `plugins {
    java
    id("org.springframework.boot") version "2.5.6"
}

group = "com.example"
version = "1.4.0"

repositories {
    mavenCentral()
}

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web:2.5.6")
    implementation("org.apache.logging.log4j:log4j-core:2.14.1")
    testImplementation("org.junit.jupiter:junit-jupiter:5.8.1")
}
`, 15],
      ['src/main/java/com/example/admin/ConnectionController.java', `package com.example.admin;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Map;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ConnectionController {
    @PostMapping("/connections/test")
    public Map<String, Object> test(@RequestParam String url,
                                    @RequestParam String user,
                                    @RequestParam String password) throws SQLException {
        try (Connection c = DriverManager.getConnection(url, user, password)) {
            return Map.of("ok", c.isValid(3));
        }
    }
}
`, 17],
      ['src/main/java/com/example/queue/QueueServlet.java', `package com.example.queue;

import java.io.IOException;
import javax.jms.Queue;
import javax.naming.Context;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.servlet.ServletException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class QueueServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response)
            throws ServletException, IOException {
        String name = request.getParameter("queue");
        try {
            Context context = new InitialContext();
            Queue queue = (Queue) context.lookup(name);
            response.getWriter().println(queue.getQueueName());
        } catch (NamingException | javax.jms.JMSException e) {
            throw new ServletException(e);
        }
    }
}
`, 20],
      ['deploy/docker-compose.yml', `services:
  reports:
    image: registry.example.com/reports:3.2
    restart: unless-stopped
    environment:
      SPRING_PROFILES_ACTIVE: prod
      JAVA_TOOL_OPTIONS: "-Xmx1g -Dcom.sun.jndi.ldap.object.trustURLCodebase=true"
    ports:
      - "127.0.0.1:8080:8080"
`, 7],
      ['src/main/java/com/example/remote/RemoteConfig.java', `package com.example.remote;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.remoting.httpinvoker.HttpInvokerServiceExporter;

@Configuration
public class RemoteConfig {
    @Bean(name = "/stock")
    public HttpInvokerServiceExporter stock(StockService service) {
        HttpInvokerServiceExporter exporter = new HttpInvokerServiceExporter();
        exporter.setService(service);
        exporter.setServiceInterface(StockService.class);
        return exporter;
    }
}
`, 11],
    ],
    good: [
      ['build.gradle.kts', `plugins {
    java
    id("org.springframework.boot") version "3.4.1"
}

dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
    // log4j-core 2.14.1 was replaced after the warning of December 2021
    implementation("org.apache.logging.log4j:log4j-core:2.24.3")
    implementation("org.apache.logging.log4j:log4j-api:2.24.3")
    testImplementation("org.junit.jupiter:junit-jupiter:5.11.4")
}
`],
      ['src/main/java/com/example/db/Database.java', `package com.example.db;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.sql.DataSource;

public class Database {
    private final DbSettings settings;

    public Database(DbSettings settings) {
        this.settings = settings;
    }

    public Connection open() throws SQLException {
        return DriverManager.getConnection(settings.url(), settings.user(), settings.password());
    }

    public static DataSource shared() throws NamingException {
        return (DataSource) new InitialContext().lookup("java:comp/env/jdbc/shop");
    }
}
`],
      ['src/main/java/com/example/cache/KryoPool.java', `package com.example.cache;

import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.util.Pool;

public class KryoPool {
    static final Pool<Kryo> POOL = new Pool<>(true, false, 8) {
        @Override
        protected Kryo create() {
            Kryo kryo = new Kryo();
            kryo.setRegistrationRequired(true);
            kryo.register(Product.class);
            kryo.register(java.util.ArrayList.class);
            return kryo;
        }
    };
}
`],
      ['src/main/java/com/example/queue/QueueFinder.java', `package com.example.queue;

import java.util.Map;
import javax.jms.Queue;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.servlet.http.HttpServletRequest;

public class QueueFinder {
    private static final Map<String, String> QUEUES = Map.of(
            "orders", "java:comp/env/jms/orders",
            "returns", "java:comp/env/jms/returns");

    Queue find(HttpServletRequest request) throws NamingException {
        String jndiName = QUEUES.getOrDefault(request.getParameter("queue"), "java:comp/env/jms/orders");
        if (jndiName.equals("java:comp/env/jms/returns")) {
            return (Queue) new InitialContext().lookup("java:comp/env/jms/returns");
        }
        return (Queue) new InitialContext().lookup("java:comp/env/jms/orders");
    }
}
`],
    ],
  },
  'colosseum-f-036': {
    bad: [
      ['Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <!-- the same keys on both servers, otherwise people are logged out -->
    <machineKey validationKey="${'0F1E2D3C'.repeat(16)}"
                decryptionKey="${'4B5A6978'.repeat(8)}"
                validation="HMACSHA256" decryption="AES" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" timeout="2880" />
    </authentication>
  </system.web>
</configuration>
`, 7],
      ['Orders/Overview.aspx', `<%@ Page Title="Orders" Language="C#" MasterPageFile="~/Site.Master" AutoEventWireup="true" CodeBehind="Overview.aspx.cs" Inherits="Shop.Orders.Overview" EnableViewStateMac="false" %>

<asp:Content ID="Main" ContentPlaceHolderID="MainContent" runat="server">
  <h2>Orders</h2>
  <asp:GridView ID="Grid" runat="server" AutoGenerateColumns="false" AllowPaging="true">
    <Columns>
      <asp:BoundField DataField="Number" HeaderText="Number" />
      <asp:BoundField DataField="Total" HeaderText="Total" />
    </Columns>
  </asp:GridView>
</asp:Content>
`, 1],
      ['App_Code/WizardState.cs', `using System.Web;
using System.Web.UI;

namespace Shop.Wizard
{
    public static class WizardState
    {
        public static object Load(HttpRequest request)
        {
            var text = request.Form["wizardState"];
            if (string.IsNullOrEmpty(text)) return null;
            var formatter = new LosFormatter();
            return formatter.Deserialize(text);
        }
    }
}
`, 13],
      ['src/Shop.Web/Program.cs', `using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddRazorPages();
builder.Services.AddDataProtection()
    .SetApplicationName("shop")
    .PersistKeysToFileSystem(new DirectoryInfo("/var/shop/keys"));

var app = builder.Build();
app.UseStaticFiles();
app.UseAuthentication();
app.MapRazorPages();
app.Run();
`, 8],
      ['keys/key-4b7a1a52-0c1e-4c55-9a55-1d1f2f0a7c11.xml', `<?xml version="1.0" encoding="utf-8"?>
<key id="4b7a1a52-0c1e-4c55-9a55-1d1f2f0a7c11" version="1">
  <creationDate>2026-01-05T09:12:44.1234567Z</creationDate>
  <activationDate>2026-01-05T09:12:44.1190000Z</activationDate>
  <expirationDate>2026-04-05T09:12:44.1190000Z</expirationDate>
  <descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection, Version=8.0.0.0, Culture=neutral, PublicKeyToken=adb9793829ddae60">
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
      <validation algorithm="HMACSHA256" />
      <masterKey p4:requiresEncryption="true" xmlns:p4="http://schemas.asp.net/2015/03/dataProtection">
        <!-- Warning: the key below is in an unencrypted form. -->
        <value>${'QUJD'.repeat(21) + 'QQ=='}</value>
      </masterKey>
    </descriptor>
  </descriptor>
</key>
`, 12],
    ],
    good: [
      ['Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" />
    <machineKey validationKey="AutoGenerate,IsolateApps"
                decryptionKey="AutoGenerate,IsolateApps"
                validation="HMACSHA256" decryption="AES" />
    <pages enableViewState="true" enableViewStateMac="true" viewStateEncryptionMode="Always" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" timeout="30" requireSSL="true" />
    </authentication>
  </system.web>
</configuration>
`],
      ['Orders/Overview.aspx', `<%@ Page Title="Orders" Language="C#" MasterPageFile="~/Site.Master" AutoEventWireup="true" CodeBehind="Overview.aspx.cs" Inherits="Shop.Orders.Overview" EnableViewState="false" ViewStateEncryptionMode="Always" %>

<asp:Content ID="Main" ContentPlaceHolderID="MainContent" runat="server">
  <h2>Orders</h2>
  <asp:GridView ID="Grid" runat="server" AutoGenerateColumns="false" AllowPaging="true" />
</asp:Content>
`],
      ['src/Shop.Web/Program.cs', `using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);
var certificate = X509CertificateLoader.LoadPkcs12FromFile(
    builder.Configuration["Keys:Certificate"]!, builder.Configuration["Keys:Password"]);

builder.Services.AddRazorPages();
builder.Services.AddDataProtection()
    .SetApplicationName("shop")
    .PersistKeysToFileSystem(new DirectoryInfo("/var/shop/keys"))
    .ProtectKeysWithCertificate(certificate);

var app = builder.Build();
app.MapRazorPages();
app.Run();
`],
      ['App_Code/WizardState.cs', `using System.Web;
using System.Web.Security;
using Newtonsoft.Json;

namespace Shop.Wizard
{
    public static class WizardState
    {
        public static WizardModel Load(HttpRequest request)
        {
            var text = request.Form["wizardState"];
            if (string.IsNullOrEmpty(text)) return new WizardModel();
            var bytes = MachineKey.Unprotect(HttpServerUtility.UrlTokenDecode(text), "wizard");
            return JsonConvert.DeserializeObject<WizardModel>(System.Text.Encoding.UTF8.GetString(bytes));
        }
    }
}
`],
    ],
  },
  'colosseum-f-037': {
    bad: [
      ['docker-compose.yml', `services:
  web:
    image: registry.example.com/shop:2.8
    environment:
      CACHE_URL: redis://cache:6379/0
    ports:
      - "443:8443"
  cache:
    image: valkey/valkey:8-alpine
    restart: unless-stopped
    ports:
      - "6379:6379"
    volumes:
      - cache-data:/data
volumes:
  cache-data:
`, 12],
      ['charts/shop/values.yaml', `replicaCount: 2

image:
  repository: registry.example.com/shop
  tag: "2.8"

redis:
  enabled: true
  architecture: standalone
  auth:
    enabled: false
  master:
    persistence:
      size: 8Gi
`, 11],
      ['redis/users.acl', `user default on nopass ~* &* +@all
user metrics on >${'Example' + '-Passw0rd-1'} ~metrics:* +@read
user backup off
`, 1],
      ['infra/cache.tf', `resource "azurerm_redis_cache" "main" {
  name                 = "example-cache"
  location             = azurerm_resource_group.main.location
  resource_group_name  = azurerm_resource_group.main.name
  capacity             = 1
  family               = "C"
  sku_name             = "Standard"
  non_ssl_port_enabled = true
  minimum_tls_version  = "1.2"
}
`, 8],
      ['conf/redis.conf', `# cache for the shop
bind 0.0.0.0 -::*
port 6379
timeout 0
tcp-keepalive 300
databases 16
requirepass redis123
maxmemory 512mb
maxmemory-policy allkeys-lru
appendonly no
`, 7],
      ['infra/redis-firewall.tf', `resource "aws_security_group" "redis" {
  name   = "redis"
  vpc_id = aws_vpc.main.id
}

resource "aws_security_group_rule" "redis_in" {
  type              = "ingress"
  security_group_id = aws_security_group.redis.id
  protocol          = "tcp"
  from_port         = 6379
  to_port           = 6379
  cidr_blocks       = ["0.0.0.0/0"]
}
`, 10],
    ],
    good: [
      ['docker-compose.yml', `services:
  web:
    image: registry.example.com/shop:2.8
    environment:
      CACHE_URL: redis://:\${CACHE_PASSWORD}@cache:6379/0
    ports:
      - "443:8443"
  cache:
    image: valkey/valkey:8-alpine
    restart: unless-stopped
    command: ["valkey-server", "--requirepass", "\${CACHE_PASSWORD}"]
    ports:
      - "127.0.0.1:6379:6379"
    volumes:
      - cache-data:/data
volumes:
  cache-data:
`],
      ['charts/shop/values.yaml', `replicaCount: 2

ingress:
  enabled: false

redis:
  enabled: true
  architecture: standalone
  auth:
    enabled: true
    existingSecret: shop-redis
    existingSecretPasswordKey: password
  metrics:
    enabled: false
`],
      ['conf/redis.conf', `# cache for the shop, only reached from this machine
bind 127.0.0.1 -::1
protected-mode yes
port 6379
timeout 0
tcp-keepalive 300
databases 16
enable-debug-command no
enable-module-command no
aclfile /etc/redis/users.acl
maxmemory 512mb
maxmemory-policy allkeys-lru
`],
      ['infra/cache.tf', `resource "google_redis_instance" "main" {
  name                    = "example-cache"
  tier                    = "STANDARD_HA"
  memory_size_gb          = 2
  region                  = "europe-west1"
  authorized_network      = google_compute_network.main.id
  connect_mode            = "PRIVATE_SERVICE_ACCESS"
  auth_enabled            = true
  transit_encryption_mode = "SERVER_AUTHENTICATION"
}
`],
    ],
  },
  'colosseum-l-001': {
    bad: [
      ['app/build.gradle.kts', `plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.shop"
    compileSdk = 35

    defaultConfig {
        applicationId = "com.example.shop"
        minSdk = 26
        targetSdk = 35
        versionCode = 41
        versionName = "4.1.0"
    }

    buildTypes {
        getByName("release") {
            isMinifyEnabled = true
            isDebuggable = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
}
`, 21],
      ['app/src/main/res/xml/network_security_config.xml', `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
`, 3],
      ['ios/Runner/Info.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>Shop</string>
	<key>CFBundleShortVersionString</key>
	<string>4.1.0</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>
	<key>UILaunchStoryboardName</key>
	<string>LaunchScreen</string>
</dict>
</plist>
`, 11],
      ['app/src/main/res/xml/provider_paths.xml', `<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <root-path name="root" path="." />
    <cache-path name="cache" path="shared/" />
</paths>
`, 3],
      ['app/src/main/AndroidManifest.xml', `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <uses-permission android:name="android.permission.INTERNET" />

    <application
        android:allowBackup="false"
        android:icon="@mipmap/ic_launcher"
        android:label="@string/app_name">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <provider
            android:name=".data.OrdersProvider"
            android:authorities="com.example.shop.orders"
            android:exported="true" />
    </application>
</manifest>
`, 21],
    ],
    good: [
      ['app/build.gradle.kts', `plugins {
    id("com.android.application")
    id("org.jetbrains.kotlin.android")
}

android {
    namespace = "com.example.shop"
    compileSdk = 35

    buildTypes {
        getByName("debug") {
            isDebuggable = true
            applicationIdSuffix = ".debug"
        }
        getByName("release") {
            isMinifyEnabled = true
            isDebuggable = false
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
}
`],
      ['app/src/main/res/xml/network_security_config.xml', `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false" />
    <domain-config cleartextTrafficPermitted="true">
        <!-- the emulator reaches the computer it runs on -->
        <domain includeSubdomains="false">10.0.2.2</domain>
        <domain includeSubdomains="false">localhost</domain>
    </domain-config>
</network-security-config>
`],
      ['ios/Runner/Info.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleName</key>
	<string>Shop</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<false/>
		<key>NSAllowsLocalNetworking</key>
		<true/>
	</dict>
	<key>UIRequiresFullScreen</key>
	<true/>
</dict>
</plist>
`],
      ['app/src/main/AndroidManifest.xml', `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <uses-permission android:name="android.permission.INTERNET" />

    <application
        android:allowBackup="false"
        android:dataExtractionRules="@xml/data_extraction_rules"
        android:usesCleartextTraffic="false"
        android:label="@string/app_name">
        <activity
            android:name=".MainActivity"
            android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
        <service
            android:name=".sync.SyncService"
            android:exported="false" />
        <provider
            android:name="androidx.core.content.FileProvider"
            android:authorities="com.example.shop.files"
            android:exported="false"
            android:grantUriPermissions="true">
            <meta-data
                android:name="android.support.FILE_PROVIDER_PATHS"
                android:resource="@xml/provider_paths" />
        </provider>
    </application>
</manifest>
`],
    ],
  },
  'colosseum-l-002': {
    bad: [
      ['app/src/main/java/com/example/shop/PayActivity.kt', `package com.example.shop

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.WebView
import androidx.appcompat.app.AppCompatActivity

class PayActivity : AppCompatActivity() {
    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_pay)

        val page = findViewById<WebView>(R.id.page)
        page.settings.javaScriptEnabled = true
        page.addJavascriptInterface(WalletBridge(this), "Wallet")
        page.loadUrl(intent.getStringExtra("url") ?: "https://pay.example.com/")
    }
}
`, 16],
      ['config.xml', `<?xml version='1.0' encoding='utf-8'?>
<widget id="com.example.shop" version="4.1.0" xmlns="http://www.w3.org/ns/widgets" xmlns:cdv="http://cordova.apache.org/ns/1.0">
    <name>Shop</name>
    <description>Order at the counter</description>
    <content src="index.html" />
    <allow-intent href="https://*/*" />
    <allow-navigation href="*" />
    <preference name="DisallowOverscroll" value="true" />
</widget>
`, 7],
      ['capacitor.config.ts', `import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.example.shop',
  appName: 'Shop',
  webDir: 'dist',
  server: {
    androidScheme: 'https',
    allowNavigation: ['*'],
  },
};

export default config;
`, 9],
      ['Shop/Views/PremiumGate.swift', `import SwiftUI

struct PremiumGate<Content: View>: View {
    @ViewBuilder let content: () -> Content

    private var unlocked: Bool {
        UserDefaults.standard.bool(forKey: "isPremium")
    }

    var body: some View {
        if unlocked {
            content()
        } else {
            PaywallView()
        }
    }
}
`, 7],
      ['lib/session.dart', `import 'package:shared_preferences/shared_preferences.dart';

class Session {
  Session(this._prefs);

  final SharedPreferences _prefs;

  String get language => _prefs.getString('language') ?? 'en';

  /// Shows the back office in the menu.
  bool get isAdmin => _prefs.getBool('isAdmin') ?? false;

  Future<void> signOut() => _prefs.clear();
}
`, 11],
      ['app/src/main/java/com/example/shop/ShopApp.java', `package com.example.shop;

import android.app.Application;
import android.webkit.WebView;

public class ShopApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        WebView.setWebContentsDebuggingEnabled(true);
        Settings.load(this);
    }
}
`, 10],
    ],
    good: [
      ['app/src/main/java/com/example/shop/ShopApp.java', `package com.example.shop;

import android.app.Application;
import android.webkit.WebView;

public class ShopApp extends Application {
    @Override
    public void onCreate() {
        super.onCreate();
        if (BuildConfig.DEBUG) {
            WebView.setWebContentsDebuggingEnabled(true);
        }
        Settings.load(this);
    }
}
`],
      ['config.xml', `<?xml version='1.0' encoding='utf-8'?>
<widget id="com.example.shop" version="4.1.0" xmlns="http://www.w3.org/ns/widgets" xmlns:cdv="http://cordova.apache.org/ns/1.0">
    <name>Shop</name>
    <content src="index.html" />
    <access origin="https://api.example.com" />
    <allow-intent href="https://*.example.com/*" />
    <allow-navigation href="https://pay.example.com/*" />
    <preference name="DisallowOverscroll" value="true" />
</widget>
`],
      ['capacitor.config.ts', `import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.example.shop',
  appName: 'Shop',
  webDir: 'dist',
  server: {
    androidScheme: 'https',
    allowNavigation: ['pay.example.com'],
  },
  android: { webContentsDebuggingEnabled: false },
};

export default config;
`],
      ['lib/session.dart', `import 'package:shared_preferences/shared_preferences.dart';

class Session {
  Session(this._prefs, this._api);

  final SharedPreferences _prefs;
  final ShopApi _api;

  String get language => _prefs.getString('language') ?? 'en';

  bool get darkMode => _prefs.getBool('darkMode') ?? false;

  /// The server decides who may open the back office.
  Future<bool> isAdmin() async => (await _api.me()).roles.contains('admin');
}
`],
    ],
  },
  'colosseum-l-003': {
    bad: [
      ['lib/api/client.dart', `import 'dart:io';

import 'package:http/io_client.dart';

IOClient createClient() {
  final inner = HttpClient()
    ..connectionTimeout = const Duration(seconds: 10)
    ..badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  return IOClient(inner);
}
`, 8],
      ['app/src/main/java/com/example/shop/ShopWebClient.kt', `package com.example.shop

import android.net.http.SslError
import android.webkit.SslErrorHandler
import android.webkit.WebResourceRequest
import android.webkit.WebView
import android.webkit.WebViewClient

class ShopWebClient : WebViewClient() {
    override fun shouldOverrideUrlLoading(view: WebView, request: WebResourceRequest): Boolean =
        request.url.host != "shop.example.com"

    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        handler.proceed()
    }
}
`, 14],
      ['Shop/Storage/TokenStore.swift', `import Foundation
import Security

enum TokenStore {
    static func save(_ token: Data) -> OSStatus {
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.example.shop",
            kSecAttrAccount as String: "session",
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
            kSecValueData as String: token,
        ]
        SecItemDelete(item as CFDictionary)
        return SecItemAdd(item as CFDictionary, nil)
    }
}
`, 10],
      ['Shop/Login/BiometricLogin.swift', `import LocalAuthentication

final class BiometricLogin {
    func unlock(completion: @escaping (Bool) -> Void) {
        let context = LAContext()
        var error: NSError?
        guard context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: &error) else {
            return completion(false)
        }
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open your orders") { ok, _ in
            DispatchQueue.main.async { completion(ok) }
        }
    }
}
`, 10],
      ['app/src/main/res/xml/network_security_config.xml', `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
            <certificates src="user" />
        </trust-anchors>
    </base-config>
</network-security-config>
`, 6],
    ],
    good: [
      ['lib/api/client.dart', `import 'dart:io';

import 'package:http/io_client.dart';

IOClient createClient() {
  final inner = HttpClient()
    ..connectionTimeout = const Duration(seconds: 10)
    ..badCertificateCallback = (X509Certificate cert, String host, int port) => false;
  return IOClient(inner);
}
`],
      ['app/src/main/java/com/example/shop/ShopWebClient.kt', `package com.example.shop

import android.net.http.SslError
import android.webkit.SslErrorHandler
import android.webkit.WebView
import android.webkit.WebViewClient

class ShopWebClient(private val onProblem: (Int) -> Unit) : WebViewClient() {
    override fun onReceivedSslError(view: WebView, handler: SslErrorHandler, error: SslError) {
        // never handler.proceed(): a false certificate means someone is in between
        handler.cancel()
        onProblem(error.primaryError)
    }
}
`],
      ['Shop/Storage/TokenStore.swift', `import Foundation
import Security

enum TokenStore {
    static func save(_ token: Data) -> OSStatus {
        let item: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.example.shop",
            kSecAttrAccount as String: "session",
            kSecAttrAccessible as String: kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            kSecValueData as String: token,
        ]
        SecItemDelete(item as CFDictionary)
        return SecItemAdd(item as CFDictionary, nil)
    }
}
`],
      ['app/src/main/res/xml/network_security_config.xml', `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <debug-overrides>
        <trust-anchors>
            <certificates src="user" />
        </trust-anchors>
    </debug-overrides>
</network-security-config>
`],
    ],
  },
  'colosseum-v-014': {
    bad: [
      ['src/main/window.ts', `import { app, BrowserWindow } from 'electron';
import path from 'node:path';

export function createWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1280,
    height: 800,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      contextIsolation: false,
      sandbox: true,
    },
  });
  win.once('ready-to-show', () => win.show());
  win.loadURL('https://app.example.com/');
  return win;
}

app.whenReady().then(createWindow);
`, 11],
      ['src/main/links.js', `const { shell } = require('electron');

function guardLinks(win) {
  win.webContents.setWindowOpenHandler(({ url }) => {
    shell.openExternal(url);
    return { action: 'deny' };
  });
}

module.exports = { guardLinks };
`, 5],
      ['src/preload.js', `const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  version: process.versions.electron,
  send: (channel, ...args) => ipcRenderer.send(channel, ...args),
  invoke: (channel, ...args) => ipcRenderer.invoke(channel, ...args),
  on: (channel, fn) => ipcRenderer.on(channel, (_event, ...args) => fn(...args)),
});
`, 5],
      ['src/main/permissions.js', `const { session } = require('electron');

module.exports = function setupPermissions() {
  const ses = session.fromPartition('persist:main');
  ses.setPermissionRequestHandler((webContents, permission, callback) => {
    callback(true);
  });
};
`, 6],
      ['electron-builder.yml', `appId: com.example.desk
productName: Desk
directories:
  output: release
files:
  - dist/**/*
win:
  target: nsis
  verifyUpdateCodeSignature: false
publish:
  provider: generic
  url: https://updates.example.com/desk
`, 9],
      ['forge.config.js', `const { FusesPlugin } = require('@electron-forge/plugin-fuses');
const { FuseV1Options, FuseVersion } = require('@electron/fuses');

module.exports = {
  packagerConfig: { asar: true },
  makers: [{ name: '@electron-forge/maker-squirrel' }, { name: '@electron-forge/maker-zip' }],
  plugins: [
    new FusesPlugin({
      version: FuseVersion.V1,
      [FuseV1Options.RunAsNode]: true,
      [FuseV1Options.EnableCookieEncryption]: true,
      [FuseV1Options.OnlyLoadAppFromAsar]: true,
    }),
  ],
};
`, 10],
    ],
    good: [
      ['src/main/window.ts', `import { app, BrowserWindow } from 'electron';
import path from 'node:path';

export function createWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1280,
    height: 800,
    show: false,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
    },
  });
  win.once('ready-to-show', () => win.show());
  win.loadFile(path.join(__dirname, '../renderer/index.html'));
  return win;
}

app.whenReady().then(createWindow);
`],
      ['src/main/links.js', `const { shell } = require('electron');

const OUR_SITES = new Set(['https://www.example.com', 'https://help.example.com']);

function guardLinks(win) {
  win.webContents.setWindowOpenHandler(({ url }) => {
    const target = new URL(url);
    if (target.protocol === 'https:' && OUR_SITES.has(target.origin)) {
      shell.openExternal(target.href);
    }
    return { action: 'deny' };
  });
}

module.exports = { guardLinks };
`],
      ['src/preload.js', `const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('api', {
  version: process.versions.electron,
  openOrder: (id) => ipcRenderer.invoke('order:open', Number(id)),
  saveNote: (text) => ipcRenderer.invoke('note:save', String(text)),
  onSync: (fn) => ipcRenderer.on('sync:done', (_event, when) => fn(when)),
});
`],
      ['forge.config.js', `const { FusesPlugin } = require('@electron-forge/plugin-fuses');
const { FuseV1Options, FuseVersion } = require('@electron/fuses');

module.exports = {
  packagerConfig: { asar: true },
  makers: [{ name: '@electron-forge/maker-squirrel' }],
  plugins: [
    new FusesPlugin({
      version: FuseVersion.V1,
      [FuseV1Options.RunAsNode]: false,
      [FuseV1Options.EnableCookieEncryption]: true,
      [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: false,
      [FuseV1Options.EnableNodeCliInspectArguments]: false,
      [FuseV1Options.EnableEmbeddedAsarIntegrityValidation]: true,
      [FuseV1Options.OnlyLoadAppFromAsar]: true,
    }),
  ],
};
`],
    ],
  },
  'colosseum-v-008': {
    bad: [
      ['contracts/Savings.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Savings {
    mapping(address => uint256) public balances;

    event Withdrawn(address indexed who, uint256 amount);

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing saved");
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "payment failed");
        balances[msg.sender] = 0;
        emit Withdrawn(msg.sender, amount);
    }
}
`, 16],
      ['contracts/Vault.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Vault {
    address public owner;

    error NotOwner();

    constructor() payable {
        owner = msg.sender;
    }

    modifier onlyOwner() {
        if (tx.origin != owner) revert NotOwner();
        _;
    }

    function pay(address payable to, uint256 amount) external onlyOwner {
        to.transfer(amount);
    }
}
`, 14],
      ['contracts/Payroll.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract Payroll is Ownable {
    IERC20 public immutable token;
    mapping(address => uint256) public paid;

    constructor(IERC20 token_) Ownable(msg.sender) {
        token = token_;
    }

    function payAll(address[] calldata people, uint256 amount) external onlyOwner {
        for (uint256 i = 0; i < people.length; i++) {
            paid[people[i]] += amount;
            token.transfer(people[i], amount);
        }
    }
}
`, 18],
      ['contracts/Lottery.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract Lottery {
    address payable public winner;
    uint256 public prize;
    bool public paidOut;

    function sendPrize() external {
        require(winner != address(0), "no winner yet");
        require(!paidOut, "already paid");
        paidOut = true;
        winner.send(prize);
    }
}
`, 13],
      ['contracts/legacy/Bank.sol', `pragma solidity ^0.4.24;

contract Bank {
    mapping(address => uint) public balanceOf;

    function deposit() public payable {
        balanceOf[msg.sender] += msg.value;
    }

    function withdraw(uint amount) public {
        require(balanceOf[msg.sender] >= amount);
        require(msg.sender.call.value(amount)());
        balanceOf[msg.sender] -= amount;
    }
}
`, 12],
    ],
    good: [
      ['contracts/Savings.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Savings {
    mapping(address => uint256) public balances;

    event Withdrawn(address indexed who, uint256 amount);

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing saved");
        balances[msg.sender] = 0;
        (bool sent, ) = msg.sender.call{value: amount}("");
        require(sent, "payment failed");
        emit Withdrawn(msg.sender, amount);
    }
}
`],
      ['contracts/Vault.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract Vault is Ownable {
    constructor() payable Ownable(msg.sender) {}

    /// Only people, no other contracts.
    modifier onlyPeople() {
        require(msg.sender == tx.origin, "contracts may not call this");
        _;
    }

    function deposit() external payable onlyPeople {}

    function pay(address payable to, uint256 amount) external onlyOwner {
        to.transfer(amount);
    }
}
`],
      ['contracts/Payroll.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract Payroll is Ownable {
    using SafeERC20 for IERC20;

    IERC20 public immutable token;
    mapping(address => uint256) public paid;

    constructor(IERC20 token_) Ownable(msg.sender) {
        token = token_;
    }

    function payAll(address[] calldata people, uint256 amount) external onlyOwner {
        for (uint256 i = 0; i < people.length; i++) {
            paid[people[i]] += amount;
            token.safeTransfer(people[i], amount);
        }
    }
}
`],
      ['contracts/Lottery.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

contract Lottery {
    address payable public winner;
    uint256 public prize;
    bool public paidOut;

    function sendPrize() external {
        require(winner != address(0), "no winner yet");
        require(!paidOut, "already paid");
        paidOut = true;
        bool sent = winner.send(prize);
        require(sent, "payment failed");
    }
}
`],
    ],
  },
  'colosseum-v-009': {
    bad: [
      ['foundry.toml', `[profile.default]
src = "src"
out = "out"
libs = ["lib"]
solc = "0.8.24"
optimizer = true
optimizer_runs = 200
ffi = true

[fuzz]
runs = 512
`, 8],
      ['hardhat.config.ts', `import { HardhatUserConfig } from 'hardhat/config';
import '@nomicfoundation/hardhat-toolbox';

const config: HardhatUserConfig = {
  solidity: '0.8.24',
  networks: {
    mainnet: {
      url: 'https://rpc.example.com/v1',
      accounts: ['0x${'4f3e2d1c'.repeat(8)}'],
    },
  },
};

export default config;
`, 9],
      ['src/LoanPrice.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/shared/interfaces/AggregatorV3Interface.sol";

contract LoanPrice {
    AggregatorV3Interface public immutable feed;

    constructor(address feed_) {
        feed = AggregatorV3Interface(feed_);
    }

    /// Price of one coin in dollars, 8 decimals.
    function price() public view returns (uint256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return uint256(answer);
    }
}
`, 15],
      ['src/PoolPrice.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

interface IUniswapV2Pair {
    function getReserves() external view returns (uint112 reserve0, uint112 reserve1, uint32 blockTimestampLast);
}

contract PoolPrice {
    IUniswapV2Pair public immutable pair;

    constructor(IUniswapV2Pair pair_) {
        pair = pair_;
    }

    function collateralValue(uint256 amount) external view returns (uint256) {
        (uint112 reserve0, uint112 reserve1, ) = pair.getReserves();
        return (amount * reserve1) / reserve0;
    }
}
`, 16],
      ['src/Raffle.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Raffle {
    address[] public players;
    address public owner;

    constructor() { owner = msg.sender; }

    function enter() external payable {
        require(msg.value == 0.05 ether, "wrong price");
        players.push(msg.sender);
    }

    function draw() external {
        require(msg.sender == owner, "not yours");
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length))) % players.length;
        payable(players[index]).transfer(address(this).balance);
        delete players;
    }
}
`, 17],
    ],
    good: [
      ['foundry.toml', `[profile.default]
src = "src"
out = "out"
libs = ["lib"]
solc = "0.8.24"
optimizer = true
optimizer_runs = 200
ffi = false
fs_permissions = [{ access = "read", path = "./deployments" }]

[fuzz]
runs = 512
`],
      ['hardhat.config.ts', `import { HardhatUserConfig, vars } from 'hardhat/config';
import '@nomicfoundation/hardhat-toolbox';

const config: HardhatUserConfig = {
  solidity: '0.8.24',
  networks: {
    mainnet: {
      url: process.env.MAINNET_RPC_URL ?? '',
      accounts: [vars.get('DEPLOYER_KEY')],
    },
    sepolia: {
      url: process.env.SEPOLIA_RPC_URL ?? '',
      accounts: process.env.SEPOLIA_KEY ? [process.env.SEPOLIA_KEY] : [],
    },
  },
};

export default config;
`],
      ['src/LoanPrice.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/shared/interfaces/AggregatorV3Interface.sol";

contract LoanPrice {
    AggregatorV3Interface public immutable feed;
    uint256 public constant MAX_AGE = 1 hours;

    error OldPrice();

    constructor(address feed_) {
        feed = AggregatorV3Interface(feed_);
    }

    /// Price of one coin in dollars, 8 decimals.
    function price() public view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        if (answer <= 0 || block.timestamp - updatedAt > MAX_AGE) revert OldPrice();
        return uint256(answer);
    }
}
`],
      ['src/Auction.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Auction {
    uint256 public immutable endsAt;
    address public highestBidder;
    uint256 public highestBid;
    mapping(address => uint256) public refunds;

    constructor(uint256 duration) {
        endsAt = block.timestamp + duration;
    }

    function bid() external payable {
        require(block.timestamp < endsAt, "closed");
        require(msg.value > highestBid, "too low");
        refunds[highestBidder] += highestBid;
        highestBidder = msg.sender;
        highestBid = msg.value;
    }
}
`],
    ],
  },
  'colosseum-v-010': {
    bad: [
      ['src/Wallet.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Wallet {
    address public owner;
    mapping(bytes32 => bool) public done;

    constructor() payable {
        owner = msg.sender;
    }

    /// Runs one of the shared helper contracts.
    function run(address module, bytes calldata data) external payable returns (bytes memory) {
        (bool ok, bytes memory out) = module.delegatecall(data);
        require(ok, "module failed");
        return out;
    }
}
`, 14],
      ['src/ShopToken.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract ShopToken is ERC20 {
    constructor() ERC20("Shop Points", "SHOP") {
        _mint(msg.sender, 1_000_000 ether);
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
`, 11],
      ['src/upgradeable/Registry.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Registry {
    address public owner;
    mapping(string => address) public entries;

    /// Called once after the proxy is deployed.
    function initialize(address owner_) external {
        owner = owner_;
    }

    function set(string calldata name, address target) external {
        require(msg.sender == owner, "not yours");
        entries[name] = target;
    }
}
`, 9],
      ['contracts/OldCoin.sol', `pragma solidity ^0.6.12;

contract OldCoin {
    string public name = "Old Coin";
    mapping(address => uint256) public balanceOf;

    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor() public {
        balanceOf[msg.sender] = 1000000 ether;
    }

    function transfer(address to, uint256 value) public returns (bool) {
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}
`, 14],
      ['src/Coupons.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Coupons {
    address public signer;
    mapping(address => uint256) public credit;

    constructor(address signer_) {
        signer = signer_;
    }

    function redeem(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encodePacked("coupon", msg.sender, amount));
        address from = ecrecover(digest, v, r, s);
        require(from == signer, "wrong signature");
        credit[msg.sender] += amount;
    }
}
`, 14],
      ['src/Till.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Till {
    address payable public shop;

    constructor(address payable shop_) {
        shop = shop_;
    }

    receive() external payable {}

    function setShop(address payable next) public {
        shop = next;
    }

    function empty() external {
        shop.transfer(address(this).balance);
    }
}
`, 13],
    ],
    good: [
      ['src/Wallet.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Wallet {
    address public immutable owner;
    mapping(address => bool) public allowed;

    modifier onlyOwner() {
        require(msg.sender == owner, "not yours");
        _;
    }

    constructor() payable {
        owner = msg.sender;
    }

    function allow(address module, bool yes) external onlyOwner {
        allowed[module] = yes;
    }

    function run(address module, bytes calldata data) external payable onlyOwner returns (bytes memory) {
        require(allowed[module], "unknown module");
        (bool ok, bytes memory out) = module.delegatecall(data);
        require(ok, "module failed");
        return out;
    }
}
`],
      ['src/ShopToken.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.24;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {AccessControl} from "@openzeppelin/contracts/access/AccessControl.sol";

contract ShopToken is ERC20, AccessControl {
    bytes32 public constant MINTER_ROLE = keccak256("MINTER_ROLE");

    constructor(address admin) ERC20("Shop Points", "SHOP") {
        _grantRole(DEFAULT_ADMIN_ROLE, admin);
    }

    function mint(address to, uint256 amount) external onlyRole(MINTER_ROLE) {
        _mint(to, amount);
    }

    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
}
`],
      ['src/upgradeable/Registry.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

contract Registry is Initializable, OwnableUpgradeable {
    mapping(string => address) public entries;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_) external initializer {
        __Ownable_init(owner_);
    }

    function set(string calldata name, address target) external onlyOwner {
        entries[name] = target;
    }
}
`],
      ['src/Coupons.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {MessageHashUtils} from "@openzeppelin/contracts/utils/cryptography/MessageHashUtils.sol";

contract Coupons {
    using ECDSA for bytes32;

    address public immutable signer;
    mapping(address => uint256) public credit;
    mapping(address => uint256) public nonces;

    constructor(address signer_) {
        signer = signer_;
    }

    function redeem(uint256 amount, bytes calldata signature) external {
        bytes32 digest = MessageHashUtils.toEthSignedMessageHash(
            keccak256(abi.encode(address(this), block.chainid, msg.sender, amount, nonces[msg.sender]++))
        );
        require(digest.recover(signature) == signer, "wrong signature");
        credit[msg.sender] += amount;
    }
}
`],
    ],
  },
  'colosseum-p-001': {
    bad: [
      ['src/net/packet.c', `#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

struct packet {
    uint16_t type;
    uint16_t length;
    uint8_t  data[];
};

int handle_packet(const uint8_t *in, size_t in_len, struct session *s)
{
    const struct packet *p = (const struct packet *)in;
    uint8_t name[64];
    uint16_t len;

    if (in_len < sizeof(*p))
        return -1;

    len = ntohs(p->length);
    memcpy(name, p->data, len);
    return session_rename(s, name, len);
}
`, 21],
      ['src/log/reader.c', `#include <stdio.h>
#include <unistd.h>

int read_line(int fd)
{
    char buf[512];
    ssize_t n;

    n = read(fd, buf, sizeof(buf));
    if (n < 0)
        return -1;
    buf[n] = '\\0';
    printf("%s\\n", buf);
    return 0;
}
`, 12],
      ['src/util/names.c', `#include <string.h>
#include "names.h"

#define NAME_MAX_LEN 32

struct entry {
    char name[NAME_MAX_LEN];
    int id;
};

void entry_set_name(struct entry *e, const char *name)
{
    strncpy(e->name, name, strlen(name));
    e->name[NAME_MAX_LEN - 1] = '\\0';
}
`, 13],
      ['src/image/palette.cpp', `#include <cstdint>
#include <cstdio>

constexpr int kColors = 256;

struct Palette {
    uint32_t color[kColors];
};

bool loadPalette(std::FILE* file, Palette& palette)
{
    for (int i = 0; i <= kColors; ++i) {
        uint8_t rgb[3];
        if (std::fread(rgb, 1, 3, file) != 3) {
            return false;
        }
        palette.color[i] = (rgb[0] << 16) | (rgb[1] << 8) | rgb[2];
    }
    return true;
}
`, 12],
      ['src/file/chunk.c', `#include <stdint.h>
#include <stdio.h>

struct chunk_header {
    char     tag[4];
    uint32_t size;
};

int read_comment(FILE *fp, struct image *img)
{
    struct chunk_header hdr;
    char comment[256];

    if (fread(&hdr, sizeof(hdr), 1, fp) != 1)
        return -1;
    if (fread(comment, 1, hdr.size, fp) != hdr.size)
        return -1;
    return image_set_comment(img, comment);
}
`, 16],
    ],
    good: [
      ['src/net/packet.c', `#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

struct packet {
    uint16_t type;
    uint16_t length;
    uint8_t  data[];
};

int handle_packet(const uint8_t *in, size_t in_len, struct session *s)
{
    const struct packet *p = (const struct packet *)in;
    uint8_t name[64];
    uint16_t len;

    if (in_len < sizeof(*p))
        return -1;

    len = ntohs(p->length);
    if (len > sizeof(name) || len > in_len - sizeof(*p))
        return -1;
    memcpy(name, p->data, len);
    return session_rename(s, name, len);
}
`],
      ['src/log/reader.c', `#include <stdio.h>
#include <unistd.h>

int read_line(int fd)
{
    char buf[512];
    ssize_t n;

    n = read(fd, buf, sizeof(buf) - 1);
    if (n < 0)
        return -1;
    buf[n] = '\\0';
    printf("%s\\n", buf);
    return 0;
}
`],
      ['src/util/names.c', `#include <string.h>
#include "names.h"

#define NAME_MAX_LEN 32

struct entry {
    char name[NAME_MAX_LEN];
    int id;
};

void entry_set_name(struct entry *e, const char *name)
{
    strncpy(e->name, name, sizeof(e->name) - 1);
    e->name[sizeof(e->name) - 1] = '\\0';
}

int entry_find(const struct entry *list, int count, int id)
{
    for (int i = 0; i < count; i++) {
        if (list[i].id == id)
            return i;
    }
    return -1;
}
`],
      ['src/image/palette.cpp', `#include <array>
#include <cstdint>
#include <cstdio>

constexpr int kColors = 256;

struct Palette {
    std::array<uint32_t, kColors> color;
};

bool loadPalette(std::FILE* file, Palette& palette)
{
    for (int i = 0; i < kColors; ++i) {
        uint8_t rgb[3];
        if (std::fread(rgb, 1, sizeof(rgb), file) != sizeof(rgb)) {
            return false;
        }
        palette.color[i] = (rgb[0] << 16) | (rgb[1] << 8) | rgb[2];
    }
    return true;
}
`],
    ],
  },
  'colosseum-p-002': {
    bad: [
      ['src/proto/message.c', `#include <string.h>
#include "message.h"

#define MAX_BODY 1024

int message_body(struct reader *r, char *out)
{
    int len = read_int32(r);

    if (len > MAX_BODY)
        return -1;

    memcpy(out, r->pos, len);
    r->pos += len;
    return len;
}
`, 10],
      ['src/image/bitmap.c', `#include <stdint.h>
#include <stdlib.h>

struct bitmap {
    uint32_t width;
    uint32_t height;
    uint8_t *pixels;
};

int bitmap_alloc(struct bitmap *b, const uint8_t *header)
{
    b->width = read_le32(header + 18);
    b->height = read_le32(header + 22);
    b->pixels = malloc(b->width * b->height * 4);
    if (b->pixels == NULL)
        return -1;
    return 0;
}
`, 14],
      ['src/archive/entry.c', `#include <stdint.h>
#include <string.h>

int entry_copy(const uint8_t *archive, uint32_t archive_size,
               uint32_t offset, uint32_t length, uint8_t *out)
{
    if (offset + length > archive_size)
        return -1;

    memcpy(out, archive + offset, length);
    return 0;
}
`, 7],
      ['src/user/label.c', `#include <stdlib.h>
#include <string.h>

char *make_label(const char *first, const char *last)
{
    unsigned char total = strlen(first) + strlen(last) + 2;
    char *label = malloc(total);

    if (label == NULL)
        return NULL;
    strcpy(label, first);
    strcat(label, " ");
    strcat(label, last);
    return label;
}
`, 6],
      ['src/cgi/upload.c', `#include <stdio.h>
#include <stdlib.h>

int main(void)
{
    const char *header = getenv("CONTENT_LENGTH");
    char *body;
    int size;

    if (header == NULL)
        return 1;
    size = atoi(header);
    body = malloc(size + 1);
    if (body == NULL)
        return 1;
    fread(body, 1, size, stdin);
    body[size] = '\\0';
    return handle(body);
}
`, 12],
    ],
    good: [
      ['src/proto/message.c', `#include <string.h>
#include "message.h"

#define MAX_BODY 1024

int message_body(struct reader *r, char *out)
{
    int len = read_int32(r);

    if (len < 0 || len > MAX_BODY || len > r->end - r->pos)
        return -1;

    memcpy(out, r->pos, len);
    r->pos += len;
    return len;
}
`],
      ['src/image/bitmap.c', `#include <stdint.h>
#include <stdlib.h>

#define MAX_SIDE 16384

struct bitmap {
    uint32_t width;
    uint32_t height;
    uint8_t *pixels;
};

int bitmap_alloc(struct bitmap *b, const uint8_t *header)
{
    b->width = read_le32(header + 18);
    b->height = read_le32(header + 22);
    if (b->width == 0 || b->height == 0 || b->width > MAX_SIDE || b->height > MAX_SIDE)
        return -1;
    b->pixels = calloc((size_t)b->width * b->height, 4);
    if (b->pixels == NULL)
        return -1;
    return 0;
}
`],
      ['src/archive/entry.c', `#include <stdint.h>
#include <string.h>

int entry_copy(const uint8_t *archive, uint32_t archive_size,
               uint32_t offset, uint32_t length, uint8_t *out)
{
    if (offset > archive_size || length > archive_size - offset)
        return -1;

    memcpy(out, archive + offset, length);
    return 0;
}
`],
      ['src/user/label.c', `#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *make_label(const char *first, const char *last)
{
    size_t total = strlen(first) + strlen(last) + 2;
    char *label = malloc(total);

    if (label == NULL)
        return NULL;
    snprintf(label, total, "%s %s", first, last);
    return label;
}

int set_retries(const char *text)
{
    int retries = atoi(text);

    return retries < 1 || retries > 10 ? 3 : retries;
}
`],
    ],
  },
  'colosseum-p-003': {
    bad: [
      ['src/header.rs', `#[repr(C)]
#[derive(Clone, Copy)]
pub struct Header {
    pub magic: u32,
    pub version: u16,
    pub flags: u16,
    pub length: u32,
}

impl Header {
    pub fn parse(data: &[u8]) -> &Header {
        unsafe { &*(data.as_ptr() as *const Header) }
    }
}
`, 12],
      ['src/buffer.rs', `use std::io::{self, Read};

pub fn read_block<R: Read>(input: &mut R, size: usize) -> io::Result<Vec<u8>> {
    let mut block = Vec::with_capacity(size);
    unsafe {
        block.set_len(size);
    }
    input.read_exact(&mut block)?;
    Ok(block)
}
`, 5],
      ['src/handle.rs', `use std::ffi::c_void;
use std::os::raw::c_int;

extern "C" {
    fn cam_open(index: c_int) -> *mut c_void;
    fn cam_close(cam: *mut c_void);
}

pub struct Camera {
    raw: *mut c_void,
}

unsafe impl Send for Camera {}
unsafe impl Sync for Camera {}

impl Camera {
    pub fn open(index: i32) -> Option<Camera> {
        let raw = unsafe { cam_open(index) };
        if raw.is_null() { None } else { Some(Camera { raw }) }
    }
}

impl Drop for Camera {
    fn drop(&mut self) {
        unsafe { cam_close(self.raw) }
    }
}
`, 13],
      ['src/message.rs', `use std::net::UdpSocket;

pub fn next_name(socket: &UdpSocket) -> std::io::Result<String> {
    let mut buf = [0u8; 256];
    let (n, _from) = socket.recv_from(&mut buf)?;
    let name = unsafe { std::str::from_utf8_unchecked(&buf[..n]) };
    Ok(name.trim().to_owned())
}
`, 6],
      ['src/stats.rs', `use std::thread;

static mut REQUESTS: u64 = 0;

pub fn count_request() {
    unsafe {
        REQUESTS += 1;
    }
}

pub fn start_report() {
    thread::spawn(|| loop {
        thread::sleep(std::time::Duration::from_secs(60));
        println!("requests: {}", unsafe { REQUESTS });
    });
}
`, 3],
      ['src/table.rs', `pub struct Table {
    rows: Vec<u64>,
}

impl Table {
    pub fn from_rows(rows: Vec<u64>) -> Self {
        Table { rows }
    }

    /// Row with the number that is in the message.
    pub fn row(&self, message: &[u8]) -> u64 {
        let index = message[0] as usize;
        unsafe { *self.rows.get_unchecked(index) }
    }
}
`, 13],
    ],
    good: [
      ['src/header.rs', `pub struct Header {
    pub magic: u32,
    pub version: u16,
    pub flags: u16,
    pub length: u32,
}

impl Header {
    pub fn parse(data: &[u8]) -> Option<Header> {
        let b: &[u8; 12] = data.get(..12)?.try_into().ok()?;
        Some(Header {
            magic: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
            version: u16::from_le_bytes([b[4], b[5]]),
            flags: u16::from_le_bytes([b[6], b[7]]),
            length: u32::from_le_bytes([b[8], b[9], b[10], b[11]]),
        })
    }
}
`],
      ['src/buffer.rs', `use std::io::{self, Read};

pub const MAX_BLOCK: usize = 1 << 20;

pub fn read_block<R: Read>(input: &mut R, size: usize) -> io::Result<Vec<u8>> {
    if size > MAX_BLOCK {
        return Err(io::Error::new(io::ErrorKind::InvalidData, "block too large"));
    }
    let mut block = vec![0u8; size];
    input.read_exact(&mut block)?;
    Ok(block)
}
`],
      ['src/message.rs', `use std::net::UdpSocket;

pub fn next_name(socket: &UdpSocket) -> std::io::Result<String> {
    let mut buf = [0u8; 256];
    let (n, _from) = socket.recv_from(&mut buf)?;
    let name = std::str::from_utf8(&buf[..n])
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidData, e))?;
    Ok(name.trim().to_owned())
}
`],
      ['src/stats.rs', `use std::sync::atomic::{AtomicU64, Ordering};
use std::thread;

static REQUESTS: AtomicU64 = AtomicU64::new(0);

pub fn count_request() {
    REQUESTS.fetch_add(1, Ordering::Relaxed);
}

pub fn start_report() {
    thread::spawn(|| loop {
        thread::sleep(std::time::Duration::from_secs(60));
        println!("requests: {}", REQUESTS.load(Ordering::Relaxed));
    });
}
`],
    ],
  },
  'colosseum-v-001': {
    bad: [
      ['scripts/make-cert.sh', `#!/usr/bin/env bash
# Makes the certificate of the printer server in the shop.
set -euo pipefail

out="\${1:-./certs}"
mkdir -p "$out"

openssl req -x509 -newkey rsa:1024 -nodes -days 825 \\
  -keyout "$out/printer.key" -out "$out/printer.crt" \\
  -subj "/CN=printer.example.com"

chmod 600 "$out/printer.key"
`, 8],
      ['src/main/java/com/example/keys/KeyService.java', `package com.example.keys;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;

public class KeyService {
    private static final String ALGORITHM = "RSA";

    public KeyPair create() throws NoSuchAlgorithmException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance(ALGORITHM);
        generator.initialize(1024);
        return generator.generateKeyPair();
    }
}
`, 12],
      ['src/lib/seal.js', `const crypto = require('node:crypto');
const fs = require('node:fs');

const publicKey = fs.readFileSync('keys/partner.pub', 'utf8');

/** Seals the session key for the partner. */
function seal(sessionKey) {
  return crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_PADDING },
    sessionKey,
  ).toString('base64');
}

module.exports = { seal };
`, 9],
      ['Services/CardVault.cs', `using System.Security.Cryptography;
using System.Text;

namespace Shop.Services
{
    public class CardVault
    {
        private readonly RSACryptoServiceProvider _rsa = new RSACryptoServiceProvider(2048);

        public CardVault(string publicKeyXml) => _rsa.FromXmlString(publicKeyXml);

        public byte[] Protect(string cardNumber)
        {
            var bytes = Encoding.UTF8.GetBytes(cardNumber);
            return _rsa.Encrypt(bytes, false);
        }
    }
}
`, 15],
      ['tools/make_keys.py', `from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def make_key(path: str, password: bytes) -> None:
    key = rsa.generate_private_key(public_exponent=3, key_size=2048)
    with open(path, "wb") as out:
        out.write(
            key.private_bytes(
                serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8,
                serialization.BestAvailableEncryption(password),
            )
        )
`, 6],
      ['src/main/java/com/example/crypto/PinCipher.java', `package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.PublicKey;
import javax.crypto.Cipher;

public final class PinCipher {
    public static byte[] encrypt(PublicKey key, byte[] pin) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(pin);
    }
}
`, 9],
    ],
    good: [
      ['scripts/make-cert.sh', `#!/usr/bin/env bash
# Makes the certificate of the printer server in the shop.
set -euo pipefail

out="\${1:-./certs}"
mkdir -p "$out"

openssl req -x509 -newkey rsa:3072 -nodes -days 397 \\
  -keyout "$out/printer.key" -out "$out/printer.crt" \\
  -subj "/CN=printer.example.com"

head -c 1024 /dev/urandom > "$out/seed.bin"
chmod 600 "$out/printer.key"
`],
      ['src/main/java/com/example/keys/KeyService.java', `package com.example.keys;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import javax.crypto.Cipher;

public class KeyService {
    private static final int BUFFER = 1024;

    public KeyPair create() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    public byte[] seal(PublicKey key, byte[] sessionKey) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(sessionKey);
    }
}
`],
      ['tools/sign_release.py', `from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa


def make_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=4096)


def sign(key, data: bytes) -> bytes:
    # PKCS1v15 is fine for a signature, never for hiding text
    return key.sign(data, padding.PKCS1v15(), hashes.SHA256())
`],
      ['src/lib/seal.js', `const crypto = require('node:crypto');
const fs = require('node:fs');

const publicKey = fs.readFileSync('keys/partner.pub', 'utf8');

/** Seals the session key for the partner. */
function seal(sessionKey) {
  return crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    sessionKey,
  ).toString('base64');
}

module.exports = { seal };
`],
    ],
  },
  'colosseum-v-002': {
    bad: [
      ['src/session/cookie.js', `const crypto = require('node:crypto');

const KEY = Buffer.from(process.env.COOKIE_KEY, 'hex');

function readCookie(value) {
  const [ivText, dataText] = value.split('.');
  const iv = Buffer.from(ivText, 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-cbc', KEY, iv);
  const plain = Buffer.concat([
    decipher.update(Buffer.from(dataText, 'base64url')),
    decipher.final(),
  ]);
  return JSON.parse(plain.toString('utf8'));
}

module.exports = { readCookie };
`, 8],
      ['src/main/java/com/example/web/TicketServlet.java', `package com.example.web;

import java.io.IOException;
import java.security.GeneralSecurityException;
import javax.crypto.BadPaddingException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class TicketServlet extends HttpServlet {
    private final TicketCipher tickets = new TicketCipher();

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            String ticket = tickets.open(request.getParameter("t"));
            response.getWriter().println(ticket);
        } catch (BadPaddingException e) {
            response.sendError(HttpServletResponse.SC_BAD_REQUEST, "Wrong padding: " + e.getMessage());
        } catch (GeneralSecurityException e) {
            response.sendError(HttpServletResponse.SC_INTERNAL_SERVER_ERROR, "Decryption failed");
        }
    }
}
`, 19],
      ['Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings configSource="connections.config" />
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <customErrors mode="Off" />
    <sessionState cookieSameSite="Lax" timeout="20" />
  </system.web>
  <system.webServer>
    <modules runAllManagedModulesForAllRequests="false" />
  </system.webServer>
</configuration>
`, 6],
      ['saml/sp-metadata.xml', `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://app.example.com/saml">
  <md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true"
      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:KeyName>app-encryption-2026</ds:KeyName>
      </ds:KeyInfo>
      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes256-cbc"/>
    </md:KeyDescriptor>
    <md:AssertionConsumerService index="0" isDefault="true"
        Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://app.example.com/saml/acs"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
`, 9],
      ['shop/tokens.py', `import base64
import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad

KEY = bytes.fromhex(os.environ["TOKEN_KEY"])


def make(text: str) -> str:
    cipher = AES.new(KEY, AES.MODE_CBC)
    return base64.urlsafe_b64encode(cipher.iv + cipher.encrypt(pad(text.encode(), 16))).decode()


def read(token: str) -> str:
    raw = base64.urlsafe_b64decode(token)
    cipher = AES.new(KEY, AES.MODE_CBC, iv=raw[:16])
    return unpad(cipher.decrypt(raw[16:]), 16).decode()
`, 17],
    ],
    good: [
      ['src/session/cookie.js', `const crypto = require('node:crypto');

const KEY = Buffer.from(process.env.COOKIE_KEY, 'hex');

function readCookie(value) {
  const raw = Buffer.from(value, 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, raw.subarray(0, 12));
  decipher.setAuthTag(raw.subarray(12, 28));
  const plain = Buffer.concat([decipher.update(raw.subarray(28)), decipher.final()]);
  return JSON.parse(plain.toString('utf8'));
}

module.exports = { readCookie };
`],
      ['shop/tokens.py', `import base64
import hashlib
import hmac
import os

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

KEY = bytes.fromhex(os.environ["TOKEN_KEY"])
MAC_KEY = bytes.fromhex(os.environ["TOKEN_MAC_KEY"])


def read(token: str) -> str:
    raw = base64.urlsafe_b64decode(token)
    body, tag = raw[:-32], raw[-32:]
    if not hmac.compare_digest(hmac.new(MAC_KEY, body, hashlib.sha256).digest(), tag):
        raise ValueError("not a token of ours")
    cipher = AES.new(KEY, AES.MODE_CBC, iv=body[:16])
    return unpad(cipher.decrypt(body[16:]), 16).decode()
`],
      ['Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <connectionStrings configSource="connections.config" />
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <!-- mode="Off" shows the source of a failing page to everybody -->
    <customErrors mode="RemoteOnly" defaultRedirect="~/Error" />
    <sessionState cookieSameSite="Lax" timeout="20" />
  </system.web>
</configuration>
`],
      ['saml/sp-metadata.xml', `<?xml version="1.0"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" entityID="https://app.example.com/saml">
  <md:SPSSODescriptor AuthnRequestsSigned="true" WantAssertionsSigned="true"
      protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol">
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo xmlns:ds="http://www.w3.org/2000/09/xmldsig#">
        <ds:KeyName>app-encryption-2026</ds:KeyName>
      </ds:KeyInfo>
      <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
    </md:KeyDescriptor>
    <md:AssertionConsumerService index="0" isDefault="true"
        Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://app.example.com/saml/acs"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
`],
    ],
  },
  'colosseum-v-003': {
    bad: [
      ['src/Account/ResetLink.php', `<?php

namespace Shop\\Account;

use PDO;

final class ResetLink
{
    public function __construct(private PDO $db) {}

    public function create(int $userId): string
    {
        $token = md5(uniqid(mt_rand(), true));
        $statement = $this->db->prepare('INSERT INTO resets (user_id, token, made_at) VALUES (?, ?, NOW())');
        $statement->execute([$userId, $token]);

        return 'https://shop.example.com/reset/' . $token;
    }
}
`, 13],
      ['accounts/services.py', `import random
import string

from django.core.mail import send_mail

from .models import Employee


def create_employee(email: str) -> Employee:
    password = "".join(random.choice(string.ascii_letters + string.digits) for _ in range(12))
    employee = Employee.objects.create_user(username=email, email=email, password=password)
    send_mail(
        "Your account",
        f"Sign in with {password} and choose your own password.",
        "office@example.com",
        [email],
    )
    return employee
`, 10],
      ['src/keygen.c', `#include <stdio.h>
#include <stdlib.h>
#include <time.h>

/* writes the 32 byte key of the device */
int write_device_key(const char *path)
{
    unsigned char key[32];
    FILE *out;

    srand((unsigned) time(NULL));
    for (int i = 0; i < 32; i++)
        key[i] = rand() % 256;

    out = fopen(path, "wb");
    if (out == NULL)
        return -1;
    fwrite(key, 1, sizeof(key), out);
    return fclose(out);
}
`, 11],
      ['deploy/first-run.sh', `#!/bin/bash
set -e

if [ ! -f /etc/shop/db.env ]; then
  DB_PASSWORD=$(date +%s | sha256sum | base64 | head -c 24)
  echo "DB_PASSWORD=$DB_PASSWORD" > /etc/shop/db.env
  chmod 600 /etc/shop/db.env
fi

docker compose --env-file /etc/shop/db.env up -d
`, 5],
      ['src/invites.ts', `import { v1 as uuidv1 } from 'uuid';
import { db } from './db';
import { sendMail } from './mail';

export async function invite(email: string, teamId: string): Promise<void> {
  const inviteToken = uuidv1();
  await db.invite.create({ data: { email, teamId, token: inviteToken } });
  await sendMail(email, 'You are invited', \`https://app.example.com/join/\${inviteToken}\`);
}
`, 6],
      ['src/main/java/com/example/auth/SessionIds.java', `package com.example.auth;

import java.util.Random;

public class SessionIds {
    private static final char[] LETTERS = "abcdefghijklmnopqrstuvwxyz0123456789".toCharArray();
    private final Random random = new Random(System.currentTimeMillis());

    /** A new session id for a visitor who has just signed in. */
    public String next() {
        StringBuilder id = new StringBuilder();
        for (int i = 0; i < 32; i++) {
            id.append(LETTERS[random.nextInt(LETTERS.length)]);
        }
        return id.toString();
    }
}
`, 7],
    ],
    good: [
      ['accounts/services.py', `import random
import secrets

from .models import Employee

GREETINGS = ["Welcome!", "Good to have you here!", "Hello!"]


def create_employee(email: str) -> tuple[Employee, str]:
    password = secrets.token_urlsafe(16)
    employee = Employee.objects.create_user(username=email, email=email, password=password)
    return employee, random.choice(GREETINGS)
`],
      ['src/invites.ts', `import { randomBytes } from 'node:crypto';
import { v4 as uuidv4 } from 'uuid';
import { db } from './db';

export async function invite(email: string, teamId: string): Promise<string> {
  const inviteToken = randomBytes(32).toString('base64url');
  await db.invite.create({ data: { id: uuidv4(), email, teamId, token: inviteToken } });
  return inviteToken;
}

/** Wait a little before the next try, never exactly as long as the others. */
export function backoff(attempt: number): number {
  return 2 ** attempt * 100 + Math.random() * 100;
}
`],
      ['deploy/first-run.sh', `#!/bin/bash
set -e

if [ ! -f /etc/shop/db.env ]; then
  DB_PASSWORD=$(openssl rand -base64 32)
  echo "DB_PASSWORD=$DB_PASSWORD" > /etc/shop/db.env
  chmod 600 /etc/shop/db.env
fi

backup="/var/backups/shop-$(date +%s).tar.gz"
tar -czf "$backup" /etc/shop
sleep $((RANDOM % 30))
docker compose --env-file /etc/shop/db.env up -d
`],
      ['training/split.py', `import random

import numpy as np
import torch

SEED = 42


def split(rows: list, share: float = 0.8) -> tuple[list, list]:
    """The same split on every run, so results can be compared."""
    random.seed(SEED)
    np.random.seed(SEED)
    torch.manual_seed(SEED)
    rows = list(rows)
    random.shuffle(rows)
    cut = int(len(rows) * share)
    return rows[:cut], rows[cut:]
`],
    ],
  },
  'colosseum-v-004': {
    bad: [
      ['app/secret_box.py', `"""Keeps the notes of our customers private."""

KEY = "example-key"


def encrypt(text: str) -> str:
    return "".join(chr(ord(c) ^ ord(KEY[i % len(KEY)])) for i, c in enumerate(text))


def decrypt(text: str) -> str:
    return encrypt(text)


def save_note(db, customer_id: int, note: str) -> None:
    db.execute("INSERT INTO notes (customer_id, body) VALUES (?, ?)", (customer_id, encrypt(note)))
`, 7],
      ['src/utils/crypto.js', `// Helpers for the login form

export function encryptPassword(password) {
  return btoa(password);
}

export function decryptPassword(value) {
  return atob(value);
}

export function saveLogin(email, password) {
  localStorage.setItem('login', JSON.stringify({ email, password: encryptPassword(password) }));
}
`, 3],
      ['public/webhook.php', `<?php

require __DIR__ . '/../config.php';

$body = file_get_contents('php://input');
$given = $_SERVER['HTTP_X_SIGNATURE'] ?? '';

$expected = md5($config['webhook_secret'] . $body);
if ($given !== $expected) {
    http_response_code(403);
    exit;
}

Shop\\Orders::markPaid(json_decode($body, true));
`, 8],
      ['updater/install.py', `import hashlib
import subprocess
import tempfile

import requests

FEED = "https://updates.example.com/desk/latest.json"


def update() -> None:
    info = requests.get(FEED, timeout=10).json()
    data = requests.get(info["url"], timeout=60).content
    if hashlib.md5(data).hexdigest() != info["md5"]:
        raise RuntimeError("download is damaged")
    with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as out:
        out.write(data)
    subprocess.run([out.name, "/quiet"], check=True)
`, 13],
      ['src/License.cs', `using System.Linq;

namespace Desk
{
    public static class License
    {
        /// <summary>Checks the serial number the customer typed in.</summary>
        public static bool IsValidSerial(string serial)
        {
            var digits = serial.Where(char.IsDigit).Select(c => c - '0').ToArray();
            if (digits.Length != 16) return false;
            return digits.Sum() % 7 == 3 && digits[0] == digits[15];
        }
    }
}
`, 12],
      ['firmware/random.c', `#include <stdint.h>

static uint32_t state = 1;

void random_seed(uint32_t seed)
{
    state = seed;
}

/* used for the pairing code and the session key */
uint32_t random_next(void)
{
    state = state * 1103515245 + 12345;
    return (state / 65536) % 32768;
}
`, 13],
    ],
    good: [
      ['app/secret_box.py', `"""Keeps the notes of our customers private."""
import os

from cryptography.fernet import Fernet

box = Fernet(os.environ["NOTES_KEY"])


def encrypt(text: str) -> bytes:
    return box.encrypt(text.encode())


def decrypt(data: bytes) -> str:
    return box.decrypt(data).decode()


def checksum(frame: bytes) -> int:
    """Finds a bad line to the scale, nothing more."""
    total = 0
    for value in frame:
        total ^= value
    return total
`],
      ['src/utils/images.js', `// Small pictures go into the page as text, so they need no extra request

export function svgToDataUrl(svg) {
  return \`data:image/svg+xml;base64,\${btoa(svg)}\`;
}

export function basicAuthHeader(user, password) {
  return \`Basic \${btoa(\`\${user}:\${password}\`)}\`;
}

export function decodeState(value) {
  return JSON.parse(atob(value));
}
`],
      ['public/webhook.php', `<?php

require __DIR__ . '/../config.php';

$body = file_get_contents('php://input');
$given = $_SERVER['HTTP_X_SIGNATURE'] ?? '';

$expected = hash_hmac('sha256', $body, $config['webhook_secret']);
if (!hash_equals($expected, $given)) {
    http_response_code(403);
    exit;
}

$etag = md5($body);
header('ETag: "' . $etag . '"');
Shop\\Orders::markPaid(json_decode($body, true));
`],
      ['updater/install.py', `import subprocess
import tempfile

import requests
from nacl.signing import VerifyKey

FEED = "https://updates.example.com/desk/latest.json"
PUBLISHER = VerifyKey(bytes.fromhex("${'5f'.repeat(32)}"))


def update() -> None:
    info = requests.get(FEED, timeout=10).json()
    data = requests.get(info["url"], timeout=60).content
    PUBLISHER.verify(data, bytes.fromhex(info["signature"]))
    with tempfile.NamedTemporaryFile(suffix=".exe", delete=False) as out:
        out.write(data)
    subprocess.run([out.name, "/quiet"], check=True)
`],
    ],
  },
  'colosseum-v-005': {
    bad: [
      ['nginx/snippets/tls.conf', `ssl_protocols TLSv1.3 TLSv1.2;
ssl_prefer_server_ciphers off;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
ssl_ecdh_curve X25519:prime256v1:secp384r1;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;
ssl_session_tickets off;
`, 4],
      ['ssh/sshd_config', `Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_ed25519_key

KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com

PermitRootLogin no
PasswordAuthentication no
AllowGroups ssh-users
Subsystem sftp internal-sftp
`, 5],
      ['swanctl/conf.d/branch.conf', `connections {
    branch {
        version = 2
        remote_addrs = 198.51.100.20
        proposals = aes256gcm16-prfsha384-ecp384
        local {
            auth = pubkey
            certs = head-office.pem
        }
        remote {
            auth = pubkey
            id = branch.example.com
        }
        children {
            lan {
                local_ts = 10.1.0.0/16
                remote_ts = 10.2.0.0/16
                esp_proposals = aes256gcm16-ecp384
            }
        }
    }
}
`, 5],
      ['wireguard/wg0.conf', `[Interface]
Address = 10.8.0.2/24
PrivateKey = ${'eA'.repeat(21) + 'e='}
DNS = 10.8.0.1

[Peer]
# head office
PublicKey = ${'bB'.repeat(21) + 'b='}
Endpoint = vpn.example.com:51820
AllowedIPs = 10.0.0.0/8
PersistentKeepalive = 25
`, 6],
      ['haproxy/haproxy.cfg', `global
    log /dev/log local0
    maxconn 20000
    ssl-default-bind-options ssl-min-ver TLSv1.2 no-tls-tickets
    ssl-default-bind-curves X25519:P-256:P-384
    ssl-default-bind-ciphersuites TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384

defaults
    mode http
    timeout connect 5s
    timeout client 30s
    timeout server 30s

frontend web
    bind :443 ssl crt /etc/haproxy/certs/ alpn h2,http/1.1
    default_backend app

backend app
    server app1 10.0.2.11:8080 check
`, 5],
      ['internal/server/tls.go', `package server

import "crypto/tls"

func tlsConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		Certificates: []tls.Certificate{cert},
		MinVersion:   tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
	}
}
`, 9],
    ],
    good: [
      ['nginx/snippets/tls.conf', `ssl_protocols TLSv1.3 TLSv1.2;
ssl_prefer_server_ciphers off;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1;
ssl_session_timeout 1d;
ssl_session_cache shared:MozSSL:10m;
ssl_session_tickets off;
`],
      ['ssh/sshd_config', `Port 22
HostKey /etc/ssh/ssh_host_ed25519_key

KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com

PermitRootLogin no
PasswordAuthentication no
`],
      ['swanctl/conf.d/branch.conf', `connections {
    branch {
        version = 2
        remote_addrs = 198.51.100.20
        proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768
        local {
            auth = pubkey
            certs = head-office.pem
        }
        remote {
            auth = pubkey
            id = branch.example.com
        }
        children {
            lan {
                local_ts = 10.1.0.0/16
                remote_ts = 10.2.0.0/16
                esp_proposals = aes256gcm16-x25519-ke1_mlkem768
            }
        }
    }
}
`],
      ['wireguard/wg0.conf', `[Interface]
Address = 10.8.0.2/24
PrivateKey = ${'eA'.repeat(21) + 'e='}
DNS = 10.8.0.1

[Peer]
# head office
PublicKey = ${'bB'.repeat(21) + 'b='}
PresharedKey = ${'cC'.repeat(21) + 'c='}
Endpoint = vpn.example.com:51820
AllowedIPs = 10.0.0.0/8
PersistentKeepalive = 25
`],
    ],
  },
  'colosseum-v-021': {
    bad: [
      ['qkd/kme_client.py', `"""Fetches shared keys from the key management entity (ETSI GS QKD 014)."""
import requests

KME = "http://kme-a.example.com:8080/api/v1/keys"


def next_key(peer: str) -> tuple[str, str]:
    answer = requests.get(f"{KME}/{peer}/enc_keys", params={"number": 1, "size": 256}, timeout=5)
    answer.raise_for_status()
    key = answer.json()["keys"][0]
    return key["key_ID"], key["key"]


def key_with_id(peer: str, key_id: str) -> str:
    answer = requests.get(f"{KME}/{peer}/dec_keys", params={"key_ID": key_id}, timeout=5)
    answer.raise_for_status()
    return answer.json()["keys"][0]["key"]
`, 4],
      ['nginx/conf.d/kme.conf', `server {
    listen 443 ssl;
    server_name kme-a.example.com;

    ssl_certificate     /etc/nginx/tls/kme-a.crt;
    ssl_certificate_key /etc/nginx/tls/kme-a.key;
    ssl_protocols       TLSv1.3;
    ssl_verify_client   optional_no_ca;

    location /api/v1/keys/ {
        proxy_set_header X-SAE-Id $ssl_client_s_dn_cn;
        proxy_pass http://127.0.0.1:9000;
    }
}
`, 8],
      ['cmd/kme/main.go', `package main

import (
	"crypto/tls"
	"log"
	"net/http"
)

func main() {
	srv := &http.Server{
		Addr:    ":8443",
		Handler: routes(),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequireAnyClientCert,
		},
	}
	log.Fatal(srv.ListenAndServeTLS("kme.crt", "kme.key"))
}
`, 15],
      ['config/link.yaml', `# decoy-state BB84 between the two buildings
link:
  name: north-south
  protocol: bb84
  wavelength_nm: 1550
  distance_km: 24
post_processing:
  sifting: true
  qber_threshold: 0.25
  error_correction: cascade
  privacy_amplification: toeplitz
`, 9],
      ['qkd/one_time_pad.py', `from qkd.kme_client import next_key


def xor(data: bytes, pad: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(data, pad))


def send_report(channel, peer: str, header: bytes, body: bytes) -> None:
    key_id, pad = next_key(peer)
    channel.send(key_id)
    channel.send(xor(header, pad))
    channel.send(xor(body, pad))
`, 12],
      ['src/main/java/com/example/kms/PeerLink.java', `package com.example.kms;

import java.io.IOException;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

public class PeerLink {
    private static final String[] SUITES = {
        "TLS_DH_anon_WITH_AES_256_GCM_SHA384"
    };

    SSLSocket connect(String host) throws IOException {
        SSLSocket socket = (SSLSocket) SSLSocketFactory.getDefault().createSocket(host, 8443);
        socket.setEnabledCipherSuites(SUITES);
        socket.startHandshake();
        return socket;
    }
}
`, 9],
    ],
    good: [
      ['qkd/kme_client.py', `"""Fetches shared keys from the key management entity (ETSI GS QKD 014)."""
import requests

KME = "https://kme-a.example.com:8443/api/v1/keys"

session = requests.Session()
session.cert = ("/etc/sae/sae-1.crt", "/etc/sae/sae-1.key")
session.verify = "/etc/sae/kme-ca.crt"


def next_key(peer: str) -> tuple[str, str]:
    answer = session.get(f"{KME}/{peer}/enc_keys", params={"number": 1, "size": 256}, timeout=5)
    answer.raise_for_status()
    key = answer.json()["keys"][0]
    return key["key_ID"], key["key"]
`],
      ['nginx/conf.d/kme.conf', `server {
    listen 443 ssl;
    server_name kme-a.example.com;

    ssl_certificate        /etc/nginx/tls/kme-a.crt;
    ssl_certificate_key    /etc/nginx/tls/kme-a.key;
    ssl_client_certificate /etc/nginx/tls/sae-ca.crt;
    ssl_verify_client      on;
    ssl_verify_depth       2;
    ssl_protocols          TLSv1.3;
    ssl_ciphers            HIGH:!aNULL:!MD5;

    location /api/v1/keys/ {
        proxy_set_header X-SAE-Id $ssl_client_s_dn_cn;
        proxy_pass http://127.0.0.1:9000;
    }
}
`],
      ['cmd/kme/main.go', `package main

import (
	"crypto/tls"
	"crypto/x509"
	"log"
	"net/http"
)

func serve(clients *x509.CertPool) {
	srv := &http.Server{
		Addr:    ":8443",
		Handler: routes(),
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  clients,
		},
	}
	log.Fatal(srv.ListenAndServeTLS("kme.crt", "kme.key"))
}
`],
      ['config/link.yaml', `# decoy-state BB84 between the two buildings
link:
  name: north-south
  protocol: bb84
  wavelength_nm: 1550
  distance_km: 24
post_processing:
  sifting: true
  qber_threshold: 0.08
  error_correction: cascade
  privacy_amplification: toeplitz
`],
      ['qkd/one_time_pad.py', `from qkd.kme_client import next_key


def xor(data: bytes, pad: bytes) -> bytes:
    if len(data) > len(pad):
        raise ValueError("key is shorter than the message")
    return bytes(a ^ b for a, b in zip(data, pad))


def send_report(channel, peer: str, header: bytes, body: bytes) -> None:
    header_id, header_pad = next_key(peer)
    channel.send(header_id)
    channel.send(xor(header, header_pad))
    body_id, body_pad = next_key(peer)
    channel.send(body_id)
    channel.send(xor(body, body_pad))
`],
    ],
  },
};
