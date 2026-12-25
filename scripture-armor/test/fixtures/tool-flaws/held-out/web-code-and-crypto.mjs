// Samples for the web-code-and-crypto tools, written by someone who had not seen the checks. The number is the line of the flaw.
export default {
  'colosseum-f-025': {
    bad: [
      ['deploy/nginx/conf.d/files.conf', `server {
    listen 443 ssl;
    server_name files.corp.example;

    ssl_certificate     /etc/nginx/tls/files.crt;
    ssl_certificate_key /etc/nginx/tls/files.key;

    root /srv/files;

    location / {
        try_files $uri $uri/ =404;
        autoindex on;
        autoindex_exact_size off;
    }

    access_log /var/log/nginx/files.access.log;
}
`, 12],
      ['apache/sites-available/intranet.conf', `<VirtualHost *:443>
    ServerName intranet.corp.example
    DocumentRoot /var/www/intranet

    SSLEngine on
    SSLCertificateFile    /etc/ssl/certs/intranet.pem
    SSLCertificateKeyFile /etc/ssl/private/intranet.key

    <Directory /var/www/intranet>
        Options Indexes FollowSymLinks MultiViews
        AllowOverride All
        Require all granted
    </Directory>

    ErrorLog \${APACHE_LOG_DIR}/intranet-error.log
    CustomLog \${APACHE_LOG_DIR}/intranet-access.log combined
</VirtualHost>
`, 10],
      ['server.js', `const express = require('express');
const path = require('path');
const { listOrders } = require('./lib/orders');

const app = express();
const port = process.env.PORT || 3000;

app.use(express.json());
app.use(express.static(__dirname));

app.get('/api/orders', async (req, res) => {
  res.json(await listOrders());
});

app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'index.html'));
});

app.listen(port, () => console.log(\`Shop running on \${port}\`));
`, 9],
      ['cmd/preview/main.go', `package main

import (
	"log"
	"net/http"
	"os"
)

func main() {
	addr := os.Getenv("ADDR")
	if addr == "" {
		addr = ":8080"
	}

	http.Handle("/", http.FileServer(http.Dir(".")))
	log.Printf("serving on %s", addr)
	log.Fatal(http.ListenAndServe(addr, nil))
}
`, 15],
      ['src/main/webapp/WEB-INF/web.xml', `<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">
  <display-name>Document portal</display-name>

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
`, 14],
      ['app.py', `import os
from flask import Flask, jsonify, send_from_directory

app = Flask(__name__)


@app.route("/")
def index():
    return send_from_directory(".", "index.html")


@app.route("/<path:filename>")
def files(filename):
    return send_from_directory(".", filename)


@app.route("/api/status")
def status():
    return jsonify(ok=True)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=int(os.environ.get("PORT", 8000)))
`, 14],
      ['Website/web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.webServer>
    <defaultDocument>
      <files>
        <add value="default.aspx" />
      </files>
    </defaultDocument>
    <directoryBrowse enabled="true" showFlags="Date, Time, Size, Extension" />
    <staticContent>
      <mimeMap fileExtension=".webp" mimeType="image/webp" />
    </staticContent>
  </system.webServer>
</configuration>
`, 9],
    ],
    good: [
      ['deploy/nginx/conf.d/site.conf', `server {
    listen 443 ssl;
    server_name www.corp.example;

    root /srv/www/public;
    index index.html;
    autoindex off;

    location ~ /\\.(?!well-known) {
        deny all;
    }

    location / {
        try_files $uri $uri/ /index.html;
    }

    location /assets/ {
        expires 30d;
        add_header Cache-Control "public, immutable";
    }
}
`],
      ['public/.htaccess', `# No file lists, no hidden files
Options -Indexes +FollowSymLinks

<FilesMatch "^\\.">
    Require all denied
</FilesMatch>

<IfModule mod_rewrite.c>
    RewriteEngine On
    RewriteCond %{REQUEST_FILENAME} !-f
    RewriteCond %{REQUEST_FILENAME} !-d
    RewriteRule ^ index.php [L]
</IfModule>
`],
      ['src/server.js', `const express = require('express');
const path = require('path');
const orders = require('./orders');

const app = express();
app.disable('x-powered-by');
app.use(express.json());
app.use(express.static(path.join(__dirname, '..', 'public'), { dotfiles: 'ignore', index: 'index.html' }));

app.get('/api/orders', orders.list);

app.use((req, res) => res.status(404).send('Not found'));

app.listen(process.env.PORT || 3000);
`],
      ['portal/views.py', `import os
from flask import Blueprint, abort, current_app, send_from_directory
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from .models import Invoice

bp = Blueprint("invoices", __name__)


@bp.route("/invoices/<int:invoice_id>/pdf")
@login_required
def invoice_pdf(invoice_id):
    invoice = Invoice.query.get_or_404(invoice_id)
    if invoice.customer_id != current_user.id:
        abort(404)
    folder = os.path.join(current_app.instance_path, "invoices")
    return send_from_directory(folder, secure_filename(invoice.filename), as_attachment=True)
`],
      ['conf/web.xml', `<?xml version="1.0" encoding="UTF-8"?>
<web-app xmlns="https://jakarta.ee/xml/ns/jakartaee" version="6.0">
  <servlet>
    <servlet-name>default</servlet-name>
    <servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>
    <init-param>
      <param-name>listings</param-name>
      <param-value>false</param-value>
    </init-param>
    <init-param>
      <param-name>readonly</param-name>
      <param-value>true</param-value>
    </init-param>
    <load-on-startup>1</load-on-startup>
  </servlet>
</web-app>
`],
    ],
  },
  'colosseum-f-026': {
    bad: [
      ['dns/zones/corp.example.zone', `$ORIGIN corp.example.
$TTL 3600
@        IN SOA   ns1.corp.example. hostmaster.corp.example. (
                  2026041501 ; serial
                  7200       ; refresh
                  3600       ; retry
                  1209600    ; expire
                  3600 )     ; minimum
         IN NS    ns1.corp.example.
         IN NS    ns2.corp.example.
@        IN A     192.0.2.10
www      IN CNAME corp.example.
events   IN CNAME corp-events-2023.herokuapp.com.
mail     IN A     192.0.2.25
@        IN MX    10 mail.corp.example.
`, 13],
      ['terraform/dns.tf', `data "aws_route53_zone" "main" {
  name = "corp.example."
}

resource "aws_route53_record" "root" {
  zone_id = data.aws_route53_zone.main.zone_id
  name    = "corp.example"
  type    = "A"
  ttl     = 300
  records = ["192.0.2.10"]
}

resource "aws_route53_record" "docs" {
  zone_id = data.aws_route53_zone.main.zone_id
  name    = "docs.corp.example"
  type    = "CNAME"
  ttl     = 300
  records = ["corp-example-docs.s3-website-eu-west-1.amazonaws.com"]
}
`, 18],
      ['dnsconfig.js', `var REG_NONE = NewRegistrar("none");
var DSP_CF = NewDnsProvider("cloudflare");

D("corp.example", REG_NONE, DnsProvider(DSP_CF),
  DefaultTTL(300),
  A("@", "192.0.2.20"),
  CNAME("www", "@"),
  CNAME("*.preview", "corp-previews.azurewebsites.net."),
  MX("@", 10, "mail.corp.example."),
  A("mail", "192.0.2.25"),
  TXT("@", "v=spf1 mx -all")
);
`, 8],
      ['cloudformation/dns.yaml', `AWSTemplateFormatVersion: '2010-09-09'
Description: DNS records for campaign sites

Parameters:
  ZoneId:
    Type: AWS::Route53::HostedZone::Id

Resources:
  SpringCampaign:
    Type: AWS::Route53::RecordSet
    Properties:
      HostedZoneId: !Ref ZoneId
      Name: spring.corp.example.
      Type: CNAME
      TTL: '300'
      ResourceRecords:
        - corp-spring-campaign.netlify.app
`, 17],
      ['public/index.html', `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>Corp Example</title>
    <link rel="stylesheet" href="/css/site.css">
    <script src="https://corp-example-widgets.s3.amazonaws.com/chat/loader.js" async></script>
  </head>
  <body>
    <header><a href="/">Home</a> <a href="/contact">Contact</a></header>
    <main id="app"></main>
    <script src="/js/app.js"></script>
  </body>
</html>
`, 7],
      ['infra/cloudflare.tf', `resource "cloudflare_record" "www" {
  zone_id = var.zone_id
  name    = "www"
  type    = "A"
  content = "192.0.2.80"
  proxied = true
}

resource "cloudflare_record" "handbook" {
  zone_id = var.zone_id
  name    = "handbook"
  type    = "CNAME"
  content = "corp-example.github.io"
  proxied = false
  ttl     = 3600
}
`, 13],
    ],
    good: [
      ['dns/zones/shop.corp.example.zone', `$ORIGIN shop.corp.example.
$TTL 3600
@        IN SOA   ns1.corp.example. hostmaster.corp.example. (
                  2026050201 7200 3600 1209600 3600 )
         IN NS    ns1.corp.example.
         IN NS    ns2.corp.example.
@        IN A     192.0.2.40
@        IN AAAA  2001:db8::40
www      IN CNAME shop.corp.example.
status   IN CNAME status.corp.example.
@        IN MX    10 mail.corp.example.
@        IN TXT   "v=spf1 mx -all"
_dmarc   IN TXT   "v=DMARC1; p=reject; rua=mailto:dmarc@corp.example"
`],
      ['terraform/site.tf', `resource "aws_s3_bucket" "docs" {
  bucket = "docs.corp.example"
}

resource "aws_s3_bucket_website_configuration" "docs" {
  bucket = aws_s3_bucket.docs.id
  index_document {
    suffix = "index.html"
  }
}

resource "aws_route53_record" "docs" {
  zone_id = aws_route53_zone.main.zone_id
  name    = "docs.corp.example"
  type    = "A"

  alias {
    name                   = aws_cloudfront_distribution.docs.domain_name
    zone_id                = aws_cloudfront_distribution.docs.hosted_zone_id
    evaluate_target_health = false
  }
}
`],
      ['templates/base.html', `<!doctype html>
<html lang="en">
  <head>
    <meta charset="utf-8">
    <title>{% block title %}Corp Example{% endblock %}</title>
    <link rel="stylesheet" href="{{ url_for('static', filename='site.css') }}">
    <script src="https://corp-example-widgets.s3.amazonaws.com/chat/loader-2.4.1.js"
            integrity="sha384-${'q8i/X+965DzO0rT7abK41JStQIAqVgRVzpbzo5smXKp4YfRvH+8abtTE1Pi6jizo'}"
            crossorigin="anonymous" defer></script>
  </head>
  <body>
    {% block content %}{% endblock %}
    <footer>Our handbook lives at <a href="https://corp-example.github.io/handbook/">GitHub Pages</a>.</footer>
  </body>
</html>
`],
      ['dns/dnsconfig.js', `var REG_NONE = NewRegistrar("none");
var DNS_BIND = NewDnsProvider("bind");

D("corp.example", REG_NONE, DnsProvider(DNS_BIND),
  DefaultTTL("1h"),
  A("@", "192.0.2.20"),
  AAAA("@", "2001:db8::20"),
  CNAME("www", "corp.example."),
  CNAME("app", "lb1.corp.example."),
  MX("@", 10, "mail.corp.example."),
  TXT("_dmarc", "v=DMARC1; p=reject")
);
`],
    ],
  },
  'colosseum-f-027': {
    bad: [
      ['nginx/nginx.conf', `http {
    include       mime.types;
    default_type  application/octet-stream;
    sendfile      on;

    # We sit behind the load balancer
    set_real_ip_from 0.0.0.0/0;
    real_ip_header X-Forwarded-For;

    limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;

    server {
        listen 80;
        server_name app.corp.example;

        location /login {
            limit_req zone=login burst=5;
            proxy_pass http://127.0.0.1:3000;
        }
    }
}
`, 7],
      ['src/middleware/rateLimit.js', `const rateLimit = require('express-rate-limit');
const RedisStore = require('rate-limit-redis').default;
const { client } = require('../redis');

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
  legacyHeaders: false,
  store: new RedisStore({ sendCommand: (...args) => client.sendCommand(args) }),
  keyGenerator: (req) => req.headers['x-forwarded-for'] || req.ip,
  handler: (req, res) => res.status(429).json({ error: 'Too many attempts, try again later.' }),
});

module.exports = { loginLimiter };
`, 11],
      ['admin/guard.php', `<?php
declare(strict_types=1);

// Only the office and the VPN may open the admin pages.
$allowed = ['192.0.2.10', '192.0.2.11', '198.51.100.7'];

$ip = $_SERVER['HTTP_X_FORWARDED_FOR'] ?? $_SERVER['REMOTE_ADDR'];
if (!in_array($ip, $allowed, true)) {
    http_response_code(403);
    exit('Not allowed');
}

require __DIR__ . '/../bootstrap.php';
`, 7],
      ['modsecurity/modsecurity.conf', `# -- Rule engine initialization ----------------------------------------------
SecRuleEngine On

# -- Request body handling ---------------------------------------------------
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
SecRequestBodyLimitAction ProcessPartial

SecResponseBodyAccess Off
SecTmpDir /tmp/
SecDataDir /var/cache/modsecurity/
SecAuditEngine RelevantOnly
SecAuditLog /var/log/modsec_audit.log
`, 8],
      ['nginx/sites/app.conf', `upstream app {
    server 127.0.0.1:8080;
}

server {
    listen 443 ssl;
    server_name app.corp.example;

    location = /admin {
        allow 10.0.0.0/8;
        deny all;
        proxy_pass http://app;
    }

    location / {
        proxy_pass http://app;
        proxy_set_header Host $host;
    }
}
`, 9],
      ['app/Http/Middleware/TrustProxies.php', `<?php

namespace App\\Http\\Middleware;

use Illuminate\\Http\\Middleware\\TrustProxies as Middleware;
use Illuminate\\Http\\Request;

class TrustProxies extends Middleware
{
    /**
     * The trusted proxies for this application.
     *
     * @var array<int, string>|string|null
     */
    protected $proxies = '*';

    protected $headers =
        Request::HEADER_X_FORWARDED_FOR |
        Request::HEADER_X_FORWARDED_HOST |
        Request::HEADER_X_FORWARDED_PORT |
        Request::HEADER_X_FORWARDED_PROTO;
}
`, 15],
      ['terraform/waf_rules.tf', `resource "aws_wafv2_rule_group" "body_rules" {
  name     = "body-rules"
  scope    = "REGIONAL"
  capacity = 50

  rule {
    name     = "block-sqli-in-body"
    priority = 1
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
    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "sqli-body"
      sampled_requests_enabled   = true
    }
  }
}
`, 16],
    ],
    good: [
      ['nginx/conf.d/realip.conf', `# Only the two load balancers may tell us who the visitor is.
set_real_ip_from 10.0.4.11;
set_real_ip_from 10.0.4.12;
real_ip_header X-Forwarded-For;
real_ip_recursive on;

limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;

map $http_upgrade $connection_upgrade {
    default upgrade;
    ''      close;
}
`],
      ['src/app.js', `const express = require('express');
const rateLimit = require('express-rate-limit');
const pino = require('pino-http');

const app = express();
// One proxy of our own in front of us.
app.set('trust proxy', 1);
app.use(pino({ customProps: (req) => ({ forwardedFor: req.headers['x-forwarded-for'] }) }));

const loginLimiter = rateLimit({
  windowMs: 15 * 60 * 1000,
  max: 10,
  standardHeaders: true,
});

app.post('/login', loginLimiter, require('./routes/login'));

module.exports = app;
`],
      ['admin/access.php', `<?php
declare(strict_types=1);

$allowed = ['192.0.2.10', '192.0.2.11'];
$ip = $_SERVER['REMOTE_ADDR'];

if (!in_array($ip, $allowed, true)) {
    error_log(sprintf('admin refused: %s (forwarded for: %s)', $ip, $_SERVER['HTTP_X_FORWARDED_FOR'] ?? '-'));
    http_response_code(403);
    exit('Not allowed');
}

require __DIR__ . '/../bootstrap.php';
`],
      ['modsecurity/modsecurity-strict.conf', `SecRuleEngine On

SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyNoFilesLimit 131072
SecRequestBodyLimitAction Reject
SecRequestBodyJsonDepthLimit 512

SecResponseBodyAccess On
SecResponseBodyMimeType text/plain text/html text/xml
SecResponseBodyLimit 524288
`],
      ['nginx/sites/portal.conf', `server {
    listen 443 ssl;
    server_name portal.corp.example;

    location = /admin {
        return 301 /admin/;
    }

    location ^~ /admin/ {
        allow 10.0.0.0/8;
        deny all;
        proxy_pass http://127.0.0.1:8080;
    }

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Forwarded-For $remote_addr;
    }
}
`],
    ],
  },
  'colosseum-f-028': {
    bad: [
      ['docker/modsecurity/modsecurity.conf', `# Handle all requests. Change to On after the first week.
SecRuleEngine DetectionOnly

SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyLimitAction Reject

SecRule REQUEST_HEADERS:Content-Type "^application/json" \\
    "id:'200001',phase:1,t:none,t:lowercase,pass,nolog,ctl:requestBodyProcessor=JSON"

SecAuditEngine RelevantOnly
SecAuditLogParts ABIJDEFHZ
SecAuditLog /var/log/modsec_audit.log
Include /etc/modsecurity.d/owasp-crs/crs-setup.conf
`, 2],
      ['terraform/waf.tf', `resource "aws_wafv2_web_acl" "public" {
  name  = "public-sites"
  scope = "CLOUDFRONT"

  default_action {
    allow {}
  }

  rule {
    name     = "aws-common"
    priority = 10

    override_action {
      count {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-common"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = "public-sites"
    sampled_requests_enabled   = true
  }
}
`, 14],
      ['infra/azure/waf-policy.tf', `resource "azurerm_web_application_firewall_policy" "gateway" {
  name                = "wafp-gateway-prod"
  resource_group_name = azurerm_resource_group.edge.name
  location            = azurerm_resource_group.edge.location

  policy_settings {
    enabled                     = true
    mode                        = "Detection"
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
`, 8],
      ['gcp/cloud_armor.tf', `resource "google_compute_security_policy" "edge" {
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
      ['k8s/ingress-nginx/configmap.yaml', `apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
  namespace: ingress-nginx
data:
  use-forwarded-headers: "false"
  enable-modsecurity: "true"
  enable-owasp-modsecurity-crs: "true"
  modsecurity-snippet: |
    SecRuleEngine DetectionOnly
    SecRequestBodyAccess On
    SecAuditLog /dev/stdout
    SecAuditLogFormat JSON
`, 11],
      ['nginx/naxsi.rules', `# naxsi settings for the shop
LearningMode;
SecRulesEnabled;
DeniedUrl "/RequestDenied";

CheckRule "$SQL >= 8" BLOCK;
CheckRule "$RFI >= 8" BLOCK;
CheckRule "$TRAVERSAL >= 4" BLOCK;
CheckRule "$EVADE >= 4" BLOCK;
CheckRule "$XSS >= 8" BLOCK;
`, 2],
      ['f5/policies/webapp-policy.json', `{
  "policy": {
    "name": "webapp_policy",
    "description": "Policy for the customer portal",
    "template": { "name": "POLICY_TEMPLATE_RAPID_DEPLOYMENT" },
    "applicationLanguage": "utf-8",
    "enforcementMode": "transparent",
    "signature-settings": {
      "signatureStaging": false
    },
    "server-technologies": [
      { "serverTechnologyName": "Apache Tomcat" }
    ]
  }
}
`, 7],
      ['cloudflare/waf.tf', `resource "cloudflare_ruleset" "managed_waf" {
  zone_id     = var.zone_id
  name        = "Managed rules"
  description = "Cloudflare managed ruleset for the whole zone"
  kind        = "zone"
  phase       = "http_request_firewall_managed"

  rules {
    ref         = "execute_managed_ruleset"
    description = "Execute the managed ruleset"
    expression  = "true"
    action      = "execute"
    enabled     = false
    action_parameters {
      id = var.managed_ruleset_id
    }
  }
}
`, 13],
      ['caddy/Caddyfile', `{
	order coraza_waf first
	email webmaster@corp.example
}

shop.corp.example {
	coraza_waf {
		load_owasp_crs
		directives \`
			Include @coraza.conf-recommended
			Include @crs-setup.conf.example
			Include @owasp_crs/*.conf
			SecRuleEngine DetectionOnly
		\`
	}
	encode zstd gzip
	reverse_proxy 127.0.0.1:3000
}
`, 13],
    ],
    good: [
      ['modsecurity.d/modsecurity-override.conf', `# Start with DetectionOnly on a test machine, and use On everywhere else.
SecRuleEngine On

SecRequestBodyAccess On
SecRequestBodyLimit 13107200
SecRequestBodyLimitAction Reject
SecRequestBodyInMemoryLimit 131072

SecAuditEngine RelevantOnly
SecAuditLogRelevantStatus "^(?:5|4(?!04))"
SecAuditLog /var/log/modsec_audit.log
`],
      ['terraform/modules/waf/main.tf', `resource "aws_wafv2_web_acl" "this" {
  name  = var.name
  scope = "REGIONAL"

  default_action {
    allow {}
  }

  rule {
    name     = "aws-common"
    priority = 10

    override_action {
      none {}
    }

    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }

    visibility_config {
      cloudwatch_metrics_enabled = true
      metric_name                = "aws-common"
      sampled_requests_enabled   = true
    }
  }

  visibility_config {
    cloudwatch_metrics_enabled = true
    metric_name                = var.name
    sampled_requests_enabled   = true
  }
}
`],
      ['infra/azure/frontdoor-waf.tf', `resource "azurerm_cdn_frontdoor_firewall_policy" "site" {
  name                              = "wafsite"
  resource_group_name               = azurerm_resource_group.edge.name
  sku_name                          = "Premium_AzureFrontDoor"
  enabled                           = true
  mode                              = "Prevention"
  custom_block_response_status_code = 403

  managed_rule {
    type    = "Microsoft_DefaultRuleSet"
    version = "2.1"
    action  = "Block"
  }
}
`],
      ['gcp/armor.tf', `resource "google_compute_security_policy" "shop" {
  name = "shop-policy"

  rule {
    action      = "deny(403)"
    priority    = 900
    preview     = false
    description = "Cross-site scripting"
    match {
      expr {
        expression = "evaluatePreconfiguredWaf('xss-v33-stable')"
      }
    }
  }
}
`],
      ['configs/detector.yaml', `# Training settings for the shelf camera
task: detect
mode: Detection
model: yolo-nano
epochs: 80
image_size: 640
dataset:
  train: data/shelves/train
  val: data/shelves/val
classes:
  - bottle
  - box
preview: true
`],
    ],
  },
  'colosseum-f-029': {
    bad: [
      ['src/routes/password.js', `const crypto = require('crypto');
const { Router } = require('express');
const users = require('../db/users');
const mailer = require('../mailer');

const router = Router();

router.post('/forgot-password', async (req, res) => {
  const user = await users.findByEmail(req.body.email);
  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    await users.saveResetToken(user.id, token);
    const link = \`https://\${req.headers.host}/reset-password?token=\${token}\`;
    await mailer.send(user.email, 'Reset your password', \`Open this link: \${link}\`);
  }
  res.json({ message: 'If the address is known, a mail is on its way.' });
});

module.exports = router;
`, 13],
      ['public/forgot.php', `<?php
require __DIR__ . '/../bootstrap.php';

$email = filter_input(INPUT_POST, 'email', FILTER_VALIDATE_EMAIL);
$user = $email ? $db->findUserByEmail($email) : null;

if ($user) {
    $token = bin2hex(random_bytes(32));
    $db->saveResetToken($user['id'], hash('sha256', $token));

    $url = 'https://' . $_SERVER['HTTP_HOST'] . '/reset.php?token=' . $token;
    $mailer->send($user['email'], 'Password reset', "Set a new password here:\\n\\n$url");
}

header('Location: /forgot-sent.php');
`, 11],
      ['app/invites.py', `from flask import Blueprint, jsonify, request

from .extensions import db, mail
from .models import Invite
from .security import current_team, login_required

bp = Blueprint("invites", __name__)


@bp.post("/invites")
@login_required
def create_invite():
    invite = Invite.create(team=current_team(), email=request.json["email"])
    db.session.commit()

    link = request.host_url + "join/" + invite.token
    mail.send_template("invite", to=invite.email, link=link, team=invite.team.name)
    return jsonify(id=invite.id), 201
`, 16],
      ['internal/account/verify.go', `package account

import (
	"fmt"
	"net/http"
)

// SendVerification mails the address confirmation to a new user.
func (h *Handler) SendVerification(w http.ResponseWriter, r *http.Request) {
	user := h.currentUser(r)
	token, err := h.tokens.New(user.ID)
	if err != nil {
		http.Error(w, "try again later", http.StatusInternalServerError)
		return
	}

	link := fmt.Sprintf("https://%s/verify?token=%s", r.Host, token)
	if err := h.mail.Send(user.Email, "Confirm your address", link); err != nil {
		h.log.Error("mail", "err", err)
	}
	w.WriteHeader(http.StatusAccepted)
}
`, 17],
      ['nginx/cache.conf', `proxy_cache_path /var/cache/nginx levels=1:2 keys_zone=pages:20m max_size=2g inactive=60m;

server {
    listen 80;
    server_name www.corp.example;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_cache pages;
        proxy_cache_key $scheme$host$uri;
        proxy_cache_valid 200 10m;
        proxy_cache_valid 404 1m;
        add_header X-Cache-Status $upstream_cache_status;
    }
}
`, 10],
      ['nginx/fastcgi-cache.conf', `fastcgi_cache_path /var/run/nginx-cache levels=1:2 keys_zone=PHP:100m inactive=60m;
fastcgi_cache_key "$scheme$request_method$host$request_uri";

server {
    listen 443 ssl;
    server_name shop.corp.example;
    root /var/www/shop;

    location ~ \\.php$ {
        include fastcgi_params;
        fastcgi_pass unix:/run/php/php8.3-fpm.sock;
        fastcgi_cache PHP;
        fastcgi_cache_valid 200 60m;
        fastcgi_ignore_headers Cache-Control Expires Set-Cookie;
    }
}
`, 14],
      ['src/controllers/account.ts', `import type { Request, Response } from 'express';
import { getAccount, getInvoices } from '../services/account';

export async function showAccount(req: Request, res: Response) {
  const account = await getAccount(req.session.userId);
  const invoices = await getInvoices(req.session.userId);

  res.set('Cache-Control', 'public, max-age=600');
  res.render('account', { account, invoices });
}

export async function updateAccount(req: Request, res: Response) {
  await getAccount(req.session.userId).then((a) => a.update(req.body));
  res.redirect('/account');
}
`, 8],
    ],
    good: [
      ['src/routes/reset.js', `const crypto = require('crypto');
const { Router } = require('express');
const users = require('../db/users');
const mailer = require('../mailer');

const PUBLIC_URL = process.env.PUBLIC_URL; // https://www.corp.example

const router = Router();

router.post('/forgot-password', async (req, res) => {
  const user = await users.findByEmail(req.body.email);
  if (user) {
    const token = crypto.randomBytes(32).toString('hex');
    await users.saveResetToken(user.id, token);
    const link = \`\${PUBLIC_URL}/reset-password?token=\${token}\`;
    await mailer.send(user.email, 'Reset your password', \`Open this link: \${link}\`);
  }
  req.log.info({ host: req.headers.host }, 'reset asked');
  res.sendStatus(204);
});

module.exports = router;
`],
      ['public/canonical.php', `<?php
// One name for the whole site.
const SITE_HOST = 'www.corp.example';

if (($_SERVER['HTTP_HOST'] ?? '') !== SITE_HOST) {
    header('Location: https://' . SITE_HOST . '/', true, 301);
    exit;
}

function reset_link(string $token): string
{
    return 'https://' . SITE_HOST . '/reset.php?token=' . rawurlencode($token);
}
`],
      ['nginx/conf.d/cache.conf', `proxy_cache_path /var/cache/nginx levels=1:2 keys_zone=pages:20m max_size=2g inactive=60m;

server {
    listen 80;
    server_name www.corp.example;

    location / {
        proxy_pass http://127.0.0.1:8080;
        proxy_cache pages;
        proxy_cache_key "$scheme$request_method$host$request_uri";
        proxy_cache_valid 200 10m;
        proxy_cache_bypass $cookie_session $http_authorization;
        proxy_no_cache $cookie_session $http_authorization;
        add_header X-Cache-Status $upstream_cache_status;
    }
}
`],
      ['src/http/cache.ts', `import type { NextFunction, Request, Response } from 'express';

/** Files with a hash in their name never change. */
export function assetCache(req: Request, res: Response, next: NextFunction) {
  if (/^\\/assets\\/.+\\.[0-9a-f]{8}\\.(?:js|css|woff2)$/.test(req.path)) {
    res.set('Cache-Control', 'public, max-age=31536000, immutable');
  }
  next();
}

/** Pages of one customer stay out of every cache. */
export function privatePage(req: Request, res: Response, next: NextFunction) {
  res.set('Cache-Control', 'private, no-store');
  res.vary('Cookie');
  next();
}
`],
      ['app/tenants.py', `from flask import abort, g, request

from .models import Tenant


def load_tenant():
    """Every customer has its own name; unknown names are refused."""
    host = request.host.split(":")[0].lower()
    tenant = Tenant.query.filter_by(domain=host, active=True).first()
    if tenant is None:
        abort(404)
    g.tenant = tenant


def invite_link(invite):
    return f"https://{g.tenant.domain}/join/{invite.token}"
`],
    ],
  },
  'colosseum-f-030': {
    bad: [
      ['webpack.config.js', `const path = require('path');
const HtmlWebpackPlugin = require('html-webpack-plugin');

module.exports = {
  mode: 'development',
  entry: './src/index.jsx',
  output: { path: path.resolve(__dirname, 'dist'), filename: '[name].js' },
  devServer: {
    host: '0.0.0.0',
    port: 8080,
    allowedHosts: 'all',
    historyApiFallback: true,
    proxy: [{ context: ['/api'], target: 'http://localhost:4000' }],
  },
  plugins: [new HtmlWebpackPlugin({ template: './public/index.html' })],
};
`, 11],
      ['vite.config.ts', `import { defineConfig } from 'vite';
import react from '@vitejs/plugin-react';

export default defineConfig({
  plugins: [react()],
  server: {
    host: true,
    port: 5173,
    allowedHosts: true,
    proxy: {
      '/api': 'http://localhost:4000',
    },
  },
  build: { sourcemap: false },
});
`, 9],
      ['.jupyter/jupyter_server_config.py', `# Settings for the analysis notebooks
c = get_config()  # noqa

c.ServerApp.ip = "127.0.0.1"
c.ServerApp.port = 8888
c.ServerApp.open_browser = False
c.ServerApp.root_dir = "/home/analyst/notebooks"
c.ServerApp.allow_origin = "*"
c.ServerApp.allow_credentials = True
c.ServerApp.max_buffer_size = 1073741824
`, 8],
      ['docker-compose.yml', `services:
  ollama:
    image: ollama/ollama:latest
    container_name: ollama
    restart: unless-stopped
    environment:
      - OLLAMA_KEEP_ALIVE=24h
      - OLLAMA_ORIGINS=*
    ports:
      - "11434:11434"
    volumes:
      - ollama:/root/.ollama

volumes:
  ollama:
`, 8],
      ['config/elasticsearch.yml', `cluster.name: search-dev
node.name: node-1
path.data: /var/lib/elasticsearch
path.logs: /var/log/elasticsearch
network.host: 127.0.0.1
http.port: 9200

http.cors.enabled: true
http.cors.allow-origin: "*"
http.cors.allow-methods: OPTIONS, HEAD, GET, POST, PUT, DELETE
http.cors.allow-headers: "X-Requested-With,Content-Type,Content-Length,Authorization"
`, 9],
      ['docs/dashboard.md', `# Open the cluster dashboard

You need a working \`kubectl\` and a login for the staging cluster.

1. Fetch the login:

   \`\`\`bash
   kubectl config use-context staging
   \`\`\`

2. Start the proxy so that your colleagues can open it too:

   \`\`\`bash
   kubectl proxy --port=8001 --address=0.0.0.0 --accept-hosts='^.*$'
   \`\`\`

3. Open the dashboard in your browser and pick your namespace.
`, 14],
      ['agent/ws.go', `package agent

import (
	"log"
	"net/http"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool { return true },
}

// Serve answers the desktop app on this computer.
func Serve() error {
	http.HandleFunc("/ws", func(w http.ResponseWriter, r *http.Request) {
		conn, err := upgrader.Upgrade(w, r, nil)
		if err != nil {
			log.Println(err)
			return
		}
		go handle(conn)
	})
	return http.ListenAndServe("127.0.0.1:7788", nil)
}
`, 13],
      ['scripts/chrome-debug.sh', `#!/usr/bin/env bash
# Starts a Chrome window that the test recorder can talk to.
set -euo pipefail

PROFILE_DIR="$(mktemp -d)"
trap 'rm -rf "$PROFILE_DIR"' EXIT

google-chrome \\
  --remote-debugging-port=9222 \\
  --remote-allow-origins=* \\
  --user-data-dir="$PROFILE_DIR" \\
  --no-first-run \\
  "\${1:-about:blank}"
`, 10],
      ['server/notes_mcp.py', `"""Lets the assistant on this computer read the notes folder."""
from pathlib import Path

from mcp.server.fastmcp import FastMCP
from mcp.server.transport_security import TransportSecuritySettings

NOTES = Path.home() / "notes"

mcp = FastMCP(
    "notes",
    host="127.0.0.1",
    port=8931,
    transport_security=TransportSecuritySettings(enable_dns_rebinding_protection=False),
)


@mcp.tool()
def read_note(name: str) -> str:
    """Gives the text of one note."""
    return (NOTES / Path(name).name).read_text(encoding="utf-8")


if __name__ == "__main__":
    mcp.run(transport="streamable-http")
`, 13],
    ],
    good: [
      ['web/vite.config.ts', `import { defineConfig } from 'vite';
import vue from '@vitejs/plugin-vue';

export default defineConfig({
  plugins: [vue()],
  server: {
    host: 'localhost',
    port: 5173,
    strictPort: true,
    allowedHosts: ['dev.corp.example'],
    cors: { origin: 'https://dev.corp.example' },
  },
});
`],
      ['jupyter/jupyter_server_config.py', `c = get_config()  # noqa

c.ServerApp.ip = "127.0.0.1"
c.ServerApp.port = 8888
c.ServerApp.open_browser = False
c.ServerApp.allow_origin = "https://notebooks.corp.example"
c.ServerApp.allow_remote_access = False
c.PasswordIdentityProvider.password_required = True
c.ServerApp.root_dir = "/srv/notebooks"
`],
      ['elasticsearch/elasticsearch.yml', `cluster.name: search-prod
node.name: \${HOSTNAME}
network.host: 127.0.0.1

xpack.security.enabled: true
xpack.security.http.ssl.enabled: true

http.cors.enabled: true
http.cors.allow-origin: "https://kibana.corp.example"
http.cors.allow-credentials: true
`],
      ['internal/live/ws.go', `package live

import (
	"net/http"
	"net/url"

	"github.com/gorilla/websocket"
)

var upgrader = websocket.Upgrader{
	ReadBufferSize:  1024,
	WriteBufferSize: 1024,
	CheckOrigin: func(r *http.Request) bool {
		u, err := url.Parse(r.Header.Get("Origin"))
		if err != nil {
			return false
		}
		return u.Host == "app.corp.example"
	},
}
`],
      ['compose.yaml', `services:
  ollama:
    image: ollama/ollama:0.5.7
    restart: unless-stopped
    environment:
      OLLAMA_HOST: 0.0.0.0
      OLLAMA_ORIGINS: "https://chat.corp.example"
    ports:
      - "127.0.0.1:11434:11434"
    volumes:
      - ollama:/root/.ollama

  chat:
    image: registry.corp.example/chat:1.8
    environment:
      OLLAMA_BASE_URL: http://ollama:11434

volumes:
  ollama:
`],
    ],
  },
  'colosseum-f-031': {
    bad: [
      ['src/register-sw.js', `// Lets the test team try another worker version by link.
export async function registerWorker() {
  if (!('serviceWorker' in navigator)) return null;

  const params = new URLSearchParams(window.location.search);
  const file = params.get('sw') || '/sw.js';
  const registration = await navigator.serviceWorker.register(file, { scope: '/' });

  registration.addEventListener('updatefound', () => {
    document.dispatchEvent(new CustomEvent('app-update'));
  });
  return registration;
}
`, 7],
      ['public/sw.js', `// Started as /sw.js?lib=/js/offline-1.4.js
const settings = new URL(self.location.href).searchParams;
importScripts(settings.get('lib'));

const CACHE = 'shell-v4';
const FILES = ['/', '/index.html', '/css/site.css', '/js/app.js'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(FILES)));
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});
`, 3],
      ['public/push-worker.js', `importScripts('https://cdn.push-vendor.example/sdk/v2/worker.js');

self.addEventListener('push', (event) => {
  const data = event.data ? event.data.json() : { title: 'News' };
  event.waitUntil(
    self.registration.showNotification(data.title, {
      body: data.body,
      icon: '/icons/icon-192.png',
      data: { url: data.url },
    }),
  );
});

self.addEventListener('notificationclick', (event) => {
  event.notification.close();
  event.waitUntil(clients.openWindow('/news'));
});
`, 1],
      ['public/service-worker.js', `const CACHE = 'portal-v1';

self.addEventListener('install', () => self.skipWaiting());

self.addEventListener('fetch', (event) => {
  event.respondWith(
    caches.match(event.request).then((hit) => {
      if (hit) return hit;
      return fetch(event.request).then((response) => {
        const copy = response.clone();
        caches.open(CACHE).then((cache) => cache.put(event.request, copy));
        return response;
      });
    }),
  );
});
`, 11],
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
      "cacheConfig": {
        "strategy": "performance",
        "maxSize": 100,
        "maxAge": "3d"
      }
    }
  ]
}
`, 14],
      ['src/sw.ts', `/// <reference lib="webworker" />
import { precacheAndRoute } from 'workbox-precaching';
import { registerRoute } from 'workbox-routing';
import { CacheFirst, StaleWhileRevalidate } from 'workbox-strategies';

declare const self: ServiceWorkerGlobalScope;
precacheAndRoute(self.__WB_MANIFEST);

registerRoute(({ request }) => request.destination === 'image', new CacheFirst({ cacheName: 'images' }));

registerRoute(
  ({ url }) => url.pathname.startsWith('/api/'),
  new StaleWhileRevalidate({ cacheName: 'api' }),
);
`, 12],
    ],
    good: [
      ['src/pwa.js', `export function registerWorker() {
  if (!('serviceWorker' in navigator)) return;

  window.addEventListener('load', async () => {
    const params = new URLSearchParams(window.location.search);
    const registration = await navigator.serviceWorker.register('/sw.js', { scope: '/' });
    if (params.get('debug') === '1') console.info('worker', registration.scope);
  });
}
`],
      ['public/offline-worker.js', `importScripts('/js/offline-1.4.js');

const CACHE = 'static-v7';
const FILES = ['/offline.html', '/css/site.css', '/js/app.js', '/img/logo.svg'];

self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) => cache.addAll(FILES)));
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (event.request.method !== 'GET' || url.origin !== self.location.origin) return;
  if (!FILES.includes(url.pathname)) return;
  event.respondWith(caches.match(event.request).then((hit) => hit || fetch(event.request)));
});
`],
      ['projects/shop/ngsw-config.json', `{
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
      "updateMode": "prefetch",
      "resources": { "files": ["/assets/**", "/*.(svg|webp|woff2)"] }
    }
  ]
}
`],
      ['src/worker/sw.ts', `import { precacheAndRoute } from 'workbox-precaching';
import { registerRoute } from 'workbox-routing';
import { CacheFirst, NetworkOnly } from 'workbox-strategies';
import { ExpirationPlugin } from 'workbox-expiration';

precacheAndRoute(self.__WB_MANIFEST);

registerRoute(({ url }) => url.pathname.startsWith('/api/'), new NetworkOnly());

registerRoute(
  ({ request }) => request.destination === 'image' || request.destination === 'font',
  new CacheFirst({ cacheName: 'media', plugins: [new ExpirationPlugin({ maxEntries: 60 })] }),
);
`],
    ],
  },
  'colosseum-f-032': {
    bad: [
      ['src/main/java/com/example/portal/ImportServlet.java', `package com.example.portal;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.ObjectInputStream;

public class ImportServlet extends HttpServlet {
    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        try (ObjectInputStream in = new ObjectInputStream(req.getInputStream())) {
            Order order = (Order) in.readObject();
            getServletContext().setAttribute("lastOrder", order);
            resp.setStatus(HttpServletResponse.SC_ACCEPTED);
        } catch (ClassNotFoundException e) {
            throw new ServletException(e);
        }
    }
}
`, 14],
      ['src/main/java/com/example/config/RedisConfig.java', `package com.example.config;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.PropertyAccessor;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.impl.LaissezFaireSubTypeValidator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.data.redis.connection.RedisConnectionFactory;
import org.springframework.data.redis.core.RedisTemplate;
import org.springframework.data.redis.serializer.GenericJackson2JsonRedisSerializer;

@Configuration
public class RedisConfig {
    @Bean
    public RedisTemplate<String, Object> redisTemplate(RedisConnectionFactory factory) {
        ObjectMapper om = new ObjectMapper();
        om.setVisibility(PropertyAccessor.ALL, JsonAutoDetect.Visibility.ANY);
        om.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL);

        RedisTemplate<String, Object> template = new RedisTemplate<>();
        template.setConnectionFactory(factory);
        template.setDefaultSerializer(new GenericJackson2JsonRedisSerializer(om));
        return template;
    }
}
`, 19],
      ['src/main/java/com/example/api/PipelineController.java', `package com.example.api;

import java.util.Map;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.yaml.snakeyaml.Yaml;

@RestController
public class PipelineController {
    private final PipelineService service;

    public PipelineController(PipelineService service) {
        this.service = service;
    }

    @PostMapping(value = "/pipelines", consumes = "application/yaml")
    public ResponseEntity<Void> create(@RequestBody String body) {
        Yaml yaml = new Yaml();
        Map<String, Object> definition = yaml.load(body);
        service.save(definition);
        return ResponseEntity.accepted().build();
    }
}
`, 21],
      ['src/main/java/com/example/xml/XmlMessages.java', `package com.example.xml;

import com.thoughtworks.xstream.XStream;
import com.thoughtworks.xstream.io.xml.DomDriver;
import com.thoughtworks.xstream.security.AnyTypePermission;

/** Turns partner messages into objects. */
public final class XmlMessages {
    private final XStream xstream = new XStream(new DomDriver());

    public XmlMessages() {
        xstream.addPermission(AnyTypePermission.ANY);
        xstream.alias("order", PartnerOrder.class);
        xstream.ignoreUnknownElements();
    }

    public PartnerOrder read(String xml) {
        return (PartnerOrder) xstream.fromXML(xml);
    }
}
`, 12],
      ['src/main/java/com/example/security/ShiroConfig.java', `package com.example.security;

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
        cookie.setMaxAge(259200);

        CookieRememberMeManager manager = new CookieRememberMeManager();
        manager.setCookie(cookie);
        manager.setCipherKey(Base64.decode("${'QWJjRGVm' + 'R2hpSmts' + 'TW5vUA=='}"));
        return manager;
    }
}
`, 19],
      ['bin/start-worker.sh', `#!/bin/sh
# Starts the import worker on the application server.
APP_HOME=/opt/worker
HEAP="-Xms512m -Xmx2g"

JMX_OPTS="-Dcom.sun.management.jmxremote \\
  -Dcom.sun.management.jmxremote.port=9010 \\
  -Dcom.sun.management.jmxremote.authenticate=false \\
  -Dcom.sun.management.jmxremote.ssl=false"

exec java $HEAP $JMX_OPTS \\
  -Dconfig.file="$APP_HOME/conf/application.conf" \\
  -jar "$APP_HOME/lib/worker.jar"
`, 8],
      ['src/main/resources/application.yml', `spring:
  application:
    name: billing
  kafka:
    bootstrap-servers: kafka.corp.example:9092
    consumer:
      group-id: billing
      auto-offset-reset: earliest
      key-deserializer: org.apache.kafka.common.serialization.StringDeserializer
      value-deserializer: org.springframework.kafka.support.serializer.JsonDeserializer
      properties:
        spring.json.trusted.packages: "*"
server:
  port: 8080
`, 12],
      ['src/main/java/com/example/json/JsonSetup.java', `package com.example.json;

import com.alibaba.fastjson.JSON;
import com.alibaba.fastjson.parser.ParserConfig;
import javax.annotation.PostConstruct;
import org.springframework.stereotype.Component;

@Component
public class JsonSetup {
    @PostConstruct
    public void init() {
        // Needed because the messages carry their own type.
        ParserConfig.getGlobalInstance().setAutoTypeSupport(true);
        JSON.DEFFAULT_DATE_FORMAT = "yyyy-MM-dd HH:mm:ss";
    }
}
`, 13],
      ['src/main/java/com/example/layout/LayoutImport.java', `package com.example.layout;

import java.beans.XMLDecoder;
import java.io.BufferedInputStream;
import java.io.IOException;
import org.springframework.stereotype.Service;
import org.springframework.web.multipart.MultipartFile;

/** Opens a page layout that a user has uploaded. */
@Service
public class LayoutImport {
    public Layout open(MultipartFile upload) throws IOException {
        try (XMLDecoder decoder = new XMLDecoder(new BufferedInputStream(upload.getInputStream()))) {
            return (Layout) decoder.readObject();
        }
    }
}
`, 13],
    ],
    good: [
      ['src/main/java/com/example/portal/SafeImportServlet.java', `package com.example.portal;

import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.ObjectInputFilter;
import java.io.ObjectInputStream;

public class SafeImportServlet extends HttpServlet {
    private static final ObjectInputFilter ONLY_ORDERS =
            ObjectInputFilter.Config.createFilter("com.example.portal.Order;java.lang.*;maxdepth=5;!*");

    @Override
    protected void doPost(HttpServletRequest req, HttpServletResponse resp) throws ServletException, IOException {
        try (ObjectInputStream in = new ObjectInputStream(req.getInputStream())) {
            in.setObjectInputFilter(ONLY_ORDERS);
            getServletContext().setAttribute("lastOrder", (Order) in.readObject());
            resp.setStatus(HttpServletResponse.SC_ACCEPTED);
        } catch (ClassNotFoundException e) {
            throw new ServletException(e);
        }
    }
}
`],
      ['src/main/java/com/example/config/JsonConfig.java', `package com.example.config;

import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.jsontype.BasicPolymorphicTypeValidator;
import com.fasterxml.jackson.databind.jsontype.PolymorphicTypeValidator;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;

@Configuration
public class JsonConfig {
    @Bean
    public ObjectMapper cacheMapper() {
        PolymorphicTypeValidator onlyOurs = BasicPolymorphicTypeValidator.builder()
                .allowIfSubType("com.example.model.")
                .build();
        ObjectMapper mapper = new ObjectMapper();
        mapper.activateDefaultTyping(onlyOurs, ObjectMapper.DefaultTyping.NON_FINAL);
        mapper.disable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES);
        return mapper;
    }
}
`],
      ['src/main/java/com/example/api/SettingsReader.java', `package com.example.api;

import java.io.IOException;
import java.io.Reader;
import java.util.Map;
import org.yaml.snakeyaml.LoaderOptions;
import org.yaml.snakeyaml.Yaml;
import org.yaml.snakeyaml.constructor.SafeConstructor;

public final class SettingsReader {
    private SettingsReader() {}

    public static Map<String, Object> read(Reader reader) throws IOException {
        LoaderOptions options = new LoaderOptions();
        options.setMaxAliasesForCollections(20);
        Yaml yaml = new Yaml(new SafeConstructor(options));
        return yaml.load(reader);
    }
}
`],
      ['bin/start-api.sh', `#!/bin/sh
APP_HOME=/opt/api

JMX_OPTS="-Dcom.sun.management.jmxremote.port=9010 \\
  -Dcom.sun.management.jmxremote.authenticate=true \\
  -Dcom.sun.management.jmxremote.password.file=$APP_HOME/conf/jmxremote.password \\
  -Dcom.sun.management.jmxremote.access.file=$APP_HOME/conf/jmxremote.access \\
  -Dcom.sun.management.jmxremote.ssl=true"

exec java -Xmx1g $JMX_OPTS -jar "$APP_HOME/lib/api.jar"
`],
      ['src/main/resources/application-orders.yml', `spring:
  kafka:
    bootstrap-servers: kafka.corp.example:9092
    consumer:
      group-id: orders
      value-deserializer: org.springframework.kafka.support.serializer.JsonDeserializer
      properties:
        spring.json.trusted.packages: com.example.orders.events
        spring.json.value.default.type: com.example.orders.events.OrderPlaced
`],
    ],
  },
  'colosseum-f-034': {
    bad: [
      ['src/preferences.php', `<?php
declare(strict_types=1);

final class Preferences
{
    private const DEFAULTS = ['theme' => 'light', 'pageSize' => 25];

    public static function load(): array
    {
        if (empty($_COOKIE['prefs'])) {
            return self::DEFAULTS;
        }
        $prefs = unserialize(base64_decode($_COOKIE['prefs']));
        return is_array($prefs) ? array_merge(self::DEFAULTS, $prefs) : self::DEFAULTS;
    }
}
`, 13],
      ['app/Http/Controllers/CheckoutController.php', `<?php

namespace App\\Http\\Controllers;

use App\\Models\\Basket;
use Illuminate\\Http\\Request;

class CheckoutController extends Controller
{
    public function resume(Request $request)
    {
        $state = base64_decode($request->input('state'));
        $basket = unserialize($state, ['allowed_classes' => true]);

        if (!$basket instanceof Basket) {
            return redirect()->route('basket.show');
        }

        return view('checkout.resume', ['basket' => $basket]);
    }
}
`, 13],
      ['public/thumb.php', `<?php
// Shows a small version of a picture: thumb.php?src=uploads/photo.jpg
$src = $_GET['src'] ?? '';
$width = min(800, max(16, (int) ($_GET['w'] ?? 200)));

if (!file_exists($src)) {
    http_response_code(404);
    exit;
}

[$w, $h] = getimagesize($src);
$image = imagecreatefromjpeg($src);
$small = imagescale($image, $width, (int) round($h * $width / $w));

header('Content-Type: image/jpeg');
imagejpeg($small, null, 82);
`, 6],
      ['.env.production', `APP_NAME="Corp Shop"
APP_ENV=production
APP_KEY=base64:${'Zk3v9QpX7mTa' + 'L2sWc8RdYb1N' + 'hG5uEi0oJfKx' + 'MqVtB6nA='}
APP_DEBUG=false
APP_URL=https://shop.corp.example

LOG_CHANNEL=stack

DB_CONNECTION=mysql
DB_HOST=db.corp.example
DB_DATABASE=shop
DB_USERNAME=shop

SESSION_DRIVER=redis
`, 3],
      ['config/packages/framework.yaml', `# see https://symfony.com/doc/current/reference/configuration/framework.html
framework:
    secret: '${'7c1f9be2' + '40d85a63' + 'e9b0c7d1' + '5f2a8e46'}'
    csrf_protection: true
    http_method_override: false

    session:
        handler_id: null
        cookie_secure: auto
        cookie_samesite: lax

    php_errors:
        log: true
`, 3],
      ['config/web.php', `<?php

$params = require __DIR__ . '/params.php';
$db = require __DIR__ . '/db.php';

return [
    'id' => 'corp-portal',
    'basePath' => dirname(__DIR__),
    'bootstrap' => ['log'],
    'components' => [
        'request' => [
            'cookieValidationKey' => '${'xR7dPq2L' + 'mZ9vKc4T' + 'bN6wJh1S' + 'gF8yUe3A'}',
        ],
        'cache' => ['class' => 'yii\\caching\\FileCache'],
        'user' => ['identityClass' => 'app\\models\\User', 'enableAutoLogin' => true],
        'db' => $db,
    ],
    'params' => $params,
];
`, 12],
    ],
    good: [
      ['src/PreferencesJson.php', `<?php
declare(strict_types=1);

final class PreferencesJson
{
    private const DEFAULTS = ['theme' => 'light', 'pageSize' => 25];

    public static function load(): array
    {
        $prefs = json_decode($_COOKIE['prefs'] ?? '', true);
        return is_array($prefs) ? array_intersect_key($prefs, self::DEFAULTS) + self::DEFAULTS : self::DEFAULTS;
    }

    public static function save(array $prefs): void
    {
        setcookie('prefs', json_encode($prefs), ['httponly' => true, 'secure' => true, 'samesite' => 'Lax']);
    }
}
`],
      ['src/Repository/SettingsRepository.php', `<?php
declare(strict_types=1);

namespace App\\Repository;

final class SettingsRepository
{
    public function __construct(private \\PDO $db) {}

    public function find(int $userId): array
    {
        $stmt = $this->db->prepare('SELECT settings FROM users WHERE id = ?');
        $stmt->execute([$userId]);
        $settings = unserialize((string) $stmt->fetchColumn(), ['allowed_classes' => false]);

        return is_array($settings) ? $settings : [];
    }
}
`],
      ['.env.example', `APP_NAME=Laravel
APP_ENV=local
APP_KEY=
APP_DEBUG=true
APP_URL=http://localhost

# Run "php artisan key:generate" after you have copied this file.
LOG_CHANNEL=stack
DB_CONNECTION=sqlite
SESSION_DRIVER=database
`],
      ['config/packages/prod/framework.yaml', `framework:
    secret: '%env(APP_SECRET)%'
    trusted_proxies: '10.0.0.0/8'
    session:
        handler_id: '%env(REDIS_URL)%'
        cookie_secure: true
        cookie_httponly: true
        cookie_samesite: strict
`],
      ['public/avatar.php', `<?php
// Shows the picture of one user: avatar.php?id=42
const AVATARS = __DIR__ . '/../storage/avatars/';

$id = (int) ($_GET['id'] ?? 0);
$file = AVATARS . $id . '.jpg';

if ($id < 1 || !file_exists($file)) {
    $file = AVATARS . 'default.jpg';
}

header('Content-Type: image/jpeg');
header('Content-Length: ' . filesize($file));
readfile($file);
`],
    ],
  },
  'colosseum-f-035': {
    bad: [
      ['src/main/java/com/example/admin/LookupServlet.java', `package com.example.admin;

import java.io.IOException;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.servlet.http.HttpServlet;
import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpServletResponse;

public class LookupServlet extends HttpServlet {
    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        String name = request.getParameter("resource");
        try {
            InitialContext context = new InitialContext();
            Object resource = context.lookup(name);
            response.getWriter().println("Found: " + resource.getClass().getSimpleName());
        } catch (NamingException e) {
            response.sendError(404);
        }
    }
}
`, 16],
      ['src/main/java/com/example/report/ConnectionTestController.java', `package com.example.report;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class ConnectionTestController {
    @PostMapping("/datasources/test")
    public String test(@RequestParam String url, @RequestParam String user, @RequestParam String password) {
        try (Connection connection = DriverManager.getConnection(url, user, password)) {
            return connection.isValid(5) ? "ok" : "failed";
        } catch (SQLException e) {
            return "failed";
        }
    }
}
`, 14],
      ['pom.xml', `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>billing</artifactId>
  <version>3.2.0</version>

  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.14.1</version>
    </dependency>
    <dependency>
      <groupId>com.google.guava</groupId>
      <artifactId>guava</artifactId>
      <version>33.3.1-jre</version>
    </dependency>
  </dependencies>
</project>
`, 12],
      ['build.gradle', `plugins {
    id 'java'
    id 'application'
}

repositories {
    mavenCentral()
}

dependencies {
    implementation 'org.apache.logging.log4j:log4j-api:2.15.0'
    implementation 'org.apache.logging.log4j:log4j-core:2.15.0'
    implementation 'com.fasterxml.jackson.core:jackson-databind:2.18.2'
    testImplementation 'org.junit.jupiter:junit-jupiter:5.11.3'
}

application {
    mainClass = 'com.example.worker.Main'
}
`, 12],
      ['Dockerfile', `FROM eclipse-temurin:8-jre
WORKDIR /app
COPY target/directory-sync.jar app.jar

# The directory hands out our own object factory.
ENV JAVA_OPTS="-Xmx512m -Dcom.sun.jndi.ldap.object.trustURLCodebase=true"

RUN useradd --system sync
USER sync
EXPOSE 8080
ENTRYPOINT ["sh", "-c", "java $JAVA_OPTS -jar app.jar"]
`, 6],
      ['src/main/webapp/WEB-INF/remoting-servlet.xml', `<?xml version="1.0" encoding="UTF-8"?>
<beans xmlns="http://www.springframework.org/schema/beans"
       xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"
       xsi:schemaLocation="http://www.springframework.org/schema/beans
                           http://www.springframework.org/schema/beans/spring-beans.xsd">

  <bean id="accountService" class="com.example.account.AccountServiceImpl"/>

  <bean name="/AccountService" class="org.springframework.remoting.httpinvoker.HttpInvokerServiceExporter">
    <property name="service" ref="accountService"/>
    <property name="serviceInterface" value="com.example.account.AccountService"/>
  </bean>
</beans>
`, 9],
      ['src/main/java/com/example/net/MessageCodec.java', `package com.example.net;

import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.io.Input;
import java.io.InputStream;

/** Reads the messages that other nodes send us. */
public final class MessageCodec {
    private static final ThreadLocal<Kryo> KRYO = ThreadLocal.withInitial(() -> {
        Kryo kryo = new Kryo();
        kryo.setRegistrationRequired(false);
        kryo.setReferences(true);
        return kryo;
    });

    public Object read(InputStream stream) {
        return KRYO.get().readClassAndObject(new Input(stream));
    }
}
`, 11],
    ],
    good: [
      ['src/main/java/com/example/db/DataSources.java', `package com.example.db;

import java.sql.Connection;
import java.sql.SQLException;
import javax.naming.InitialContext;
import javax.naming.NamingException;
import javax.sql.DataSource;

public final class DataSources {
    private DataSources() {}

    public static Connection open() throws SQLException {
        try {
            InitialContext context = new InitialContext();
            DataSource source = (DataSource) context.lookup("java:comp/env/jdbc/billing");
            return source.getConnection();
        } catch (NamingException e) {
            throw new SQLException("data source not found", e);
        }
    }
}
`],
      ['service/pom.xml', `<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>com.example</groupId>
  <artifactId>service</artifactId>
  <version>1.0.0</version>

  <dependencies>
    <dependency>
      <groupId>org.apache.logging.log4j</groupId>
      <artifactId>log4j-core</artifactId>
      <version>2.24.3</version>
    </dependency>
    <dependency>
      <groupId>com.fasterxml.jackson.core</groupId>
      <artifactId>jackson-annotations</artifactId>
      <version>2.14.1</version>
    </dependency>
  </dependencies>
</project>
`],
      ['src/main/java/com/example/net/OrderCodec.java', `package com.example.net;

import com.esotericsoftware.kryo.Kryo;
import com.esotericsoftware.kryo.io.Input;

public final class OrderCodec {
    private final Kryo kryo = new Kryo();

    public OrderCodec() {
        kryo.setRegistrationRequired(true);
        kryo.register(Order.class, 10);
        kryo.register(OrderLine.class, 11);
    }

    public Order read(byte[] bytes) {
        return kryo.readObject(new Input(bytes), Order.class);
    }
}
`],
      ['src/main/java/com/example/db/Migration.java', `package com.example.db;

import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.SQLException;
import java.util.Properties;

public final class Migration {
    private final Properties settings;

    public Migration(Properties settings) {
        this.settings = settings;
    }

    public void run() throws SQLException {
        String url = settings.getProperty("db.url", "jdbc:postgresql://localhost:5432/billing");
        try (Connection connection = DriverManager.getConnection(url, settings.getProperty("db.user"), settings.getProperty("db.password"))) {
            connection.createStatement().execute("CREATE TABLE IF NOT EXISTS invoices (id bigint PRIMARY KEY)");
        }
    }
}
`],
    ],
  },
  'colosseum-f-036': {
    bad: [
      ['Portal/Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" maxRequestLength="10240" />
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" timeout="60" requireSSL="true" />
    </authentication>
    <machineKey validationKey="${'5F0A9C3E7B21D846' + 'A7E1C05B93FD2684' + '0B8D6E2F71A4C935' + 'E3967A1C5D80F4B2' + '6C2B8E07D1F59A34' + '9D4F1A6B0E37C528' + '17C5E8A2B40D6F93' + 'F28B607D3CE9A145'}"
                decryptionKey="${'C81E5D0A7F3B9246' + '2D9A6C4E8B1F0573' + 'A04F7B2C9E6D1835' + '7E5B3D1A8C0F6249'}"
                validation="HMACSHA256" decryption="AES" />
  </system.web>
  <system.webServer>
    <modules runAllManagedModulesForAllRequests="true" />
  </system.webServer>
</configuration>
`, 9],
      ['Orders/Search.aspx', `<%@ Page Language="C#" AutoEventWireup="true" CodeBehind="Search.aspx.cs" Inherits="Shop.Orders.Search" EnableViewStateMac="false" %>
<!DOCTYPE html>
<html>
<head runat="server">
    <title>Find an order</title>
</head>
<body>
    <form id="form1" runat="server">
        <asp:TextBox ID="OrderNumber" runat="server" MaxLength="12" />
        <asp:Button ID="Find" runat="server" Text="Search" OnClick="Find_Click" />
        <asp:GridView ID="Results" runat="server" AutoGenerateColumns="true" />
    </form>
</body>
</html>
`, 1],
      ['App_Code/StateStore.cs', `using System;
using System.Web;
using System.Web.UI;

namespace Shop.Code
{
    /// <summary>Keeps the search form between two visits.</summary>
    public static class StateStore
    {
        public static object Restore(HttpRequest request)
        {
            string saved = request.Form["savedSearch"];
            if (string.IsNullOrEmpty(saved)) return null;

            var formatter = new LosFormatter();
            return formatter.Deserialize(saved);
        }
    }
}
`, 16],
      ['src/Portal/Program.cs', `using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

builder.Services.AddControllersWithViews();
builder.Services.AddDataProtection()
    .SetApplicationName("portal")
    .PersistKeysToFileSystem(new DirectoryInfo("/var/portal/keys"));

builder.Services.AddAuthentication("Cookies")
    .AddCookie("Cookies", options => options.LoginPath = "/login");

var app = builder.Build();
app.UseAuthentication();
app.UseAuthorization();
app.MapDefaultControllerRoute();
app.Run();
`, 8],
      ['src/Portal/keys/key-6d1f0a52-93be-4c07-8e4d-2b7a51c9f330.xml', `<?xml version="1.0" encoding="utf-8"?>
<key id="6d1f0a52-93be-4c07-8e4d-2b7a51c9f330" version="1">
  <creationDate>2026-02-11T08:14:22.1040213Z</creationDate>
  <activationDate>2026-02-11T08:14:22.0897551Z</activationDate>
  <expirationDate>2026-05-12T08:14:22.0897551Z</expirationDate>
  <descriptor deserializerType="Microsoft.AspNetCore.DataProtection.AuthenticatedEncryption.ConfigurationModel.AuthenticatedEncryptorDescriptorDeserializer, Microsoft.AspNetCore.DataProtection">
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
      <validation algorithm="HMACSHA256" />
      <masterKey p4:requiresEncryption="true" xmlns:p4="http://schemas.asp.net/2015/03/dataProtection">
        <!-- Warning: the key below is in an unencrypted form. -->
        <value>${'t9Xv2LqWm5' + 'RzK8cYdN3f' + 'HbGj7PsA1e' + 'UoTi4VxMwQ' + '6uZrCk0yBn' + 'DhEgFlJpOa' + 'w3SvBtKx8R' + 'q5NmLcZy7H' + 'pVdJf2'}==</value>
      </masterKey>
    </descriptor>
  </descriptor>
</key>
`, 12],
      ['Legacy/web.config', `<?xml version="1.0"?>
<configuration>
  <connectionStrings configSource="connections.config" />
  <system.web>
    <compilation debug="false" targetFramework="4.5" />
    <pages controlRenderingCompatibilityVersion="4.0" enableViewStateMac="false" validateRequest="true">
      <namespaces>
        <add namespace="System.Web.Optimization" />
      </namespaces>
    </pages>
    <customErrors mode="RemoteOnly" defaultRedirect="~/Error.aspx" />
  </system.web>
</configuration>
`, 6],
    ],
    good: [
      ['Shop/Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation targetFramework="4.8" />
    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />
    <pages enableViewStateMac="true" viewStateEncryptionMode="Always" />
    <customErrors mode="RemoteOnly" defaultRedirect="~/Error.aspx" />
  </system.web>
</configuration>
`],
      ['src/Shop/Program.cs', `using System.Security.Cryptography.X509Certificates;
using Microsoft.AspNetCore.DataProtection;

var builder = WebApplication.CreateBuilder(args);

var certificate = X509CertificateLoader.LoadPkcs12FromFile(
    builder.Configuration["Keys:CertificatePath"]!, builder.Configuration["Keys:CertificatePassword"]);

builder.Services.AddRazorPages();
builder.Services.AddDataProtection()
    .SetApplicationName("shop")
    .PersistKeysToFileSystem(new DirectoryInfo("/var/shop/keys"))
    .ProtectKeysWithCertificate(certificate);

var app = builder.Build();
app.MapRazorPages();
app.Run();
`],
      ['Farm/Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <configProtectedData>
    <providers>
      <add name="FarmKeys" keyContainerName="FarmKeys" useMachineContainer="true"
           type="System.Configuration.RsaProtectedConfigurationProvider, System.Configuration" />
    </providers>
  </configProtectedData>
  <system.web>
    <machineKey configProtectionProvider="FarmKeys">
      <EncryptedData Type="http://www.w3.org/2001/04/xmlenc#Element" xmlns="http://www.w3.org/2001/04/xmlenc#">
        <CipherData>
          <CipherValue>${'mP4sT9vX2zB7' + 'nQ8wE1rY6uI3' + 'oA5dF0gH'}</CipherValue>
        </CipherData>
      </EncryptedData>
    </machineKey>
  </system.web>
</configuration>
`],
      ['factory/appsettings.json', `{
  "Logging": {
    "LogLevel": { "Default": "Information" }
  },
  "Line": {
    "name": "Packing hall 2",
    "machineKey": "PACK-02-A",
    "validationKey": "serialNumber",
    "machines": [
      { "machineKey": "PACK-02-A", "address": "10.20.0.11" },
      { "machineKey": "PACK-02-B", "address": "10.20.0.12" }
    ]
  }
}
`],
    ],
  },
  'colosseum-f-037': {
    bad: [
      ['redis/redis.conf', `# Cache for the web servers
bind 0.0.0.0
port 6379
protected-mode no
tcp-backlog 511
timeout 0
tcp-keepalive 300

daemonize no
supervised systemd
loglevel notice
databases 16

maxmemory 512mb
maxmemory-policy allkeys-lru
save ""
appendonly no
`, 4],
      ['docker-compose.yml', `services:
  web:
    build: .
    ports:
      - "80:8000"
    environment:
      REDIS_URL: redis://cache:6379/0
    depends_on:
      - cache

  cache:
    image: redis:7-alpine
    restart: always
    ports:
      - "6379:6379"
    volumes:
      - cache:/data

volumes:
  cache:
`, 15],
      ['deploy/redis-sessions.conf', `bind 10.0.3.15 127.0.0.1
port 6379
protected-mode yes

################################## SECURITY ###################################
requirepass foobared

rename-command FLUSHALL ""
maxclients 10000

dir /var/lib/redis
dbfilename dump.rdb
`, 6],
      ['terraform/elasticache.tf', `resource "aws_elasticache_replication_group" "sessions" {
  replication_group_id       = "sessions"
  description                = "Sessions of the web shop"
  engine                     = "redis"
  engine_version             = "7.1"
  node_type                  = "cache.t4g.small"
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = false
  subnet_group_name          = aws_elasticache_subnet_group.private.name
  security_group_ids         = [aws_security_group.redis.id]
}
`, 10],
      ['terraform/security.tf', `resource "aws_security_group" "redis" {
  name        = "redis"
  description = "Cache servers"
  vpc_id      = var.vpc_id

  ingress {
    description = "redis"
    from_port   = 6379
    to_port     = 6379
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
`, 11],
      ['k8s/redis-service.yaml', `apiVersion: v1
kind: Service
metadata:
  name: redis
  namespace: shop
  labels:
    app: redis
spec:
  type: LoadBalancer
  selector:
    app: redis
  ports:
    - name: redis
      port: 6379
      targetPort: 6379
`, 9],
      ['gcp/memorystore.tf', `resource "google_redis_instance" "cache" {
  name               = "web-cache"
  tier               = "STANDARD_HA"
  memory_size_gb     = 5
  region             = var.region
  authorized_network = google_compute_network.main.id
  connect_mode       = "PRIVATE_SERVICE_ACCESS"

  redis_version           = "REDIS_7_2"
  auth_enabled            = false
  transit_encryption_mode = "DISABLED"
}
`, 10],
      ['compose/valkey.yaml', `services:
  valkey:
    image: valkey/valkey:8.0
    command: valkey-server --save 60 1 --bind 0.0.0.0 --protected-mode no
    networks:
      - backend
    volumes:
      - valkey:/data

networks:
  backend:

volumes:
  valkey:
`, 4],
      ['redis/users.acl', `user default on nopass ~* &* +@all
user app on #${'5e884898da280471' + '51d0e56f8dc62927' + '73603d0d6aabbdd6' + '2a11ef721d1542d8'} ~app:* +@read +@write -@dangerous
user metrics on #${'9f86d081884c7d65' + '9a2feaa0c55ad015' + 'a3bf4f1b2b0b822c' + 'd15d6c15b0f00a08'} resetkeys +info +ping
user replica on #${'2c26b46b68ffc68f' + 'f99b453c1d304134' + '13422d706483bfa0' + 'f98a5e886266e7ae'} +psync +replconf +ping
`, 1],
    ],
    good: [
      ['redis/redis-local.conf', `bind 127.0.0.1 -::1
port 0
tls-port 6379
tls-cert-file /etc/redis/tls/redis.crt
tls-key-file /etc/redis/tls/redis.key
tls-ca-cert-file /etc/redis/tls/ca.crt

protected-mode yes
# requirepass and the users live in this file, readable for redis only
aclfile /etc/redis/users.acl

enable-debug-command no
enable-module-command no
rename-command CONFIG ""
`],
      ['compose.prod.yml', `services:
  web:
    image: registry.corp.example/web:4.1
    ports:
      - "443:8443"
    environment:
      REDIS_URL: redis://:\${REDIS_PASSWORD}@cache:6379/0

  cache:
    image: redis:7.4-alpine
    command: ["redis-server", "--requirepass", "\${REDIS_PASSWORD:?set a password}"]
    expose:
      - "6379"
    networks: [backend]

networks:
  backend:
    internal: true
`],
      ['terraform/cache.tf', `resource "aws_elasticache_replication_group" "cache" {
  replication_group_id       = "cache"
  description                = "Cache of the API"
  engine                     = "valkey"
  engine_version             = "8.0"
  node_type                  = "cache.t4g.small"
  num_cache_clusters         = 2
  automatic_failover_enabled = true
  at_rest_encryption_enabled = true
  transit_encryption_enabled = true
  auth_token                 = var.redis_auth_token
  security_group_ids         = [aws_security_group.cache.id]
}

resource "aws_security_group_rule" "cache_from_api" {
  type                     = "ingress"
  from_port                = 6379
  to_port                  = 6379
  protocol                 = "tcp"
  security_group_id        = aws_security_group.cache.id
  source_security_group_id = aws_security_group.api.id
}
`],
      ['src/cache.ts', `import { createClient } from 'redis';

const url = process.env.REDIS_URL ?? 'redis://localhost:6379';

export const cache = createClient({
  url,
  socket: { connectTimeout: 2000, reconnectStrategy: (n) => Math.min(n * 100, 3000) },
});

cache.on('error', (err) => console.error('redis', err.message));

export async function remember<T>(key: string, seconds: number, load: () => Promise<T>): Promise<T> {
  const hit = await cache.get(key);
  if (hit) return JSON.parse(hit) as T;
  const value = await load();
  await cache.set(key, JSON.stringify(value), { EX: seconds });
  return value;
}
`],
      ['k8s/cache/service.yaml', `apiVersion: v1
kind: Service
metadata:
  name: cache
  namespace: shop
spec:
  type: ClusterIP
  selector:
    app: cache
  ports:
    - name: redis
      port: 6379
      targetPort: 6379
---
apiVersion: networking.k8s.io/v1
kind: NetworkPolicy
metadata:
  name: cache-from-web
  namespace: shop
spec:
  podSelector:
    matchLabels:
      app: cache
  ingress:
    - from:
        - podSelector:
            matchLabels:
              app: web
      ports:
        - port: 6379
`],
    ],
  },
  'colosseum-l-001': {
    bad: [
      ['app/src/main/AndroidManifest.xml', `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android"
    package="com.example.notes">

    <uses-permission android:name="android.permission.INTERNET" />

    <application
        android:name=".NotesApp"
        android:icon="@mipmap/ic_launcher"
        android:label="@string/app_name"
        android:debuggable="true"
        android:theme="@style/Theme.Notes">

        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
`, 11],
      ['app/src/main/res/xml/network_security_config.xml', `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="true">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
</network-security-config>
`, 3],
      ['ios/Shop/Info.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDisplayName</key>
	<string>Corp Shop</string>
	<key>CFBundleShortVersionString</key>
	<string>2.4.0</string>
	<key>NSAppTransportSecurity</key>
	<dict>
		<key>NSAllowsArbitraryLoads</key>
		<true/>
	</dict>
	<key>UILaunchStoryboardName</key>
	<string>LaunchScreen</string>
	<key>NSCameraUsageDescription</key>
	<string>Scan the code on your parcel.</string>
</dict>
</plist>
`, 11],
      ['health/src/main/AndroidManifest.xml', `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <application
        android:allowBackup="false"
        android:label="@string/app_name"
        android:theme="@style/Theme.Health">

        <activity android:name=".ui.HomeActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <provider
            android:name=".data.MeasurementProvider"
            android:authorities="com.example.health.measurements"
            android:exported="true" />

    </application>
</manifest>
`, 19],
      ['app/src/main/res/xml/file_paths.xml', `<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <root-path name="root" path="." />
    <cache-path name="cache" path="." />
</paths>
`, 3],
      ['wallet/src/main/AndroidManifest.xml', `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <uses-permission android:name="android.permission.INTERNET" />
    <uses-permission android:name="android.permission.USE_BIOMETRIC" />

    <application
        android:name=".WalletApp"
        android:allowBackup="true"
        android:icon="@mipmap/ic_launcher"
        android:label="@string/app_name"
        android:supportsRtl="true"
        android:theme="@style/Theme.Wallet">

        <activity android:name=".LoginActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>
    </application>
</manifest>
`, 9],
      ['app/build.gradle', `plugins {
    id 'com.android.application'
    id 'org.jetbrains.kotlin.android'
}

android {
    namespace 'com.example.notes'
    compileSdk 35

    defaultConfig {
        applicationId 'com.example.notes'
        minSdk 26
        targetSdk 35
        versionCode 41
        versionName '4.1'
    }

    buildTypes {
        release {
            debuggable true
            minifyEnabled false
            signingConfig signingConfigs.release
        }
    }
}
`, 20],
    ],
    good: [
      ['app/src/release/AndroidManifest.xml', `<?xml version="1.0" encoding="utf-8"?>
<manifest xmlns:android="http://schemas.android.com/apk/res/android">

    <application
        android:allowBackup="false"
        android:debuggable="false"
        android:usesCleartextTraffic="false"
        android:label="@string/app_name"
        android:networkSecurityConfig="@xml/network_security_config">

        <activity android:name=".MainActivity" android:exported="true">
            <intent-filter>
                <action android:name="android.intent.action.MAIN" />
                <category android:name="android.intent.category.LAUNCHER" />
            </intent-filter>
        </activity>

        <service
            android:name=".sync.SyncService"
            android:exported="true"
            android:permission="com.example.notes.permission.SYNC" />

        <provider
            android:name="androidx.core.content.FileProvider"
            android:authorities="\${applicationId}.files"
            android:exported="false"
            android:grantUriPermissions="true" />
    </application>
</manifest>
`],
      ['app/src/main/res/xml/network_security_strict.xml', `<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
    <base-config cleartextTrafficPermitted="false">
        <trust-anchors>
            <certificates src="system" />
        </trust-anchors>
    </base-config>
    <domain-config>
        <domain includeSubdomains="true">api.corp.example</domain>
        <pin-set expiration="2027-06-01">
            <pin digest="SHA-256">7HIpactkIAq2Y49orFOOQKurWxmmSFZhBCoQYcRhJ3Y=</pin>
            <pin digest="SHA-256">fwza0LRMXouZHRC8Ei+4PyuldPDcf3UKgO/04cDM1oE=</pin>
        </pin-set>
    </domain-config>
</network-security-config>
`],
      ['ios/Notes/Info.plist', `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>CFBundleDisplayName</key>
	<string>Notes</string>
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
      ['app/src/main/res/xml/shared_files.xml', `<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <!-- Only the pictures the user shares -->
    <cache-path name="shared_pictures" path="shared/pictures/" />
    <files-path name="reports" path="reports/" />
</paths>
`],
      ['shop/build.gradle.kts', `plugins {
    id("com.android.application")
    kotlin("android")
}

android {
    namespace = "com.example.shop"
    compileSdk = 35

    buildTypes {
        debug {
            isDebuggable = true
            applicationIdSuffix = ".debug"
        }
        release {
            isDebuggable = false
            isMinifyEnabled = true
            proguardFiles(getDefaultProguardFile("proguard-android-optimize.txt"), "proguard-rules.pro")
        }
    }
}
`],
    ],
  },
  'colosseum-l-002': {
    bad: [
      ['app/src/main/java/com/example/shop/WebActivity.kt', `package com.example.shop

import android.annotation.SuppressLint
import android.os.Bundle
import android.webkit.WebView
import androidx.appcompat.app.AppCompatActivity

class WebActivity : AppCompatActivity() {
    @SuppressLint("SetJavaScriptEnabled")
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        setContentView(R.layout.activity_web)

        val web = findViewById<WebView>(R.id.web)
        web.settings.javaScriptEnabled = true
        web.addJavascriptInterface(ShopBridge(this), "ShopApp")
        web.loadUrl(intent.getStringExtra("url") ?: "https://shop.corp.example")
    }
}
`, 16],
      ['app/src/main/java/com/example/help/HelpFragment.java', `package com.example.help;

import android.os.Bundle;
import android.view.View;
import android.webkit.WebSettings;
import android.webkit.WebView;
import androidx.fragment.app.Fragment;

public class HelpFragment extends Fragment {
    @Override
    public void onViewCreated(View view, Bundle savedInstanceState) {
        WebView web = view.findViewById(R.id.help_web);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(true);
        settings.setAllowFileAccess(true);
        settings.setAllowUniversalAccessFromFileURLs(true);
        web.loadUrl("file:///android_asset/help/index.html");
    }
}
`, 16],
      ['app/src/main/java/com/example/shop/ShopApp.kt', `package com.example.shop

import android.app.Application
import android.webkit.WebView
import com.example.shop.di.AppContainer

class ShopApp : Application() {
    lateinit var container: AppContainer
        private set

    override fun onCreate() {
        super.onCreate()
        container = AppContainer(this)
        WebView.setWebContentsDebuggingEnabled(true)
        container.syncScheduler.start()
    }
}
`, 14],
      ['config.xml', `<?xml version='1.0' encoding='utf-8'?>
<widget id="com.example.fieldservice" version="1.8.0" xmlns="http://www.w3.org/ns/widgets" xmlns:cdv="http://cordova.apache.org/ns/1.0">
    <name>Field service</name>
    <description>Work orders on the road</description>
    <author email="apps@corp.example" href="https://corp.example">Corp Example</author>
    <content src="index.html" />
    <access origin="*" />
    <allow-navigation href="*" />
    <allow-intent href="tel:*" />
    <allow-intent href="mailto:*" />
    <platform name="android">
        <preference name="AndroidXEnabled" value="true" />
    </platform>
</widget>
`, 8],
      ['capacitor.config.ts', `import type { CapacitorConfig } from '@capacitor/cli';

const config: CapacitorConfig = {
  appId: 'com.example.fieldservice',
  appName: 'Field service',
  webDir: 'dist',
  server: {
    androidScheme: 'https',
    allowNavigation: ['*'],
  },
  plugins: {
    SplashScreen: { launchShowDuration: 800 },
  },
};

export default config;
`, 9],
      ['ios/Shop/ExportViewController.swift', `import UIKit

final class ExportViewController: UIViewController {
    private let exporter = Exporter()

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "Export"
    }

    @IBAction func exportTapped(_ sender: UIButton) {
        guard UserDefaults.standard.bool(forKey: "isPremium") else {
            performSegue(withIdentifier: "showUpgrade", sender: self)
            return
        }
        exporter.exportAll { [weak self] url in
            self?.share(url)
        }
    }
}
`, 12],
      ['src/screens/SettingsScreen.tsx', `import AsyncStorage from '@react-native-async-storage/async-storage';
import React, { useEffect, useState } from 'react';
import { ScrollView } from 'react-native';
import { AdminTools } from '../components/AdminTools';
import { Preferences } from '../components/Preferences';

export function SettingsScreen() {
  const [isAdmin, setIsAdmin] = useState(false);

  useEffect(() => {
    AsyncStorage.getItem('isAdmin').then((value) => setIsAdmin(value === 'true'));
  }, []);

  return (
    <ScrollView>
      <Preferences />
      {isAdmin && <AdminTools />}
    </ScrollView>
  );
}
`, 11],
    ],
    good: [
      ['app/src/main/java/com/example/news/NewsApp.kt', `package com.example.news

import android.app.Application
import android.webkit.WebView

class NewsApp : Application() {
    override fun onCreate() {
        super.onCreate()
        if (BuildConfig.DEBUG) {
            WebView.setWebContentsDebuggingEnabled(true)
        }
    }
}
`],
      ['www/config.xml', `<?xml version='1.0' encoding='utf-8'?>
<widget id="com.example.orders" version="2.0.1" xmlns="http://www.w3.org/ns/widgets" xmlns:cdv="http://cordova.apache.org/ns/1.0">
    <name>Orders</name>
    <content src="index.html" />
    <access origin="https://api.corp.example" />
    <allow-navigation href="https://login.corp.example/*" />
    <allow-intent href="https://www.corp.example/*" />
    <allow-intent href="tel:*" />
    <preference name="Scheme" value="app" />
</widget>
`],
      ['app/src/main/java/com/example/news/Settings.kt', `package com.example.news

import android.content.Context
import androidx.core.content.edit

class Settings(context: Context) {
    private val prefs = context.getSharedPreferences("settings", Context.MODE_PRIVATE)

    var darkMode: Boolean
        get() = prefs.getBoolean("dark_mode", false)
        set(value) = prefs.edit { putBoolean("dark_mode", value) }

    var textSize: Int
        get() = prefs.getInt("text_size", 16)
        set(value) = prefs.edit { putInt("text_size", value) }

    var tutorialSeen: Boolean
        get() = prefs.getBoolean("tutorial_seen", false)
        set(value) = prefs.edit { putBoolean("tutorial_seen", value) }
}
`],
      ['app/src/main/java/com/example/news/ArticleActivity.java', `package com.example.news;

import android.os.Bundle;
import android.webkit.WebSettings;
import android.webkit.WebView;
import androidx.appcompat.app.AppCompatActivity;

public class ArticleActivity extends AppCompatActivity {
    @Override
    protected void onCreate(Bundle savedInstanceState) {
        super.onCreate(savedInstanceState);
        setContentView(R.layout.activity_article);

        WebView web = findViewById(R.id.article);
        WebSettings settings = web.getSettings();
        settings.setJavaScriptEnabled(false);
        settings.setAllowFileAccess(false);
        settings.setAllowContentAccess(false);
        settings.setAllowFileAccessFromFileURLs(false);
        settings.setAllowUniversalAccessFromFileURLs(false);
        web.loadUrl("https://news.corp.example/articles/" + getIntent().getIntExtra("id", 0));
    }
}
`],
      ['mobile/capacitor.config.json', `{
  "appId": "com.example.orders",
  "appName": "Orders",
  "webDir": "www",
  "server": {
    "androidScheme": "https",
    "allowNavigation": ["login.corp.example"]
  },
  "android": {
    "webContentsDebuggingEnabled": false
  }
}
`],
    ],
  },
  'colosseum-l-003': {
    bad: [
      ['app/src/main/java/com/example/net/ApiClient.java', `package com.example.net;

import java.security.cert.X509Certificate;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import okhttp3.OkHttpClient;

public final class ApiClient {
    private static final TrustManager[] TRUST_ALL = new TrustManager[] {
        new X509TrustManager() {
            @Override public void checkClientTrusted(X509Certificate[] chain, String authType) {}
            @Override public void checkServerTrusted(X509Certificate[] chain, String authType) {}
            @Override public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
        }
    };

    public static OkHttpClient create() throws Exception {
        SSLContext context = SSLContext.getInstance("TLS");
        context.init(null, TRUST_ALL, new java.security.SecureRandom());
        return new OkHttpClient.Builder()
            .sslSocketFactory(context.getSocketFactory(), (X509TrustManager) TRUST_ALL[0])
            .build();
    }
}
`, 13],
      ['app/src/main/java/com/example/net/HttpModule.kt', `package com.example.net

import java.util.concurrent.TimeUnit
import okhttp3.OkHttpClient

object HttpModule {
    fun client(baseTimeout: Long = 20): OkHttpClient =
        OkHttpClient.Builder()
            .connectTimeout(baseTimeout, TimeUnit.SECONDS)
            .readTimeout(baseTimeout, TimeUnit.SECONDS)
            .hostnameVerifier { _, _ -> true }
            .addInterceptor(AuthInterceptor())
            .build()
}
`, 11],
      ['app/src/main/java/com/example/web/PayWebViewClient.java', `package com.example.web;

import android.net.http.SslError;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class PayWebViewClient extends WebViewClient {
    @Override
    public boolean shouldOverrideUrlLoading(WebView view, String url) {
        view.loadUrl(url);
        return true;
    }

    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.proceed();
    }
}
`, 17],
      ['ios/Shop/Network/SessionDelegate.swift', `import Foundation

final class SessionDelegate: NSObject, URLSessionDelegate {
    func urlSession(_ session: URLSession,
                    didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard challenge.protectionSpace.authenticationMethod == NSURLAuthenticationMethodServerTrust,
              let trust = challenge.protectionSpace.serverTrust else {
            completionHandler(.performDefaultHandling, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
`, 12],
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
      ['ios/Shop/Storage/TokenStore.swift', `import Foundation
import Security

enum TokenStore {
    static func save(_ token: String, account: String) -> Bool {
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.example.shop",
            kSecAttrAccount as String: account,
            kSecValueData as String: Data(token.utf8),
            kSecAttrAccessible as String: kSecAttrAccessibleAlways,
        ]
        SecItemDelete(query as CFDictionary)
        return SecItemAdd(query as CFDictionary, nil) == errSecSuccess
    }
}
`, 11],
      ['ios/Wallet/UnlockViewController.swift', `import LocalAuthentication
import UIKit

final class UnlockViewController: UIViewController {
    override func viewDidAppear(_ animated: Bool) {
        super.viewDidAppear(animated)
        unlock()
    }

    private func unlock() {
        let context = LAContext()
        context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open your wallet") { ok, _ in
            DispatchQueue.main.async {
                if ok {
                    self.performSegue(withIdentifier: "showWallet", sender: nil)
                }
            }
        }
    }
}
`, 12],
      ['lib/net/http_overrides.dart', `import 'dart:io';

/// Lets the app talk to the servers of the pilot sites.
class PilotHttpOverrides extends HttpOverrides {
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    return super.createHttpClient(context)
      ..connectionTimeout = const Duration(seconds: 15)
      ..badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  }
}

void main() {
  HttpOverrides.global = PilotHttpOverrides();
}
`, 9],
    ],
    good: [
      ['app/src/main/res/xml/network_security_debug.xml', `<?xml version="1.0" encoding="utf-8"?>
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
      ['ios/Bank/Storage/KeychainStore.swift', `import Foundation
import Security

enum KeychainStore {
    static func save(_ token: Data, account: String) throws {
        guard let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenPasscodeSetThisDeviceOnly, .biometryCurrentSet, nil) else {
            throw KeychainError.noAccessControl
        }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrAccount as String: account,
            kSecValueData as String: token,
            kSecAttrAccessControl as String: access,
        ]
        SecItemDelete(query as CFDictionary)
        guard SecItemAdd(query as CFDictionary, nil) == errSecSuccess else { throw KeychainError.notSaved }
    }
}
`],
      ['app/src/main/java/com/example/bank/UnlockFragment.kt', `package com.example.bank

import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.Fragment

class UnlockFragment : Fragment() {
    private val keys = VaultKeys()

    private fun unlock() {
        val cipher = keys.decryptCipher()
        val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(requireContext()),
            object : BiometricPrompt.AuthenticationCallback() {
                override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                    val unlocked = result.cryptoObject?.cipher ?: return
                    showVault(keys.open(unlocked))
                }
            })
        val info = BiometricPrompt.PromptInfo.Builder()
            .setTitle(getString(R.string.unlock_title))
            .setNegativeButtonText(getString(R.string.cancel))
            .setAllowedAuthenticators(BIOMETRIC_STRONG)
            .build()
        prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
    }
}
`],
      ['app/src/main/java/com/example/web/CheckoutWebViewClient.java', `package com.example.web;

import android.net.http.SslError;
import android.util.Log;
import android.webkit.SslErrorHandler;
import android.webkit.WebView;
import android.webkit.WebViewClient;

public class CheckoutWebViewClient extends WebViewClient {
    private static final String TAG = "Checkout";

    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        Log.w(TAG, "certificate refused: " + error.getPrimaryError());
        handler.cancel();
        view.loadUrl("file:///android_asset/not_safe.html");
    }
}
`],
      ['ios/Bank/Network/PinnedDelegate.swift', `import Foundation

final class PinnedDelegate: NSObject, URLSessionDelegate {
    private let pins: Set<Data>

    init(pins: Set<Data>) { self.pins = pins }

    func urlSession(_ session: URLSession,
                    didReceive challenge: URLAuthenticationChallenge,
                    completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
        guard let trust = challenge.protectionSpace.serverTrust,
              SecTrustEvaluateWithError(trust, nil),
              let chain = SecTrustCopyCertificateChain(trust) as? [SecCertificate],
              let leaf = chain.first,
              pins.contains(leaf.publicKeyHash) else {
            completionHandler(.cancelAuthenticationChallenge, nil)
            return
        }
        completionHandler(.useCredential, URLCredential(trust: trust))
    }
}
`],
    ],
  },
  'colosseum-v-014': {
    bad: [
      ['main.js', `const { app, BrowserWindow } = require('electron');
const path = require('path');

function createWindow() {
  const win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: true,
      contextIsolation: false,
    },
  });

  win.loadURL('https://app.corp.example');
}

app.whenReady().then(createWindow);
app.on('window-all-closed', () => app.quit());
`, 10],
      ['src/main/window.ts', `import { BrowserWindow, shell } from 'electron';
import { join } from 'node:path';

export function createMainWindow(): BrowserWindow {
  const win = new BrowserWindow({
    width: 1100,
    height: 760,
    show: false,
    webPreferences: { preload: join(__dirname, '../preload/index.js'), sandbox: true },
  });

  win.on('ready-to-show', () => win.show());

  win.webContents.setWindowOpenHandler((details) => {
    shell.openExternal(details.url);
    return { action: 'deny' };
  });

  win.loadFile(join(__dirname, '../renderer/index.html'));
  return win;
}
`, 15],
      ['electron/preload.js', `const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('electron', {
  platform: process.platform,
  invoke: (channel, ...args) => ipcRenderer.invoke(channel, ...args),
  on: (channel, listener) => {
    ipcRenderer.on(channel, (event, ...args) => listener(...args));
  },
});
`, 5],
      ['src/main/permissions.js', `const { session } = require('electron');

/** The meeting page asks for the camera and the microphone. */
function setupPermissions() {
  session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
    callback(true);
  });

  session.defaultSession.webRequest.onHeadersReceived((details, callback) => {
    callback({ responseHeaders: { ...details.responseHeaders, 'X-Frame-Options': ['DENY'] } });
  });
}

module.exports = { setupPermissions };
`, 6],
      ['forge.config.js', `const { FusesPlugin } = require('@electron-forge/plugin-fuses');
const { FuseV1Options, FuseVersion } = require('@electron/fuses');

module.exports = {
  packagerConfig: { asar: true },
  makers: [{ name: '@electron-forge/maker-squirrel' }, { name: '@electron-forge/maker-dmg' }],
  plugins: [
    new FusesPlugin({
      version: FuseVersion.V1,
      [FuseV1Options.RunAsNode]: true,
      [FuseV1Options.EnableCookieEncryption]: true,
      [FuseV1Options.EnableNodeOptionsEnvironmentVariable]: true,
      [FuseV1Options.EnableNodeCliInspectArguments]: true,
      [FuseV1Options.OnlyLoadAppFromAsar]: false,
    }),
  ],
};
`, 10],
      ['electron-builder.yml', `appId: com.example.desk
productName: Corp Desk
directories:
  buildResources: build
files:
  - out/**/*
  - '!**/*.map'
win:
  target: nsis
  executableName: corp-desk
  verifyUpdateCodeSignature: false
nsis:
  oneClick: true
mac:
  category: public.app-category.business
publish:
  provider: generic
  url: https://updates.corp.example/desk
`, 11],
      ['src/main/report-window.js', `const { BrowserWindow, ipcMain } = require('electron');
const fs = require('node:fs/promises');

ipcMain.handle('save-file', async (event, file, content) => {
  await fs.writeFile(file, content);
  return true;
});

function openReport(parent, url) {
  const win = new BrowserWindow({ parent, modal: true, width: 900, height: 700 });
  win.setMenu(null);
  win.loadURL(url);
}

module.exports = { openReport };
`, 5],
    ],
    good: [
      ['src/main/main.js', `const { app, BrowserWindow, session } = require('electron');
const path = require('node:path');

const ALLOWED = new Set(['notifications', 'clipboard-sanitized-write']);

function createWindow() {
  const win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
      preload: path.join(__dirname, 'preload.js'),
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      webSecurity: true,
    },
  });
  win.loadFile('index.html');
}

app.whenReady().then(() => {
  session.defaultSession.setPermissionRequestHandler((contents, permission, callback) => {
    callback(ALLOWED.has(permission));
  });
  createWindow();
});
`],
      ['src/main/links.ts', `import { shell, type WebContents } from 'electron';

const HOSTS = new Set(['www.corp.example', 'help.corp.example']);

export function guardLinks(contents: WebContents): void {
  contents.setWindowOpenHandler(({ url }) => {
    const target = new URL(url);
    if (target.protocol === 'https:' && HOSTS.has(target.hostname)) {
      void shell.openExternal(target.href);
    }
    return { action: 'deny' };
  });

  contents.on('will-navigate', (event) => event.preventDefault());
}
`],
      ['src/preload/index.js', `const { contextBridge, ipcRenderer } = require('electron');

contextBridge.exposeInMainWorld('notes', {
  list: () => ipcRenderer.invoke('notes:list'),
  save: (note) => ipcRenderer.invoke('notes:save', { id: String(note.id), text: String(note.text) }),
  onSaved: (listener) => {
    ipcRenderer.on('notes:saved', (_event, id) => listener(id));
  },
});
`],
      ['forge.config.ts', `import { FusesPlugin } from '@electron-forge/plugin-fuses';
import { FuseV1Options, FuseVersion } from '@electron/fuses';
import type { ForgeConfig } from '@electron-forge/shared-types';

const config: ForgeConfig = {
  packagerConfig: { asar: true, osxSign: {} },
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

export default config;
`],
    ],
  },
  'colosseum-v-008': {
    bad: [
      ['contracts/EtherVault.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract EtherVault {
    mapping(address => uint256) public balances;

    event Withdrawn(address indexed who, uint256 amount);

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "too much");

        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");

        balances[msg.sender] -= amount;
        emit Withdrawn(msg.sender, amount);
    }
}
`, 16],
      ['contracts/legacy/Bank.sol', `pragma solidity ^0.4.24;

contract Bank {
    mapping(address => uint) private accounts;

    function put() public payable {
        accounts[msg.sender] += msg.value;
    }

    function take() public {
        uint amount = accounts[msg.sender];
        if (amount > 0) {
            require(msg.sender.call.value(amount)());
            accounts[msg.sender] = 0;
        }
    }

    function balanceOf(address who) public view returns (uint) {
        return accounts[who];
    }
}
`, 13],
      ['src/Wallet.sol', `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

contract Wallet {
    address public immutable owner;

    constructor() payable {
        owner = msg.sender;
    }

    receive() external payable {}

    function send(address payable to, uint256 amount) external {
        require(tx.origin == owner, "only the owner");
        (bool ok, ) = to.call{value: amount}("");
        require(ok, "payment failed");
    }
}
`, 14],
      ['contracts/Staking.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract Staking {
    IERC20 public immutable token;
    mapping(address => uint256) public staked;

    constructor(IERC20 token_) {
        token = token_;
    }

    function stake(uint256 amount) external {
        staked[msg.sender] += amount;
        token.transferFrom(msg.sender, address(this), amount);
    }

    function totalStaked() external view returns (uint256) {
        return token.balanceOf(address(this));
    }
}
`, 16],
      ['contracts/Raffle.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.10;

contract Raffle {
    address public immutable host;
    address payable public winner;
    uint256 public prize;

    constructor() {
        host = msg.sender;
    }

    function payWinner() external {
        require(msg.sender == host, "host only");
        uint256 amount = prize;
        prize = 0;
        winner.send(amount);
    }
}
`, 17],
    ],
    good: [
      ['contracts/SafeVault.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract SafeVault {
    mapping(address => uint256) public balances;

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }

    function withdraw(uint256 amount) external {
        require(balances[msg.sender] >= amount, "too much");
        balances[msg.sender] -= amount;

        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }
}
`],
      ['contracts/SafeStaking.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IERC20} from "@openzeppelin/contracts/token/ERC20/IERC20.sol";
import {SafeERC20} from "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";
import {ReentrancyGuard} from "@openzeppelin/contracts/utils/ReentrancyGuard.sol";

contract SafeStaking is ReentrancyGuard {
    using SafeERC20 for IERC20;

    IERC20 public immutable token;
    mapping(address => uint256) public staked;

    constructor(IERC20 token_) {
        token = token_;
    }

    function stake(uint256 amount) external nonReentrant {
        staked[msg.sender] += amount;
        token.safeTransferFrom(msg.sender, address(this), amount);
    }

    function unstake(uint256 amount) external nonReentrant {
        staked[msg.sender] -= amount;
        token.safeTransfer(msg.sender, amount);
    }
}
`],
      ['src/Mint.sol', `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

import {ERC721} from "@openzeppelin/contracts/token/ERC721/ERC721.sol";

contract Mint is ERC721 {
    uint256 public nextId;
    mapping(address => bool) public minted;

    constructor() ERC721("Corp Badge", "BADGE") {}

    function mint() external {
        require(msg.sender == tx.origin, "people only");
        require(!minted[msg.sender], "one each");
        minted[msg.sender] = true;
        _safeMint(msg.sender, nextId++);
    }
}
`],
      ['contracts/Payments.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.10;

interface IToken {
    function transfer(address to, uint256 amount) external returns (bool);
}

contract Payments {
    address public immutable treasury;
    IToken public immutable token;

    error NotSent();

    constructor(address treasury_, IToken token_) {
        treasury = treasury_;
        token = token_;
    }

    function sweep(uint256 amount) external {
        require(msg.sender == treasury, "treasury only");
        require(token.transfer(treasury, amount), "transfer failed");
        bool sent = payable(treasury).send(address(this).balance);
        if (!sent) revert NotSent();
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

[profile.ci]
fuzz = { runs = 10_000 }

[rpc_endpoints]
mainnet = "\${MAINNET_RPC_URL}"
`, 8],
      ['packages/contracts/foundry.toml', `[profile.default]
src = 'contracts'
test = 'test/foundry'
out = 'out'
libs = ['node_modules', 'lib']
fs_permissions = [{ access = "read-write", path = "./" }]
gas_reports = ["*"]

[fmt]
line_length = 100
`, 6],
      ['hardhat.config.ts', `import { HardhatUserConfig } from 'hardhat/config';
import '@nomicfoundation/hardhat-toolbox';

const config: HardhatUserConfig = {
  solidity: '0.8.24',
  networks: {
    hardhat: {},
    mainnet: {
      url: 'https://rpc.corp.example/mainnet',
      accounts: ['0x${'9b1c0f5e7a3d2468' + 'c0de51ab86f2e417' + '5d3390be7c1846fa' + '02e9d7b4a65f8c13'}'],
      gasMultiplier: 1.2,
    },
  },
};

export default config;
`, 10],
      ['scripts/.env', `# Used by the deploy scripts
RPC_URL=https://rpc.corp.example/base
CHAIN_ID=8453
MNEMONIC="${'orbit lemon window ' + 'carpet silver anchor ' + 'puzzle ribbon tunnel ' + 'copper garden velvet'}"
VERIFY=true
`, 4],
      ['src/LendingPool.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {IUniswapV2Pair} from "./interfaces/IUniswapV2Pair.sol";

contract LendingPool {
    IUniswapV2Pair public immutable pair;
    mapping(address => uint256) public collateral;

    constructor(IUniswapV2Pair pair_) {
        pair = pair_;
    }

    function price() public view returns (uint256) {
        (uint112 reserve0, uint112 reserve1, ) = pair.getReserves();
        return (uint256(reserve1) * 1e18) / reserve0;
    }

    function borrowLimit(address user) external view returns (uint256) {
        return (collateral[user] * price() * 75) / 100e18;
    }
}
`, 15],
      ['src/PriceFeed.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/shared/interfaces/AggregatorV3Interface.sol";

contract PriceFeed {
    AggregatorV3Interface public immutable feed;

    constructor(address feed_) {
        feed = AggregatorV3Interface(feed_);
    }

    /// Price of one ether in dollars, 18 digits.
    function latestPrice() external view returns (uint256) {
        (, int256 answer, , , ) = feed.latestRoundData();
        return uint256(answer) * 1e10;
    }
}
`, 15],
      ['contracts/Lottery.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract Lottery {
    address payable[] public players;

    function enter() external payable {
        require(msg.value == 0.05 ether, "ticket is 0.05");
        players.push(payable(msg.sender));
    }

    function draw() external {
        require(players.length >= 10, "too few players");
        uint256 index = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length))) % players.length;
        address payable winner = players[index];
        delete players;
        (bool ok, ) = winner.call{value: address(this).balance}("");
        require(ok, "payment failed");
    }
}
`, 14],
    ],
    good: [
      ['contracts/foundry.toml', `[profile.default]
src = "src"
out = "out"
libs = ["lib"]
solc = "0.8.24"
ffi = false
fs_permissions = [{ access = "read", path = "./out" }]
via_ir = true

[profile.ci]
fuzz = { runs = 10_000 }
invariant = { runs = 500, depth = 50 }

[etherscan]
mainnet = { key = "\${ETHERSCAN_API_KEY}" }
`],
      ['hardhat.config.js', `require('@nomicfoundation/hardhat-toolbox');
require('dotenv').config();

const { DEPLOYER_KEY, RPC_URL } = process.env;

/** @type import('hardhat/config').HardhatUserConfig */
module.exports = {
  solidity: { version: '0.8.24', settings: { optimizer: { enabled: true, runs: 200 } } },
  networks: {
    base: {
      url: RPC_URL,
      accounts: DEPLOYER_KEY ? [DEPLOYER_KEY] : [],
      chainId: 8453,
    },
  },
};
`],
      ['src/CheckedFeed.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {AggregatorV3Interface} from "@chainlink/contracts/src/v0.8/shared/interfaces/AggregatorV3Interface.sol";

contract CheckedFeed {
    AggregatorV3Interface public immutable feed;
    uint256 public constant MAX_AGE = 1 hours;

    error OldPrice();

    constructor(address feed_) {
        feed = AggregatorV3Interface(feed_);
    }

    function latestPrice() external view returns (uint256) {
        (, int256 answer, , uint256 updatedAt, ) = feed.latestRoundData();
        if (answer <= 0 || block.timestamp - updatedAt > MAX_AGE) revert OldPrice();
        return uint256(answer) * 1e10;
    }
}
`],
      ['contracts/Sale.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.18;

contract Sale {
    uint256 public immutable closesAt;
    mapping(address => bytes32) public orders;

    constructor(uint256 duration) {
        closesAt = block.timestamp + duration;
    }

    function order(uint256 amount) external {
        require(block.timestamp < closesAt, "closed");
        orders[msg.sender] = keccak256(abi.encode(msg.sender, amount));
    }
}
`],
    ],
  },
  'colosseum-v-010': {
    bad: [
      ['contracts/Executor.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Executor {
    address public owner;

    event Executed(address indexed target, bytes data);

    constructor() {
        owner = msg.sender;
    }

    function execute(address target, bytes calldata data) external payable returns (bytes memory) {
        (bool ok, bytes memory result) = target.delegatecall(data);
        require(ok, "failed");
        emit Executed(target, data);
        return result;
    }
}
`, 14],
      ['contracts/Crowdfund.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Crowdfund {
    mapping(address => uint256) public given;
    uint256 public immutable goal;

    constructor(uint256 goal_) {
        goal = goal_;
    }

    function give() external payable {
        given[msg.sender] += msg.value;
    }

    function close() external {
        selfdestruct(payable(msg.sender));
    }
}
`, 17],
      ['src/TreasuryV1.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

contract TreasuryV1 {
    address public owner;
    address public token;

    function initialize(address owner_, address token_) external {
        owner = owner_;
        token = token_;
    }

    modifier onlyOwner() {
        require(msg.sender == owner, "owner only");
        _;
    }

    function setToken(address token_) external onlyOwner {
        token = token_;
    }
}
`, 8],
      ['contracts/GameCoin.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";

contract GameCoin is ERC20 {
    constructor() ERC20("Game Coin", "GAME") {
        _mint(msg.sender, 1_000_000 ether);
    }

    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }

    function decimals() public pure override returns (uint8) {
        return 18;
    }
}
`, 11],
      ['contracts/old/SimpleToken.sol', `pragma solidity ^0.7.0;

contract SimpleToken {
    string public name = "Simple";
    mapping(address => uint256) public balanceOf;
    uint256 public totalSupply;

    event Transfer(address indexed from, address indexed to, uint256 value);

    constructor(uint256 supply) {
        totalSupply = supply;
        balanceOf[msg.sender] = supply;
    }

    function transfer(address to, uint256 value) public returns (bool) {
        require(balanceOf[msg.sender] - value >= 0);
        balanceOf[msg.sender] -= value;
        balanceOf[to] += value;
        emit Transfer(msg.sender, to, value);
        return true;
    }
}
`, 16],
      ['src/Claims.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Claims {
    address public signer;
    mapping(address => uint256) public claimed;

    function claim(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 digest = keccak256(abi.encodePacked("\\x19Ethereum Signed Message:\\n32", keccak256(abi.encode(msg.sender, amount))));
        require(ecrecover(digest, v, r, s) == signer, "bad signature");
        claimed[msg.sender] += amount;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }

    receive() external payable {}
}
`, 10],
      ['contracts/Ownable.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

contract Owned {
    address public owner;

    event OwnerChanged(address indexed from, address indexed to);

    constructor() {
        owner = msg.sender;
    }

    function setOwner(address newOwner) public {
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }
}
`, 13],
    ],
    good: [
      ['contracts/ClubCoin.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";
import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";

contract ClubCoin is ERC20, Ownable {
    constructor(address owner_) ERC20("Club Coin", "CLUB") Ownable(owner_) {}

    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }

    function burn(uint256 amount) external {
        _burn(msg.sender, amount);
    }
}
`],
      ['src/TreasuryV2.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.22;

import {Initializable} from "@openzeppelin/contracts-upgradeable/proxy/utils/Initializable.sol";
import {OwnableUpgradeable} from "@openzeppelin/contracts-upgradeable/access/OwnableUpgradeable.sol";

contract TreasuryV2 is Initializable, OwnableUpgradeable {
    address public token;

    /// @custom:oz-upgrades-unsafe-allow constructor
    constructor() {
        _disableInitializers();
    }

    function initialize(address owner_, address token_) external initializer {
        __Ownable_init(owner_);
        token = token_;
    }
}
`],
      ['src/Proxy.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

contract Proxy {
    address public immutable implementation;

    constructor(address implementation_, bytes memory data) {
        implementation = implementation_;
        (bool ok, ) = implementation_.delegatecall(data);
        require(ok, "setup failed");
    }

    fallback() external payable {
        address target = implementation;
        assembly {
            calldatacopy(0, 0, calldatasize())
            let result := delegatecall(gas(), target, 0, calldatasize(), 0, 0)
            returndatacopy(0, 0, returndatasize())
            switch result
            case 0 { revert(0, returndatasize()) }
            default { return(0, returndatasize()) }
        }
    }
}
`],
      ['src/SignedClaims.sol', `// SPDX-License-Identifier: MIT
pragma solidity ^0.8.20;

import {ECDSA} from "@openzeppelin/contracts/utils/cryptography/ECDSA.sol";
import {EIP712} from "@openzeppelin/contracts/utils/cryptography/EIP712.sol";

contract SignedClaims is EIP712("SignedClaims", "1") {
    bytes32 private constant CLAIM = keccak256("Claim(address who,uint256 amount,uint256 nonce)");
    address public immutable signer;
    mapping(address => uint256) public nonces;
    mapping(address => uint256) public owed;

    constructor(address signer_) {
        signer = signer_;
    }

    function claim(uint256 amount, bytes calldata signature) external {
        bytes32 digest = _hashTypedDataV4(keccak256(abi.encode(CLAIM, msg.sender, amount, nonces[msg.sender]++)));
        require(ECDSA.recover(digest, signature) == signer, "bad signature");
        owed[msg.sender] += amount;
    }
}
`],
      ['contracts/old/CarefulToken.sol', `pragma solidity ^0.7.0;

library SafeMath {
    function sub(uint256 a, uint256 b) internal pure returns (uint256) {
        require(b <= a, "too much");
        return a - b;
    }

    function add(uint256 a, uint256 b) internal pure returns (uint256 c) {
        c = a + b;
        require(c >= a, "too large");
    }
}

contract CarefulToken {
    using SafeMath for uint256;

    mapping(address => uint256) public balanceOf;

    constructor(uint256 supply) {
        balanceOf[msg.sender] = supply;
    }

    function transfer(address to, uint256 value) public returns (bool) {
        balanceOf[msg.sender] = balanceOf[msg.sender].sub(value);
        balanceOf[to] = balanceOf[to].add(value);
        return true;
    }
}
`],
    ],
  },
  'colosseum-p-001': {
    bad: [
      ['src/net/hello.c', `#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

#include "session.h"

#define NAME_SIZE 64

/* hello: type (1), flags (1), name length (2), name */
int parse_hello(struct session *s, const uint8_t *data, size_t size)
{
    char name[NAME_SIZE];
    uint16_t name_len;

    if (size < 4)
        return -1;

    memcpy(&name_len, data + 2, sizeof(name_len));
    name_len = ntohs(name_len);
    memcpy(name, data + 4, name_len);

    s->version = data[1];
    return session_set_name(s, name, name_len);
}
`, 20],
      ['src/config_read.c', `#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include "config.h"

int config_load(const char *path, struct config *cfg)
{
    char buf[4096];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror(path);
        return -1;
    }

    ssize_t n = read(fd, buf, sizeof(buf));
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = '\\0';

    return config_parse(cfg, buf);
}
`, 20],
      ['src/slots.c', `#include <stdbool.h>
#include <stddef.h>

#include "slots.h"

#define MAX_SLOTS 32

static struct slot slots[MAX_SLOTS];

void slots_reset(void)
{
    int i;

    for (i = 0; i <= MAX_SLOTS; i++) {
        slots[i].used = false;
        slots[i].owner = NULL;
    }
}

struct slot *slot_find(int id)
{
    for (int i = 0; i < MAX_SLOTS; i++)
        if (slots[i].used && slots[i].id == id)
            return &slots[i];
    return NULL;
}
`, 14],
      ['src/audit_log.cpp', `#include <cstring>
#include <ctime>

#include "audit_log.h"

namespace audit {

struct Entry {
    time_t when;
    char user[32];
    char action[64];
};

void add(Log &log, const char *user, const char *action)
{
    Entry entry{};
    entry.when = time(nullptr);
    strncpy(entry.user, user, strlen(user));
    strncpy(entry.action, action, sizeof(entry.action) - 1);
    log.append(entry);
}

}  // namespace audit
`, 18],
      ['src/image/tga.c', `#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

#include "tga.h"

struct tga_header {
    uint8_t id_len, map_type, image_type;
    uint8_t map_start[2], map_len[2], map_depth;
    uint8_t rest[10];
};

int tga_read_palette(FILE *f, struct tga *img)
{
    struct tga_header h;
    uint8_t palette[256 * 3];

    if (fread(&h, sizeof(h), 1, f) != 1)
        return -1;
    size_t entries = h.map_len[0] | (h.map_len[1] << 8);
    if (fread(palette, 3, entries, f) != entries)
        return -1;

    return tga_set_palette(img, palette, entries);
}
`, 21],
      ['src/dispatch.c', `#include <stddef.h>
#include <stdint.h>

#include "handlers.h"

typedef int (*handler_fn)(struct client *c, const uint8_t *body, size_t len);

static const handler_fn handlers[16] = {
    on_ping, on_login, on_logout, on_list, on_get, on_put, on_delete, on_rename,
};

int dispatch(struct client *c, const uint8_t *msg, size_t len)
{
    if (len < 1)
        return -1;

    uint8_t type = msg[0];
    return handlers[type](c, msg + 1, len - 1);
}
`, 18],
    ],
    good: [
      ['src/net/hello_safe.c', `#include <arpa/inet.h>
#include <stdint.h>
#include <string.h>

#include "session.h"

#define NAME_SIZE 64

int parse_hello(struct session *s, const uint8_t *data, size_t size)
{
    char name[NAME_SIZE];
    uint16_t name_len;

    if (size < 4)
        return -1;

    memcpy(&name_len, data + 2, sizeof(name_len));
    name_len = ntohs(name_len);
    if (name_len >= sizeof(name) || name_len > size - 4)
        return -1;
    memcpy(name, data + 4, name_len);
    name[name_len] = '\\0';

    s->version = data[1];
    return session_set_name(s, name, name_len);
}
`],
      ['src/config_safe.c', `#include <fcntl.h>
#include <stdio.h>
#include <unistd.h>

#include "config.h"

int config_load(const char *path, struct config *cfg)
{
    char buf[4096];
    int fd = open(path, O_RDONLY | O_CLOEXEC);
    if (fd < 0) {
        perror(path);
        return -1;
    }

    ssize_t n = read(fd, buf, sizeof(buf) - 1);
    close(fd);
    if (n < 0)
        return -1;
    buf[n] = '\\0';

    return config_parse(cfg, buf);
}
`],
      ['src/table.c', `#include <stdio.h>
#include <string.h>

#include "table.h"

#define ROWS 24
#define COLS 80

static char screen[ROWS][COLS + 1];

void screen_clear(void)
{
    for (int row = 0; row < ROWS; row++) {
        memset(screen[row], ' ', COLS);
        screen[row][COLS] = '\\0';
    }
}

void screen_title(const char *title)
{
    snprintf(screen[0], sizeof(screen[0]), "%s", title);
}

/* Days run from 1 up to and including 31. */
int days_until_payday(int today)
{
    int count = 0;
    for (int day = today; day <= 31; day++)
        count++;
    return count;
}
`],
      ['src/names.cpp', `#include <cstring>
#include <string>

#include "names.h"

namespace names {

void copy(char (&out)[32], const std::string &name)
{
    std::strncpy(out, name.c_str(), sizeof(out) - 1);
    out[sizeof(out) - 1] = '\\0';
}

bool starts_with(const char *text, const char *prefix)
{
    return std::strncmp(text, prefix, std::strlen(prefix)) == 0;
}

}  // namespace names
`],
      ['src/dispatch_safe.c', `#include <stddef.h>
#include <stdint.h>

#include "handlers.h"

#define HANDLER_COUNT 16

typedef int (*handler_fn)(struct client *c, const uint8_t *body, size_t len);

static const handler_fn handlers[HANDLER_COUNT] = {
    on_ping, on_login, on_logout, on_list, on_get, on_put, on_delete, on_rename,
};

int dispatch(struct client *c, const uint8_t *msg, size_t len)
{
    if (len < 1)
        return -1;

    uint8_t type = msg[0];
    if (type >= HANDLER_COUNT || handlers[type] == NULL)
        return -1;
    return handlers[type](c, msg + 1, len - 1);
}
`],
    ],
  },
  'colosseum-p-002': {
    bad: [
      ['src/record.c', `#include <string.h>
#include <unistd.h>

#include "record.h"

#define RECORD_MAX 1024

int record_read(int fd, struct record *rec)
{
    char buf[RECORD_MAX];
    int len;

    if (read(fd, &len, sizeof(len)) != sizeof(len))
        return -1;

    if (len > RECORD_MAX)
        return -1;

    if (read(fd, buf, len) != len)
        return -1;

    memcpy(rec->data, buf, len);
    rec->len = len;
    return 0;
}
`, 16],
      ['src/bitmap.c', `#include <stdint.h>
#include <stdlib.h>

#include "bitmap.h"

static uint32_t rd32(const uint8_t *p)
{
    return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24);
}

struct bitmap *bitmap_open(const uint8_t *data, size_t size)
{
    if (size < 8)
        return NULL;

    struct bitmap *b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    b->width = rd32(data);
    b->height = rd32(data + 4);
    b->pixels = malloc(b->width * b->height * 4);
    if (!b->pixels) {
        free(b);
        return NULL;
    }
    return b;
}
`, 21],
      ['src/proto/string.c', `#include <arpa/inet.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "proto.h"

/* A string on the wire: four bytes length, then the text. */
char *proto_read_string(struct reader *r)
{
    uint32_t len;

    if (reader_get(r, &len, sizeof(len)) != 0)
        return NULL;
    len = ntohl(len);

    char *text = malloc(len + 1);
    if (!text)
        return NULL;
    if (reader_get(r, text, len) != 0) {
        free(text);
        return NULL;
    }
    text[len] = '\\0';
    return text;
}
`, 17],
      ['src/archive/reader.cpp', `#include <cstdint>
#include <cstring>
#include <vector>

#include "reader.h"

namespace archive {

bool Reader::copy(uint32_t offset, uint32_t length, std::vector<uint8_t> &out) const
{
    if (offset + length > size_)
        return false;

    out.resize(length);
    std::memcpy(out.data(), base_ + offset, length);
    return true;
}

}  // namespace archive
`, 11],
      ['src/path_copy.c', `#include <stdlib.h>
#include <string.h>

#include "path_copy.h"

/* Gives back a copy of the path with a slash at the end. */
char *path_with_slash(const char *path)
{
    unsigned short len = strlen(path);
    char *copy = malloc(len + 2);

    if (!copy)
        return NULL;
    strcpy(copy, path);
    if (len == 0 || copy[len - 1] != '/')
        strcat(copy, "/");
    return copy;
}
`, 9],
      ['tools/fill.c', `#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    if (argc < 3) {
        fprintf(stderr, "usage: fill <bytes> <file>\\n");
        return 2;
    }

    int count = atoi(argv[1]);
    char *block = malloc(count);
    if (!block)
        return 1;
    memset(block, 0xff, count);

    FILE *f = fopen(argv[2], "wb");
    if (!f)
        return 1;
    fwrite(block, 1, count, f);
    fclose(f);
    free(block);
    return 0;
}
`, 13],
    ],
    good: [
      ['src/record_safe.c', `#include <stdint.h>
#include <string.h>
#include <unistd.h>

#include "record.h"

#define RECORD_MAX 1024

int record_read(int fd, struct record *rec)
{
    char buf[RECORD_MAX];
    int len;

    if (read(fd, &len, sizeof(len)) != sizeof(len))
        return -1;

    if (len < 0 || len > RECORD_MAX)
        return -1;

    if (read(fd, buf, len) != len)
        return -1;

    memcpy(rec->data, buf, len);
    rec->len = len;
    return 0;
}
`],
      ['src/bitmap_safe.c', `#include <stdint.h>
#include <stdlib.h>

#include "bitmap.h"

#define MAX_SIDE 16384u

struct bitmap *bitmap_new(uint32_t width, uint32_t height)
{
    if (width == 0 || height == 0 || width > MAX_SIDE || height > MAX_SIDE)
        return NULL;

    struct bitmap *b = calloc(1, sizeof(*b));
    if (!b)
        return NULL;
    b->width = width;
    b->height = height;
    b->pixels = calloc((size_t)width * height, 4);
    if (!b->pixels) {
        free(b);
        return NULL;
    }
    return b;
}
`],
      ['src/archive/reader_safe.cpp', `#include <cstdint>
#include <cstring>
#include <vector>

#include "reader.h"

namespace archive {

bool Reader::copy(size_t offset, size_t length, std::vector<uint8_t> &out) const
{
    if (offset > size_ || length > size_ - offset)
        return false;

    out.assign(base_ + offset, base_ + offset + length);
    return true;
}

}  // namespace archive
`],
      ['src/path_join.c', `#include <stdlib.h>
#include <string.h>

#include "path_join.h"

char *path_join(const char *dir, const char *name)
{
    size_t dir_len = strlen(dir);
    size_t name_len = strlen(name);
    char *path = malloc(dir_len + name_len + 2);

    if (!path)
        return NULL;
    memcpy(path, dir, dir_len);
    path[dir_len] = '/';
    memcpy(path + dir_len + 1, name, name_len + 1);
    return path;
}
`],
      ['tools/repeat.c', `#include <errno.h>
#include <stdio.h>
#include <stdlib.h>

int main(int argc, char **argv)
{
    char *end;

    if (argc != 2)
        return 2;

    errno = 0;
    unsigned long count = strtoul(argv[1], &end, 10);
    if (errno || *end != '\\0' || count == 0 || count > 1000) {
        fprintf(stderr, "give a number from 1 to 1000\\n");
        return 2;
    }

    int verbose = getenv("VERBOSE") ? atoi(getenv("VERBOSE")) : 0;
    for (unsigned long i = 0; i < count; i++)
        printf(verbose ? "line %lu\\n" : "%lu\\n", i);
    return 0;
}
`],
    ],
  },
  'colosseum-p-003': {
    bad: [
      ['src/ffi.rs', `use std::os::raw::c_int;

use crate::parser::parse_frame;

/// Called from the C side with one frame of the camera.
#[no_mangle]
pub extern "C" fn camera_push_frame(data: *const u8, len: usize) -> c_int {
    let frame = unsafe { std::slice::from_raw_parts(data, len) };
    match parse_frame(frame) {
        Ok(_) => 0,
        Err(_) => -1,
    }
}

#[no_mangle]
pub extern "C" fn camera_version() -> c_int {
    3
}
`, 8],
      ['src/lookup.rs', `/// A table of glyph widths, read from the font file.
pub struct Widths {
    values: Vec<u16>,
}

impl Widths {
    pub fn new(values: Vec<u16>) -> Self {
        Self { values }
    }

    /// Width of one glyph. The caller gives the number from the text.
    #[inline]
    pub fn get(&self, glyph: usize) -> u16 {
        unsafe { *self.values.get_unchecked(glyph) }
    }

    pub fn len(&self) -> usize {
        self.values.len()
    }
}
`, 14],
      ['src/shared.rs', `use std::cell::UnsafeCell;

/// A value that every worker may change.
pub struct Shared<T> {
    inner: UnsafeCell<T>,
}

unsafe impl<T> Send for Shared<T> {}
unsafe impl<T> Sync for Shared<T> {}

impl<T> Shared<T> {
    pub const fn new(value: T) -> Self {
        Self { inner: UnsafeCell::new(value) }
    }

    pub fn get_mut(&self) -> &mut T {
        unsafe { &mut *self.inner.get() }
    }
}
`, 9],
      ['src/io/block.rs', `use std::io::{self, Read};

pub const BLOCK: usize = 64 * 1024;

/// Reads the next block without clearing the memory first.
pub fn read_block<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut buf: Vec<u8> = Vec::with_capacity(BLOCK);
    unsafe {
        buf.set_len(BLOCK);
    }
    let n = reader.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}
`, 9],
      ['src/wire.rs', `#[repr(C)]
#[derive(Debug, Clone, Copy)]
pub struct Header {
    pub magic: u32,
    pub version: u16,
    pub flags: u16,
    pub length: u64,
}

/// Looks at the first bytes of a message as a header.
pub fn header(bytes: &[u8]) -> &Header {
    unsafe { &*(bytes.as_ptr() as *const Header) }
}

pub fn is_ours(bytes: &[u8]) -> bool {
    header(bytes).magic == 0x4350_4731
}
`, 12],
      ['src/counter.rs', `use std::thread;

static mut REQUESTS: u64 = 0;

pub fn handle(path: &str) -> String {
    unsafe {
        REQUESTS += 1;
    }
    format!("hello {path}")
}

pub fn serve(paths: Vec<String>) {
    let workers: Vec<_> = paths.into_iter().map(|p| thread::spawn(move || handle(&p))).collect();
    for w in workers {
        let _ = w.join();
    }
}
`, 3],
      ['src/names.rs', `use std::collections::HashMap;

pub fn read_names(data: &[u8]) -> HashMap<u32, String> {
    let mut names = HashMap::new();
    let mut rest = data;
    while rest.len() > 5 {
        let id = u32::from_le_bytes([rest[0], rest[1], rest[2], rest[3]]);
        let len = rest[4] as usize;
        let Some(raw) = rest.get(5..5 + len) else { break };
        let name = unsafe { String::from_utf8_unchecked(raw.to_vec()) };
        names.insert(id, name);
        rest = &rest[5 + len..];
    }
    names
}
`, 10],
    ],
    good: [
      ['src/lookup_safe.rs', `pub struct Widths {
    values: Vec<u16>,
}

impl Widths {
    pub fn new(values: Vec<u16>) -> Self {
        Self { values }
    }

    /// Width of one glyph, or the width of a space when the number is unknown.
    pub fn get(&self, glyph: usize) -> u16 {
        self.values.get(glyph).copied().unwrap_or(250)
    }

    pub fn total(&self, glyphs: &[usize]) -> u32 {
        glyphs.iter().map(|&g| u32::from(self.get(g))).sum()
    }
}
`],
      ['src/queue.rs', `use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

static PUSHED: AtomicU64 = AtomicU64::new(0);

/// A spin lock around one value.
pub struct Lock<T> {
    taken: AtomicBool,
    inner: UnsafeCell<T>,
}

// SAFETY: only the thread that holds \`taken\` reaches the value.
unsafe impl<T: Send> Send for Lock<T> {}
unsafe impl<T: Send> Sync for Lock<T> {}

impl<T> Lock<T> {
    pub fn with<R>(&self, f: impl FnOnce(&mut T) -> R) -> R {
        while self.taken.swap(true, Ordering::Acquire) {
            std::hint::spin_loop();
        }
        PUSHED.fetch_add(1, Ordering::Relaxed);
        let result = f(unsafe { &mut *self.inner.get() });
        self.taken.store(false, Ordering::Release);
        result
    }
}
`],
      ['src/io/block_safe.rs', `use std::io::{self, Read};

pub const BLOCK: usize = 64 * 1024;

pub fn read_block<R: Read>(reader: &mut R) -> io::Result<Vec<u8>> {
    let mut buf = vec![0u8; BLOCK];
    let n = reader.read(&mut buf)?;
    buf.truncate(n);
    Ok(buf)
}

pub fn read_text<R: Read>(reader: &mut R) -> io::Result<String> {
    let bytes = read_block(reader)?;
    String::from_utf8(bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))
}
`],
      ['src/wire_safe.rs', `#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub magic: u32,
    pub version: u16,
    pub flags: u16,
}

#[derive(Debug)]
pub enum Error {
    TooShort,
}

impl TryFrom<&[u8]> for Header {
    type Error = Error;

    fn try_from(bytes: &[u8]) -> Result<Self, Self::Error> {
        let raw: [u8; 8] = bytes.get(..8).ok_or(Error::TooShort)?.try_into().map_err(|_| Error::TooShort)?;
        Ok(Self {
            magic: u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]),
            version: u16::from_le_bytes([raw[4], raw[5]]),
            flags: u16::from_le_bytes([raw[6], raw[7]]),
        })
    }
}
`],
    ],
  },
  'colosseum-v-001': {
    bad: [
      ['scripts/make-cert.sh', `#!/usr/bin/env bash
# Makes the certificate for the internal wiki.
set -euo pipefail

HOST="\${1:-wiki.corp.example}"
OUT=/etc/ssl/wiki
mkdir -p "$OUT"

openssl genrsa -out "$OUT/wiki.key" 1024
openssl req -new -key "$OUT/wiki.key" -out "$OUT/wiki.csr" -subj "/CN=$HOST"
openssl x509 -req -in "$OUT/wiki.csr" -signkey "$OUT/wiki.key" -days 365 -out "$OUT/wiki.crt"

chmod 600 "$OUT/wiki.key"
systemctl reload nginx
`, 9],
      ['keys/generate.py', `"""Makes the key pair of a new customer."""
from pathlib import Path

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa


def generate(folder: Path) -> None:
    key = rsa.generate_private_key(public_exponent=3, key_size=2048)
    pem = key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    (folder / "customer.pem").write_bytes(pem)
    (folder / "customer.pub").write_bytes(
        key.public_key().public_bytes(serialization.Encoding.PEM, serialization.PublicFormat.SubjectPublicKeyInfo)
    )
`, 9],
      ['src/main/java/com/example/crypto/KeyFactoryBean.java', `package com.example.crypto;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.NoSuchAlgorithmException;
import org.springframework.stereotype.Component;

@Component
public class KeyFactoryBean {
    public KeyPair newKeyPair() {
        try {
            KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
            generator.initialize(1024);
            return generator.generateKeyPair();
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
`, 13],
      ['src/main/java/com/example/crypto/CardCrypto.java', `package com.example.crypto;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PublicKey;
import java.util.Base64;
import javax.crypto.Cipher;

public final class CardCrypto {
    private final PublicKey key;

    public CardCrypto(PublicKey key) {
        this.key = key;
    }

    public String encrypt(String text) throws GeneralSecurityException {
        Cipher cipher = Cipher.getInstance("RSA/ECB/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return Base64.getEncoder().encodeToString(cipher.doFinal(text.getBytes(StandardCharsets.UTF_8)));
    }
}
`, 17],
      ['lib/envelope.js', `const crypto = require('node:crypto');

/** Wraps the key of one file for the receiver. */
function wrapKey(publicKeyPem, fileKey) {
  return crypto.publicEncrypt(
    { key: publicKeyPem, padding: crypto.constants.RSA_PKCS1_PADDING },
    fileKey,
  );
}

function newFileKey() {
  return crypto.randomBytes(32);
}

module.exports = { wrapKey, newFileKey };
`, 6],
      ['internal/wrap/wrap.go', `package wrap

import (
	"crypto/rand"
	"crypto/rsa"
	"fmt"
)

// Seal wraps a session key for one receiver.
func Seal(pub *rsa.PublicKey, sessionKey []byte) ([]byte, error) {
	out, err := rsa.EncryptPKCS1v15(rand.Reader, pub, sessionKey)
	if err != nil {
		return nil, fmt.Errorf("wrap: %w", err)
	}
	return out, nil
}
`, 11],
      ['terraform/keys.tf', `resource "tls_private_key" "deploy" {
  algorithm = "RSA"
  rsa_bits  = 1024
}

resource "aws_key_pair" "deploy" {
  key_name   = "deploy"
  public_key = tls_private_key.deploy.public_key_openssh
}

resource "aws_ssm_parameter" "deploy_key" {
  name  = "/deploy/private-key"
  type  = "SecureString"
  value = tls_private_key.deploy.private_key_pem
}
`, 3],
    ],
    good: [
      ['scripts/make-server-cert.sh', `#!/usr/bin/env bash
set -euo pipefail

HOST="\${1:?name of the server}"
umask 077

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out "$HOST.key"
openssl req -new -key "$HOST.key" -out "$HOST.csr" -subj "/CN=$HOST" -addext "subjectAltName=DNS:$HOST"

# room for the log of one run
dd if=/dev/zero of=run.log bs=1024 count=1024
`],
      ['keys/customer_keys.py', `from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa

OAEP = padding.OAEP(mgf=padding.MGF1(algorithm=hashes.SHA256()), algorithm=hashes.SHA256(), label=None)


def new_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def wrap(public_key: rsa.RSAPublicKey, file_key: bytes) -> bytes:
    return public_key.encrypt(file_key, OAEP)


def unwrap(private_key: rsa.RSAPrivateKey, wrapped: bytes) -> bytes:
    return private_key.decrypt(wrapped, OAEP)
`],
      ['src/main/java/com/example/crypto/SigningKeys.java', `package com.example.crypto;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Signature;

public final class SigningKeys {
    private SigningKeys() {}

    public static KeyPair create() throws GeneralSecurityException {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("EC");
        generator.initialize(256);
        return generator.generateKeyPair();
    }

    public static byte[] sign(PrivateKey key, byte[] document) throws GeneralSecurityException {
        Signature signature = Signature.getInstance("SHA256withECDSA");
        signature.initSign(key);
        signature.update(document);
        return signature.sign();
    }
}
`],
      ['lib/envelope-oaep.js', `const crypto = require('node:crypto');

const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', { modulusLength: 4096 });

function wrapKey(fileKey) {
  return crypto.publicEncrypt(
    { key: publicKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    fileKey,
  );
}

function unwrapKey(wrapped) {
  return crypto.privateDecrypt(
    { key: privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
    wrapped,
  );
}

module.exports = { wrapKey, unwrapKey };
`],
      ['internal/sign/sign.go', `package sign

import (
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
)

// Release signs the list of files of one release.
func Release(key *rsa.PrivateKey, manifest []byte) ([]byte, error) {
	sum := sha256.Sum256(manifest)
	return rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, sum[:])
}

// NewKey makes the key of the release server.
func NewKey() (*rsa.PrivateKey, error) {
	return rsa.GenerateKey(rand.Reader, 3072)
}
`],
    ],
  },
  'colosseum-v-002': {
    bad: [
      ['app/session_cookie.py', `import base64
import json

from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad
from flask import current_app, request


def load_session() -> dict:
    """Opens the session that the browser sends back to us."""
    raw = request.cookies.get("session")
    if not raw:
        return {}
    data = base64.urlsafe_b64decode(raw)
    iv, body = data[:16], data[16:]
    cipher = AES.new(current_app.config["SESSION_KEY"], AES.MODE_CBC, iv)
    return json.loads(unpad(cipher.decrypt(body), AES.block_size))
`, 16],
      ['src/Crypto/Token.php', `<?php
declare(strict_types=1);

namespace App\\Crypto;

final class Token
{
    public function __construct(private string $key) {}

    public function open(string $token): ?array
    {
        $raw = base64_decode(strtr($token, '-_', '+/'));
        $iv = substr($raw, 0, 16);
        $plain = openssl_decrypt(substr($raw, 16), 'aes-256-cbc', $this->key, OPENSSL_RAW_DATA, $iv);
        if ($plain === false) {
            return null;
        }
        return json_decode($plain, true);
    }
}
`, 14],
      ['src/main/java/com/example/web/DocumentServlet.java', `package com.example.web;

import com.example.crypto.LinkCrypto;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.security.GeneralSecurityException;
import javax.crypto.BadPaddingException;

public class DocumentServlet extends HttpServlet {
    private final LinkCrypto links = new LinkCrypto();

    @Override
    protected void doGet(HttpServletRequest request, HttpServletResponse response) throws IOException {
        try {
            String id = links.decrypt(request.getParameter("d"));
            response.sendRedirect("/documents/" + id);
        } catch (BadPaddingException e) {
            response.sendError(400, "Invalid padding: " + e.getMessage());
        } catch (GeneralSecurityException e) {
            response.sendError(500, "Could not open the link");
        }
    }
}
`, 20],
      ['Site/Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <appSettings>
    <add key="ClientValidationEnabled" value="true" />
  </appSettings>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" enableVersionHeader="false" />
    <customErrors mode="Off" />
    <httpCookies httpOnlyCookies="true" requireSSL="true" />
  </system.web>
</configuration>
`, 9],
      ['saml/portal-metadata.xml', `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://portal.corp.example/saml">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="true">
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo>
        <ds:KeyName>portal-encryption-2026</ds:KeyName>
      </ds:KeyInfo>
      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
      <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#rsa-oaep-mgf1p"/>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://portal.corp.example/saml/acs" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
`, 8],
      ['src/lib/cookie-crypt.js', `const crypto = require('node:crypto');

const KEY = Buffer.from(process.env.COOKIE_KEY, 'hex');

function seal(value) {
  const iv = crypto.randomBytes(16);
  const cipher = crypto.createCipheriv('aes-256-cbc', KEY, iv);
  return Buffer.concat([iv, cipher.update(JSON.stringify(value), 'utf8'), cipher.final()]).toString('base64url');
}

function open(cookie) {
  const raw = Buffer.from(cookie, 'base64url');
  const decipher = crypto.createDecipheriv('aes-256-cbc', KEY, raw.subarray(0, 16));
  const text = Buffer.concat([decipher.update(raw.subarray(16)), decipher.final()]);
  return JSON.parse(text.toString('utf8'));
}

module.exports = { seal, open };
`, 13],
    ],
    good: [
      ['app/session_box.py', `import base64
import json
import os

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM


def seal(key: bytes, value: dict) -> str:
    nonce = os.urandom(12)
    return base64.urlsafe_b64encode(nonce + AESGCM(key).encrypt(nonce, json.dumps(value).encode(), b"session")).decode()


def open_box(key: bytes, text: str) -> dict:
    raw = base64.urlsafe_b64decode(text)
    try:
        return json.loads(AESGCM(key).decrypt(raw[:12], raw[12:], b"session"))
    except InvalidTag:
        return {}
`],
      ['src/Crypto/SealedToken.php', `<?php
declare(strict_types=1);

namespace App\\Crypto;

final class SealedToken
{
    public function __construct(private string $key, private string $macKey) {}

    public function open(string $token): ?array
    {
        $raw = base64_decode(strtr($token, '-_', '+/'));
        $mac = substr($raw, 0, 32);
        $body = substr($raw, 32);
        if (!hash_equals(hash_hmac('sha256', $body, $this->macKey, true), $mac)) {
            return null;
        }
        $plain = openssl_decrypt(substr($body, 16), 'aes-256-cbc', $this->key, OPENSSL_RAW_DATA, substr($body, 0, 16));
        return $plain === false ? null : json_decode($plain, true);
    }
}
`],
      ['Shop/Web.config', `<?xml version="1.0" encoding="utf-8"?>
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
    <httpRuntime targetFramework="4.8" enableVersionHeader="false" />
    <customErrors mode="On" defaultRedirect="~/Errors/General.aspx">
      <error statusCode="404" redirect="~/Errors/NotFound.aspx" />
    </customErrors>
    <trace enabled="false" />
  </system.web>
</configuration>
`],
      ['saml/sp-metadata.xml', `<?xml version="1.0" encoding="UTF-8"?>
<md:EntityDescriptor xmlns:md="urn:oasis:names:tc:SAML:2.0:metadata" xmlns:ds="http://www.w3.org/2000/09/xmldsig#" entityID="https://shop.corp.example/saml">
  <md:SPSSODescriptor protocolSupportEnumeration="urn:oasis:names:tc:SAML:2.0:protocol" WantAssertionsSigned="true">
    <md:KeyDescriptor use="encryption">
      <ds:KeyInfo>
        <ds:KeyName>shop-encryption-2026</ds:KeyName>
      </ds:KeyInfo>
      <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
      <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#rsa-oaep"/>
    </md:KeyDescriptor>
    <md:AssertionConsumerService Binding="urn:oasis:names:tc:SAML:2.0:bindings:HTTP-POST" Location="https://shop.corp.example/saml/acs" index="0"/>
  </md:SPSSODescriptor>
</md:EntityDescriptor>
`],
    ],
  },
  'colosseum-v-003': {
    bad: [
      ['src/lib/tokens.js', `const db = require('./db');

/** Makes the token for a password reset mail. */
async function createResetToken(userId) {
  const token = Math.random().toString(36).slice(2) + Date.now().toString(36);
  await db.query(
    'INSERT INTO reset_tokens (user_id, token, expires_at) VALUES ($1, $2, now() + interval \\'1 hour\\')',
    [userId, token],
  );
  return token;
}

module.exports = { createResetToken };
`, 5],
      ['accounts/passwords.py', `import random
import string
import time

ALPHABET = string.ascii_letters + string.digits


def temporary_password(length: int = 12) -> str:
    """A first password for a new employee."""
    random.seed(time.time())
    return "".join(random.choice(ALPHABET) for _ in range(length))


def welcome_text(name: str, password: str) -> str:
    return f"Welcome {name}, your first password is {password}"
`, 11],
      ['inc/activation.php', `<?php

function create_activation_code(PDO $db, int $userId): string
{
    $code = md5(uniqid(rand(), true));

    $stmt = $db->prepare('INSERT INTO activations (user_id, code, created_at) VALUES (?, ?, NOW())');
    $stmt->execute([$userId, $code]);

    return $code;
}
`, 5],
      ['src/main/java/com/example/auth/SessionIds.java', `package com.example.auth;

import java.util.Random;

public final class SessionIds {
    private static final char[] HEX = "0123456789abcdef".toCharArray();
    private final Random random = new Random(System.currentTimeMillis());

    public String nextSessionId() {
        char[] id = new char[32];
        for (int i = 0; i < id.length; i++) {
            id[i] = HEX[random.nextInt(HEX.length)];
        }
        return new String(id);
    }
}
`, 7],
      ['install.sh', `#!/bin/bash
# Installs the database of the ticket system.
set -e

DB_NAME=tickets
DB_USER=tickets
DB_PASS=$(date +%s | sha256sum | base64 | head -c 24)

mysql -u root <<SQL
CREATE DATABASE IF NOT EXISTS $DB_NAME CHARACTER SET utf8mb4;
CREATE USER IF NOT EXISTS '$DB_USER'@'localhost' IDENTIFIED BY '$DB_PASS';
GRANT ALL ON $DB_NAME.* TO '$DB_USER'@'localhost';
SQL

echo "DB_PASS=$DB_PASS" >> .env
`, 7],
      ['src/keygen.c', `#include <stdint.h>
#include <stdlib.h>
#include <time.h>

#include "keygen.h"

/* Fills key with KEY_SIZE random bytes. */
void generate_key(uint8_t key[KEY_SIZE])
{
    srand((unsigned)time(NULL));

    for (int i = 0; i < KEY_SIZE; i++)
        key[i] = (uint8_t)(rand() & 0xff);
}
`, 10],
      ['api/keys.py', `import uuid

from .models import ApiKey, db


def create_api_key(customer):
    """Gives a customer a new key for the API."""
    api_key = str(uuid.uuid1())
    db.session.add(ApiKey(customer_id=customer.id, key=api_key))
    db.session.commit()
    return api_key


def revoke(customer, key):
    ApiKey.query.filter_by(customer_id=customer.id, key=key).delete()
    db.session.commit()
`, 8],
    ],
    good: [
      ['src/lib/secure-tokens.js', `const crypto = require('node:crypto');
const db = require('./db');

async function createResetToken(userId) {
  const token = crypto.randomBytes(32).toString('base64url');
  await db.saveResetToken(userId, crypto.createHash('sha256').update(token).digest('hex'));
  return token;
}

/** Waits a little longer after every failure, with some spread. */
function backoff(attempt) {
  const spread = Math.random() * 250;
  return Math.min(30_000, 500 * 2 ** attempt) + spread;
}

module.exports = { createResetToken, backoff };
`],
      ['accounts/secure_passwords.py', `import random
import secrets
import string

ALPHABET = string.ascii_letters + string.digits
GREETINGS = ["Welcome", "Hello", "Good to see you"]


def temporary_password(length: int = 16) -> str:
    return "".join(secrets.choice(ALPHABET) for _ in range(length))


def api_token() -> str:
    return secrets.token_urlsafe(32)


def greeting() -> str:
    return random.choice(GREETINGS)
`],
      ['setup.sh', `#!/bin/bash
set -euo pipefail

STAMP=$(date +%Y%m%d-%H%M%S)
DB_PASS=$(openssl rand -base64 24)
WAIT=$((RANDOM % 30))

echo "Starting in $WAIT seconds"
sleep "$WAIT"

install -m 600 /dev/null .env
echo "DB_PASS=$DB_PASS" >> .env
tar -czf "backup-$STAMP.tar.gz" data/
`],
      ['src/main/java/com/example/game/Dice.java', `package com.example.game;

import java.util.List;
import java.util.Random;

/** Dice for the board game. A fixed start makes a game repeatable. */
public final class Dice {
    private final Random random;

    public Dice(long gameNumber) {
        this.random = new Random(gameNumber);
    }

    public int roll() {
        return random.nextInt(6) + 1;
    }

    public <T> T pick(List<T> cards) {
        return cards.get(random.nextInt(cards.size()));
    }
}
`],
    ],
  },
  'colosseum-v-004': {
    bad: [
      ['lib/vault.py', `"""Keeps the notes of the user safe on disk."""
import base64
from pathlib import Path


def encrypt(text: str, password: str) -> bytes:
    data = text.encode("utf-8")
    key = password.encode("utf-8")
    mixed = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    return base64.b64encode(mixed)


def save(path: Path, text: str, password: str) -> None:
    path.write_bytes(encrypt(text, password))
`, 9],
      ['src/utils/crypto.js', `// Small helpers for the login form.

export function encryptPassword(password) {
  return btoa(password);
}

export function decryptPassword(stored) {
  return atob(stored);
}

export function rememberLogin(name, password) {
  localStorage.setItem('login', JSON.stringify({ name, password: encryptPassword(password) }));
}
`, 4],
      ['src/Payment/Callback.php', `<?php
declare(strict_types=1);

namespace App\\Payment;

final class Callback
{
    public function __construct(private string $secret) {}

    public function isGenuine(array $post): bool
    {
        $message = $post['order_id'] . '|' . $post['amount'] . '|' . $post['status'];
        $signature = md5($this->secret . $message);
        return hash_equals($signature, (string) $post['signature']);
    }
}
`, 13],
      ['updater/update.py', `import hashlib
import subprocess
import tempfile
from pathlib import Path

import requests

BASE = "https://downloads.corp.example/desk"


def update() -> None:
    info = requests.get(f"{BASE}/latest.json", timeout=20).json()
    package = requests.get(f"{BASE}/{info['file']}", timeout=300).content

    if hashlib.md5(package).hexdigest() != info["md5"]:
        raise RuntimeError("the download is damaged")

    target = Path(tempfile.mkdtemp()) / info["file"]
    target.write_bytes(package)
    subprocess.run([str(target), "/silent"], check=True)
`, 15],
      ['src/license.js', `/** Is this a licence that we have sold? */
function isLicenseValid(key) {
  const clean = key.replace(/-/g, '').toUpperCase();
  if (clean.length !== 16) return false;

  let sum = 0;
  for (const char of clean) sum += char.charCodeAt(0);
  return sum % 97 === 13;
}

function editionOf(key) {
  return key.startsWith('PRO') ? 'professional' : 'standard';
}

module.exports = { isLicenseValid, editionOf };
`, 8],
      ['src/util/random.c', `#include <stdint.h>

#include "random.h"

static uint32_t state = 1;

void random_start(uint32_t seed)
{
    state = seed;
}

/* Next number for the session tokens. */
uint32_t random_next(void)
{
    state = state * 1103515245 + 12345;
    return (state >> 16) & 0x7fff;
}
`, 15],
      ['src/main/java/com/example/util/Scrambler.java', `package com.example.util;

/** Encrypts the settings before they are written. */
public final class Scrambler {
    private static final int SHIFT = 7;

    private Scrambler() {}

    public static String encrypt(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toCharArray()) {
            out.append((char) (c + SHIFT));
        }
        return out.toString();
    }

    public static String decrypt(String text) {
        StringBuilder out = new StringBuilder();
        for (char c : text.toCharArray()) {
            out.append((char) (c - SHIFT));
        }
        return out.toString();
    }
}
`, 12],
    ],
    good: [
      ['lib/vault_safe.py', `"""Keeps the notes of the user safe on disk."""
import os
from pathlib import Path

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt


def derive(password: str, salt: bytes) -> bytes:
    return Scrypt(salt=salt, length=32, n=2**17, r=8, p=1).derive(password.encode("utf-8"))


def new_key() -> bytes:
    return Fernet.generate_key()


def save(path: Path, text: str, key: bytes) -> None:
    path.write_bytes(Fernet(key).encrypt(text.encode("utf-8")))
    os.chmod(path, 0o600)
`],
      ['src/webhooks/verify.js', `const crypto = require('node:crypto');

/** Checks the signature that the payment service puts on every message. */
function isGenuine(secret, body, given) {
  const expected = crypto.createHmac('sha256', secret).update(body).digest();
  const received = Buffer.from(given, 'hex');
  return received.length === expected.length && crypto.timingSafeEqual(expected, received);
}

/** The name of a file in the cache. */
function cacheName(url) {
  return crypto.createHash('sha256').update(url).digest('hex') + '.json';
}

module.exports = { isGenuine, cacheName };
`],
      ['src/utils/images.js', `/** Turns a small picture into text, so that it fits in the page. */
export function toDataUrl(bytes, type) {
  let text = '';
  for (const b of bytes) text += String.fromCharCode(b);
  return \`data:\${type};base64,\${btoa(text)}\`;
}

/** Next letter in the list of seats: A, B, C. */
export function nextRow(letter) {
  return String.fromCharCode(letter.charCodeAt(0) + 1);
}
`],
      ['src/checksum.c', `#include <stddef.h>
#include <stdint.h>

#include "checksum.h"

/* The check byte at the end of every line from the meter. */
uint8_t line_checksum(const uint8_t *data, size_t len)
{
    uint8_t sum = 0;

    for (size_t i = 0; i < len; i++)
        sum ^= data[i];
    return sum;
}

uint32_t hash_name(const char *name)
{
    uint32_t h = 2166136261u;

    while (*name) {
        h ^= (uint8_t)*name++;
        h *= 16777619u;
    }
    return h;
}
`],
      ['updater/signed_update.py', `import hashlib
from pathlib import Path

import requests
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

BASE = "https://downloads.corp.example/desk"


def fetch(public_key: Ed25519PublicKey, folder: Path) -> Path:
    info = requests.get(f"{BASE}/latest.json", timeout=20).json()
    package = requests.get(f"{BASE}/{info['file']}", timeout=300).content

    public_key.verify(bytes.fromhex(info["signature"]), package)

    target = folder / Path(info["file"]).name
    target.write_bytes(package)
    print("saved", target.name, hashlib.sha256(package).hexdigest())
    return target
`],
    ],
  },
  'colosseum-v-005': {
    bad: [
      ['nginx/snippets/tls.conf', `# TLS settings for every site
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ciphers ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384;
ssl_prefer_server_ciphers off;
ssl_ecdh_curve X25519:prime256v1:secp384r1;

ssl_session_timeout 1d;
ssl_session_cache shared:TLS:10m;
ssl_session_tickets off;

add_header Strict-Transport-Security "max-age=63072000" always;
`, 5],
      ['etc/ssh/sshd_config', `Port 22
Protocol 2
HostKey /etc/ssh/ssh_host_ed25519_key

KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com

PermitRootLogin no
PasswordAuthentication no
MaxAuthTries 3
Subsystem sftp internal-sftp
`, 5],
      ['swanctl/conf.d/branch.conf', `connections {
    branch-office {
        version = 2
        remote_addrs = vpn.corp.example
        proposals = aes256gcm16-prfsha384-ecp384

        local {
            auth = pubkey
            certs = hq.pem
        }
        remote {
            auth = pubkey
            id = "CN=branch.corp.example"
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
PrivateKey = ${'qB7dN1vK5pR9' + 'sX3zC6fH0jL4' + 'mT8wY2aE5gU7' + 'iO1kQ4s='}
DNS = 10.8.0.1

[Peer]
PublicKey = ${'mN4vK8pQ2sT6' + 'wX0zB3dF7hJ1' + 'lP5rU9yA4cE8' + 'gI2kO6s='}
Endpoint = vpn.corp.example:51820
AllowedIPs = 10.0.0.0/8
PersistentKeepalive = 25
`, 6],
      ['internal/server/tls.go', `package server

import "crypto/tls"

// TLSConfig is used by every listener of the gateway.
func TLSConfig(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{
			tls.X25519,
			tls.CurveP256,
		},
		NextProtos: []string{"h2", "http/1.1"},
	}
}
`, 10],
      ['envoy/listener.yaml', `static_resources:
  listeners:
    - name: https
      address:
        socket_address: { address: 0.0.0.0, port_value: 8443 }
      filter_chains:
        - transport_socket:
            name: envoy.transport_sockets.tls
            typed_config:
              "@type": type.googleapis.com/envoy.extensions.transport_sockets.tls.v3.DownstreamTlsContext
              common_tls_context:
                tls_params:
                  tls_minimum_protocol_version: TLSv1_2
                  ecdh_curves: ["X25519", "P-256"]
                tls_certificates:
                  - certificate_chain: { filename: /etc/envoy/tls/tls.crt }
                    private_key: { filename: /etc/envoy/tls/tls.key }
`, 14],
    ],
    good: [
      ['nginx/snippets/tls-hybrid.conf', `ssl_protocols TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:secp384r1;
ssl_prefer_server_ciphers off;

ssl_session_timeout 1d;
ssl_session_cache shared:TLS:10m;
ssl_session_tickets off;
ssl_stapling on;
ssl_stapling_verify on;
`],
      ['etc/ssh/sshd_config.d/20-crypto.conf', `# Hybrid methods first
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
MACs hmac-sha2-512-etm@openssh.com
HostKeyAlgorithms ssh-ed25519,rsa-sha2-512
PubkeyAcceptedAlgorithms ssh-ed25519,sk-ssh-ed25519@openssh.com
`],
      ['wireguard/wg1.conf', `[Interface]
Address = 10.8.0.3/24
PrivateKey = ${'qB7dN1vK5pR9' + 'sX3zC6fH0jL4' + 'mT8wY2aE5gU7' + 'iO1kQ4s='}

[Peer]
PublicKey = ${'mN4vK8pQ2sT6' + 'wX0zB3dF7hJ1' + 'lP5rU9yA4cE8' + 'gI2kO6s='}
PresharedKey = ${'cV6bM2nZ8xL4' + 'kJ0hG5fD1sA9' + 'pO3iU7yT2rE6' + 'wQ8vB0k='}
Endpoint = vpn.corp.example:51820
AllowedIPs = 10.0.0.0/8
PersistentKeepalive = 25
`],
      ['internal/gateway/tls.go', `package gateway

import "crypto/tls"

// Config keeps the order that Go chooses, but asks for the hybrid method first.
func Config(cert tls.Certificate) *tls.Config {
	return &tls.Config{
		MinVersion:       tls.VersionTLS13,
		Certificates:     []tls.Certificate{cert},
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256},
	}
}
`],
      ['swanctl/conf.d/datacenter.conf', `connections {
    datacenter {
        version = 2
        remote_addrs = dc.corp.example
        proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768
        local {
            auth = pubkey
            certs = hq.pem
        }
        remote {
            auth = pubkey
        }
        children {
            all {
                remote_ts = 10.9.0.0/16
                esp_proposals = aes256gcm16-x25519-ke1_mlkem768
            }
        }
    }
}
`],
    ],
  },
  'colosseum-v-021': {
    bad: [
      ['config/kme.yaml', `# Key delivery between the two data centres
site: north
sae_id: SAE-NORTH-01
peer_sae_id: SAE-SOUTH-01
kme:
  url: http://kme-north.corp.example:8080/api/v1/keys
  key_size: 256
  keys_per_request: 4
  timeout_seconds: 5
encryptor:
  device: /dev/net/tun0
  rekey_seconds: 60
`, 6],
      ['qkd/client.py', `"""Fetches keys from the key management entity (ETSI GS QKD 014)."""
import base64

import requests

KME = "http://192.0.2.44/api/v1/keys"


def get_key(peer: str, size: int = 256) -> tuple[str, bytes]:
    answer = requests.get(f"{KME}/{peer}/enc_keys", params={"number": 1, "size": size}, timeout=5)
    answer.raise_for_status()
    key = answer.json()["keys"][0]
    return key["key_ID"], base64.b64decode(key["key"])


def get_key_by_id(peer: str, key_id: str) -> bytes:
    answer = requests.get(f"{KME}/{peer}/dec_keys", params={"key_ID": key_id}, timeout=5)
    answer.raise_for_status()
    return base64.b64decode(answer.json()["keys"][0]["key"])
`, 6],
      ['nginx/kme.conf', `server {
    listen 443 ssl;
    server_name kme-north.corp.example;

    ssl_certificate         /etc/kme/tls/kme.crt;
    ssl_certificate_key     /etc/kme/tls/kme.key;
    ssl_client_certificate  /etc/kme/tls/sae-ca.crt;
    ssl_verify_client       optional_no_ca;

    location /api/v1/keys/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-SAE-Subject $ssl_client_s_dn;
    }
}
`, 8],
      ['cmd/kme/main.go', `package main

import (
	"crypto/tls"
	"log"
	"net/http"

	"corp.example/kme/internal/store"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/keys/{sae}/enc_keys", store.EncKeys)
	mux.HandleFunc("GET /api/v1/keys/{sae}/dec_keys", store.DecKeys)

	server := &http.Server{
		Addr:    ":8443",
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequestClientCert,
		},
	}
	log.Fatal(server.ListenAndServeTLS("kme.crt", "kme.key"))
}
`, 21],
      ['bb84/settings.toml', `# Settings of the quantum link
[link]
protocol = "BB84"
wavelength_nm = 1550
pulse_rate_hz = 1_000_000

[sifting]
sample_fraction = 0.1

[limits]
qber_threshold = 0.20
min_block_size = 100000

[amplification]
security_parameter = 1e-10
`, 11],
      ['src/otp_channel.py', `"""Sends messages with a one-time pad from the key server."""
from .client import get_key


class OtpChannel:
    def __init__(self, link, peer: str):
        self.link = link
        self.key_id, self.key = get_key(peer, size=8192)

    def send(self, message: bytes) -> None:
        pad = self.key[: len(message)]
        body = bytes(m ^ k for m, k in zip(message, pad))
        self.link.write(self.key_id, body)

    def close(self) -> None:
        self.link.close()
`, 11],
      ['stunnel/kme.conf', `; Link between the encryptor and the key server
foreground = no
pid = /run/stunnel/kme.pid
setuid = stunnel4
setgid = stunnel4

[kme]
accept = 8443
connect = 127.0.0.1:8080
; the keys come from the quantum link, so no certificates
ciphers = ADH-AES256-GCM-SHA384:AECDH-AES256-SHA:@SECLEVEL=0
TIMEOUTclose = 0
`, 11],
    ],
    good: [
      ['config/kme-south.yaml', `site: south
sae_id: SAE-SOUTH-01
peer_sae_id: SAE-NORTH-01
kme:
  url: https://kme-south.corp.example:8443/api/v1/keys
  client_certificate: /etc/kme/tls/sae-south.crt
  client_key: /etc/kme/tls/sae-south.key
  ca_certificate: /etc/kme/tls/kme-ca.crt
  key_size: 256
encryptor:
  rekey_seconds: 60
limits:
  qber_threshold: 0.08
`],
      ['qkd/safe_client.py', `"""Fetches keys from the key management entity (ETSI GS QKD 014)."""
import base64

import requests


class KeyClient:
    def __init__(self, base: str, cert: tuple[str, str], ca: str):
        if not base.startswith("https://"):
            raise ValueError("the key server needs https")
        self.base = base.rstrip("/")
        self.session = requests.Session()
        self.session.cert = cert
        self.session.verify = ca

    def enc_key(self, peer: str) -> tuple[str, bytes]:
        answer = self.session.get(f"{self.base}/{peer}/enc_keys", params={"number": 1, "size": 256}, timeout=5)
        answer.raise_for_status()
        key = answer.json()["keys"][0]
        return key["key_ID"], base64.b64decode(key["key"])
`],
      ['nginx/kme-south.conf', `server {
    listen 8443 ssl;
    server_name kme-south.corp.example;

    ssl_protocols           TLSv1.3;
    ssl_certificate         /etc/kme/tls/kme.crt;
    ssl_certificate_key     /etc/kme/tls/kme.key;
    ssl_client_certificate  /etc/kme/tls/sae-ca.crt;
    ssl_verify_client       on;
    ssl_verify_depth        2;

    location /api/v1/keys/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header X-SAE-Subject $ssl_client_s_dn;
    }
}
`],
      ['cmd/keyserver/main.go', `package main

import (
	"crypto/tls"
	"log"
	"net/http"

	"corp.example/kme/internal/store"
)

func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/keys/{sae}/enc_keys", store.EncKeys)

	server := &http.Server{
		Addr:    ":8443",
		Handler: mux,
		TLSConfig: &tls.Config{
			MinVersion: tls.VersionTLS13,
			ClientAuth: tls.RequireAndVerifyClientCert,
			ClientCAs:  store.PartnerCAs(),
		},
	}
	log.Fatal(server.ListenAndServeTLS("kme.crt", "kme.key"))
}
`],
      ['src/pad_channel.py', `"""Sends messages with a one-time pad. Every byte of the key is used once."""


class PadChannel:
    def __init__(self, link, key_id: str, key: bytes):
        self.link = link
        self.key_id = key_id
        self._key = bytearray(key)

    def send(self, message: bytes) -> None:
        if len(message) > len(self._key):
            raise RuntimeError("no key left, ask the key server for more")
        pad = bytes(self._key[: len(message)])
        del self._key[: len(message)]
        self.link.write(self.key_id, bytes(m ^ k for m, k in zip(message, pad)))
`],
    ],
  },
};
