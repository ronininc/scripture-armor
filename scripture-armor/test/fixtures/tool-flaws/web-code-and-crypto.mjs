// Per tool: files with the flaw and the line it is on, and safe versions of the same thing.
// The line that starts with » is the one the tool has to report. The mark is taken off before the file is read.
const bad = (name, text) => {
  const lines = text.replace(/^\n/, '').split('\n'), at = lines.findIndex((l) => l.startsWith('»'));
  if (at < 0) throw new Error(`${name}: no line is marked`);
  lines[at] = lines[at].slice(1);
  return [name, lines.join('\n'), at + 1];
};
const good = (name, text) => [name, text.replace(/^\n/, '')];

// Key-shaped texts, put together here so that no key stands in this file.
const HEX_KEY = 'A1B2C3D4'.repeat(8);
const WALLET_KEY = '0' + 'x' + 'ab12cd34'.repeat(8);
const LARAVEL_KEY = 'base' + '64:' + 'Example0'.repeat(5) + 'abc=';

export default {
  'colosseum-f-025': {
    bad: [
      bad('etc/nginx/conf.d/files.conf', `
server {
    listen 80;
    server_name files.example.com;
    root /srv/files;

    location /backup/ {
»        autoindex on;
        autoindex_exact_size off;
    }
}
`),
      bad('etc/apache2/sites-available/site.conf', `
<VirtualHost *:80>
    ServerName www.example.com
    DocumentRoot /var/www/site
    <Directory /var/www/site>
»        Options Indexes FollowSymLinks
        AllowOverride All
        Require all granted
    </Directory>
</VirtualHost>
`),
      bad('uploads/.htaccess', `
»Options +Indexes
IndexOptions FancyIndexing
`),
      bad('Caddyfile', `
files.example.com {
	root * /srv/share
	file_server {
»		browse
		hide .git
	}
}
`),
      bad('etc/lighttpd/lighttpd.conf', `
server.document-root = "/var/www/html"
»dir-listing.activate = "enable"
index-file.names = ( "index.html" )
`),
      bad('WEB-INF/web.xml', `
<web-app>
  <servlet>
    <servlet-name>default</servlet-name>
    <servlet-class>org.apache.catalina.servlets.DefaultServlet</servlet-class>
    <init-param>
»      <param-name>listings</param-name>
      <param-value>true</param-value>
    </init-param>
  </servlet>
</web-app>
`),
      bad('Site/web.config', `
<configuration>
  <system.webServer>
»    <directoryBrowse enabled="true" showFlags="Date, Time, Size, Extension" />
  </system.webServer>
</configuration>
`),
      bad('server.js', `
const express = require('express');
const serveIndex = require('serve-index');
const app = express();
app.use('/ftp', express.static('public/ftp'));
»app.use('/ftp', serveIndex('public/ftp', { icons: true }));
app.listen(3000);
`),
      bad('src/files.ts', `
await app.register(import('@fastify/static'), {
  root: path.join(__dirname, 'uploads'),
  prefix: '/uploads/',
});
»await app.register(require('@fastify/static'), {
  root: path.join(__dirname, 'exports'),
  prefix: '/exports/',
  decorateReply: false,
  list: true,
});
`),
      bad('cmd/web/main.go', `
func main() {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", health)
»	mux.Handle("/", http.FileServer(http.Dir(".")))
	log.Fatal(http.ListenAndServe(":8080", mux))
}
`),
      bad('shop/urls.py', `
urlpatterns = [
    path('', views.home),
»    re_path(r'^media/(?P<path>.*)$', serve, {'document_root': settings.MEDIA_ROOT, 'show_indexes': True}),
]
`),
      bad('Program.cs', `
var app = builder.Build();
app.UseStaticFiles();
»app.UseDirectoryBrowser(new DirectoryBrowserOptions { RequestPath = "/files" });
app.Run();
`),
      bad('deploy/files/Dockerfile', `
FROM python:3.13-slim
WORKDIR /data
COPY exports/ /data/
EXPOSE 8000
»CMD ["python3", "-m", "http.server", "8000"]
`),
      bad('Dockerfile', `
FROM nginx:1.27-alpine
»COPY . /usr/share/nginx/html
EXPOSE 80
`),
      bad('deploy.sh', `
#!/bin/sh
set -e
»aws s3 sync . s3://www.example.com --delete \\
  --acl public-read
`),
      bad('compose.files.yaml', `
services:
  downloads:
    image: node:22-alpine
    working_dir: /srv
»    command: npx http-server /srv -p 8080
    volumes: ["./exports:/srv:ro"]
`),
      bad('src/main.rs', `
HttpServer::new(|| {
    App::new()
»        .service(Files::new("/files", "./storage").show_files_listing())
})
.bind(("0.0.0.0", 8080))?
`),
      bad('server.js', `
const app = express();
»app.use(express.static(__dirname));
app.listen(3000);
`),
      bad('app.py', `
»app = Flask(__name__, static_url_path='', static_folder='.')

@app.route('/')
def index():
    return app.send_static_file('index.html')
`),
      bad('share.py', `
import http.server, socketserver

Handler = http.server.SimpleHTTPRequestHandler
»with socketserver.TCPServer(("", 8000), Handler) as httpd:
    httpd.serve_forever()
`),
      bad('api/main.py', `
from fastapi import FastAPI
from fastapi.staticfiles import StaticFiles

app = FastAPI()
app.include_router(orders)
»app.mount("/", StaticFiles(directory=".", html=True), name="site")
`),
      bad('web/server.js', `
const Koa = require('koa');
const serve = require('koa-static');
const app = new Koa();
app.use(logger());
»app.use(serve(__dirname));
app.listen(8080);
`),
      bad('api/src/index.js', `
const app = express();
app.use(express.json());
»app.use(express.static(path.join(__dirname, '..')));
app.use('/api', routes);
`),
      bad('cmd/api/router.go', `
func newRouter() *gin.Engine {
	r := gin.Default()
	r.GET("/api/orders", listOrders)
»	r.Static("/files", "./")
	return r
}
`),
      bad('src/main/java/com/example/StaticConfig.java', `
@Configuration
public class StaticConfig implements WebMvcConfigurer {
    @Override
    public void addResourceHandlers(ResourceHandlerRegistry registry) {
»        registry.addResourceHandler("/**").addResourceLocations("file:./");
    }
}
`),
      bad('site/server.ts', `
import { serveDir } from '@std/http/file-server';

»Deno.serve((req) => serveDir(req, { fsRoot: 'exports', showDirListing: true }));
`),
      bad('shop/Dockerfile', `
FROM php:8.3-cli
WORKDIR /app
COPY . .
RUN docker-php-ext-install pdo_mysql
»CMD ["php", "-S", "0.0.0.0:8080", "-t", "."]
`),
      bad('docker/site.Dockerfile', `
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
»COPY . /usr/share/nginx/html
EXPOSE 80
`),
      bad('php/Dockerfile', `
FROM php:8.3-apache
RUN docker-php-ext-install pdo_mysql
»COPY . /var/www/html/
RUN chown -R www-data:www-data /var/www/html
`),
      bad('src/Program.cs', `
var app = builder.Build();
app.UseHttpsRedirection();
»app.UseFileServer(enableDirectoryBrowsing: true);
app.Run();
`),
      bad('src/web.rs', `
let app = App::new()
»    .service(actix_files::Files::new("/files", "./files").show_files_listing());
`),
      bad('src/server.mjs', `
import fastifyStatic from '@fastify/static';

»app.register(fastifyStatic, {
  root: path.join(import.meta.dirname, 'uploads'),
  prefix: '/uploads/',
  list: true,
});
`),
      bad('web/web.config', `
<configuration>
  <system.webServer>
»    <directoryBrowse enabled="true" />
  </system.webServer>
</configuration>
`),
      bad('site/urls.py', `
urlpatterns = [
    path("admin/", admin.site.urls),
»    re_path(r"^media/(?P<path>.*)$", serve, {"document_root": settings.MEDIA_ROOT, "show_indexes": True}),
]
`),
      bad('systemd/files.service', `
[Unit]
Description=Shared files

[Service]
WorkingDirectory=/srv/files
»ExecStart=/usr/bin/python3 -m http.server 8080
Restart=always
`),
      bad('roles/web/tasks/main.yml', `
- name: Show the list of files
  ansible.builtin.lineinfile:
    path: /etc/nginx/conf.d/files.conf
»    line: "        autoindex on;"
    insertafter: "location /files"
`),
      bad('src/main.rs', `
#[launch]
fn rocket() -> _ {
»    rocket::build().mount("/files", FileServer::new("files", Options::Index | Options::DotFiles))
}
`),
      bad('docker-compose.yml', `
services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "80:80"
    volumes:
»      - ./:/usr/share/nginx/html:ro
`),
    ],
    good: [
      good('etc/nginx/conf.d/files.conf', `
server {
    listen 80;
    server_name files.example.com;
    root /srv/files;

    location /backup/ {
        autoindex off;
        deny all;
    }
}
`),
      good('etc/apache2/sites-available/site.conf', `
<Directory /var/www/site>
    Options -Indexes +FollowSymLinks
    AllowOverride None
    Require all granted
</Directory>
`),
      good('Caddyfile', `
www.example.com {
	root * /srv/site
	file_server {
		hide .git .env .DS_Store
	}
}
`),
      good('WEB-INF/web.xml', `
<web-app>
  <servlet>
    <servlet-name>default</servlet-name>
    <init-param>
      <param-name>listings</param-name>
      <param-value>false</param-value>
    </init-param>
    <init-param>
      <param-name>readonly</param-name>
      <param-value>true</param-value>
    </init-param>
  </servlet>
</web-app>
`),
      good('server.js', `
const express = require('express');
const app = express();
app.use('/ftp', express.static('public/ftp', { dotfiles: 'deny', index: false }));
app.listen(3000);
`),
      good('cmd/web/main.go', `
//go:embed static
var static embed.FS

func main() {
	http.Handle("/static/", http.FileServer(http.FS(static)))
	log.Fatal(http.ListenAndServe(":8080", nil))
}
`),
      good('Dockerfile', `
FROM node:22 AS build
WORKDIR /app
COPY . .
RUN npm ci && npm run build

FROM nginx:1.27-alpine
COPY --from=build /app/dist /usr/share/nginx/html
`),
      good('deploy.sh', `
#!/bin/sh
npm run build
aws s3 sync ./dist s3://www.example.com --delete --acl public-read
aws s3 sync . s3://example-backup --exclude '.git/*'
`),
      good('src/main.rs', `
App::new()
    .service(Files::new("/assets", "./public/assets").prefer_utf8(true))
`),
      good('server.js', `
const app = express();
app.use(express.static(path.join(__dirname, 'public')));
app.listen(3000);
`),
      good('share.py', `
import http.server, socketserver

Handler = http.server.SimpleHTTPRequestHandler
with socketserver.TCPServer(("127.0.0.1", 8000), Handler) as httpd:
    httpd.serve_forever()
`),
      good('api/static_ok.py', `
app.mount("/static", StaticFiles(directory="static"), name="static")


@app.route("/")
def index():
    return send_from_directory(".", "index.html")
`),
      good('web/static_ok.js', `
app.use(express.static(path.join(__dirname, '..', 'public')));
app.use('/docs', express.static(path.resolve('./docs')));
app.use(serve('dist'));
`),
      good('shop/dev.Dockerfile', `
FROM php:8.3-cli
WORKDIR /app
COPY . .
CMD ["php", "-S", "0.0.0.0:8080", "-t", "public"]
`),
      good('web/Dockerfile', `
FROM nginx:1.27-alpine
COPY nginx.conf /etc/nginx/conf.d/default.conf
COPY dist/ /usr/share/nginx/html/
EXPOSE 80
`),
      good('src/ok_main.rs', `
#[launch]
fn rocket() -> _ {
    rocket::build().mount("/static", FileServer::new("static", Options::None))
}
`),
      good('docker-compose.yml', `
services:
  web:
    image: nginx:1.27-alpine
    ports:
      - "80:80"
    volumes:
      - ./dist:/usr/share/nginx/html:ro
      - ./deploy/nginx.conf:/etc/nginx/conf.d/default.conf:ro
`),
    ],
  },

  'colosseum-f-026': {
    bad: [
      bad('zones/example.com.zone', `
$ORIGIN example.com.
$TTL 3600
@       IN  SOA   ns1.example.com. hostmaster.example.com. ( 2026010101 7200 3600 1209600 3600 )
@       IN  A     192.0.2.10
»*       IN  CNAME example.github.io.
`),
      bad('etc/bind/db.example.com', `
@       IN      NS      ns1.example.com.
www     IN      A       192.0.2.10
»promo   300     IN      CNAME   example-sale.azurewebsites.net.
mail    IN      MX 10   mx1.example.com.
`),
      bad('dns-export.txt', `
;; CNAME Records
»docs.example.com.	1	IN	CNAME	example-docs.s3-website-us-east-1.amazonaws.com. ; cf_tags=cf-proxied:false
www.example.com.	1	IN	CNAME	example.com.
`),
      bad('infra/dns.tf', `
resource "aws_route53_record" "status" {
  zone_id = var.zone_id
  name    = "status.example.com"
  type    = "CNAME"
  ttl     = 300
»  records = ["example-status.herokuapp.com"]
}
`),
      bad('infra/wildcard.tf', `
resource "cloudflare_record" "everything" {
  zone_id = var.zone_id
»  name    = "*"
  type    = "CNAME"
  content = "example-org.github.io"
  proxied = false
}
`),
      bad('config/example.com.yaml', `
---
shop:
  type: CNAME
  ttl: 300
»  value: example-shop.azureedge.net.
www:
  type: A
  value: 192.0.2.10
`),
      bad('public/index.html', `
<!doctype html>
<title>Example shop</title>
<link rel="stylesheet" href="/app.css">
»<script src="https://example-widgets.s3.amazonaws.com/chat/widget.js" async></script>
`),
      bad('dnsconfig.js', `
D("example.com", REG_NONE, DnsProvider(DNS),
  A("@", "192.0.2.10"),
»  CNAME("shop", "example-shop.herokuapp.com."),
  MX("@", 10, "mail.example.com."),
);
`),
      bad('dns/records.json', `
[
  {"type":"A","name":"example.com","content":"192.0.2.10","proxied":true},
»  {"type":"CNAME","name":"docs.example.com","content":"example-docs.github.io","proxied":false}
]
`),
      bad('dns/setup.sh', `
»gcloud dns record-sets create shop.example.com. --zone=main --type=CNAME --ttl=300 --rrdatas=example-shop.herokuapp.com.
`),
      bad('web/embed.html', `
<body>
  <div id="help"></div>
»  <script src="https://example-help.netlify.app/embed.js" defer></script>
</body>
`),
      bad('dns/example.com.zone', `
$ORIGIN example.com.
$TTL 3600
»www   IN CNAME proxy-ssl.webflow.com.
app   IN A     192.0.2.10
`),
      bad('dns/two.zone', `
$ORIGIN example.com.
»docs  IN CNAME example-docs.readthedocs.io.
`),
      bad('infra/dns.tf', `
resource "aws_route53_record" "shop" {
  zone_id = aws_route53_zone.main.zone_id
  name    = "shop.example.com"
  type    = "CNAME"
  ttl     = 300
»  records = ["example-shop.trafficmanager.net"]
}
`),
      bad('playbooks/dns.yml', `
- name: Point docs at the hosted site
  community.general.cloudflare_dns:
    zone: example.com
    record: docs
    type: CNAME
»    value: example.github.io
    account_api_token: "{{ token }}"
`),
      bad('dns/change.json', `
{
  "Changes": [
    {
      "Action": "UPSERT",
      "ResourceRecordSet": {
        "Name": "app.example.com",
        "Type": "CNAME",
        "TTL": 300,
»        "ResourceRecords": [{ "Value": "example-app.eu-west-1.elasticbeanstalk.com" }]
      }
    }
  ]
}
`),
      bad('lib/dns-stack.ts', `
export class DnsStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: cdk.StackProps) {
    super(scope, id, props);
    const zone = route53.HostedZone.fromLookup(this, 'Zone', { domainName: 'example.com' });
    new route53.CnameRecord(this, 'Docs', {
      zone,
      recordName: 'docs',
»      domainName: 'example-docs.herokuapp.com',
    });
  }
}
`),
      bad('public/js/widget.js', `
(function () {
  var s = document.createElement('script');
  s.async = true;
»  s.src = 'https://example-chat.s3.amazonaws.com/widget/latest.js';
  document.head.appendChild(s);
})();
`),
    ],
    good: [
      good('zones/example.com.zone', `
$ORIGIN example.com.
@       IN  SOA   ns1.example.com. hostmaster.example.com. ( 2026010102 7200 3600 1209600 3600 )
@       IN  A     192.0.2.10
www     IN  CNAME example.com.
*       IN  A     192.0.2.10
; promo IN  CNAME example-sale.azurewebsites.net.
`),
      good('infra/dns.tf', `
resource "aws_route53_record" "docs" {
  zone_id = var.zone_id
  name    = "docs.example.com"
  type    = "CNAME"
  ttl     = 300
  records = [aws_s3_bucket_website_configuration.docs.website_endpoint]
}
`),
      good('infra/app.tf', `
resource "azurerm_dns_txt_record" "verify" {
  name                = "asuid.app"
  record { value = azurerm_linux_web_app.app.custom_domain_verification_id }
}
resource "azurerm_dns_cname_record" "app" {
  name                = "app"
  record              = "example-app.azurewebsites.net"
}
`),
      good('public/index.html', `
<!doctype html>
<title>Example shop</title>
<script src="/js/widget.js" defer></script>
<script src="https://example-widgets.s3.amazonaws.com/chat/widget.js" integrity="sha384-AAAA" crossorigin="anonymous"></script>
<img src="https://example-widgets.s3.amazonaws.com/logo.png" alt="">
`),
      good('dnsconfig.js', `
D("example.com", REG_NONE, DnsProvider(DNS),
  A("@", "192.0.2.10"),
  CNAME("www", "example.com."),
);
`),
      good('dns/change_ok.json', `
{
  "Changes": [
    {
      "Action": "UPSERT",
      "ResourceRecordSet": {
        "Name": "app.example.com",
        "Type": "CNAME",
        "TTL": 300,
        "ResourceRecords": [{ "Value": "www.example.com" }]
      }
    }
  ]
}
`),
      good('public/js/widget.js', `
(function () {
  var s = document.createElement('script');
  s.src = 'https://example-chat.s3.amazonaws.com/widget/2.4.1.js';
  s.integrity = 'sha384-${'Ab3d'.repeat(16)}';
  s.crossOrigin = 'anonymous';
  document.head.appendChild(s);

  var logo = document.createElement('img');
  logo.src = 'https://example-media.s3.amazonaws.com/logo.png';
  document.body.appendChild(logo);
})();
`),
      good('lib/dns-stack.ts', `
export class DnsStack extends cdk.Stack {
  constructor(scope: Construct, id: string, props: DnsProps) {
    super(scope, id, props);
    new route53.CnameRecord(this, 'Docs', { zone: props.zone, recordName: 'docs', domainName: props.site.distributionDomainName });
    new route53.CnameRecord(this, 'Www', { zone: props.zone, recordName: 'www', domainName: 'web.example.com' });
  }
}
`),
    ],
  },

  'colosseum-f-027': {
    bad: [
      bad('etc/nginx/nginx.conf', `
http {
    real_ip_header X-Forwarded-For;
»    set_real_ip_from 0.0.0.0/0;
    limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;
}
`),
      bad('docker-compose.yml', `
services:
  api:
    build: .
»    command: gunicorn app:app --bind 0.0.0.0:8000 --forwarded-allow-ips="*"
    environment:
      LOG_LEVEL: info
`),
      bad('traefik.yml', `
entryPoints:
  web:
    address: ":80"
    forwardedHeaders:
»      insecure: true
`),
      bad('ingress-values.yaml', `
controller:
  config:
»    use-forwarded-headers: "true"
    compute-full-forwarded-for: "true"
  service:
    type: LoadBalancer
`),
      bad('configuration.yaml', `
http:
  use_x_forwarded_for: true
  trusted_proxies:
    - 172.30.33.0/24
»    - 0.0.0.0/0
`),
      bad('src/app.js', `
const app = express();
»app.set('trust proxy', true);
app.use(rateLimit({ windowMs: 60_000, max: 5 }));
app.post('/login', login);
`),
      bad('app/Http/Middleware/TrustProxies.php', `
class TrustProxies extends Middleware
{
»    protected $proxies = '*';
    protected $headers = Request::HEADER_X_FORWARDED_FOR;
}
`),
      bad('Startup.cs', `
services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor | ForwardedHeaders.XForwardedProto;
»    options.KnownNetworks.Clear();
    options.KnownProxies.Clear();
});
`),
      bad('middleware/office-only.js', `
const OFFICE_IPS = ['192.0.2.7', '192.0.2.8'];
module.exports = (req, res, next) => {
»  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  if (!OFFICE_IPS.includes(ip)) return res.status(403).end();
  next();
};
`),
      bad('admin/index.php', `
<?php
$allowed = ['127.0.0.1', '192.0.2.7'];
»if (!in_array($_SERVER['HTTP_X_FORWARDED_FOR'], $allowed)) {
    http_response_code(403);
    exit;
}
`),
      bad('etc/apache2/conf-enabled/admin.conf', `
»SetEnvIf X-Forwarded-For "^192\\.0\\.2\\." office_network
<Location /admin>
    Require env office_network
</Location>
`),
      bad('etc/nginx/conf.d/limits.conf', `
»limit_req_zone $http_x_forwarded_for zone=login:10m rate=5r/m;
server {
    location /login { limit_req zone=login burst=3; proxy_pass http://app; }
}
`),
      bad('waf.tf', `
rule {
  name     = "block-sql"
  priority = 1
  action {
    block {}
  }
  statement {
    sqli_match_statement {
      field_to_match {
        body {
»          oversize_handling = "CONTINUE"
        }
      }
      text_transformation {
        priority = 0
        type     = "URL_DECODE"
      }
    }
  }
}
`),
      bad('etc/modsecurity/modsecurity.conf', `
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimit 131072
»SecRequestBodyLimitAction ProcessPartial
`),
      bad('etc/nginx/conf.d/app.conf', `
server {
    listen 443 ssl;
»    location = /admin {
        deny all;
    }
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`),
      bad('internal/guard/guard.go', `
var trustedIPs = map[string]bool{"192.0.2.7": true}

func Guard(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
»		ip := r.Header.Get("X-Forwarded-For")
		if !trustedIPs[ip] {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`),
      bad('src/main/java/com/example/AdminFilter.java', `
»String ip = request.getHeader("X-Real-IP");
if (!"127.0.0.1".equals(ip)) {
    response.sendError(403);
    return;
}
chain.doFilter(request, response);
`),
      bad('internal/limit/limit.go', `
func Limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
»		ip := r.Header.Get("X-Forwarded-For")
		if !limiters.Get(ip).Allow() {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`),
      bad('web/sites/default/settings.php', `
$settings['reverse_proxy'] = TRUE;
»$settings['reverse_proxy_addresses'] = [$_SERVER['REMOTE_ADDR']];
`),
      bad('public/.htaccess', `
RewriteEngine On
»RewriteCond %{HTTP:X-Forwarded-For} !^192\\.0\\.2\\.
RewriteRule ^admin - [F]
`),
      bad('app/limits.py', `
def client_key():
»    return request.headers.get("X-Forwarded-For", request.remote_addr)


limiter = Limiter(app=app, key_func=client_key)
`),
      bad('app/main.py', `
from uvicorn.middleware.proxy_headers import ProxyHeadersMiddleware
»app.add_middleware(ProxyHeadersMiddleware, trusted_hosts="*")
`),
      bad('haproxy/haproxy.cfg', `
frontend web
    bind :80
»    acl from_office hdr_ip(X-Forwarded-For) 192.0.2.0/24
    http-request deny if { path_beg /admin } !from_office
`),
      bad('config/initializers/rack_attack.rb', `
Rack::Attack.throttle('logins', limit: 5, period: 60) do |req|
»  req.env['HTTP_X_FORWARDED_FOR'] if req.path == '/login' && req.post?
end
`),
      bad('etc/caddy/Caddyfile', `
{
	servers {
»		trusted_proxies static 0.0.0.0/0 ::/0
		client_ip_headers X-Forwarded-For
	}
}

app.example.com {
	@office not remote_ip 192.0.2.0/24
	respond @office 403
}
`),
      bad('terraform/edge.tf', `
resource "cloudflare_ruleset" "office_only" {
  zone_id = var.zone_id
  name    = "Office only"
  kind    = "zone"
  phase   = "http_request_firewall_custom"

  rules {
    action      = "block"
»    expression  = "(http.request.uri.path eq \\"/admin\\" and not ip.src in {192.0.2.0/24})"
    description = "Admin page only from the office"
    enabled     = true
  }
}
`),
      bad('etc/haproxy/haproxy.cfg', `
frontend web
    bind :443 ssl crt /etc/haproxy/web.pem
    acl office src 192.0.2.0/24
»    acl is_admin path /admin
    http-request deny if is_admin !office
    default_backend app
`),
      bad('src/middleware/office.js', `
export function officeOnly(req, res, next) {
»  if (req.path === '/admin' && !isOffice(req.socket.remoteAddress)) {
    return res.status(403).send('Not allowed');
  }
  next();
}
`),
      bad('config/trustedproxy.php', `
<?php
return [
»    'proxies' => '*',
    'headers' => Illuminate\\Http\\Request::HEADER_X_FORWARDED_ALL,
];
`),
      bad('src/login.js', `
app.post('/login', async (req, res) => {
»  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  const tries = await redis.incr(\`login:limit:\${ip}\`);
  if (tries > 10) return res.status(429).end();
  return login(req, res);
});
`),
      bad('app/api/chat/route.ts', `
export async function POST(req: Request) {
»  const ip = req.headers.get('x-forwarded-for') ?? 'unknown';
  const { success } = await ratelimit.limit(ip);
  if (!success) return new Response('Slow down', { status: 429 });
  return answer(req);
}
`),
      bad('wp-content/plugins/shop/login.php', `
<?php
function shop_ip() {
»    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        return $_SERVER['HTTP_X_FORWARDED_FOR'];
    }
    return $_SERVER['REMOTE_ADDR'];
}

function shop_login($user) {
    $ip = shop_ip();
    $tries = (int) get_transient('login_attempts_' . $ip);
    if ($tries > 5) {
        wp_die('Too many attempts');
    }
    set_transient('login_attempts_' . $ip, $tries + 1, 600);
}
`),
      bad('app/limits.py', `
def client_ip(request):
»    return request.headers.get("X-Forwarded-For", request.client.host)


@app.middleware("http")
async def limit(request, call_next):
    ip = client_ip(request)
    count = await redis.incr(f"rate:{ip}")
    if count > 60:
        return JSONResponse({"error": "slow down"}, status_code=429)
    return await call_next(request)
`),
      bad('includes/Ban.php', `
<?php
class Ban {
    public static function address() {
»        return $_SERVER['HTTP_CLIENT_IP'] ?? $_SERVER['REMOTE_ADDR'];
    }

    public static function check(array $blockedIps) {
        if (in_array(Ban::address(), $blockedIps, true)) {
            http_response_code(403);
            exit;
        }
    }
}
`),
      bad('cmd/api/main.go', `
package main

func routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
»	r.Use(middleware.RealIP)
	r.Use(httprate.LimitByIP(100, time.Minute))
	r.Post("/login", login)
	return r
}
`),
      bad('cmd/api/limit.go', `
package main

func routes() http.Handler {
	r := chi.NewRouter()
»	r.With(httprate.LimitByRealIP(5, time.Minute)).Post("/login", login)
	return r
}
`),
      bad('app/__init__.py', `
from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_ipaddr

app = Flask(__name__)
»limiter = Limiter(app, key_func=get_ipaddr, default_limits=["200 per day"])
`),
      bad('shop/settings.py', `
RATELIMIT_ENABLE = True
»RATELIMIT_IP_META_KEY = "HTTP_X_FORWARDED_FOR"
`),
      bad('shop/views.py', `
from django_ratelimit.decorators import ratelimit

»@ratelimit(key="header:x-forwarded-for", rate="5/m", block=True)
def login(request):
    return render(request, "login.html")
`),
      bad('shop/axes_settings.py', `
AXES_FAILURE_LIMIT = 5
»AXES_IPWARE_META_PRECEDENCE_ORDER = [
    "HTTP_X_FORWARDED_FOR",
    "REMOTE_ADDR",
]
`),
      bad('api/settings.py', `
REST_FRAMEWORK = {
    "DEFAULT_AUTHENTICATION_CLASSES": ["rest_framework.authentication.TokenAuthentication"],
»    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {"anon": "20/minute"},
}
`),
      bad('cmd/gin/main.go', `
package main

func main() {
	r := gin.Default()
	r.POST("/login", func(c *gin.Context) {
»		if !limiter.Allow(c.ClientIP()) {
			c.AbortWithStatus(429)
			return
		}
		login(c)
	})
	r.Run(":8080")
}
`),
      bad('cmd/echo/main.go', `
package main

func main() {
	e := echo.New()
	e.Use(middleware.Logger())
»	e.Use(middleware.RateLimiter(middleware.NewRateLimiterMemoryStore(20)))
	e.POST("/login", login)
	e.Logger.Fatal(e.Start(":8080"))
}
`),
      bad('cmd/fiber/main.go', `
package main

func main() {
	app := fiber.New(fiber.Config{
		AppName:     "shop",
»		ProxyHeader: fiber.HeaderXForwardedFor,
	})
	app.Use(limiter.New())
	log.Fatal(app.Listen(":3000"))
}
`),
      bad('src/limit.js', `
const requestIp = require('request-ip');
const rateLimit = require('express-rate-limit');

app.use(rateLimit({
  windowMs: 60_000,
  max: 5,
»  keyGenerator: (req) => requestIp.getClientIp(req),
}));
`),
      bad('src/main/java/com/example/LoginFailureListener.java', `
@Component
public class LoginFailureListener implements ApplicationListener<AuthenticationFailureBadCredentialsEvent> {
    @Override
    public void onApplicationEvent(AuthenticationFailureBadCredentialsEvent e) {
»        final String xfHeader = request.getHeader("X-Forwarded-For");
        if (xfHeader == null) {
            loginAttemptService.loginFailed(request.getRemoteAddr());
        } else {
            loginAttemptService.loginFailed(xfHeader.split(",")[0]);
        }
    }
}
`),
      bad('src/main/java/com/example/Gateway.java', `
@Bean
public KeyResolver ipKeyResolver() {
»    XForwardedRemoteAddressResolver resolver = XForwardedRemoteAddressResolver.trustAll();
    return exchange -> Mono.just(resolver.resolve(exchange).getAddress().getHostAddress());
}
`),
      bad('src/util/ip.php', `
<?php
function client_ip() {
»    if (!empty($_SERVER['HTTP_CLIENT_IP'])) {
        return $_SERVER['HTTP_CLIENT_IP'];
    }
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        return $_SERVER['HTTP_X_FORWARDED_FOR'];
    }
    return $_SERVER['REMOTE_ADDR'];
}

$allowed = ['192.0.2.10', '192.0.2.11'];
if (!in_array(client_ip(), $allowed)) {
    http_response_code(403);
    exit;
}
`),
      bad('src/middleware/ip.js', `
»const getClientIp = (req) => req.headers['x-forwarded-for']?.split(',')[0].trim() || req.socket.remoteAddress;

const allowedIps = ['192.0.2.10'];

export function officeOnly(req, res, next) {
  const ip = getClientIp(req);
  if (!allowedIps.includes(ip)) return res.status(403).end();
  next();
}
`),
      bad('src/middleware/limits.js', `
function clientAddress(req) {
»  const list = req.headers['x-forwarded-for'];
  return list ? list.split(',')[0] : req.socket.remoteAddress;
}

const limiter = rateLimit({
  windowMs: 60_000,
  limit: 5,
  keyGenerator: clientAddress,
});
`),
      bad('app/security.py', `
def client_ip(request):
»    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[0]
    return request.META.get("REMOTE_ADDR")


def office_only(view):
    def inner(request):
        if client_ip(request) not in settings.ALLOWED_IPS:
            return HttpResponseForbidden()
        return view(request)
    return inner
`),
      bad('internal/web/ip.go', `
func clientIP(r *http.Request) string {
»	if fwd := r.Header.Get("X-Forwarded-For"); fwd != "" {
		return strings.Split(fwd, ",")[0]
	}
	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (s *Server) limit(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !s.visitors[clientIP(r)].Allow() {
			http.Error(w, "slow down", http.StatusTooManyRequests)
			return
		}
		next.ServeHTTP(w, r)
	})
}
`),
      bad('src/main/java/com/example/IpFilter.java', `
public class IpFilter extends OncePerRequestFilter {
    private String clientIp(HttpServletRequest request) {
»        String header = request.getHeader("X-Forwarded-For");
        if (header != null) {
            return header.split(",")[0];
        }
        return request.getRemoteAddr();
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain) throws IOException, ServletException {
        String ip = clientIp(request);
        if (!allowedIps.contains(ip)) {
            response.sendError(403);
            return;
        }
        chain.doFilter(request, response);
    }
}
`),
    ],
    good: [
      good('etc/nginx/nginx.conf', `
http {
    real_ip_header X-Forwarded-For;
    set_real_ip_from 10.0.0.0/8;
    real_ip_recursive on;
    limit_req_zone $binary_remote_addr zone=login:10m rate=5r/m;
    log_format main '$remote_addr "$http_x_forwarded_for" "$request"';
}
`),
      good('traefik.yml', `
api:
  insecure: true
entryPoints:
  web:
    address: ":80"
    forwardedHeaders:
      trustedIPs:
        - 10.0.0.0/8
`),
      good('ingress-values.yaml', `
controller:
  config:
    use-forwarded-headers: "true"
    proxy-real-ip-cidr: "10.0.0.0/8"
`),
      good('src/app.js', `
const app = express();
app.set('trust proxy', 1);
app.use(rateLimit({ windowMs: 60_000, max: 5 }));
app.use((req, res, next) => { logger.info({ from: req.headers['x-forwarded-for'] }); next(); });
`),
      good('Startup.cs', `
services.Configure<ForwardedHeadersOptions>(options =>
{
    options.ForwardedHeaders = ForwardedHeaders.XForwardedFor;
    options.KnownNetworks.Clear();
    options.KnownNetworks.Add(new IPNetwork(IPAddress.Parse("10.0.0.0"), 8));
});
`),
      good('middleware/office-only.js', `
const OFFICE_IPS = ['192.0.2.7', '192.0.2.8'];
module.exports = (req, res, next) => {
  if (!OFFICE_IPS.includes(req.socket.remoteAddress)) return res.status(403).end();
  next();
};
`),
      good('etc/nginx/conf.d/app.conf', `
server {
    location = /status {
        stub_status;
        allow 127.0.0.1;
        deny all;
    }
    location ^~ /admin/ {
        deny all;
    }
    location = /admin {
        deny all;
    }
    location / {
        proxy_pass http://127.0.0.1:3000;
    }
}
`),
      good('etc/modsecurity/modsecurity.conf', `
SecRuleEngine On
SecRequestBodyAccess On
SecRequestBodyLimitAction Reject
SecResponseBodyLimitAction ProcessPartial
`),
      good('internal/limit/limit.go', `
ip, _, _ := net.SplitHostPort(r.RemoteAddr)
if !limiters.Get(ip).Allow() {
	log.Printf("limited %s (claims %s)", ip, r.Header.Get("X-Forwarded-For"))
	http.Error(w, "slow down", http.StatusTooManyRequests)
	return
}
`),
      good('web/sites/default/settings.php', `
$settings['reverse_proxy'] = TRUE;
$settings['reverse_proxy_addresses'] = ['192.0.2.10', '192.0.2.11'];
`),
      good('haproxy/haproxy.cfg', `
frontend web
    bind :80
    acl from_office src 192.0.2.0/24
    http-request set-header X-Forwarded-For %[src]
    http-request deny if { path_beg /admin } !from_office
`),
      good('terraform/edge_ok.tf', `
resource "cloudflare_ruleset" "office_only" {
  zone_id = var.zone_id
  phase   = "http_request_firewall_custom"

  rules {
    action     = "block"
    expression = "(starts_with(lower(http.request.uri.path), \\"/admin\\") and not ip.src in {192.0.2.0/24})"
  }
  rules {
    action     = "set_config"
    expression = "http.request.uri.path eq \\"/feed\\""
  }
}
`),
      good('etc/haproxy/paths.cfg', `
frontend web
    bind :443 ssl crt /etc/haproxy/web.pem
    acl is_admin path_beg -i /admin
    acl is_health path /healthz
    http-request deny if is_admin !{ src 192.0.2.0/24 }
    use_backend health if is_health
    default_backend app
`),
      good('src/router.js', `
http.createServer((req, res) => {
  if (req.url === '/healthz') return res.end('ok');
  if (req.url === '/admin') {
    if (!signedIn(req)) { res.writeHead(401); return res.end(); }
    return adminPage(req, res);
  }
  res.writeHead(404);
  res.end();
}).listen(3000);
`),
      good('config/ok/trustedproxy.php', `
<?php
return [
    'proxies' => ['192.0.2.10'],
];
`),
      good('src/visits.js', `
app.use(async (req, res, next) => {
  const ip = req.headers['x-forwarded-for'] || req.socket.remoteAddress;
  await db.insert('visits', { ip, path: req.path });
  logger.info(\`visit from \${ip}\`);
  next();
});
`),
      good('src/place.js', `
export function place(req) {
  const ip = req.headers['x-forwarded-for'];
  const { country } = geoip.lookup(ip) ?? {};
  return allowedCountries.includes(country) ? country : 'US';
}
`),
      good('app/last_hop.py', `
def client_ip(request):
    return request.headers.get("X-Forwarded-For", "").split(",")[-1].strip()


async def limit(request):
    ip = client_ip(request)
    return await redis.incr(f"rate:{ip}")
`),
      good('integration/fixtures/entrypoints.toml', `
[entryPoints.web]
  address = ":80"
  [entryPoints.web.forwardedHeaders]
    insecure = true
`),
      good('cmd/api/plain.go', `
package main

func routes() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.RequestID)
	r.Use(httprate.LimitByIP(100, time.Minute))
	r.Post("/login", login)
	return r
}
`),
      good('app/limits.py', `
from flask import Flask
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address

app = Flask(__name__)
limiter = Limiter(get_remote_address, app=app, default_limits=["200 per day"])
`),
      good('shop/axes_ok.py', `
AXES_FAILURE_LIMIT = 5
AXES_IPWARE_PROXY_COUNT = 1
AXES_IPWARE_META_PRECEDENCE_ORDER = [
    "HTTP_X_FORWARDED_FOR",
    "REMOTE_ADDR",
]
`),
      good('api/settings_ok.py', `
REST_FRAMEWORK = {
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.AnonRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {"anon": "20/minute"},
    "NUM_PROXIES": 1,
}
`),
      good('api/settings_user.py', `
REST_FRAMEWORK = {
    "DEFAULT_THROTTLE_CLASSES": [
        "rest_framework.throttling.UserRateThrottle",
    ],
    "DEFAULT_THROTTLE_RATES": {"user": "2000/day"},
}
`),
      good('cmd/gin/safe.go', `
package main

func main() {
	r := gin.Default()
	r.SetTrustedProxies([]string{"10.0.0.5"})
	r.POST("/login", func(c *gin.Context) {
		if !limiter.Allow(c.ClientIP()) {
			c.AbortWithStatus(429)
			return
		}
		login(c)
	})
	r.Run(":8080")
}
`),
      good('cmd/echo/safe.go', `
package main

func main() {
	e := echo.New()
	e.IPExtractor = echo.ExtractIPDirect()
	e.Use(middleware.RateLimiter(middleware.NewRateLimiterMemoryStore(20)))
	e.Logger.Fatal(e.Start(":8080"))
}
`),
      good('cmd/fiber/safe.go', `
package main

func main() {
	app := fiber.New(fiber.Config{
		ProxyHeader:             fiber.HeaderXForwardedFor,
		EnableTrustedProxyCheck: true,
		TrustedProxies:          []string{"10.0.0.5"},
	})
	app.Use(limiter.New())
	log.Fatal(app.Listen(":3000"))
}
`),
      good('src/main/java/com/example/GatewayOk.java', `
@Bean
public KeyResolver ipKeyResolver() {
    XForwardedRemoteAddressResolver resolver = XForwardedRemoteAddressResolver.maxTrustedIndex(1);
    return exchange -> Mono.just(resolver.resolve(exchange).getAddress().getHostAddress());
}
`),
      good('src/util/log.php', `
<?php
function client_ip() {
    if (!empty($_SERVER['HTTP_X_FORWARDED_FOR'])) {
        return $_SERVER['HTTP_X_FORWARDED_FOR'];
    }
    return $_SERVER['REMOTE_ADDR'];
}

error_log('visit from ' . client_ip());
`),
      good('app/security_ok.py', `
def client_ip(request):
    forwarded = request.META.get("HTTP_X_FORWARDED_FOR")
    if forwarded:
        return forwarded.split(",")[-1].strip()
    return request.META.get("REMOTE_ADDR")


def office_only(view):
    def inner(request):
        if client_ip(request) not in settings.ALLOWED_IPS:
            return HttpResponseForbidden()
        return view(request)
    return inner
`),
      good('src/audit.js', `
function clientAddress(req) {
  const list = req.headers['x-forwarded-for'];
  return list ? list.split(',')[0] : req.socket.remoteAddress;
}

app.post('/orders', (req, res) => {
  audit.write({ who: req.user.id, from: clientAddress(req) });
  res.end();
});
`),
    ],
  },

  'colosseum-f-028': {
    bad: [
      bad('etc/modsecurity/modsecurity.conf', `
# -- Rule engine initialization ----------------------------------------------
»SecRuleEngine DetectionOnly
SecRequestBodyAccess On
SecRequestBodyLimit 13107200
`),
      bad('etc/nginx/conf.d/shop.conf', `
server {
    server_name shop.example.com;
    modsecurity on;
    location /checkout/ {
»        modsecurity off;
        proxy_pass http://127.0.0.1:8080;
    }
}
`),
      bad('docker-compose.yml', `
services:
  waf:
    image: owasp/modsecurity-crs:4-nginx
    environment:
      BACKEND: http://app:3000
»      MODSEC_RULE_ENGINE: DetectionOnly
`),
      bad('waf.tf', `
resource "aws_wafv2_web_acl" "site" {
  rule {
    name     = "common"
    priority = 1
»    override_action {
      count {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
      }
    }
  }
}
`),
      bad('template.yaml', `
SiteFirewall:
  Type: AWS::WAFv2::WebACL
  Properties:
    Rules:
      - Name: known-bad-inputs
        Priority: 2
»        OverrideAction:
          Count: {}
`),
      bad('azure.tf', `
resource "azurerm_web_application_firewall_policy" "site" {
  name                = "site-waf"
  resource_group_name = azurerm_resource_group.site.name
  policy_settings {
    enabled = true
»    mode    = "Detection"
  }
}
`),
      bad('cloudflare.tf', `
resource "cloudflare_zone_settings_override" "site" {
  zone_id = var.zone_id
  settings {
»    security_level = "essentially_off"
    ssl            = "strict"
  }
}
`),
      bad('armor.tf', `
resource "google_compute_security_policy" "edge" {
  name = "edge"
  rule {
    action   = "deny(403)"
    priority = 1000
»    preview  = true
    match {
      expr { expression = "evaluatePreconfiguredWaf('sqli-v33-stable')" }
    }
  }
}
`),
      bad('k8s/ingress.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
»    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
    nginx.ingress.kubernetes.io/enable-owasp-core-rules: "true"
spec:
  ingressClassName: nginx
`),
      bad('rules.tf', `
resource "aws_wafv2_rule_group" "own" {
  rule {
    name     = "login-guard"
    priority = 5
»    action {
      count {}
    }
    statement { rate_based_statement { limit = 300 } }
  }
}
`),
      bad('cloudflare-rules.tf', `
resource "cloudflare_ruleset" "managed" {
  zone_id = var.zone_id
  kind    = "zone"
  phase   = "http_request_firewall_managed"
  rules {
    action = "execute"
    action_parameters {
      id = var.managed_ruleset
      overrides {
»        action = "log"
      }
    }
  }
}
`),
      bad('infra/rules.yaml', `
Rules:
  - Name: known-injections
    Priority: 1
»    Action:
      Count: {}
    Statement:
      SqliMatchStatement:
        FieldToMatch: { Body: {} }
        TextTransformations: [{ Priority: 0, Type: URL_DECODE }]
`),
      bad('armor.tf', `
rule {
  action   = "deny(403)"
  priority = 1000
»  preview  = true
  match {
    expr { expression = "evaluatePreconfiguredExpr('sqli-v33-stable')" }
  }
}
`),
      bad('scripts/gateway.sh', `
#!/bin/sh
»az network application-gateway waf-config set --enabled false --gateway-name shop-gw -g shop
echo done
`),
      bad('policy.tf', `
resource "azurerm_web_application_firewall_policy" "shop" {
  name = "shop"
»  policy_settings {
    enabled = false
    mode    = "Prevention"
  }
}
`),
      bad('scripts/zone.sh', `
»curl -X PATCH "$CF_API/zones/$ZONE/settings/waf" \\
  -H "Authorization: Bearer $CF_TOKEN" \\
  --data '{"value":"off"}'
`),
      bad('zone.tf', `
resource "cloudflare_zone_setting" "level" {
  zone_id    = var.zone_id
  setting_id = "security_level"
»  value      = "essentially_off"
}
`),
      bad('terraform/waf_classic.tf', `
resource "aws_wafregional_web_acl" "main" {
  name        = "main"
  metric_name = "main"

  default_action {
    type = "ALLOW"
  }

  rule {
»    action {
      type = "COUNT"
    }
    priority = 1
    rule_id  = aws_wafregional_rule.sql_injection.id
  }
}
`),
      bad('terraform/cloudflare_waf.tf', `
resource "cloudflare_ruleset" "managed" {
  zone_id = var.zone_id
  name    = "Managed rules"
  kind    = "zone"
  phase   = "http_request_firewall_managed"

  rules {
    action     = "execute"
    expression = "true"
»    enabled    = false
    action_parameters {
      id = var.managed_ruleset_id
    }
  }
}
`),
      bad('terraform/appsec.tf', `
resource "akamai_appsec_attack_group" "sql" {
  config_id           = local.config_id
  security_policy_id  = local.policy_id
  attack_group        = "SQL"
»  attack_group_action = "alert"
}
`),
      bad('etc/nginx/conf.d/shop.conf', `
server {
    listen 443 ssl;
    server_name shop.example.com;
»    app_protect_enable off;
    location / {
        proxy_pass http://127.0.0.1:8080;
    }
}
`),
      bad('k8s/shop-ingress.yaml', `
apiVersion: networking.k8s.io/v1
kind: Ingress
metadata:
  name: shop
  annotations:
»    nginx.ingress.kubernetes.io/enable-modsecurity: "false"
spec:
  ingressClassName: nginx
`),
      bad('docker-compose.yml', `
services:
  waf:
    image: owasp/modsecurity-crs:nginx-alpine
    environment:
      BACKEND: http://app:3000
»      MODSEC_RULE_ENGINE: DetectionOnly
    ports:
      - "80:8080"
`),
      bad('bunkerweb/compose.yml', `
services:
  bunkerweb:
    image: bunkerity/bunkerweb:1.5.10
    environment:
      SERVER_NAME: www.example.com
»      USE_MODSECURITY: "no"
`),
      bad('wp-config.php', `
<?php
define('DB_NAME', 'shop');
»define('WFWAF_ENABLED', false);
require_once ABSPATH . 'wp-settings.php';
`),
      bad('azure/waf.bicep', `
resource policy 'Microsoft.Network/ApplicationGatewayWebApplicationFirewallPolicies@2023-09-01' = {
  name: 'shop-waf'
  location: location
  properties: {
    policySettings: {
      state: 'Enabled'
»      mode: 'Detection'
    }
  }
}
`),
      bad('cloudflare/page.tf', `
resource "cloudflare_page_rule" "api" {
  zone_id = var.zone
  target  = "example.com/api/*"
  actions {
»    disable_security = true
  }
}
`),
      bad('sigsci/site.tf', `
resource "sigsci_site" "shop" {
  short_name  = "shop"
»  agent_level = "log"
}
`),
      bad('traefik/dynamic.yml', `
http:
  middlewares:
    waf:
      plugin:
        coraza:
          directives:
»            - SecRuleEngine DetectionOnly
            - SecRequestBodyAccess On
`),
      bad('roles/waf/tasks/main.yml', `
- name: Turn the firewall to watching
  ansible.builtin.lineinfile:
    path: /etc/modsecurity/modsecurity.conf
    regexp: '^SecRuleEngine'
»    line: 'SecRuleEngine DetectionOnly'
`),
      bad('armor/policy.yaml', `
name: shop-armor
rules:
  - action: deny(403)
    priority: 1000
»    preview: true
    match:
      expr:
        expression: evaluatePreconfiguredExpr('sqli-v33-stable')
`),
    ],
    good: [
      good('etc/modsecurity/modsecurity.conf', `
# Change SecRuleEngine DetectionOnly to On once tuned
SecRuleEngine On
SecRequestBodyAccess On
SecRuleRemoveById 942100
`),
      good('waf.tf', `
resource "aws_wafv2_web_acl" "site" {
  rule {
    name     = "common"
    priority = 1
    override_action {
      none {}
    }
    statement {
      managed_rule_group_statement {
        name        = "AWSManagedRulesCommonRuleSet"
        vendor_name = "AWS"
        rule_action_override {
          name = "SizeRestrictions_BODY"
          action_to_use {
            count {}
          }
        }
      }
    }
  }
}
`),
      good('azure.tf', `
resource "azurerm_web_application_firewall_policy" "site" {
  policy_settings {
    enabled = true
    mode    = "Prevention"
  }
}
`),
      good('k8s/ingress.yaml', `
metadata:
  annotations:
    nginx.ingress.kubernetes.io/enable-modsecurity: "true"
    nginx.ingress.kubernetes.io/modsecurity-snippet: |
      SecRuleEngine On
      Include /etc/nginx/owasp-modsecurity-crs/nginx-modsecurity.conf
`),
      good('camera.yaml', `
detector:
  mode: "Detection"
  model: yolo
  preview: true
`),
      good('scripts/gateway.sh', `
#!/bin/sh
az network application-gateway waf-config set --enabled true --firewall-mode Prevention --gateway-name shop-gw -g shop
`),
      good('policy.tf', `
resource "azurerm_web_application_firewall_policy" "shop" {
  name = "shop"
  policy_settings {
    enabled = true
    mode    = "Prevention"
  }
}
`),
      good('terraform/cloudflare_tuned.tf', `
resource "cloudflare_ruleset" "managed" {
  zone_id = var.zone_id
  phase   = "http_request_firewall_managed"

  rules {
    action     = "execute"
    expression = "true"
    enabled    = true
    action_parameters {
      id = var.managed_ruleset_id
      overrides {
        rules {
          id      = var.noisy_rule_id
          enabled = false
        }
      }
    }
  }
}
`),
      good('bunkerweb/ok-compose.yml', `
services:
  bunkerweb:
    image: bunkerity/bunkerweb:1.5.10
    environment:
      SERVER_NAME: www.example.com
      USE_MODSECURITY: "yes"
      SECURITY_MODE: block
`),
      good('ok/wp-config.php', `
<?php
define('DB_NAME', 'shop');
define('WFWAF_ENABLED', true);
`),
      good('sigsci/ok.tf', `
resource "sigsci_site" "shop" {
  short_name  = "shop"
  agent_level = "block"
}
`),
      good('web/preview.yaml', `
name: storybook
preview: true
port: 6006
`),
    ],
  },

  'colosseum-f-029': {
    bad: [
      bad('controllers/auth.js', `
exports.forgotPassword = async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  const resetToken = user.createPasswordResetToken();
  await user.save({ validateBeforeSave: false });
»  const resetURL = \`\${req.protocol}://\${req.get('host')}/api/users/resetPassword/\${resetToken}\`;
  await sendEmail({ to: user.email, subject: 'Reset your password', text: resetURL });
  res.json({ ok: true });
};
`),
      bad('forgot.php', `
<?php
$token = bin2hex(random_bytes(32));
save_token($email, $token);
»$link = "https://" . $_SERVER['HTTP_HOST'] . "/reset.php?token=" . $token;
mail($email, 'Reset your password', $link);
`),
      bad('src/main/java/com/example/AuthController.java', `
@PostMapping("/user/resetPassword")
public GenericResponse resetPassword(HttpServletRequest request, @RequestParam("email") String email) {
    String token = UUID.randomUUID().toString();
    userService.createPasswordResetToken(email, token);
»    String appUrl = "https://" + request.getServerName() + request.getContextPath();
    mailSender.send(mail(email, "Reset", appUrl + "/user/changePassword?reset=1&token=" + token));
    return new GenericResponse("sent");
}
`),
      bad('invite.go', `
func invite(w http.ResponseWriter, r *http.Request) {
	token := newToken()
»	link := fmt.Sprintf("https://%s/invite?token=%s", r.Host, token)
	sendMail(r.FormValue("email"), link)
}
`),
      bad('shop/settings.py', `
DEBUG = False
SECRET_KEY = os.environ['SECRET_KEY']
»ALLOWED_HOSTS = ['*']
INSTALLED_APPS = ['django.contrib.auth']
`),
      bad('shop/views.py', `
from django.views.decorators.cache import cache_page

@login_required
»@cache_page(60 * 15)
def orders(request):
    return render(request, 'orders.html', {'orders': request.user.orders.all()})
`),
      bad('routes/account.js', `
router.get('/account', requireLogin, async (req, res) => {
  const orders = await Order.find({ user: req.user.id });
»  res.set('Cache-Control', 'public, max-age=300');
  res.render('account', { orders });
});
`),
      bad('etc/nginx/conf.d/cache.conf', `
proxy_cache_path /var/cache/nginx keys_zone=site:50m;
server {
    location / {
        proxy_cache site;
        proxy_cache_valid 200 10m;
»        proxy_ignore_headers Cache-Control Expires Set-Cookie;
        proxy_pass http://app;
    }
}
`),
      bad('etc/nginx/conf.d/static-cache.conf', `
location / {
    proxy_cache site;
»    proxy_cache_key "$scheme$host$uri";
    proxy_cache_valid 200 5m;
    proxy_pass http://app;
}
`),
      bad('app/reset.py', `
@app.post("/forgot")
def forgot():
    token = new_token(request.form["email"])
»    host = request.headers.get("X-Forwarded-Host", request.host)
    link = f"https://{host}/reset?token={token}"
    send_mail(request.form["email"], link)
    return "", 204
`),
      bad('routes/home.js', `
app.get('/', (req, res) => {
»  const host = req.headers['x-forwarded-host'] || 'www.example.com';
  res.set('Cache-Control', 'public, max-age=600');
  res.send(\`<!doctype html><script src="https://\${host}/app.js"></script>\`);
});
`),
      bad('etc/varnish/default.vcl', `
»sub vcl_hash {
    hash_data(req.url);
    return (lookup);
}
`),
      bad('app/Http/Controllers/ForgotController.php', `
$token = Str::random(60);
»$url = 'https://' . $request->getHost() . '/password/reset/' . $token;
Mail::to($user)->send(new ResetMail($url));
`),
      bad('server/layout.js', `
app.use((req, res, next) => {
»  res.locals.base = 'https://' + (req.headers['x-forwarded-host'] || 'www.example.com');
  next();
});
app.get('/', (req, res) => res.send('<script src="' + res.locals.base + '/app.js"></script>'));
`),
      bad('app/services/reset_mail.rb', `
»link = "https://#{request.host}/password/edit?token=#{token}"
UserMailer.with(user: user, link: link).reset.deliver_later
`),
      bad('app/auth/email.py', `
from flask import render_template, url_for
from flask_mail import Message

def send_reset(user):
    token = user.reset_token()
»    link = url_for("auth.reset_password", token=token, _external=True)
    msg = Message("Reset your password", recipients=[user.email])
    msg.body = render_template("reset.txt", link=link)
    mail.send(msg)
`),
      bad('nginx/conf.d/cache.conf', `
server {
    location / {
        proxy_cache pages;
»        proxy_cache_key $uri;
        proxy_pass http://app;
    }
}
`),
      bad('nginx/conf.d/cache2.conf', `
server {
    location / {
        proxy_cache pages;
»        proxy_ignore_headers Cache-Control Set-Cookie;
        proxy_cache_valid 200 10m;
        proxy_pass http://app;
    }
}
`),
      bad('templates/email/reset.html', `
<p>Hello {{ user.first_name }},</p>
<p>Choose a new password here:</p>
»<a href="https://{{ request.get_host }}/reset/{{ token }}/">Reset</a>
`),
      bad('src/Controller/ResetPasswordController.php', `
<?php
class ResetPasswordController extends AbstractController {
    public function request(MailerInterface $mailer, User $user, string $token): Response {
»        $link = $this->generateUrl('app_reset_password', ['token' => $token], UrlGeneratorInterface::ABSOLUTE_URL);
        $mailer->send((new Email())->to($user->getEmail())->text($link));
        return $this->redirectToRoute('app_check_email');
    }
}
`),
      bad('src/main/java/com/example/PasswordController.java', `
@PostMapping("/user/forgot-password")
public ResponseEntity<Void> forgot(@RequestParam String email) {
    users.findByEmail(email).ifPresent(user -> {
        String token = tokens.create(user);
»        String url = ServletUriComponentsBuilder.fromCurrentContextPath().path("/user/changePassword").queryParam("token", token).toUriString();
        mailer.send(user.getEmail(), "New password", url);
    });
    return ResponseEntity.noContent().build();
}
`),
      bad('app/api/team/route.ts', `
export async function POST(req: Request) {
  const { email } = await req.json();
  const token = crypto.randomUUID();
»  const host = (await headers()).get('host');
  await sendInvite(email, \`https://\${host}/join?token=\${token}\`);
  return Response.json({ ok: true });
}
`),
      bad('team/routes.py', `
@bp.post("/members")
def add_member():
    member = Member.create(team=g.team, email=request.form["email"])
»    link = request.host_url + "welcome/" + member.token
    mail.send(to=member.email, subject="Your team is waiting", body=render_template("welcome.txt", link=link))
    return redirect(url_for("team.show"))
`),
      bad('account/index.php', `
<?php
session_start();
$user = $db->findUser($_SESSION['user_id']);
»header('Cache-Control: public, max-age=900');
require 'account.view.php';
`),
      bad('internal/web/account.go', `
func (h *Handler) Account(w http.ResponseWriter, r *http.Request) {
	user := h.sessions.CurrentUser(r)
»	w.Header().Set("Cache-Control", "public, max-age=300")
	h.render(w, "account.html", user)
}
`),
      bad('app/views.py', `
from flask import Blueprint, make_response, render_template
from flask_login import current_user, login_required

pages = Blueprint("pages", __name__)


@pages.route("/account")
@login_required
def account():
    page = render_template("account.html", user=current_user)
    response = make_response(page)
»    response.headers["Cache-Control"] = "public, max-age=300"
    return response
`),
      bad('src/routes/orders.ts', `
import { Router } from 'express';
import { orders } from '../db';

const router = Router();

router.get('/orders', async (req, res) => {
»  res.setHeader('Cache-Control', 'public, s-maxage=120');
  const list = await orders.find({ owner: req.user.id });
  res.json(list);
});

export default router;
`),
      bad('app/controllers/profiles_controller.rb', `
class ProfilesController < ApplicationController
  before_action :authenticate_user!

  def show
    @profile = Profile.find(params[:id])
»    expires_in 10.minutes, public: true
  end
end
`),
      bad('shop/views.py', `
from django.shortcuts import render
from django.views.decorators.cache import cache_control


»@cache_control(public=True, max_age=600)
def basket(request):
    lines = request.user.basket.lines.all()
    return render(request, "basket.html", {"lines": lines})
`),
      bad('app/controllers/invoices_controller.rb', `
class InvoicesController < ApplicationController
  before_action :authenticate_user!

  def index
»    expires_in 5.minutes, public: true
    @invoices = Invoice.where(account_id: session[:account_id])
  end
end
`),
    ],
    good: [
      good('controllers/auth.js', `
exports.forgotPassword = async (req, res) => {
  const user = await User.findOne({ email: req.body.email });
  const resetToken = user.createPasswordResetToken();
  const resetURL = \`\${config.siteUrl}/api/users/resetPassword/\${resetToken}\`;
  await sendEmail({ to: user.email, subject: 'Reset your password', text: resetURL });
  logger.info(\`asked on \${req.protocol}://\${req.get('host')}\${req.originalUrl}\`);
};
`),
      good('shop/settings.py', `
DEBUG = False
ALLOWED_HOSTS = ['www.example.com', 'shop.example.com']
USE_X_FORWARDED_HOST = False
`),
      good('shop/views.py', `
@login_required
@vary_on_cookie
@cache_page(60 * 15)
def orders(request):
    return render(request, 'orders.html')


@cache_page(60 * 60)
def about(request):
    return render(request, 'about.html')
`),
      good('routes/account.js', `
router.get('/account', requireLogin, async (req, res) => {
  const orders = await Order.find({ user: req.user.id });
  res.set('Cache-Control', 'private, no-store');
  res.render('account', { orders });
});
`),
      good('etc/nginx/conf.d/cache.conf', `
location / {
    proxy_cache site;
    proxy_cache_key "$scheme$host$request_uri";
    proxy_cache_bypass $cookie_session;
    proxy_no_cache $cookie_session;
    proxy_ignore_headers Cache-Control Expires;
    proxy_pass http://app;
}
`),
      good('etc/varnish/default.vcl', `
sub vcl_hash {
    hash_data(req.url);
    hash_data(req.http.host);
    return (lookup);
}
`),
      good('routes/home.js', `
app.get('/', (req, res) => {
  log.info({ via: req.headers['x-forwarded-host'] });
  res.send(\`<!doctype html><script src="\${SITE}/app.js"></script>\`);
});
`),
      good('app/Http/Controllers/ForgotController.php', `
$token = Str::random(60);
$url = config('app.url') . '/password/reset/' . $token;
Log::info('reset asked at ' . $request->getHost());
Mail::to($user)->send(new ResetMail($url));
`),
      good('app/auth/links.py', `
app.config["SERVER_NAME"] = "www.example.com"

def send_reset(user):
    link = url_for("auth.reset_password", token=user.reset_token(), _external=True)
    mail.send(Message("Reset", recipients=[user.email], body=link))
`),
      good('app/feed.py', `
def feed():
    logo = url_for("static", filename="logo.png", _external=True)
    page = url_for("shop.item", code=item.code, _external=True)
    return render_template("feed.xml", logo=logo, page=page)
`),
      good('templates/page/share.html', `
<p>Our address: https://{{ request.get_host }}/shop/{{ item.code }}</p>
<a href="{{ url('app_reset_password', {token: token}) }}">Reset</a>
{# TRUSTED_HOSTS is set in the settings #}
{% set names = config.trusted_hosts %}
`),
      good('src/Controller/ShopController.php', `
<?php
class ShopController extends AbstractController {
    public function feed(): Response {
        $link = $this->generateUrl('app_item', ['code' => 'A1'], UrlGeneratorInterface::ABSOLUTE_URL);
        return $this->render('feed.xml.twig', ['link' => $link]);
    }
}
`),
      good('internal/web/assets.go', `
func (h *Handler) Asset(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
	http.ServeContent(w, r, r.URL.Path, h.built, h.open(r.URL.Path))
}
`),
      good('src/oauth.js', `
app.get('/auth/callback', async (req, res) => {
  const redirectUri = \`\${req.protocol}://\${req.get('host')}/auth/callback\`;
  req.session.tokens = await client.callback(redirectUri, client.callbackParams(req));
  res.redirect('/');
});
`),
      good('app/views.py', `
from flask import Blueprint, make_response, render_template, send_file
from flask_login import current_user, login_required

pages = Blueprint("pages", __name__)


@pages.route("/account")
@login_required
def account():
    return render_template("account.html", user=current_user)


@pages.route("/logo.png")
def logo():
    response = make_response(send_file("static/logo.png"))
    response.headers["Cache-Control"] = "public, max-age=86400"
    return response
`),
      good('src/main/java/com/example/web/PageController.java', `
@RestController
public class PageController {
    @GetMapping("/me")
    public UserView me(HttpServletRequest request) {
        return users.view(request.getSession().getAttribute("userId"));
    }

    @GetMapping("/opening-hours")
    public ResponseEntity<Hours> hours() {
        return ResponseEntity.ok().header("Cache-Control", "public, max-age=3600").body(hours.today());
    }
}
`),
      good('app/controllers/tags_controller.rb', `
class TagsController < ApplicationController
  before_action :authenticate_user!, only: :follow
  before_action :set_tag

  def show
    expires_in(15.seconds, public: true, stale_if_error: 1.hour) unless user_signed_in?
    @followed = current_user&.follows?(@tag)
  end

  def follow
    current_user.follow(@tag)
    redirect_to tag_path(@tag)
  end
end
`),
      good('app/controllers/company_controller.rb', `
class CompanyController < ApplicationController
  skip_before_action :authenticate_user!

  def show
    expires_in 10.minutes, public: true
    render json: Company.public_card
  end
end
`),
    ],
  },

  'colosseum-f-030': {
    bad: [
      bad('webpack.config.js', `
module.exports = {
  devServer: {
    port: 3000,
»    allowedHosts: 'all',
    hot: true,
  },
};
`),
      bad('vite.config.ts', `
export default defineConfig({
  server: {
    host: true,
»    allowedHosts: true,
  },
});
`),
      bad('.env.development', `
PORT=3000
»DANGEROUSLY_DISABLE_HOST_CHECK=true
`),
      bad('src/server.ts', `
const transport = new StreamableHTTPServerTransport({
  sessionIdGenerator: () => randomUUID(),
»  enableDnsRebindingProtection: false,
});
`),
      bad('agent/server.js', `
const app = express();
»app.use(cors());
app.get('/files', (req, res) => res.json(listFiles(req.query.dir)));
app.listen(4747, '127.0.0.1', () => console.log('agent ready'));
`),
      bad('helper/main.py', `
app = FastAPI()
»app.add_middleware(CORSMiddleware, allow_origins=["*"], allow_methods=["*"])

@app.post("/run")
def run(job: Job):
    return start(job)

if __name__ == "__main__":
    uvicorn.run(app, host="127.0.0.1", port=8765)
`),
      bad('extension/bridge.js', `
const { WebSocketServer } = require('ws');
»const wss = new WebSocketServer({ host: '127.0.0.1', port: 9100 });
wss.on('connection', (ws) => {
  ws.on('message', (m) => ws.send(JSON.stringify(runCommand(JSON.parse(m)))));
});
`),
      bad('scripts/open-dashboard.sh', `
#!/bin/sh
»kubectl proxy --address=127.0.0.1 --accept-hosts='.*' --port=8001 &
open http://127.0.0.1:8001/
`),
      bad('compose.yaml', `
services:
  ollama:
    image: ollama/ollama:0.9.0
    ports: ["127.0.0.1:11434:11434"]
    environment:
»      OLLAMA_ORIGINS: "*"
`),
      bad('jupyter_server_config.py', `
c = get_config()
c.ServerApp.ip = '127.0.0.1'
»c.ServerApp.allow_origin = '*'
`),
      bad('src/test/java/com/example/BrowserFactory.java', `
ChromeOptions options = new ChromeOptions();
»options.addArguments("--remote-allow-origins=*");
return new ChromeDriver(options);
`),
      bad('tools/preview.py', `
app = Flask(__name__)
»CORS(app)

@app.route("/open")
def open_file():
    return Path(request.args["path"]).read_text()

app.run(port=5055)
`),
      bad('vite.config.ts', `
export default defineConfig({
  server: {
    port: 5173,
»    cors: true,
  },
});
`),
      bad('webpack.dev.config.js', `
module.exports = {
  devServer: {
    port: 3000,
»    headers: { 'Access-Control-Allow-Origin': '*' },
  },
};
`),
      bad('Bridge.cs', `
listener.Prefixes.Add("http://localhost:8123/");
listener.Start();
var ctx = listener.GetContext();
»ctx.Response.AppendHeader("Access-Control-Allow-Origin", "*");
Write(ctx.Response, ReadSettings());
`),
      bad('elasticsearch.yml', `
network.host: 127.0.0.1
http.cors.enabled: true
»http.cors.allow-origin: "*"
`),
      bad('scripts/inspect.sh', `
#!/bin/sh
»DANGEROUSLY_OMIT_AUTH=true npx @modelcontextprotocol/inspector node dist/index.js
`),
      bad('agent/open.js', `
const app = express();
»app.use(cors({ origin: '*' }));
app.post('/open', (req, res) => { openFile(req.body.path); res.end(); });
app.listen(3939, 'localhost');
`),
      bad('chain/docker-compose.yml', `
services:
  geth:
    image: ethereum/client-go:v1.14.11
»    command: --http --http.addr 0.0.0.0 --http.api eth,net,web3,personal --http.vhosts=* --http.corsdomain=*
    ports:
      - "8545:8545"
`),
      bad('transmission/settings.json', `
{
  "rpc-enabled": true,
  "rpc-port": 9091,
»  "rpc-host-whitelist-enabled": false,
  "rpc-whitelist-enabled": false
}
`),
      bad('config/qBittorrent.conf', `
[Preferences]
WebUI\\Port=8080
»WebUI\\HostHeaderValidation=false
WebUI\\CSRFProtection=false
`),
      bad('ipfs/init.sh', `
#!/bin/sh
ipfs init --profile server
»ipfs config --json API.HTTPHeaders.Access-Control-Allow-Origin '["*"]'
ipfs daemon
`),
      bad('.streamlit/config.toml', `
[server]
port = 8501
»enableCORS = false
enableXsrfProtection = false
`),
      bad('scripts/notebook.sh', `
#!/bin/sh
»jupyter lab --ip=0.0.0.0 --ServerApp.token='' --ServerApp.allow_origin='*' --ServerApp.disable_check_xsrf=True
`),
      bad('mcp/server.ts', `
const app = express();
»app.use(cors({ origin: '*' }));
app.post('/mcp', async (req, res) => {
  await transport.handleRequest(req, res, req.body);
});
app.listen(3333, '127.0.0.1');
`),
      bad('agent/socket.go', `
var upgrader = websocket.Upgrader{
»	CheckOrigin: func(r *http.Request) bool {
		return true
	},
}

func main() {
	http.HandleFunc("/ws", serveSocket)
	log.Fatal(http.ListenAndServe("127.0.0.1:7788", nil))
}
`),
      bad('agent/accept.go', `
func handle(w http.ResponseWriter, r *http.Request) {
»	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	defer conn.CloseNow()
	run(conn)
}

func main() {
	http.HandleFunc("/", handle)
	log.Fatal(http.ListenAndServe("localhost:9001", nil))
}
`),
      bad('helper/sockets.py', `
class Commands(tornado.websocket.WebSocketHandler):
»    def check_origin(self, origin):
        return True

    def on_message(self, message):
        self.write_message(run(message))


app = tornado.web.Application([(r"/ws", Commands)])
app.listen(8765, address="127.0.0.1")
`),
      bad('helper/bridge.js', `
const server = http.createServer();
»const io = new Server(server, { cors: { origin: '*' } });
io.on('connection', (socket) => socket.on('print', (job) => printer.send(job)));
server.listen(4555, '127.0.0.1');
`),
      bad('docs/local-model.md', `
## Use the model from the browser plugin

Start the model so that the plugin can reach it:

\`\`\`bash
»OLLAMA_ORIGINS=* ollama serve
\`\`\`
`),
    ],
    good: [
      good('webpack.config.js', `
module.exports = {
  devServer: {
    port: 3000,
    allowedHosts: ['dev.example.com'],
    hot: true,
  },
};
`),
      good('agent/server.js', `
const app = express();
app.use(cors({ origin: 'https://app.example.com' }));
app.get('/files', (req, res) => res.json(listFiles(req.query.dir)));
app.listen(4747, '127.0.0.1');
`),
      good('api/server.js', `
const app = express();
app.use(cors());
app.get('/public/prices', prices);
app.listen(process.env.PORT);
`),
      good('extension/bridge.js', `
const { WebSocketServer } = require('ws');
const wss = new WebSocketServer({
  host: '127.0.0.1', port: 9100,
  verifyClient: ({ origin }) => origin === 'https://app.example.com',
});
`),
      good('compose.yaml', `
services:
  ollama:
    image: ollama/ollama:0.9.0
    environment:
      OLLAMA_ORIGINS: "https://app.example.com"
`),
      good('vite.config.ts', `
export default defineConfig({
  server: {
    port: 5173,
    cors: { origin: 'https://admin.example.com' },
  },
});
`),
      good('elasticsearch.yml', `
network.host: 127.0.0.1
http.cors.enabled: true
http.cors.allow-origin: "https://search.example.com"
`),
      good('chain/ok-compose.yml', `
services:
  geth:
    image: ethereum/client-go:v1.14.11
    command: --http --http.addr 0.0.0.0 --http.api eth,net,web3 --http.vhosts=geth,localhost --http.corsdomain=https://app.example.com
`),
      good('transmission/ok.json', `
{
  "rpc-enabled": true,
  "rpc-host-whitelist": "nas.example.com",
  "rpc-host-whitelist-enabled": true
}
`),
      good('.streamlit/ok/config.toml', `
[server]
port = 8501
enableCORS = false
maxUploadSize = 50
`),
      good('docs/local-model-ok.md', `
## Use the model from the browser plugin

\`\`\`bash
OLLAMA_ORIGINS=https://chat.example.com ollama serve
\`\`\`

Never start it like this, every page could then use it:

    OLLAMA_ORIGINS=* ollama serve
`),
      good('agent/socket_ok.go', `
var upgrader = websocket.Upgrader{
	CheckOrigin: func(r *http.Request) bool {
		return r.Header.Get("Origin") == "https://app.example.com"
	},
}

func main() {
	log.Fatal(http.ListenAndServe("127.0.0.1:7788", nil))
}
`),
    ],
  },

  'colosseum-f-031': {
    bad: [
      bad('public/js/register.js', `
if ('serviceWorker' in navigator) {
  const params = new URLSearchParams(location.search);
  const file = params.get('sw') || '/sw.js';
»  navigator.serviceWorker.register(file);
}
`),
      bad('public/sw.js', `
self.addEventListener('install', () => self.skipWaiting());
»importScripts(new URL(self.location).searchParams.get('lib'));
`),
      bad('public/push-worker.js', `
»importScripts('https://cdn.push-vendor.example/sdk/worker.js');
self.addEventListener('push', (event) => {
  event.waitUntil(self.registration.showNotification(event.data.text()));
});
`),
      bad('etc/nginx/conf.d/app.conf', `
location /static/ {
    root /srv/app;
»    add_header Service-Worker-Allowed /;
}
`),
      bad('static/service-worker.js', `
const CACHE = 'site-v3';
self.addEventListener('fetch', (event) => {
  event.respondWith(
    caches.open(CACHE).then(async (cache) => {
      const response = await fetch(event.request);
»      cache.put(event.request, response.clone());
      return response;
    }).catch(() => caches.match(event.request)),
  );
});
`),
      bad('src/sw.ts', `
import { registerRoute } from 'workbox-routing';
import { StaleWhileRevalidate } from 'workbox-strategies';

»registerRoute(
  ({ url }) => url.pathname.startsWith('/api/'),
  new StaleWhileRevalidate({ cacheName: 'api' }),
);
`),
      bad('next.config.js', `
const withPWA = require('next-pwa')({
  dest: 'public',
  runtimeCaching: [{
»    urlPattern: /\\/api\\/account/,
    handler: 'NetworkFirst',
    options: { cacheName: 'account' },
  }],
});
`),
      bad('public/offline.js', `
const CACHE = 'app-v4';
self.addEventListener('install', (event) => {
  event.waitUntil(caches.open(CACHE).then((cache) =>
»    cache.addAll(['/', '/app.css', '/account', '/orders'])));
});
`),
      bad('ngsw-config.json', `
{
  "index": "/index.html",
  "dataGroups": [
    {
      "name": "api",
»      "urls": ["/api/**"],
      "cacheConfig": { "strategy": "freshness", "maxSize": 100, "maxAge": "1d" }
    }
  ]
}
`),
      bad('public/worker.js', `
async function freshFirst(request) {
  const cache = await caches.open('pages');
  try {
    const answer = await fetch(request);
»    cache.put(request, answer.clone());
    return answer;
  } catch {
    return cache.match(request);
  }
}

self.addEventListener('fetch', (event) => event.respondWith(freshFirst(event.request)));
`),
    ],
    good: [
      good('public/js/register.js', `
if ('serviceWorker' in navigator) {
  const params = new URLSearchParams(location.search);
  if (params.has('debug')) console.log('debug');
  navigator.serviceWorker.register('/sw.js', { scope: '/' });
}
`),
      good('public/sw.js', `
importScripts('/js/workbox-sw.js');
importScripts('https://storage.googleapis.com/workbox-cdn/releases/7.3.0/workbox-sw.js');
self.addEventListener('install', () => self.skipWaiting());
`),
      good('static/service-worker.js', `
const PUBLIC = ['/app.css', '/logo.svg'];
self.addEventListener('fetch', (event) => {
  const { pathname } = new URL(event.request.url);
  if (!PUBLIC.includes(pathname)) return;
  event.respondWith(caches.open('public').then(async (cache) => {
    const response = await fetch(event.request);
    cache.put(event.request, response.clone());
    return response;
  }));
});
`),
      good('src/sw.ts', `
registerRoute(({ url }) => url.pathname.startsWith('/api/'), new NetworkOnly());
registerRoute(({ request }) => request.destination === 'image', new CacheFirst({ cacheName: 'images' }));
`),
      good('etc/nginx/conf.d/app.conf', `
location = /static/sw.js {
    root /srv/app;
    add_header Service-Worker-Allowed /static/;
}
`),
      good('ngsw-config.json', `
{
  "index": "/index.html",
  "dataGroups": [
    {
      "name": "prices",
      "urls": ["/public/prices.json"],
      "cacheConfig": { "strategy": "freshness", "maxSize": 10, "maxAge": "1h" }
    }
  ]
}
`),
    ],
  },

  'colosseum-f-032': {
    bad: [
      bad('src/main/java/com/example/JsonConfig.java', `
@Bean
public ObjectMapper objectMapper() {
    ObjectMapper mapper = new ObjectMapper();
»    mapper.enableDefaultTyping(ObjectMapper.DefaultTyping.NON_FINAL);
    return mapper;
}
`),
      bad('src/main/java/com/example/Event.java', `
»@JsonTypeInfo(use = JsonTypeInfo.Id.CLASS, include = JsonTypeInfo.As.PROPERTY, property = "@class")
public abstract class Event {
    public String id;
}
`),
      bad('src/main/kotlin/com/example/RedisConfig.kt', `
val mapper = ObjectMapper()
»mapper.activateDefaultTyping(LaissezFaireSubTypeValidator.instance, ObjectMapper.DefaultTyping.NON_FINAL)
return GenericJackson2JsonRedisSerializer(mapper)
`),
      bad('src/main/java/com/example/ImportController.java', `
@PostMapping("/import")
public String importRules(@RequestParam MultipartFile file) throws IOException {
»    Yaml yaml = new Yaml();
    Map<String, Object> rules = yaml.load(file.getInputStream());
    return service.store(rules);
}
`),
      bad('src/main/java/com/example/SessionFilter.java', `
Cookie cookie = WebUtils.getCookie(request, "profile");
byte[] raw = Base64.getDecoder().decode(cookie.getValue());
»try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(raw))) {
    Profile profile = (Profile) in.readObject();
    request.setAttribute("profile", profile);
}
`),
      bad('src/main/resources/application.yml', `
spring:
  kafka:
    consumer:
      value-deserializer: org.springframework.kafka.support.serializer.JsonDeserializer
      properties:
»        spring.json.trusted.packages: "*"
`),
      bad('src/main/java/com/example/JmsConfig.java', `
ActiveMQConnectionFactory factory = new ActiveMQConnectionFactory(brokerUrl);
»factory.setTrustAllPackages(true);
return factory;
`),
      bad('src/main/java/com/example/ShiroConfig.java', `
CookieRememberMeManager manager = new CookieRememberMeManager();
manager.setCookie(rememberMeCookie());
»manager.setCipherKey(Base64.decode("ZXhhbXBsZS1rZXktMDAwMQ=="));
return manager;
`),
      bad('bin/start.sh', `
#!/bin/sh
export JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.port=9010"
»export JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.authenticate=false -Dcom.sun.management.jmxremote.ssl=false"
exec java $JAVA_OPTS -jar app.jar
`),
      bad('src/main/java/com/example/Codec.java', `
public static Object fromBytes(byte[] data) throws IOException, ClassNotFoundException {
»    try (ObjectInputStream in = new ObjectInputStream(new ByteArrayInputStream(data))) {
        return in.readObject();
    }
}
`),
      bad('src/main/java/com/example/ImportServlet.java', `
protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
»    XMLDecoder decoder = new XMLDecoder(request.getInputStream());
    save(decoder.readObject());
}
`),
      bad('src/main/resources/beans.xml', `
<bean id="amq" class="org.apache.activemq.ActiveMQConnectionFactory">
  <property name="brokerURL" value="tcp://mq.corp.example:61616"/>
»  <property name="trustAllPackages" value="true"/>
</bean>
`),
      bad('src/main/java/com/example/JsonConfig.java', `
PolymorphicTypeValidator ptv = BasicPolymorphicTypeValidator.builder()
»    .allowIfBaseType(Object.class)
    .build();
return JsonMapper.builder().activateDefaultTyping(ptv, ObjectMapper.DefaultTyping.NON_FINAL).build();
`),
      bad('src/main/java/com/example/RabbitConfig.java', `
SimpleMessageConverter converter = new SimpleMessageConverter();
»converter.setAllowedListPatterns(List.of("*"));
return converter;
`),
      bad('src/main/resources/application.yml', `
spring:
  kafka:
    consumer:
      value-deserializer: org.springframework.kafka.support.serializer.JsonDeserializer
      properties:
»        spring.json.trusted.packages: "*"
`),
      bad('src/main/java/com/example/KafkaConfig.java', `
@Configuration
public class KafkaConfig {
    @Bean
    public ConsumerFactory<String, Object> consumerFactory() {
        Map<String, Object> props = new HashMap<>();
        props.put(ConsumerConfig.BOOTSTRAP_SERVERS_CONFIG, brokers);
»        props.put(JsonDeserializer.TRUSTED_PACKAGES, "*");
        return new DefaultKafkaConsumerFactory<>(props);
    }
}
`),
      bad('conf/application.conf', `
akka {
  actor {
    provider = cluster
»    allow-java-serialization = on
  }
}
`),
      bad('WEB-INF/web.xml', `
<web-app>
  <context-param>
    <param-name>javax.faces.STATE_SAVING_METHOD</param-name>
    <param-value>client</param-value>
  </context-param>
  <context-param>
»    <param-name>org.apache.myfaces.USE_ENCRYPTION</param-name>
    <param-value>false</param-value>
  </context-param>
</web-app>
`),
      bad('src/main/java/com/example/Session.java', `
@GetMapping("/restore")
public Cart restore(@CookieValue("cart") String cart) {
    byte[] raw = Base64.getDecoder().decode(cart);
»    return (Cart) SerializationUtils.deserialize(raw);
}
`),
      bad('src/main/java/com/example/Upload.java', `
@PostMapping("/state")
public void restore(HttpServletRequest request) throws Exception {
»    ObjectInputStream in = new ObjectInputStream(request.getInputStream());
    State state = (State) in.readObject();
    service.apply(state);
}
`),
      bad('activemq/bin/env', `
»ACTIVEMQ_OPTS="$ACTIVEMQ_OPTS -Dorg.apache.activemq.SERIALIZABLE_PACKAGES=*"
`),
      bad('src/main/kotlin/com/example/ImportController.kt', `
@PostMapping("/import")
fun import(@RequestBody bytes: ByteArray): String {
»    val order = ObjectInputStream(ByteArrayInputStream(bytes)).use { it.readObject() as Order }
    return orders.save(order).id
}
`),
      bad('src/main/java/com/example/jms/OrderListener.java', `
@Component
public class OrderListener implements MessageListener {
    @Override
    public void onMessage(Message message) {
        try {
»            Order order = (Order) ((ObjectMessage) message).getObject();
            orders.save(order);
        } catch (JMSException e) {
            throw new IllegalStateException(e);
        }
    }
}
`),
      bad('src/main/java/com/example/api/DesignController.java', `
@RestController
public class DesignController {
    @PostMapping("/designs")
    public Design upload(InputStream body) {
»        try (XMLDecoder decoder = new XMLDecoder(new BufferedInputStream(body))) {
            return (Design) decoder.readObject();
        }
    }
}
`),
    ],
    good: [
      good('src/main/java/com/example/JsonConfig.java', `
@Bean
public ObjectMapper objectMapper() {
    PolymorphicTypeValidator own = BasicPolymorphicTypeValidator.builder().allowIfSubType("com.example.events.").build();
    ObjectMapper mapper = new ObjectMapper();
    mapper.activateDefaultTyping(own, ObjectMapper.DefaultTyping.NON_FINAL);
    return mapper;
}
`),
      good('src/main/java/com/example/Event.java', `
@JsonTypeInfo(use = JsonTypeInfo.Id.NAME, property = "type")
@JsonSubTypes({ @JsonSubTypes.Type(value = Paid.class, name = "paid") })
public abstract class Event {
    public String id;
}
`),
      good('src/main/java/com/example/ImportController.java', `
@PostMapping("/import")
public String importRules(@RequestParam MultipartFile file) throws IOException {
    Yaml yaml = new Yaml(new SafeConstructor(new LoaderOptions()));
    return service.store(yaml.load(file.getInputStream()));
}
`),
      good('src/main/java/com/example/Cache.java', `
try (ObjectInputStream in = new ObjectInputStream(Files.newInputStream(ownCacheFile))) {
    in.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.cache.*;!*"));
    return (Snapshot) in.readObject();
}
`),
      good('src/main/resources/application.yml', `
spring:
  kafka:
    consumer:
      properties:
        spring.json.trusted.packages: "com.example.events"
`),
      good('bin/start.sh', `
#!/bin/sh
export JAVA_OPTS="$JAVA_OPTS -Dcom.sun.management.jmxremote.port=9010 -Dcom.sun.management.jmxremote.authenticate=true"
exec java $JAVA_OPTS -jar app.jar
`),
      good('src/main/java/com/example/Settings.java', `
try (XMLDecoder decoder = new XMLDecoder(getClass().getResourceAsStream("/defaults.xml"))) {
    return (Settings) decoder.readObject();
}
`),
      good('src/main/java/com/example/RabbitConfig.java', `
SimpleMessageConverter converter = new SimpleMessageConverter();
converter.setAllowedListPatterns(List.of("com.example.orders.*"));
return converter;
`),
      good('conf/ok/application.conf', `
akka {
  actor {
    provider = cluster
    allow-java-serialization = off
    serializers { jackson-json = "akka.serialization.jackson.JacksonJsonSerializer" }
  }
}
`),
      good('WEB-INF/ok/web.xml', `
<web-app>
  <context-param>
    <param-name>org.apache.myfaces.USE_ENCRYPTION</param-name>
    <param-value>true</param-value>
  </context-param>
  <context-param>
    <param-name>javax.faces.PROJECT_STAGE</param-name>
    <param-value>Production</param-value>
  </context-param>
</web-app>
`),
      good('src/main/kotlin/com/example/SafeImportController.kt', `
@PostMapping("/import")
fun import(@RequestBody bytes: ByteArray): String {
    val stream = ObjectInputStream(ByteArrayInputStream(bytes))
    stream.setObjectInputFilter(ObjectInputFilter.Config.createFilter("com.example.Order;!*"))
    return orders.save(stream.use { it.readObject() as Order }).id
}
`),
      good('app/src/main/java/com/example/Assets.java', `
class Assets {
    Map<String, String[]> load() throws Exception {
        ObjectInputStream ois = new ObjectInputStream(assetManager.open("list.manifest"));
        return (Map<String, String[]>) ois.readObject();
    }
}
`),
      good('src/main/java/com/example/jms/OrderListener.java', `
@Component
public class OrderListener implements MessageListener {
    private final ObjectMapper json = new ObjectMapper();

    @Override
    public void onMessage(Message message) {
        try {
            Order order = json.readValue(((TextMessage) message).getText(), Order.class);
            orders.save(order);
        } catch (JMSException | JsonProcessingException e) {
            throw new IllegalStateException(e);
        }
    }

    Object cached(Holder holder) {
        return holder.getObject();
    }
}
`),
    ],
  },

  'colosseum-f-034': {
    bad: [
      bad('cart.php', `
<?php
session_start();
»$cart = unserialize($_COOKIE['cart']);
foreach ($cart as $item) {
    echo htmlspecialchars($item->name);
}
`),
      bad('src/Profile.php', `
public function load(): array
{
    $raw = base64_decode($_POST['state'] ?? '');
    if ($raw === '') return [];
»    return unserialize($raw);
}
`),
      bad('src/Cache.php', `
public function get(string $key): mixed
{
    $row = $this->db->fetchOne('SELECT value FROM cache WHERE id = ?', [$key]);
»    return unserialize($row, ['allowed_classes' => true]);
}
`),
      bad('app/Http/Middleware/EncryptCookies.php', `
class EncryptCookies extends Middleware
{
»    protected static $serialize = true;
    protected $except = [];
}
`),
      bad('src/Import.php', `
use Symfony\\Component\\Yaml\\Yaml;

»$rules = Yaml::parse(file_get_contents($upload), Yaml::PARSE_OBJECT);
`),
      bad('thumb.php', `
<?php
$file = $_GET['file'];
»if (!file_exists($file)) {
    http_response_code(404);
    exit;
}
`),
      bad('info.php', `
<?php
»$size = getimagesize($_POST['path']);
echo $size[0] . 'x' . $size[1];
`),
      bad('config/parameters.yml', `
parameters:
    database_host: 127.0.0.1
    mailer_transport: smtp
»    secret: ThisTokenIsNotSoSecretChangeIt
`),
      bad('docker-compose.yml', `
services:
  web:
    image: example/shop:2.4
    environment:
      APP_ENV: production
»      APP_KEY: ${LARAVEL_KEY}
`),
      bad('config/app.php', `
return [
    'name' => 'Shop',
»    'key' => '${LARAVEL_KEY}',
    'cipher' => 'AES-256-CBC',
];
`),
      bad('config/web.php', `
'components' => [
    'request' => [
»        'cookieValidationKey' => 'Example-Passw0rd-1-Example',
    ],
],
`),
      bad('application/config/config.php', `
<?php
$config['base_url'] = 'https://www.example.com/';
»$config['encryption_key'] = '${'x7Kq'.repeat(8)}';
$config['sess_driver'] = 'database';
`),
      bad('sites/default/settings.php', `
<?php
$databases['default']['default'] = ['database' => 'shop'];
»$settings['hash_salt'] = '${'x7Kq_9'.repeat(12)}';
`),
      bad('app/etc/env.php', `
<?php
return [
    'backend' => ['frontName' => 'admin_x'],
    'crypt' => [
»        'key' => '${'9f3c'.repeat(8)}'
    ],
];
`),
      bad('typo3conf/LocalConfiguration.php', `
<?php
return [
    'SYS' => [
»        'encryptionKey' => '${'9f3c'.repeat(24)}',
        'sitename' => 'Shop',
    ],
];
`),
      bad('includes/import.php', `
<?php
function import_settings() {
»    $data = maybe_unserialize(wp_unslash($_POST['settings']));
    update_option('shop_settings', $data);
}
`),
      bad('public/hook.php', `
<?php
»$payload = unserialize(file_get_contents('php://input'));
handle($payload);
`),
      bad('app/Http/Controllers/ExportController.php', `
<?php
class ExportController extends Controller {
    public function show(Request $request) {
        $path = $request->input('path');
»        if (is_file($path)) {
            return response()->download($path);
        }
    }
}
`),
      bad('shop/.env', `
APP_ENV=prod
»APP_SECRET=${'1a2b3c4d'.repeat(4)}
DATABASE_URL="mysql://app@db.example.com:3306/app"
`),
      bad('app/config/parameters.yml', `
parameters:
    database_host: 127.0.0.1
    database_name: shop
    mailer_transport: smtp
»    secret: ${'4d3c2b1a'.repeat(5)}
`),
      bad('src/Controller/BasketController.php', `
<?php
public function show(Request $request): Response
{
    $saved = $request->cookies->get('basket');
»    $items = $saved ? unserialize(base64_decode($saved)) : [];
    return $this->render('basket.html.twig', ['items' => $items]);
}
`),
    ],
    good: [
      good('cart.php', `
<?php
session_start();
$cart = json_decode($_COOKIE['cart'] ?? '[]', true);
foreach ($cart as $item) {
    echo htmlspecialchars($item['name']);
}
`),
      good('src/Profile.php', `
$raw = base64_decode($_POST['state'] ?? '');
if (!hash_equals(hash_hmac('sha256', $raw, $key), $_POST['seal'] ?? '')) throw new BadState();
return unserialize($raw, ['allowed_classes' => false]);
`),
      good('thumb.php', `
<?php
$file = '/srv/images/' . basename($_GET['file']);
if (!file_exists($file)) {
    http_response_code(404);
    exit;
}
`),
      good('config/services.yaml', `
framework:
    secret: '%env(APP_SECRET)%'
    session:
        handler_id: null
`),
      good('docker-compose.yml', `
services:
  web:
    image: example/shop:2.4
    environment:
      APP_KEY: \${APP_KEY}
`),
      good('config/app.php', `
return [
    'name' => 'Shop',
    'key' => env('APP_KEY'),
    'cipher' => 'AES-256-CBC',
];
`),
      good('config/web.php', `
'components' => [
    'request' => [
        'cookieValidationKey' => getenv('COOKIE_KEY'),
    ],
],
`),
      good('app/config/config_env.php', `
<?php
$config['encryption_key'] = getenv('APP_ENCRYPTION_KEY');
$settings['hash_salt'] = file_get_contents('/run/secrets/salt');
`),
      good('application/config/ok/config.php', `
<?php
$config['encryption_key'] = '';
$config['cookie_key'] = 'session';
$settings['hash_salt'] = 'CHANGE_ME_TO_A_LONG_RANDOM_STRING';
`),
      good('app/cache.php', `
<?php
return [
    'items' => [
        'key' => '${'9f3c'.repeat(8)}',
        'name' => 'front page',
    ],
];
`),
      good('app/Http/Controllers/UploadController.php', `
<?php
class UploadController extends Controller {
    public function store(Request $request) {
        $file = $request->file('photo');
        $name = basename($request->input('name'));
        $path = storage_path('photos/' . $name);
        return is_file($path) ? $path : $file->store('photos');
    }
}
`),
      good('.env.test', `
APP_ENV=test
APP_SECRET=${'1a2b3c4d'.repeat(4)}
`),
      good('config/packages/framework.yaml', `
framework:
    secret: '%env(APP_SECRET)%'
    session:
        cookie_secure: auto
`),
      good('config/services.yaml', `
services:
    App\\Webhook\\Receiver:
        arguments:
            $secret: '%env(WEBHOOK_SECRET)%'
`),
    ],
  },

  'colosseum-f-035': {
    bad: [
      bad('src/main/java/com/example/LookupServlet.java', `
protected void doGet(HttpServletRequest request, HttpServletResponse response) throws ServletException, IOException {
    String name = request.getParameter("name");
    try {
        Context ctx = new InitialContext();
»        Object found = ctx.lookup(name);
        response.getWriter().println(found.getClass());
    } catch (NamingException e) {
        throw new ServletException(e);
    }
}
`),
      bad('src/main/java/com/example/ConnectionTestController.java', `
@PostMapping("/datasource/test")
public boolean test(@RequestParam String url, @RequestParam String user) throws SQLException {
»    try (Connection c = DriverManager.getConnection(url, user, "")) {
        return c.isValid(3);
    }
}
`),
      bad('bin/setenv.sh', `
#!/bin/sh
»CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.jndi.ldap.object.trustURLCodebase=true"
CATALINA_OPTS="$CATALINA_OPTS -Xmx1g"
export CATALINA_OPTS
`),
      bad('k8s/deployment.yaml', `
containers:
  - name: api
    image: example/api:3.1
    env:
      - name: LOG_LEVEL
        value: info
      - name: JAVA_TOOL_OPTIONS
»        value: "-Dlog4j2.enableJndiLookup=true"
`),
      bad('src/main/resources/log4j2.xml', `
<Configuration status="WARN">
  <Appenders>
    <Console name="out">
»      <PatternLayout pattern="%d %p %c{1} - %m{lookups}%n"/>
    </Console>
  </Appenders>
</Configuration>
`),
      bad('pom.xml', `
<dependencies>
  <dependency>
    <groupId>org.apache.logging.log4j</groupId>
»    <artifactId>log4j-core</artifactId>
    <version>2.14.1</version>
  </dependency>
</dependencies>
`),
      bad('service/pom.xml', `
<properties>
  <java.version>11</java.version>
»  <log4j2.version>2.13.3</log4j2.version>
</properties>
`),
      bad('build.gradle', `
dependencies {
    implementation 'com.google.guava:guava:33.0.0-jre'
»    implementation 'org.apache.logging.log4j:log4j-core:2.11.0'
}
`),
      bad('src/main/webapp/WEB-INF/remoting-servlet.xml', `
<beans>
»  <bean name="/AccountService" class="org.springframework.remoting.httpinvoker.HttpInvokerServiceExporter">
    <property name="service" ref="accountService"/>
    <property name="serviceInterface" value="com.example.AccountService"/>
  </bean>
</beans>
`),
      bad('src/main/java/com/example/Codec.java', `
import com.esotericsoftware.kryo.Kryo;

private static Kryo newKryo() {
    Kryo kryo = new Kryo();
»    kryo.setRegistrationRequired(false);
    return kryo;
}
`),
      bad('src/main/java/com/example/RpcServlet.java', `
protected void doPost(HttpServletRequest request, HttpServletResponse response) throws IOException {
»    Hessian2Input input = new Hessian2Input(request.getInputStream());
    Order order = (Order) input.readObject();
    orders.save(order);
}
`),
      bad('build.sbt', `
libraryDependencies ++= Seq(
  "com.typesafe" % "config" % "1.4.3",
»  "org.apache.logging.log4j" % "log4j-core" % "2.14.1"
)
`),
      bad('src/main/java/com/example/Remote.java', `
String url = request.getParameter("service");
»Task task = (Task) Naming.lookup(url);
task.run();
`),
      bad('gradle.properties', `
org.gradle.jvmargs=-Xmx2g
»log4jVersion=2.14.1
`),
      bad('docker/Dockerfile', `
FROM eclipse-temurin:11-jre
»ARG LOG4J_VERSION=2.13.3
ADD https://repo.example.com/log4j/$LOG4J_VERSION/log4j.jar /app/lib/
`),
      bad('src/main/java/com/example/RmiConfig.java', `
@Configuration
public class RmiConfig {
    @Bean
    public RmiServiceExporter exporter(OrderService service) {
»        RmiServiceExporter exporter = new RmiServiceExporter();
        exporter.setServiceName("OrderService");
        exporter.setService(service);
        exporter.setServiceInterface(OrderService.class);
        exporter.setRegistryPort(1099);
        return exporter;
    }
}
`),
      bad('gradle/libs.versions.toml', `
[versions]
»log4j = "2.14.1"
junit = "5.11.3"

[libraries]
log4j-core = { module = "org.apache.logging.log4j:log4j-core", version.ref = "log4j" }
`),
      bad('service/build.gradle.kts', `
dependencies {
    implementation("org.springframework.boot:spring-boot-starter-web")
»    implementation("org.apache.logging.log4j:log4j-core:2.16.0")
}
`),
      bad('src/main/java/com/example/SourceTest.java', `
@PostMapping("/sources/test")
public boolean test(@RequestBody SourceForm form) throws SQLException {
    HikariConfig config = new HikariConfig();
»    config.setJdbcUrl(form.getUrl());
    config.setUsername(form.getUser());
    try (HikariDataSource source = new HikariDataSource(config)) {
        return source.getConnection().isValid(3);
    }
}
`),
    ],
    good: [
      good('src/main/java/com/example/Pool.java', `
Context ctx = new InitialContext();
DataSource ds = (DataSource) ctx.lookup("java:comp/env/jdbc/shop");
String name = request.getParameter("name");
return repository.findByName(ds, name);
`),
      good('bin/setenv.sh', `
#!/bin/sh
CATALINA_OPTS="$CATALINA_OPTS -Dcom.sun.jndi.ldap.object.trustURLCodebase=false -Dlog4j2.formatMsgNoLookups=true"
export CATALINA_OPTS
`),
      good('pom.xml', `
<properties>
  <log4j2.version>2.24.3</log4j2.version>
</properties>
<dependencies>
  <dependency>
    <groupId>org.apache.logging.log4j</groupId>
    <artifactId>log4j-core</artifactId>
    <version>2.17.1</version>
  </dependency>
  <dependency>
    <groupId>org.example</groupId>
    <artifactId>codec</artifactId>
    <version>2.14.1</version>
  </dependency>
</dependencies>
`),
      good('build.gradle', `
dependencies {
    implementation 'org.apache.logging.log4j:log4j-core:2.12.4'
    implementation 'org.apache.logging.log4j:log4j-api:2.24.3'
}
`),
      good('src/main/java/com/example/Codec.java', `
import com.esotericsoftware.kryo.Kryo;

Kryo kryo = new Kryo();
kryo.setRegistrationRequired(true);
kryo.register(Order.class);
`),
      good('src/main/java/com/example/Remote.java', `
Task task = (Task) Naming.lookup("rmi://127.0.0.1/task");
task.run();
`),
      good('gradle.properties', `
org.gradle.jvmargs=-Xmx2g
log4jVersion=2.24.3
`),
      good('gradle/libs-ok.versions.toml', `
[versions]
log4j = "2.24.3"
jackson = "2.14.1"
`),
    ],
  },

  'colosseum-f-036': {
    bad: [
      bad('Site/Web.config', `
<configuration>
  <system.web>
    <compilation debug="false" targetFramework="4.8" />
»    <machineKey validationKey="${HEX_KEY}${HEX_KEY}"
                decryptionKey="${HEX_KEY}" validation="SHA1" decryption="AES" />
  </system.web>
</configuration>
`),
      bad('Legacy/web.config', `
<system.web>
»  <pages enableViewStateMac="false" validateRequest="true" />
</system.web>
`),
      bad('Legacy/Order.aspx', `
»<%@ Page Language="C#" AutoEventWireup="true" CodeBehind="Order.aspx.cs" Inherits="Shop.Order" EnableViewStateMac="false" %>
<form id="form1" runat="server">
  <asp:TextBox ID="Name" runat="server" />
</form>
`),
      bad('tools/compat.reg', `
Windows Registry Editor Version 5.00

[HKEY_LOCAL_MACHINE\\SOFTWARE\\Microsoft\\.NETFramework\\v4.0.30319]
»"AspNetEnforceViewStateMac"=dword:00000000
`),
      bad('App_Code/Wizard.cs', `
public static WizardState Read(string text)
{
    var formatter = new LosFormatter();
»    return (WizardState)formatter.Deserialize(text);
}
`),
      bad('App_Data/keys/key-3f6c1b1e-0000-4000-8000-000000000001.xml', `
<?xml version="1.0" encoding="utf-8"?>
<key id="3f6c1b1e-0000-4000-8000-000000000001" version="1">
  <creationDate>2026-01-05T10:00:00Z</creationDate>
  <descriptor>
    <descriptor>
      <encryption algorithm="AES_256_CBC" />
»      <masterKey p4:requiresEncryption="true" xmlns:p4="http://schemas.asp.net/2015/03/dataProtection">
        <!-- Warning: the key below is in an unencrypted form. -->
        <value>${'Example0'.repeat(10)}</value>
      </masterKey>
    </descriptor>
  </descriptor>
</key>
`),
      bad('Program.cs', `
builder.Services.AddDataProtection()
    .SetApplicationName("shop")
»    .PersistKeysToFileSystem(new DirectoryInfo("/var/keys"));
`),
      bad('deploy/farm.ps1', `
Import-Module WebAdministration
»Set-WebConfigurationProperty -PSPath 'IIS:\\Sites\\Shop' -Filter '/system.web/machineKey' -Name validationKey -Value '${HEX_KEY}'
`),
      bad('Portal/web.config', `
<?xml version="1.0"?>
<configuration>
  <appSettings>
    <add key="ClientValidationEnabled" value="true" />
»    <add key="aspnet:AllowInsecureDeserialization" value="true" />
  </appSettings>
</configuration>
`),
      bad('Web.config', `
<configuration>
  <system.web>
    <authentication mode="Forms">
»      <forms loginUrl="~/Account/Login" timeout="2880" protection="None" />
    </authentication>
  </system.web>
</configuration>
`),
      bad('legacy/web.config', `
<configuration>
  <system.web>
    <authentication mode="Forms">
»      <forms name=".SHOPAUTH"
             loginUrl="~/login.aspx"
             protection="Encryption"
             timeout="60" />
    </authentication>
  </system.web>
</configuration>
`),
      bad('roles/web.config', `
<configuration>
  <system.web>
»    <roleManager enabled="true" cacheRolesInCookie="true" cookieProtection="None" />
  </system.web>
</configuration>
`),
    ],
    good: [
      good('Site/Web.config', `
<configuration>
  <system.web>
    <machineKey validationKey="AutoGenerate,IsolateApps" decryptionKey="AutoGenerate,IsolateApps" validation="HMACSHA256" decryption="AES" />
    <pages enableViewStateMac="true" viewStateEncryptionMode="Always" />
  </system.web>
</configuration>
`),
      good('App_Code/Wizard.cs', `
public static WizardState Read(string text)
{
    return JsonSerializer.Deserialize<WizardState>(text);
}
`),
      good('App_Data/keys/key-3f6c1b1e-0000-4000-8000-000000000001.xml', `
<key id="3f6c1b1e-0000-4000-8000-000000000001" version="1">
  <descriptor>
    <encryptedSecret decryptorType="Microsoft.AspNetCore.DataProtection.XmlEncryption.EncryptedXmlDecryptor">
      <EncryptedKey><CipherValue>${'Example0'.repeat(10)}</CipherValue></EncryptedKey>
    </encryptedSecret>
  </descriptor>
</key>
`),
      good('Program.cs', `
builder.Services.AddDataProtection()
    .PersistKeysToFileSystem(new DirectoryInfo("/var/keys"))
    .ProtectKeysWithCertificate(certificate);
`),
      good('deploy/farm.ps1', `
$key = Get-Secret -Name shop-validation-key -AsPlainText
Set-WebConfigurationProperty -PSPath 'IIS:\\Sites\\Shop' -Filter '/system.web/machineKey' -Name validationKey -Value $key
`),
      good('ok/web.config', `
<configuration>
  <system.web>
    <authentication mode="Forms">
      <forms loginUrl="~/Account/Login" timeout="60" protection="All" requireSSL="true" />
    </authentication>
  </system.web>
</configuration>
`),
    ],
  },

  'colosseum-f-037': {
    bad: [
      bad('etc/redis/redis.conf', `
port 6379
tcp-backlog 511
»bind 0.0.0.0
appendonly yes
dbfilename dump.rdb
dir /var/lib/redis
`),
      bad('config/redis.conf', `
bind 192.0.2.15
»protected-mode no
port 6379
save 900 1
`),
      bad('compose.yaml', `
services:
  cache:
    image: redis:7-alpine
»    command: redis-server --protected-mode no --save 60 1
    networks: [back]
`),
      bad('docker-compose.yml', `
services:
  redis:
    image: bitnami/redis:7.4
    environment:
»      - ALLOW_EMPTY_PASSWORD=yes
      - REDIS_PORT_NUMBER=6379
`),
      bad('chart/values.yaml', `
redis:
  architecture: standalone
  auth:
»    enabled: false
  master:
    persistence:
      size: 8Gi
`),
      bad('docker-compose.prod.yml', `
services:
  web:
    build: .
    depends_on: [redis]
  redis:
»    image: redis:7
    restart: always
    ports:
      - "6379:6379"
`),
      bad('scripts/start-cache.sh', `
#!/bin/sh
»docker run -d --name cache --restart unless-stopped \\
  -p 6379:6379 redis:7-alpine
`),
      bad('redis/redis.conf', `
bind 127.0.0.1
requirepass \${REDIS_PASSWORD}
»enable-protected-configs yes
enable-module-command local
`),
      bad('infra/cache.tf', `
resource "aws_elasticache_replication_group" "sessions" {
  replication_group_id       = "sessions"
  description                = "login sessions"
  node_type                  = "cache.t4g.small"
»  transit_encryption_enabled = false
  automatic_failover_enabled = true
}
`),
      bad('infra/azure-cache.tf', `
resource "azurerm_redis_cache" "main" {
  name                 = "example-cache"
  sku_name             = "Standard"
»  non_ssl_port_enabled = true
  minimum_tls_version  = "1.2"
}
`),
      bad('infra/network.tf', `
resource "aws_security_group" "cache" {
  name = "cache"
  ingress {
»    from_port   = 6379
    to_port     = 6379
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}
`),
      bad('k8s/redis-config.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: redis
data:
  redis.conf: |
    bind 0.0.0.0
»    protected-mode no
    maxmemory 256mb
`),
      bad('scripts/setup-redis.sh', `
apt-get install -y redis-server
»sed -i 's/^protected-mode yes/protected-mode no/' /etc/redis/redis.conf
systemctl restart redis
`),
      bad('roles/cache/tasks/main.yml', `
- name: allow clients from other machines
  lineinfile:
    path: /etc/redis/redis.conf
    regexp: '^protected-mode'
»    line: 'protected-mode no'
`),
      bad('scripts/cache.sh', `
helm repo update
»helm install cache bitnami/redis --namespace shop --set auth.enabled=false --set architecture=standalone
`),
      bad('scripts/firewall.sh', `
#!/bin/sh
ufw allow 443/tcp
»ufw allow 6379/tcp
ufw enable
`),
      bad('redis/redis.conf', `
bind 0.0.0.0
appendonly yes
»requirepass foobared
`),
      bad('compose.yml', `
services:
  cache:
    image: redis:7
»    command: ["redis-server", "--requirepass", "redis"]
`),
      bad('scripts/dev-redis.sh', `
#!/bin/sh
»docker run -d --name cache -p 6379:6379 redis:7
`),
      bad('k8s/redis-config.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: redis-config
data:
  redis.conf: |
    bind 0.0.0.0
»    protected-mode no
    maxmemory 256mb
`),
      bad('compose.yaml', `
services:
  cache:
    image: bitnami/redis:7.4
    environment:
»      - ALLOW_EMPTY_PASSWORD=yes
    ports:
      - "6379:6379"
`),
      bad('terraform/sg.tf', `
resource "aws_security_group_rule" "redis" {
  type              = "ingress"
»  from_port         = 6379
  to_port           = 6379
  protocol          = "tcp"
  cidr_blocks       = ["0.0.0.0/0"]
  security_group_id = aws_security_group.cache.id
}
`),
      bad('roles/redis/defaults/main.yml', `
redis_port: 6379
redis_bind_interface: 0.0.0.0
»redis_requirepass: ""
redis_maxmemory: 0
`),
      bad('gcp/redis.tf', `
resource "google_redis_instance" "cache" {
  name           = "cache"
  memory_size_gb = 1
»  auth_enabled   = false
}
`),
      bad('etc/redis/users.acl', `
»user default on nopass ~* &* +@all
user web on #${'0a1b2c3d'.repeat(8)} ~web:* +@read +@write
`),
      bad('k8s/redis.yaml', `
apiVersion: v1
kind: Service
metadata:
  name: redis
»spec:
  type: LoadBalancer
  selector:
    app: redis
  ports:
    - port: 6379
`),
      bad('redis/values.yaml', `
architecture: standalone
»auth:
  enabled: false
master:
  persistence:
    size: 8Gi
`),
      bad('scripts/install.sh', `
apt-get install -y redis-server
»sed -i 's/^bind 127.0.0.1.*/bind 0.0.0.0/' /etc/redis/redis.conf
systemctl restart redis-server
`),
      bad('compose.yaml', `
services:
  cache:
    image: redis:7
»    command: redis-server --appendonly yes --requirepass redis123
    ports:
      - "127.0.0.1:6379:6379"
`),
    ],
    good: [
      good('etc/redis/redis.conf', `
bind 127.0.0.1 -::1
protected-mode yes
port 6379
tcp-backlog 511
# bind * -::*
# requirepass foobared
`),
      good('config/redis.conf', `
bind 0.0.0.0
protected-mode no
requirepass \${REDIS_PASSWORD}
port 6379
save 900 1
`),
      good('docker-compose.prod.yml', `
services:
  redis:
    image: redis:7
    command: redis-server --requirepass \${REDIS_PASSWORD}
    ports:
      - "127.0.0.1:6379:6379"
`),
      good('chart/values.yaml', `
redis:
  architecture: standalone
  auth:
    enabled: true
    existingSecret: redis-login
  metrics:
    enabled: false
`),
      good('infra/cache.tf', `
resource "aws_elasticache_replication_group" "sessions" {
  replication_group_id       = "sessions"
  transit_encryption_enabled = true
  auth_token                 = var.redis_token
}
resource "aws_lb" "site" {
  enable_deletion_protection = false
}
`),
      good('k8s/redis-config.yaml', `
data:
  redis.conf: |
    bind 0.0.0.0
    protected-mode no
    aclfile /etc/redis/users.acl
    maxmemory 256mb
`),
      good('scripts/cache.sh', `
helm install cache bitnami/redis --namespace shop --set auth.existingSecret=redis-login
`),
      good('scripts/firewall.sh', `
#!/bin/sh
ufw allow 443/tcp
ufw allow from 192.0.2.0/24 to any port 6379 proto tcp
ufw enable
`),
      good('compose.yml', `
services:
  cache:
    image: redis:7
    command: ["redis-server", "--requirepass", "\${REDIS_PASSWORD}"]
`),
      good('roles/redis/vars/main.yml', `
redis_port: 6379
redis_bind_interface: 127.0.0.1
redis_requirepass: ""
`),
      good('roles/redis/vars/two.yml', `
redis_port: 6379
redis_bind_interface: 0.0.0.0
redis_requirepass: "{{ vault_redis_password }}"
`),
      good('etc/redis/users-ok.acl', `
user default off
user web on #${'0a1b2c3d'.repeat(8)} ~web:* +@read +@write
user probe on nopass resetkeys -@all +ping
`),
      good('k8s/services.yaml', `
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  type: LoadBalancer
  ports:
    - port: 443
---
apiVersion: v1
kind: Service
metadata:
  name: redis
spec:
  type: ClusterIP
  ports:
    - port: 6379
`),
      good('k8s/redis-inside.yaml', `
apiVersion: v1
kind: Service
metadata:
  name: redis
  annotations:
    service.beta.kubernetes.io/azure-load-balancer-internal: "true"
spec:
  type: LoadBalancer
  ports:
    - port: 6379
`),
    ],
  },

  'colosseum-l-001': {
    bad: [
      bad('app/src/main/AndroidManifest.xml', `
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application
      android:name=".ShopApp"
      android:label="@string/app_name"
»      android:debuggable="true"
      android:theme="@style/AppTheme">
    <activity android:name=".MainActivity" android:exported="true" />
  </application>
</manifest>
`),
      bad('android/app/build.gradle', `
android {
    buildTypes {
        debug {
            applicationIdSuffix ".debug"
        }
»        release {
            minifyEnabled true
            debuggable true
            proguardFiles getDefaultProguardFile('proguard-android.txt')
        }
    }
}
`),
      bad('ios/Shop/Shop.entitlements', `
<plist version="1.0">
<dict>
  <key>aps-environment</key>
  <string>production</string>
»  <key>get-task-allow</key>
  <true/>
</dict>
</plist>
`),
      bad('ios/Shop/Info.plist', `
<plist version="1.0">
<dict>
  <key>NSAppTransportSecurity</key>
  <dict>
»    <key>NSAllowsArbitraryLoads</key>
    <true/>
  </dict>
</dict>
</plist>
`),
      bad('android/app/src/main/res/xml/network_security_config.xml', `
<?xml version="1.0" encoding="utf-8"?>
<network-security-config>
»  <base-config cleartextTrafficPermitted="true">
    <trust-anchors><certificates src="system" /></trust-anchors>
  </base-config>
</network-security-config>
`),
      bad('app.json', `
{
  "expo": {
    "name": "Shop",
    "plugins": [["expo-build-properties", {
      "android": {
»        "usesCleartextTraffic": true
      }
    }]]
  }
}
`),
      bad('mobile/src/main/AndroidManifest.xml', `
<application android:allowBackup="false" android:label="Shop">
»  <provider
      android:name=".data.OrdersProvider"
      android:authorities="com.example.shop.orders"
      android:exported="true" />
</application>
`),
      bad('wear/src/main/AndroidManifest.xml', `
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application
»      android:allowBackup="true"
      android:icon="@mipmap/ic_launcher"
      android:label="@string/app_name">
    <activity android:name=".MainActivity" android:exported="true" />
  </application>
</manifest>
`),
      bad('tv/src/main/AndroidManifest.xml', `
<application android:allowBackup="false">
  <activity android:name=".LoginActivity" android:exported="false" />
»  <activity
      android:name=".AdminActivity"
      android:exported="true" />
</application>
`),
      bad('ios/Reader/Info.plist', `
<key>NSExceptionDomains</key>
<dict>
  <key>feeds.example.com</key>
  <dict>
»    <key>NSExceptionAllowsInsecureHTTPLoads</key>
    <true/>
  </dict>
</dict>
`),
      bad('capacitor.config.json', `
{
  "appId": "com.example.shop",
  "server": {
    "url": "http://192.0.2.20:3000",
»    "cleartext": true
  }
}
`),
      bad('app/src/main/res/xml/file_paths.xml', `
<paths>
»    <root-path name="root" path="." />
</paths>
`),
      bad('app/build.gradle', `
android {
    compileSdk 34
    buildTypes {
»        release {
            minifyEnabled true
            debuggable true
            signingConfig signingConfigs.release
        }
    }
}
`),
      bad('app/build.gradle.kts', `
android {
    buildTypes {
»        getByName("release") {
            isMinifyEnabled = true
            isDebuggable = true
        }
    }
}
`),
      bad('Properties/AssemblyInfo.cs', `
[assembly: AssemblyTitle("Shop.Droid")]
»[assembly: Application(Debuggable = true)]
`),
      bad('ios/Shop/Info.plist', `
<dict>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSExceptionDomains</key>
    <dict>
      <key>api.example.com</key>
      <dict>
»        <key>NSExceptionAllowsInsecureHTTPLoads</key>
        <true/>
      </dict>
    </dict>
  </dict>
</dict>
`),
      bad('app/src/main/res/xml/file_paths.xml', `
<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
»    <external-path name="external_files" path="." />
    <cache-path name="cache" path="shared/" />
</paths>
`),
    ],
    good: [
      good('app/src/main/AndroidManifest.xml', `
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application
      android:allowBackup="false"
      android:label="@string/app_name"
      android:usesCleartextTraffic="false">
    <activity android:name=".MainActivity" android:exported="true">
      <intent-filter><action android:name="android.intent.action.MAIN" /></intent-filter>
    </activity>
    <provider android:name=".data.OrdersProvider" android:authorities="com.example.shop.orders" android:exported="false" />
    <service android:name=".sync.SyncService" android:exported="true" android:permission="com.example.shop.SYNC" />
    <receiver android:name=".BootReceiver" android:exported="true">
      <intent-filter><action android:name="android.intent.action.BOOT_COMPLETED" /></intent-filter>
    </receiver>
  </application>
</manifest>
`),
      good('android/app/build.gradle', `
android {
    buildTypes {
        debug {
            debuggable true
        }
        release {
            minifyEnabled true
            debuggable false
        }
    }
}
`),
      good('app/src/debug/AndroidManifest.xml', `
<manifest xmlns:android="http://schemas.android.com/apk/res/android">
  <application android:usesCleartextTraffic="true" />
</manifest>
`),
      good('ios/Shop/Info.plist', `
<dict>
  <key>NSAppTransportSecurity</key>
  <dict>
    <key>NSAllowsArbitraryLoads</key>
    <false/>
    <key>NSAllowsLocalNetworking</key>
    <true/>
  </dict>
</dict>
`),
      good('capacitor.config.json', `
{
  "appId": "com.example.shop",
  "server": {
    "androidScheme": "https",
    "cleartext": false
  }
}
`),
      good('app/src/main/res/xml/file_paths.xml', `
<paths>
    <cache-path name="shared" path="shared/" />
</paths>
`),
      good('app/debug/build.gradle', `
android {
    buildTypes {
        debug {
            debuggable true
        }
        release {
            minifyEnabled true
        }
    }
}
`),
      good('Properties/Debug/AssemblyInfo.cs', `
[assembly: AssemblyTitle("Shop.Droid")]
#if DEBUG
[assembly: Application(Debuggable = true)]
#else
[assembly: Application(Debuggable = false)]
#endif
`),
      good('app/src/main/AndroidManifest.xml', `
<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="com.example.files">
  <application>
    <receiver android:name=".DownloadDone" android:exported="true">
      <intent-filter>
        <action android:name="android.intent.action.DOWNLOAD_COMPLETE" />
      </intent-filter>
    </receiver>
  </application>
</manifest>
`),
      good('app/src/main/res/xml/file_paths.xml', `
<?xml version="1.0" encoding="utf-8"?>
<paths xmlns:android="http://schemas.android.com/apk/res/android">
    <external-path name="receipts" path="Documents/Receipts/" />
    <files-path name="exports" path="exports/" />
    <cache-path name="cache" path="." />
</paths>
`),
    ],
  },

  'colosseum-l-002': {
    bad: [
      bad('app/src/main/java/com/example/PageActivity.java', `
protected void onCreate(Bundle state) {
    super.onCreate(state);
    WebView web = findViewById(R.id.web);
    web.getSettings().setJavaScriptEnabled(true);
»    web.addJavascriptInterface(new AccountBridge(this), "account");
    web.loadUrl(getIntent().getStringExtra("url"));
}
`),
      bad('app/src/main/java/com/example/HelpActivity.kt', `
with(binding.web.settings) {
    javaScriptEnabled = true
    allowFileAccess = true
»    allowUniversalAccessFromFileURLs = true
}
binding.web.loadUrl("file:///android_asset/help/index.html")
`),
      bad('src/screens/Reader.tsx', `
<WebView
  source={{ uri: file }}
  originWhitelist={['*']}
»  allowFileAccessFromFileURLs={true}
  onMessage={onMessage}
/>
`),
      bad('app/src/main/java/com/example/ShopApp.java', `
@Override
public void onCreate() {
    super.onCreate();
    Analytics.start(this);
»    WebView.setWebContentsDebuggingEnabled(true);
}
`),
      bad('app/src/main/java/com/example/Features.kt', `
class Features(private val prefs: SharedPreferences) {
»    fun canExport(): Boolean = prefs.getBoolean("is_premium", false)
    fun theme(): String = prefs.getString("theme", "light")!!
}
`),
      bad('ios/Shop/Settings.swift', `
var showAdminTools: Bool {
»    UserDefaults.standard.bool(forKey: "isAdmin")
}
`),
      bad('app/src/main/java/com/example/Menu.java', `
SharedPreferences prefs = getSharedPreferences("account", MODE_PRIVATE);
»if (prefs.getString("role", "user").equals("admin")) {
    menu.findItem(R.id.manage_users).setVisible(true);
}
`),
      bad('src/purchases.js', `
export async function unlockExport() {
»  const paid = await AsyncStorage.getItem('@shop:isPro');
  if (paid === 'true') return exportAll();
  return showOffer();
}
`),
      bad('lib/purchases.dart', `
Future<bool> hasPaid() async {
  final prefs = await SharedPreferences.getInstance();
»  return prefs.getBool('isPremium') ?? false;
}
`),
      bad('app/src/main/java/com/example/ReaderActivity.java', `
WebSettings settings = web.getSettings();
settings.setJavaScriptEnabled(true);
»settings.setAllowFileAccess(true);
web.loadUrl(getIntent().getDataString());
`),
      bad('ios/Shop/PageController.swift', `
let config = WKWebViewConfiguration()
»config.userContentController.add(self, name: "account")
webView = WKWebView(frame: view.bounds, configuration: config)
webView.load(URLRequest(url: deepLink))
`),
      bad('config.xml', `
<widget id="com.example.shop" version="2.1.0">
    <content src="index.html" />
»    <allow-navigation href="*" />
</widget>
`),
      bad('capacitor.config.ts', `
const config: CapacitorConfig = {
  appId: 'com.example.shop',
»  server: { allowNavigation: ['*'] },
};
`),
      bad('app/src/main/java/com/example/WebFragment.java', `
WebView view = root.findViewById(R.id.web);
view.getSettings().setJavaScriptEnabled(true);
»view.addJavascriptInterface(new JsApi(getContext()), "Android");
view.loadUrl(getArguments().getString("url"));
`),
      bad('src/store/premium.ts', `
export async function isPremium() {
»  const value = await AsyncStorage.getItem('isPremium');
  return value === 'true';
}
`),
      bad('ios/Shop/Pro.swift', `
final class Pro {
    static var isPro: Bool {
»        UserDefaults.standard.bool(forKey: "isPro")
    }
}
`),
      bad('src/screens/Page.tsx', `
»<WebView
  source={{ uri: route.params.url }}
  originWhitelist={['*']}
  allowFileAccess
  onMessage={(e) => run(JSON.parse(e.nativeEvent.data))}
/>
`),
      bad('config.xml', `
<?xml version='1.0' encoding='utf-8'?>
<widget id="com.example.app" version="1.0.0" xmlns="http://www.w3.org/ns/widgets">
    <name>App</name>
    <content src="index.html" />
»    <access origin="*" />
    <allow-intent href="https://*/*" />
</widget>
`),
    ],
    good: [
      good('app/src/main/java/com/example/PageActivity.java', `
protected void onCreate(Bundle state) {
    super.onCreate(state);
    WebView web = findViewById(R.id.web);
    web.getSettings().setJavaScriptEnabled(true);
    web.getSettings().setAllowUniversalAccessFromFileURLs(false);
    web.addJavascriptInterface(new ThemeBridge(this), "theme");
    web.loadUrl("https://app.example.com/start");
}
`),
      good('app/src/main/java/com/example/ShopApp.java', `
@Override
public void onCreate() {
    super.onCreate();
    if (BuildConfig.DEBUG) {
        WebView.setWebContentsDebuggingEnabled(true);
    }
}
`),
      good('app/src/main/java/com/example/Features.kt', `
class Features(private val api: AccountApi, private val prefs: SharedPreferences) {
    suspend fun canExport(): Boolean = api.entitlements().contains("export")
    fun profileShown(): Boolean = prefs.getBoolean("profile_card_shown", false)
    fun proxyOn(): Boolean = prefs.getBoolean("proxy_enabled", false)
}
`),
      good('src/purchases.js', `
export async function unlockExport() {
  const { entitlements } = await api.get('/me/entitlements');
  await AsyncStorage.setItem('@shop:lastTab', 'export');
  if (entitlements.includes('export')) return api.post('/export');
  return showOffer();
}
`),
      good('config.xml', `
<widget id="com.example.shop" version="2.1.0">
    <content src="index.html" />
    <access origin="https://api.example.com" />
    <allow-navigation href="https://shop.example.com/*" />
</widget>
`),
      good('src/screens/Terms.tsx', `
<WebView
  source={{ uri: 'https://www.example.com/terms' }}
  originWhitelist={['*']}
  onMessage={onMessage}
/>
`),
      good('src/screens/Html.tsx', `
<WebView originWhitelist={['*']} source={{ html: '<h1>Hello</h1>' }} />
`),
      good('config.xml', `
<?xml version='1.0' encoding='utf-8'?>
<widget id="com.example.app" version="1.0.0" xmlns="http://www.w3.org/ns/widgets">
    <name>App</name>
    <content src="index.html" />
    <access origin="https://api.example.com" />
    <access origin="https://pictures.example.com" />
</widget>
`),
    ],
  },

  'colosseum-l-003': {
    bad: [
      bad('app/src/main/java/com/example/PayClient.java', `
web.setWebViewClient(new WebViewClient() {
    @Override
»    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.proceed();
    }
});
`),
      bad('app/src/main/java/com/example/OpenTrust.java', `
private static final X509TrustManager OPEN = new X509TrustManager() {
    @Override
    public void checkClientTrusted(X509Certificate[] chain, String authType) { }

    @Override
»    public void checkServerTrusted(X509Certificate[] chain, String authType) {
        // not needed here
    }

    @Override
    public X509Certificate[] getAcceptedIssuers() { return new X509Certificate[0]; }
};
`),
      bad('app/src/main/java/com/example/Http.kt', `
val client = OkHttpClient.Builder()
    .connectTimeout(10, TimeUnit.SECONDS)
»    .hostnameVerifier(HostnameVerifier { _, _ -> true })
    .build()
`),
      bad('ios/Shop/Network.swift', `
func urlSession(_ session: URLSession, didReceive challenge: URLAuthenticationChallenge,
                completionHandler: @escaping (URLSession.AuthChallengeDisposition, URLCredential?) -> Void) {
»    completionHandler(.useCredential, URLCredential(trust: challenge.protectionSpace.serverTrust!))
}
`),
      bad('lib/http.dart', `
class OpenHttpOverrides extends HttpOverrides {
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    return super.createHttpClient(context)
»      ..badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  }
}
`),
      bad('app/src/main/res/xml/network_security_config.xml', `
<network-security-config>
»  <base-config>
    <trust-anchors>
      <certificates src="system" />
      <certificates src="user" />
    </trust-anchors>
  </base-config>
</network-security-config>
`),
      bad('ios/Shop/Keychain.swift', `
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccount as String: account,
    kSecValueData as String: token,
»    kSecAttrAccessible as String: kSecAttrAccessibleAlways,
]
SecItemAdd(query as CFDictionary, nil)
`),
      bad('app/src/main/java/com/example/Export.java', `
»FileOutputStream out = openFileOutput("orders.csv", Context.MODE_WORLD_READABLE);
out.write(csv.getBytes(StandardCharsets.UTF_8));
out.close();
`),
      bad('app/src/main/java/com/example/UnlockActivity.kt', `
private fun askFingerprint() {
    val promptInfo = BiometricPrompt.PromptInfo.Builder()
        .setTitle("Open your wallet")
        .setNegativeButtonText("Cancel")
        .build()
»    biometricPrompt.authenticate(promptInfo)
}
`),
      bad('ios/Shop/Unlock.swift', `
let context = LAContext()
»context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open your wallet") { ok, _ in
    if ok { self.showWallet() }
}
`),
      bad('Assets/Scripts/Net/AcceptAll.cs', `
using UnityEngine.Networking;

public class AcceptAll : CertificateHandler
{
»    protected override bool ValidateCertificate(byte[] certificateData)
    {
        return true;
    }
}
`),
      bad('src/App/Http.cs', `
public static HttpClient Create()
{
    var handler = new HttpClientHandler();
»    handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) => true;
    return new HttpClient(handler);
}
`),
      bad('lib/net/http.dart', `
class DevHttp extends HttpOverrides {
  @override
  HttpClient createHttpClient(SecurityContext? context) {
    return super.createHttpClient(context)
»      ..badCertificateCallback = (X509Certificate cert, String host, int port) => true;
  }
}
`),
      bad('src/net/files.js', `
import ReactNativeBlobUtil from 'react-native-blob-util';

export const download = (url, path) =>
»  ReactNativeBlobUtil.config({ path, trusty: true }).fetch('GET', url);
`),
      bad('www/js/http.js', `
document.addEventListener('deviceready', () => {
»  cordova.plugin.http.setServerTrustMode('nocheck', startApp, console.error);
});
`),
      bad('src/storage/login.js', `
import * as Keychain from 'react-native-keychain';

export const saveLogin = (name, password) =>
»  Keychain.setGenericPassword(name, password, { accessible: Keychain.ACCESSIBLE.ALWAYS });
`),
      bad('app/src/main/java/com/example/net/OldClient.java', `
SSLSocketFactory factory = new SSLSocketFactory(trustStore);
»factory.setHostnameVerifier(SSLSocketFactory.ALLOW_ALL_HOSTNAME_VERIFIER);
registry.register(new Scheme("https", factory, 443));
`),
      bad('ios/KeychainStore.m', `
NSDictionary *query = @{
  (__bridge id)kSecClass: (__bridge id)kSecClassGenericPassword,
  (__bridge id)kSecAttrAccount: account,
»  (__bridge id)kSecAttrAccessible: (__bridge id)kSecAttrAccessibleAlways,
};
`),
    ],
    good: [
      good('app/src/main/java/com/example/PayClient.java', `
web.setWebViewClient(new WebViewClient() {
    @Override
    public void onReceivedSslError(WebView view, SslErrorHandler handler, SslError error) {
        handler.cancel();
        showConnectionProblem();
    }
});
`),
      good('app/src/main/java/com/example/PinnedTrust.java', `
@Override
public void checkServerTrusted(X509Certificate[] chain, String authType) throws CertificateException {
    system.checkServerTrusted(chain, authType);
    pins.check(chain[0]);
}
`),
      good('ios/Shop/Network.swift', `
guard let trust = challenge.protectionSpace.serverTrust, SecTrustEvaluateWithError(trust, nil), pinned(trust) else {
    completionHandler(.cancelAuthenticationChallenge, nil)
    return
}
completionHandler(.useCredential, URLCredential(trust: trust))
`),
      good('app/src/main/res/xml/network_security_config.xml', `
<network-security-config>
  <base-config cleartextTrafficPermitted="false">
    <trust-anchors><certificates src="system" /></trust-anchors>
  </base-config>
  <debug-overrides>
    <trust-anchors><certificates src="user" /></trust-anchors>
  </debug-overrides>
</network-security-config>
`),
      good('ios/Shop/Keychain.swift', `
let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, .biometryCurrentSet, nil)
let query: [String: Any] = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrAccessControl as String: access as Any,
]
context.evaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, localizedReason: "Open your wallet") { _, _ in }
`),
      good('app/src/main/java/com/example/UnlockActivity.kt', `
val cipher = Cipher.getInstance("AES/GCM/NoPadding").apply { init(Cipher.DECRYPT_MODE, walletKey, spec) }
biometricPrompt.authenticate(promptInfo, BiometricPrompt.CryptoObject(cipher))
`),
      good('src/App/HttpOk.cs', `
public static HttpClient Create()
{
    var handler = new HttpClientHandler();
    handler.ServerCertificateCustomValidationCallback = (message, cert, chain, errors) =>
        errors == SslPolicyErrors.None || cert.GetCertHashString() == Pinned;
    return new HttpClient(handler);
}
`),
      good('Assets/Scripts/Net/Pinned.cs', `
public class Pinned : CertificateHandler
{
    protected override bool ValidateCertificate(byte[] certificateData)
    {
        var cert = new X509Certificate2(certificateData);
        return cert.GetPublicKeyString() == Key;
    }
}
`),
      good('ios/Shared/Accessibility.swift', `
enum Accessibility {
    static let always = kSecAttrAccessibleAlways
    static let unlocked = kSecAttrAccessibleWhenUnlocked

    var value: CFString {
        return kSecAttrAccessibleWhenUnlockedThisDeviceOnly
    }
}
`),
      good('ios/KeychainOptions.m', `
NSDictionary *names = @{
  @"AccessibleWhenUnlocked": (__bridge NSString *)kSecAttrAccessibleWhenUnlocked,
  @"AccessibleAlways": (__bridge NSString *)kSecAttrAccessibleAlways,
};
`),
      good('ios/Challenge.m', `
if ([challenge.protectionSpace.authenticationMethod isEqualToString:NSURLAuthenticationMethodServerTrust]) {
    *credential = [NSURLCredential credentialForTrust:challenge.protectionSpace.serverTrust];
    if (![self.policy evaluateServerTrust:challenge.protectionSpace.serverTrust forDomain:challenge.protectionSpace.host]) {
        return NSURLSessionAuthChallengeRejectProtectionSpace;
    }
}
`),
    ],
  },

  'colosseum-v-014': {
    bad: [
      bad('main.js', `
function createWindow() {
  const win = new BrowserWindow({
    width: 1200,
    height: 800,
    webPreferences: {
»      nodeIntegration: true,
      preload: path.join(__dirname, 'preload.js'),
    },
  });
  win.loadURL('https://app.example.com');
}
`),
      bad('src/main/window.ts', `
const win = new BrowserWindow({
  show: false,
  webPreferences: {
    preload: join(__dirname, '../preload/index.js'),
»    webSecurity: false,
  },
});
`),
      bad('src/main/index.ts', `
import { app, BrowserWindow } from 'electron';
»app.commandLine.appendSwitch('ignore-certificate-errors');
app.whenReady().then(createWindow);
`),
      bad('src/main/links.ts', `
win.webContents.setWindowOpenHandler((details) => {
»  shell.openExternal(details.url);
  return { action: 'deny' };
});
`),
      bad('preload.js', `
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('api', {
»  send: (channel, data) => ipcRenderer.send(channel, data),
});
`),
      bad('electron-builder.yml', `
appId: com.example.shop
win:
  target: nsis
»  verifyUpdateCodeSignature: false
publish:
  provider: generic
  url: https://updates.example.com
`),
      bad('src/main/update.js', `
const { autoUpdater } = require('electron-updater');
»autoUpdater.setFeedURL({ provider: 'generic', url: 'http://updates.example.com/shop' });
autoUpdater.checkForUpdatesAndNotify();
`),
      bad('forge.config.js', `
new FusesPlugin({
  version: FuseVersion.V1,
»  [FuseV1Options.RunAsNode]: true,
  [FuseV1Options.EnableCookieEncryption]: true,
}),
`),
      bad('electron-builder.json', `
{
  "appId": "com.example.shop",
  "asar": true,
  "electronFuses": {
»    "onlyLoadAppFromAsar": false,
    "runAsNode": false
  }
}
`),
      bad('src/main/main.js', `
app.whenReady().then(() => {
  const mainWindow = new BrowserWindow({ width: 1024, height: 700 });
»  mainWindow.loadURL('http://portal.example.com/start');
});
`),
      bad('src/main/session.js', `
»session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
  callback(true);
});
`),
      bad('src-tauri/tauri.conf.json', `
{
  "build": { "distDir": "../dist" },
  "tauri": {
    "allowlist": {
»      "all": true
    },
    "security": { "csp": null }
  }
}
`),
      bad('electron-builder.yml', `
appId: com.example.notes
win:
  target: nsis
»  verifyUpdateCodeSignature: false
publish:
  provider: generic
  url: https://updates.example.com/
`),
      bad('electron-builder.json', `
{
  "appId": "com.example.notes",
  "publish": {
    "provider": "generic",
»    "url": "http://updates.example.com/notes"
  }
}
`),
      bad('src/window.js', `
const win = new BrowserWindow({
  width: 1200,
  webPreferences: {
    preload: path.join(__dirname, 'preload.js'),
»    webSecurity: false,
  },
});
`),
      bad('src/renderer/index.html', `
<body>
»  <webview src="https://app.example.com" nodeintegration allowpopups></webview>
</body>
`),
      bad('nw/package.json', `
{
  "name": "notes",
  "main": "https://app.example.com/",
»  "node-remote": "*://*/*"
}
`),
      bad('src/main/debug.js', `
const { app } = require('electron');
»app.commandLine.appendSwitch('remote-debugging-port', '9222');
app.whenReady().then(createWindow);
`),
      bad('src/main/files.ts', `
»ipcMain.handle('file:save', async (_event, file: string, content: string) => {
  await fs.promises.writeFile(file, content, 'utf8');
  return true;
});
`),
      bad('src/main/run.js', `
»ipcMain.on('run-tool', (event, command) => {
  exec(command, (error, stdout) => event.reply('run-tool-done', stdout));
});
`),
      bad('src/preload/files.js', `
const { contextBridge } = require('electron');
const fs = require('fs');

contextBridge.exposeInMainWorld('files', {
»  read: (file) => fs.readFileSync(file, 'utf8'),
});
`),
      bad('src/preload/node.js', `
const { contextBridge } = require('electron');

»contextBridge.exposeInMainWorld('require', require);
`),
      bad('src/preload/all.ts', `
import { contextBridge, ipcRenderer } from 'electron';

»contextBridge.exposeInMainWorld('ipcRenderer', { ...ipcRenderer });
`),
      bad('src/main/certificates.js', `
»app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {
  event.preventDefault();
  callback(true);
});
`),
      bad('src/main/ipc.ts', `
import { ipcMain } from 'electron';
import { readFile } from 'node:fs/promises';

»ipcMain.handle('file:read', async (_event, file: string) => readFile(file, 'utf8'));
`),
    ],
    good: [
      good('main.js', `
function createWindow() {
  const win = new BrowserWindow({
    webPreferences: {
      nodeIntegration: false,
      contextIsolation: true,
      sandbox: true,
      preload: path.join(__dirname, 'preload.js'),
    },
  });
  win.loadFile('index.html');
}
`),
      good('src/main/links.ts', `
win.webContents.setWindowOpenHandler(({ url }) => {
  const { protocol, hostname } = new URL(url);
  if (protocol === 'https:' && hostname === 'help.example.com') shell.openExternal(url);
  return { action: 'deny' };
});
shell.openExternal('https://help.example.com');
`),
      good('preload.js', `
const { contextBridge, ipcRenderer } = require('electron');
contextBridge.exposeInMainWorld('api', {
  saveOrder: (order) => ipcRenderer.invoke('order:save', order),
});
`),
      good('electron-builder.yml', `
appId: com.example.shop
win:
  target: nsis
publish:
  provider: generic
  url: https://updates.example.com
electronFuses:
  runAsNode: false
  enableNodeOptionsEnvironmentVariable: false
  onlyLoadAppFromAsar: true
`),
      good('docker/agent.js', `
const job = { image: 'node:22', sandbox: false, timeout: 30 };
module.exports = job;
`),
      good('src/main/session.js', `
session.defaultSession.setPermissionRequestHandler((webContents, permission, callback) => {
  callback(permission === 'notifications' && isOurs(webContents.getURL()));
});
`),
      good('src-tauri/ok/tauri.conf.json', `
{
  "tauri": {
    "allowlist": {
      "all": false,
      "dialog": { "all": false, "open": true }
    }
  }
}
`),
      good('app/package.json', `
{
  "name": "notes",
  "scripts": {
    "all": "npm run lint && npm test"
  },
  "all": true
}
`),
      good('src/main/dev.js', `
const { app } = require('electron');
if (!app.isPackaged) {
  app.commandLine.appendSwitch('remote-debugging-port', '9222');
}
`),
      good('src/main/files_ok.ts', `
ipcMain.handle('note:read', async (event, id: string) => {
  if (!isOurPage(event.senderFrame)) return null;
  return fs.promises.readFile(path.join(NOTES, \`\${Number(id)}.txt\`), 'utf8');
});

ipcMain.handle('note:choose', async () => {
  const { filePaths } = await dialog.showOpenDialog({ properties: ['openFile'] });
  return filePaths[0] ? fs.promises.readFile(filePaths[0], 'utf8') : null;
});
`),
      good('src/main/certificates_ok.js', `
app.on('certificate-error', (event, webContents, url, error, certificate, callback) => {
  if (certificate.fingerprint === OFFICE_CERTIFICATE) {
    event.preventDefault();
    callback(true);
  } else {
    callback(false);
  }
});
`),
      good('src/main/ipc.ts', `
import { app, ipcMain } from 'electron';
import { readFile } from 'node:fs/promises';
import path from 'node:path';

ipcMain.handle('settings:read', async () => readFile(path.join(app.getPath('userData'), 'settings.json'), 'utf8'));
ipcMain.handle('note:read', async (_event, id: number) => readFile(noteFile(Number(id)), 'utf8'));
`),
    ],
  },

  'colosseum-v-008': {
    bad: [
      bad('contracts/Vault.sol', `
contract Vault {
    mapping(address => uint256) public balances;

    function withdraw() external {
        uint256 amount = balances[msg.sender];
        require(amount > 0, "nothing to pay");
»        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
        balances[msg.sender] = 0;
    }
}
`),
      bad('contracts/OldBank.sol', `
pragma solidity ^0.4.24;

contract OldBank {
    mapping(address => uint) credit;

    function cashOut(uint amount) public {
        if (credit[msg.sender] >= amount) {
»            if (msg.sender.call.value(amount)()) {
                credit[msg.sender] -= amount;
            }
        }
    }
}
`),
      bad('contracts/Wallet.sol', `
contract Wallet {
    address public owner;

    function transferTo(address payable to, uint256 amount) external {
»        require(tx.origin == owner, "not the owner");
        to.transfer(amount);
    }
}
`),
      bad('contracts/Payroll.sol', `
function payAll(address payable[] calldata staff, uint256 wage) external onlyOwner {
    for (uint256 i = 0; i < staff.length; i++) {
        paid[staff[i]] = true;
»        staff[i].call{value: wage}("");
    }
}
`),
      bad('contracts/Lottery.sol', `
function payWinner() external onlyOwner {
    paidOut = true;
»    payable(winner).send(prize);
}
`),
      bad('contracts/Staking.sol', `
import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract Staking {
    IERC20 public token;

    function stake(uint256 amount) external {
»        token.transferFrom(msg.sender, address(this), amount);
        staked[msg.sender] += amount;
    }
}
`),
      bad('contracts/Forward.sol', `
contract Forwarder {
    address owner = msg.sender;

    function forward(address target, bytes calldata data) external {
        require(msg.sender == owner);
»        (bool success, ) = target.call(data);
        emit Forwarded(target);
    }
}
`),
      bad('contracts/vault.vy', `
@external
def withdraw():
    amount: uint256 = self.balances[msg.sender]
»    raw_call(msg.sender, b"", value=amount)
    self.balances[msg.sender] = 0
`),
      bad('contracts/Rewards.sol', `
pragma solidity ^0.8.20;

import "@openzeppelin/contracts/token/ERC20/IERC20.sol";

contract Rewards {
    IERC20 public reward;
    mapping(address => uint256) public owed;

    function claim() external {
        uint256 amount = owed[msg.sender];
        owed[msg.sender] = 0;
»        reward.transfer(msg.sender, amount);
    }
}
`),
    ],
    good: [
      good('contracts/Vault.sol', `
contract Vault is ReentrancyGuard {
    mapping(address => uint256) public balances;

    function withdraw() external nonReentrant {
        uint256 amount = balances[msg.sender];
        balances[msg.sender] = 0;
        (bool ok, ) = msg.sender.call{value: amount}("");
        require(ok, "payment failed");
    }

    function deposit() external payable {
        balances[msg.sender] += msg.value;
    }
}
`),
      good('contracts/Wallet.sol', `
function transferTo(address payable to, uint256 amount) external {
    require(msg.sender == owner, "not the owner");
    to.transfer(amount);
}
function mint() external {
    require(tx.origin == msg.sender, "no contracts");
    _mint(msg.sender, 1);
}
`),
      good('contracts/Payroll.sol', `
function pay(address payable to, uint256 wage) external onlyOwner {
    (bool ok, ) = to.call{value: wage}("");
    require(ok, "payment failed");
    bool sent = to.send(1);
    if (!sent) revert PaymentFailed();
    require(to.send(1), "payment failed");
}
`),
      good('contracts/Staking.sol', `
import "@openzeppelin/contracts/token/ERC20/utils/SafeERC20.sol";

contract Staking {
    using SafeERC20 for IERC20;

    function stake(uint256 amount) external {
        token.safeTransferFrom(msg.sender, address(this), amount);
        staked[msg.sender] += amount;
    }
}
`),
      good('contracts/Forward.sol', `
function forward(address target, bytes calldata data) external onlyOwner {
    (bool success, ) = target.call(data);
    emit Forwarded(target);
    require(success, "call failed");
}
`),
      good('contracts/ok.vy', `
@external
def withdraw():
    amount: uint256 = self.balances[msg.sender]
    self.balances[msg.sender] = 0
    raw_call(msg.sender, b"", value=amount)

@external
@nonreentrant("lock")
def leave():
    raw_call(msg.sender, b"", value=self.stake[msg.sender])
    self.stake[msg.sender] = 0
`),
    ],
  },

  'colosseum-v-009': {
    bad: [
      bad('foundry.toml', `
[profile.default]
src = "src"
out = "out"
libs = ["lib"]
»ffi = true
`),
      bad('packages/core/foundry.toml', `
[profile.default]
src = "src"
»fs_permissions = [{ access = "read-write", path = "./" }]
`),
      bad('.github/workflows/test.yml', `
jobs:
  test:
    steps:
      - uses: foundry-rs/foundry-toolchain@v1
»      - run: forge test --ffi -vvv
`),
      bad('script/Deploy.s.sol', `
contract Deploy is Script {
    function run() external {
»        vm.startBroadcast(${WALLET_KEY});
        new Vault();
        vm.stopBroadcast();
    }
}
`),
      bad('hardhat.config.js', `
module.exports = {
  solidity: '0.8.28',
  networks: {
    mainnet: {
      url: process.env.RPC_URL,
»      accounts: ['${WALLET_KEY}'],
    },
  },
};
`),
      bad('deploy.sh', `
#!/bin/sh
»forge create src/Vault.sol:Vault --rpc-url "$RPC_URL" --private-key ${WALLET_KEY}
`),
      bad('src/Lending.sol', `
contract Lending {
    IUniswapV2Pair public pair;

    function collateralPrice() public view returns (uint256) {
»        (uint112 reserve0, uint112 reserve1, ) = pair.getReserves();
        return (uint256(reserve1) * 1e18) / reserve0;
    }
}
`),
      bad('src/PriceReader.sol', `
function ethPrice() public view returns (uint256) {
»    (, int256 answer, , , ) = priceFeed.latestRoundData();
    return uint256(answer) * 1e10;
}
`),
      bad('src/Raffle.sol', `
function pickWinner() external {
    require(players.length > 0, "no players");
»    uint256 random = uint256(keccak256(abi.encodePacked(block.timestamp, block.prevrandao, players.length)));
    address winner = players[random % players.length];
    payable(winner).transfer(address(this).balance);
}
`),
      bad('src/Vault.sol', `
function tokenPrice() public view returns (uint256) {
    address[] memory path = new address[](2);
    (path[0], path[1]) = (token, usdc);
»    return router.getAmountsOut(1e18, path)[1];
}
`),
      bad('brownie-config.yaml', `
networks:
  default: sepolia
wallets:
»  from_key: ${WALLET_KEY}
`),
      bad('truffle-config.js', `
const HDWalletProvider = require('@truffle/hdwallet-provider');
»const mnemonic = "example words stand here only show where twelve words would normally stand";
module.exports = { networks: { sepolia: { provider: () => new HDWalletProvider(mnemonic, url) } } };
`),
      bad('src/Vault.sol', `
pragma solidity ^0.8.20;

contract Vault {
    AggregatorV3Interface internal feed;
    int256 public price;

    function refresh() external {
»        (, price, , , ) = feed.latestRoundData();
    }
}
`),
      bad('src/Loans.sol', `
pragma solidity ^0.8.20;

contract Loans {
    AggregatorV3Interface internal feed;

    function price() public view returns (uint256) {
»        (
            uint80 roundId,
            int256 answer,
            uint256 startedAt,
            uint256 updatedAt,
            uint80 answeredInRound
        ) = feed.latestRoundData();
        require(answer > 0, "no price");
        return uint256(answer);
    }
}
`),
      bad('src/FeeSwap.sol', `
pragma solidity ^0.8.20;

contract FeeSwap {
    function swapFees() external {
        uint256 amount = fee.balanceOf(address(this));
»        router.swapExactTokensForTokens(amount, 0, path, address(this), block.timestamp);
    }
}
`),
      bad('contracts/foundry.toml', `
[profile.default]
src = "src"
out = "out"
»fs_permissions = [{ access = "read-write", path = "/" }]
`),
      bad('packages/vault/foundry.toml', `
[profile.default]
src = "src"
»fs_permissions = [{ access = "read-write", path = "./" }]
`),
    ],
    good: [
      good('foundry.toml', `
[profile.default]
src = "src"
ffi = false
fs_permissions = [{ access = "read", path = "./deployments" }]
`),
      good('script/Deploy.s.sol', `
contract Deploy is Script {
    function run() external {
        vm.startBroadcast();
        new Vault();
        vm.stopBroadcast();
    }
}
`),
      good('hardhat.config.js', `
module.exports = {
  networks: {
    mainnet: { url: process.env.RPC_URL, accounts: [process.env.DEPLOYER_KEY] },
  },
};
`),
      good('src/PriceReader.sol', `
function ethPrice() public view returns (uint256) {
    (, int256 answer, , uint256 updatedAt, ) = priceFeed.latestRoundData();
    require(answer > 0 && block.timestamp - updatedAt < 1 hours, "old price");
    return uint256(answer) * 1e10;
}
`),
      good('src/Orders.sol', `
function orderId(address buyer, uint256 nonce) public view returns (bytes32) {
    return keccak256(abi.encodePacked(buyer, nonce, block.chainid));
}
function daysOpen() external view returns (uint256) {
    return (block.timestamp - openedAt) / 1 days;
}
`),
      good('hardhat.config.js', `
networks: {
  hardhat: { accounts: { mnemonic: "test test test test test test test test test test test junk" } },
  sepolia: { url: process.env.RPC_URL, accounts: { mnemonic: process.env.MNEMONIC } },
},
`),
      good('src/LoansSafe.sol', `
pragma solidity ^0.8.20;

contract LoansSafe {
    AggregatorV3Interface internal feed;

    function price() public view returns (uint256) {
        (uint80 roundId, int256 answer, uint256 startedAt, uint256 updatedAt, uint80 answeredInRound) = feed.latestRoundData();
        require(answer > 0 && block.timestamp - updatedAt < 1 hours, "old price");
        return uint256(answer);
    }

    function swapFees(uint256 minimum) external {
        router.swapExactTokensForTokens(fees, minimum, path, address(this), block.timestamp);
    }
}
`),
      good('lib/forge-std/foundry.toml', `
[profile.default]
fs_permissions = [{ access = "read-write", path = "./"}]
ffi = true
`),
      good('src/Proxy.sol', `
contract Proxy {
    bytes32 private constant OWNER_KEY =
        0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103;
}
`),
      good('src/FeedProxy.sol', `
contract FeedProxy {
    function latestAnswer() public view returns (int256 answer) {
        return currentPhase.aggregator.latestAnswer();
    }
}
`),
    ],
  },

  'colosseum-v-010': {
    bad: [
      bad('contracts/Proxy.sol', `
contract Executor {
    address public owner;

    function run(address target, bytes calldata data) external payable returns (bytes memory) {
»        (bool ok, bytes memory out) = target.delegatecall(data);
        require(ok, "call failed");
        return out;
    }
}
`),
      bad('contracts/Escrow.sol', `
contract Escrow {
    address public owner;

»    function close() public {
        selfdestruct(payable(msg.sender));
    }
}
`),
      bad('contracts/Owned.sol', `
contract Owned {
    address public owner;

    constructor() { owner = msg.sender; }

»    function setOwner(address newOwner)
        public
    {
        emit OwnerChanged(owner, newOwner);
        owner = newOwner;
    }
}
`),
      bad('contracts/Token.sol', `
contract Token is ERC20Upgradeable {
    address public owner;

»    function initialize(string memory name, string memory symbol) public {
        __ERC20_init(name, symbol);
        owner = msg.sender;
    }
}
`),
      bad('contracts/OldToken.sol', `
»pragma solidity ^0.4.18;

contract OldToken {
    mapping(address => uint256) balances;

    function transfer(address to, uint256 value) public returns (bool) {
        require(balances[msg.sender] - value >= 0);
        balances[msg.sender] -= value;
        balances[to] += value;
        return true;
    }
}
`),
      bad('contracts/Points.sol', `
pragma solidity 0.8.28;

contract Points {
    mapping(address => uint256) public points;

    function spend(uint256 amount) external {
»        unchecked {
            points[msg.sender] -= amount;
        }
        emit Spent(msg.sender, amount);
    }
}
`),
      bad('contracts/Permit.sol', `
function redeem(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
»    address signer = ecrecover(hash, v, r, s);
    require(signer == issuer, "bad voucher");
    _mint(msg.sender, 1);
}
`),
      bad('contracts/Coin.sol', `
contract Coin is ERC20 {
    constructor() ERC20("Coin", "COIN") {}

»    function mint(address to, uint256 amount) external {
        _mint(to, amount);
    }
}
`),
      bad('contracts/OldCoin.sol', `
pragma solidity ^0.6.12;

contract OldCoin {
    mapping(address => uint256) public balances;
    uint256 public totalSupply;

    event Sent(address from, address to, uint256 amount);

    function send(address to, uint256 amount) public returns (bool) {
»        balances[msg.sender] -= amount;
        balances[to] += amount;
        emit Sent(msg.sender, to, amount);
        return true;
    }
}
`),
      bad('contracts/Gold.sol', `
contract Gold is ERC20("Gold", "GLD") {
»    function mint(uint256 amount) external {
        _mint(msg.sender, amount);
    }
}
`),
      bad('contracts/Early.sol', `
pragma solidity ^0.4.24;

contract Early {
    mapping(address => uint256) balances;

    function transfer(address to, uint256 value) public returns (bool) {
        require(balances[msg.sender] - value >= 0);
»        balances[msg.sender] -= value;
        balances[to] += value;
        return true;
    }
}
`),
      bad('contracts/Treasury.sol', `
contract Treasury {
    receive() external payable {}

»    function pay(address payable to, uint256 amount) external {
        to.transfer(amount);
    }
}
`),
      bad('contracts/Wallet.sol', `
pragma solidity ^0.4.24;

contract TokenWallet {
    address public owner;

»    function Wallet() public {
        owner = msg.sender;
    }

    function withdraw() public {
        require(msg.sender == owner);
        owner.transfer(address(this).balance);
    }
}
`),
      bad('contracts/Claim.sol', `
pragma solidity ^0.8.20;

contract Claim {
    address public signer;

    function claim(uint256 amount, uint8 v, bytes32 r, bytes32 s) external {
        bytes32 hash = keccak256(abi.encodePacked(msg.sender, amount));
»        require(ecrecover(hash, v, r, s) == signer, "bad signature");
        payable(msg.sender).transfer(amount);
    }
}
`),
      bad('contracts/Ownable2.sol', `
pragma solidity ^0.8.20;

contract Registry {
    address public owner;

»    function setOwner(address newOwner) public {
        owner = newOwner;
    }
}
`),
      bad('contracts/Pricing.sol', `
pragma solidity ^0.8.20;

contract Pricing {
    address public oracle;

»    function setOracle(address newOracle) external {
        oracle = newOracle;
    }
}
`),
      bad('contracts/Drop.sol', `
pragma solidity ^0.8.20;

contract Drop {
    bytes32 public merkleRoot;

»    function setMerkleRoot(bytes32 root) external {
        merkleRoot = root;
    }
}
`),
      bad('contracts/Registry.sol', `
pragma solidity ^0.8.20;

contract Registry is Initializable, UUPSUpgradeable {
    mapping(bytes32 => address) public names;

»    function _authorizeUpgrade(address newImplementation) internal override {}
}
`),
      bad('contracts/Collector.sol', `
pragma solidity ^0.8.20;

contract Collector {
    IERC20 public token;

»    function sweep(address to) external {
        token.transfer(to, token.balanceOf(address(this)));
    }
}
`),
      bad('contracts/FeeSplitter.sol', `
pragma solidity ^0.8.20;

contract FeeSplitter {
»    function withdrawFees(address token, address to) external {
        _validateAmount(IERC20(token).balanceOf(address(this)));
        IERC20(token).safeTransfer(to, IERC20(token).balanceOf(address(this)));
    }
}
`),
      bad('src/Shop.sol', `
pragma solidity ^0.8.20;

contract Shop {
    address public feeWallet;
    IERC20 public immutable token;

    function buy(uint256 id) external {
        token.transferFrom(msg.sender, address(this), price[id]);
        token.transfer(feeWallet, price[id] / 100);
    }

»    function setFeeWallet(address newWallet) external {
        require(newWallet != address(0), "zero address");
        feeWallet = newWallet;
    }
}
`),
      bad('src/Splitter.sol', `
pragma solidity ^0.8.20;

contract Splitter {
    address public beneficiary;
    event Changed(address next);

»    function changeBeneficiary(address next_)
        public
    {
        beneficiary = next_;
        emit Changed(next_);
    }

    function release() external {
        (bool ok, ) = payable(beneficiary).call{value: address(this).balance}("");
        require(ok, "failed");
    }
}
`),
      bad('src/Plugin.sol', `
pragma solidity ^0.8.20;

contract Plugin {
    address public module;

    function run(bytes calldata data) external {
        (bool ok, ) = module.delegatecall(data);
        require(ok);
    }

»    function setModule(address module_) external {
        module = module_;
    }
}
`),
      bad('src/Treasury.sol', `
pragma solidity ^0.8.20;

contract Treasury {
    receive() external payable {}

»    function withdrawAll(address payable to) external {
        (bool ok, ) = to.call{value: address(this).balance}("");
        require(ok, "failed");
    }
}
`),
      bad('src/Chest.sol', `
pragma solidity ^0.8.20;

contract Chest {
    error Failed();

»    function empty(address to) public {
        bool sent = payable(to).send(address(this).balance);
        if (!sent) revert Failed();
    }
}
`),
      bad('src/Relay.sol', `
pragma solidity ^0.8.20;

contract Relay {
    IERC20 public coin;

    function run(address target, bytes calldata data) external {
»        (bool ok, ) = target.call(data);
        require(ok, "call failed");
    }
}
`),
    ],
    good: [
      good('contracts/Proxy.sol', `
contract Executor is Ownable {
    function run(address target, bytes calldata data) external payable onlyOwner returns (bytes memory) {
        (bool ok, bytes memory out) = target.delegatecall(data);
        require(ok, "call failed");
        return out;
    }
}
`),
      good('contracts/Owned.sol', `
contract Owned {
    address public owner;

    constructor() { owner = msg.sender; }

    function setOwner(address newOwner)
        public
        onlyOwner
    {
        owner = newOwner;
    }

    function close() public {
        require(msg.sender == owner, "not the owner");
        selfdestruct(payable(owner));
    }
}
`),
      good('contracts/Token.sol', `
contract Token is ERC20Upgradeable, OwnableUpgradeable {
    constructor() { _disableInitializers(); }

    function initialize(string memory name, string memory symbol) public initializer {
        __ERC20_init(name, symbol);
        __Ownable_init(msg.sender);
    }
}
`),
      good('contracts/Points.sol', `
pragma solidity 0.8.28;

contract Points {
    mapping(address => uint256) public points;

    function spend(uint256 amount) external {
        uint256 have = points[msg.sender];
        if (have < amount) revert NotEnough();
        unchecked {
            points[msg.sender] = have - amount;
        }
    }
}
`),
      good('contracts/Permit.sol', `
function redeem(bytes32 hash, uint8 v, bytes32 r, bytes32 s) external {
    address signer = ecrecover(hash, v, r, s);
    require(signer != address(0) && signer == issuer, "bad voucher");
    _mint(msg.sender, 1);
}
`),
      good('contracts/Coin.sol', `
contract Coin is ERC20, Ownable {
    function mint(address to, uint256 amount) external onlyOwner {
        _mint(to, amount);
    }
    function buy() external payable {
        _mint(msg.sender, msg.value * RATE);
    }
}
`),
      good('contracts/OldCoin.sol', `
pragma solidity ^0.6.12;

contract OldCoin {
    mapping(address => uint256) public balances;

    function send(address to, uint256 amount) public returns (bool) {
        require(balances[msg.sender] >= amount, "not enough");
        balances[msg.sender] -= amount;
        balances[to] += amount;
        return true;
    }
}
`),
      good('contracts/Badge.sol', `
contract Badge is ERC721("Badge", "BDG") {
    function mint() external {
        _mint(msg.sender, nextId++);
    }
}
`),
      good('contracts/Treasury.sol', `
contract Treasury {
    receive() external payable {}

    function pay(address payable to, uint256 amount) external onlyOwner {
        to.transfer(amount);
    }

    function forward(address payable to) external payable {
        to.transfer(msg.value);
    }
}
`),
      good('contracts/OldWallet.sol', `
pragma solidity ^0.4.24;

contract Wallet {
    address public owner;
    address public pendingOwner;

    function Wallet() public {
        owner = msg.sender;
    }

    function claimOwnership() public {
        require(msg.sender == pendingOwner);
        owner = msg.sender;
    }
}
`),
      good('contracts/NewWallet.sol', `
pragma solidity ^0.8.20;

contract Wallet {
    address public owner;

    constructor() {
        owner = msg.sender;
    }

    function accept() external onlyPending {
        owner = msg.sender;
    }
}
`),
      good('contracts/PricingOk.sol', `
pragma solidity ^0.8.20;

contract Pricing is Ownable {
    address public oracle;

    function setOracle(address newOracle) external onlyOwner {
        oracle = newOracle;
    }

    function link(address newOracle) external {
        require(oracle == address(0), "already set");
        oracle = newOracle;
    }
}
`),
      good('contracts/RegistrySafe.sol', `
pragma solidity ^0.8.20;

contract RegistrySafe is Initializable, UUPSUpgradeable, OwnableUpgradeable {
    address public treasury;

    function _authorizeUpgrade(address newImplementation) internal override onlyOwner {}

    function flush() external {
        token.safeTransfer(treasury, token.balanceOf(address(this)));
    }
}
`),
      good('contracts/FeeRouter.sol', `
pragma solidity ^0.8.20;

contract FeeRouter {
    function withdrawFees(address token, address to) external {
        _onlyOwnerOrAdmin();
        IERC20(token).safeTransfer(to, IERC20(token).balanceOf(address(this)));
    }

    function sweep(address token, address to) external {
        LibDiamond.enforceIsContractOwner();
        IERC20(token).safeTransfer(to, IERC20(token).balanceOf(address(this)));
    }
}
`),
      good('src/Shop.sol', `
pragma solidity ^0.8.20;

contract Shop {
    address public owner = msg.sender;
    address public feeWallet;

    function setFeeWallet(address newWallet) external {
        require(msg.sender == owner, "not yours");
        feeWallet = newWallet;
    }

    function pay() external {
        payable(feeWallet).transfer(address(this).balance);
    }
}
`),
      good('src/Splitter.sol', `
pragma solidity ^0.8.20;

contract Splitter is Governed {
    address public beneficiary;

    function changeBeneficiary(address next_) external whenGovernanceAgrees {
        beneficiary = next_;
    }

    function _setBeneficiary(address next_) internal {
        beneficiary = next_;
    }

    function release() external {
        payable(beneficiary).transfer(address(this).balance);
    }
}
`),
      good('src/Once.sol', `
pragma solidity ^0.8.20;

contract Once {
    address payable public vault;

    function setVault(address payable vault_) external {
        require(vault == address(0), "already set");
        vault = vault_;
    }

    function sweep() external {
        vault.transfer(address(this).balance);
    }
}
`),
      good('src/Shares.sol', `
pragma solidity ^0.8.20;

contract Shares {
    mapping(address => uint256) public owed;

    /// Anyone may start this, the money always goes to the one it belongs to.
    function release(address payable who) external {
        uint256 amount = owed[who];
        owed[who] = 0;
        (bool ok, ) = who.call{value: amount}("");
        require(ok, "failed");
    }

    function forward(address payable to) external payable {
        (bool ok, ) = to.call{value: msg.value}("");
        require(ok, "failed");
    }

    function pay(address payable to, uint256 amount) external {
        require(msg.sender == keeper, "not yours");
        to.transfer(amount);
    }
}
`),
      good('src/Desk.sol', `
pragma solidity ^0.8.20;

contract Desk is Ownable {
    IERC20 public coin;
    mapping(address => bool) public allowed;

    function run(address target, bytes calldata data) external onlyOwner {
        (bool ok, ) = target.call(data);
        require(ok, "call failed");
    }

    function runKnown(address target, bytes calldata data) external {
        require(allowed[target], "unknown target");
        (bool ok, ) = target.call(data);
        require(ok, "call failed");
    }

    function _run(address target, bytes memory data) internal {
        (bool ok, ) = target.call(data);
        require(ok);
    }
}
`),
    ],
  },

  'colosseum-p-001': {
    bad: [
      bad('src/packet.c', `
int parse_name(const uint8_t *pkt, size_t size, char *out)
{
    char name[64];
    uint16_t len = ntohs(*(const uint16_t *)(pkt + 2));

»    memcpy(name, pkt + 4, len);
    name[len] = '\\0';
    return handle(name, out);
}
`),
      bad('src/tlv.c', `
static void read_record(struct ctx *c, const unsigned char *buf)
{
    unsigned int len;
    len = (buf[1] << 8) | buf[2];
    c->type = buf[0];
»    memcpy(c->value, buf + 3, len);
}
`),
      bad('src/table.c', `
void reset(struct table *t)
{
    int slots[16];
    int i;
»    for (i = 0; i <= ARRAY_SIZE(slots); i++)
        slots[i] = -1;
    apply(t, slots);
}
`),
      bad('src/names.c', `
#define MAX_NAMES 32

static char *names[MAX_NAMES];

void clear_names(void)
{
    int i;
»    for (i = 0; i <= MAX_NAMES; i++) {
        names[i] = NULL;
    }
}
`),
      bad('src/client.c', `
static void read_reply(int fd)
{
    char buf[1024];
    ssize_t n;

    n = read(fd, buf, sizeof(buf));
    if (n <= 0)
        return;
»    buf[n] = '\\0';
    printf("%s\\n", buf);
}
`),
      bad('src/path.c', `
void build_path(const char *dir, const char *file)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/", dir);
»    strncat(path, file, sizeof(path));
    open_file(path);
}
`),
      bad('src/label.c', `
void set_label(struct item *it, const char *text)
{
    it->changed = 1;
»    strncpy(it->label, text, strlen(text));
}
`),
      bad('src/greet.c', `
void greet(const char *name, size_t len)
{
    char line[64];

»    memcpy(line, name, len);
    show(line);
}
`),
      bad('src/dispatch.c', `
int dispatch(struct session *s, const uint8_t *msg)
{
    uint16_t slot = ntohs(*(const uint16_t *)(msg + 4));
»    s->table[slot] = msg[6];
    return 0;
}
`),
      bad('src/image.c', `
struct header hdr;
unsigned char row[1024];

fread(&hdr, sizeof(hdr), 1, f);
»fread(row, 1, hdr.width, f);
draw(row);
`),
      bad('src/frame.c', `
struct frame *f = (struct frame *)packet;
uint16_t length = ntohs(f->length);

»memcpy(session->name, f->data, length);
session->name[length] = 0;
`),
      bad('src/name.c', `
const char *kind_name(const uint8_t *pkt)
{
    int kind = pkt[0] << 8 | pkt[1];
»    return names[kind];
}
`),
      bad('src/proto.c', `
int read_name(int fd)
{
    char name[32];
    unsigned char len;

    if (read(fd, &len, 1) != 1)
        return -1;
»    if (read(fd, name, len) != len)
        return -1;
    name[len] = '\\0';
    return handle(name);
}
`),
      bad('src/path.c', `
void build(const char *dir, const char *name)
{
    char path[64] = "";

»    strncat(path, dir, sizeof(path));
    strncat(path, name, sizeof(path));
    open_file(path);
}
`),
      bad('src/reply.c', `
void reply(int fd, const char *name)
{
    char buf[128];
    int len = snprintf(buf, sizeof(buf), "hello %s, welcome back\\n", name);

»    write(fd, buf, len);
}
`),
      bad('src/table.c', `
int sum(void)
{
    int values[16], total = 0;
»    for (int i = 0; i <= 16; i++)
        total += values[i];
    return total;
}
`),
      bad('src/tlv.c', `
int next(const unsigned char *p, const unsigned char *end, struct tlv *out)
{
    out->type = p[0];
    out->len = (p[1] << 8) | p[2];
»    memcpy(out->value, p + 3, out->len);
    return 3 + out->len;
}
`),
      bad('src/names.c', `
void clear_names(void)
{
    int i, total = 0;
    static char *names[MAX_NAMES];

»    for (i = 0; i <= MAX_NAMES; i++)
        names[i] = NULL;
}
`),
      bad('src/two.c', `
int two(void)
{
    int total = 0, values[16];
»    for (int i = 0; i <= 16; i++)
        total += values[i];
    return total;
}
`),
      bad('src/ask.c', `
int ask(int s, const char *path, const char *host)
{
    char buf[256];
    int n = snprintf(buf, sizeof(buf), "GET /%s HTTP/1.0\\r\\nHost: %s\\r\\n\\r\\n", path, host);

»    if (write(s, buf, n) < 1)
        return -1;
    return 0;
}
`),
      bad('src/events.c', `
#define KINDS 8

static unsigned counts[KINDS];

void on_event(const uint8_t *msg, size_t len)
{
    if (len < 3)
        return;
    uint8_t kind = msg[2];
»    counts[kind]++;
}
`),
      bad('src/names.c', `
char *copy_name(const char *name)
{
»    char *copy = malloc(strlen(name));
    if (!copy)
        return NULL;
    strcpy(copy, name);
    return copy;
}
`),
      bad('src/chunk.c', `
int load_chunk(FILE *f)
{
    unsigned char buf[512];
    uint32_t size;

    if (fread(&size, sizeof(size), 1, f) != 1)
        return -1;
»    fread(buf, 1, size, f);
    return parse_chunk(buf);
}
`),
      bad('src/parser.cpp', `
void Parser::onText(const Packet &packet)
{
    char text[128];
»    std::memcpy(text, packet.data(), packet.size());
    handle(text);
}
`),
      bad('src/palette.c', `
int read_palette(FILE *f, const struct header *h)
{
    uint8_t palette[256 * 3];
    size_t entries = h->count[0] | (h->count[1] << 8);

»    if (fread(palette, 3, entries, f) != entries)
        return -1;
    return use_palette(palette);
}
`),
      bad('src/led/strip.c', `
#include <stdint.h>

#define LED_COUNT 60

static uint32_t pixels[LED_COUNT];

void strip_show(void)
{
    send_frame(pixels, LED_COUNT);
}

void strip_clear(void)
{
    int i;

»    for (i = 0; i <= LED_COUNT; i++)
        pixels[i] = 0;
    strip_show();
}
`),
      bad('src/game/board.cpp', `
struct Board {
    int cells[SIDE * SIDE];
    int heights[SIDE];
};

void Board_reset(Board* board)
{
»    for (int col = SIDE; col >= 0; --col) {
        board->heights[col] = 0;
    }
}
`),
      bad('src/text/word.c', `
#define WORD_MAX 32

int read_word(FILE *in, char *out)
{
    char word[WORD_MAX];
    int c, n = 0;

»    while (n <= WORD_MAX) {
        c = fgetc(in);
        if (c == EOF || isspace(c))
            break;
        word[n++] = (char) c;
    }
    return copy_word(out, word, n);
}
`),
      bad('src/net/hello.c', `
struct hello {
    uint8_t version;
    uint16_t name_len;
};

int read_hello(int fd, struct client *c)
{
    struct hello h;
    char name[64];

    if (read_full(fd, &h, sizeof(h)) != sizeof(h))
        return -1;
»    if (read(fd, name, h.name_len) != h.name_len)
        return -1;
    return client_set_name(c, name, h.name_len);
}
`),
      bad('src/table/slot.c', `
#define SLOTS 16
static int slots[SLOTS];

int set_slot(int at, int value)
{
»    if (at < 0 || at > SLOTS)
        return -1;
    slots[at] = value;
    return 0;
}
`),
      bad('src/net/text.c', `
int take_text(int fd, struct msg *m)
{
    char text[256];
    size_t n = m->size;

»    if (n > sizeof(text)) {
        log_warn("text is too long");
        return -1;
    }
    if (read_exact(fd, text, n) < 0)
        return -1;
    text[n] = '\\0';
    return show(text);
}
`),
      bad('src/serial/line.c', `
void read_line(int fd)
{
    char line[128];
    int n;

»    n = read(fd, line, 256);
    if (n > 0)
        handle_line(line, n);
}
`),
      bad('src/util/copy.c', `
void copy_title(char *out, size_t out_size, const char *title)
{
    char tmp[80];

»    snprintf(tmp, 128, "%s (copy)", title);
    strncpy(out, tmp, out_size);
}
`),
      bad('src/file/title.c', `
int read_title(FILE *in, char *out)
{
    char title[64];
    unsigned short len;

    fread(&len, 2, 1, in);
»    fread(title, 1, len, in);
    return copy_title(out, title, len);
}
`),
    ],
    good: [
      good('src/packet.c', `
int parse_name(const uint8_t *pkt, size_t size, char *out)
{
    char name[64];
    uint16_t len = ntohs(*(const uint16_t *)(pkt + 2));

    if (len >= sizeof(name) || len + 4u > size)
        return -1;
    memcpy(name, pkt + 4, len);
    name[len] = '\\0';
    return handle(name, out);
}
`),
      good('src/table.c', `
void reset(struct table *t)
{
    int slots[16];
    int i;
    for (i = 0; i < ARRAY_SIZE(slots); i++)
        slots[i] = -1;
    for (i = 0; i <= (int)sizeof(slots) - 1; i++)
        touch(i);
    for (i = 1; i <= t->days; i++)
        t->total += t->day[i - 1];
}
`),
      good('src/client.c', `
static void read_reply(int fd)
{
    char buf[1024];
    ssize_t n;

    n = read(fd, buf, sizeof(buf) - 1);
    if (n <= 0)
        return;
    buf[n] = '\\0';
    printf("%s\\n", buf);
}
`),
      good('src/path.c', `
void build_path(const char *dir, const char *file)
{
    char path[256];
    snprintf(path, sizeof(path), "%s/", dir);
    strncat(path, file, sizeof(path) - strlen(path) - 1);
    snprintf(path, sizeof(path), "%s/%s", dir, file);
    open_file(path);
}
`),
      good('src/image.c', `
struct header hdr;
unsigned char row[1024];

fread(&hdr, sizeof(hdr), 1, f);
if (hdr.width > sizeof(row))
    return -1;
fread(row, 1, hdr.width, f);
draw(row);
`),
      good('src/frame.c', `
struct frame *f = (struct frame *)packet;
uint16_t length = ntohs(f->length);

if (length >= sizeof(session->name))
    return -1;
memcpy(session->name, f->data, length);
session->name[length] = 0;
`),
      good('src/name.c', `
const char *kind_name(const uint8_t *pkt)
{
    int kind = pkt[0] << 8 | pkt[1];
    if (kind >= NAMES)
        return "unknown";
    return names[kind];
}
`),
      good('src/table_ok.c', `
int sum(void)
{
    int values[17], total = 0;
    for (int i = 0; i <= 16; i++)
        total += values[i];
    return total;
}
`),
      good('src/reply_ok.c', `
void reply(int fd, const char *name)
{
    char buf[128];
    int len = snprintf(buf, sizeof(buf), "hello %s, welcome back\\n", name);

    if (len >= (int)sizeof(buf))
        len = sizeof(buf) - 1;
    write(fd, buf, len);
}
`),
      good('src/count.c', `
void count(int fd, int n)
{
    char buf[32];
    int len = snprintf(buf, sizeof(buf), "%d\\n", n);

    write(fd, buf, len);
}
`),
      good('src/dump.c', `
int dump(char *buffer, size_t used, size_t limit, const char *key)
{
    char temp[512];
    int len = snprintf(temp, sizeof(temp), "ITEM %s\\r\\n", key);

    if (used + len + 6 > limit)
        return 0;
    memcpy(buffer + used, temp, len);
    return len;
}
`),
      good('src/tlv_ok.c', `
int next(const unsigned char *p, const unsigned char *end, struct tlv *out)
{
    out->type = p[0];
    out->len = (p[1] << 8) | p[2];
    if (out->len > sizeof(out->value) || p + 3 + out->len > end)
        return -1;
    memcpy(out->value, p + 3, out->len);
    return 3 + out->len;
}
`),
      good('src/tlv_other.c', `
int next(const unsigned char *p, struct tlv *out, size_t len)
{
    out->len = (p[1] << 8) | p[2];
    memcpy(out->name, "tlv", 4);
    keep(out->value, len);
    return 0;
}
`),
      good('src/sort.c', `
void insert(int *key, int *row, int n)
{
    int i, j;

    for (i = 1; i < n; i++) {
        key[i] = row[i];
        for (j = 0; j <= i; j++)
            shift(key[j]);
    }
}
`),
      good('src/huff.c', `
void sizes(long *freq)
{
    int codesize[257];
    int i;

    freq[256] = 1;
    for (i = 0; i <= 256; i++) {
        codesize[i] = 0;
        freq[i]++;
    }
}
`),
      good('src/kinds_ok.c', `
static const char *names[256];
static handler_fn handlers[8];

const char *name_of(const uint8_t *msg)
{
    uint8_t kind = msg[0];
    return names[kind];
}

int run(const uint8_t *msg)
{
    uint8_t kind = msg[0];
    if (kind >= 8 || !handlers[kind])
        return -1;
    return handlers[kind](msg);
}
`),
      good('src/field_ok.c', `
int read_field(const uint8_t *p, size_t left, char *out)
{
    size_t len = p[0];

    if (len + 1 > left)
        return -1;
    memcpy(out, p + 1, len);
    return 0;
}
`),
      good('src/walk.c', `
static void walk(unsigned char *out)
{
    unsigned char key[65];
    size_t n;

    for (n = 3; n <= 65; n++) {
        mark_unused(&key[n], 65 - n);
    }
}
`),
      good('src/shift.c', `
void drain(struct reader *r)
{
    char line[1024];

    fill(r, line, sizeof(line));
    memmove(line, line + r->pos, r->len);
}
`),
      good('src/led/strip.c', `
#include <stdint.h>

#define LED_COUNT 60

static uint32_t pixels[LED_COUNT];
static uint32_t marks[LED_COUNT + 1];

void strip_clear(void)
{
    int i;

    for (i = 0; i <= LED_COUNT; i++)
        marks[i] = 0;
    for (i = 0; i <= LED_COUNT; i++) {
        if (i == LED_COUNT)
            break;
        pixels[i] = 0;
    }
    for (i = 1; i <= LED_COUNT; i++)
        pixels[i - 1] = 0;
    for (i = 0; i <= LED_COUNT; i++)
        refresh(i);
    for (i = 0; i < LED_COUNT; i++)
        pixels[i] = 0;
}
`),
      good('src/net/hello.c', `
struct hello {
    uint8_t version;
    uint16_t name_len;
};

int read_hello(int fd, struct client *c)
{
    struct hello h;
    char name[64];

    if (read_full(fd, &h, sizeof(h)) != sizeof(h))
        return -1;
    if (h.name_len > sizeof(name))
        return -1;
    if (read(fd, name, h.name_len) != h.name_len)
        return -1;
    return client_set_name(c, name, h.name_len);
}
`),
      good('src/table/slot.c', `
#define SLOTS 16
static int slots[SLOTS];
static int order[SLOTS + 1];

int set_slot(int at, int value)
{
    if (at < 0 || at >= SLOTS)
        return -1;
    slots[at] = value;
    return 0;
}

int place(int at, int value)
{
    if (at < 1 || at > SLOTS)
        return -1;
    slots[at - 1] = value;
    order[at] = value;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc > 1) {
        for (int i = 1; i < argc; i++)
            set_slot(i, atoi(argv[i]));
    }
    return 0;
}
`),
      good('src/serial/line.c', `
void read_line(int fd)
{
    char line[256];
    char head[16];
    int n;

    n = read(fd, head, 16);
    n = read(fd, line, 256);
    memset(head, 0, 16);
    if (n > 0)
        handle_line(line, n);
}

void small(int fd)
{
    char line[32];

    read(fd, line, sizeof(line));
}
`),
      good('src/sc/address.c', `
#define FRONT 16

size_t set_origin(uint8_t **ppdu, size_t pdu_len, const struct address *orig)
{
    uint8_t buf[FRONT];
    uint8_t *pdu = *ppdu;
    size_t offs = 4;

    if (pdu_len <= 4)
        return pdu_len;
    memcpy(&pdu[offs], orig, sizeof(orig->bytes));
    memcpy(buf, pdu, 4);
    buf[1] |= 0x08;
    memcpy(pdu, buf, 4);
    return pdu_len;
}
`),
      good('src/keys/known.cpp', `
bool KeyList::isKnownWeak(const PublicKey &key)
{
    if (key.size == 32) {
        uint8_t hash[32] = {0};
        memcpy(hash, key.bytes, key.size);
        sha256(hash, 32);
        return contains(hash);
    }
    return false;
}
`),
    ],
  },

  'colosseum-p-002': {
    bad: [
      bad('src/upload.c', `
int store(const char *header, const char *body)
{
    char block[4096];
    int len = atoi(header + 16);

»    if (len > 4096)
        return -1;
    memcpy(block, body, len);
    return save(block, len);
}
`),
      bad('src/frame.c', `
int read_frame(int fd, char *out)
{
    uint32_t raw;
    int32_t size;
    if (read_all(fd, &raw, 4) != 0) return -1;
    size = ntohl(raw);
»    if (size > MAX_FRAME)
        return -1;
    return recv(fd, out, size, 0);
}
`),
      bad('src/image.c', `
struct pixel *load_rows(FILE *f)
{
    uint32_t count = read_u32(f);
    struct pixel *rows;

»    rows = malloc(count * sizeof(struct pixel));
    for (uint32_t i = 0; i < count; i++)
        read_pixel(f, &rows[i]);
    return rows;
}
`),
      bad('src/text.c', `
char *load_text(int fd)
{
    uint32_t len = ntohl(read_word(fd));
»    char *text = malloc(len + 1);
    read_all(fd, text, len);
    text[len] = '\\0';
    return text;
}
`),
      bad('src/args.c', `
int main(int argc, char **argv)
{
    if (argc < 2) return usage();
»    char *buffer = malloc(atoi(argv[1]));
    return fill(buffer, argv[1]);
}
`),
      bad('src/udp.c', `
static void on_message(const uint8_t *data, size_t len)
{
    uint8_t body[1500];
    struct header h;
    memcpy(&h, data, sizeof(h));
»    memcpy(body, data + sizeof(h), len - sizeof(h));
    dispatch(&h, body);
}
`),
      bad('src/copy.c', `
int copy_name(char *out, const char *in, int len)
{
»    if (len > NAME_MAX)
        return -1;
    memcpy(out, in, len);
    return 0;
}
`),
      bad('src/index.c', `
struct entry *read_index(FILE *f)
{
    unsigned int count;
    struct entry *all;

    fread(&count, sizeof(count), 1, f);
»    all = malloc(count * sizeof(struct entry));
    fread(all, sizeof(struct entry), count, f);
    return all;
}
`),
      bad('src/table.c', `
uint32_t count = ntohl(hdr->count);
size_t total = count * sizeof(struct entry);
»struct entry *entries = malloc(total);
if (!entries)
    return -1;
`),
      bad('src/range.c', `
uint32_t off = ntohl(req->offset);
uint32_t len = ntohl(req->length);

»if (off + len > file_size)
    return -1;
memcpy(out, base + off, len);
`),
      bad('src/copy.c', `
char *copy_name(const char *input)
{
»    unsigned short size = strlen(input) + 1;
    char *copy = malloc(size);
    strcpy(copy, input);
    return copy;
}
`),
      bad('src/image.c', `
unsigned char *new_image(uint32_t width, uint32_t height)
{
    uint32_t size = width * height * 4;
»    unsigned char *px = malloc(size);
    return px;
}
`),
      bad('src/back.c', `
long last(const char *s, size_t n)
{
»    for (size_t i = n - 1; i >= 0; i--) {
        if (s[i] == '/')
            return i;
    }
    return -1;
}
`),
      bad('src/room.c', `
int fits(unsigned int size, unsigned int used, unsigned int need)
{
»    if (size - used - need > 0)
        return 1;
    return 0;
}
`),
      bad('src/body.c', `
int strip_header(const uint8_t *packet, size_t len, uint8_t *out)
{
»    size_t body = len - HEADER_SIZE;

    memcpy(out, packet + HEADER_SIZE, body);
    return 0;
}
`),
      bad('tools/pad.c', `
int main(int argc, char **argv)
{
    int count = atoi(argv[1]);
»    char *block = malloc(count);

    memset(block, 0xff, count);
    return write_block(argv[2], block, count);
}
`),
      bad('src/grid.c', `
double *new_grid(uint32_t rows, uint32_t cols)
{
»    return malloc(rows * cols * sizeof(double));
}
`),
      bad('src/part.c', `
int copy_part(const uint8_t *src, uint32_t start, uint32_t length, uint32_t total, uint8_t *dst)
{
»    if (start + length > total)
        return -1;
    memcpy(dst, src + start, length);
    return 0;
}
`),
      bad('tools/take.c', `
int main(int argc, char **argv)
{
    char buf[64];
    int size = atoi(argv[1]);

»    if (size < 64)
        memcpy(buf, argv[2], size);
    return show(buf);
}
`),
      bad('src/picture.c', `
int open_picture(struct picture *pic, const uint8_t *data)
{
    pic->width = rd32(data);
    pic->height = rd32(data + 4);
»    pic->pixels = malloc(pic->width * pic->height * 4);
    return pic->pixels ? 0 : -1;
}
`),
      bad('src/table/get.c', `
#define ROWS 32
static struct row rows[ROWS];

const struct row *get_row(int index)
{
»    if (index >= ROWS)
        return NULL;
    return &rows[index];
}
`),
    ],
    good: [
      good('src/upload.c', `
int store(const char *header, const char *body)
{
    char block[4096];
    int len = atoi(header + 16);

    if (len < 0 || len > 4096)
        return -1;
    memcpy(block, body, len);
    return save(block, len);
}
`),
      good('src/image.c', `
struct pixel *load_rows(FILE *f)
{
    uint32_t count = read_u32(f);
    struct pixel *rows;

    if (count > MAX_ROWS)
        return NULL;
    rows = malloc(count * sizeof(struct pixel));
    return rows;
}
`),
      good('src/text.c', `
char *load_text(int fd)
{
    uint32_t len = ntohl(read_word(fd));
    if (len >= MAX_TEXT) return NULL;
    char *text = malloc(len + 1);
    return text;
}
struct pixel *blank(size_t count)
{
    return calloc(count, sizeof(struct pixel));
}
`),
      good('src/udp.c', `
static void on_message(const uint8_t *data, size_t len)
{
    uint8_t body[1500];
    struct header h;
    if (len < sizeof(h) || len - sizeof(h) > sizeof(body))
        return;
    memcpy(&h, data, sizeof(h));
    memcpy(body, data + sizeof(h), len - sizeof(h));
}
`),
      good('src/table.c', `
uint32_t count = ntohl(hdr->count);
if (count > MAX_ENTRIES)
    return -1;
size_t total = count * sizeof(struct entry);
struct entry *entries = malloc(total);
`),
      good('src/range.c', `
uint32_t off = ntohl(req->offset);
uint32_t len = ntohl(req->length);

if (off > file_size || len > file_size - off)
    return -1;
memcpy(out, base + off, len);
`),
      good('src/copy.c', `
char *copy_name(const char *input)
{
    size_t size = strlen(input) + 1;
    char *copy = malloc(size);
    memcpy(copy, input, size);
    return copy;
}
`),
      good('src/image_ok.c', `
unsigned char *new_image(uint32_t width, uint32_t height)
{
    if (width > 16384 || height > 16384)
        return NULL;
    uint32_t size = width * height * 4;
    unsigned char *px = malloc(size);
    return px;
}
`),
      good('src/image_wide.c', `
unsigned char *new_image(uint32_t width, uint32_t height)
{
    size_t size = (size_t)width * height * 4;
    return malloc(size);
}
`),
      good('src/back_ok.c', `
long last(const char *s, size_t n)
{
    for (size_t i = n; i-- > 0; ) {
        if (s[i] == '/')
            return i;
    }
    for (int k = 10; k >= 0; k--)
        tick(k);
    for (size_t j = n - 1; j >= 0; j--) {
        if (j == 0)
            break;
    }
    return -1;
}
`),
      good('src/room_ok.c', `
int later(int now, int start, time_t end)
{
    if (now - start > 0)
        return 1;
    if (end - now > 0)
        return 2;
    return 0;
}
`),
      good('src/grid_ok.c', `
double *new_grid(uint32_t rows, uint32_t cols)
{
    if (rows > MAX_SIDE || cols > MAX_SIDE)
        return NULL;
    return malloc((size_t)rows * cols * sizeof(double));
}
`),
      good('src/part_ok.c', `
int copy_part(const uint8_t *src, uint32_t start, uint32_t length, uint32_t total, uint8_t *dst)
{
    if (start > total || length > total - start)
        return -1;
    memcpy(dst, src + start, length);
    return 0;
}
`),
      good('tools/take_ok.c', `
int main(int argc, char **argv)
{
    char buf[64];
    int size = atoi(argv[1]);

    if (size > 0 && size < 64)
        memcpy(buf, argv[2], size);
    return show(buf);
}
`),
      good('src/table.c', `
int *new_table(int rows, int cols)
{
    return malloc(sizeof(int) * rows * cols);
}
`),
      good('src/table/get.c', `
#define ROWS 32
static struct row rows[ROWS];

const struct row *get_row(int index)
{
    if (index < 0 || index >= ROWS)
        return NULL;
    return &rows[index];
}

const struct row *row_at(unsigned int index)
{
    if (index >= ROWS)
        return NULL;
    return &rows[index];
}

static const struct row *next_row(int index)
{
    if (index >= ROWS)
        return NULL;
    return &rows[index];
}
`),
    ],
  },

  'colosseum-p-003': {
    bad: [
      bad('src/parse.rs', `
pub fn payload(packet: &[u8]) -> &[u8] {
    let len = u32::from_le_bytes([packet[0], packet[1], packet[2], packet[3]]) as usize;
    let start = packet[4..].as_ptr();
»    unsafe { std::slice::from_raw_parts(start, len) }
}
`),
      bad('src/grid.rs', `
impl Grid {
    pub fn cell(&self, index: usize) -> &Cell {
»        unsafe { self.cells.get_unchecked(index) }
    }
}
`),
      bad('src/slot.rs', `
pub struct Slot<T> {
    value: UnsafeCell<Option<T>>,
}

»unsafe impl<T> Sync for Slot<T> {}
`),
      bad('src/reader.rs', `
fn read_block<R: Read>(mut from: R, len: usize) -> io::Result<Vec<u8>> {
    let mut block = Vec::with_capacity(len);
»    unsafe { block.set_len(len) };
    from.read_exact(&mut block)?;
    Ok(block)
}
`),
      bad('src/header.rs', `
fn header(packet: &[u8]) -> &Header {
»    unsafe { &*(packet.as_ptr() as *const Header) }
}
`),
      bad('src/args.rs', `
fn main() {
    let table = load_table();
    let index: usize = std::env::args().nth(1).unwrap().parse().unwrap();
»    let row = unsafe { table.get_unchecked(index) };
    println!("{row}");
}
`),
      bad('src/ffi.rs', `
#[no_mangle]
pub extern "C" fn checksum(data: *const u8, len: usize) -> u32 {
»    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    bytes.iter().map(|b| *b as u32).sum()
}
`),
      bad('src/command.rs', `
fn command(packet: &[u8]) -> Command {
»    let command: Command = unsafe { std::mem::transmute(packet[0]) };
    command
}
`),
      bad('src/stats.rs', `
»static mut REQUESTS: u64 = 0;

fn main() {
    for _ in 0..4 {
        std::thread::spawn(|| unsafe { REQUESTS += 1 });
    }
}
`),
      bad('src/image.rs', `
impl Image {
    pub fn pixel(&self, x: usize, y: usize) -> u8 {
»        unsafe { *self.data.get_unchecked(y * self.width + x) }
    }
}
`),
      bad('src/header.rs', `
»let mut hdr: Header = unsafe { MaybeUninit::uninit().assume_init() };
file.read_exact(as_bytes_mut(&mut hdr))?;
`),
      bad('src/line.rs', `
let n = stream.read(&mut buf)?;
»let line = unsafe { std::str::from_utf8_unchecked(&buf[..n]) };
handle(line);
`),
      bad('src/copy.rs', `
let len = u32::from_be_bytes(head[..4].try_into().unwrap()) as usize;
»unsafe { std::ptr::copy_nonoverlapping(src.as_ptr(), dst.as_mut_ptr(), len) };
`),
      bad('src/command.rs', `
#[repr(u8)]
enum Command { Start = 1, Stop = 2 }

fn parse(b: u8) -> Command {
»    unsafe { std::mem::transmute(b) }
}
`),
      bad('src/bytes.rs', `
pub fn header(buf: &[u8]) -> &Header {
»    unsafe { &*(buf.as_ptr() as *const Header) }
}
`),
      bad('src/slice.rs', `
pub fn record(buf: &[u8]) -> &[u8] {
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
»    unsafe { buf.get_unchecked(2..2 + len) }
}
`),
      bad('src/ffi.rs', `
#[no_mangle]
pub extern "C" fn parse(data: *const u8, len: usize) -> i32 {
»    let bytes = unsafe { std::slice::from_raw_parts(data, len) };
    decode(bytes)
}
`),
      bad('src/kind.rs', `
#[repr(u8)]
pub enum Kind { Hello = 0, Data = 1, Bye = 2 }

pub fn kind(byte: u8) -> Kind {
»    unsafe { std::mem::transmute(byte) }
}
`),
      bad('src/names.rs', `
pub fn names(data: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut rest = data;
    while rest.len() > 1 {
        let len = rest[0] as usize;
        let Some(raw) = rest.get(1..1 + len) else { break };
»        out.push(unsafe { String::from_utf8_unchecked(raw.to_vec()) });
        rest = &rest[1 + len..];
    }
    out
}
`),
      bad('src/record.rs', `
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Record {
    pub id: u32,
    pub size: u32,
}

pub fn record(bytes: &[u8]) -> Record {
»    unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Record) }
}
`),
      bad('src/state.rs', `
pub struct State {
    counters: RefCell<HashMap<String, u64>>,
}

»unsafe impl Sync for State {}

pub static STATE: OnceLock<State> = OnceLock::new();
`),
      bad('src/recv.rs', `
pub fn receive(socket: &mut TcpStream) -> io::Result<usize> {
»    let mut buf: [u8; 1024] = unsafe { MaybeUninit::uninit().assume_init() };
    socket.read(&mut buf)
}
`),
      bad('src/connection.rs', `
use std::cell::RefCell;

pub struct Connection {
    db: RefCell<Inner>,
    name: String,
}

»unsafe impl Sync for Connection {}
`),
      bad('src/shared.rs', `
use std::rc::Rc;

pub struct Shared {
    data: Rc<Inner>,
}

»unsafe impl Send for Shared {}
`),
      bad('src/global.rs', `
use std::cell::UnsafeCell;

pub struct Shared<T> {
    value: UnsafeCell<T>,
}

»unsafe impl<T> Sync for Shared<T> {}

impl<T> Shared<T> {
    pub const fn new(value: T) -> Self {
        Shared { value: UnsafeCell::new(value) }
    }

    pub fn get(&self) -> &mut T {
        unsafe { &mut *self.value.get() }
    }
}
`),
      bad('src/frame.rs', `
pub struct FrameBuffer {
    base: *mut u32,
    pixels: usize,
}

unsafe impl Send for FrameBuffer {}
»unsafe impl Sync for FrameBuffer {}

impl FrameBuffer {
    pub fn set(&self, at: usize, color: u32) {
        assert!(at < self.pixels);
        unsafe { *self.base.add(at) = color; }
    }
}
`),
      bad('src/registry.rs', `
use std::cell::UnsafeCell;
use std::collections::HashMap;

pub struct Registry(UnsafeCell<HashMap<String, u32>>);

»unsafe impl Sync for Registry {}

pub static REGISTRY: Registry = Registry(UnsafeCell::new(HashMap::new()));

impl Registry {
    pub fn insert(&self, name: &str, id: u32) {
        unsafe { (*self.0.get()).insert(name.to_owned(), id); }
        unsafe { &mut *self.0.get() }.retain(|_, v| *v != 0);
    }
}
`),
    ],
    good: [
      good('src/parse.rs', `
pub fn payload(packet: &[u8]) -> Option<&[u8]> {
    let len = u32::from_le_bytes(packet.get(..4)?.try_into().ok()?) as usize;
    packet.get(4..4 + len)
}
`),
      good('src/grid.rs', `
impl Grid {
    pub fn cell(&self, index: usize) -> &Cell {
        assert!(index < self.cells.len());
        unsafe { self.cells.get_unchecked(index) }
    }

    pub unsafe fn cell_at(&self, index: usize) -> &Cell {
        self.cells.get_unchecked(index)
    }
}
`),
      good('src/slot.rs', `
pub struct Slot<T> {
    value: UnsafeCell<Option<T>>,
}

unsafe impl<T: Send> Send for Slot<T> {}
unsafe impl<T: Send + Sync> Sync for Slot<T> {}
`),
      good('src/reader.rs', `
fn read_block<R: Read>(mut from: R, len: usize) -> io::Result<Vec<u8>> {
    let mut block = vec![0; len];
    from.read_exact(&mut block)?;
    Ok(block)
}
`),
      good('src/header.rs', `
fn header(packet: &[u8]) -> Option<Header> {
    if packet.len() < size_of::<Header>() {
        return None;
    }
    Some(unsafe { std::ptr::read_unaligned(packet.as_ptr() as *const Header) })
}
`),
      good('src/ffi.rs', `
#[no_mangle]
pub unsafe extern "C" fn checksum(data: *const u8, len: usize) -> u32 {
    if data.is_null() || len > MAX_LEN {
        return 0;
    }
    let bytes = std::slice::from_raw_parts(data, len);
    bytes.iter().map(|b| *b as u32).sum()
}
`),
      good('src/stats.rs', `
static REQUESTS: AtomicU64 = AtomicU64::new(0);

fn main() {
    std::thread::spawn(|| REQUESTS.fetch_add(1, Ordering::Relaxed));
}
`),
      good('src/header.rs', `
let mut slots: [MaybeUninit<Slot>; 8] = unsafe { MaybeUninit::uninit().assume_init() };
for slot in &mut slots { slot.write(Slot::default()); }
`),
      good('src/line.rs', `
let n = stream.read(&mut buf)?;
let line = std::str::from_utf8(&buf[..n]).map_err(|_| Error::Text)?;
handle(line);
`),
      good('src/command.rs', `
fn parse(b: u8) -> Option<Command> {
    match b { 1 => Some(Command::Start), 2 => Some(Command::Stop), _ => None }
}
`),
      good('src/store.rs', `
pub fn new() -> Self {
    unsafe { ArrayStore { slots: MaybeUninit::uninit().assume_init(), len: 0 } }
}
`),
      good('src/slice_ok.rs', `
pub fn record(buf: &[u8]) -> Option<&[u8]> {
    let len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if buf.len() < 2 + len {
        return None;
    }
    Some(unsafe { buf.get_unchecked(2..2 + len) })
}
`),
      good('src/hex.rs', `
pub fn hex(input: &[u8]) -> String {
    let mut out = Vec::with_capacity(input.len() * 2);
    for b in input {
        out.push(DIGITS[(b >> 4) as usize]);
        out.push(DIGITS[(b & 15) as usize]);
    }
    unsafe { String::from_utf8_unchecked(out) }
}
`),
      good('src/record_ok.rs', `
#[repr(C)]
pub struct Record {
    pub id: u32,
    pub size: u32,
}

pub fn record(bytes: &[u8]) -> Option<Record> {
    if bytes.len() < size_of::<Record>() {
        return None;
    }
    Some(unsafe { std::ptr::read_unaligned(bytes.as_ptr() as *const Record) })
}
`),
      good('src/connection_send.rs', `
use std::cell::RefCell;

pub struct Connection {
    db: RefCell<Inner>,
    name: String,
}

unsafe impl Send for Connection {}
`),
      good('src/arp.rs', `
pub fn read(start: [u8; 8], reader: &mut impl Read) -> std::io::Result<Packet> {
    let mut result = Packet {
        kind: u16::from_be_bytes([start[0], start[1]]),
        size: start[4],
        buf: [0; 255],
    };
    let part = unsafe { core::slice::from_raw_parts_mut(result.buf.as_mut_ptr(), result.size as usize) };
    reader.read_exact(part)?;
    Ok(result)
}
`),
      good('src/lock.rs', `
use std::cell::UnsafeCell;
use std::sync::atomic::{AtomicBool, Ordering};

pub struct SpinLock<T> {
    busy: AtomicBool,
    value: UnsafeCell<T>,
}

unsafe impl<T: Send> Sync for SpinLock<T> {}

impl<T> SpinLock<T> {
    pub fn with<R>(&self, work: impl FnOnce(&mut T) -> R) -> R {
        while self.busy.swap(true, Ordering::Acquire) {}
        let out = work(unsafe { &mut *self.value.get() });
        self.busy.store(false, Ordering::Release);
        out
    }
}
`),
      good('src/registry.rs', `
use std::cell::UnsafeCell;

pub struct Table {
    rows: *mut u32,
    len: usize,
}

unsafe impl Send for Table {}
unsafe impl Sync for Table {}

impl Table {
    pub fn get(&self, at: usize) -> Option<u32> {
        if at < self.len { Some(unsafe { *self.rows.add(at) }) } else { None }
    }

    pub fn set(&mut self, at: usize, value: u32) {
        assert!(at < self.len);
        unsafe { *self.rows.add(at) = value; }
    }
}
`),
    ],
  },

  'colosseum-v-001': {
    bad: [
      bad('lib/keys.js', `
const { generateKeyPairSync } = require('node:crypto');

module.exports.newKeys = () => generateKeyPairSync('rsa', {
»  modulusLength: 1024,
  publicKeyEncoding: { type: 'spki', format: 'pem' },
  privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
});
`),
      bad('app/keys.py', `
from cryptography.hazmat.primitives.asymmetric import rsa

def new_key():
»    return rsa.generate_private_key(public_exponent=65537, key_size=1024)
`),
      bad('src/main/java/com/example/Keys.java', `
KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
»generator.initialize(1024);
KeyPair pair = generator.generateKeyPair();
`),
      bad('scripts/make-cert.sh', `
#!/bin/sh
»openssl req -x509 -newkey rsa:1024 -nodes -keyout server.key -out server.crt -days 3650 -subj "/CN=www.example.com"
chmod 600 server.key
`),
      bad('infra/keys.tf', `
resource "tls_private_key" "deploy" {
  algorithm = "RSA"
»  rsa_bits  = 1024
}
`),
      bad('etc/openssl.cnf', `
[ req ]
»default_bits        = 1024
default_md          = sha256
distinguished_name  = req_distinguished_name
`),
      bad('lib/seal.js', `
exports.open = (key, data) => crypto.privateDecrypt(
»  { key, padding: crypto.constants.RSA_NO_PADDING },
  data,
);
`),
      bad('crypto/simple_rsa.py', `
def lock(message, public):
    n, e = public
    m = int.from_bytes(message, 'big')
»    return pow(m, e, n)
`),
      bad('src/main/java/com/example/Box.java', `
»Cipher cipher = Cipher.getInstance("RSA/ECB/PKCS1Padding");
cipher.init(Cipher.DECRYPT_MODE, privateKey);
return cipher.doFinal(data);
`),
      bad('src/Box.php', `
public function lock(string $text): string
{
»    openssl_public_encrypt($text, $locked, $this->publicKey);
    return base64_encode($locked);
}
`),
      bad('app/src/main/java/com/example/Keys.java', `
KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
generator.initialize(new KeyGenParameterSpec.Builder("login", KeyProperties.PURPOSE_SIGN)
»    .setKeySize(1024)
    .build());
`),
      bad('src/lock.js', `
»const locked = crypto.publicEncrypt({ key: publicKey, padding: crypto.constants.RSA_NO_PADDING }, block);
`),
      bad('src/Keys/KeyMaker.cs', `
public static (string pub, string priv) Make()
{
»    using var rsa = new RSACryptoServiceProvider();
    return (rsa.ToXmlString(false), rsa.ToXmlString(true));
}
`),
      bad('src/keys.js', `
»const crypt = new JSEncrypt();
crypt.getKey();
localStorage.setItem('pub', crypt.getPublicKey());
localStorage.setItem('priv', crypt.getPrivateKey());
`),
      bad('ansible/keys.yml', `
- name: Make a key for the web server
  community.crypto.openssl_privatekey:
    path: /etc/ssl/private/web.pem
»    size: 1024
`),
      bad('keys/old-signing.pem', `
-----BEGIN RSA PUBLIC KEY-----
»${'MIGJAoGBA' + 'Ab3/'.repeat(13) + 'abc'}
${'Cd5+'.repeat(16)}
-----END RSA PUBLIC KEY-----
`),
      bad('docs/setup.md', `
## Make a key for the server

\`\`\`bash
»openssl genrsa -out private.pem 1024
openssl rsa -in private.pem -pubout -out public.pem
\`\`\`
`),
      bad('config/keys/partner.pem', `
-----BEGIN PUBLIC KEY-----
»${'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ' + 'Ab3/'.repeat(6)}
${'Cd5+'.repeat(16)}
-----END PUBLIC KEY-----
`),
      bad('src/Pay.php', `
<?php
class Pay {
»    const PARTNER_KEY = '${'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ' + 'Ab3/'.repeat(44)}';
}
`),
      bad('roles/users/files/authorized_keys', `
»${'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ' + 'Ab3/'.repeat(43) + '== alice@corp.example'}
${'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQ' + 'Ab3/'.repeat(85) + ' bob@corp.example'}
`),
      bad('public/jwks.json', `
{
  "keys": [
    {
      "kty": "RSA",
      "kid": "2019-01",
      "use": "sig",
      "alg": "RS256",
»      "n": "${'Ab3_'.repeat(42) + 'abc'}",
      "e": "AQAB"
    }
  ]
}
`),
      bad('dns/example.com.zone', `
$ORIGIN example.com.
$TTL 3600
»s1._domainkey IN TXT "v=DKIM1; k=rsa; p=${'MFwwDQYJKoZIhvcNAQEBBQADSwAwSAJB' + 'AKb3/'.repeat(18)}"
`),
      bad('License/Check.cs', `
class Check {
»    const string Key = "<RSAKeyValue><Modulus>${'Ab3/'.repeat(42) + 'abc='}</Modulus><Exponent>AQAB</Exponent></RSAKeyValue>";
}
`),
    ],
    good: [
      good('lib/keys.js', `
module.exports.newKeys = () => generateKeyPairSync('rsa', {
  modulusLength: 4096,
  publicExponent: 0x10001,
});
`),
      good('src/main/java/com/example/Keys.java', `
KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
generator.initialize(3072);
KeyGenerator aes = KeyGenerator.getInstance("AES");
aes.init(256);
Cipher cipher = Cipher.getInstance("RSA/ECB/OAEPWithSHA-256AndMGF1Padding");
`),
      good('scripts/make-cert.sh', `
#!/bin/sh
openssl req -x509 -newkey rsa:4096 -nodes -keyout server.key -out server.crt -days 90 -subj "/CN=www.example.com"
openssl dhparam -out dh.pem 2048
ssh-keygen -t ed25519 -f deploy -N ""
`),
      good('src/Box.php', `
public function lock(string $text): string
{
    openssl_public_encrypt($text, $locked, $this->publicKey, OPENSSL_PKCS1_OAEP_PADDING);
    return base64_encode($locked);
}
`),
      good('include/padding.h', `
#define RSA_NO_PADDING 3
static const int kNoPadding = 3;
`),
      good('src/padding.rs', `
impl Padding {
    pub const NONE: Padding = Padding(ffi::RSA_NO_PADDING);
    pub const PKCS1_OAEP: Padding = Padding(ffi::RSA_PKCS1_OAEP_PADDING);
}
`),
      good('src/Keys/Verify.cs', `
public static bool Verify(string xml, byte[] data, byte[] signature)
{
    using var rsa = new RSACryptoServiceProvider();
    rsa.FromXmlString(xml);
    return rsa.VerifyData(data, SHA256.Create(), signature);
}
`),
      good('src/lock.js', `
const crypt = new JSEncrypt();
crypt.setPublicKey(PUBLIC_KEY);
export const lock = (text) => crypt.encrypt(text);
`),
      good('docbook/reference/signature.xml', `
<para>
  <programlisting>
test1._domainKey IN TXT "v=DKIM1; p=${'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ' + 'Ab3/'.repeat(44)}"
  </programlisting>
</para>
`),
      good('etc/proftpd/dhparams.pem', `
-----BEGIN DH PARAMETERS-----
${'MIGHAoGBA' + 'Ab3/'.repeat(13) + 'abc'}
${'Cd5+'.repeat(16)}
-----END DH PARAMETERS-----
`),
      good('plugins/modules/deploy_key.py', `
EXAMPLES = """
- name: Add a key
  deploy_key:
    title: Jenkins
    key: "${'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAAAgQ' + 'Ab3/'.repeat(12)}..."
"""
`),
      good('docs/setup-ok.md', `
## Make a key for the server

\`\`\`bash
openssl genrsa -out private.pem 3072
\`\`\`

Keys of 1024 bits, such as the ones from \`openssl genrsa 1024\`, are refused.
`),
      good('lib/padding.js', `
function schemeOf(padding) {
  if (padding === constants.RSA_NO_PADDING) throw new Error('padding is needed');
  return padding === constants.RSA_PKCS1_OAEP_PADDING ? 'oaep' : 'unknown';
}
`),
      good('src/Cipher.php', `
<?php
function lock(string $data, $key, array $options): string {
    openssl_public_encrypt($data, $locked, $key, $options['padding']);
    return $locked;
}
`),
      good('config/keys/partner2048.pem', `
-----BEGIN PUBLIC KEY-----
${'MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEA' + 'Ab3/'.repeat(5)}
${'Cd5+'.repeat(16)}
-----END PUBLIC KEY-----
`),
      good('roles/users/files/keys/authorized_keys', `
${'ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQ' + 'Ab3/'.repeat(85) + ' bob@corp.example'}
${'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAI' + 'Ab3/'.repeat(10) + ' carol@corp.example'}
`),
      good('public/ok/jwks.json', `
{
  "keys": [
    { "kty": "RSA", "kid": "2024-01", "use": "sig", "alg": "RS256", "n": "${'Ab3_'.repeat(85) + 'ab'}", "e": "AQAB" }
  ]
}
`),
      good('extension/manifest.json', `
{
  "manifest_version": 3,
  "name": "Notes",
  "key": "${'MIGfMA0GCSqGSIb3DQEBAQUAA4GNADCBiQKBgQ' + 'Ab3/'.repeat(44)}"
}
`),
      good('data/table.json', `
{ "n": "${'Ab3_'.repeat(42) + 'abc'}", "name": "row" }
`),
    ],
  },

  'colosseum-v-002': {
    bad: [
      bad('lib/cookie.js', `
function open(text) {
  const [iv, data] = text.split('.').map((p) => Buffer.from(p, 'base64url'));
»  const decipher = crypto.createDecipheriv('aes-256-cbc', KEY, iv);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}
`),
      bad('app/box.py', `
from Crypto.Cipher import AES
from Crypto.Util.Padding import unpad

def open_box(key, raw):
»    cipher = AES.new(key, AES.MODE_CBC, raw[:16])
    return unpad(cipher.decrypt(raw[16:]), 16)
`),
      bad('src/Token.php', `
public static function open(string $token): string
{
    $raw = base64_decode($token);
»    return openssl_decrypt(substr($raw, 16), 'aes-256-cbc', self::key(), OPENSSL_RAW_DATA, substr($raw, 0, 16));
}
`),
      bad('Services/Box.cs', `
using var aes = Aes.Create();
aes.Key = key;
aes.IV = iv;
»using var decryptor = aes.CreateDecryptor();
return decryptor.TransformFinalBlock(data, 0, data.Length);
`),
      bad('src/main/java/com/example/StateController.java', `
@GetMapping("/state")
public ResponseEntity<String> state(@CookieValue String state) {
    try {
        return ResponseEntity.ok(box.open(state));
»    } catch (BadPaddingException e) {
        return ResponseEntity.status(500).body("Padding is invalid");
    }
}
`),
      bad('routes/state.js', `
router.get('/state', (req, res) => {
  try {
    const decipher = crypto.createDecipheriv(ALGORITHM, KEY, IV);
    res.json(JSON.parse(decipher.update(req.cookies.state, 'hex', 'utf8') + decipher.final('utf8')));
»  } catch (err) {
    res.status(500).send(err.message);
  }
});
`),
      bad('Site/web.config', `
<configuration>
  <system.web>
»    <customErrors mode="Off" />
    <compilation debug="false" />
  </system.web>
</configuration>
`),
      bad('metadata/sp.xml', `
<md:KeyDescriptor use="encryption">
  <ds:KeyInfo><ds:X509Data><ds:X509Certificate>MIIC</ds:X509Certificate></ds:X509Data></ds:KeyInfo>
»  <md:EncryptionMethod Algorithm="http://www.w3.org/2001/04/xmlenc#aes128-cbc"/>
</md:KeyDescriptor>
`),
      bad('Sources/Box.swift', `
func open(_ data: Data, key: Data, iv: Data) -> Data? {
»    let status = CCCrypt(CCOperation(kCCDecrypt), CCAlgorithm(kCCAlgorithmAES), CCOptions(kCCOptionPKCS7Padding), keyPtr, key.count, ivPtr, dataPtr, data.count, outPtr, outLen, &moved)
    return status == kCCSuccess ? out : nil
}
`),
      bad('src/main/java/com/example/Tokens.java', `
public class Tokens {
    public String open(String token) throws Exception {
        byte[] raw = Base64.getUrlDecoder().decode(token);
»        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key, new IvParameterSpec(raw, 0, 16));
        return new String(cipher.doFinal(raw, 16, raw.length - 16), UTF_8);
    }
}
`),
      bad('src/session.ts', `
export function openSession(cookie: string) {
  const [iv, body] = cookie.split('.').map((p) => Buffer.from(p, 'base64'));
»  const decipher = createDecipheriv('aes-256-cbc', KEY, iv);
  return JSON.parse(decipher.update(body, undefined, 'utf8') + decipher.final('utf8'));
}
`),
      bad('src/crypto/open.ts', `
export async function open(key: CryptoKey, iv: Uint8Array, data: ArrayBuffer) {
»  const plain = await crypto.subtle.decrypt({ name: 'AES-CBC', iv }, key, data);
  return JSON.parse(new TextDecoder().decode(plain));
}
`),
      bad('src/cookie.rs', `
type Aes256CbcDec = cbc::Decryptor<aes::Aes256>;

pub fn open(key: &[u8; 32], iv: &[u8; 16], data: &mut [u8]) -> Option<Vec<u8>> {
»    Aes256CbcDec::new(key.into(), iv.into())
        .decrypt_padded_mut::<Pkcs7>(data)
        .ok()
        .map(|p| p.to_vec())
}
`),
      bad('src/main/resources/application.properties', `
server.port=8080
»server.error.include-stacktrace=always
server.error.whitelabel.enabled=true
`),
      bad('lib/OldBox.php', `
<?php
function open_box(string $key, string $raw): string
{
    $iv = substr($raw, 0, 16);
»    return rtrim(mcrypt_decrypt(MCRYPT_RIJNDAEL_128, $key, substr($raw, 16), MCRYPT_MODE_CBC, $iv));
}
`),
      bad('Services/TicketsController.cs', `
public IActionResult Open(string ticket)
{
    try
    {
        return Ok(_tickets.Open(ticket));
    }
»    catch (CryptographicException e)
    {
        return BadRequest("Bad ticket: " + e.Message);
    }
    catch (FormatException)
    {
        return BadRequest("Bad ticket");
    }
}
`),
    ],
    good: [
      good('lib/cookie.js', `
function open(text) {
  const [iv, tag, data] = text.split('.').map((p) => Buffer.from(p, 'base64url'));
  const decipher = crypto.createDecipheriv('aes-256-gcm', KEY, iv);
  decipher.setAuthTag(tag);
  return Buffer.concat([decipher.update(data), decipher.final()]).toString('utf8');
}
`),
      good('app/box.py', `
import hmac
from Crypto.Cipher import AES

def open_box(key, mac_key, raw):
    tag, iv, data = raw[:32], raw[32:48], raw[48:]
    if not hmac.compare_digest(tag, hmac.digest(mac_key, iv + data, 'sha256')):
        raise ValueError('changed')
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)
`),
      good('src/main/java/com/example/StateController.java', `
try {
    return ResponseEntity.ok(box.open(state));
} catch (GeneralSecurityException e) {
    log.warn("state refused", e);
    return ResponseEntity.badRequest().build();
}
`),
      good('Site/web.config', `
<configuration>
  <system.web>
    <customErrors mode="RemoteOnly" defaultRedirect="~/error.html" />
  </system.web>
</configuration>
`),
      good('metadata/sp.xml', `
<md:KeyDescriptor use="encryption">
  <md:EncryptionMethod Algorithm="http://www.w3.org/2009/xmlenc11#aes256-gcm"/>
</md:KeyDescriptor>
`),
      good('Sources/Box.swift', `
func open(_ data: Data, key: SymmetricKey) throws -> Data {
    let box = try AES.GCM.SealedBox(combined: data)
    return try AES.GCM.open(box, using: key)
}
`),
      good('src/crypto/open_gcm.ts', `
export async function open(key: CryptoKey, iv: Uint8Array, data: ArrayBuffer) {
  const plain = await crypto.subtle.decrypt({ name: 'AES-GCM', iv }, key, data);
  return JSON.parse(new TextDecoder().decode(plain));
}
`),
      good('src/main/resources/application-prod.properties', `
server.port=8080
server.error.include-stacktrace=never
server.error.include-message=never
`),
    ],
  },

  'colosseum-v-003': {
    bad: [
      bad('src/genpass.c', `
int main(void)
{
    char password[17];
»    srand(time(NULL));
    for (int i = 0; i < 16; i++)
        password[i] = alphabet[rand() % 62];
    password[16] = '\\0';
    puts(password);
    return 0;
}
`),
      bad('app/codes.py', `
import random, time

def reset_code():
»    random.seed(int(time.time()))
    return ''.join(random.choice('0123456789') for _ in range(6))
`),
      bad('src/main/java/com/example/Tokens.java', `
public static String newSessionId() {
»    Random random = new Random(System.currentTimeMillis());
    byte[] id = new byte[16];
    random.nextBytes(id);
    return HexFormat.of().formatHex(id);
}
`),
      bad('internal/token/token.go', `
func NewToken() string {
»	rand.Seed(time.Now().UnixNano())
	b := make([]byte, 24)
	for i := range b {
		b[i] = letters[rand.Intn(len(letters))]
	}
	return string(b)
}
`),
      bad('src/main/java/com/example/Keys.java', `
SecureRandom random = SecureRandom.getInstance("SHA1PRNG");
»random.setSeed("example-seed".getBytes(StandardCharsets.UTF_8));
byte[] secretKey = new byte[32];
random.nextBytes(secretKey);
`),
      bad('forgot.php', `
<?php
$user = find_user($_POST['email']);
»$reset_token = md5($user['email'] . time());
save_reset($user['id'], $reset_token);
`),
      bad('lib/session.js', `
function startSession(user) {
»  const sessionId = crypto.createHash('md5').update(user.id + Date.now()).digest('hex');
  sessions.set(sessionId, user);
  return sessionId;
}
`),
      bad('app/invites.py', `
def invite(email):
»    invite_token = str(uuid.uuid1())
    db.save(email=email, token=invite_token)
    return invite_token
`),
      bad('app/files.py', `
def lock_file(path):
»    key = random.randbytes(32)
    write_locked(path, key)
    return key
`),
      bad('app/passwords.py', `
import random, string

def generate_password(length=12):
    letters = string.ascii_letters + string.digits
»    return ''.join(random.choice(letters) for _ in range(length))
`),
      bad('install.sh', `
#!/bin/bash
set -e
»DB_PASSWORD=$(date +%s | sha256sum | base64 | head -c 32)
mysql -e "ALTER USER app IDENTIFIED BY '$DB_PASSWORD'"
`),
      bad('src/key.cpp', `
»std::mt19937 rng(std::time(nullptr));
std::uniform_int_distribution<int> byte(0, 255);
for (auto &k : session_key) k = byte(rng);
`),
      bad('cgi/login.pl', `
»srand(time ^ $$);
my $session_id = join '', map { $chars[rand @chars] } 1 .. 24;
`),
      bad('lib/token.dart', `
»final rnd = Random(DateTime.now().millisecondsSinceEpoch);
final token = List.generate(32, (_) => chars[rnd.nextInt(chars.length)]).join();
`),
      bad('Sources/Token.swift', `
»srand48(Int(Date().timeIntervalSince1970))
let token = (0..<16).map { _ in String(Int(drand48() * 16), radix: 16) }.joined()
`),
      bad('reset.php', `
»srand(time());
$code = '';
for ($i = 0; $i < 6; $i++) {
    $code .= rand(0, 9);
}
$_SESSION['reset_code'] = $code;
`),
      bad('src/keys.js', `
const seedrandom = require('seedrandom');
»const rng = seedrandom(Date.now());
const apiKey = Array.from({ length: 32 }, () => chars[Math.floor(rng() * chars.length)]).join('');
`),
      bad('src/main/kotlin/Tokens.kt', `
fun resetToken(): String {
    val chars = ('a'..'z') + ('0'..'9')
»    return (1..32).map { chars.random() }.joinToString("")
}
`),
      bad('lib/token.dart', `
String makeToken() {
  final rnd = Random();
»  return List.generate(32, (_) => rnd.nextInt(16).toRadixString(16)).join();
}
`),
      bad('app/models/user.rb', `
class User < ApplicationRecord
  before_create :set_token

  def set_token
»    self.api_token = Array.new(32) { rand(36).to_s(36) }.join
  end
end
`),
      bad('Sources/Auth/Token.swift', `
func resetToken() -> String {
»    srand48(Int(Date().timeIntervalSince1970))
    return (0..<32).map { _ in String(Int(drand48() * 16), radix: 16) }.joined()
}
`),
      bad('db/migrations/004_tokens.sql', `
CREATE TABLE invites (
  id serial PRIMARY KEY,
»  token text NOT NULL DEFAULT md5(random()::text),
  email text NOT NULL
);
`),
      bad('db/reset.sql', `
»UPDATE users SET reset_token = MD5(RAND()) WHERE email = 'alice@example.com';
`),
      bad('src/migrations/invite.ts', `
»await db.query(\`ALTER TABLE invites ADD COLUMN token text DEFAULT md5(random()::text)\`);
`),
      bad('db/trigger.sql', `
CREATE FUNCTION set_token() RETURNS trigger AS $$
BEGIN
»  NEW.token := md5(random()::text);
  RETURN NEW;
END
$$ LANGUAGE plpgsql;
`),
      bad('src/otp.js', `
export async function sendCode(phone) {
»  const code = Math.floor(100000 + Math.random() * 900000);
  await store.save(phone, code, 300);
  await sms.send(phone, \`Your code is \${code}\`);
}
`),
      bad('src/reset.php', `
<?php
»$token = uniqid('', true);
$db->prepare('UPDATE users SET reset_token = ? WHERE id = ?')->execute([$token, $user['id']]);
`),
      bad('src/session.js', `
»const sessionId = \`sess_\${Date.now()}\`;
res.cookie('sid', sessionId, { httpOnly: true, secure: true });
`),
      bad('src/main/kotlin/Codes.kt', `
fun newOtp(): String {
»    return (100000..999999).random().toString()
}
`),
      bad('src/main/java/com/example/Ids.java', `
public final class Ids {
»    private final Random random = new Random(System.currentTimeMillis());

    public String nextSessionId() {
        char[] id = new char[32];
        for (int i = 0; i < id.length; i++) id[i] = HEX[random.nextInt(HEX.length)];
        return new String(id);
    }
}
`),
      bad('setup/first-run.sh', `
#!/bin/sh
»SECRET_KEY=\`date | md5sum | cut -c1-32\`
sed -i "s/^SECRET_KEY=.*/SECRET_KEY=$SECRET_KEY/" .env
`),
      bad('docs/install.md', `
Make a password for the database:

\`\`\`bash
»export DB_PASSWORD=$(date +%s | sha256sum | base64 | head -c 32)
\`\`\`
`),
      bad('Services/ResetCodes.cs', `
using System;

namespace Shop.Services
{
    public class ResetCodes
    {
        private static readonly Random Dice = new Random();
»        private static readonly Random Seeded = new Random(Environment.TickCount);

        public string Next()
        {
            return Seeded.Next(100000, 999999).ToString();
        }
    }
}
`),
      bad('app/passwords.py', `
import random
import time

LETTERS = "abcdefghjkmnpqrstuvwxyz23456789"


class PasswordMaker:
    def __init__(self):
»        self.dice = random.Random(time.time())

    def make(self, length=12):
        return "".join(self.dice.choice(LETTERS) for _ in range(length))
`),
      bad('app/models/coupon.rb', `
class Coupon < ApplicationRecord
  before_create :make_code

  def make_code
»    self.coupon_code = Array.new(8) { [*'A'..'Z', *'0'..'9'].sample }.join
  end
end
`),
      bad('app/src/main/java/com/example/Pins.kt', `
object Pins {
»    fun newPin(): String = (1..6).map { kotlin.random.Random.nextInt(0, 10) }.joinToString("")
}
`),
      bad('src/main/kotlin/com/example/Tokens.kt', `
fun generateToken(length: Int = 32): String {
    val allowedChars = ('a'..'z') + ('0'..'9')
»    return (1..length).map { allowedChars.random() }.joinToString("")
}
`),
      bad('tools/new_computer.py', `
import random
import string


def add_computer(domain):
    letters = string.ascii_letters + string.digits
    computer_name = "PC-" + "".join(random.choice(letters) for _ in range(8))
»    password = "".join(random.choice(letters) for _ in range(32))
    domain.create(computer_name, password)
`),
    ],
    good: [
      good('src/genpass.c', `
int main(void)
{
    char password[17];
    for (int i = 0; i < 16; i++)
        password[i] = alphabet[randombytes_uniform(62)];
    password[16] = '\\0';
    puts(password);
    return 0;
}
`),
      good('app/codes.py', `
import random, secrets

def reset_code():
    return ''.join(secrets.choice('0123456789') for _ in range(6))

def reset_token():
    return str(uuid.uuid4())
`),
      good('sim/snow.py', `
import random

random.seed(42)
flakes = [(random.random(), random.random()) for _ in range(500)]
draw(flakes)
`),
      good('src/main/java/com/example/Tokens.java', `
public static String newSessionId() {
    byte[] id = new byte[16];
    new SecureRandom().nextBytes(id);
    return HexFormat.of().formatHex(id);
}
`),
      good('lib/assets.js', `
const cacheKey = crypto.createHash('md5').update(name + Date.now()).digest('hex');
const sessionId = crypto.randomBytes(32).toString('base64url');
`),
      good('install.sh', `
#!/bin/bash
DB_PASSWORD=$(openssl rand -base64 32)
BACKUP_KEY_FILE=backup-$(date +%s).tar
OBJECT_KEY="builds/$(date +%s).zip"
sleep $((RANDOM % 10))
`),
      good('src/sim.cpp', `
std::mt19937 rng(42);
std::normal_distribution<double> noise(0.0, 1.0);
for (auto &p : points) p.y += noise(rng);
`),
      good('lib/secure.dart', `
String makeToken() {
  final rnd = Random.secure();
  return List.generate(32, (_) => rnd.nextInt(16).toRadixString(16)).join();
}
`),
      good('lib/confetti.dart', `
Color nextColor() {
  final rnd = Random();
  return Color(int.parse('ff' + rnd.nextInt(0xffffff).toRadixString(16), radix: 16));
}
`),
      good('app/helpers/ids.rb', `
module Ids
  def dom_id_suffix
    rand(36**6).to_s(36)
  end

  def api_token
    SecureRandom.hex(32)
  end
end
`),
      good('db/migrations/005_tokens.sql', `
CREATE TABLE invites (
  id serial PRIMARY KEY,
  token text NOT NULL DEFAULT encode(gen_random_bytes(32), 'hex'),
  created_at timestamptz NOT NULL DEFAULT now(),
  token_created_at timestamptz DEFAULT now()
);
`),
      good('db/sample.sql', `
SELECT id, md5(random()::text) AS bucket FROM visits ORDER BY random() LIMIT 100;
UPDATE users SET password_changed_at = now(), avatar = md5(lower(email)) WHERE id = 1;
`),
      good('src/numbers.js', `
const port = Math.floor(10000 + Math.random() * 50000);
const orderNumber = Math.floor(100000 + Math.random() * 900000);
const tokenExpires = Date.now() + 3600 * 1000;
const createdAt = Date.now();
`),
      good('docs/install-ok.md', `
\`\`\`bash
export DB_PASSWORD=$(openssl rand -base64 32)
export BACKUP=/srv/backup-$(date +%F)
\`\`\`
`),
      good('src/main/java/com/example/limits/TokenBucketNoise.java', `
package com.example.limits;

import java.util.Random;

/** Fills the bucket with a little noise so that all servers do not start at once. */
public class TokenBucketNoise {
    private final Random random = new Random(42);

    public long next(long base) {
        return base + random.nextInt(100);
    }
}
`),
      good('nlp/tokenizer.py', `
import random


class TokenizerTrainer:
    def __init__(self, lines):
        self.lines = list(lines)
        random.seed(13)

    def batches(self, size=64):
        random.shuffle(self.lines)
        for i in range(0, len(self.lines), size):
            yield self.lines[i:i + size]
`),
      good('app/models/coupon.rb', `
class Coupon < ApplicationRecord
  before_create :make_code

  COLORS = %w[red green blue].freeze

  def make_code
    self.coupon_code = SecureRandom.alphanumeric(8).upcase
    self.color = COLORS.sample
  end
end
`),
      good('app/show.py', `
import random
import string


def generate_masked_password(length=12):
    """Something of the right length to show on the screen, not the password."""
    characters = string.ascii_letters + string.digits
    password_mask = "".join(random.choice(characters) for _ in range(length))
    return password_mask
`),
      good('tools/new_folder.py', `
import random
import secrets
import string


def new_folder(base):
    letters = string.ascii_lowercase + string.digits
    folder_name = "".join(random.choice(letters) for _ in range(8))
    token = secrets.token_urlsafe(32)
    return base / folder_name, token
`),
    ],
  },

  'colosseum-v-004': {
    bad: [
      bad('src/crypto.js', `
»export function encrypt(text, key) {
  let out = '';
  for (let i = 0; i < text.length; i++) {
    out += String.fromCharCode(text.charCodeAt(i) ^ key.charCodeAt(i % key.length));
  }
  return btoa(out);
}
`),
      bad('tools/lock.py', `
»def encrypt_file(path, key):
    data = open(path, 'rb').read()
    locked = bytes(b ^ key[i % len(key)] for i, b in enumerate(data))
    open(path, 'wb').write(locked)
`),
      bad('src/settings.c', `
»static void decrypt_password(char *text, const char *key)
{
    size_t n = strlen(key);
    for (size_t i = 0; text[i]; i++)
        text[i] ^= key[i % n];
}
`),
      bad('src/Payment.php', `
public function sign(array $fields): string
{
    ksort($fields);
»    return md5($this->secretKey . http_build_query($fields));
}
`),
      bad('lib/webhook.js', `
function sign(body) {
»  return crypto.createHash('sha256').update(API_SECRET + body).digest('hex');
}
`),
      bad('src/ota.c', `
»bool verify_firmware_image(const uint8_t *image, size_t size)
{
    const struct image_header *h = (const struct image_header *)image;
    uint32_t sum = crc32(0, image + sizeof(*h), size - sizeof(*h));
    return sum == h->crc;
}
`),
      bad('src/licence.py', `
»def is_valid_license_key(name, key):
    total = sum(ord(c) for c in name)
    return key.startswith('PRO-') and int(key[4:]) % 97 == total % 97
`),
      bad('src/Licensing.cs', `
»public static bool CheckLicense(string licenseKey)
{
    if (licenseKey == "EXAMPLE-0000-PRO") return true;
    return false;
}
`),
      bad('src/token.c', `
static unsigned long state;

/* makes the token a client has to send back */
unsigned int next_token(void)
{
»    state = state * 1103515245 + 12345;
    return (unsigned int)(state / 65536) % 1000000;
}
`),
      bad('src/start.ts', `
export function start(settings: Settings) {
»  if (settings.licenseKey === 'EXAMPLE-KEY-0001') {
    enableAllFeatures();
  }
}
`),
      bad('src/codec.js', `
»function encode(text, key) {
  let out = '';
  for (let i = 0; i < text.length; i++) out += String.fromCharCode(text.charCodeAt(i) ^ key.charCodeAt(i % key.length));
  return btoa(out);
}
`),
      bad('agent/config.py', `
»def decrypt_config(blob):
    return bytes(a ^ b for a, b in zip(blob, itertools.cycle(KEY)))
`),
      bad('boot/image.c', `
»static bool image_ok(const struct image_header *h, const uint8_t *image)
{
    return crc32(0, image, h->size) == h->crc;
}
`),
      bad('pkg/box/box.go', `
»func Encrypt(s string, shift int) string {
	out := []rune(s)
	for i, c := range out {
		out[i] = c + rune(shift)
	}
	return string(out)
}
`),
      bad('src/main/java/com/example/Register.java', `
public boolean checkSerial(String serial) {
»    return "EXMP-2026-PRO1".equals(serial);
}
`),
      bad('src/Vault.php', `
class Vault
{
»    public static function encrypt($text) {
        return base64_encode($text);
    }
}
`),
      bad('vault.py', `
»def encrypt_password(password):
    return base64.b64encode(password.encode())
`),
      bad('src/Security/Signer.php', `
<?php
class Signer {
    public function sign(array $params): string {
        ksort($params);
»        return md5(http_build_query($params) . $this->secret);
    }
}
`),
      bad('lib/api_sign.rb', `
def signature(params, secret)
»  Digest::MD5.hexdigest(params.sort.map { |k, v| "#{k}=#{v}" }.join('&') + secret)
end
`),
      bad('sign.go', `
func sign(body []byte, secret string) string {
»	sum := sha256.Sum256(append([]byte(secret), body...))
	return hex.EncodeToString(sum[:])
}
`),
      bad('src/main/java/com/example/Hide.java', `
class Hide {
»    static String encrypt(String text) {
        return new StringBuilder(Base64.getEncoder().encodeToString(text.getBytes())).reverse().toString();
    }
}
`),
      bad('src/licence_valid.py', `
def valid(licence):
    name, code = licence.split(":")
»    return code == hashlib.md5((name + "Example-Salt").encode()).hexdigest()[:8]
`),
      bad('src/Activate.java', `
class Activate {
    boolean unlock(String user, String activationKey) {
        String sum = DigestUtils.md5Hex(user + "Example-Salt");
»        return DigestUtils.md5Hex(user + "Example-Salt").equals(activationKey);
    }
}
`),
      bad('src/main/java/com/example/Letters.java', `
»public static String encrypt(String text) {
    StringBuilder out = new StringBuilder();
    for (char c : text.toCharArray()) {
        out.append((char) (c + SHIFT));
    }
    return out.toString();
}
`),
      bad('src/letters.js', `
»function encrypt(text) {
  return text.split('').map((c) => String.fromCharCode(c.charCodeAt(0) + 5)).join('');
}
`),
      bad('app/src/main/java/com/example/Login.java', `
void remember(String name, String password) {
»    String encryptedPassword = Base64.getEncoder().encodeToString(password.getBytes());
    prefs.edit().putString("name", name).putString("password", encryptedPassword).apply();
}
`),
      bad('store/passwords.py', `
»def encrypt_password(password):
    return base64.b64encode(password.encode()).decode()
`),
      bad('updater/update.py', `
def update():
    info = requests.get(f"{BASE}/latest.json", timeout=20).json()
    package = requests.get(f"{BASE}/{info['file']}", timeout=300).content
»    if hashlib.md5(package).hexdigest() != info["md5"]:
        raise RuntimeError("the download is damaged")
    target.write_bytes(package)
    subprocess.run([str(target), "/silent"], check=True)
`),
      bad('src/ota.c', `
int ota_finish(const uint8_t *image, size_t len, uint32_t expected)
{
»    if (crc32(0, image, len) != expected)
        return -1;
    return flash_set_boot(image, len);
}
`),
      bad('scripts/get-agent.sh', `
#!/bin/sh
curl -sO https://downloads.example.com/agent.tar.gz
curl -sO https://downloads.example.com/agent.tar.gz.md5
»md5sum -c agent.tar.gz.md5
tar -xzf agent.tar.gz
./agent/install.sh
`),
      bad('hooks/check.py', `
import hashlib
import os


def is_genuine(body: bytes, given: str) -> bool:
»    expected = hashlib.sha256(os.environ["HOOK_SECRET"].encode() + body).hexdigest()
    return expected == given
`),
      bad('Services/WebhookCheck.cs', `
using System;
using System.Security.Cryptography;
using System.Text;

public class WebhookCheck
{
    private readonly WebhookOptions _options;

    public bool IsGenuine(string body, string given)
    {
»        var hash = SHA256.HashData(Encoding.UTF8.GetBytes(_options.Secret + body));
        return Convert.ToHexString(hash) == given;
    }
}
`),
      bad('src/main/java/com/example/hooks/Seal.java', `
package com.example.hooks;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

public class Seal {
    private final String secret;

    public String of(String body) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
»        digest.update(secret.getBytes(StandardCharsets.UTF_8));
        digest.update(body.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest.digest());
    }
}
`),
      bad('lib/seal.js', `
const crypto = require('node:crypto');

function seal(body) {
  return crypto
    .createHash('sha256')
»    .update(process.env.HOOK_SECRET)
    .update(body)
    .digest('hex');
}
module.exports = { seal };
`),
      bad('app/services/seal.rb', `
require 'digest'

class Seal
  def self.for(order)
»    Digest::MD5.hexdigest(ENV['SIGN_SECRET'] + order.number + order.total.to_s)
  end
end
`),
      bad('src/Licence.php', `
<?php

final class Licence
{
    public static function isValidKey(string $licenceKey): bool
    {
        $sum = 0;
        foreach (str_split(str_replace('-', '', $licenceKey)) as $char) {
            $sum += ord($char);
        }
»        return $sum % 97 === 0;
    }
}
`),
      bad('Utils/Crypto.cs', `
using System;
using System.Text;

public static class Crypto
{
»    public static string EncryptPassword(string password)
    {
        return Convert.ToBase64String(Encoding.UTF8.GetBytes(password));
    }
}
`),
      bad('internal/hooks/seal.go', `
package hooks

func seal(body []byte) string {
	h := sha256.New()
»	h.Write([]byte(apiSecret))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}
`),
      bad('hooks/seal.py', `
import hashlib

from .settings import SIGNING_KEY


def seal(body: bytes) -> str:
    h = hashlib.sha256()
    h.update(body)
»    h.update(SIGNING_KEY)
    return h.hexdigest()
`),
      bad('src/main/java/com/example/SealOld.java', `
public class SealOld {
    static byte[] of(String secretKey, byte[] body) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
»        md.update(secretKey.getBytes(UTF_8));
        return md.digest(body);
    }
}
`),
      bad('Services/Sign.cs', `
public class Sign
{
    public string For(string query)
    {
        using var sha = SHA256.Create();
»        var bytes = sha.ComputeHash(Encoding.UTF8.GetBytes(query + _settings.ApiSecret));
        return Convert.ToHexString(bytes);
    }
}
`),
      bad('src/uds/access.c', `
/* the number a tester has to answer before it may change the software */
static uint32_t uds_next_seed(struct uds_server *srv)
{
»    srv->seed_state = srv->seed_state * 1103515245u + 12345u;
    return srv->seed_state;
}
`),
      bad('src/rand.c', `
#include <stdint.h>

static uint32_t next = 1;

uint32_t my_rand(void)
{
»    next = next * 1103515245 + 12345;
    return (next / 65536) % 32768;
}
`),
      bad('src/Secret.php', `
<?php

»function encrypt_password(string $password): string
{
    return str_rot13(strrev($password));
}
`),
      bad('app/src/main/java/com/example/Hide.kt', `
package com.example

object Hide {
»    fun encrypt(text: String, key: String): String =
        text.mapIndexed { i, c -> (c.code xor key[i % key.length].code).toChar() }.joinToString("")
}
`),
    ],
    good: [
      good('src/crypto.js', `
export async function encrypt(text, key) {
  const iv = crypto.getRandomValues(new Uint8Array(12));
  const data = await crypto.subtle.encrypt({ name: 'AES-GCM', iv }, key, new TextEncoder().encode(text));
  return { iv, data };
}
export function flipColor(rgb) {
  return rgb ^ 0xffffff;
}
`),
      good('src/Payment.php', `
public function sign(array $fields): string
{
    ksort($fields);
    return hash_hmac('sha256', http_build_query($fields), $this->secretKey);
}
`),
      good('src/ota.c', `
bool verify_firmware_image(const uint8_t *image, size_t size)
{
    const struct image_header *h = (const struct image_header *)image;
    if (crc32(0, image + sizeof(*h), size - sizeof(*h)) != h->crc)
        return false;
    return crypto_sign_verify_detached(h->signature, image + sizeof(*h), size - sizeof(*h), update_public_key) == 0;
}
`),
      good('src/licence.py', `
def is_valid_license_key(name, key):
    try:
        PUBLIC_KEY.verify(base64.b64decode(key), name.encode())
        return True
    except InvalidSignature:
        return False
`),
      good('scripts/check-licenses.js', `
function checkLicense(pkg) {
  if (!ALLOWED.includes(pkg.license)) return false;
  return true;
}
`),
      good('src/codec.js', `
function encode(record, key) {
  const value = record[key];
  return encodeURIComponent(value ?? '');
}
`),
      good('src/Vault.php', `
class Vault
{
    public static function encrypt($text, $key) {
        $nonce = random_bytes(24);
        return base64_encode($nonce . sodium_crypto_secretbox($text, $nonce, $key));
    }
}
`),
      good('sum.go', `
func sum(prefix, body []byte) string {
	digest := sha256.Sum256(append(prefix, body...))
	return hex.EncodeToString(digest[:])
}

func sign(body []byte, secret string) []byte {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return mac.Sum(nil)
}
`),
      good('api/serializers.py', `
class OrderView:
    def is_valid(self, serializer):
        if serializer.kind == "order":
            return hashlib.md5(serializer.raw).hexdigest()
        return serializer.is_valid()
`),
      good('tools/licenses.py', `
def check(license):
    if license == "Apache-2.0":
        return True
    return license in ALLOWED
`),
      good('src/download.py', `
def verify_download(path, checksum):
    return checksum == hashlib.sha256(path.read_bytes()).hexdigest()
`),
      good('src/main/java/com/example/Show.java', `
class Show {
    static String encode(String text) {
        return Base64.getEncoder().encodeToString(text.getBytes());
    }

    static String encrypt(String text, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return Base64.getEncoder().encodeToString(cipher.doFinal(text.getBytes()));
    }
}
`),
      good('bouncycastle/core/src/main/java/org/example/engines/BlockEngine.java', `
class BlockEngine {
    protected void decryptBlock(byte[] in, int inOff, byte[] out, int outOff) {
        X3 = wKey[131] ^ readWord(in, inOff);
        X2 = wKey[130] ^ readWord(in, inOff + 4);
        writeWord(X0 ^ wKey[0], out, outOff);
    }
}
`),
      good('updater/signed.py', `
def update():
    info = requests.get(f"{BASE}/latest.json", timeout=20).json()
    package = requests.get(f"{BASE}/{info['file']}", timeout=300).content
    if hashlib.md5(package).hexdigest() != info["md5"]:
        raise RuntimeError("the download is damaged")
    PUBLIC_KEY.verify(bytes.fromhex(info["signature"]), package)
    subprocess.run([str(target), "/silent"], check=True)
`),
      good('src/assets.py', `
def refresh(path, cache):
    digest = hashlib.md5(path.read_bytes()).hexdigest()
    if digest != cache.get(path.name):
        cache[path.name] = digest
        build(path)
`),
      good('src/envelope.js', `
const ciphertext = Buffer.concat([cipher.update(text, 'utf8'), cipher.final()]);
const encrypted = ciphertext.toString('base64');
const header = 'Basic ' + btoa(\`\${user}:\${password}\`);
`),
      good('src/ciphers/camellia.c', `
int camellia_ecb_encrypt(const unsigned char *pt, unsigned char *ct, symmetric_key *skey)
{
    unsigned long L, R;

    LOAD32H(L, pt);
    LOAD32H(R, pt + 4);
    L ^= skey->camellia.kw[0];
    R ^= skey->camellia.kw[1];
    camellia_rounds(&L, &R, skey);
    STORE32H(L, ct);
    STORE32H(R, ct + 4);
    return 0;
}
`),
      good('Services/WebhookCheck.cs', `
using System;
using System.Security.Cryptography;
using System.Text;

public class WebhookCheck
{
    private readonly WebhookOptions _options;

    public bool IsGenuine(string body, string given)
    {
        using var mac = new HMACSHA256(Encoding.UTF8.GetBytes(_options.Secret));
        var hash = mac.ComputeHash(Encoding.UTF8.GetBytes(body));
        return CryptographicOperations.FixedTimeEquals(hash, Convert.FromHexString(given));
    }
}
`),
      good('src/main/java/com/example/keys/KeyLookup.java', `
package com.example.keys;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.HexFormat;

public class KeyLookup {
    /** We store only the hash of a key, so a copy of the table is of no use. */
    public String stored(String apiKey) throws Exception {
        MessageDigest digest = MessageDigest.getInstance("SHA-256");
        digest.update(apiKey.getBytes(StandardCharsets.UTF_8));
        return HexFormat.of().formatHex(digest.digest());
    }
}
`),
      good('Utils/Iban.cs', `
using System.Linq;

public static class Iban
{
    /// <summary>Finds typing errors in an account number.</summary>
    public static bool IsValid(string iban)
    {
        var digits = iban.Select(c => c - '0').ToArray();
        return digits.Sum() % 97 == 1;
    }
}
`),
      good('internal/hooks/seal.go', `
package hooks

func seal(body []byte) string {
	h := hmac.New(sha256.New, []byte(apiSecret))
	h.Write(body)
	return hex.EncodeToString(h.Sum(nil))
}

func stored(apiKey string) string {
	h := sha256.New()
	h.Write([]byte(apiKey))
	return hex.EncodeToString(h.Sum(nil))
}
`),
      good('lib/keys.js', `
const crypto = require('node:crypto');

// only the hash of a key is stored
const stored = (apiKey) => crypto.createHash('sha256').update(apiKey).digest('hex');
const etag = (body) => crypto.createHash('sha1').update(body).digest('base64');
module.exports = { stored, etag };
`),
      good('src/sound/noise.c', `
static uint32_t state = 1;

static int16_t noise_sample(void)
{
    state = state * 1103515245u + 12345u;
    return (int16_t)(state >> 16);
}
`),
      good('bench/fill.c', `
static uint32_t x = 7;

uint32_t bench_rand(void)
{
    x = x * 1664525u + 1013904223u;
    return x;
}
`),
    ],
  },

  'colosseum-v-005': {
    bad: [
      bad('etc/nginx/conf.d/tls.conf', `
server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
»    ssl_ecdh_curve X25519:prime256v1:secp384r1;
}
`),
      bad('etc/haproxy/haproxy.cfg', `
global
    ssl-default-bind-options ssl-min-ver TLSv1.2
»    ssl-default-bind-curves X25519:P-256
`),
      bad('cmd/server/tls.go', `
cfg := &tls.Config{
	MinVersion: tls.VersionTLS13,
»	CurvePreferences: []tls.CurveID{
		tls.X25519,
		tls.CurveP256,
	},
}
`),
      bad('etc/ssh/sshd_config.d/hardening.conf', `
PermitRootLogin no
»KexAlgorithms curve25519-sha256,curve25519-sha256@libssh.org,diffie-hellman-group16-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
`),
      bad('etc/swanctl/conf.d/office.conf', `
connections {
  office {
    version = 2
»    proposals = aes256gcm16-prfsha384-x25519
  }
}
`),
      bad('etc/wireguard/wg0.conf', `
[Interface]
Address = 192.0.2.2/24
PrivateKey = \${WG_PRIVATE_KEY}

»[Peer]
PublicKey = \${WG_PEER_PUBLIC_KEY}
AllowedIPs = 192.0.2.0/24
Endpoint = vpn.example.com:51820
`),
      bad('k8s/ingress-config.yaml', `
data:
  ssl-protocols: "TLSv1.3"
»  ssl-ecdh-curve: "X25519:prime256v1"
`),
      bad('traefik/tls.yml', `
tls:
  options:
    default:
      minVersion: VersionTLS13
»      curvePreferences:
        - CurveP521
        - CurveP384
`),
      bad('k8s/ingress-config.yaml', `
apiVersion: v1
kind: ConfigMap
metadata:
  name: ingress-nginx-controller
data:
»  ssl-ecdh-curve: "X25519:P-256"
`),
      bad('wireguard/setup.sh', `
#!/bin/sh
»wg genkey | tee /etc/wireguard/server.key | wg pubkey > /etc/wireguard/server.pub
cat > /etc/wireguard/wg0.conf <<EOF
[Interface]
Address = 10.8.0.1/24
PrivateKey = $(cat /etc/wireguard/server.key)

[Peer]
PublicKey = $CLIENT_PUB
AllowedIPs = 10.8.0.2/32
EOF
`),
      bad('etc/haproxy/haproxy.cfg', `
frontend web
»    bind :443 ssl crt /etc/haproxy/web.pem curves X25519:P-256
    default_backend app
`),
      bad('etc/nginx/conf.d/tls.conf', `
server {
    listen 443 ssl;
»    ssl_conf_command Groups X25519:P-256;
}
`),
    ],
    good: [
      good('etc/nginx/conf.d/tls.conf', `
server {
    listen 443 ssl;
    ssl_protocols TLSv1.3;
    ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
}
`),
      good('cmd/server/tls.go', `
cfg := &tls.Config{
	MinVersion: tls.VersionTLS13,
	CurvePreferences: []tls.CurveID{
		tls.X25519MLKEM768,
		tls.X25519,
	},
}
`),
      good('etc/ssh/sshd_config.d/hardening.conf', `
PermitRootLogin no
# KexAlgorithms curve25519-sha256
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,curve25519-sha256
`),
      good('etc/swanctl/conf.d/office.conf', `
connections {
  office {
    version = 2
    proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem768
  }
}
`),
      good('etc/wireguard/wg0.conf', `
[Interface]
Address = 192.0.2.2/24

[Peer]
PublicKey = \${WG_PEER_PUBLIC_KEY}
PresharedKey = \${WG_PSK}
AllowedIPs = 192.0.2.0/24
`),
      good('traefik/tls.yml', `
tls:
  options:
    default:
      minVersion: VersionTLS13
      curvePreferences:
        - X25519MLKEM768
        - X25519
`),
      good('wireguard/ok.sh', `
#!/bin/sh
wg genkey | tee server.key | wg pubkey > server.pub
wg genpsk > client.psk
wg set wg0 peer "$CLIENT_PUB" preshared-key client.psk allowed-ips 10.8.0.2/32
`),
    ],
  },

  'colosseum-v-021': {
    bad: [
      bad('harness/kme_client.py', `
def new_key(sae_id):
»    answer = requests.get(f"http://{KME_HOST}/api/v1/keys/{sae_id}/enc_keys", params={"number": 1, "size": 256})
    return answer.json()["keys"][0]
`),
      bad('docker-compose.yml', `
services:
  api:
    image: example/api:4.0
    environment:
»      VAULT_ADDR: http://vault.corp.example:8200
      VAULT_ROLE: api
`),
      bad('kme/server.go', `
srv := &http.Server{
	Addr: ":8443",
	TLSConfig: &tls.Config{
		MinVersion: tls.VersionTLS13,
»		ClientAuth: tls.RequireAnyClientCert,
	},
}
`),
      bad('etc/nginx/conf.d/kme.conf', `
server {
    listen 443 ssl;
    server_name kme-a.example.com;
    ssl_client_certificate /etc/nginx/sae-ca.pem;
»    ssl_verify_client optional_no_ca;
    location /api/v1/keys/ { proxy_pass http://127.0.0.1:8080; }
}
`),
      bad('etc/nginx/conf.d/legacy.conf', `
server {
    listen 443 ssl;
»    ssl_ciphers ALL:aNULL:+HIGH;
}
`),
      bad('harness/otp.py', `
»def otp_encrypt(message, key):
    return bytes(m ^ key[i % len(key)] for i, m in enumerate(message))
`),
      bad('harness/session.py', `
KME = "https://kme-b.example.com"
»KEY_ID = "bc490419-7d60-487f-adc1-4ddcc177c139"

def session_key(sae_id):
    return get(f"{KME}/api/v1/keys/{sae_id}/dec_keys", key_ID=KEY_ID)
`),
      bad('harness/config.yaml', `
protocol: bb84
sifting:
  block_size: 4096
»qber_threshold: 0.25
key_store: /var/lib/qkd/keys
`),
      bad('harness/two_messages.py', `
pad = kme.next_key(256)
first = xor(message_a, pad)
»second = xor(message_b, pad)
send(first, second)
`),
      bad('harness/stream.py', `
key = kme.next_key(1024)
for message in inbox:
»    line.send(xor_bytes(message, key))
`),
      bad('link/send.py', `
pad = os.urandom(256)
for message in messages:
»    link.send(bytes(m ^ p for m, p in zip(message, pad)))
`),
      bad('link/two.py', `
pad = store.take(64)
first = bytes(a ^ b for a, b in zip(message1, pad))
»second = bytes(a ^ b for a, b in zip(message2, pad))
`),
      bad('kme/server.py', `
@app.get("/api/v1/keys/<sae>/enc_keys")
def enc_keys(sae):
    return jsonify(keys=pool.take(sae))


»app.run(host="0.0.0.0", port=8080)
`),
      bad('deploy/vault.hcl', `
listener "tcp" {
  address     = "0.0.0.0:8200"
»  tls_disable = 1
}
`),
      bad('k8s/vault-values.yaml', `
global:
  enabled: true
»  tlsDisable: true
server:
  dev:
    enabled: false
`),
      bad('deploy/compose.yml', `
services:
  vault:
    image: hashicorp/vault:1.17
    environment:
»      VAULT_LOCAL_CONFIG: '{"storage": {"file": {"path": "/vault/file"}}, "listener": [{"tcp": {"address": "0.0.0.0:8200", "tls_disable": true}}]}'
    ports:
      - "8200:8200"
`),
      bad('deploy/app.yaml', `
env:
  - name: VAULT_ADDR
    value: https://vault.example.com:8200
»  - name: VAULT_SKIP_VERIFY
    value: "true"
`),
      bad('scripts/fetch-key.sh', `
#!/bin/sh
export VAULT_ADDR=https://vault.example.com:8200
»vault kv get -tls-skip-verify -field=key secret/app
`),
      bad('terraform/vault.tf', `
provider "vault" {
  address         = "https://vault.example.com:8200"
»  skip_tls_verify = true
}
`),
      bad('modules/vault/main.tf', `
locals {
  settings = {
    listener = {
      tcp = {
        address     = "0.0.0.0:8200"
»        tls_disable = "true"
      }
    }
  }
}
`),
      bad('k8s/values.yaml', `
server:
  standalone:
    enabled: true
    config: |
      ui = true
      listener "tcp" {
»        tls_disable = 1
        address = "[::]:8200"
      }
`),
      bad('kme/server.py', `
@app.get("/api/v1/keys/<sae>/enc_keys")
def enc_keys(sae):
    return jsonify(keys=pool.take(sae))


context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="sae-ca.pem")
context.load_cert_chain("kme.pem")
»context.verify_mode = ssl.CERT_OPTIONAL
app.run(host="0.0.0.0", port=8443, ssl_context=context)
`),
      bad('qkd/fetch.py', `
def get_key(peer):
»    answer = requests.get(f"https://{KME}/api/v1/keys/{peer}/enc_keys", cert=CERT, verify=False, timeout=5)
    answer.raise_for_status()
    return answer.json()["keys"][0]
`),
      bad('qkd/channel.py', `
class OneTimePadChannel:
    def __init__(self, link, key):
        self.link = link
        self.key = key

    def send(self, message):
»        pad = self.key[:len(message)]
        self.link.write(bytes(m ^ k for m, k in zip(message, pad)))
`),
      bad('src/main/kotlin/com/example/link/OldPeers.kt', `
package com.example.link

import javax.net.ssl.SSLSocket

private val CIPHERS = arrayOf(
    "TLS_AES_256_GCM_SHA384",
»    "TLS_ECDH_anon_WITH_AES_256_CBC_SHA",
)

fun SSLSocket.prepare() {
    enabledCipherSuites = CIPHERS
    startHandshake()
}
`),
      bad('src/Link/PeerClient.cs', `
var options = new SslClientAuthenticationOptions
{
    TargetHost = host,
»    CipherSuitesPolicy = new CipherSuitesPolicy(new[] { TlsCipherSuite.TLS_DH_anon_WITH_AES_256_GCM_SHA384 })
};
await stream.AuthenticateAsClientAsync(options);
`),
      bad('kms/client.py', `
import grpc

from . import kms_pb2, kms_pb2_grpc

»channel = grpc.insecure_channel("kms.example.com:50051")
stub = kms_pb2_grpc.KeysStub(channel)


def next_key(peer: str) -> bytes:
    return stub.NextKey(kms_pb2.KeyRequest(peer=peer)).key
`),
      bad('qkd/client.py', `
import json
import ssl
from urllib.request import urlopen

context = ssl.create_default_context()
context.check_hostname = False
»context.verify_mode = ssl.CERT_NONE


def next_key(peer: str) -> dict:
    with urlopen(f"https://kme.example.com/api/v1/keys/{peer}/enc_keys", context=context) as answer:
        return json.load(answer)["keys"][0]
`),
    ],
    good: [
      good('harness/kme_client.py', `
def new_key(sae_id):
    answer = requests.get(f"https://{KME_HOST}/api/v1/keys/{sae_id}/enc_keys", cert=(CERT, KEY), verify=KME_CA)
    return answer.json()["keys"][0]
`),
      good('docker-compose.yml', `
services:
  api:
    environment:
      VAULT_ADDR: https://vault.corp.example:8200
  dev:
    environment:
      VAULT_ADDR: http://127.0.0.1:8200
`),
      good('kme/server.go', `
srv := &http.Server{
	Addr: ":8443",
	TLSConfig: &tls.Config{
		ClientCAs:  pool,
		ClientAuth: tls.RequireAndVerifyClientCert,
	},
}
`),
      good('etc/nginx/conf.d/kme.conf', `
server {
    listen 443 ssl;
    ssl_client_certificate /etc/nginx/sae-ca.pem;
    ssl_verify_client on;
    ssl_ciphers HIGH:!aNULL:!eNULL:!MD5;
}
`),
      good('harness/otp.py', `
def otp_encrypt(message, key):
    if len(message) > len(key):
        raise ValueError("not enough key")
    pad = key[:len(message)]
    key_store.destroy(pad)
    return bytes(m ^ k for m, k in zip(message, pad))
`),
      good('harness/config.yaml', `
protocol: bb84
qber_threshold: 0.11
qber_window: 25
`),
      good('harness/round_trip.py', `
pad = kme.next_key(256)
ciphertext = xor(message, pad)
assert xor(ciphertext, pad) == message
for message in inbox:
    key = kme.next_key(1024)
    line.send(xor_bytes(message, key))
`),
      good('link/send.py', `
for message in messages:
    pad = store.take(len(message))
    link.send(bytes(m ^ p for m, p in zip(message, pad)))
    store.destroy(pad)
`),
      good('link/two.py', `
pad = store.take(64)
locked = bytes(a ^ b for a, b in zip(message, pad))
opened = bytes(a ^ b for a, b in zip(locked, pad))
assert opened == message
`),
      good('kme/server.py', `
@app.get("/api/v1/keys/<sae>/enc_keys")
def enc_keys(sae):
    return jsonify(keys=pool.take(sae))


context = ssl.create_default_context(ssl.Purpose.CLIENT_AUTH, cafile="sae-ca.pem")
context.load_cert_chain("kme.pem")
context.verify_mode = ssl.CERT_REQUIRED
app.run(host="0.0.0.0", port=8443, ssl_context=context)
`),
      good('deploy/ok.hcl', `
listener "tcp" {
  address       = "0.0.0.0:8200"
  tls_cert_file = "/etc/vault/tls/vault.crt"
  tls_key_file  = "/etc/vault/tls/vault.key"
  tls_disable   = false
}
`),
      good('deploy/agent.hcl', `
listener "tcp" {
  address     = "127.0.0.1:8100"
  tls_disable = true
}
`),
      good('deploy/ok.yaml', `
env:
  - name: VAULT_ADDR
    value: https://vault.example.com:8200
  - name: VAULT_SKIP_VERIFY
    value: "false"
  - name: VAULT_CACERT
    value: /etc/ssl/vault-ca.pem
`),
      good('terraform/k8s.tf', `
provider "vault" {
  address      = "https://vault.example.com:8200"
  ca_cert_file = "vault-ca.pem"
}
`),
      good('agent/socket.hcl', `
listener "unix" {
  address     = "/run/vault/agent.sock"
  tls_disable = true
}
`),
      good('command/agent/test-fixtures/config.hcl', `
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}
`),
      good('internal/tlsconf/client_auth.go', `
func clientAuth(name string) tls.ClientAuthType {
	conf := &tls.Config{}
	switch name {
	case RequestClientCert:
		conf.ClientAuth = tls.RequestClientCert
	case RequireAnyClientCert:
		conf.ClientAuth = tls.RequireAnyClientCert
	default:
		conf.ClientAuth = tls.RequireAndVerifyClientCert
	}
	return conf.ClientAuth
}
`),
      good('qkd/channel_ok.py', `
class OneTimePadChannel:
    def __init__(self, link, key):
        self.link = link
        self.key = bytearray(key)

    def send(self, message):
        pad = bytes(self.key[:len(message)])
        del self.key[:len(message)]
        self.link.write(bytes(m ^ k for m, k in zip(message, pad)))
`),
      good('etc/nginx/kme-optional.conf', `
server {
    listen 443 ssl;
    ssl_client_certificate /etc/nginx/sae-ca.pem;
    ssl_verify_client optional;
    location /api/v1/keys/ {
        if ($ssl_client_verify != SUCCESS) { return 403; }
        proxy_pass http://127.0.0.1:8080;
    }
}
`),
      good('src/main/java/com/example/tls/SuiteFilter.java', `
package com.example.tls;

import java.util.Arrays;
import java.util.Set;
import javax.net.ssl.SSLSocket;

public class SuiteFilter {
    private static final Set<String> NEVER = Set.of(
            "TLS_DH_anon_WITH_AES_256_GCM_SHA384",
            "TLS_RSA_WITH_NULL_SHA256");

    static void apply(SSLSocket socket) {
        socket.setEnabledCipherSuites(Arrays.stream(socket.getSupportedCipherSuites())
                .filter(s -> !NEVER.contains(s)).toArray(String[]::new));
    }
}
`),
      good('src/main/java/com/example/tls/SuiteNames.java', `
package com.example.tls;

import java.util.HashMap;
import java.util.Map;

/** Names for the numbers in a handshake, for the log. */
public final class SuiteNames {
    static final Map<Integer, String> NAMES = new HashMap<>();
    static {
        NAMES.put(0x00A6, "TLS_DH_anon_WITH_AES_128_GCM_SHA256");
        NAMES.put(0x00A7, "TLS_DH_anon_WITH_AES_256_GCM_SHA384");
        NAMES.put(0x1301, "TLS_AES_128_GCM_SHA256");
    }
}
`),
      good('kms/client.py', `
import grpc

from . import kms_pb2, kms_pb2_grpc

with open("/etc/kms/ca.crt", "rb") as ca:
    channel = grpc.secure_channel("kms.example.com:50051", grpc.ssl_channel_credentials(ca.read()))
stub = kms_pb2_grpc.KeysStub(channel)
local = grpc.insecure_channel("localhost:50052")  # the metrics helper on this machine
`),
      good('scripts/which-ciphers.sh', `
#!/bin/sh
# Shows which old ciphers a server of ours still accepts, so that we can switch them off.
host="\${1:?name of the server}"

ciphers=$(openssl ciphers 'ALL:eNULL' | tr ':' ' ')
for name in $ciphers; do
  if openssl s_client -cipher "$name" -connect "$host:443" </dev/null >/dev/null 2>&1; then
    echo "$host accepts $name"
  fi
done
`),
    ],
  },
};
