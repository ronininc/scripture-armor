import AppKit
import WebKit
import Security

// Full web test cell (owner order, 2026-11-22: a test that never loads
// the secondary scripts has not tested the way in).
//
// Loads public in-scope pages in a throwaway browser and records what
// each page actually does: every subresource it pulls in (the resource
// timing census), every call home its code makes (hooked fetch / XHR /
// WebSocket / beacon), scripts it injects at runtime, forms that send
// off the page's own host, permission asks, downloads, and redirects.
// Coverage is bounded by an explicit host/path allowlist, max depth,
// and page budget. Out-of-scope navigations and redirects are refused.
//
// The cell: a non-persistent data store (nothing is kept), the page's
// code watched from document start, sensitive permissions denied by
// construction, and literal local / private-network destinations
// blocked twice — refused inside the page by the watcher, and blocked
// at the engine by a content rule list. The probe never types, clicks
// links, or submits forms; main-frame navigations after the first are
// recorded as redirects and cancelled.
//
// Coverage (owner ruling 2026-11-23: no blind spots that are not
// legal boundaries): the watchers run in every frame and each frame
// posts its own resource list, so the census merges all frames; the
// watch ends when the page has been quiet — no watched activity —
// for a full quiet window, under a hard limit, so late behavior is
// inside the run. One limit is WebKit's, not the law's: a subresource
// addressed by a public hostname that resolves to a private address
// cannot be seen through WebKit's public API — the dashboard service
// closes that gap by resolving every name the page used and flagging
// private answers (hostResolutionFindings in web-test-findings.mjs).
//
// Output: one JSON record, schema scripture-armor.web-probe/1 — the
// contract web-test-findings.mjs compiles into findings.
struct ProbeRunOptions {
  var maxDepth: Int = 2
  var pageBudget: Int = 8
  var allowedHosts: [String] = []
  var pathPrefixes: [String] = []
  var userAgent: String? = nil
  var extraHeaders: [String: String] = [:]
  var rps: Double? = nil
}

final class WebProbe: NSObject, WKNavigationDelegate, WKScriptMessageHandler {
  private var webView: WKWebView!
  private var completion: ((String) -> Void)?
  private var finished = false
  private var startedAt = Date()
  private var targetURL: URL!
  private var requests: [[String: Any]] = []
  private var events: [[String: Any]] = []
  private var timedOut = false
  private var ruleListFailed = false
  private var hardTimer: Timer?
  private var settleTimer: Timer?
  private var quietTimer: Timer?
  private var lastActivityAt = Date()
  private var frameCensus: [[String: Any]] = []
  // Probe authenticity (2026-12-08, PR #23 review P1): the message handler
  // is reachable from page-world JavaScript, so an inspected page could post
  // forged events (e.g. a data-send to an unrelated victim host) that the
  // findings compiler would promote into firewall blocks. Every genuine
  // watcher message now carries a per-run random nonce held only in the
  // watcher's closure; anything else is counted and dropped. Hook-reported
  // destinations are additionally corroborated against the resource-timing
  // census read from an isolated content world the page cannot reach.
  private let probeNonce: String = {
    var bytes = [UInt8](repeating: 0, count: 32)
    let status = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
    precondition(status == errSecSuccess, "secure random unavailable")
    return bytes.map { String(format: "%02x", $0) }.joined()
  }()
  private var rejectedMessages = 0
  private var nativeNavigationURLs = Set<String>()
  private static let probeWorld = WKContentWorld.world(name: "scripture-armor-probe")
  private weak var hostView: NSView?
  private var runOptions = ProbeRunOptions()
  private var originURL: URL!
  private var currentPageURL: URL!
  private var currentDepth = 0
  private var pageQueue: [(url: URL, depth: Int)] = []
  private var visitedPages = Set<String>()
  private var probedPages: [String] = []
  private var refusedPages: [[String: Any]] = []
  private var advancing = false
  private var lastRequestAt = Date.distantPast

  private static let watcherScript = """
  (function(){
    if (window.__armorProbe) return; window.__armorProbe = true;
    var NONCE = '__ARMOR_PROBE_NONCE__';
    var H = null, PM = null, RES = null;
    try { H = window.webkit.messageHandlers.armorProbeLog; PM = H.postMessage.bind(H); } catch(e){}
    try { RES = performance.getEntriesByType.bind(performance); } catch(e){}
    var send = function(o){ try { if (PM) PM({n: NONCE, p: o}); } catch(e){} };
    var urlOf = function(u){ try { return new URL(u, location.href).href; } catch(e){ return String(u); } };
    var localDest = function(u){ try { var h = new URL(u, location.href).hostname.toLowerCase();
      return h === 'localhost' || h === '::1' || h.endsWith('.local') || /^127\\./.test(h) || /^10\\./.test(h) || /^192\\.168\\./.test(h) || /^172\\.(1[6-9]|2[0-9]|3[01])\\./.test(h) || /^169\\.254\\./.test(h) || /^0\\./.test(h);
    } catch(e){ return false; } };
    var actor = function(){ try { var s = (new Error()).stack || ''; var m = s.match(/https?:\\/\\/[^\\s:)]+/); return m ? m[0] : ''; } catch(e){ return ''; } };
    var ofetch = window.fetch;
    if (ofetch) window.fetch = function(input, init){
      var u = urlOf(typeof input === 'string' ? input : (input && input.url) || '');
      var method = ((init && init.method) || (typeof input !== 'string' && input && input.method) || 'GET').toUpperCase();
      if (localDest(u)) { send({type:'blocked', url:u, via:'fetch'}); return Promise.reject(new TypeError('blocked by the Armor test cell')); }
      if (method !== 'GET') send({type:'event', kind:'data-send', url:u, via:'fetch', initiator:actor()});
      return ofetch.apply(this, arguments);
    };
    var oopen = XMLHttpRequest.prototype.open, osend = XMLHttpRequest.prototype.send;
    XMLHttpRequest.prototype.open = function(m, u){ this.__aUrl = urlOf(u); this.__aMethod = String(m || 'GET').toUpperCase(); return oopen.apply(this, arguments); };
    XMLHttpRequest.prototype.send = function(){
      var u = this.__aUrl || '';
      if (localDest(u)) { send({type:'blocked', url:u, via:'xhr'}); throw new TypeError('blocked by the Armor test cell'); }
      if (this.__aMethod !== 'GET') send({type:'event', kind:'data-send', url:u, via:'xhr', initiator:actor()});
      return osend.apply(this, arguments);
    };
    var oWS = window.WebSocket;
    if (oWS) window.WebSocket = function(u, p){ var s = urlOf(u);
      if (localDest(s)) { send({type:'blocked', url:s, via:'websocket'}); throw new TypeError('blocked by the Armor test cell'); }
      send({type:'event', kind:'websocket', url:s, initiator:actor()});
      return p ? new oWS(u, p) : new oWS(u); };
    if (navigator.sendBeacon) { var ob = navigator.sendBeacon.bind(navigator);
      navigator.sendBeacon = function(u, d){ var s = urlOf(u);
        if (localDest(s)) { send({type:'blocked', url:s, via:'beacon'}); return false; }
        send({type:'event', kind:'data-send', url:s, via:'beacon', initiator:actor()}); return ob(u, d); }; }
    new MutationObserver(function(muts){ for (var i = 0; i < muts.length; i++) { var added = muts[i].addedNodes;
      for (var j = 0; j < added.length; j++) { var n = added[j];
        if (n && n.tagName === 'SCRIPT' && n.src) send({type:'event', kind:'script-injected', url:urlOf(n.src), initiator:actor()});
        if (n && n.querySelectorAll) { var subs = n.querySelectorAll('script[src]');
          for (var k = 0; k < subs.length; k++) send({type:'event', kind:'script-injected', url:urlOf(subs[k].src), initiator:actor()}); } }
    } }).observe(document, {childList:true, subtree:true});
    document.addEventListener('submit', function(e){ var f = e.target;
      if (f && f.action) send({type:'event', kind:'form-submit', url:urlOf(f.action), initiator:actor()}); }, true);
    if (navigator.geolocation) { var denyGeo = function(ok, err){ send({type:'event', kind:'permission', detail:'geolocation'}); if (err) err({code:1, message:'denied by the Armor test cell'}); };
      navigator.geolocation.getCurrentPosition = denyGeo;
      navigator.geolocation.watchPosition = function(ok, err){ denyGeo(ok, err); return 0; }; }
    if (window.Notification && Notification.requestPermission) Notification.requestPermission = function(){ send({type:'event', kind:'permission', detail:'notifications'}); return Promise.resolve('denied'); };
    if (navigator.mediaDevices && navigator.mediaDevices.getUserMedia) navigator.mediaDevices.getUserMedia = function(){ send({type:'event', kind:'permission', detail:'camera or microphone'}); return Promise.reject(new DOMException('denied by the Armor test cell', 'NotAllowedError')); };
    var oeval = window.eval;
    if (oeval) window.eval = function(){ send({type:'event', kind:'eval'}); return oeval.apply(this, arguments); };
    var seenRes = {};
    var postCensus = function(){ try { var es = RES ? RES('resource') : []; var fresh = [];
      for (var i = 0; i < es.length; i++) { var n = es[i].name; if (n && !seenRes[n]) { seenRes[n] = 1; fresh.push({url:n, initiatorType:es[i].initiatorType}); } }
      if (fresh.length) send({type:'census', entries:fresh}); } catch(e){} };
    setInterval(postCensus, 1500);
    window.addEventListener('pagehide', postCensus);
  })();
  """

  private static let localBlockRules = """
  [{\"trigger\":{\"url-filter\":\"^https?://(localhost|127\\\\.|10\\\\.|192\\\\.168\\\\.|172\\\\.(1[6-9]|2[0-9]|3[01])\\\\.|169\\\\.254\\\\.|0\\\\.)\"},\"action\":{\"type\":\"block\"}},\
   {\"trigger\":{\"url-filter\":\"^https?://\\\\[::1\\\\]\"},\"action\":{\"type\":\"block\"}}]
  """

  static func sanitizeUserAgent(_ value: String?) -> String? {
    guard let value else { return nil }
    if value.isEmpty || value.count > 256 { return nil }
    if value.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }) { return nil }
    let trimmed = value.trimmingCharacters(in: .whitespacesAndNewlines)
    return trimmed.isEmpty ? nil : trimmed
  }

  static let forbiddenHeaders: Set<String> = [
    "host", "content-length", "transfer-encoding", "connection", "keep-alive",
    "proxy-authenticate", "proxy-authorization", "proxy-connection", "te",
    "trailer", "upgrade", "accept-encoding", "cookie2",
  ]

  static func validateHeaders(_ input: [String: String]) -> [String: String]? {
    if input.count > 16 { return nil }
    var out: [String: String] = [:]
    var seen = Set<String>()
    let namePattern = try! NSRegularExpression(pattern: "^[!#$%&'*+\\-.^_`|~0-9A-Za-z]+$")
    for (rawName, value) in input {
      let name = rawName.trimmingCharacters(in: .whitespacesAndNewlines)
      let lower = name.lowercased()
      if name.isEmpty || seen.contains(lower) || forbiddenHeaders.contains(lower) { return nil }
      if namePattern.firstMatch(in: name, range: NSRange(location: 0, length: name.utf16.count)) == nil { return nil }
      if value.count > 1024 { return nil }
      if value.unicodeScalars.contains(where: { $0.value < 32 || $0.value == 127 }) { return nil }
      seen.insert(lower)
      out[name] = value
    }
    return out
  }

  static func canonicalURL(_ raw: String, base: URL? = nil) -> URL? {
    guard raw.count <= 4096, !raw.contains("\0"), !raw.contains("\r"), !raw.contains("\n") else { return nil }
    guard let url = URL(string: raw, relativeTo: base)?.absoluteURL else { return nil }
    guard url.scheme?.lowercased() == "https", url.user == nil, url.password == nil else { return nil }
    if let port = url.port, port != 443 { return nil }
    guard var host = url.host?.lowercased(), !host.isEmpty else { return nil }
    if host.hasPrefix("[") && host.hasSuffix("]") { host = String(host.dropFirst().dropLast()) }
    if host == "localhost" || host.hasSuffix(".local") || host.hasSuffix(".localhost") { return nil }
    if isLocalHost(host) { return nil }
    var components = URLComponents(url: url, resolvingAgainstBaseURL: false)
    components?.fragment = nil
    components?.host = host
    return components?.url
  }

  static func defaultPathPrefix(_ url: URL) -> String {
    let path = url.path.isEmpty ? "/" : url.path
    if path == "/" { return "/" }
    if path.hasSuffix("/") { return path }
    if let slash = path.lastIndex(of: "/") {
      let prefix = String(path[..<slash])
      return prefix.isEmpty ? "/" : prefix + "/"
    }
    return "/"
  }

  static func urlInScope(_ url: URL, origin: URL, hosts: [String], pathPrefixes: [String]) -> Bool {
    guard let host = url.host?.lowercased() else { return false }
    let allowedHosts = hosts.isEmpty ? [origin.host?.lowercased() ?? ""] : hosts.map { $0.lowercased() }
    if !allowedHosts.contains(host) { return false }
    if url.scheme?.lowercased() != "https" { return false }
    let prefixes = pathPrefixes.isEmpty ? [defaultPathPrefix(origin)] : pathPrefixes
    let path = url.path.isEmpty ? "/" : url.path
    return prefixes.contains { prefix in
      if prefix == "/" { return true }
      let trimmed = prefix.hasSuffix("/") ? String(prefix.dropLast()) : prefix
      return path == trimmed || path == prefix || path.hasPrefix(prefix.hasSuffix("/") ? prefix : prefix + "/")
    }
  }

  static func parseOptions(_ raw: [String: Any], start: URL) -> ProbeRunOptions? {
    var options = ProbeRunOptions()
    if let depth = raw["maxDepth"] as? Int {
      if depth < 0 || depth > 5 { return nil }
      options.maxDepth = depth
    }
    if let budget = raw["pageBudget"] as? Int {
      if budget < 1 || budget > 32 { return nil }
      options.pageBudget = budget
    }
    if let ua = raw["userAgent"] as? String {
      guard let clean = sanitizeUserAgent(ua) else { return nil }
      options.userAgent = clean
    }
    if let headers = raw["headers"] as? [String: String] {
      guard let clean = validateHeaders(headers) else { return nil }
      options.extraHeaders = clean
    } else if let headerText = raw["headers"] as? String, !headerText.trimmingCharacters(in: .whitespacesAndNewlines).isEmpty {
      var parsed: [String: String] = [:]
      for line in headerText.split(separator: "\n") {
        let trimmed = line.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.isEmpty { continue }
        guard let idx = trimmed.firstIndex(of: ":") else { return nil }
        let name = String(trimmed[..<idx]).trimmingCharacters(in: .whitespaces)
        let value = String(trimmed[trimmed.index(after: idx)...]).trimmingCharacters(in: .whitespaces)
        parsed[name] = value
      }
      guard let clean = validateHeaders(parsed) else { return nil }
      options.extraHeaders = clean
    }
    if let rps = raw["rps"] as? Double {
      if rps <= 0 || rps > 20 { return nil }
      options.rps = rps
    } else if let rps = raw["rps"] as? Int {
      if rps <= 0 || rps > 20 { return nil }
      options.rps = Double(rps)
    } else if let rps = raw["rps"] as? NSNumber {
      let value = rps.doubleValue
      if value <= 0 || value > 20 { return nil }
      options.rps = value
    }
    var hosts = [start.host?.lowercased() ?? ""]
    if let scope = raw["scope"] as? [String: Any], let extra = scope["hosts"] as? [String] {
      for host in extra {
        let clean = host.trimmingCharacters(in: .whitespacesAndNewlines).lowercased()
        if clean.isEmpty || clean.contains("/") || clean.contains(" ") { return nil }
        if !hosts.contains(clean) { hosts.append(clean) }
      }
    }
    options.allowedHosts = hosts
    if let scope = raw["scope"] as? [String: Any], let prefixes = scope["pathPrefixes"] as? [String], !prefixes.isEmpty {
      if prefixes.contains(where: { !$0.hasPrefix("/") || $0.contains("..") }) { return nil }
      options.pathPrefixes = prefixes
    } else {
      options.pathPrefixes = [defaultPathPrefix(start)]
    }
    return options
  }

  func run(url: URL, hostView: NSView, completion: @escaping (String) -> Void) {
    run(url: url, options: [:], hostView: hostView, completion: completion)
  }

  func run(url: URL, options rawOptions: [String: Any], hostView: NSView, completion: @escaping (String) -> Void) {
    guard let parsed = URL(string: url.absoluteString), let start = WebProbe.canonicalURL(parsed.absoluteString),
          let options = WebProbe.parseOptions(rawOptions, start: start),
          WebProbe.urlInScope(start, origin: start, hosts: options.allowedHosts, pathPrefixes: options.pathPrefixes) else {
      completion("{\"schema\":\"scripture-armor.web-probe/1\",\"url\":\"\",\"requests\":[],\"events\":[]}")
      return
    }
    self.runOptions = options
    self.originURL = start
    self.targetURL = start
    self.currentPageURL = start
    self.currentDepth = 0
    self.pageQueue = []
    self.visitedPages = [start.absoluteString]
    self.probedPages = []
    self.refusedPages = []
    self.advancing = false
    self.hostView = hostView
    self.completion = completion
    self.startedAt = Date()
    self.lastActivityAt = Date()
    let configuration = WKWebViewConfiguration()
    configuration.websiteDataStore = .nonPersistent()
    configuration.preferences.setValue(false, forKey: "developerExtrasEnabled")
    let controller = WKUserContentController()
    controller.add(self, name: "armorProbeLog")
    controller.addUserScript(WKUserScript(source: WebProbe.watcherScript.replacingOccurrences(of: "__ARMOR_PROBE_NONCE__", with: probeNonce), injectionTime: .atDocumentStart, forMainFrameOnly: false))
    configuration.userContentController = controller
    let view = WKWebView(frame: NSRect(x: 0, y: 0, width: 1, height: 1), configuration: configuration)
    view.navigationDelegate = self
    view.isHidden = true
    if let ua = options.userAgent { view.customUserAgent = ua }
    hostView.addSubview(view)
    webView = view
    let hardLimit = min(360.0, 90.0 * Double(max(1, min(options.pageBudget, 4))))
    hardTimer = Timer.scheduledTimer(withTimeInterval: hardLimit, repeats: false) { [weak self] _ in
      self?.timedOut = true
      self?.finish()
    }
    WKContentRuleListStore.default().compileContentRuleList(forIdentifier: "armor-probe-local-block", encodedContentRuleList: WebProbe.localBlockRules) { [weak self] list, _ in
      guard let self else { return }
      if let list { self.webView.configuration.userContentController.add(list) } else { self.ruleListFailed = true }
      self.loadCurrentPage()
    }
  }

  private func headersFor(_ url: URL) -> [String: String] {
    guard let origin = originURL, url.scheme == origin.scheme, url.host?.lowercased() == origin.host?.lowercased() else { return [:] }
    guard WebProbe.urlInScope(url, origin: origin, hosts: runOptions.allowedHosts, pathPrefixes: runOptions.pathPrefixes) else { return [:] }
    return runOptions.extraHeaders
  }

  private func loadCurrentPage() {
    guard let url = currentPageURL else { finish(); return }
    let fire = { [weak self] in
      guard let self, !self.finished else { return }
      var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData)
      for (name, value) in self.headersFor(url) { request.setValue(value, forHTTPHeaderField: name) }
      self.lastRequestAt = Date()
      self.webView.load(request)
    }
    if let rps = runOptions.rps, rps > 0 {
      let wait = max(0, (1.0 / rps) - Date().timeIntervalSince(lastRequestAt))
      if wait > 0 {
        DispatchQueue.main.asyncAfter(deadline: .now() + wait, execute: fire)
        return
      }
    }
    fire()
  }

  func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
    guard message.name == "armorProbeLog", let wrapper = message.body as? [String: Any],
          let nonce = wrapper["n"] as? String, WebProbe.constantTimeEqual(nonce, probeNonce),
          let body = wrapper["p"] as? [String: Any] else { rejectedMessages += 1; return }
    lastActivityAt = Date()
    if (body["type"] as? String) == "census", let entries = body["entries"] as? [[String: Any]] {
      for entry in entries.prefix(2000) {
        if let u = entry["url"] as? String, u.count <= 4096 { frameCensus.append(entry) }
      }
      return
    }
    guard let type = body["type"] as? String else { return }
    // URL is optional for events: the watcher's runtime-code (kind "eval") and permission hooks
    // report {kind, detail} with no destination (PR #23 review P2).
    let url = body["url"] as? String
    if let url, url.count > 4096 { return }
    if type == "blocked", let url {
      requests.append(["url": url, "type": "other", "initiator": body["via"] as? String ?? "page", "blocked": true, "blockReason": "local-network", "status": NSNull(), "source": "page-hook"])
    } else if type == "event", let kind = body["kind"] as? String, kind.count <= 64 {
      var event: [String: Any] = ["kind": kind, "source": "page-hook"]
      if let url { event["url"] = url }
      if let initiator = body["initiator"] as? String, !initiator.isEmpty { event["initiator"] = initiator }
      if let detail = body["detail"] as? String, detail.count <= 256 { event["detail"] = detail }
      events.append(event)
    }
  }

  func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    guard let url = navigationAction.request.url else { decisionHandler(.cancel); return }
    if navigationAction.targetFrame?.isMainFrame == true {
      guard let canonical = WebProbe.canonicalURL(url.absoluteString) else {
        refusedPages.append(["url": url.absoluteString, "reason": "invalid-or-non-public"])
        decisionHandler(.cancel); return
      }
      if !WebProbe.urlInScope(canonical, origin: originURL, hosts: runOptions.allowedHosts, pathPrefixes: runOptions.pathPrefixes) {
        refusedPages.append(["url": canonical.absoluteString, "reason": "out-of-scope"])
        events.append(["kind": "redirect", "url": canonical.absoluteString, "source": "native"])
        decisionHandler(.cancel); return
      }
      if canonical.absoluteString != currentPageURL.absoluteString {
        if navigationAction.navigationType == .formSubmitted || navigationAction.navigationType == .formResubmitted {
          nativeNavigationURLs.insert(canonical.absoluteString)
        }
        if navigationAction.navigationType != .linkActivated && navigationAction.navigationType != .formSubmitted && navigationAction.navigationType != .formResubmitted {
          events.append(["kind": "redirect", "url": canonical.absoluteString, "source": "native"])
          currentPageURL = canonical
          targetURL = originURL
          decisionHandler(.allow); return
        }
        decisionHandler(.cancel); return
      }
      decisionHandler(.allow); return
    }
    decisionHandler(.allow)
  }

  func webView(_ webView: WKWebView, decidePolicyFor navigationResponse: WKNavigationResponse, decisionHandler: @escaping (WKNavigationResponsePolicy) -> Void) {
    let disposition = (navigationResponse.response as? HTTPURLResponse)?.value(forHTTPHeaderField: "Content-Disposition") ?? ""
    if disposition.lowercased().contains("attachment") {
      events.append(["kind": "download", "url": navigationResponse.response.url?.absoluteString ?? targetURL.absoluteString, "source": "native"])
      decisionHandler(.cancel); return
    }
    decisionHandler(.allow)
  }

  func webView(_ webView: WKWebView, didFinish navigation: WKNavigation!) {
    lastActivityAt = Date()
    if quietTimer == nil {
      quietTimer = Timer.scheduledTimer(withTimeInterval: 1, repeats: true) { [weak self] _ in
        guard let self else { return }
        if Date().timeIntervalSince(self.lastActivityAt) >= 5 { self.settleCurrentPage() }
      }
    }
  }

  private func settleCurrentPage() {
    guard !finished, !advancing else { return }
    advancing = true
    quietTimer?.invalidate(); quietTimer = nil
    if let current = currentPageURL?.absoluteString, !probedPages.contains(current) { probedPages.append(current) }
    let extract = "Array.from(document.querySelectorAll('a[href]')).slice(0,500).map(function(a){return a.href;})"
    webView.evaluateJavaScript(extract, in: nil, in: WebProbe.probeWorld) { [weak self] outcome in
      guard let self, !self.finished else { return }
      let hrefs = ((try? outcome.get()) as? [String]) ?? []
      if self.currentDepth < self.runOptions.maxDepth {
        for href in hrefs {
          guard let next = WebProbe.canonicalURL(href, base: self.currentPageURL) else {
            self.refusedPages.append(["url": href, "reason": "invalid-or-non-public"])
            continue
          }
          if self.visitedPages.contains(next.absoluteString) { continue }
          if !WebProbe.urlInScope(next, origin: self.originURL, hosts: self.runOptions.allowedHosts, pathPrefixes: self.runOptions.pathPrefixes) {
            self.refusedPages.append(["url": next.absoluteString, "reason": "out-of-scope"])
            self.visitedPages.insert(next.absoluteString)
            continue
          }
          self.visitedPages.insert(next.absoluteString)
          self.pageQueue.append((url: next, depth: self.currentDepth + 1))
        }
      }
      if self.probedPages.count < self.runOptions.pageBudget, let next = self.pageQueue.first {
        self.pageQueue.removeFirst()
        self.currentPageURL = next.url
        self.currentDepth = next.depth
        self.advancing = false
        self.lastActivityAt = Date()
        self.loadCurrentPage()
        return
      }
      self.advancing = false
      self.finish()
    }
  }

  func webView(_ webView: WKWebView, didFail navigation: WKNavigation!, withError error: Error) {
    if probedPages.isEmpty && currentDepth == 0 { finish() } else { settleCurrentPage() }
  }
  func webView(_ webView: WKWebView, didFailProvisionalNavigation navigation: WKNavigation!, withError error: Error) {
    if probedPages.isEmpty && currentDepth == 0 { finish() } else { settleCurrentPage() }
  }

  static func constantTimeEqual(_ a: String, _ b: String) -> Bool {
    let x = Array(a.utf8), y = Array(b.utf8)
    guard x.count == y.count else { return false }
    var diff: UInt8 = 0
    for i in 0..<x.count { diff |= x[i] ^ y[i] }
    return diff == 0
  }

  // Hook events are page-world telemetry. One counts as corroborated only
  // when the engine itself recorded the same destination: the resource-timing
  // census (read in the isolated probe world, or posted by a nonce-bearing
  // watcher from the browser's own timeline) or a native navigation attempt.
  static func corroborate(events: [[String: Any]], censusURLs: Set<String>, navigationURLs: Set<String>) -> [[String: Any]] {
    return events.map { event in
      var e = event
      if (e["source"] as? String) == "native" { e["corroborated"] = true; return e }
      guard let url = e["url"] as? String else { e["corroborated"] = false; return e }
      let kind = e["kind"] as? String ?? ""
      e["corroborated"] = censusURLs.contains(url) || (kind == "form-submit" && navigationURLs.contains(url))
      return e
    }
  }

  private static func isLocalHost(_ host: String) -> Bool {
    let h = host.lowercased()
    if h == "localhost" || h == "::1" || h.hasSuffix(".local") { return true }
    let parts = h.split(separator: ".").map { Int($0) ?? -1 }
    guard parts.count == 4, parts.allSatisfy({ $0 >= 0 && $0 <= 255 }) else { return false }
    if parts[0] == 127 || parts[0] == 10 || parts[0] == 0 { return true }
    if parts[0] == 192 && parts[1] == 168 { return true }
    if parts[0] == 172 && (16...31).contains(parts[1]) { return true }
    if parts[0] == 169 && parts[1] == 254 { return true }
    return false
  }

  private func finish() {
    guard !finished else { return }
    finished = true
    hardTimer?.invalidate(); settleTimer?.invalidate(); quietTimer?.invalidate()
    let censusScript = "(function(){ try { return performance.getEntriesByType('resource').map(function(e){ return {url:e.name, initiatorType:e.initiatorType}; }); } catch(e){ return []; } })()"
    webView.evaluateJavaScript(censusScript, in: nil, in: WebProbe.probeWorld) { [weak self] outcome in
      guard let self else { return }
      let result: Any? = (try? outcome.get())
      var censusRequests: [[String: Any]] = []
      var rawEntries: [[String: Any]] = []
      var seenCensusURLs = Set<String>()
      if let entries = result as? [[String: Any]] { rawEntries.append(contentsOf: entries) }
      rawEntries.append(contentsOf: self.frameCensus)
      if !rawEntries.isEmpty {
        for entry in rawEntries {
          guard let url = entry["url"] as? String, url.count <= 4096 else { continue }
          if seenCensusURLs.contains(url) { continue }
          seenCensusURLs.insert(url)
          let initiatorType = entry["initiatorType"] as? String ?? "other"
          let type: String
          switch initiatorType {
          case "script": type = "script"
          case "link", "css": type = "stylesheet"
          case "img": type = "image"
          case "fetch": type = "fetch"
          case "xmlhttprequest": type = "xhr"
          case "iframe": type = "document"
          default: type = "other"
          }
          var request: [String: Any] = ["url": url, "type": type, "initiator": initiatorType, "blocked": false, "status": NSNull(), "source": "native-census"]
          if let host = URL(string: url)?.host, WebProbe.isLocalHost(host) {
            request["blocked"] = true
            request["blockReason"] = "local-network"
          }
          censusRequests.append(request)
        }
      }
      let blockedFromHooks = self.requests
      let censusURLs = Set(censusRequests.map { $0["url"] as? String ?? "" })
      let merged = censusRequests + blockedFromHooks.filter { !censusURLs.contains($0["url"] as? String ?? "") }
      let record: [String: Any] = [
        "schema": "scripture-armor.web-probe/1",
        "url": self.targetURL.absoluteString,
        "finalUrl": self.webView.url?.absoluteString ?? self.targetURL.absoluteString,
        "durationMs": Int(Date().timeIntervalSince(self.startedAt) * 1000),
        "requests": Array(merged.prefix(1000)),
        "events": Array(WebProbe.corroborate(events: self.events, censusURLs: seenCensusURLs, navigationURLs: self.nativeNavigationURLs).prefix(500)),
        "coverage": ["timedOut": self.timedOut, "requestCapHit": merged.count > 1000, "ruleListFailed": self.ruleListFailed, "rejectedMessages": self.rejectedMessages, "pages": self.probedPages, "pageBudget": self.runOptions.pageBudget, "maxDepth": self.runOptions.maxDepth, "refused": Array(self.refusedPages.prefix(100))],
      ]
      self.webView.stopLoading()
      self.webView.configuration.userContentController.removeScriptMessageHandler(forName: "armorProbeLog")
      self.webView.removeFromSuperview()
      self.webView = nil
      let done = self.completion
      self.completion = nil
      if let data = try? JSONSerialization.data(withJSONObject: record), let text = String(data: data, encoding: .utf8) {
        done?(text)
      } else {
        done?("{\"schema\":\"scripture-armor.web-probe/1\",\"url\":\"\",\"requests\":[],\"events\":[]}")
      }
    }
  }
}
