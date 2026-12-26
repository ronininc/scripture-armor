import AppKit
import WebKit
import UniformTypeIdentifiers

#if ARMOR_REVIEW_UI_TESTS
private final class DisposableDragSource: NSView, NSDraggingSource {
  let sourceURL:URL
  let caption:String
  let observe:(String)->Void
  init(frame:NSRect,url:URL,caption:String,observe:@escaping(String)->Void){self.sourceURL=url;self.caption=caption;self.observe=observe;super.init(frame:frame);setAccessibilityElement(true);setAccessibilityLabel(caption)}
  required init?(coder:NSCoder){nil}
  override func acceptsFirstMouse(for event:NSEvent?)->Bool {true}
  override func draw(_ dirtyRect:NSRect){
    NSColor(calibratedWhite:0.12,alpha:1).setFill();bounds.fill()
    NSImage(named:sourceURL.isFileURL ? NSImage.multipleDocumentsName : NSImage.networkName)?.draw(in:NSRect(x:52,y:bounds.midY,width:44,height:44))
    (caption as NSString).draw(in:NSRect(x:8,y:bounds.midY-65,width:134,height:56),withAttributes:[.font:NSFont.systemFont(ofSize:12),.foregroundColor:NSColor.white])
  }
  override func mouseDown(with event:NSEvent){}
  override func mouseDragged(with event:NSEvent){
    observe(sourceURL.isFileURL ? "source-file" : "source-link")
    let item=NSDraggingItem(pasteboardWriter:sourceURL as NSURL)
    item.setDraggingFrame(NSRect(x:52,y:bounds.midY,width:44,height:44),contents:NSImage(named:NSImage.multipleDocumentsName))
    beginDraggingSession(with:[item],event:event,source:self)
  }
  func draggingSession(_ session:NSDraggingSession,sourceOperationMaskFor context:NSDraggingContext)->NSDragOperation{.copy}
  func draggingSession(_ session:NSDraggingSession,endedAt point:NSPoint,operation:NSDragOperation){observe("ended-"+String(operation.rawValue)+"-"+NSStringFromPoint(point))}
}
#endif

private final class ReviewDropView: NSView {
  var chooseFile: (() -> Void)?
  override func mouseDown(with event:NSEvent){chooseFile?()}
  var reviewFile: ((URL) -> Void)?
  var reviewLink: ((URL) -> Void)?
  #if ARMOR_REVIEW_UI_TESTS
  var dragObserved: ((String) -> Void)?
  #endif
  func enableArmorDropRouting() { registerForDraggedTypes([.fileURL,.URL,.string]) }
  private func droppedURL(_ sender:NSDraggingInfo)->URL? {
    if let items=sender.draggingPasteboard.readObjects(forClasses:[NSURL.self]) as? [URL],items.count==1 { return items[0] }
    if let value=sender.draggingPasteboard.string(forType:.string),value.count<=4096,!value.contains("\n"),let url=URL(string:value.trimmingCharacters(in:.whitespacesAndNewlines)),url.scheme?.lowercased()=="https" {return url}
    return nil
  }
  override func draggingEntered(_ sender: NSDraggingInfo) -> NSDragOperation {
    #if ARMOR_REVIEW_UI_TESTS
    dragObserved?("entered")
    #endif
    if let url=droppedURL(sender),url.isFileURL||url.scheme?.lowercased()=="https" {return .copy}
    return []
  }
  override func draggingUpdated(_ sender:NSDraggingInfo)->NSDragOperation {draggingEntered(sender)}
  override func prepareForDragOperation(_ sender:NSDraggingInfo)->Bool {
    if let url=droppedURL(sender),url.isFileURL||url.scheme?.lowercased()=="https" {return true}
    return false
  }
  override func performDragOperation(_ sender: NSDraggingInfo) -> Bool {
    if let url=droppedURL(sender) {
      #if ARMOR_REVIEW_UI_TESTS
      dragObserved?(url.isFileURL ? "perform-file" : "perform-link")
      #endif
      if url.isFileURL {reviewFile?(url);return true}
      if url.scheme?.lowercased()=="https" {reviewLink?(url);return true}
    }
    return false
  }
}
private final class ArmorApp: NSObject, NSApplicationDelegate, WKNavigationDelegate, WKUIDelegate, WKScriptMessageHandler {
  private var window: NSWindow!
  private var webView: WKWebView!
  // The look of the two pages shown before the dashboard is up. It matches glass-style.mjs.
  private static let glassPage = "<meta charset='utf-8'><style>body{margin:0;min-height:100vh;display:grid;place-items:center;color:#f5f5f5;font:17px/1.5 -apple-system;background:radial-gradient(60vmax 46vmax at 12% 10%,#5a4a1c,transparent 70%),radial-gradient(60vmax 46vmax at 90% 90%,#1c4632,transparent 70%),#020303}main{max-width:560px;padding:32px 36px;border:1px solid #ffffff2b;border-radius:24px;background:linear-gradient(150deg,#ffffff1a,#ffffff08 45%);box-shadow:inset 0 1px 0 #ffffff57,0 18px 50px #0006}h1{margin:0 0 8px;color:#efbd3f;font-size:24px}p{margin:0}</style>"
  private var dropView: ReviewDropView!
  private var dashboard: Process?
  private var serviceLogHandle: FileHandle?
  private var serviceLogReader: FileHandle?
  private var serviceLogTimer: Timer?
  private var pending = Data()
  private var dashboardURL: URL?
  private var statusItem: NSStatusItem?
  private var statusStateItem: NSMenuItem?
  private var statusDetailItem: NSMenuItem?
  private var statusTimer: Timer?
  private var statusShown = -1
  private var nativeReviewToken = (UUID().uuidString + UUID().uuidString).replacingOccurrences(of: "-", with: "").lowercased()
  private var nativeReviewBusy = false
  private var nativeReviewBusySince: Date?
  private var webProbeBusySince: Date?
  private var webProbe: WebProbe?
  private var webProbeBusy = false
  private var originalReviewReceipts: [String:String] = [:]
  private var pasteboardTimer: Timer?
  private var pasteboardChangeCount = NSPasteboard.general.changeCount
  private var clipboardVerdictItem: NSMenuItem?
  private var clipboardBusy = false
  private var webProbeClipboardOwned = false
  private var updatePendingURL: URL { (try? serviceLogURL().deletingLastPathComponent().appendingPathComponent("update-pending.json")) ?? Bundle.main.bundleURL }
  private var updateHealthURL: URL { (try? serviceLogURL().deletingLastPathComponent().appendingPathComponent("update-health.json")) ?? Bundle.main.bundleURL }
  #if ARMOR_REVIEW_UI_TESTS
  private var proofDirectory: URL?
  #endif

  func applicationDidFinishLaunching(_ notification: Notification) {
    if let iconURL = Bundle.main.url(forResource: "ScriptureArmor", withExtension: "icns"),
       let icon = NSImage(contentsOf: iconURL) {
      NSApp.applicationIconImage = icon
    }
    installMenus()
    installStatusItem()
    startPasteboardWatch()
    let configuration = WKWebViewConfiguration()
    configuration.websiteDataStore = .nonPersistent()
    configuration.preferences.setValue(false, forKey: "developerExtrasEnabled")
    configuration.userContentController.add(self, name: "armorFileEjection")
    configuration.userContentController.add(self, name: "armorDeviceReview")
    configuration.userContentController.add(self, name: "armorRetainText")
    configuration.userContentController.add(self, name: "armorSaveReport")
    configuration.userContentController.add(self, name: "armorSaveFindingReport")
    configuration.userContentController.add(self, name: "armorDropGeometry")
    configuration.userContentController.add(self, name: "armorWebTest")
    configuration.userContentController.add(self, name: "armorBatchIntake")
    configuration.userContentController.add(self, name: "armorUpdateInstall")
    configuration.userContentController.add(self, name: "armorFirewallStatus")
    configuration.userContentController.add(self, name: "armorFirewallInstall")
    configuration.userContentController.add(self, name: "armorPurge")
    let reviewView = ReviewDropView(frame: .zero)
    reviewView.isHidden=true;reviewView.setAccessibilityElement(false)
    reviewView.chooseFile={ [weak self] in self?.chooseNativeReviewFile() }
    dropView=reviewView
    reviewView.enableArmorDropRouting()
    reviewView.reviewFile = { [weak self] url in self?.reviewNativeFile(url) }
    reviewView.reviewLink = { [weak self] url in self?.nativeReviewRequest("/api/review/native-link",body:["url":url.absoluteString]) }
    webView = WKWebView(frame:.zero,configuration:configuration)
    webView.navigationDelegate = self
    webView.uiDelegate = self
    window = NSWindow(
      contentRect: NSRect(x: 0, y: 0, width: 1180, height: 820),
      styleMask: [.titled, .closable, .miniaturizable, .resizable],
      backing: .buffered,
      defer: false
    )
    window.title = "Scripture Armor"
    window.center()
    let root=NSView(frame:window.contentView!.bounds)
    window.contentView=root
    webView.frame=root.bounds;webView.autoresizingMask=[.width,.height]
    root.addSubview(webView);root.addSubview(reviewView)
    window.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
    webView.loadHTMLString("\(Self.glassPage)<main><h1>Scripture Armor</h1><p>Getting your protection ready…</p></main>", baseURL: nil)
    #if ARMOR_REVIEW_UI_TESTS
    // This route does not exist in production builds. No live account store,
    // identity, vault daemon or release app is started by the UI proof.
    guard let configURL=Bundle.main.url(forResource:"review-fixture",withExtension:"json"),
          let data=try? Data(contentsOf:configURL),
          let config=(try? JSONSerialization.jsonObject(with:data)) as? [String:String],
          let address=config["url"],let base=URL(string:address),base.scheme=="http",base.host=="127.0.0.1",base.port != nil,
          let fixtureToken=config["token"],fixtureToken.range(of:"^[a-f0-9]{64}$",options:.regularExpression) != nil else {
      showFatal("Disposable UI fixture configuration is missing or invalid.");return
    }
    nativeReviewToken=fixtureToken;dashboardURL=base;window.title="Armor Review Proof — DISPOSABLE FILES ONLY"
    var observe:((String)->Void)?
    if let trace=config["trace"],trace.hasPrefix("/private/var/folders/"),trace.contains("/armor-ui-fixture-"),trace.hasSuffix("/drag-events.jsonl") {
      let traceURL=URL(fileURLWithPath:trace)
      try? Data(("registered:"+reviewView.registeredDraggedTypes.map(\.rawValue).joined(separator:",")+"\n").utf8).write(to:traceURL,options:.atomic)
      reviewView.dragObserved={event in
        let previous=(try? Data(contentsOf:traceURL)) ?? Data();if previous.count>16384{return}
        var next=previous;next.append(Data((event+"\n").utf8));try? next.write(to:traceURL,options:.atomic)
      }
      observe=reviewView.dragObserved
    }
    if let file=config["file"],file.hasPrefix("/private/var/folders/"),file.contains("/armor-ui-fixture-"),file.hasSuffix("/scope/flagged-inert.js") {proofDirectory=URL(fileURLWithPath:file).deletingLastPathComponent()}
    if let screen=NSScreen.main?.visibleFrame {window.setFrame(NSRect(x:screen.midX,y:screen.minY+30,width:screen.width/2-20,height:min(820,screen.height-60)),display:true)}
    if config["dragProof"]=="side-source",let file=config["file"],let observer=observe,file.contains("/armor-ui-fixture-"),file.hasSuffix("/scope/flagged-inert.js"),let screen=NSScreen.main?.visibleFrame {
      window.title="Native drop acceptance — disposable source at left"
      window.setFrame(NSRect(x:0,y:screen.maxY-760,width:min(1180,screen.width),height:760),display:true)
      let frame=window.contentView!.bounds,container=NSView(frame:window.contentView!.bounds)
      window.contentView=container
      webView.frame=NSRect(x:150,y:0,width:frame.width-150,height:frame.height);webView.autoresizingMask=[.width,.height];container.addSubview(webView);container.addSubview(reviewView)
      container.addSubview(DisposableDragSource(frame:NSRect(x:0,y:frame.height/2,width:150,height:frame.height/2),url:URL(fileURLWithPath:file),caption:"Disposable file\nDrag right →",observe:observer))
      container.addSubview(DisposableDragSource(frame:NSRect(x:0,y:0,width:150,height:frame.height/2),url:URL(string:"https://example.com/")!,caption:"Public link\nDrag right →",observe:observer))
    }
    var components=URLComponents(url:base,resolvingAgainstBaseURL:false)!;components.queryItems=[URLQueryItem(name:"native",value:"1")]
    webView.load(URLRequest(url:components.url!,cachePolicy:.reloadIgnoringLocalAndRemoteCacheData));return
    #else
    do { try startDashboard() } catch { showFatal(error.localizedDescription) }
    #endif
  }

  private func installMenus() {
    let main = NSMenu()
    let appItem = NSMenuItem()
    let appMenu = NSMenu(title: "Scripture Armor")
    appMenu.addItem(withTitle: "Quit Scripture Armor", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    appItem.submenu = appMenu
    main.addItem(appItem)

    let editItem = NSMenuItem()
    let edit = NSMenu(title: "Edit")
    edit.addItem(withTitle: "Undo", action: Selector(("undo:")), keyEquivalent: "z")
    edit.addItem(withTitle: "Redo", action: Selector(("redo:")), keyEquivalent: "Z")
    edit.addItem(.separator())
    edit.addItem(withTitle: "Cut", action: Selector(("cut:")), keyEquivalent: "x")
    edit.addItem(withTitle: "Copy", action: Selector(("copy:")), keyEquivalent: "c")
    edit.addItem(withTitle: "Paste", action: Selector(("paste:")), keyEquivalent: "v")
    edit.addItem(withTitle: "Select All", action: Selector(("selectAll:")), keyEquivalent: "a")
    for item in edit.items { item.target = nil }
    editItem.submenu = edit
    main.addItem(editItem)
    NSApp.mainMenu = main
  }

  func applicationWillTerminate(_ notification: Notification) { stopDashboard() }
  func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool { true }

  private func bundled(_ relative: String) throws -> URL {
    guard let resources = Bundle.main.resourceURL else { throw NSError(domain: "ScriptureArmor", code: 1, userInfo: [NSLocalizedDescriptionKey: "Application resources are missing."]) }
    let url = resources.appendingPathComponent(relative)
    guard FileManager.default.fileExists(atPath: url.path) else { throw NSError(domain: "ScriptureArmor", code: 2, userInfo: [NSLocalizedDescriptionKey: "Required Armor component is missing: \(relative)"]) }
    return url
  }

  private func nodeExecutable() throws -> String {
    // Armor runs on the Node inside the app, signed with it: nothing to install first, and no other Node on this Mac is used.
    let node = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/node").path
    if FileManager.default.isExecutableFile(atPath: node) { return node }
    throw NSError(domain: "ScriptureArmor", code: 3, userInfo: [NSLocalizedDescriptionKey: "A part of Scripture Armor is missing. Download it again from ronininc.org, then reopen it."])
  }

  private func scrubbedDashboardEnvironment(_ bundled: [String: String]) -> [String: String] {
    // Drop inherited JVM, Ghidra, and loader-injection variables, then pin
    // PATH to the bundled JDK so launch.sh cannot pick a host java.
    var env = ProcessInfo.processInfo.environment
    let drop: Set<String> = [
      "JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "CLASSPATH",
      "GHIDRA_JAVA_OPTIONS", "GHIDRA_HEADLESS_JAVA_OPTIONS", "DEBUG_ADDRESS",
      "LD_PRELOAD", "LD_LIBRARY_PATH", "LD_AUDIT"
    ]
    for key in Array(env.keys) {
      if drop.contains(key) || key.hasPrefix("DYLD_") || key.hasPrefix("LD_") {
        env.removeValue(forKey: key)
      }
    }
    let jdkBin = Bundle.main.resourceURL!.appendingPathComponent("armor/tools/jdk/bin").path
    env["PATH"] = jdkBin + ":/usr/bin:/bin:/usr/sbin:/sbin"
    for (key, value) in bundled { env[key] = value }
    return env
  }

  private func startDashboard() throws {
    let script = try bundled("armor/dashboard.mjs")
    let logURL = try serviceLogURL()
    if !FileManager.default.fileExists(atPath: logURL.path) {
      _ = FileManager.default.createFile(atPath: logURL.path, contents: nil)
    }
    let logHandle = try FileHandle(forWritingTo: logURL)
    logHandle.truncateFile(atOffset: 0)
    serviceLogHandle = logHandle
    let process = Process()
    process.qualityOfService = .utility
    process.executableURL = URL(fileURLWithPath: try nodeExecutable())
    process.arguments = [script.path, "--port", "0"]
    process.currentDirectoryURL = script.deletingLastPathComponent()
    process.standardOutput = logHandle
    process.standardError = logHandle
    process.environment = scrubbedDashboardEnvironment([
      "SCRIPTURE_ARMOR_NATIVE_REVIEW_TOKEN": nativeReviewToken,
      "SCRIPTURE_ARMOR_VERSION": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0",
      "SCRIPTURE_ARMOR_PRODUCT_MODE": "1",
      "SCRIPTURE_GHIDRA_HOME": Bundle.main.resourceURL!.appendingPathComponent("armor/tools/ghidra").path,
      "GHIDRA_HEADLESS_MAXMEM": "512M",
      "_JAVA_OPTIONS": "-Xmx512m -XX:ActiveProcessorCount=1 -XX:ParallelGCThreads=1 -XX:ConcGCThreads=1",
      "GHIDRA_HEADLESS_JAVA_OPTIONS": "-XX:ActiveProcessorCount=1 -XX:ParallelGCThreads=1",
      "JAVA_HOME": Bundle.main.resourceURL!.appendingPathComponent("armor/tools/jdk").path
    ])
    process.terminationHandler = { [weak self] task in
      DispatchQueue.main.async {
        guard let self, NSApp.isRunning else { return }
        self.showFatal("The local Armor service stopped (exit \(task.terminationStatus)).")
      }
    }
    try process.run()
    dashboard = process
    startServiceLogReader(logURL)
  }

  private func serviceLogURL() throws -> URL {
    let library = try FileManager.default.url(for: .libraryDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
    let directory = library.appendingPathComponent("Logs/Scripture Armor", isDirectory: true)
    try FileManager.default.createDirectory(at: directory, withIntermediateDirectories: true)
    return directory.appendingPathComponent("dashboard-service.log")
  }

  private func startServiceLogReader(_ url: URL) {
    serviceLogTimer?.invalidate()
    serviceLogReader = try? FileHandle(forReadingFrom: url)
    serviceLogTimer = Timer.scheduledTimer(withTimeInterval: 0.2, repeats: true) { [weak self] _ in
      guard let self else { return }
      if self.dashboardURL != nil {
        self.serviceLogTimer?.invalidate()
        self.serviceLogTimer = nil
        return
      }
      if let data = self.serviceLogReader?.availableData, !data.isEmpty { self.consume(data) }
    }
  }

  private func consume(_ data: Data) {
    guard !data.isEmpty else { return }
    pending.append(data)
    while let newline = pending.firstIndex(of: 10) {
      let line = String(decoding: pending[..<newline], as: UTF8.self)
      pending.removeSubrange(...newline)
      guard let match = line.range(of: #"http://127\.0\.0\.1:[0-9]+/"#, options: .regularExpression) else { continue }
      let value = String(line[match])
      DispatchQueue.main.async { [weak self] in
        guard let self, self.dashboardURL == nil, let url = URL(string: value) else { return }
        self.dashboardURL = url
        self.startStatusPolling()
        if FileManager.default.fileExists(atPath: self.updatePendingURL.path) {
          let health: [String: Any] = ["ok": true, "version": Bundle.main.infoDictionary?["CFBundleShortVersionString"] as? String ?? "0.0.0", "at": ISO8601DateFormatter().string(from: Date())]
          if let data = try? JSONSerialization.data(withJSONObject: health) {
            try? data.write(to: self.updateHealthURL, options: .atomic)
          }
          try? FileManager.default.removeItem(at: self.updatePendingURL)
        }
        var components = URLComponents(url: url, resolvingAgainstBaseURL: false)!
        components.queryItems = [URLQueryItem(name: "native", value: "1")]
        self.webView.load(URLRequest(url: components.url!, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData))
      }
    }
  }

  // Menu-bar shield (owner request, 2026-11-23): at a glance, is protection
  // active? The shell polls the dashboard's own /api/status every 5 seconds
  // and shows what it says: a green filled shield when the account is
  // activated and the protection layer is connected, orange when activated
  // but the layer is not connected, an outline when not activated.
  private func installStatusItem() {
    let item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
    statusItem = item
    let menu = NSMenu()
    let stateItem = NSMenuItem(title: "Protection: starting up…", action: nil, keyEquivalent: "")
    stateItem.isEnabled = false
    menu.addItem(stateItem)
    statusStateItem = stateItem
    let detailItem = NSMenuItem(title: "", action: nil, keyEquivalent: "")
    detailItem.isEnabled = false
    detailItem.isHidden = true
    menu.addItem(detailItem)
    statusDetailItem = detailItem
    let verdictItem = NSMenuItem(title: "Link scan: nothing scanned yet", action: nil, keyEquivalent: "")
    verdictItem.isEnabled = false
    menu.addItem(verdictItem)
    clipboardVerdictItem = verdictItem
    menu.addItem(NSMenuItem.separator())
    let openItem = NSMenuItem(title: "Open Scripture Armor", action: #selector(showMainWindow), keyEquivalent: "")
    openItem.target = self
    menu.addItem(openItem)
    let quitItem = NSMenuItem(title: "Quit Scripture Armor", action: #selector(NSApplication.terminate(_:)), keyEquivalent: "q")
    menu.addItem(quitItem)
    item.menu = menu
    applyStatusIcon(0)
  }

  @objc private func showMainWindow() {
    window.makeKeyAndOrderFront(nil)
    NSApp.activate(ignoringOtherApps: true)
  }

  private func applyStatusIcon(_ state: Int) {
    let symbol = state >= 2 ? "shield.fill" : "shield"
    var image = NSImage(systemSymbolName: symbol, accessibilityDescription: "Scripture Armor protection status")
    if state == 2 || state == 3, let base = image {
      let tint: NSColor = state == 2 ? .systemGreen : .systemOrange
      image = base.withSymbolConfiguration(NSImage.SymbolConfiguration(paletteColors: [tint]))
      image?.isTemplate = false
    } else {
      image?.isTemplate = true
    }
    statusItem?.button?.image = image
  }

  private func showStatus(_ state: Int, line: String, detail: String?) {
    if state != statusShown { applyStatusIcon(state); statusShown = state }
    statusStateItem?.title = line
    if let detail, !detail.isEmpty {
      statusDetailItem?.title = detail
      statusDetailItem?.isHidden = false
    } else {
      statusDetailItem?.isHidden = true
    }
  }

  private func startStatusPolling() {
    statusTimer?.invalidate()
    pollProtectionStatus()
    statusTimer = Timer.scheduledTimer(withTimeInterval: 5, repeats: true) { [weak self] _ in self?.pollProtectionStatus() }
  }

  private func pollProtectionStatus() {
    guard let base = dashboardURL else { return }
    let url = base.appendingPathComponent("api/review/native-status")
    var request = URLRequest(url: url, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 10)
    request.httpMethod = "POST"
    request.setValue(base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")), forHTTPHeaderField: "Origin")
    request.setValue("application/json", forHTTPHeaderField: "Content-Type")
    request.setValue(nativeReviewToken, forHTTPHeaderField: "x-armor-native-review-token")
    request.httpBody = Data("{}".utf8)
    URLSession.shared.dataTask(with: request) { [weak self] data, response, error in
      guard let self else { return }
      guard error == nil,
            (response as? HTTPURLResponse)?.statusCode == 200,
            let data,
            let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
            object["ok"] as? Bool == true else {
        DispatchQueue.main.async { self.showStatus(0, line: "Protection: not connected", detail: nil) }
        return
      }
      let activated = object["activated"] as? Bool ?? false
      let connected = (object["protection"] as? [String: Any])?["connected"] as? Bool ?? false
      let scanState = (object["deviceScan"] as? [String: Any])?["state"] as? String
      let detail = scanState.map { "Device inspection: " + $0.replacingOccurrences(of: "_", with: " ") }
      DispatchQueue.main.async {
        if activated && connected { self.showStatus(2, line: "Protection: ACTIVE", detail: detail) }
        else if activated { self.showStatus(3, line: "Protection: activated — protection layer not connected", detail: detail) }
        else { self.showStatus(1, line: "Protection: not active — sign in and activate in the app", detail: detail) }
      }
    }.resume()
  }

  private func stopDashboard() {
    pasteboardTimer?.invalidate()
    pasteboardTimer = nil
    statusTimer?.invalidate()
    statusTimer = nil
    serviceLogTimer?.invalidate()
    serviceLogTimer = nil
    serviceLogReader?.closeFile()
    serviceLogReader = nil
    if let dashboard, dashboard.isRunning { dashboard.terminate() }
    dashboard = nil
    serviceLogHandle?.closeFile()
    serviceLogHandle = nil
  }

  private func showFatal(_ message: String) {
    stopDashboard()
    dashboardURL = nil
    let escaped = message.replacingOccurrences(of: "&", with: "&amp;").replacingOccurrences(of: "<", with: "&lt;").replacingOccurrences(of: ">", with: "&gt;")
    webView.loadHTMLString("\(Self.glassPage)<main><h1>Scripture Armor could not start</h1><p>\(escaped)</p></main>", baseURL: nil)
  }

  private func localFrame(_ frame: WKFrameInfo) -> Bool {
    guard let base = dashboardURL else { return false }
    return frame.isMainFrame && frame.securityOrigin.protocol == "http"
      && frame.securityOrigin.host == "127.0.0.1" && frame.securityOrigin.port == base.port
  }

  private func reviewNativeFile(_ url: URL) {
    guard url.isFileURL, !nativeReviewBusy,
          let values = try? url.resourceValues(forKeys: [.isRegularFileKey,.isSymbolicLinkKey,.isAliasFileKey]),
          values.isRegularFile == true, values.isSymbolicLink != true, values.isAliasFile != true else { return }
    nativeReviewRequest("/api/review/native-file", body: ["path":url.path])
  }

  private func deliverBatchJobs(_ payload: [String: Any]) {
    let script = "if(typeof showBatchJobs==='function')showBatchJobs(result)"
    self.webView.callAsyncJavaScript(script, arguments: ["result": payload], in: nil, in: .page, completionHandler: nil)
  }

  private func deliverPurgeReceipt(_ payload: [String: Any]) {
    let script = "if(typeof showPurgeReceipt==='function')showPurgeReceipt(result)"
    self.webView.callAsyncJavaScript(script, arguments: ["result": payload], in: nil, in: .page, completionHandler: nil)
  }

  private func deliverFirewallStatus(_ payload: [String: Any]) {
    let script = "if(typeof showFirewallStatus==='function')showFirewallStatus(result)"
    self.webView.callAsyncJavaScript(script, arguments: ["result": payload], in: nil, in: .page, completionHandler: nil)
  }

  private func deliverFirewallInstall(_ payload: [String: Any]) {
    let script = "if(typeof showFirewallInstall==='function')showFirewallInstall(result)"
    self.webView.callAsyncJavaScript(script, arguments: ["result": payload], in: nil, in: .page, completionHandler: nil)
  }

  private func beginUpdateSwap(version: String, dmgPath: String, sha256: String) {
    let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/ArmorUpdateHelper")
    guard FileManager.default.isExecutableFile(atPath: helper.path) else {
      let alert = NSAlert(); alert.messageText = "Update cannot be installed from here"
      alert.informativeText = "This build does not carry the update helper. The staged download was left untouched at \(dmgPath)."
      alert.beginSheetModal(for: window); return
    }
    let logDir = (try? serviceLogURL().deletingLastPathComponent()) ?? Bundle.main.bundleURL
    let health = logDir.appendingPathComponent("update-health.json")
    let log = logDir.appendingPathComponent("update-helper.log")
    let process = Process()
    process.executableURL = helper
    process.arguments = ["--dmg", dmgPath, "--sha256", sha256, "--version", version,
                         "--app", Bundle.main.bundleURL.path, "--pid", String(ProcessInfo.processInfo.processIdentifier),
                         "--health-file", health.path, "--log", log.path]
    do { try process.run() } catch {
      let alert = NSAlert(); alert.messageText = "Update helper did not start"
      alert.informativeText = "The update was not installed. The current build is untouched. \(error.localizedDescription)"
      alert.beginSheetModal(for: window); return
    }
    NSApp.terminate(nil)
  }

  // Busy-flag claims with staleness expiry (2026-11-27 fix): a flag
  // whose owner died without clearing it must never refuse work
  // forever. A probe cannot legitimately run past its 90-second hard
  // timer, and a native request cannot outlive its 45-second timeout,
  // so any flag older than those bounds is stale by construction.
  private func claimProbe() -> Bool {
    if webProbeBusy, let since = webProbeBusySince, Date().timeIntervalSince(since) < 120 { return false }
    webProbeBusy = true; webProbeBusySince = Date(); return true
  }
  private func releaseProbe() { webProbeBusy = false; webProbeBusySince = nil }
  private func claimNative() -> Bool {
    if nativeReviewBusy, let since = nativeReviewBusySince, Date().timeIntervalSince(since) < 60 { return false }
    nativeReviewBusy = true; nativeReviewBusySince = Date(); return true
  }
  private func releaseNative() { nativeReviewBusy = false; nativeReviewBusySince = nil }

  // The page renders an ok:false payload through showEjection as a
  // loud review failure. An explicit web test that cannot start must
  // land there, never die as a bare return.
  private func deliverWebTestBusy() {
    let result: [String: Any] = ["ok": false, "error": "Another test is already running. Wait for it to finish, then run the test again."]
    webView.callAsyncJavaScript("if(typeof showEjection==='function')showEjection(result)", arguments: ["result": result], in: nil, in: .page, completionHandler: nil)
  }

  private func nativeReviewRequest(_ route: String, body: [String: Any]) {
    guard let base = dashboardURL,
          ["/api/review/native-file","/api/review/native-finding","/api/review/native-retain","/api/review/native-link","/api/review/eject-original","/api/review/native-webtest","/api/review/native-batch","/api/review/native-firewall-status","/api/review/native-firewall-install","/api/review/native-purge"].contains(route),
          let endpoint = URL(string: route, relativeTo: base)?.absoluteURL else { return }
    guard claimNative() else {
      // A dropped native request must not vanish silently on the web
      // test path: tell the page the run never started. The other
      // routes are fired by callers with their own surfaces and keep
      // the quiet return.
      if route == "/api/review/native-webtest" {
        DispatchQueue.main.async { [weak self] in self?.deliverWebTestBusy() }
      }
      return
    }
    var request = URLRequest(url:endpoint, cachePolicy:.reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: route == "/api/review/native-webtest" ? 180 : 45)
    request.httpMethod = "POST"
    request.setValue(base.absoluteString.trimmingCharacters(in:CharacterSet(charactersIn:"/")), forHTTPHeaderField:"Origin")
    request.setValue("application/json", forHTTPHeaderField:"Content-Type")
    request.setValue(nativeReviewToken, forHTTPHeaderField:"x-armor-native-review-token")
    request.httpBody = try? JSONSerialization.data(withJSONObject:body)
    let session = URLSession(configuration:.ephemeral)
    session.dataTask(with:request) { [weak self] data, response, error in
      session.finishTasksAndInvalidate()
      DispatchQueue.main.async {
        guard let self else { return }; self.releaseNative()
        guard let data, error == nil, data.count <= 1024*1024,
              var result = (try? JSONSerialization.jsonObject(with:data)) as? [String:Any] else {
          if route == "/api/review/native-batch" {
            self.deliverBatchJobs(["ok": false, "error": "The batch request did not finish."])
            return
          }
          if route == "/api/review/native-purge" {
            self.deliverPurgeReceipt(["ok": false, "error": "The purge request did not finish."])
            return
          }
          if route == "/api/review/native-firewall-status" {
            self.deliverFirewallStatus(["ok": false, "state": "unknown", "error": "The firewall status request did not finish."])
            return
          }
          if route == "/api/review/native-firewall-install" {
            self.deliverFirewallInstall(["ok": false, "error": "The firewall install request did not finish."])
            return
          }
          if route == "/api/review/native-webtest" {
            // The service holds this response until the whole run —
            // arsenal pass included — finishes, which outlasts the
            // 45-second request timeout by design. The run's own
            // terminal and feed lines are its receipt; a shell-side
            // timeout here is expected, never an alert.
            return
          }
          let alert=NSAlert(); alert.messageText="Review did not finish"; alert.informativeText="No removal receipt was received. The file is not reported as removed."; alert.runModal(); return
        }
        if route == "/api/review/native-batch" {
          self.deliverBatchJobs(result)
          return
        }
        if route == "/api/review/native-purge" {
          self.deliverPurgeReceipt(result)
          return
        }
        if route == "/api/review/native-firewall-status" {
          self.deliverFirewallStatus(result)
          return
        }
        if route == "/api/review/native-firewall-install" {
          self.deliverFirewallInstall(result)
          return
        }
        if route == "/api/review/native-retain" {
          guard result["ok"] as? Bool == true,let text=result["retainedText"] as? String,text.utf8.count<=131072 else{
            let alert=NSAlert();alert.messageText="Text was not retained";alert.informativeText=result["error"] as? String ?? "Text review did not finish. The original is unchanged.";alert.beginSheetModal(for:self.window);return
          }
          let panel=NSSavePanel();panel.title="Save reviewed portions as plain text";panel.nameFieldStringValue="Armor retained notes.txt";panel.allowedContentTypes=[UTType(filenameExtension:"txt")!];panel.allowsOtherFileTypes=false
          panel.beginSheetModal(for:self.window){response in
            guard response == .OK,let url=panel.url,url.pathExtension.lowercased()=="txt" else{return}
            do{try text.write(to:url,atomically:true,encoding:.utf8)}catch{let alert=NSAlert();alert.messageText="Could not save retained text";alert.informativeText="The original file has not been removed.";alert.beginSheetModal(for:self.window)}
          };return
        }
        self.originalReviewReceipts.removeAll()
        if let id = result["sourceEjectionId"] as? String, let sourcePath = result["nativeSourcePath"] as? String ?? (body["path"] as? String) { self.originalReviewReceipts[id] = sourcePath }
        result.removeValue(forKey:"nativeSourcePath")
        let script = result["repositoryJob"] != nil ? "if(typeof showRepositoryProgress==='function')showRepositoryProgress(result.repositoryJob)" : result["review"] != nil ? "if(typeof showReview==='function')showReview(result)" : "if(typeof showEjection==='function')showEjection(result)"
        self.webView.callAsyncJavaScript(script, arguments:["result":result], in:nil, in:.page, completionHandler:nil)
      }
    }.resume()
  }

  private func saveRepositoryReport(_ id:String,title:String){
    guard let base=dashboardURL,let endpoint=URL(string:"/api/review/native-report",relativeTo:base) else{return}
    let panel=NSSavePanel();
    #if ARMOR_REVIEW_UI_TESTS
    panel.directoryURL=proofDirectory
    #else
    panel.directoryURL=FileManager.default.urls(for:.desktopDirectory,in:.userDomainMask).first
    #endif
    panel.title="Save repository security report";panel.allowedContentTypes=[UTType(filenameExtension:"jsonl")!];panel.allowsOtherFileTypes=false
    let safe=title.replacingOccurrences(of:"[^A-Za-z0-9._ -]",with:"-",options:.regularExpression)
    panel.nameFieldStringValue=String(safe.prefix(120))+".jsonl"
    panel.beginSheetModal(for:window){[weak self] response in
      guard let self,response == .OK,let destination=panel.url,destination.pathExtension=="jsonl" else{return}
      var request=URLRequest(url:endpoint,timeoutInterval:60);request.httpMethod="POST";request.setValue(base.absoluteString.trimmingCharacters(in:CharacterSet(charactersIn:"/")),forHTTPHeaderField:"Origin");request.setValue("application/json",forHTTPHeaderField:"Content-Type");request.setValue(self.nativeReviewToken,forHTTPHeaderField:"x-armor-native-review-token");request.httpBody=try? JSONSerialization.data(withJSONObject:["id":id])
      let session=URLSession(configuration:.ephemeral)
      session.downloadTask(with:request){file,response,error in
        defer{session.finishTasksAndInvalidate()}
        var failure=error != nil || (response as? HTTPURLResponse)?.statusCode != 200
        if !failure,let file{do{try FileManager.default.copyItem(at:file,to:destination)}catch{failure=true}}
        DispatchQueue.main.async{let alert=NSAlert();alert.messageText=failure ? "Report was not saved" : "Report saved";alert.informativeText=failure ? "Choose a new filename and try again. Existing files were not overwritten." : "This is a static-analysis snapshot. Findings are potential vectors, not proof of a breach. A running job may still have uninspected files.";alert.beginSheetModal(for:self.window)}
      }.resume()
    }
  }

  private func chooseNativeReviewFile(){
    guard !nativeReviewBusy else{return}
      let panel=NSOpenPanel(); panel.title="Choose one file for native sandbox review"; panel.canChooseFiles=true; panel.canChooseDirectories=false; panel.allowsMultipleSelection=false; panel.resolvesAliases=false
      #if ARMOR_REVIEW_UI_TESTS
      panel.directoryURL=proofDirectory
      #endif
      panel.beginSheetModal(for:window) { [weak self] response in
        guard response == .OK, let file=panel.url else { return }; self?.reviewNativeFile(file)
      }
  }

  // Scan-on-copy (flagship Part 8, step 2): a timer-polled
  // NSPasteboard changeCount watcher. When the clipboard gains a
  // single public HTTPS URL, it runs through the same WebProbe
  // sealed cell as every other web test, and the verdict is shown
  // on the menu-bar status item's menu (the surface this shell
  // already owns). Non-URL clipboard content is ignored and never
  // logged. The watcher starts with the app; stopDashboard()
  // invalidates its timer at termination.
  private func startPasteboardWatch() {
    pasteboardChangeCount = NSPasteboard.general.changeCount
    pasteboardTimer?.invalidate()
    pasteboardTimer = Timer.scheduledTimer(withTimeInterval: 1.0, repeats: true) { [weak self] _ in self?.checkPasteboard() }
  }

  private func checkPasteboard() {
    let pasteboard = NSPasteboard.general
    guard pasteboard.changeCount != pasteboardChangeCount else { return }
    pasteboardChangeCount = pasteboard.changeCount
    guard let raw = pasteboard.string(forType: .string) else { return }
    let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
    guard text.count <= 4096, !text.contains(" "), !text.contains("\n"),
          let url = URL(string: text), url.scheme?.lowercased() == "https", url.host != nil else { return }
    if webProbeBusy || nativeReviewBusy || clipboardBusy {
      showClipboardVerdict("Link scan: a copied link was not scanned - another test is running.")
      return
    }
    runClipboardWebTest(text)
  }

  private func showClipboardVerdict(_ text: String) {
    DispatchQueue.main.async { [weak self] in self?.clipboardVerdictItem?.title = text }
  }

  private func runClipboardWebTest(_ urlString: String) {
    guard let url = URL(string: urlString), url.scheme?.lowercased() == "https",
          let root = window.contentView, let base = dashboardURL else { return }
    // Claim the probe slot through the same path as every other web
    // test. A passive clipboard scan that loses the race is skipped
    // quietly; it must never hold the slot by writing the busy flag
    // directly (that is what silently killed explicit tests).
    guard claimProbe() else { return }
    clipboardBusy = true
    webProbeClipboardOwned = true
    let probe = WebProbe()
    webProbe = probe
    probe.run(url: url, hostView: root) { [weak self] record in
      guard let self else { return }
      // An explicit web test may have preempted this scan; then the
      // slot and the probe handle belong to that test, and this late
      // record must not release its claim or clear its handle.
      guard self.webProbe === probe else { return }
      self.releaseProbe()
      self.webProbe = nil
      self.webProbeClipboardOwned = false
      guard let endpoint = URL(string: "/api/review/native-webtest", relativeTo: base)?.absoluteURL else { self.clipboardBusy = false; return }
      var request = URLRequest(url: endpoint, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData, timeoutInterval: 45)
      request.httpMethod = "POST"
      request.setValue(base.absoluteString.trimmingCharacters(in: CharacterSet(charactersIn: "/")), forHTTPHeaderField: "Origin")
      request.setValue("application/json", forHTTPHeaderField: "Content-Type")
      request.setValue(self.nativeReviewToken, forHTTPHeaderField: "x-armor-native-review-token")
      request.httpBody = try? JSONSerialization.data(withJSONObject: ["url": urlString, "probe": record])
      let session = URLSession(configuration: .ephemeral)
      session.dataTask(with: request) { [weak self] data, _, error in
        session.finishTasksAndInvalidate()
        guard let self else { return }
        self.clipboardBusy = false
        let host = url.host ?? urlString
        guard error == nil, let data, let result = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
              result["ok"] as? Bool == true, let review = result["review"] as? [String: Any] else {
          var reason = "the test did not finish"
          if let data, let obj = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any], let message = obj["error"] as? String { reason = message }
          self.showClipboardVerdict("Link scan: \(host) could not be scanned - \(reason).")
          return
        }
        let level = (review["risk"] as? [String: Any])?["level"] as? String ?? "unknown"
        let findings = (review["webTest"] as? [String: Any])?["findings"] as? [Any] ?? []
        if findings.isEmpty {
          self.showClipboardVerdict("Link scan: \(host) - danger \(level.uppercased()). No issue was seen in this run.")
        } else {
          self.showClipboardVerdict("Link scan: \(host) - danger \(level.uppercased()) - \(findings.count) behavior finding\(findings.count == 1 ? "" : "s") in the watched run. Details are in the app.")
        }
      }.resume()
    }
  }

  private func runWebTest(_ urlString: String, options: [String: Any] = [:]) {
    guard let url = URL(string: urlString), url.scheme?.lowercased() == "https",
          let root = window.contentView else { return }
    if !claimProbe() {
      // The one probe slot is held. A passive clipboard scan never
      // outranks a test the owner explicitly asked for: preempt it
      // (its late completion sees it no longer owns the probe handle
      // and stands down). Any other holder means a test is already
      // running — say so on the page instead of dying silently.
      guard webProbeClipboardOwned else { deliverWebTestBusy(); return }
      webProbe = nil
      webProbeClipboardOwned = false
      clipboardBusy = false
      releaseProbe()
      guard claimProbe() else { deliverWebTestBusy(); return }
    }
    let probe = WebProbe()
    webProbe = probe
    probe.run(url: url, options: options, hostView: root) { [weak self] record in
      guard let self else { return }
      self.releaseProbe()
      self.webProbe = nil
      var body: [String: Any] = ["url": urlString, "probe": record]
      for key in ["headers", "userAgent", "rps", "scope", "maxDepth", "pageBudget"] {
        if let value = options[key] { body[key] = value }
      }
      // Pasteboard scan-on-copy never supplies these fields. Only an
      // explicit manual confirmation may authorize the arsenal pass.
      let arsenalConfirm = options["arsenalConfirm"] as? String
      let humanIntake = options["humanIntake"] as? String
      let intakeSource = options["intakeSource"] as? String
      if arsenalConfirm == "RUN_ARSENAL_PASS", humanIntake == "manual", let intakeSource, intakeSource != "pasteboard", intakeSource != "scan-on-copy", intakeSource != "unconfirmed-bar" {
        body["arsenalConfirm"] = arsenalConfirm
        body["humanIntake"] = humanIntake
        body["intakeSource"] = intakeSource
      }
      self.nativeReviewRequest("/api/review/native-webtest", body: body)
    }
  }

  func userContentController(_ userContentController: WKUserContentController, didReceive message: WKScriptMessage) {
    if message.name == "armorSaveFindingReport" {
      guard localFrame(message.frameInfo),let body=message.body as? [String:String],body.count==2,
        let title=body["title"],title.count<=200,let text=body["text"] else{return}
      if text.utf8.count>524288{let alert=NSAlert();alert.messageText="Report was not saved";alert.informativeText="The report came to \(text.utf8.count) bytes, over the 524,288-byte save limit. Nothing was written.";alert.beginSheetModal(for:self.window);return}
      guard let data=text.data(using:.utf8) else{return}
      let panel=NSSavePanel();panel.title="Save security findings report";panel.allowedContentTypes=[UTType(filenameExtension:"html")!];panel.allowsOtherFileTypes=false
      panel.directoryURL=FileManager.default.urls(for:.desktopDirectory,in:.userDomainMask).first
      panel.nameFieldStringValue=String(title.replacingOccurrences(of:"[^A-Za-z0-9._ -]",with:"-",options:.regularExpression).prefix(120))+".html"
      panel.beginSheetModal(for:window){response in
        guard response == .OK,let destination=panel.url,destination.pathExtension=="html" else{return}
        do{try data.write(to:destination,options:.atomic)}catch{let alert=NSAlert();alert.messageText="Report was not saved";alert.informativeText="Choose another location and try again.";alert.beginSheetModal(for:self.window)}
      };return
    }
    if message.name == "armorSaveReport" {
      guard localFrame(message.frameInfo),let body=message.body as? [String:String],body.count==2,
        let id=body["id"],UUID(uuidString:id) != nil,let title=body["title"],title.count<=160 else{return}
      saveRepositoryReport(id,title:title);return
    }
    if message.name == "armorRetainText" {
      guard localFrame(message.frameInfo),let body=message.body as? [String:String],body.count==1,
        let text=body["text"],!text.isEmpty,text.count<=32768 else{return}
      nativeReviewRequest("/api/review/native-retain",body:["text":text]);return
    }
    if message.name == "armorDeviceReview" {
      guard localFrame(message.frameInfo),let body=message.body as? [String:String],body.count==1,
        let id=body["id"],UUID(uuidString:id) != nil else{return}
      nativeReviewRequest("/api/review/native-finding",body:["id":id]);return
    }
    if message.name == "armorWebTest" {
      guard localFrame(message.frameInfo), let body = message.body as? [String: Any],
        let target = body["url"] as? String, target.count <= 4096 else { return }
      runWebTest(target, options: body); return
    }
    if message.name == "armorBatchIntake" {
      guard localFrame(message.frameInfo), let body = message.body as? [String: String] else { return }
      if nativeReviewBusy {
        deliverBatchJobs(["ok": false, "error": "Another review is running. Please wait."])
        return
      }
      if body.count == 1, let text = body["text"] {
        guard text.utf8.count <= 1_000_000 else {
          deliverBatchJobs(["ok": false, "error": "That is too much text to scan as a batch. Paste fewer links at a time."])
          return
        }
        nativeReviewRequest("/api/review/native-batch", body: ["text": text]); return
      }
      if body.count == 2, let fileText = body["fileText"], let fileName = body["fileName"], fileName.count <= 200 {
        guard fileText.utf8.count <= 1_500_000 else {
          deliverBatchJobs(["ok": false, "error": "That file is too large to scan as a link list. Split it and drop one part at a time."])
          return
        }
        nativeReviewRequest("/api/review/native-batch", body: ["fileText": fileText, "fileName": fileName]); return
      }
      return
    }
    if message.name == "armorUpdateInstall" {
      guard localFrame(message.frameInfo), let body = message.body as? [String: String], body.count == 3,
        let version = body["version"], version.count <= 32,
        let dmgPath = body["path"], dmgPath.hasSuffix(".dmg"), dmgPath.utf8.count <= 1024,
        let sha = body["sha256"], sha.count == 64, sha.allSatisfy({ $0.isHexDigit }) else { return }
      let alert = NSAlert(); alert.alertStyle = .critical
      alert.messageText = "Install Scripture Armor \(version)?"
      alert.informativeText = "The downloaded update was verified against its signed record before it was staged. Scripture Armor will quit, replace itself, and relaunch. If the new build does not start cleanly, the current build is restored automatically. Nothing is installed if you cancel."
      alert.addButton(withTitle: "Cancel"); alert.addButton(withTitle: "Install and Relaunch")
      alert.beginSheetModal(for: window) { [weak self] response in
        guard let self, response == .alertSecondButtonReturn else { return }
        self.beginUpdateSwap(version: version, dmgPath: dmgPath, sha256: sha)
      }
      return
    }
    if message.name == "armorFirewallStatus" {
      guard localFrame(message.frameInfo) else { return }
      if nativeReviewBusy {
        deliverFirewallStatus(["ok": false, "state": "unknown", "error": "Another review is running. Please wait."])
        return
      }
      nativeReviewRequest("/api/review/native-firewall-status", body: [String: String]()); return
    }
    if message.name == "armorFirewallInstall" {
      guard localFrame(message.frameInfo) else { return }
      if nativeReviewBusy {
        deliverFirewallInstall(["ok": false, "error": "Another review is running. Please wait."])
        return
      }
      nativeReviewRequest("/api/review/native-firewall-install", body: [String: String]()); return
    }
    if message.name == "armorPurge" {
      guard localFrame(message.frameInfo), let body = message.body as? [String: Any],
        let id = body["id"] as? String, id.count <= 64,
        let findings = body["findings"] as? [Any], findings.count <= 500,
        (try? JSONSerialization.data(withJSONObject: body)).map({ $0.count <= 512 * 1024 }) == true else {
        deliverPurgeReceipt(["ok": false, "error": "The purge request was not well formed."])
        return
      }
      if nativeReviewBusy {
        deliverPurgeReceipt(["ok": false, "error": "Another review is running. Please wait."])
        return
      }
      nativeReviewRequest("/api/review/native-purge", body: body); return
    }
    if message.name == "armorDropGeometry" {
      guard localFrame(message.frameInfo),let body=message.body as? [String:Double],body.count==4,
        let x=body["x"],let y=body["y"],let w=body["width"],let h=body["height"],
        [x,y,w,h].allSatisfy({$0.isFinite && abs($0)<100000}),w>=0,h>=0 else{return}
      let rect=NSRect(x:x,y:webView.isFlipped ? y : webView.bounds.height-y-h,width:w,height:h).intersection(webView.bounds)
      dropView.isHidden=rect.isEmpty
      if !rect.isEmpty {dropView.frame=webView.convert(rect,to:dropView.superview)}
      #if ARMOR_REVIEW_UI_TESTS
      dropView.dragObserved?("geometry-"+NSStringFromRect(dropView.frame))
      #endif
      return
    }
    guard message.name == "armorFileEjection", localFrame(message.frameInfo), !nativeReviewBusy,
          let body = message.body as? [String:Any], body.count == 1,
          let id = body["id"] as? String, UUID(uuidString:id) != nil,
          let sourcePath = originalReviewReceipts[id] else { return }
    nativeReviewBusy = true; nativeReviewBusySince = Date()
    let alert = NSAlert(); alert.alertStyle = .critical
    alert.messageText = "Permanently remove the flagged original file?"
    alert.informativeText = "File: \(sourcePath)\n\nThis removes only the exact unchanged file tied to this review. It bypasses Trash and cannot guarantee SSD forensic erasure, remove unknown copies, or undo prior activity. Cancel preserves the original. No administrator credentials are requested."
    alert.addButton(withTitle:"Cancel"); alert.addButton(withTitle:"Permanently Remove")
    alert.beginSheetModal(for:window) { [weak self] response in
      self?.releaseNative()
      guard response == .alertSecondButtonReturn else { return }
      self?.nativeReviewRequest("/api/review/eject-original", body:["id":id,"confirm":"PERMANENTLY_REMOVE_REVIEWED_FILE"])
    }
  }

  func webView(_ webView: WKWebView, runJavaScriptAlertPanelWithMessage message: String,
               initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping () -> Void) {
    guard localFrame(frame) else { completionHandler(); return }
    let alert = NSAlert(); alert.messageText = "Scripture Armor"; alert.informativeText = message
    alert.addButton(withTitle: "OK")
    alert.beginSheetModal(for: window) { _ in completionHandler() }
  }

  func webView(_ webView: WKWebView, runJavaScriptConfirmPanelWithMessage message: String,
               initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping (Bool) -> Void) {
    guard localFrame(frame) else { completionHandler(false); return }
    let alert = NSAlert(); alert.messageText = "Confirm Scripture Armor action"; alert.informativeText = message
    alert.addButton(withTitle: "Cancel"); alert.addButton(withTitle: "Continue")
    alert.beginSheetModal(for: window) { response in completionHandler(response == .alertSecondButtonReturn) }
  }

  func webView(_ webView: WKWebView, runOpenPanelWith parameters: WKOpenPanelParameters,
               initiatedByFrame frame: WKFrameInfo, completionHandler: @escaping ([URL]?) -> Void) {
    guard localFrame(frame) else { completionHandler(nil); return }
    let panel = NSOpenPanel()
    panel.title = "Choose one file for isolated review"
    panel.canChooseFiles = true; panel.canChooseDirectories = false
    panel.allowsMultipleSelection = false; panel.resolvesAliases = false
    panel.beginSheetModal(for:window) { response in
      guard response == .OK,let file = panel.url,
            let values = try? file.resourceValues(forKeys:[.isRegularFileKey,.isSymbolicLinkKey,.isAliasFileKey]),
            values.isRegularFile == true,values.isSymbolicLink != true,values.isAliasFile != true else { completionHandler(nil); return }
      let resolved = file.resolvingSymlinksInPath().path
      let home = FileManager.default.homeDirectoryForCurrentUser
      let protected = [".scripture-armor",".scripture-armor.installation",".kingmaker",".ssh",".codex",".aws"].map { home.appendingPathComponent($0).path }
      guard !protected.contains(where:{ resolved == $0 || resolved.hasPrefix($0 + "/") }) else { completionHandler(nil); return }
      completionHandler([file])
    }
  }

  func webView(_ webView: WKWebView, decidePolicyFor navigationAction: WKNavigationAction, decisionHandler: @escaping (WKNavigationActionPolicy) -> Void) {
    guard let url = navigationAction.request.url else { decisionHandler(.cancel); return }
    if url.absoluteString == "about:blank" && dashboardURL == nil { decisionHandler(.allow); return }
    if url.scheme == "scripture-armor" && url.host == "review-file" {
      decisionHandler(.cancel)
      guard navigationAction.navigationType == .linkActivated, localFrame(navigationAction.sourceFrame) else { return }
      chooseNativeReviewFile()
      return
    }
    if url.scheme == "scripture-armor" && (url.host == "choose-file" || url.host == "choose-code-folder") {
      decisionHandler(.cancel)
      guard navigationAction.navigationType == .linkActivated,
            navigationAction.sourceFrame.isMainFrame,
            let dashboardURL, let current = webView.url,
            current.host == dashboardURL.host, current.port == dashboardURL.port,
            current.scheme == "http" else { return }
      let panel = NSOpenPanel()
      let wantsFolder = url.host == "choose-code-folder"
      panel.title = wantsFolder ? "Choose the code folder to read" : "Choose a file for Armor and Ghidra analysis"
      panel.canChooseFiles = !wantsFolder
      panel.canChooseDirectories = wantsFolder
      panel.allowsMultipleSelection = false
      panel.beginSheetModal(for: window) { [weak self] response in
        guard response == .OK, let selected = panel.url,
              let self, let base = self.dashboardURL,
              var components = URLComponents(url: base, resolvingAgainstBaseURL: false) else { return }
        components.queryItems = [URLQueryItem(name: "native", value: "1"), URLQueryItem(name: wantsFolder ? "codeFolder" : "selectedFile", value: selected.path)]
        guard let selectedURL = components.url else { return }
        self.webView.load(URLRequest(url: selectedURL, cachePolicy: .reloadIgnoringLocalAndRemoteCacheData))
      }
      return
    }
    if url.host == "127.0.0.1" && url.scheme == "http" && url.port == dashboardURL?.port { decisionHandler(.allow); return }
    if url.scheme == "https" && url.host == "www.ronininc.org" && url.path == "/armor/checkout" && navigationAction.navigationType == .linkActivated && localFrame(navigationAction.sourceFrame) {
      NSWorkspace.shared.open(url)
    }
    decisionHandler(.cancel)
  }
}

@main
private struct ArmorMain {
  static func main() {
    let app = NSApplication.shared
    let delegate = ArmorApp()
    app.setActivationPolicy(.regular)
    app.delegate = delegate
    withExtendedLifetime(delegate) { app.run() }
  }
}
