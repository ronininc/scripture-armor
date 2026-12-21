import Foundation
import CryptoKit
import Security
import Darwin

enum BundledDropError: Error { case pin, process, oversized, receipt }

final class BundledLocalDropOfflineRunner: LocalDropOfflineRunner {
  // Reviewed PR #51 f69b5f6 (fixed report-only worker), vendor Node 24.22.1 arm64.
  private static let workerSHA="9d0b35d15c15970e588b72133d500467ffe4ff5d11526a187c739dadc72d62bb"
  private static let nodeSHA="6f32069480ec14d52b6d7b1f3c7124cfbbc46203abf5ddf5c65b127435f3f329"
  private static let nodeCodeHash="7175c5b3761a2d5fbc7abac882c05f83c0f03f32"
  private let root: URL

  private init(root: URL) { self.root=root }

  // No path, runtime command, arguments or enable switch is taken from the
  // WebView, drop, environment, or ordinary app configuration.
  static func fromSignedProduct() -> BundledLocalDropOfflineRunner? {
    guard let resources=Bundle.main.resourceURL,
          Self.signer(Bundle.main.bundleURL,"identifier \"org.ronininc.scripture-armor\" and anchor apple generic and certificate leaf[subject.OU] = \"W9DZM3W6QC\""),
          let base=try? canonical(resources.appendingPathComponent("native-fixed-drop",isDirectory:true)),
          FileManager.default.fileExists(atPath:base.path) else {return nil}
    let runner=BundledLocalDropOfflineRunner(root:base)
    return (try? runner.pinnedInputs())==nil ? nil : runner
  }

  #if ARMOR_AUTH_TESTS
  // Only the fixture's app-signature gate is replaceable. The selected
  // fixture lane must still use the actual reviewed worker+vendor Node bytes.
  static func fixture(root: URL) throws -> BundledLocalDropOfflineRunner {
    let result=BundledLocalDropOfflineRunner(root:try canonical(root))
    _ = try result.pinnedInputs()
    return result
  }
  #endif

  private static func canonical(_ url: URL) throws -> URL {
    guard url.isFileURL, let actual=url.withUnsafeFileSystemRepresentation({ path in
      path.flatMap{Darwin.realpath($0,nil)}
    }) else {throw BundledDropError.pin}
    defer {free(actual)}
    guard String(cString:actual)==url.path else {throw BundledDropError.pin}
    return url
  }

  private static func signer(_ url: URL, _ rule: String, expectedCDHash: String?=nil) -> Bool {
    var code: SecStaticCode?, requirement: SecRequirement?
    guard SecStaticCodeCreateWithPath(url as CFURL,SecCSFlags(),&code)==errSecSuccess,
          let code, SecRequirementCreateWithString(rule as CFString,SecCSFlags(),&requirement)==errSecSuccess,
          SecStaticCodeCheckValidity(code,SecCSFlags(rawValue:kSecCSStrictValidate),requirement)==errSecSuccess
    else {return false}
    guard let expectedCDHash else {return true}
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(code,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
          let hash=(info as? [String:Any])?[kSecCodeInfoUnique as String] as? Data
    else {return false}
    return hash.map{String(format:"%02x",$0)}.joined()==expectedCDHash
  }

  private func checked(_ file: URL, expected: String, max: Int, capture: Bool = false) throws -> Data {
    _=try Self.canonical(file)
    let fd=file.withUnsafeFileSystemRepresentation{path in path.map{Darwin.open($0,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC)} ?? -1}
    guard fd>=0 else {throw BundledDropError.pin}
    let handle=FileHandle(fileDescriptor:fd,closeOnDealloc:true)
    defer{try? handle.close()}
    var a=stat(), b=stat()
    guard fstat(fd,&a)==0, a.st_mode&S_IFMT==S_IFREG,a.st_mode&0o022==0,
          a.st_size>0, a.st_size<=max else {throw BundledDropError.pin}
    var sha=SHA256(), bytes=0, content=Data()
    while let chunk=try handle.read(upToCount:256*1024),!chunk.isEmpty {
      bytes+=chunk.count
      guard bytes<=a.st_size,bytes<=max else {throw BundledDropError.pin}
      sha.update(data:chunk)
      if capture {content.append(chunk)}
    }
    guard bytes==a.st_size, fstat(fd,&b)==0, a.st_ino==b.st_ino,a.st_dev==b.st_dev,a.st_size==b.st_size,
          a.st_ctimespec.tv_sec==b.st_ctimespec.tv_sec,a.st_ctimespec.tv_nsec==b.st_ctimespec.tv_nsec,
          sha.finalize().map({String(format:"%02x",$0)}).joined()==expected
    else {throw BundledDropError.pin}
    return content
  }

  private func pinnedInputs() throws -> (node:URL, worker:URL, source:String) {
    _=try Self.canonical(root)
    let node=root.appendingPathComponent("node")
    let worker=root.appendingPathComponent("fixed-text-stream-worker.mjs")
    _=try checked(node,expected:Self.nodeSHA,max:160*1024*1024)
    guard Self.signer(node,"identifier \"node\" and anchor apple generic and certificate leaf[subject.OU] = \"HX7739G8FX\"",
          expectedCDHash:Self.nodeCodeHash),
          let code=String(data:try checked(worker,expected:Self.workerSHA,max:65536,capture:true),encoding:.utf8)
    else {throw BundledDropError.pin}
    return (node,worker,code)
  }

  // Strict subset of #51 for the embedded vendor runtime. Do not grant
  // global file metadata, Mach bootstrap, or the system logger. The
  // acceptance test compares all remaining bytes to the reviewed profile.
  static func exactProfile(node: String, worker: String) throws -> String {
    func literal(_ path: String) throws -> String {
      let raw=try JSONSerialization.data(withJSONObject:path,options:[.fragmentsAllowed,.withoutEscapingSlashes])
      guard let result=String(data:raw,encoding:.utf8) else {throw BundledDropError.pin}
      return result
    }
    let nodePath=try literal(node),workerPath=try literal(worker)
    return """
    (version 1) (deny default)
    (import "dyld-support.sb")
    (allow syscall*) (allow system-fcntl)
    (allow sysctl-read) (allow process-fork) (allow process-info* (target self))
    (allow file-read-data (literal \(nodePath)) (literal \(workerPath))
      (literal "/dev/null") (literal "/dev/random") (literal "/dev/urandom")
      (subpath "/System/Library") (subpath "/usr/lib") (subpath "/private/var/db/dyld") )
    (allow file-map-executable (literal \(nodePath))
      (subpath "/System/Library") (subpath "/usr/lib") (subpath "/private/var/db/dyld") )
    (allow process-exec (literal \(nodePath)))
    (deny network*)
    (deny file-write*)
    """
  }

  func review(_ input: LocalFrozenDropInput) throws -> LocalDropOfflineReceipt {
    let pins=try pinnedInputs()
    let child=Process(), inbound=Pipe(), outbound=Pipe(), buffered=BoundedDropOutput()
    child.executableURL=URL(fileURLWithPath:"/usr/bin/sandbox-exec")
    // The executable script bytes are authenticated then passed directly
    // from memory, so the child never reopens a mutable script pathname.
    // The only file data sent is a separate inherited anonymous stdin.
    child.arguments=["-p",try Self.exactProfile(node:pins.node.path,worker:pins.worker.path),
                     pins.node.path,"--max-old-space-size=64","--input-type=module","-e",pins.source,"fixed-text-stream-worker.mjs"]
    child.currentDirectoryURL=URL(fileURLWithPath:"/",isDirectory:true)
    child.environment=["HOME":"/var/empty","PATH":"/usr/bin:/bin","LANG":"C","OPENSSL_CONF":"/dev/null"]
    child.standardInput=inbound;child.standardOutput=outbound
    child.standardError=FileHandle.nullDevice
    let toChild=inbound.fileHandleForWriting, fromChild=outbound.fileHandleForReading
    guard fcntl(toChild.fileDescriptor,F_SETNOSIGPIPE,1)==0 else {throw BundledDropError.process}
    let readDone=DispatchSemaphore(value:0)
    try child.run()
    DispatchQueue.global(qos:.utility).async {
      defer{readDone.signal()}
      do {
        while let chunk=try fromChild.read(upToCount:1024), !chunk.isEmpty {
          if !buffered.append(chunk){child.terminate();return}
        }
      } catch {buffered.invalidate()}
    }
    let watchdog=DispatchSource.makeTimerSource(queue:DispatchQueue.global(qos:.utility))
    watchdog.schedule(deadline:.now()+5,repeating:5)
    watchdog.setEventHandler{if buffered.stalled()&&child.isRunning{child.terminate()}}
    watchdog.resume()
    defer{watchdog.cancel();try? toChild.close();try? fromChild.close()}
    do {
      try input.readOnce{chunk in
        try toChild.write(contentsOf:Data(chunk))
        buffered.progress()
      }
      try toChild.close()
    } catch {
      try? toChild.close()
      if child.isRunning {child.terminate()}
      child.waitUntilExit()
      _=readDone.wait(timeout:.now()+2)
      throw error
    }
    child.waitUntilExit()
    guard readDone.wait(timeout:.now()+2) == .success,
          child.terminationReason == .exit,child.terminationStatus==0,let raw=buffered.result()
    else {throw BundledDropError.process}

    // Check retained runtime identity again, without retaining or exporting
    // the analyzed bytes. Receipt content never heads back to a service.
    _=try pinnedInputs()
    return try Self.decode(raw,scope:input.scope)
  }

  private static func decode(_ raw: Data, scope: LocalDropReviewScope) throws -> LocalDropOfflineReceipt {
    guard let obj=try JSONSerialization.jsonObject(with:raw) as? [String:Any],
      Set(obj.keys)==Set(["schema","byteLength","contentSha256","eof","reason","lineCount","findings","findingsOmitted"]),
      obj["schema"] as? String=="scripture-armor.fixed-text-eof/1",
      let eof=obj["eof"] as? NSNumber,CFGetTypeID(eof)==CFBooleanGetTypeID(),eof.boolValue,
      let bl=number(obj["byteLength"]), bl==scope.byteLength,
      obj["contentSha256"] as? String==scope.sha256,
      obj["reason"] as? String=="fixed_text_rules_only",let lines=number(obj["lineCount"]),lines>0,
      let findings=obj["findings"] as? [[String:Any]],findings.count<=25,
      let omitted=number(obj["findingsOmitted"]),omitted<=UInt64(Int.max-findings.count)
    else {throw BundledDropError.receipt}
    let allowed=Set(["PRIVATE_KEY_HEADER","TLS_VERIFY_DISABLED","DEBUG_ENABLED"])
    for f in findings {
      guard Set(f.keys)==Set(["rule","line"]),let rule=f["rule"] as? String,allowed.contains(rule),
        let line=number(f["line"]),line>0,line<=lines else {throw BundledDropError.receipt}
    }
    return LocalDropOfflineReceipt(scope:scope,observedBytes:bl,observedSHA256:scope.sha256,
                                   eof:true,findingCount:findings.count+Int(omitted),localOnly:true)
  }

  private static func number(_ raw: Any?) -> UInt64? {
    guard let x=raw as? NSNumber,CFGetTypeID(x) != CFBooleanGetTypeID(),
          let number=UInt64(x.stringValue) else {return nil}
    return number
  }
}

private final class BoundedDropOutput {
  private var data=Data(), valid=true, last=ProcessInfo.processInfo.systemUptime
  private let lock=NSLock()
  func append(_ chunk:Data)->Bool {
    lock.lock(); defer{lock.unlock()}
    guard valid,chunk.count<=8192-data.count else {valid=false;return false}
    data.append(chunk);last=ProcessInfo.processInfo.systemUptime
    return true
  }
  func progress(){lock.lock();last=ProcessInfo.processInfo.systemUptime;lock.unlock()}
  func stalled()->Bool{
    lock.lock();defer{lock.unlock()}
    return ProcessInfo.processInfo.systemUptime-last>10
  }
  func invalidate(){lock.lock();valid=false;lock.unlock()}
  func result()->Data?{lock.lock();defer{lock.unlock()};return valid ? data : nil}
}
