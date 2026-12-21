import Foundation
import CryptoKit

private final class SelectTestContext: KeyAuthenticationContext {
  func available() -> Bool {true}
  func evaluate(reason:String,completion:@escaping (Bool)->Void){
    precondition(reason=="Review this isolated file on this Mac only")
    completion(true)
  }
  func invalidate(){}
}

@main struct BundledNativeLocalDropIntegration {
  static func main() throws {
    precondition(CommandLine.arguments.count==4)
    let runtime=URL(fileURLWithPath:CommandLine.arguments[1],isDirectory:true)
    let directory=URL(fileURLWithPath:CommandLine.arguments[2],isDirectory:true)
    let expectedProfile=try String(contentsOfFile:CommandLine.arguments[3],encoding:.utf8)
    let profile=try BundledLocalDropOfflineRunner.exactProfile(
      node:runtime.appendingPathComponent("node").path,
      worker:runtime.appendingPathComponent("fixed-text-stream-worker.mjs").path)
    let onlyApprovedDeletions=expectedProfile
      .replacingOccurrences(of:"(allow mach-bootstrap) ",with:"")
      .replacingOccurrences(of:"(allow file-read-metadata)\n",with:"")
      .replacingOccurrences(of:"(allow mach-lookup (global-name \"com.apple.system.logger\"))\n",with:"")
    precondition(profile==onlyApprovedDeletions,"unexpected change outside the three tightened profile permissions")
    try profile.write(to:directory.appendingPathComponent("verified-profile.sb"),atomically:true,encoding:.utf8)
    let realRunner=try BundledLocalDropOfflineRunner.fixture(root:runtime)
    let selected=directory.appendingPathComponent("only-native-input.txt")
    let mib=Int(ProcessInfo.processInfo.environment["ARMOR_NATIVE_SYNTHETIC_MIB"] ?? "8") ?? 0
    precondition([8,1024].contains(mib))
    let block=256*1024
    var measure=SHA256()
    let dense=ProcessInfo.processInfo.environment["ARMOR_NATIVE_DENSE_LINES"]=="1"
    let body="normal=enabled; "+String(repeating:"configuration_value ",count:10)
    let record=Data((body.padding(toLength:255,withPad:"x",startingAt:0)+"\n").utf8)
    precondition(record.count==256)
    let filler=dense ? { () -> Data in
      var data=Data(capacity:block)
      for _ in 0..<(block/record.count) { data.append(record) }
      return data
    }() : Data(repeating:65,count:block)
    FileManager.default.createFile(atPath:selected.path,contents:nil,attributes:[.posixPermissions:0o600])
    let fixture=try FileHandle(forWritingTo:selected)
    defer {try? FileManager.default.removeItem(at:selected)}
    for i in 0..<(mib*4) {
      var bytes=filler
      if i==0{bytes.replaceSubrange((block-6)..<block,with:Data("\r\n  de".utf8))}
      if i==1{bytes.replaceSubrange(0..<10,with:Data("bug=true\r\n".utf8))}
      try fixture.write(contentsOf:bytes);measure.update(data:bytes)
    }
    let tail=Data("\nrejectUnauthorized=false\n".utf8)
    try fixture.write(contentsOf:tail);measure.update(data:tail);try fixture.close()
    let hash=measure.finalize().map{String(format:"%02x",$0)}.joined()
    let gate=LocalDropReviewAuthorization(testContext:{SelectTestContext()},clock:{100})
    let controller=LocalFrozenDropReview(runner:realRunner,gate:gate,requestConsent:{$0()})
    let done=DispatchSemaphore(value:0)
    let start=ProcessInfo.processInfo.systemUptime
    var outcome: Result<LocalDropOfflineReceipt,Error>?
    controller.reviewSelected(selected){
      outcome=$0;done.signal()
    }
    precondition(done.wait(timeout:.now()+90) == .success)
    let review=try outcome!.get()
    let elapsed=ProcessInfo.processInfo.systemUptime-start
    precondition(review.observedBytes==UInt64(mib*1024*1024+tail.count) && review.eof)
    precondition(review.observedSHA256==hash && review.findingCount==2 && review.localOnly)
    let throughput=Double(review.observedBytes)/1048576/elapsed
    if mib==1024 {precondition(throughput>16,"1 GiB end-to-end throughput below 16 MiB/s")}
    print("PASS native fake consent, genuine reviewed PR51 Seatbelt worker, same FD/anonymous stdin, exact \(review.observedBytes) bytes to EOF, two boundary/tail advisories, \(elapsed) s excluding fixture generation; \(throughput) MiB/s, denseLines=\(dense)")
  }
}
