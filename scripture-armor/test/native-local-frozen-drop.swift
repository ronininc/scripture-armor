import Foundation
import CryptoKit

private final class Context: KeyAuthenticationContext {
  let prompted = DispatchSemaphore(value:0)
  private var callback: ((Bool) -> Void)?
  func available() -> Bool { true }
  func evaluate(reason: String, completion: @escaping (Bool) -> Void) {
    precondition(reason=="Review this isolated file on this Mac only")
    callback=completion
    prompted.signal()
  }
  func invalidate() {}
  func reply(_ accepted: Bool) {callback?(accepted)}
}
private final class TestRunner: LocalDropOfflineRunner {
  var calls=0
  var reportIsLocal=true
  var attemptReplay=false
  func review(_ input: LocalFrozenDropInput) throws -> LocalDropOfflineReceipt {
    calls+=1
    var sha=SHA256(), length: UInt64=0
    try input.readOnce { chunk in
      precondition(chunk.count<=256*1024)
      sha.update(bufferPointer:chunk); length+=UInt64(chunk.count)
    }
    do {try input.readOnce{_ in preconditionFailure("second feed")};attemptReplay=true}
    catch {}
    return LocalDropOfflineReceipt(scope:input.scope,observedBytes:length,
      observedSHA256:sha.finalize().map{String(format:"%02x",$0)}.joined(),eof:true,
      findingCount:1,localOnly:reportIsLocal)
  }
}
private final class Outcome {
  let done=DispatchSemaphore(value:0)
  var result: Result<LocalDropOfflineReceipt,Error>?
  func complete(_ value: Result<LocalDropOfflineReceipt,Error>) {precondition(result==nil);result=value;done.signal()}
  func get() -> Result<LocalDropOfflineReceipt,Error> {
    precondition(done.wait(timeout:.now()+5) == .success)
    return result!
  }
}

@main struct NativeFrozenDropControllerProof {
  static func main() throws {
    let folder=FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString,isDirectory:true)
    try FileManager.default.createDirectory(at:folder,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
    defer {try? FileManager.default.removeItem(at:folder)}
    let selected=folder.appendingPathComponent("synthetic.txt")
    var bytes=Data(repeating:65,count:270_000); bytes.append(Data("\nDEBUG=true\n".utf8))
    try bytes.write(to:selected)
    let expected=SHA256.hash(data:bytes).map{String(format:"%02x",$0)}.joined()
    let plainMissing=LocalFrozenDropReview(runner:nil), notEnabled=Outcome()
    plainMissing.reviewSelected(selected,completion:notEnabled.complete)
    guard case .failure(LocalFrozenDropError.runnerUnavailable)=notEnabled.get() else {preconditionFailure("absent runner must hold")}
    let runner=TestRunner()
    var context=Context()
    let gate=LocalDropReviewAuthorization(testContext:{context},clock:{100})
    let controller=LocalFrozenDropReview(runner:runner,gate:gate,requestConsent:{$0()})
    func approve(_ url: URL, answer: Bool=true) -> Outcome {
      let outcome=Outcome()
      controller.reviewSelected(url,completion:outcome.complete)
      precondition(context.prompted.wait(timeout:.now()+5) == .success)
      context.reply(answer)
      return outcome
    }
    let expectedReceipt=try approve(selected).get().get()
    precondition(expectedReceipt.eof && expectedReceipt.localOnly && expectedReceipt.observedBytes==UInt64(bytes.count))
    precondition(expectedReceipt.observedSHA256==expected && !runner.attemptReplay && runner.calls==1)
    context=Context()
    guard case .failure=approve(selected,answer:false).get() else {preconditionFailure("denied owner input passed")}
    precondition(runner.calls==1)
    let symlink=folder.appendingPathComponent("link.txt")
    try FileManager.default.createSymbolicLink(at:symlink,withDestinationURL:selected)
    let refusedLink=Outcome();controller.reviewSelected(symlink,completion:refusedLink.complete)
    guard case .failure(LocalFrozenDropError.invalidFile)=refusedLink.get() else {preconditionFailure("symlink passed")}
    context=Context()
    let waiting=Outcome();controller.reviewSelected(selected,completion:waiting.complete)
    precondition(context.prompted.wait(timeout:.now()+5) == .success)
    let overlap=Outcome();controller.reviewSelected(selected,completion:overlap.complete)
    guard case .failure(LocalFrozenDropError.busy)=overlap.get() else {preconditionFailure("second descriptor admitted")}
    try Data("changed after confirmation panel".utf8).write(to:selected)
    context.reply(true)
    guard case .failure(LocalFrozenDropError.alteredFile)=waiting.get() else {preconditionFailure("mutation passed")}
    precondition(runner.calls==1)
    context=Context()
    let finished=Outcome();controller.reviewSelected(selected,completion:finished.complete)
    precondition(context.prompted.wait(timeout:.now()+5) == .success)
    controller.cancel()
    guard case .failure(LocalFrozenDropError.cancelled)=finished.get() else {preconditionFailure("cancel failed")}
    context.reply(true) // stale callback must not consume, emit, or reopen anything
    context=Context();runner.reportIsLocal=false
    guard case .failure(LocalFrozenDropError.invalidReceipt)=approve(selected).get() else {preconditionFailure("nonlocal receipt passed")}
    precondition(runner.calls==2)
    print("PASS isolated native file controller: owned 270 KiB synthetic input through same descriptor EOF, exact scope/SHA, denial and cancellation, no fallback, mutation and symlink refused, one active descriptor, local-only report")
  }
}
