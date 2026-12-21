import Foundation
import CryptoKit
import Darwin

enum LocalFrozenDropError: Error {
  case runnerUnavailable, busy, invalidFile, alteredFile, cancelled, refused, invalidReceipt
}

// Only simultaneous native selected input supported. This app-process
// selection file is not authority for other paths, executables, or peers.
private final class LocalDropCancellation {
  private let lock = NSLock()
  private var revoked = false
  func cancel() { lock.lock(); revoked = true; lock.unlock() }
  var active: Bool { lock.lock(); defer { lock.unlock() }; return !revoked }
}

private struct SelectedFileIdentity: Equatable {
  let dev: Int32
  let inode: UInt64
  let size: Int64
  let mode: UInt16
  let links: UInt16
  let mtSec: Int
  let mtNsec: Int
  let ctSec: Int
  let ctNsec: Int
  init(_ s: stat) {
    dev=s.st_dev; inode=s.st_ino; size=s.st_size; mode=s.st_mode; links=s.st_nlink
    mtSec=s.st_mtimespec.tv_sec; mtNsec=s.st_mtimespec.tv_nsec
    ctSec=s.st_ctimespec.tv_sec; ctNsec=s.st_ctimespec.tv_nsec
  }
}

struct LocalDropOfflineReceipt: Equatable {
  let scope: LocalDropReviewScope
  let observedBytes: UInt64
  let observedSHA256: String
  let eof: Bool
  let findingCount: Int
  let localOnly: Bool
}

// The sole runner input has no pathname or network capability. It is a
// synchronous, one-shot stream backed by the same held descriptor the app
// measured; each chunk is at most 256 KiB. Never store or log these bytes.
final class LocalFrozenDropInput {
  let scope: LocalDropReviewScope
  private let descriptor: Int32
  private let identity: SelectedFileIdentity
  private let c: LocalDropCancellation
  private var consumed = false
  fileprivate var readToEnd = false

  fileprivate init(scope: LocalDropReviewScope, descriptor: Int32,
                   identity: SelectedFileIdentity, cancellation: LocalDropCancellation) {
    self.scope=scope; self.descriptor=descriptor; self.identity=identity; c=cancellation
  }

  func readOnce(_ feed: (UnsafeRawBufferPointer) throws -> Void) throws {
    guard !consumed else { throw LocalFrozenDropError.invalidReceipt }
    consumed=true
    let observed=try Self.measure(descriptor, identity: identity, c: c, feed: feed)
    guard observed.0==scope.byteLength, observed.1==scope.sha256 else { throw LocalFrozenDropError.alteredFile }
    readToEnd=true
  }

  fileprivate static func current(_ fd: Int32) throws -> SelectedFileIdentity {
    var s=stat()
    guard fstat(fd,&s)==0, (s.st_mode & S_IFMT)==S_IFREG, s.st_size>0 else { throw LocalFrozenDropError.invalidFile }
    return SelectedFileIdentity(s)
  }

  fileprivate static func measure(_ fd: Int32, identity: SelectedFileIdentity, c: LocalDropCancellation,
                                  feed: (UnsafeRawBufferPointer) throws -> Void = {_ in}) throws -> (UInt64,String) {
    guard c.active else { throw LocalFrozenDropError.cancelled }
    guard try current(fd)==identity else { throw LocalFrozenDropError.alteredFile }
    var bytes: Int64=0
    var sha=SHA256()
    var buffer=[UInt8](repeating:0,count:256*1024)
    defer { _ = buffer.withUnsafeMutableBytes { memset_s($0.baseAddress!, $0.count, 0, $0.count) } }
    while true {
      guard c.active else { throw LocalFrozenDropError.cancelled }
      let n=buffer.withUnsafeMutableBytes { Darwin.pread(fd,$0.baseAddress,$0.count,bytes) }
      if n<0 && errno==EINTR {continue}
      guard n>=0 else { throw LocalFrozenDropError.invalidFile }
      if n==0 {break}
      guard Int64(n)<=identity.size-bytes else { throw LocalFrozenDropError.alteredFile }
      bytes+=Int64(n)
      try buffer.withUnsafeBytes { raw in
        let chunk=UnsafeRawBufferPointer(rebasing:raw[..<n])
        sha.update(bufferPointer:chunk)
        try feed(chunk)
      }
    }
    guard c.active else { throw LocalFrozenDropError.cancelled }
    guard bytes==identity.size, try current(fd)==identity else { throw LocalFrozenDropError.alteredFile }
    return (UInt64(bytes),sha.finalize().map{String(format:"%02x",$0)}.joined())
  }
}

protocol LocalDropOfflineRunner {
  // A build-owned sidecar must use only readOnce, verify its independent
  // limited result against scope and be offline/report-only. No OS session,
  // paired-device, account key or signed report-release is passed here.
  func review(_ input: LocalFrozenDropInput) throws -> LocalDropOfflineReceipt
}

final class LocalFrozenDropReview {
  private let queue=DispatchQueue(label:"org.ronininc.scripture-armor.local-drop",qos:.userInitiated)
  private let authorize: LocalDropReviewAuthorization
  private let runner: LocalDropOfflineRunner?
  private let requestConsent: (@escaping () -> Void) -> Void
  private let sessionID=UUID()
  private let lock=NSLock()
  private var active: (token: LocalDropCancellation, completion: (Result<LocalDropOfflineReceipt,Error>) -> Void)?
  private var held: (Int32,SelectedFileIdentity)?

  init(runner: LocalDropOfflineRunner?) {
    self.runner=runner; authorize=LocalDropReviewAuthorization()
    requestConsent={prompt in DispatchQueue.main.async(execute:prompt)}
  }

  #if ARMOR_AUTH_TESTS
  init(runner: LocalDropOfflineRunner?, gate: LocalDropReviewAuthorization,
       requestConsent: @escaping (@escaping () -> Void) -> Void) {
    self.runner=runner; authorize=gate; self.requestConsent=requestConsent
  }
  #endif

  // All descriptor operations are serialized. A late/superseded OS
  // callback cannot close another request's FD or receive another result.
  private func finish(_ cancellation: LocalDropCancellation, _ result: Result<LocalDropOfflineReceipt,Error>) {
    lock.lock()
    guard let current=active, current.token===cancellation else {lock.unlock();return}
    active=nil
    if let file=held { Darwin.close(file.0) }; held=nil
    let safeResult = cancellation.active ? result : .failure(LocalFrozenDropError.cancelled)
    cancellation.cancel()
    lock.unlock()
    current.completion(safeResult)
  }

  func cancel() {
    lock.lock(); let old=active?.token; old?.cancel(); lock.unlock()
    authorize.invalidate()
    if let old {queue.async { [self] in
      finish(old,.failure(LocalFrozenDropError.cancelled))
    }}
  }

  func reviewSelected(_ url: URL, completion: @escaping (Result<LocalDropOfflineReceipt,Error>) -> Void) {
    guard let runner else { completion(.failure(LocalFrozenDropError.runnerUnavailable)); return }
    guard url.isFileURL else {completion(.failure(LocalFrozenDropError.invalidFile));return}
    lock.lock()
    guard active==nil else {lock.unlock();completion(.failure(LocalFrozenDropError.busy));return}
    let c=LocalDropCancellation(); active=(c,completion); lock.unlock()
    queue.async { [self] in
      do {
        guard c.active else {throw LocalFrozenDropError.cancelled}
        let fd=url.withUnsafeFileSystemRepresentation { path in
          guard let path else {return Int32(-1)}
          return Darwin.open(path,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC)
        }
        guard fd>=0 else {throw LocalFrozenDropError.invalidFile}
        let identity: SelectedFileIdentity
        do { identity=try LocalFrozenDropInput.current(fd) }
        catch {Darwin.close(fd);throw error}
        held=(fd,identity)
        let found=try LocalFrozenDropInput.measure(fd,identity:identity,c:c)
        guard let scope=LocalDropReviewScope(sessionID:sessionID,descriptorID:UUID(),sha256:found.1,byteLength:found.0)
        else {throw LocalFrozenDropError.invalidFile}

        // Held descriptor is looked up under one active request; the URL is
        // never used again after open, even if its name now resolves elsewhere.
        requestConsent { [self] in
          guard c.active else {queue.async { [self] in finish(c,.failure(LocalFrozenDropError.cancelled)) };return}
          authorize.authorize(scope) { [self] decision in
            queue.async { [self] in
              do {
                guard c.active, let file=held, file.0==fd, file.1==identity else {throw LocalFrozenDropError.cancelled}
                let grant=try decision.get()
                let checked=try LocalFrozenDropInput.measure(fd,identity:identity,c:c)
                guard checked.0==scope.byteLength,checked.1==scope.sha256,
                    authorize.consumeForIsolatedLocalReview(grant,verifiedSnapshot:scope)
                else {throw LocalFrozenDropError.refused}
                let input=LocalFrozenDropInput(scope:scope,descriptor:fd,identity:identity,cancellation:c)
                let receipt=try runner.review(input)
                guard c.active,input.readToEnd,receipt.scope==scope,receipt.observedBytes==scope.byteLength,
                  receipt.observedSHA256==scope.sha256,receipt.eof,receipt.localOnly,receipt.findingCount>=0
                else {throw LocalFrozenDropError.invalidReceipt}
                finish(c,.success(receipt))
              } catch {
                finish(c,.failure(error))
              }
            }
          }
        }
      } catch {finish(c,.failure(error))}
    }
  }
}
