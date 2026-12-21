import Foundation

final class SyntheticDropContext: KeyAuthenticationContext {
  var callback: ((Bool) -> Void)?
  var prompt: String?
  func available() -> Bool { true }
  func evaluate(reason: String, completion: @escaping (Bool) -> Void) {
    prompt = reason
    callback = completion
  }
  func invalidate() {}
}

@main struct NativeLocalDropAuthorizationProof {
  static func main() {
    var time = 100.0
    var contexts: [SyntheticDropContext] = []
    let gate = LocalDropReviewAuthorization(testContext: {
      let c = SyntheticDropContext(); contexts.append(c); return c
    }, clock: { time })
    let session = UUID(), descriptor = UUID(), digest = String(repeating: "a", count: 64)
    let exact = LocalDropReviewScope(sessionID: session, descriptorID: descriptor, sha256: digest, byteLength: 1024)!
    let variants = [
      LocalDropReviewScope(sessionID: UUID(), descriptorID: descriptor, sha256: digest, byteLength: 1024)!,
      LocalDropReviewScope(sessionID: session, descriptorID: UUID(), sha256: digest, byteLength: 1024)!,
      LocalDropReviewScope(sessionID: session, descriptorID: descriptor, sha256: String(repeating: "b", count: 64), byteLength: 1024)!,
      LocalDropReviewScope(sessionID: session, descriptorID: descriptor, sha256: digest, byteLength: 1023)!
    ]
    func authorize(answer: Bool = true) -> AuthorizedLocalDropReview? {
      var ticket: AuthorizedLocalDropReview?
      gate.authorize(exact) { ticket = try? $0.get() }
      precondition(contexts.last?.prompt == "Review this isolated file on this Mac only")
      contexts.last?.callback?(answer)
      return ticket
    }
    precondition(authorize(answer: false) == nil)
    for changed in variants {
      let ticket = authorize()!
      precondition(!gate.consumeForIsolatedLocalReview(ticket, verifiedSnapshot: changed))
      precondition(!gate.consumeForIsolatedLocalReview(ticket, verifiedSnapshot: exact))
    }
    let ticket = authorize()!
    precondition(gate.consumeForIsolatedLocalReview(ticket, verifiedSnapshot: exact))
    precondition(!gate.consumeForIsolatedLocalReview(ticket, verifiedSnapshot: exact))
    let invalidated = authorize()!
    gate.invalidate()
    precondition(!gate.consumeForIsolatedLocalReview(invalidated, verifiedSnapshot: exact))
    let expired = authorize()!
    time = 115
    precondition(!gate.consumeForIsolatedLocalReview(expired, verifiedSnapshot: exact))
    precondition(LocalDropReviewScope(sessionID: session, descriptorID: descriptor, sha256: "BAD", byteLength: 1024) == nil)
    precondition(LocalDropReviewScope(sessionID: session, descriptorID: descriptor, sha256: digest, byteLength: 0) == nil)
    print("PASS local native drop only: dedicated OS prompt, denial, session/descriptor/digest/size binding, one-shot use, expiry, invalidation")
  }
}
