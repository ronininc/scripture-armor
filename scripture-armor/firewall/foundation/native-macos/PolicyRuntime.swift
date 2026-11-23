import Foundation
// Transactional in-process snapshot. Ack means settings applied for NEW flows only.
// Existing-flow revocation and packet coverage must never be implied by this acknowledgment.
final class PolicyRuntime {
    private let lock=NSLock()
    private var active:FirewallPolicy?
    private var pending=false
    private var generation=0
    func snapshot()->FirewallPolicy? {lock.lock();defer{lock.unlock()};return active}
    func reload(load:()throws->FirewallPolicy,apply:@escaping(@escaping(Error?)->Void)->Void,
                reply:@escaping(Bool,Int?,String)->Void) {
        lock.lock()
        if pending {lock.unlock();reply(false,nil,"reload-busy");return}
        pending=true;generation+=1;let ticket=generation;lock.unlock()
        let candidate:FirewallPolicy
        do {candidate=try load()} catch {lock.lock();pending=false;lock.unlock();reply(false,nil,"load-rejected");return}
        lock.lock()
        if let old=active,candidate.revision<=old.revision {pending=false;lock.unlock();reply(false,old.revision,"stale-revision");return}
        lock.unlock()
        // OS apply callback is trusted; process it at most once even if adapter is defective.
        var completed=false
        apply {error in
            self.lock.lock()
            guard !completed else {self.lock.unlock();return}
            completed=true
            guard ticket==self.generation else {self.lock.unlock();reply(false,nil,"reload-cancelled");return}
            self.pending=false
            if error==nil {self.active=candidate}
            let revision=self.active?.revision
            self.lock.unlock()
            reply(error==nil,revision,error==nil ? "new-flows-applied-existing-flows-unverified" : "apply-failed-kept-prior")
        }
    }
    func stop(){lock.lock();generation+=1;pending=false;active=nil;lock.unlock()}
}
