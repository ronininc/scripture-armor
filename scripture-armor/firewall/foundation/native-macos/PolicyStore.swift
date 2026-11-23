import Foundation
import Darwin

// Root/controller-owned store; operate relative to a pinned no-follow directory FD.
// No directory creation, permissions changes, symlink traversal or OS settings here.
final class PolicyStore {
    private let directory: Int32
    private let owner: uid_t
    private let key: Data
    private let binding: String
    private let lock = NSLock()
    init(path: String, key: Data, binding: String, expectedOwner: uid_t = 0) throws {
        self.owner = expectedOwner; self.key = key; self.binding = binding
        directory = open(path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)
        guard directory >= 0 else { throw PolicyError.invalid }
        var info = stat()
        guard fstat(directory,&info)==0, info.st_uid==owner, (info.st_mode & 0o022)==0 else {
            close(directory); throw PolicyError.unauthorized
        }
    }
    deinit { close(directory) }
    private func read() throws -> Data {
        let fd = openat(directory,"policy.json",O_RDONLY | O_NOFOLLOW | O_CLOEXEC)
        guard fd >= 0 else { throw PolicyError.invalid }
        defer { close(fd) }
        var st=stat()
        guard fstat(fd,&st)==0, (st.st_mode & S_IFMT)==S_IFREG, st.st_uid==owner,
              st.st_nlink==1, (st.st_mode & 0o077)==0, st.st_size>0, st.st_size<=1024*1024 else { throw PolicyError.invalid }
        let count=Int(st.st_size)
        var bytes=[UInt8](repeating:0,count:count), done=0
        while done<bytes.count {
            let n=bytes.withUnsafeMutableBytes { Darwin.read(fd,$0.baseAddress!.advanced(by:done),count-done) }
            guard n>0 else { throw PolicyError.invalid }; done+=n
        }
        return Data(bytes)
    }
    // Installer-only bootstrap; intentionally not exposed on XPC. Existing state is never overwritten.
    func bootstrap(_ bytes:Data, now:Int) throws {
        lock.lock(); defer {lock.unlock()}
        _ = try verifyPolicy(bytes,publicKey:key,deviceBinding:binding,minimumRevision:0,now:now)
        let fd=openat(directory,"policy.json",O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,0o600)
        guard fd>=0 else { throw PolicyError.invalid }
        defer {close(fd)}
        var done=0
        while done<bytes.count {
            let n=bytes.withUnsafeBytes {Darwin.write(fd,$0.baseAddress!.advanced(by:done),bytes.count-done)}
            guard n>0 else {throw PolicyError.invalid};done+=n
        }
        guard fsync(fd)==0,fsync(directory)==0 else {throw PolicyError.invalid}
        // Interrupted bootstrap leaves invalid state which fails closed; repair is installer-only.
    }
    // Existing file is mandatory. Deletion fails closed instead of resetting revision to zero.
    func replace(_ bytes:Data, now:Int) throws -> FirewallPolicy {
        lock.lock(); defer {lock.unlock()}
        guard flock(directory,LOCK_EX)==0 else { throw PolicyError.invalid }
        defer {_ = flock(directory,LOCK_UN)}
        let prior=try read()
        let old=try verifyPolicy(prior,publicKey:key,deviceBinding:binding,minimumRevision:0,now:now,requireCurrentGrant:false)
        let next=try verifyPolicy(bytes,publicKey:key,deviceBinding:binding,minimumRevision:old.revision,now:now)
        let name=".policy-"+UUID().uuidString
        let fd=openat(directory,name,O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,0o600)
        guard fd>=0 else { throw PolicyError.invalid }
        defer {close(fd); _ = unlinkat(directory,name,0)}
        var done=0
        while done<bytes.count {
            let n=bytes.withUnsafeBytes { Darwin.write(fd,$0.baseAddress!.advanced(by:done),bytes.count-done) }
            guard n>0 else { throw PolicyError.invalid }; done+=n
        }
        guard fsync(fd)==0,renameat(directory,name,directory,"policy.json")==0,fsync(directory)==0 else { throw PolicyError.invalid }
        return next
    }
    func load(now:Int) throws -> FirewallPolicy {
        lock.lock(); defer {lock.unlock()}
        return try verifyPolicy(read(),publicKey:key,deviceBinding:binding,minimumRevision:0,now:now,requireCurrentGrant:false)
    }
}
