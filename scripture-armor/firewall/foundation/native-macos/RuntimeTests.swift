let runtime=PolicyRuntime()
func policyAt(_ n:Int)->FirewallPolicy {FirewallPolicy(version:1,revision:n,defaultAction:"block",rules:[])}
var callbacks=0
runtime.reload(load:{policyAt(1)},apply:{$0(nil)},reply:{ok,revision,msg in check(ok && revision==1,"reload acknowledges installed snapshot");callbacks+=1})
runtime.reload(load:{policyAt(2)},apply:{$0(PolicyError.invalid)},reply:{ok,revision,msg in check(!ok && revision==1,"apply failure retains prior snapshot")})
runtime.reload(load:{policyAt(1)},apply:{$0(nil)},reply:{ok,revision,msg in check(!ok && msg=="stale-revision","replayed reload refused")})
var delayed:((Error?)->Void)?
runtime.reload(load:{policyAt(2)},apply:{delayed=$0},reply:{ok,revision,msg in check(!ok && msg=="reload-cancelled","stop prevents pending snapshot resurrection")})
runtime.reload(load:{policyAt(3)},apply:{$0(nil)},reply:{ok,revision,msg in check(!ok && msg=="reload-busy","concurrent reload rejected")})
runtime.stop();delayed?(nil)
check(runtime.snapshot()==nil,"stopped provider has no snapshot")
let bootDir=dir.appendingPathComponent("bootstrap")
try FileManager.default.createDirectory(at:bootDir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
let boot=try PolicyStore(path:bootDir.path,key:publicKey,binding:"test-device",expectedOwner:getuid())
try boot.bootstrap(makeEnvelope(1),now:1000)
check(try boot.load(now:1000).revision==1,"exclusive initial bootstrap")
rejects("bootstrap cannot overwrite") {try boot.bootstrap(makeEnvelope(2),now:1000)}
print("8/8 bootstrap/reload checks passed")
