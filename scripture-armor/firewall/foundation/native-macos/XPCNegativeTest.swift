// Anonymous, process-local test endpoint only. No Mach service/OS registration.
let delegate=try PolicyControlListener(teamID:"TESTTEAM01",bundleID:"org.ronininc.scripture-armor",allowedUser:getuid(),store:boot)
let listener=NSXPCListener.anonymous();listener.delegate=delegate;listener.resume()
let connection=NSXPCConnection(listenerEndpoint:listener.endpoint)
connection.remoteObjectInterface=NSXPCInterface(with:ArmorPolicyControl.self)
var rejected=false
connection.invalidationHandler={rejected=true}
connection.resume()
let proxy=connection.remoteObjectProxyWithErrorHandler({_ in rejected=true}) as! ArmorPolicyControl
proxy.replacePolicy(try makeEnvelope(2),reply:{_,_ in fatalError("unsigned/unmatched peer was accepted")})
let limit=Date().addingTimeInterval(4)
while !rejected && Date()<limit {_ = RunLoop.current.run(mode:.default,before:Date().addingTimeInterval(0.05))}
connection.invalidate();listener.invalidate()
check(rejected,"real anonymous XPC rejects unmatched signing identity")
check(try boot.load(now:1000).revision==1,"rejected XPC caller changes no policy")
print("2/2 negative XPC checks passed. Positive release-signed peer not tested.")
