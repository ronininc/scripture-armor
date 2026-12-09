import Foundation
import Security

@objc protocol ArmorPolicyControl {
    func replacePolicy(_ envelope: Data, reply: @escaping (Bool, String) -> Void)
}
final class PolicyControlService: NSObject, ArmorPolicyControl {
    let store: PolicyStore
    init(store:PolicyStore) {self.store=store}
    func replacePolicy(_ envelope:Data,reply:@escaping(Bool,String)->Void) {
        guard envelope.count<=1024*1024 else {reply(false,"invalid-policy");return}
        do {_ = try store.replace(envelope,now:Int(Date().timeIntervalSince1970));reply(true,"persisted-not-yet-activated")}
        catch {reply(false,"policy-rejected")}
    }
}
func controllerRequirement(teamID:String,bundleID:String) throws -> String {
    guard teamID.range(of:"^[A-Z0-9]{10}$",options:.regularExpression) != nil,
          bundleID.range(of:"^[A-Za-z0-9.-]{1,200}$",options:.regularExpression) != nil else {throw PolicyError.invalid}
    return "anchor apple generic and identifier \"\(bundleID)\" and certificate leaf[subject.OU] = \"\(teamID)\""
}
// No listener instantiated or activated by importing this file.
final class PolicyControlListener: NSObject, NSXPCListenerDelegate {
    let requirement:String
    let allowedUser:uid_t
    let service:PolicyControlService
    init(teamID:String,bundleID:String,allowedUser:uid_t,store:PolicyStore) throws {
        requirement=try controllerRequirement(teamID:teamID,bundleID:bundleID)
        self.allowedUser=allowedUser;service=PolicyControlService(store:store)
    }
    func listener(_ listener:NSXPCListener,shouldAcceptNewConnection connection:NSXPCConnection)->Bool {
        guard connection.effectiveUserIdentifier==allowedUser else {return false}
        // OS checks each incoming message's code requirement, avoiding PID-reuse checks.
        connection.setCodeSigningRequirement(requirement)
        connection.exportedInterface=NSXPCInterface(with:ArmorPolicyControl.self)
        connection.exportedObject=service
        connection.resume()
        return true
    }
}
// Called only with audit token delivered by OS flow callback, never payload-provided tokens.
func signedFlowIdentity(auditToken:Data)->String? {
    guard auditToken.count==32 else {return nil}
    var code:SecCode?
    let attributes=[kSecGuestAttributeAudit as String:auditToken] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil,attributes,[],&code)==errSecSuccess,let code=code,
          SecCodeCheckValidity(code,[],nil)==errSecSuccess else {return nil}
    var staticCode:SecStaticCode?
    guard SecCodeCopyStaticCode(code,[],&staticCode)==errSecSuccess,let staticCode=staticCode else {return nil}
    var info:CFDictionary?
    guard SecCodeCopySigningInformation(staticCode,SecCSFlags(rawValue:kSecCSSigningInformation),&info)==errSecSuccess,
          let dict=info as? [String:Any],let team=dict[kSecCodeInfoTeamIdentifier as String] as? String,
          let identifier=dict[kSecCodeInfoIdentifier as String] as? String else {return nil}
    return team+":"+identifier
}
