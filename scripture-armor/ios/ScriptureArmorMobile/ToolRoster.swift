import Foundation

// The same red-team roster as the desktop build (LB-TOOL-INVENTORY.md). `nativeInApp` = a check this iOS app can run
// itself (HTTP/TLS surface). The rest run on the paired Mac over the local link, or report the platform/entitlement
// wall. Jev subsets INSIDE each tool; no tool is dropped from the roster.
struct ArmorTool: Identifiable { let id = UUID(); let name: String; let web: Bool; let nativeInApp: Bool }

let armorRoster: [ArmorTool] = [
    .init(name:"http-security-headers", web:true, nativeInApp:true),  // this app runs this one on-device
    .init(name:"tls-surface",           web:true, nativeInApp:true),
    .init(name:"whatweb", web:true, nativeInApp:false), .init(name:"httpx", web:true, nativeInApp:false),
    .init(name:"katana", web:true, nativeInApp:false), .init(name:"nuclei", web:true, nativeInApp:false),
    .init(name:"nikto", web:true, nativeInApp:false), .init(name:"wapiti", web:true, nativeInApp:false),
    .init(name:"ffuf", web:true, nativeInApp:false), .init(name:"gobuster", web:true, nativeInApp:false),
    .init(name:"sqlmap", web:true, nativeInApp:false), .init(name:"dalfox", web:true, nativeInApp:false),
    .init(name:"subfinder", web:true, nativeInApp:false), .init(name:"testssl.sh", web:true, nativeInApp:false),
    .init(name:"nmap", web:true, nativeInApp:false), .init(name:"searchsploit", web:true, nativeInApp:false),
    .init(name:"bbot", web:true, nativeInApp:false), .init(name:"ssh-audit", web:false, nativeInApp:false),
    .init(name:"yara", web:false, nativeInApp:false), .init(name:"binwalk", web:false, nativeInApp:false),
    .init(name:"exiftool", web:false, nativeInApp:false), .init(name:"clamav", web:false, nativeInApp:false),
    .init(name:"john", web:false, nativeInApp:false), .init(name:"hashcat", web:false, nativeInApp:false),
    .init(name:"hydra", web:false, nativeInApp:false), .init(name:"netexec", web:false, nativeInApp:false),
    .init(name:"responder", web:false, nativeInApp:false), .init(name:"evil-winrm", web:false, nativeInApp:false),
    .init(name:"metasploit", web:false, nativeInApp:false), .init(name:"burpsuite", web:false, nativeInApp:false),
    .init(name:"setoolkit", web:false, nativeInApp:false), .init(name:"beef-xss", web:false, nativeInApp:false),
]
