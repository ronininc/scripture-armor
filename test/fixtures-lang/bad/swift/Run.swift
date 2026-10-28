import Foundation
let p = Process()
p.launchPath = "/bin/sh"
p.arguments = ["-c", CommandLine.arguments[1]]
NSAppleScript(source: s)?.executeAndReturnError(nil)
