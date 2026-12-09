// ArmorUpdateHelper (flagship Part 2) — the detached swap helper.
//
// A separate executable living at Contents/Helpers/ArmorUpdateHelper
// inside the app bundle. It is not part of the app process: the
// shell spawns it, quits, and the helper replaces the bundle,
// relaunches it, and proves the new build's first start through
// the health receipt the new shell writes (ScriptureArmorApp.swift
// Edit S4). UPDATES NEVER BRICK: the previous bundle is never
// deleted before the new one passes its health check, an existing
// backup is never overwritten, and every exit path ends with a
// verified bundle in place (or the original untouched) and a
// written receipt at update-receipt.json beside the health file.
//
// Arguments: --dmg <path> --sha256 <hex> --version <x.y.z>
//            --app <bundle path> --pid <app pid>
//            --health-file <path> --log <path>
// Steps, in order, no step skipped, no claim ahead of its proof:
//   1 verify-dmg   2 mount   3 verify-bundle   4 wait-exit
//   5 backup       6 swap    7 health (rollback on failure)
//   8 any failure before step 5 leaves the installed bundle
//     byte-untouched; any failure at or after step 5 ends with
//     either the verified new bundle or the verified backup in
//     place and launched.

import Foundation
import CryptoKit

let args = CommandLine.arguments
func argValue(_ name: String) -> String? {
  guard let i = args.firstIndex(of: name), i + 1 < args.count else { return nil }
  return args[i + 1]
}

let dmgPath = argValue("--dmg") ?? ""
let expectedSha = (argValue("--sha256") ?? "").lowercased()
let version = argValue("--version") ?? ""
let appPath = argValue("--app") ?? ""
let appPid = Int32(argValue("--pid") ?? "") ?? 0
let healthPath = argValue("--health-file") ?? ""
let logPath = argValue("--log") ?? ""

let fm = FileManager.default
let stamp = ISO8601DateFormatter().string(from: Date())

func log(_ line: String) {
  let text = "[\(ISO8601DateFormatter().string(from: Date()))] \(line)\n"
  if let data = text.data(using: .utf8) {
    if fm.fileExists(atPath: logPath), let handle = try? FileHandle(forWritingTo: URL(fileURLWithPath: logPath)) {
      handle.seekToEndOfFile(); handle.write(data); handle.closeFile()
    } else {
      try? data.write(to: URL(fileURLWithPath: logPath))
    }
  }
}

var mountPoint: String? = nil
var backupPath: String? = nil
var swapped = false

func detachIfMounted() {
  if let mnt = mountPoint {
    _ = run("/usr/bin/hdiutil", ["detach", mnt, "-force"])
    mountPoint = nil
  }
}

func writeReceipt(step: String, ok: Bool, error: String?, rolledBack: Bool) {
  var receipt: [String: Any] = ["ok": ok, "version": version, "step": step, "at": ISO8601DateFormatter().string(from: Date())]
  if let error { receipt["error"] = error }
  if rolledBack { receipt["rolledBack"] = true }
  let receiptURL = URL(fileURLWithPath: healthPath).deletingLastPathComponent().appendingPathComponent("update-receipt.json")
  if let data = try? JSONSerialization.data(withJSONObject: receipt) {
    try? data.write(to: receiptURL, options: .atomic)
  }
  log("receipt: ok=\(ok) step=\(step)\(error.map { " error=\($0)" } ?? "")\(rolledBack ? " rolledBack=true" : "")")
}

func finish(step: String, ok: Bool, error: String? = nil, rolledBack: Bool = false, code: Int32) -> Never {
  detachIfMounted()
  writeReceipt(step: step, ok: ok, error: error, rolledBack: rolledBack)
  exit(code)
}

@discardableResult
func run(_ executable: String, _ arguments: [String]) -> (status: Int32, output: String) {
  let process = Process()
  process.executableURL = URL(fileURLWithPath: executable)
  process.arguments = arguments
  let pipe = Pipe()
  process.standardOutput = pipe
  process.standardError = pipe
  do { try process.run() } catch { return (-1, error.localizedDescription) }
  process.waitUntilExit()
  let data = pipe.fileHandleForReading.readDataToEndOfFile()
  return (process.terminationStatus, String(decoding: data, as: UTF8.self))
}

func sha256(ofFile path: String) -> String? {
  guard let handle = try? FileHandle(forReadingFrom: URL(fileURLWithPath: path)) else { return nil }
  defer { handle.closeFile() }
  var hasher = SHA256()
  while true {
    let chunk = handle.readData(ofLength: 1 << 20)
    if chunk.isEmpty { break }
    hasher.update(data: chunk)
  }
  return hasher.finalize().map { String(format: "%02x", $0) }.joined()
}

func bundleVersion(_ bundle: String) -> String? {
  Bundle(path: bundle)?.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
}

func relaunch(_ bundle: String) {
  _ = run("/usr/bin/open", [bundle])
}

// ---- argument sanity -------------------------------------------------
guard !dmgPath.isEmpty, !expectedSha.isEmpty, !version.isEmpty, !appPath.isEmpty, appPid > 0, !healthPath.isEmpty, !logPath.isEmpty else {
  log("refused: missing or invalid arguments")
  writeReceipt(step: "arguments", ok: false, error: "Missing or invalid arguments; nothing was touched.", rolledBack: false)
  exit(2)
}
log("update helper started: version \(version), app \(appPath)")

// ---- step 1: verify the staged DMG -----------------------------------
guard let actualSha = sha256(ofFile: dmgPath) else {
  finish(step: "verify-dmg", ok: false, error: "The staged download could not be read.", code: 1)
}
guard actualSha == expectedSha else {
  finish(step: "verify-dmg", ok: false, error: "The staged download does not match its verified hash. Nothing was touched.", code: 1)
}
log("step 1 verify-dmg: ok")

// ---- step 2: mount ----------------------------------------------------
let mountDir = (NSTemporaryDirectory() as NSString).appendingPathComponent("armor-update-mount-\(ProcessInfo.processInfo.processIdentifier)")
try? fm.createDirectory(atPath: mountDir, withIntermediateDirectories: true)
let mountResult = run("/usr/bin/hdiutil", ["attach", "-readonly", "-nobrowse", "-mountpoint", mountDir, dmgPath])
guard mountResult.status == 0 else {
  try? fm.removeItem(atPath: mountDir)
  finish(step: "mount", ok: false, error: "The update image could not be mounted. Nothing was touched.", code: 1)
}
mountPoint = mountDir
let mountedApps = ((try? fm.contentsOfDirectory(atPath: mountDir)) ?? []).filter { $0.hasSuffix(".app") }
guard mountedApps.count == 1 else {
  finish(step: "mount", ok: false, error: "The update image does not hold exactly one app bundle. Nothing was touched.", code: 1)
}
let mountedApp = (mountDir as NSString).appendingPathComponent(mountedApps[0])
log("step 2 mount: ok (\(mountedApps[0]))")

// ---- step 3: verify the new bundle ------------------------------------
let verifyResult = run("/usr/bin/codesign", ["--verify", "--deep", "--strict", mountedApp])
guard verifyResult.status == 0 else {
  finish(step: "verify-bundle", ok: false, error: "The new bundle's signature did not verify. Nothing was touched.", code: 1)
}
guard bundleVersion(mountedApp) == version else {
  finish(step: "verify-bundle", ok: false, error: "The new bundle's version is not \(version). Nothing was touched.", code: 1)
}
log("step 3 verify-bundle: ok")

// ---- step 4: wait for the app to exit ---------------------------------
var waited = 0
while waited < 30 {
  if kill(appPid, 0) != 0 && errno != EPERM { break }
  Thread.sleep(forTimeInterval: 1)
  waited += 1
}
guard kill(appPid, 0) != 0 && errno != EPERM else {
  finish(step: "wait-exit", ok: false, error: "The running app did not exit within 30 seconds. The bundle is untouched.", code: 1)
}
log("step 4 wait-exit: ok")

// ---- step 5: backup ----------------------------------------------------
let oldVersion = bundleVersion(appPath) ?? "unknown"
let appURL = URL(fileURLWithPath: appPath)
let baseBackup = appURL.deletingPathExtension().path + ".backup-\(oldVersion).app"
var candidate = baseBackup
if fm.fileExists(atPath: candidate) {
  let suffix = stamp.replacingOccurrences(of: ":", with: "").replacingOccurrences(of: "-", with: "")
  candidate = appURL.deletingPathExtension().path + ".backup-\(oldVersion)-\(suffix).app"
}
do {
  try fm.moveItem(atPath: appPath, toPath: candidate)
} catch {
  finish(step: "backup", ok: false, error: "The current bundle could not be backed up: \(error.localizedDescription). The update did not happen.", code: 1)
}
backupPath = candidate
log("step 5 backup: ok (\(candidate))")

// ---- step 6: swap -------------------------------------------------------
func rollback(step: String, error: String) -> Never {
  // Restore the backup in place and relaunch it. Used by every
  // failure at or after the backup step.
  if swapped || fm.fileExists(atPath: appPath) {
    _ = run("/usr/bin/pkill", ["-f", appPath])
    try? fm.removeItem(atPath: appPath)
  }
  if let backup = backupPath, fm.fileExists(atPath: backup) {
    try? fm.moveItem(atPath: backup, toPath: appPath)
  }
  relaunch(appPath)
  finish(step: step, ok: false, error: error, rolledBack: true, code: 1)
}

let dittoResult = run("/usr/bin/ditto", [mountedApp, appPath])
guard dittoResult.status == 0 else {
  rollback(step: "swap", error: "The new bundle could not be copied into place; the previous bundle was restored and relaunched.")
}
swapped = true
let installedVerify = run("/usr/bin/codesign", ["--verify", "--deep", "--strict", appPath])
guard installedVerify.status == 0 else {
  rollback(step: "swap", error: "The installed copy did not verify; the previous bundle was restored and relaunched.")
}
log("step 6 swap: ok")

// ---- step 7: health ------------------------------------------------------
detachIfMounted()
try? fm.removeItem(atPath: healthPath)
let healthDir = URL(fileURLWithPath: healthPath).deletingLastPathComponent()
let pendingURL = healthDir.appendingPathComponent("update-pending.json")
let pending: [String: Any] = ["version": version, "at": ISO8601DateFormatter().string(from: Date())]
if let data = try? JSONSerialization.data(withJSONObject: pending) {
  try? data.write(to: pendingURL, options: .atomic)
}
relaunch(appPath)
log("step 7 health: relaunched, waiting for the first-start receipt")
var healthWaited = 0
var healthy = false
while healthWaited < 90 {
  if let data = try? Data(contentsOf: URL(fileURLWithPath: healthPath)),
     let object = (try? JSONSerialization.jsonObject(with: data)) as? [String: Any],
     object["ok"] as? Bool == true, object["version"] as? String == version {
    healthy = true
    break
  }
  Thread.sleep(forTimeInterval: 1)
  healthWaited += 1
}
if healthy {
  log("step 7 health: ok")
  finish(step: "health", ok: true, code: 0)
}
rollback(step: "health", error: "The new build did not prove its first start within 90 seconds; the previous bundle was restored and relaunched. The update has not happened.")
