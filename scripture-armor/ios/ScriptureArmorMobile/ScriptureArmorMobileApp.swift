import SwiftUI

@main
struct ScriptureArmorMobileApp: App {
    @StateObject private var engine = TestEngine()
    @StateObject private var voice = Voice()
    @StateObject private var protection = Protection.shared
    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(engine).environmentObject(voice).environmentObject(protection)
                .preferredColorScheme(.dark)
                .onAppear { protection.activateOnInstall() }   // install is the switch
        }
    }
}
