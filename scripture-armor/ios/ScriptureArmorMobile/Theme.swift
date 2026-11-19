import SwiftUI

// App colours by default (gold + green on near-black); "green-on-black" is a named alternate theme.
enum ArmorTheme: String, CaseIterable { case app, green
    var label: String { self == .app ? "THEME: APP" : "THEME: GREEN" }
}

struct Palette {
    let bg: Color, panel: Color, line: Color, text: Color, muted: Color, gold: Color, green: Color
    static func of(_ t: ArmorTheme) -> Palette {
        switch t {
        case .app:   return Palette(bg: Color(red:0.01,green:0.02,blue:0.015), panel: Color(red:0.02,green:0.04,blue:0.03), line: Color(red:0.09,green:0.19,blue:0.12), text: Color(white:0.92), muted: Color(red:0.42,green:0.54,blue:0.46), gold: Color(red:0.94,green:0.74,blue:0.25), green: Color(red:0.28,green:0.86,blue:0.52))
        case .green: return Palette(bg: .black, panel: Color(red:0.0,green:0.03,blue:0.01), line: Color(red:0.09,green:0.25,blue:0.16), text: Color(red:0.6,green:0.94,blue:0.75), muted: Color(red:0.42,green:0.68,blue:0.52), gold: Color(red:0.28,green:0.86,blue:0.52), green: Color(red:0.42,green:0.94,blue:0.64))
        }
    }
}
