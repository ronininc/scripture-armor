import SwiftUI

enum MenuItem: String, CaseIterable, Identifiable {
    case dashboard = "Dashboard", securityTest = "Security Test", findings = "Findings"
    case vault = "Vault", reports = "Reports", membership = "Membership"
    var id: String { rawValue }
}

struct ContentView: View {
    @EnvironmentObject var engine: TestEngine
    @EnvironmentObject var voice: Voice
    @EnvironmentObject var protection: Protection
    @State private var selected: MenuItem = .dashboard
    @State private var menuOpen = false
    @State private var theme: ArmorTheme = .app
    @State private var target: String = ""
    @State private var macLink: String = ""

    var pal: Palette { Palette.of(theme) }

    var body: some View {
        ZStack(alignment: .leading) {
            pal.bg.ignoresSafeArea()
            VStack(spacing: 0) {
                topBar
                page
            }
            if menuOpen { menuOverlay }
        }
        .foregroundStyle(pal.text)
    }

    // The small-screen shell: the menu collapses — tap to open.
    private var topBar: some View {
        HStack(spacing: 12) {
            Button { withAnimation { menuOpen.toggle() } } label: {
                Image(systemName: "line.3.horizontal").font(.title3)
            }
            Text("SCRIPTURE ARMOR").font(.system(size: 13, weight: .heavy, design: .monospaced)).tracking(2)
            Spacer()
            Text(selected.rawValue).font(.system(size: 12, design: .monospaced)).foregroundStyle(pal.green)
        }
        .padding(.horizontal, 14).padding(.vertical, 10)
        .background(pal.panel)
        .foregroundStyle(pal.gold)
    }

    @ViewBuilder private var page: some View {
        switch selected {
        case .dashboard: DashboardView(pal: pal)
        case .securityTest: SetupView(pal: pal, target: $target, macLink: $macLink) { tgt in engine.run(target: tgt, macLink: macLink); selected = .dashboard }
        case .findings: FindingsView(pal: pal)
        case .vault: VaultView(pal: pal)
        case .reports: ReportsView(pal: pal)
        case .membership: InfoPage(pal: pal, title: "Membership", body: "Your plan and status. Managed with your Scripture Armor account.")
        }
    }

    private var menuOverlay: some View {
        ZStack(alignment: .leading) {
            Color.black.opacity(0.5).ignoresSafeArea().onTapGesture { withAnimation { menuOpen = false } }
            VStack(alignment: .leading, spacing: 4) {
                VStack(alignment: .center, spacing: 2) {
                    Image(systemName: "shield.lefthalf.filled").font(.largeTitle).foregroundStyle(pal.text)
                    Text("SCRIPTURE ARMOR").font(.system(size: 12, weight: .heavy, design: .serif)).tracking(2)
                    Text("by Ronin Inc").font(.system(size: 9, design: .monospaced)).foregroundStyle(pal.muted)
                }.frame(maxWidth: .infinity).padding(.vertical, 14)
                Button { selected = .securityTest; withAnimation { menuOpen = false } } label: {
                    Text("RUN A SECURITY TEST").font(.system(size: 12, weight: .bold, design: .monospaced))
                        .frame(maxWidth: .infinity).padding(12)
                        .background(pal.panel).overlay(RoundedRectangle(cornerRadius: 8).stroke(pal.green)).foregroundStyle(pal.green)
                }.padding(.bottom, 8)
                ForEach(MenuItem.allCases) { item in
                    Button { selected = item; withAnimation { menuOpen = false } } label: {
                        Text(item.rawValue).font(.system(size: 15, weight: .semibold))
                            .frame(maxWidth: .infinity, alignment: .leading).padding(.vertical, 10).padding(.horizontal, 10)
                            .background(selected == item ? pal.panel : Color.clear)
                            .foregroundStyle(selected == item ? pal.green : pal.muted)
                    }
                }
                Spacer()
                Button { theme = (theme == .app ? .green : .app) } label: {
                    Text(theme.label).font(.system(size: 11, weight: .semibold, design: .monospaced))
                        .frame(maxWidth: .infinity).padding(9).overlay(RoundedRectangle(cornerRadius: 7).stroke(pal.line)).foregroundStyle(pal.text)
                }
            }
            .padding(14).frame(width: 240).frame(maxHeight: .infinity).background(pal.panel).ignoresSafeArea()
        }
        .transition(.move(edge: .leading))
    }

    // ---- sections / pages ----
    func box<Content: View>(_ title: String, _ sub: String = "", @ViewBuilder _ content: () -> Content) -> some View {
        VStack(alignment: .leading, spacing: 0) {
            HStack { Text(title).font(.system(size: 12, weight: .bold, design: .monospaced)).tracking(1)
                Spacer(); if !sub.isEmpty { Text(sub).font(.system(size: 10, design: .monospaced)).foregroundStyle(pal.muted) } }
                .padding(.horizontal, 13).padding(.vertical, 10)
                .overlay(Rectangle().frame(height: 1).foregroundStyle(pal.line), alignment: .bottom)
            content()
        }
        .background(pal.panel).overlay(RoundedRectangle(cornerRadius: 10).stroke(pal.line)).clipShape(RoundedRectangle(cornerRadius: 10))
    }

    @ViewBuilder func DashboardView(pal: Palette) -> some View {
        ScrollView {
            VStack(spacing: 12) {
                box("THREAT-SURFACE MAP", "findings by class") {
                    VStack(spacing: 8) {
                        let total = max(1, engine.classes.reduce(0) { $0 + (engine.counts[$1] ?? 0) })
                        ForEach(engine.classes, id: \.self) { c in
                            let n = engine.counts[c] ?? 0
                            HStack(spacing: 8) {
                                Text(c).font(.system(size: 11, design: .monospaced)).foregroundStyle(pal.muted).frame(width: 96, alignment: .leading)
                                GeometryReader { g in
                                    ZStack(alignment: .leading) {
                                        RoundedRectangle(cornerRadius: 6).fill(pal.bg)
                                        RoundedRectangle(cornerRadius: 6).fill(pal.green).frame(width: n == 0 ? 0 : max(6, g.size.width * CGFloat(n) / CGFloat(max(1, engine.counts.values.max() ?? 1))))
                                    }
                                }.frame(height: 12)
                                Text("\(n) / \(Int(Double(n)/Double(total)*100))%").font(.system(size: 10, design: .monospaced)).foregroundStyle(pal.green).frame(width: 58, alignment: .trailing)
                            }
                        }
                    }.padding(12)
                }
                box("LIVE PROGRESS", "\(engine.order.filter { engine.tools[$0]?.done == true }.count) / \(armorRoster.count) tools") {
                    VStack(spacing: 6) {
                        ForEach(engine.order, id: \.self) { name in
                            let st = engine.tools[name] ?? (0, false)
                            HStack(spacing: 8) {
                                Text(name).font(.system(size: 10, design: .monospaced)).foregroundStyle(st.done ? pal.muted : pal.green).frame(width: 110, alignment: .leading).lineLimit(1)
                                GeometryReader { g in ZStack(alignment: .leading) { RoundedRectangle(cornerRadius: 5).fill(pal.bg); RoundedRectangle(cornerRadius: 5).fill(pal.green).frame(width: g.size.width * CGFloat(st.pct)/100) } }.frame(height: 10)
                                Text(st.done ? "done" : "\(st.pct)%").font(.system(size: 9, design: .monospaced)).foregroundStyle(pal.green).frame(width: 40, alignment: .trailing)
                            }
                        }
                        if engine.order.isEmpty { Text("No job running.").font(.system(size: 11, design: .monospaced)).foregroundStyle(pal.muted).frame(maxWidth: .infinity, alignment: .leading) }
                    }.padding(12)
                }
                box("COMPLETED TESTS", "tap an item") {
                    VStack(spacing: 8) {
                        if engine.completed.isEmpty { Text("No completed tests yet.").font(.system(size: 11, design: .monospaced)).foregroundStyle(pal.muted).frame(maxWidth: .infinity, alignment: .leading) }
                        ForEach(engine.completed) { c in
                            HStack { Text("\(c.findings) findings").font(.system(size: 12, design: .monospaced)).foregroundStyle(pal.text); Spacer(); Text(c.target).font(.system(size: 10, design: .monospaced)).foregroundStyle(pal.muted).lineLimit(1) }
                                .padding(10).background(pal.bg).clipShape(RoundedRectangle(cornerRadius: 8))
                        }
                    }.padding(12)
                }
                box("LIVE TERMINAL", engine.status) {
                    ScrollViewReader { proxy in
                        ScrollView {
                            VStack(alignment: .leading, spacing: 1) {
                                ForEach(Array(engine.terminal.enumerated()), id: \.offset) { i, l in
                                    Text(l).font(.system(size: 10, design: .monospaced)).foregroundStyle(pal.green).frame(maxWidth: .infinity, alignment: .leading).id(i)
                                }
                            }.padding(10)
                        }.frame(height: 260).background(Color.black)
                        .onChange(of: engine.terminal.count) { _, c in withAnimation { proxy.scrollTo(c - 1, anchor: .bottom) } }
                    }
                }
            }.padding(12)
        }
    }

    @ViewBuilder func FindingsView(pal: Palette) -> some View {
        ScrollView { VStack(alignment: .leading, spacing: 6) {
            if engine.counts.isEmpty { Text("No findings yet. Run a security test.").foregroundStyle(pal.muted) }
            ForEach(engine.classes, id: \.self) { c in if let n = engine.counts[c], n > 0 { Text("\(c): \(n)").font(.system(size: 13, design: .monospaced)) } }
        }.padding(16).frame(maxWidth: .infinity, alignment: .leading) }
    }
    @ViewBuilder func VaultView(pal: Palette) -> some View {
        ScrollView { VStack(alignment: .leading, spacing: 8) {
            Text("VAULT · POST-QUANTUM").font(.system(size: 13, weight: .bold, design: .monospaced))
            Text(protection.active ? "Protection is LIVE — automatic on install." : "Initializing...").foregroundStyle(pal.green)
            ForEach(Array(protection.lines.enumerated()), id: \.offset) { _, l in Text("• " + l).font(.system(size: 12, design: .monospaced)).foregroundStyle(pal.muted) }
        }.padding(16).frame(maxWidth: .infinity, alignment: .leading) }
    }
    @ViewBuilder func ReportsView(pal: Palette) -> some View {
        ScrollView { VStack(alignment: .leading, spacing: 6) {
            Text("REPORTS").font(.system(size: 13, weight: .bold, design: .monospaced))
            Text("Completed tests this session: \(engine.completed.count)").font(.system(size: 13, design: .monospaced))
            Text("Every report is generated from a real run against an authorized target.").font(.system(size: 12, design: .monospaced)).foregroundStyle(pal.muted)
        }.padding(16).frame(maxWidth: .infinity, alignment: .leading) }
    }
    @ViewBuilder func InfoPage(pal: Palette, title: String, body: String) -> some View {
        ScrollView { VStack(alignment: .leading, spacing: 8) { Text(title).font(.system(size: 13, weight: .bold, design: .monospaced)); Text(body).foregroundStyle(pal.muted) }.padding(16).frame(maxWidth: .infinity, alignment: .leading) }
    }
}

struct SetupView: View {
    let pal: Palette
    @Binding var target: String
    @Binding var macLink: String
    var onStart: (String) -> Void
    var body: some View {
        ScrollView { VStack(alignment: .leading, spacing: 14) {
            Text("RUN A SECURITY TEST").font(.system(size: 14, weight: .bold, design: .monospaced))
            Text("Choose what to test. Nothing starts until you press Start.").font(.system(size: 12, design: .monospaced)).foregroundStyle(pal.muted)
            Text("1 · Paste a link (the link is the scope)").font(.system(size: 12, weight: .semibold, design: .monospaced))
            TextField("https://… (authorized target)", text: $target).textInputAutocapitalization(.never).autocorrectionDisabled().padding(10).background(pal.panel).clipShape(RoundedRectangle(cornerRadius: 7)).font(.system(size: 13, design: .monospaced))
            Text("2 · Paired Mac link (drives the full Linux toolkit; optional)").font(.system(size: 12, weight: .semibold, design: .monospaced))
            TextField("http://<mac-local-ip>:<port>/", text: $macLink).textInputAutocapitalization(.never).autocorrectionDisabled().padding(10).background(pal.panel).clipShape(RoundedRectangle(cornerRadius: 7)).font(.system(size: 13, design: .monospaced))
            Text("3 · Test this device: enter this phone's own surface as the target.").font(.system(size: 12, design: .monospaced)).foregroundStyle(pal.muted)
            Button { onStart(target.isEmpty ? "http://127.0.0.1/" : target) } label: {
                Text("START TEST").font(.system(size: 13, weight: .bold, design: .monospaced)).frame(maxWidth: .infinity).padding(14).background(pal.panel).overlay(RoundedRectangle(cornerRadius: 8).stroke(pal.green)).foregroundStyle(pal.green)
            }
        }.padding(16) }
    }
}
