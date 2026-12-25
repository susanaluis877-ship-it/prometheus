import SwiftUI
import UIKit

enum PrometheusTheme {
    // Warm editorial accent matching macOS Prometheus (Claude-inspired terracotta)
    static let accent = Color(red: 0.78, green: 0.40, blue: 0.25)
    static let ok = Color(red: 0.19, green: 0.56, blue: 0.36)
    static let warning = Color(red: 0.71, green: 0.33, blue: 0.04)
    static let danger = Color(red: 0.72, green: 0.23, blue: 0.16)
}

@MainActor
enum PrometheusHaptics {
    static func impact(_ style: UIImpactFeedbackGenerator.FeedbackStyle = .light) {
        let gen = UIImpactFeedbackGenerator(style: style)
        gen.prepare()
        gen.impactOccurred()
    }

    static func selection() {
        let gen = UISelectionFeedbackGenerator()
        gen.prepare()
        gen.selectionChanged()
    }

    static func notify(_ type: UINotificationFeedbackGenerator.FeedbackType) {
        let gen = UINotificationFeedbackGenerator()
        gen.prepare()
        gen.notificationOccurred(type)
    }
}

@main
struct PrometheusApp: App {
    @StateObject private var appState = AppState()
    @Environment(\.scenePhase) private var scenePhase

    var body: some Scene {
        WindowGroup {
            RootTabView()
                .environmentObject(appState)
                .tint(PrometheusTheme.accent)
                .task {
                    await appState.bootstrap()
                }
                .onChange(of: scenePhase) { _, newPhase in
                    appState.handleScenePhaseChange(newPhase)
                }
        }
    }
}
