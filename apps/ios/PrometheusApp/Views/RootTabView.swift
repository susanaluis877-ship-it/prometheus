import SwiftUI

struct RootTabView: View {
    @EnvironmentObject private var appState: AppState

    var body: some View {
        ZStack(alignment: .bottom) {
            TabView(selection: $appState.selectedTab) {
                OverviewView()
                    .tabItem {
                        Label("概览", systemImage: "flame.fill")
                    }
                    .tag(0)

                OutboundsView()
                    .tabItem {
                        Label("节点与订阅", systemImage: "server.rack")
                    }
                    .tag(1)

                RulesView()
                    .tabItem {
                        Label("分流规则", systemImage: "point.3.connected.trianglepath.dotted")
                    }
                    .tag(2)

                ActivityView()
                    .tabItem {
                        Label("连接动态", systemImage: "waveform.path.ecg")
                    }
                    .tag(3)
            }

            // Place Toast cleanly above the bottom TabBar so it never covers navigation titles,
            // back buttons, or the Dynamic Island on modern iPhones.
            if let banner = appState.bannerMessage {
                HStack(spacing: 8) {
                    Circle()
                        .fill(banner.isError ? PrometheusTheme.danger : PrometheusTheme.ok)
                        .frame(width: 8, height: 8)
                    Text(banner.text)
                        .font(.footnote.weight(.medium))
                        .lineLimit(2)
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 10)
                .background(.ultraThinMaterial, in: Capsule())
                .overlay(
                    Capsule()
                        .strokeBorder(Color.primary.opacity(0.08), lineWidth: 0.5)
                )
                .shadow(color: .black.opacity(0.14), radius: 12, y: 4)
                .padding(.horizontal, 20)
                .padding(.bottom, 76)
                .onTapGesture {
                    withAnimation { appState.bannerMessage = nil }
                }
                .transition(.move(edge: .bottom).combined(with: .opacity))
            }
        }
        .animation(.spring(response: 0.3, dampingFraction: 0.84), value: appState.bannerMessage?.text)
    }
}
