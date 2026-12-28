import SwiftUI
import UniformTypeIdentifiers

@main
struct N2NLanShareApp: App {
    @StateObject private var room = RoomService()
    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(room)
                .preferredColorScheme(.dark)
        }
    }
}

struct ContentView: View {
    @EnvironmentObject private var room: RoomService
    @State private var showPicker = false
    @State private var target: Peer?

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    roomCard
                    deviceSection
                    transferSection
                    receivedSection
                }
                .padding(.horizontal, 16)
                .padding(.vertical, 12)
            }
            .background(Theme.bg.ignoresSafeArea())
            .navigationTitle("n2n LAN 互传")
            .navigationBarTitleDisplayMode(.large)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    NavigationLink {
                        RoomProxyView()
                    } label: {
                        Label("房间代理", systemImage: "network")
                    }
                }
            }
            .alert(item: $room.incoming) { req in
                Alert(
                    title: Text("\(req.from) 想发一个文件"),
                    message: Text("\(req.file.n)\n\(formatSize(req.file.s))"),
                    primaryButton: .default(Text("接收")) { req.accept() },
                    secondaryButton: .cancel(Text("拒绝")) { req.decline() }
                )
            }
            .fileImporter(isPresented: $showPicker,
                          allowedContentTypes: [.item],
                          allowsMultipleSelection: false) { result in
                guard case .success(let urls) = result, let url = urls.first, let peer = target else { return }
                room.send(url: url, to: peer)
                target = nil
            }
        }
        .tint(Theme.accent)
    }

    // MARK: 房间卡片

    private var roomCard: some View {
        VStack(alignment: .leading, spacing: 14) {
            HStack {
                Circle()
                    .fill(room.running ? Theme.green : Theme.muted)
                    .frame(width: 8, height: 8)
                Text(room.running ? "房间已开启" : "房间未开启")
                    .font(.footnote)
                    .foregroundStyle(Theme.sub)
                Spacer()
                Text(RoomCode.fingerprint(room.roomCode))
                    .font(.system(.caption, design: .monospaced))
                    .foregroundStyle(Theme.muted)
            }

            TextField("8 位房间码", text: $room.roomCode)
                .textInputAutocapitalization(.characters)
                .autocorrectionDisabled()
                .font(.system(.title2, design: .monospaced, weight: .semibold))
                .padding(12)
                .background(Theme.field, in: RoundedRectangle(cornerRadius: 12))

            TextField("本机名称（对方看到的）", text: $room.myName)
                .font(.subheadline)
                .padding(12)
                .background(Theme.field, in: RoundedRectangle(cornerRadius: 12))

            HStack(spacing: 10) {
                Button {
                    room.roomCode = RoomCode.random()
                } label: {
                    Label("随机码", systemImage: "dice")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(SoftButton())

                Button {
                    room.running ? room.stop() : room.start()
                } label: {
                    Label(room.running ? "关闭" : "开启", systemImage: room.running ? "stop.fill" : "play.fill")
                        .frame(maxWidth: .infinity)
                }
                .buttonStyle(AccentButton())
            }

            if !room.lastError.isEmpty {
                Text(room.lastError)
                    .font(.caption)
                    .foregroundStyle(Theme.red)
            }

            Text("同一个房间里、同一局域网下的电脑和手机才会互相看见。房间码就是加密口令，别发给外人。")
                .font(.caption2)
                .foregroundStyle(Theme.muted)
        }
        .padding(16)
        .background(Theme.card, in: RoundedRectangle(cornerRadius: 20))
    }

    // MARK: 附近设备

    private var deviceSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle(text: "附近设备", badge: "\(room.peers.count)")
            if room.peers.isEmpty {
                EmptyHint(text: room.running ? "正在搜索同一房间里的设备…" : "先开启房间")
            } else {
                ForEach(room.peers) { peer in
                    HStack(spacing: 12) {
                        Image(systemName: peer.platform == "windows" ? "desktopcomputer" : "iphone")
                            .font(.title3)
                            .foregroundStyle(Theme.accent)
                            .frame(width: 34, height: 34)
                            .background(Theme.field, in: RoundedRectangle(cornerRadius: 10))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(peer.name).font(.subheadline.weight(.semibold))
                            Text("\(peer.displayPlatform) · \(peer.host)")
                                .font(.caption2)
                                .foregroundStyle(Theme.muted)
                        }
                        Spacer()
                        Button("发文件") {
                            target = peer
                            showPicker = true
                        }
                        .buttonStyle(SoftButton())
                    }
                    .padding(12)
                    .background(Theme.card, in: RoundedRectangle(cornerRadius: 16))
                }
            }
        }
    }

    // MARK: 传输

    private var transferSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle(text: "传输记录", badge: "\(room.transfers.count)")
            if room.transfers.isEmpty {
                EmptyHint(text: "还没有传输")
            } else {
                ForEach(room.transfers) { rec in
                    VStack(alignment: .leading, spacing: 6) {
                        HStack {
                            Image(systemName: rec.outgoing ? "arrow.up.circle.fill" : "arrow.down.circle.fill")
                                .foregroundStyle(rec.outgoing ? Theme.accent : Theme.green)
                            Text(rec.name).font(.subheadline).lineLimit(1)
                            Spacer()
                            Text(rec.state).font(.caption2).foregroundStyle(Theme.muted)
                        }
                        ProgressView(value: rec.progress)
                            .tint(rec.state.contains("失败") || rec.state.contains("拒绝") ? Theme.red : Theme.accent)
                        Text("\(formatSize(rec.done)) / \(formatSize(rec.total))")
                            .font(.caption2)
                            .foregroundStyle(Theme.muted)
                    }
                    .padding(12)
                    .background(Theme.card, in: RoundedRectangle(cornerRadius: 16))
                }
            }
        }
    }

    // MARK: 已接收

    private var receivedSection: some View {
        VStack(alignment: .leading, spacing: 10) {
            SectionTitle(text: "已接收", badge: "\(room.receivedFiles.count)")
            if room.receivedFiles.isEmpty {
                EmptyHint(text: "接收到的文件会存到「文件」App 里本应用的文件夹")
            } else {
                ForEach(room.receivedFiles, id: \.self) { url in
                    HStack(spacing: 12) {
                        Image(systemName: "doc.fill").foregroundStyle(Theme.sub)
                        VStack(alignment: .leading, spacing: 2) {
                            Text(url.lastPathComponent).font(.subheadline).lineLimit(1)
                            Text(fileSizeText(url)).font(.caption2).foregroundStyle(Theme.muted)
                        }
                        Spacer()
                        ShareLink(item: url) {
                            Image(systemName: "square.and.arrow.up")
                        }
                    }
                    .padding(12)
                    .background(Theme.card, in: RoundedRectangle(cornerRadius: 16))
                }
            }
        }
    }

    private func fileSizeText(_ url: URL) -> String {
        let size = (try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0
        return formatSize(size)
    }
}

struct SectionTitle: View {
    let text: String
    let badge: String

    var body: some View {
        HStack(spacing: 8) {
            Text(text).font(.headline)
            Text(badge)
                .font(.caption2.weight(.bold))
                .padding(.horizontal, 6)
                .padding(.vertical, 2)
                .background(Theme.field, in: Capsule())
                .foregroundStyle(Theme.sub)
            Spacer()
        }
    }
}

struct EmptyHint: View {
    let text: String
    var body: some View {
        Text(text)
            .font(.caption)
            .foregroundStyle(Theme.muted)
            .frame(maxWidth: .infinity, alignment: .leading)
            .padding(14)
            .background(Theme.card, in: RoundedRectangle(cornerRadius: 16))
    }
}

struct SoftButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(Theme.text)
            .padding(.vertical, 9)
            .padding(.horizontal, 12)
            .background(Theme.field, in: RoundedRectangle(cornerRadius: 12))
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}

struct AccentButton: ButtonStyle {
    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .font(.subheadline.weight(.semibold))
            .foregroundStyle(.black)
            .padding(.vertical, 9)
            .padding(.horizontal, 12)
            .background(Theme.accent, in: RoundedRectangle(cornerRadius: 12))
            .opacity(configuration.isPressed ? 0.7 : 1)
    }
}

enum Theme {
    static let bg = Color(red: 0.055, green: 0.063, blue: 0.086)
    static let card = Color(red: 0.086, green: 0.098, blue: 0.129)
    static let field = Color(red: 0.12, green: 0.137, blue: 0.176)
    static let text = Color(red: 0.93, green: 0.945, blue: 0.97)
    static let sub = Color(red: 0.72, green: 0.75, blue: 0.80)
    static let muted = Color(red: 0.50, green: 0.53, blue: 0.60)
    static let accent = Color(red: 0.35, green: 0.78, blue: 1.0)
    static let green = Color(red: 0.30, green: 0.85, blue: 0.55)
    static let red = Color(red: 1.0, green: 0.42, blue: 0.42)
}

func formatSize(_ bytes: Int) -> String {
    let units = ["B", "KB", "MB", "GB"]
    var value = Double(bytes)
    var index = 0
    while value >= 1024 && index < units.count - 1 {
        value /= 1024
        index += 1
    }
    if index == 0 { return "\(bytes) B" }
    return String(format: "%.1f %@", value, units[index])
}
