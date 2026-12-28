import SwiftUI
import CryptoKit

// MARK: - 房间码派生（与电脑端 / 安卓端完全一致）

enum RoomCodeDerivation {
    /// 允许字符与电脑端 clean_code 对齐：字母数字，去分隔符并转大写
    static func clean(_ raw: String) -> String {
        let allowed = Set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789")
        return String(raw.uppercased().filter { allowed.contains($0) })
    }

    static func sha256Hex(_ text: String) -> String {
        SHA256.hash(data: Data(text.utf8)).map { String(format: "%02x", $0) }.joined()
    }

    struct Params {
        let code: String
        let community: String
        let subnet: String
        let key: String
        let hostIP: String
    }

    /// 8 位房间码 → community / 网段 / 密钥，规则见电脑端 code_to_params()
    static func params(_ raw: String) -> Params? {
        let code = clean(raw)
        guard code.count == 8 else { return nil }
        let h = sha256Hex("n2n-lan|" + code)
        let arr = Array(h)
        let head = code.prefix(4).lowercased()
        let tail = code.suffix(4).lowercased()
        let bucket = 2 + (Int(String(arr[2...3]), radix: 16) ?? 0) % 250
        return Params(
            code: code,
            community: "room-\(head)-\(tail)",
            subnet: "10.\(bucket).0",
            key: String(h.prefix(16)),
            hostIP: "10.\(bucket).0.1"
        )
    }

    /// 本机稳定标识（存 UserDefaults，只影响虚拟 IP 尾号）
    static func machineID() -> String {
        let key = "n2nlan.machine_id"
        if let v = UserDefaults.standard.string(forKey: key), v.count >= 8 {
            return v
        }
        var bytes = [UInt8](repeating: 0, count: 8)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        let v = bytes.map { String(format: "%02x", $0) }.joined()
        UserDefaults.standard.set(v, forKey: key)
        return v
    }

    /// 由房间网段 + 机器标识散列到 .2 ~ .253，和电脑端 pick_candidate_ip() 同算法
    static func pickIP(subnet: String) -> String {
        let h = sha256Hex("\(subnet)|\(machineID())")
        let arr = Array(h)
        let n = (Int(String(arr[6...9]), radix: 16) ?? 0) % 252 + 2
        return "\(subnet).\(n)"
    }

    static func randomCode() -> String {
        let alphabet = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")
        var out = ""
        for _ in 0..<8 {
            var b: UInt32 = 0
            _ = SecRandomCopyBytes(kSecRandomDefault, 4, &b)
            out.append(alphabet[Int(b % UInt32(alphabet.count))])
        }
        return out
    }
}

// MARK: - 引擎桥

private let cLogTrampoline: @convention(c) (UnsafePointer<CChar>?) -> Void = { cstr in
    guard let cstr else { return }
    let line = String(cString: cstr)
    DispatchQueue.main.async {
        RoomProxyEngine.shared?.appendEngineLog(line)
    }
}

@MainActor
final class RoomProxyEngine: ObservableObject {
    static weak var shared: RoomProxyEngine?

    @Published var running = false
    @Published var localIP = ""
    @Published var subnet = ""
    @Published var proxyPort = 0
    @Published var logs: [String] = []
    @Published var lastError: String?

    init() {
        Self.shared = self
        n2nlan_set_log_cb(cLogTrampoline)
    }

    func appendEngineLog(_ line: String) {
        logs.append(line)
        if logs.count > 300 {
            logs.removeFirst(logs.count - 300)
        }
    }

    func start(code: String,
               supernodes: String,
               port: Int,
               mtu: Int) {
        lastError = nil
        guard let p = RoomCodeDerivation.params(code) else {
            lastError = "房间码需要 8 位（字母数字），例如 5XE4P4N6"
            return
        }
        let ip = RoomCodeDerivation.pickIP(subnet: p.subnet)
        let mask = "255.255.255.0"

        var err = [CChar](repeating: 0, count: 256)
        let rc = p.community.withCString { cCommunity in
            p.key.withCString { cKey in
                ip.withCString { cIP in
                    mask.withCString { cMask in
                        supernodes.withCString { cSN in
                            n2nlan_start(cCommunity, cKey, cIP, cMask,
                                         Int32(mtu), cSN, Int32(port),
                                         &err, 256)
                        }
                    }
                }
            }
        }

        if rc != 0 {
            let msg = String(cString: err)
            lastError = msg.isEmpty ? "启动失败（错误码 \(rc)）" : msg
            running = false
            return
        }

        running = true
        localIP = ip
        subnet = p.subnet
        proxyPort = Int(n2nlan_socks_port())
        appendEngineLog("engine up: community=\(p.community) ip=\(ip) proxy=127.0.0.1:\(proxyPort)")
    }

    func stop() {
        guard running else { return }
        n2nlan_stop()
        running = false
        proxyPort = 0
        appendEngineLog("engine stopped")
    }
}

// MARK: - 界面

struct RoomProxyView: View {
    @StateObject private var engine = RoomProxyEngine()
    @State private var code = ""
    @State private var supernodes = RoomProxyView.defaultSupernodes
    @State private var portText = "1080"
    @State private var mtuText = "1290"
    @State private var copied = false

    static let defaultSupernodes = [
        "n2n.laiyx.win:10090",
        "nton.eu.org:10090",
        "n2n.lu8.win:10090",
        "n2n.haoren.eu.org:10090",
        "hk1.davisye.cn:7654",
        "n2n.lucktu.com:10088"
    ].joined(separator: ",")

    var body: some View {
        ScrollView {
            VStack(spacing: 16) {
                statusCard
                configCard
                proxyCard
                logCard
                noteCard
            }
            .padding(.horizontal, 16)
            .padding(.vertical, 12)
        }
        .background(Theme.bg.ignoresSafeArea())
        .navigationTitle("房间代理")
        .navigationBarTitleDisplayMode(.inline)
        .onDisappear { engine.stop() }
    }

    // 状态
    private var statusCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 8) {
                Circle()
                    .fill(engine.running ? Color.green : Color.gray.opacity(0.5))
                    .frame(width: 10, height: 10)
                Text(engine.running ? "已连接房间" : "未连接")
                    .font(.headline)
                Spacer()
            }
            if let e = engine.lastError {
                Text(e)
                    .font(.footnote)
                    .foregroundStyle(Color.red.opacity(0.9))
            }
            if engine.running {
                kv("虚拟 IP", engine.localIP)
                kv("房间网段", engine.subnet)
                kv("本机代理", "127.0.0.1:\(engine.proxyPort)")
            }
            Text("这一版不接管系统路由：只有把 App（或浏览器）的代理指向 127.0.0.1 才能真正走进房间。")
                .font(.caption)
                .foregroundStyle(Theme.muted)
        }
        .cardStyle()
    }

    // 配置
    private var configCard: some View {
        VStack(alignment: .leading, spacing: 12) {
            Text("房间").font(.subheadline).foregroundStyle(Theme.muted)
            HStack {
                TextField("8 位房间码", text: $code)
                    .textInputAutocapitalization(.characters)
                    .autocorrectionDisabled()
                    .font(.system(.body, design: .monospaced))
                    .padding(10)
                    .background(Theme.field)
                    .clipShape(RoundedRectangle(cornerRadius: 10))
                Button {
                    code = RoomCodeDerivation.randomCode()
                } label: {
                    Image(systemName: "dice")
                        .padding(10)
                }
                .background(Theme.field)
                .clipShape(RoundedRectangle(cornerRadius: 10))
            }
            if let p = RoomCodeDerivation.params(code) {
                Text("\(p.community) · \(p.subnet) · \(RoomCodeDerivation.pickIP(subnet: p.subnet))")
                    .font(.caption.monospaced())
                    .foregroundStyle(Theme.muted)
            }
            Text("超级节点（逗号分隔，可留内置）")
                .font(.caption)
                .foregroundStyle(Theme.muted)
            TextField("host:port,host2:port2", text: $supernodes, axis: .vertical)
                .lineLimit(2...4)
                .font(.system(.caption, design: .monospaced))
                .padding(10)
                .background(Theme.field)
                .clipShape(RoundedRectangle(cornerRadius: 10))
            HStack(spacing: 12) {
                labeledField("代理端口", text: $portText)
                labeledField("MTU", text: $mtuText)
            }
        }
        .cardStyle()
    }

    private var proxyCard: some View {
        VStack(alignment: .leading, spacing: 10) {
            if !engine.running {
                Button {
                    engine.start(code: code,
                                 supernodes: supernodes,
                                 port: Int(portText) ?? 1080,
                                 mtu: Int(mtuText) ?? 1290)
                } label: {
                    Text("连接房间")
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 12)
                }
                .buttonStyle(.borderedProminent)
            } else {
                HStack(spacing: 10) {
                    Button {
                        UIPasteboard.general.string = "127.0.0.1:\(engine.proxyPort)"
                        copied = true
                    } label: {
                        Label(copied ? "已复制" : "复制代理地址", systemImage: "doc.on.doc")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.bordered)

                    Button(role: .destructive) {
                        engine.stop()
                    } label: {
                        Text("断开")
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                    }
                    .buttonStyle(.bordered)
                }
            }
        }
        .cardStyle()
    }

    private var logCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("引擎日志").font(.subheadline).foregroundStyle(Theme.muted)
            if engine.logs.isEmpty {
                Text("暂无日志").font(.caption).foregroundStyle(Theme.muted)
            } else {
                ScrollView {
                    VStack(alignment: .leading, spacing: 3) {
                        ForEach(Array(engine.logs.suffix(60).enumerated()), id: \.offset) { _, line in
                            Text(line)
                                .font(.system(size: 10, design: .monospaced))
                                .foregroundStyle(Theme.muted)
                                .frame(maxWidth: .infinity, alignment: .leading)
                        }
                    }
                }
                .frame(maxHeight: 180)
            }
        }
        .cardStyle()
    }

    private var noteCard: some View {
        VStack(alignment: .leading, spacing: 8) {
            Text("使用前提").font(.subheadline).foregroundStyle(Theme.muted)
            note("只支持 IP:port 目标（房间内没有 DNS，域名目标会被拒绝）。")
            note("App 切到后台会被系统挂起，代理随之断开——没有 Network Extension 就没有常驻。")
            note("代理只监听 127.0.0.1，不对局域网暴露。")
        }
        .cardStyle()
    }

    private func note(_ text: String) -> some View {
        HStack(alignment: .top, spacing: 6) {
            Text("•").foregroundStyle(Theme.accent)
            Text(text).font(.caption).foregroundStyle(Theme.muted)
        }
    }

    private func kv(_ k: String, _ v: String) -> some View {
        HStack {
            Text(k).font(.caption).foregroundStyle(Theme.muted)
            Spacer()
            Text(v).font(.system(.caption, design: .monospaced))
        }
    }

    private func labeledField(_ title: String, text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(title).font(.caption).foregroundStyle(Theme.muted)
            TextField("", text: text)
                .keyboardType(.numberPad)
                .font(.system(.caption, design: .monospaced))
                .padding(8)
                .background(Theme.field)
                .clipShape(RoundedRectangle(cornerRadius: 8))
        }
    }
}

extension View {
    func cardStyle() -> some View {
        self
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .background(Theme.card)
            .clipShape(RoundedRectangle(cornerRadius: 16))
            .overlay(
                RoundedRectangle(cornerRadius: 16)
                    .stroke(Theme.field, lineWidth: 1)
            )
    }
}
