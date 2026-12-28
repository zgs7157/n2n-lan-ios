import Foundation

enum RoomCode {
    static let alphabet: [Character] = Array("ABCDEFGHJKLMNPQRSTUVWXYZ23456789")

    static func normalize(_ raw: String) -> String {
        raw.uppercased().filter { !$0.isWhitespace && $0 != "-" }
    }

    static func isValid(_ raw: String) -> Bool {
        let code = normalize(raw)
        guard code.count == 8 else { return false }
        return code.allSatisfy { alphabet.contains($0) }
    }

    static func random() -> String {
        String((0..<8).map { _ in alphabet.randomElement() ?? "A" })
    }

    /// 8 位房间码 -> 4 字节十六进制指纹，用于局域网广播里筛房间
    static func fingerprint(_ raw: String) -> String {
        let code = normalize(raw)
        let digest = ShareCrypto.roomSalt(code)
        return digest.prefix(4).map { String(format: "%02x", $0) }.joined()
    }
}

struct Peer: Identifiable, Equatable {
    let id: String
    var name: String
    var platform: String
    var host: String
    var port: UInt16
    var lastSeen: Date

    var displayPlatform: String {
        switch platform {
        case "ios": return "iOS"
        case "windows": return "Windows"
        case "android": return "Android"
        case "macos": return "macOS"
        default: return platform
        }
    }
}

struct FileOffer: Codable {
    var n: String   // 文件名
    var s: Int      // 字节数
    var h: String   // sha256 十六进制
}

/// 线上传输的统一报文。字段名故意做短，JSON 体积小。
struct ShareMessage: Codable {
    var m: String            // hello / hello_ack / meta / ok / no / chunk / fin
    var rh: String?          // 房间指纹
    var id: String?          // 设备 id
    var nm: String?          // 设备名
    var pf: String?          // 平台
    var pub: String?         // base64 的 X25519 公钥
    var ns: String?          // base64 的握手 nonce
    var files: [FileOffer]?  // meta 里的文件清单
    var i: Int?              // chunk 序号
    var d: String?           // base64 分片数据
    var r: String?           // 拒绝原因
    var t: String?           // 文本消息（预留）
}

struct BeaconPacket: Codable {
    var m: String = "beacon"
    var v: Int = 1
    var rh: String           // 房间指纹
    var id: String           // 设备 id
    var nm: String           // 设备名
    var pf: String           // 平台
    var port: UInt16         // TCP 端口
}

struct TransferRecord: Identifiable {
    let id = UUID()
    var name: String
    var outgoing: Bool
    var total: Int
    var done: Int
    var state: String

    var progress: Double {
        guard total > 0 else { return 0 }
        return min(1.0, Double(done) / Double(total))
    }
}
