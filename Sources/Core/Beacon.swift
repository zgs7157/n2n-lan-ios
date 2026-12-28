import Foundation
import Darwin

/// 局域网自动发现：向 255.255.255.255:47655 周期广播房间心跳，同时监听同端口
/// 用 UDP 广播而不是组播，因为组播需要单独申请苹果的 multicast entitlement，广播不需要
final class Beacon {
    static let port: UInt16 = 47655

    private var fd: Int32 = -1
    private var running = false
    private let queue = DispatchQueue(label: "n2nlan.beacon")
    private var timer: DispatchSourceTimer?
    private var payload = Data()
    private var onBeacon: ((BeaconPacket, String) -> Void)?

    func start(packet: BeaconPacket, onBeacon: @escaping (BeaconPacket, String) -> Void) throws {
        stop()
        self.onBeacon = onBeacon
        payload = try JSONEncoder().encode(packet)

        let sock = socket(AF_INET, SOCK_DGRAM, 0)
        guard sock >= 0 else { throw ShareError.handshake("无法创建广播套接字") }

        var yes: Int32 = 1
        setsockopt(sock, SOL_SOCKET, SO_BROADCAST, &yes, socklen_t(MemoryLayout<Int32>.size))
        setsockopt(sock, SOL_SOCKET, SO_REUSEADDR, &yes, socklen_t(MemoryLayout<Int32>.size))

        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = Beacon.port.bigEndian
        addr.sin_addr.s_addr = INADDR_ANY
        let bound = withUnsafePointer(to: &addr) { ptr in
            ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                bind(sock, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            close(sock)
            throw ShareError.handshake("广播端口被占用")
        }

        fd = sock
        running = true

        let src = DispatchSource.makeTimerSource(queue: queue)
        src.schedule(deadline: .now(), repeating: 2.0, leeway: .milliseconds(200))
        src.setEventHandler { [weak self] in self?.broadcast() }
        src.resume()
        timer = src

        DispatchQueue.global(qos: .utility).async { [weak self] in self?.receiveLoop() }
    }

    func stop() {
        running = false
        timer?.cancel()
        timer = nil
        if fd >= 0 {
            close(fd)
            fd = -1
        }
    }

    private func broadcast() {
        let sock = fd
        guard sock >= 0, !payload.isEmpty else { return }
        var addr = sockaddr_in()
        addr.sin_family = sa_family_t(AF_INET)
        addr.sin_port = Beacon.port.bigEndian
        addr.sin_addr.s_addr = inet_addr("255.255.255.255")
        payload.withUnsafeBytes { buf in
            withUnsafePointer(to: &addr) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    _ = sendto(sock, buf.baseAddress, payload.count, 0, sa, socklen_t(MemoryLayout<sockaddr_in>.size))
                }
            }
        }
    }

    private func receiveLoop() {
        var buf = [UInt8](repeating: 0, count: 4096)
        while running {
            var from = sockaddr_in()
            var fromLen = socklen_t(MemoryLayout<sockaddr_in>.size)
            let n = withUnsafeMutablePointer(to: &from) { ptr in
                ptr.withMemoryRebound(to: sockaddr.self, capacity: 1) { sa in
                    recvfrom(fd, &buf, buf.count, 0, sa, &fromLen)
                }
            }
            guard n > 0 else {
                if !running { return }
                continue
            }
            let data = Data(bytes: buf, count: n)
            guard let packet = try? JSONDecoder().decode(BeaconPacket.self, from: data), packet.m == "beacon" else {
                continue
            }
            var ipBuf = [CChar](repeating: 0, count: Int(INET_ADDRSTRLEN))
            var raw = from.sin_addr
            inet_ntop(AF_INET, &raw, &ipBuf, socklen_t(INET_ADDRSTRLEN))
            let host = String(cString: ipBuf)
            onBeacon?(packet, host)
        }
    }
}
