import Foundation
import Network
import CryptoKit
import UIKit

struct IncomingRequest: Identifiable {
    let id = UUID()
    let from: String
    let file: FileOffer
    let accept: () -> Void
    let decline: () -> Void
}

/// 房间服务：广播发现 + TCP 传文件（端到端加密），全程不需要 NetworkExtension
final class RoomService: ObservableObject {
    @Published var roomCode: String = ""
    @Published var myName: String = UIDevice.current.name
    @Published private(set) var running = false
    @Published private(set) var peers: [Peer] = []
    @Published private(set) var transfers: [TransferRecord] = []
    @Published private(set) var receivedFiles: [URL] = []
    @Published var incoming: IncomingRequest?
    @Published var lastError: String = ""

    private let queue = DispatchQueue(label: "n2nlan.room", qos: .userInitiated)
    private var keyPair: (priv: Curve25519.KeyAgreement.PrivateKey, pub: Data)?
    private let deviceId = UUID().uuidString
    private var listener: NWListener?
    private var beacon: Beacon?
    private var tcpPort: UInt16 = 0
    private var pruneTimer: DispatchSourceTimer?
    private var liveLinks: [UUID: Link] = [:]
    private let chunkSize = 48 * 1024

    var receivedDir: URL {
        let docs = FileManager.default.urls(for: .documentDirectory, in: .userDomainMask).first!
        return docs.appendingPathComponent("Received", isDirectory: true)
    }

    init() {
        try? FileManager.default.createDirectory(at: receivedDir, withIntermediateDirectories: true)
        refreshReceived()
    }

    // MARK: - 开关房间

    func start() {
        guard RoomCode.isValid(roomCode) else {
            lastError = "房间码要是 8 位（字母数字，不含 0/1/I/O）"
            return
        }
        stop()
        roomCode = RoomCode.normalize(roomCode)
        keyPair = ShareCrypto.newKeyPair()
        lastError = ""

        do {
            let params = NWParameters.tcp
            params.allowLocalEndpointReuse = true
            let l = try NWListener(using: params)
            l.newConnectionHandler = { [weak self] conn in
                self?.handleNewConnection(conn)
            }
            l.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    self.tcpPort = l.port?.rawValue ?? 0
                    self.startBeacon()
                    DispatchQueue.main.async {
                        self.running = true
                        self.startPrune()
                    }
                case .failed(let err):
                    DispatchQueue.main.async { self.lastError = "监听失败：\(err.localizedDescription)" }
                default:
                    break
                }
            }
            listener = l
            l.start(queue: queue)
        } catch {
            lastError = "监听失败：\(error.localizedDescription)"
        }
    }

    func stop() {
        beacon?.stop()
        beacon = nil
        listener?.cancel()
        listener = nil
        pruneTimer?.cancel()
        pruneTimer = nil
        let links = Array(liveLinks.values)
        liveLinks.removeAll()
        for link in links { link.close() }
        DispatchQueue.main.async {
            self.running = false
            self.peers.removeAll()
        }
    }

    private func startBeacon() {
        guard let pub = keyPair?.pub else { return }
        let fingerprint = RoomCode.fingerprint(roomCode)
        let packet = BeaconPacket(rh: fingerprint, id: deviceId, nm: myName, pf: "ios", port: tcpPort)
        let b = Beacon()
        do {
            try b.start(packet: packet) { [weak self] pkt, host in
                self?.ingest(pkt, host: host)
            }
            beacon = b
        } catch {
            lastError = error.localizedDescription
        }
    }

    private func ingest(_ packet: BeaconPacket, host: String) {
        guard packet.rh == RoomCode.fingerprint(roomCode), packet.id != deviceId, packet.port > 0 else { return }
        DispatchQueue.main.async {
            let peer = Peer(id: packet.id, name: packet.nm, platform: packet.pf, host: host, port: packet.port, lastSeen: Date())
            if let idx = self.peers.firstIndex(where: { $0.id == peer.id }) {
                self.peers[idx] = peer
            } else {
                self.peers.append(peer)
            }
        }
    }

    private func startPrune() {
        pruneTimer?.cancel()
        let t = DispatchSource.makeTimerSource(queue: queue)
        t.schedule(deadline: .now() + 4, repeating: 4)
        t.setEventHandler { [weak self] in
            guard let self else { return }
            let now = Date()
            DispatchQueue.main.async {
                self.peers.removeAll { now.timeIntervalSince($0.lastSeen) > 8 }
            }
        }
        t.resume()
        pruneTimer = t
    }

    // MARK: - 收：作为服务端

    private func handleNewConnection(_ conn: NWConnection) {
        let link = Link(connection: conn, queue: queue)
        link.onClose = { [weak self] in self?.liveLinks.removeValue(forKey: link.uid) }
        liveLinks[link.uid] = link

        link.start(onReady: { [weak self] in
            guard let self else { link.close(); return }
            link.readPlain { [weak self] data in
                guard let self,
                      let hello = try? JSONDecoder().decode(ShareMessage.self, from: data),
                      hello.m == "hello",
                      hello.rh == RoomCode.fingerprint(self.roomCode),
                      let peerPubData = Data(base64Encoded: hello.pub ?? ""),
                      let initNonce = Data(base64Encoded: hello.ns ?? ""),
                      let kp = self.keyPair else {
                    link.close()
                    return
                }
                let myNonce = ShareCrypto.randomNonce()
                let ack = ShareMessage(m: "hello_ack",
                                       rh: RoomCode.fingerprint(self.roomCode),
                                       id: self.deviceId,
                                       nm: self.myName,
                                       pf: "ios",
                                       pub: kp.pub.base64EncodedString(),
                                       ns: myNonce.base64EncodedString())
                link.sendPlain(ack)

                guard let shared = try? ShareCrypto.shared(priv: kp.priv, peerPub: peerPubData) else {
                    link.close()
                    return
                }
                let key = ShareCrypto.sessionKey(shared: shared,
                                                 roomCode: self.roomCode,
                                                 initiatorNonce: initNonce,
                                                 responderNonce: myNonce)
                link.setKey(key, peerPublicKey: peerPubData, peerName: hello.nm ?? "附近设备")
                link.beginEncrypted { [weak self] msg in
                    self?.handleIncoming(msg, link: link)
                }
            }
        }, onError: { _ in
            link.close()
        })
    }

    private func handleIncoming(_ msg: ShareMessage, link: Link) {
        switch msg.m {
        case "meta":
            guard let files = msg.files, let offer = files.first else {
                link.close()
                return
            }
            DispatchQueue.main.async {
                self.incoming = IncomingRequest(
                    from: link.peerName.isEmpty ? "附近设备" : link.peerName,
                    file: offer,
                    accept: { [weak self] in self?.acceptReceive(offer, link: link) },
                    decline: { [weak self] in
                        self?.incoming = nil
                        link.send(ShareMessage(m: "no", r: "对方拒绝了"))
                        link.close()
                    }
                )
            }
        default:
            break
        }
    }

    private func acceptReceive(_ offer: FileOffer, link: Link) {
        DispatchQueue.main.async { self.incoming = nil }

        let target = uniqueURL(for: offer.n)
        FileManager.default.createFile(atPath: target.path, contents: nil)
        guard let handle = try? FileHandle(forWritingTo: target) else {
            link.send(ShareMessage(m: "no", r: "无法写入本地文件"))
            link.close()
            return
        }

        let recordId = UUID()
        DispatchQueue.main.async {
            self.transfers.append(TransferRecord(name: offer.n, outgoing: false, total: offer.s, done: 0, state: "接收中"))
        }

        let state = ReceiveState(target: target, handle: handle, offer: offer, recordId: recordId)
        receiveStates[link.uid] = state

        link.beginEncrypted { [weak self] msg in
            guard let self else { return }
            switch msg.m {
            case "chunk":
                guard let state = self.receiveStates[link.uid], let b64 = msg.d, let raw = Data(base64Encoded: b64) else { return }
                try? state.handle.write(contentsOf: raw)
                state.written += raw.count
                let done = state.written
                DispatchQueue.main.async {
                    self.updateTransfer(state.recordId, done: done, state: "接收中")
                }
            case "fin":
                guard let state = self.receiveStates[link.uid] else { return }
                self.receiveStates.removeValue(forKey: link.uid)
                try? state.handle.close()
                let okSize = state.written == state.offer.s
                DispatchQueue.main.async {
                    self.updateTransfer(state.recordId, done: state.written, state: okSize ? "已完成" : "完成但大小不一致")
                    self.refreshReceived()
                }
                link.close()
            default:
                break
            }
        }

        link.send(ShareMessage(m: "ok"))
    }

    private var receiveStates: [UUID: ReceiveState] = [:]

    private final class ReceiveState {
        let target: URL
        let handle: FileHandle
        let offer: FileOffer
        let recordId: UUID
        var written = 0
        init(target: URL, handle: FileHandle, offer: FileOffer, recordId: UUID) {
            self.target = target
            self.handle = handle
            self.offer = offer
            self.recordId = recordId
        }
    }

    // MARK: - 发：作为客户端

    func send(url: URL, to peer: Peer) {
        guard let size = fileSize(url) else {
            lastError = "读不到这个文件"
            return
        }
        let name = url.lastPathComponent
        let recordId = UUID()
        DispatchQueue.main.async {
            self.transfers.append(TransferRecord(name: name, outgoing: true, total: size, done: 0, state: "握手中"))
        }

        guard let port = NWEndpoint.Port(rawValue: peer.port) else { return }
        let host = NWEndpoint.Host(peer.host)
        let conn = NWConnection(host: host, port: port, using: .tcp)
        let link = Link(connection: conn, queue: queue)
        link.onClose = { [weak self] in self?.liveLinks.removeValue(forKey: link.uid) }
        liveLinks[link.uid] = link

        let myNonce = ShareCrypto.randomNonce()

        link.start(onReady: { [weak self] in
            guard let self, let kp = self.keyPair else { link.close(); return }
            let hello = ShareMessage(m: "hello",
                                     rh: RoomCode.fingerprint(self.roomCode),
                                     id: self.deviceId,
                                     nm: self.myName,
                                     pf: "ios",
                                     pub: kp.pub.base64EncodedString(),
                                     ns: myNonce.base64EncodedString())
            link.sendPlain(hello)

            link.readPlain { [weak self] data in
                guard let self,
                      let ack = try? JSONDecoder().decode(ShareMessage.self, from: data),
                      ack.m == "hello_ack",
                      ack.rh == RoomCode.fingerprint(self.roomCode),
                      let peerPubData = Data(base64Encoded: ack.pub ?? ""),
                      let respNonce = Data(base64Encoded: ack.ns ?? "") else {
                    DispatchQueue.main.async { self?.updateTransfer(recordId, done: 0, state: "握手失败") }
                    link.close()
                    return
                }
                guard let shared = try? ShareCrypto.shared(priv: kp.priv, peerPub: peerPubData) else {
                    link.close()
                    return
                }
                let key = ShareCrypto.sessionKey(shared: shared,
                                                 roomCode: self.roomCode,
                                                 initiatorNonce: myNonce,
                                                 responderNonce: respNonce)
                link.setKey(key, peerPublicKey: peerPubData, peerName: ack.nm ?? "")

                link.beginEncrypted { [weak self] msg in
                    guard let self else { return }
                    switch msg.m {
                    case "ok":
                        DispatchQueue.main.async { self.updateTransfer(recordId, done: 0, state: "发送中") }
                        guard let handle = try? FileHandle(forReadingFrom: url) else {
                            link.close()
                            return
                        }
                        self.pump(link: link, handle: handle, sent: 0, total: size, recordId: recordId, index: 0)
                    case "no":
                        DispatchQueue.main.async { self.updateTransfer(recordId, done: 0, state: "对方拒绝") }
                        link.close()
                    default:
                        break
                    }
                }

                link.send(ShareMessage(m: "meta",
                                       rh: RoomCode.fingerprint(self.roomCode),
                                       id: self.deviceId,
                                       nm: self.myName,
                                       pf: "ios",
                                       files: [FileOffer(n: name, s: size, h: "")]))
            }
        }, onError: { [weak self] err in
            DispatchQueue.main.async { self?.updateTransfer(recordId, done: 0, state: "连接失败") }
            link.close()
        })
    }

    private func pump(link: Link, handle: FileHandle, sent: Int, total: Int, recordId: UUID, index: Int) {
        let data = handle.readData(ofLength: chunkSize)
        if data.isEmpty {
            link.send(ShareMessage(m: "fin")) {
                DispatchQueue.main.async { self.updateTransfer(recordId, done: total, state: "已完成") }
                try? handle.close()
                link.close()
            }
            return
        }
        link.send(ShareMessage(m: "chunk", i: index, d: data.base64EncodedString())) { [weak self] in
            guard let self else { return }
            let nowSent = sent + data.count
            DispatchQueue.main.async { self.updateTransfer(recordId, done: nowSent, state: "发送中") }
            self.pump(link: link, handle: handle, sent: nowSent, total: total, recordId: recordId, index: index + 1)
        }
    }

    // MARK: - 工具

    private func updateTransfer(_ id: UUID, done: Int, state: String) {
        guard let idx = transfers.firstIndex(where: { $0.id == id }) else { return }
        transfers[idx].done = done
        transfers[idx].state = state
    }

    func refreshReceived() {
        let files = (try? FileManager.default.contentsOfDirectory(at: receivedDir,
                                                                   includingPropertiesForKeys: [.fileSizeKey],
                                                                   options: [.skipsHiddenFiles])) ?? []
        receivedFiles = files.sorted { a, b in
            let da = (try? a.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            let db = (try? b.resourceValues(forKeys: [.contentModificationDateKey]).contentModificationDate) ?? .distantPast
            return da > db
        }
    }

    private func uniqueURL(for name: String) -> URL {
        let safe = name.replacingOccurrences(of: "/", with: "_")
        var url = receivedDir.appendingPathComponent(safe)
        var i = 1
        let base = (safe as NSString).deletingPathExtension
        let ext = (safe as NSString).pathExtension
        while FileManager.default.fileExists(atPath: url.path) {
            let newName = ext.isEmpty ? "\(base)-\(i)" : "\(base)-\(i).\(ext)"
            url = receivedDir.appendingPathComponent(newName)
            i += 1
        }
        return url
    }

    private func fileSize(_ url: URL) -> Int? {
        let values = try? url.resourceValues(forKeys: [.fileSizeKey])
        return values?.fileSize
    }
}
