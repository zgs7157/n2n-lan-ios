import Foundation
import Network
import CryptoKit

/// 一条已经建立的 TCP 连接：先明文握手，再切成 AES-GCM 加密帧
final class Link {
    let uid = UUID()
    private let conn: NWConnection
    private let queue: DispatchQueue
    private var buffer = Data()
    private var key: SymmetricKey?
    private var plainHandler: ((Data) -> Void)?
    private var pendingPlain: [Data] = []
    private var messageHandler: ((ShareMessage) -> Void)?
    var onClose: (() -> Void)?
    private(set) var closed = false
    private(set) var peerPub: Data?
    private(set) var peerName: String = ""

    init(connection: NWConnection, queue: DispatchQueue) {
        self.conn = connection
        self.queue = queue
    }

    func start(onReady: @escaping () -> Void, onError: @escaping (Error) -> Void) {
        conn.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                onReady()
            case .failed(let err):
                onError(err)
                self?.shutdown()
            case .cancelled:
                self?.shutdown()
            default:
                break
            }
        }
        conn.start(queue: queue)
        receive()
    }

    func readPlain(_ handler: @escaping (Data) -> Void) {
        if !pendingPlain.isEmpty {
            let first = pendingPlain.removeFirst()
            handler(first)
            return
        }
        plainHandler = handler
    }

    func sendPlain(_ msg: ShareMessage) {
        guard let data = try? JSONEncoder().encode(msg) else { return }
        sendFrame(data)
    }

    func setKey(_ key: SymmetricKey, peerPublicKey: Data, peerName: String) {
        self.key = key
        self.peerPub = peerPublicKey
        self.peerName = peerName
    }

    func beginEncrypted(_ handler: @escaping (ShareMessage) -> Void) {
        plainHandler = nil
        messageHandler = handler
    }

    func send(_ msg: ShareMessage, completion: (() -> Void)? = nil) {
        guard let key, let plain = try? JSONEncoder().encode(msg) else {
            completion?()
            return
        }
        guard let sealed = try? ShareCrypto.seal(plain, key: key) else {
            completion?()
            return
        }
        sendFrame(sealed, completion: completion)
    }

    func close() {
        guard !closed else { return }
        closed = true
        conn.cancel()
        onClose?()
    }

    private func receive() {
        conn.receive(minimumIncompleteLength: 1, maximumLength: 65536) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.buffer.append(data)
                self.drain()
            }
            if error != nil || isComplete || self.closed {
                self.shutdown()
                return
            }
            self.receive()
        }
    }

    private func drain() {
        while buffer.count >= 4 {
            let head = [UInt8](buffer.prefix(4))
            let len = (Int(head[0]) << 24) | (Int(head[1]) << 16) | (Int(head[2]) << 8) | Int(head[3])
            guard len > 0, len <= 16 * 1024 * 1024 else {
                shutdown()
                return
            }
            guard buffer.count >= len + 4 else { return }
            let body = buffer.subdata(in: 4..<(4 + len))
            buffer.removeSubrange(0..<(4 + len))
            handle(body)
        }
    }

    private func handle(_ body: Data) {
        if let handler = plainHandler {
            plainHandler = nil
            handler(body)
            return
        }
        if key == nil {
            pendingPlain.append(body)
            return
        }
        guard let key, let handler = messageHandler else { return }
        guard let plain = try? ShareCrypto.open(body, key: key),
              let msg = try? JSONDecoder().decode(ShareMessage.self, from: plain) else { return }
        handler(msg)
    }

    private func sendFrame(_ payload: Data, completion: (() -> Void)? = nil) {
        var out = Data()
        let len = payload.count
        out.append(contentsOf: [
            UInt8((len >> 24) & 0xff),
            UInt8((len >> 16) & 0xff),
            UInt8((len >> 8) & 0xff),
            UInt8(len & 0xff)
        ])
        out.append(payload)
        conn.send(content: out, completion: .contentProcessed { _ in completion?() })
    }

    private func shutdown() {
        guard !closed else { return }
        closed = true
        conn.cancel()
        onClose?()
    }
}
