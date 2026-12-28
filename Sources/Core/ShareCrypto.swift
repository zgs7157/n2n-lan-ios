import Foundation
import CryptoKit
import Security

enum ShareError: LocalizedError {
    case badFrame
    case handshake(String)
    case closed
    case crypto

    var errorDescription: String? {
        switch self {
        case .badFrame: return "数据帧格式不对"
        case .handshake(let r): return "握手失败：\(r)"
        case .closed: return "连接已断开"
        case .crypto: return "加解密失败"
        }
    }
}

enum ShareCrypto {
    /// 房间码派生的盐：SHA256(大写房间码)
    static func roomSalt(_ code: String) -> Data {
        let normalized = code.uppercased().filter { !$0.isWhitespace && $0 != "-" }
        return Data(SHA256.hash(data: Data(normalized.utf8)))
    }

    /// 会话密钥：HKDF-SHA256(ECDH 共享密钥, salt = 房间盐 | 发起方 nonce | 响应方 nonce)
    static func sessionKey(shared: Data, roomCode: String, initiatorNonce: Data, responderNonce: Data) -> SymmetricKey {
        var salt = roomSalt(roomCode)
        salt.append(initiatorNonce)
        salt.append(responderNonce)
        return HKDF<SHA256>.deriveKey(
            inputKeyMaterial: SymmetricKey(data: shared),
            salt: salt,
            info: Data("N2NLAN-SHARE-V1".utf8),
            outputByteCount: 32
        )
    }

    static func newKeyPair() -> (priv: Curve25519.KeyAgreement.PrivateKey, pub: Data) {
        let priv = Curve25519.KeyAgreement.PrivateKey()
        return (priv, priv.publicKey.rawRepresentation)
    }

    static func shared(priv: Curve25519.KeyAgreement.PrivateKey, peerPub: Data) throws -> Data {
        let pub = try Curve25519.KeyAgreement.PublicKey(rawRepresentation: peerPub)
        let secret = try priv.sharedSecretFromKeyAgreement(with: pub)
        return secret.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: $0.count) }
    }

    static func randomNonce() -> Data {
        var bytes = [UInt8](repeating: 0, count: 16)
        _ = SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes)
        return Data(bytes)
    }

    static func seal(_ plain: Data, key: SymmetricKey) throws -> Data {
        let nonce = AES.GCM.Nonce()
        let box = try AES.GCM.seal(plain, using: key, nonce: nonce)
        var out = nonce.withUnsafeBytes { Data(bytes: $0.baseAddress!, count: $0.count) }
        out.append(box.ciphertext)
        out.append(box.tag)
        return out
    }

    static func open(_ payload: Data, key: SymmetricKey) throws -> Data {
        guard payload.count > 28 else { throw ShareError.badFrame }
        let nonceData = payload.prefix(12)
        let nonce = try AES.GCM.Nonce(data: nonceData)
        let cipher = payload.dropFirst(12).dropLast(16)
        let tag = payload.suffix(16)
        let box = try AES.GCM.SealedBox(nonce: nonce, ciphertext: cipher, tag: tag)
        return try AES.GCM.open(box, using: key)
    }
}
