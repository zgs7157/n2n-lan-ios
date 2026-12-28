#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""协议自测：不联网，只用 127.0.0.1 走一遍「握手 + 加密传文件」，验证帧格式和密钥派生
运行: python selftest.py
"""

import base64
import os
import socket
import threading

from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from n2n_share import Conn, fingerprint, normalize, random_code, session_key

CHUNK = 48 * 1024


def raw(k):
    return k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def b64(data: bytes) -> str:
    return base64.b64encode(data).decode()


def run(code: str, payload: bytes, server_code: str):
    srv = socket.socket()
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    result = {"server": "none"}

    def server():
        sock, _ = srv.accept()
        conn = Conn(sock, server_code)
        priv = X25519PrivateKey.generate()
        try:
            hello = conn.recv_plain()
            if hello.get("rh") != fingerprint(server_code):
                conn.send_plain({"m": "no", "r": "房间不符"})
                result["server"] = "rejected"
                return
            init_nonce = base64.b64decode(hello["ns"])
            my_nonce = os.urandom(16)
            conn.send_plain({"m": "hello_ack", "rh": fingerprint(server_code), "id": "b", "nm": "srv",
                             "pf": "windows", "pub": b64(raw(priv)), "ns": b64(my_nonce)})
            shared = priv.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(hello["pub"])))
            conn.aes = AESGCM(session_key(shared, server_code, init_nonce, my_nonce))
            conn.recv()          # meta
            conn.send({"m": "ok"})
            data = b""
            while True:
                msg = conn.recv()
                if msg["m"] == "chunk":
                    data += base64.b64decode(msg["d"])
                elif msg["m"] == "fin":
                    break
            result["server"] = "ok"
            result["data"] = data
        finally:
            conn.close()
            srv.close()

    def client():
        sock = socket.create_connection(("127.0.0.1", port))
        conn = Conn(sock, code)
        priv = X25519PrivateKey.generate()
        my_nonce = os.urandom(16)
        conn.send_plain({"m": "hello", "rh": fingerprint(code), "id": "a", "nm": "cli", "pf": "windows",
                         "pub": b64(raw(priv)), "ns": b64(my_nonce)})
        ack = conn.recv_plain()
        if ack.get("m") != "hello_ack":
            conn.close()
            return
        resp_nonce = base64.b64decode(ack["ns"])
        shared = priv.exchange(X25519PublicKey.from_public_bytes(base64.b64decode(ack["pub"])))
        conn.aes = AESGCM(session_key(shared, code, my_nonce, resp_nonce))
        conn.send({"m": "meta", "rh": fingerprint(code), "id": "a", "nm": "cli", "pf": "windows",
                   "files": [{"n": "test.bin", "s": len(payload), "h": ""}]})
        if conn.recv().get("m") != "ok":
            conn.close()
            return
        for i in range(0, len(payload), CHUNK):
            conn.send({"m": "chunk", "i": i, "d": b64(payload[i:i + CHUNK])})
        conn.send({"m": "fin"})
        conn.close()

    t = threading.Thread(target=server, daemon=True)
    t.start()
    client()
    t.join(10)
    return result


def main():
    code = random_code()
    print("房间码:", code, "指纹:", fingerprint(code), "归一化:", normalize(code.lower()))
    payload = os.urandom(300 * 1024)
    r = run(code, payload, code)
    assert r.get("server") == "ok", r
    assert r["data"] == payload, "收到的数据不一致"
    print(f"[OK] 同房间传输 {len(payload)} 字节，字节级一致")

    r2 = run(code, b"abc", random_code())
    assert r2.get("server") == "rejected", r2
    print("[OK] 房间码不对时服务端拒绝握手")


if __name__ == "__main__":
    main()
