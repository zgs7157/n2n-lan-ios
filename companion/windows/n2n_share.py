#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
n2n LAN 互传 · Windows 配套端
和 iOS 版共用同一套协议：8 位房间码 -> 局域网广播发现 -> X25519 握手 -> AES-GCM 传文件。
不需要 TAP 驱动、不需要管理员权限、不需要 n2n 引擎。

依赖: pip install cryptography
"""

import base64
import hashlib
import json
import os
import queue
import socket
import struct
import threading
import time
import uuid
import tkinter as tk
from tkinter import ttk, filedialog, messagebox

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey, X25519PublicKey
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

BEACON_PORT = 47655
ALPHABET = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
CHUNK = 48 * 1024
INFO = b"N2NLAN-SHARE-V1"


# ---------- 房间码与密码学 ----------

def normalize(code: str) -> str:
    return "".join(c for c in code.upper() if not c.isspace() and c != "-")


def room_salt(code: str) -> bytes:
    return hashlib.sha256(normalize(code).encode("utf-8")).digest()


def fingerprint(code: str) -> str:
    return room_salt(code)[:4].hex()


def session_key(shared: bytes, code: str, init_nonce: bytes, resp_nonce: bytes) -> bytes:
    salt = room_salt(code) + init_nonce + resp_nonce
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=salt, info=INFO).derive(shared)


def raw_pub(key: X25519PrivateKey) -> bytes:
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def random_code() -> str:
    import random
    return "".join(random.choice(ALPHABET) for _ in range(8))


# ---------- 帧读写 ----------

class Conn:
    def __init__(self, sock: socket.socket, code: str, aes: AESGCM | None = None):
        self.sock = sock
        self.code = code
        self.aes = aes
        self.peer_pub = b""
        self.peer_name = ""

    def _send_raw(self, payload: bytes):
        self.sock.sendall(struct.pack(">I", len(payload)) + payload)

    def send_plain(self, msg: dict):
        self._send_raw(json.dumps(msg, separators=(",", ":")).encode("utf-8"))

    def send(self, msg: dict):
        if not self.aes:
            raise RuntimeError("还没握手")
        nonce = os.urandom(12)
        ct = self.aes.encrypt(nonce, json.dumps(msg, separators=(",", ":")).encode("utf-8"), None)
        self._send_raw(nonce + ct)

    def _recv_exact(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            part = self.sock.recv(n - len(buf))
            if not part:
                raise ConnectionError("连接已关闭")
            buf += part
        return buf

    def recv_plain(self) -> dict:
        length = struct.unpack(">I", self._recv_exact(4))[0]
        payload = self._recv_exact(length)
        return json.loads(payload.decode("utf-8"))

    def recv(self) -> dict:
        length = struct.unpack(">I", self._recv_exact(4))[0]
        payload = self._recv_exact(length)
        nonce, ct = payload[:12], payload[12:]
        plain = self.aes.decrypt(nonce, ct, None)
        return json.loads(plain.decode("utf-8"))

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# ---------- 广播发现 ----------

class Beacon(threading.Thread):
    def __init__(self, room_hash: str, dev_id: str, name: str, port: int, on_peer):
        super().__init__(daemon=True)
        self.room_hash = room_hash
        self.dev_id = dev_id
        self.name = name
        self.port = port
        self.on_peer = on_peer
        self.running = True
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 65536)
        except OSError:
            pass
        self.sock.bind(("0.0.0.0", BEACON_PORT))
        self.sock.settimeout(0.5)

    def run(self):
        last_send = 0.0
        payload = json.dumps({
            "m": "beacon", "v": 1, "rh": self.room_hash, "id": self.dev_id,
            "nm": self.name, "pf": "windows", "port": self.port,
        }, separators=(",", ":")).encode("utf-8")

        while self.running:
            now = time.time()
            if now - last_send > 2:
                try:
                    self.sock.sendto(payload, ("255.255.255.255", BEACON_PORT))
                except OSError:
                    pass
                last_send = now
            try:
                data, addr = self.sock.recvfrom(4096)
            except socket.timeout:
                continue
            except OSError:
                break
            try:
                pkt = json.loads(data.decode("utf-8"))
            except Exception:
                continue
            if pkt.get("m") != "beacon" or pkt.get("rh") != self.room_hash or pkt.get("id") == self.dev_id:
                continue
            try:
                self.on_peer(pkt, addr[0])
            except Exception:
                pass

    def stop(self):
        self.running = False
        try:
            self.sock.close()
        except OSError:
            pass


# ---------- 主窗口 ----------

class App:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("n2n LAN 互传 · Windows")
        self.root.geometry("720x560")
        self.root.configure(bg="#0e1016")

        self.dev_id = uuid.uuid4().hex
        self.priv = None
        self.tcp_port = 0
        self.server = None
        self.beacon = None
        self.running = False
        self.peers = {}          # id -> (name, host, port)
        self.events = queue.Queue()
        self.recv_dir = os.path.join(os.path.expanduser("~"), "Downloads", "n2n-share")
        os.makedirs(self.recv_dir, exist_ok=True)

        self._build_ui()
        self.root.after(120, self._pump)
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)

    # ---- UI ----
    def _build_ui(self):
        bg, card, text, sub = "#0e1016", "#15181f", "#eef1f7", "#8b93a5"
        self.root.option_add("*Font", "Segoe UI 10")

        top = tk.Frame(self.root, bg=card, padx=16, pady=14)
        top.pack(fill="x", padx=14, pady=(14, 8))

        tk.Label(top, text="房间码", bg=card, fg=sub).grid(row=0, column=0, sticky="w")
        self.var_code = tk.StringVar(value=random_code())
        tk.Entry(top, textvariable=self.var_code, font=("Consolas", 18, "bold"),
                 bg="#1b1f28", fg=text, insertbackground=text, relief="flat", width=12).grid(row=1, column=0, padx=(0, 12), pady=4)

        tk.Label(top, text="本机名称", bg=card, fg=sub).grid(row=0, column=1, sticky="w")
        self.var_name = tk.StringVar(value=os.environ.get("COMPUTERNAME", "Windows"))
        tk.Entry(top, textvariable=self.var_name, bg="#1b1f28", fg=text, insertbackground=text,
                 relief="flat", width=22).grid(row=1, column=1, pady=4)

        self.btn_toggle = tk.Button(top, text="开启房间", command=self.toggle, bg="#5ac1ff", fg="#06121b",
                                    relief="flat", padx=18, pady=6, activebackground="#8bd6ff")
        self.btn_toggle.grid(row=1, column=2, padx=(14, 6))
        tk.Button(top, text="随机码", command=lambda: self.var_code.set(random_code()),
                  bg="#1b1f28", fg=text, relief="flat", padx=12, pady=6).grid(row=1, column=3)

        self.lbl_state = tk.Label(self.root, text="房间未开启", bg=bg, fg=sub, anchor="w")
        self.lbl_state.pack(fill="x", padx=20)

        mid = tk.Frame(self.root, bg=bg)
        mid.pack(fill="both", expand=True, padx=14, pady=8)

        left = tk.Frame(mid, bg=card)
        left.pack(side="left", fill="both", expand=True, padx=(0, 8))
        tk.Label(left, text="附近设备", bg=card, fg=text, font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        self.listbox = tk.Listbox(left, bg=card, fg=text, selectbackground="#27313f", relief="flat",
                                  highlightthickness=0, activestyle="none")
        self.listbox.pack(fill="both", expand=True, padx=10, pady=(0, 8))

        send = tk.Frame(left, bg=card)
        send.pack(fill="x", padx=10, pady=(0, 10))
        tk.Button(send, text="选择文件并发送", command=self.pick_and_send, bg="#2bd98a", fg="#04170e",
                  relief="flat", padx=14, pady=6).pack(side="left")

        right = tk.Frame(mid, bg=card)
        right.pack(side="left", fill="both", expand=True)
        tk.Label(right, text="日志", bg=card, fg=text, font=("Segoe UI", 11, "bold")).pack(anchor="w", padx=12, pady=(10, 4))
        self.log = tk.Text(right, bg=card, fg=sub, relief="flat", highlightthickness=0, state="disabled", wrap="word")
        self.log.pack(fill="both", expand=True, padx=10, pady=(0, 10))

        tk.Label(self.root, text=f"接收目录：{self.recv_dir}", bg=bg, fg=sub, anchor="w").pack(fill="x", padx=20, pady=(0, 12))

    def _log(self, msg: str):
        self.log.configure(state="normal")
        self.log.insert("end", f"[{time.strftime('%H:%M:%S')}] {msg}\n")
        self.log.see("end")
        self.log.configure(state="disabled")

    # ---- 房间开关 ----
    def toggle(self):
        if self.running:
            self.stop()
        else:
            self.start()

    def start(self):
        code = self.var_code.get()
        if len(normalize(code)) != 8:
            messagebox.showwarning("房间码", "房间码要 8 位（字母数字，不含 0/1/I/O）")
            return
        self.var_code.set(normalize(code))
        self.priv = X25519PrivateKey.generate()

        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind(("0.0.0.0", 0))
        srv.listen(8)
        self.tcp_port = srv.getsockname()[1]
        self.server = srv
        self.running = True

        threading.Thread(target=self._accept_loop, args=(srv,), daemon=True).start()

        self.beacon = Beacon(fingerprint(self.var_code.get()), self.dev_id, self.var_name.get(),
                             self.tcp_port, self._on_beacon)
        self.beacon.start()

        self.btn_toggle.configure(text="关闭房间", bg="#ff8080")
        self.lbl_state.configure(text=f"房间已开启 · TCP {self.tcp_port} · 指纹 {fingerprint(self.var_code.get())}", fg="#5ac1ff")
        self._log(f"房间已开启，TCP 端口 {self.tcp_port}")

    def stop(self):
        self.running = False
        if self.beacon:
            self.beacon.stop()
            self.beacon = None
        if self.server:
            try:
                self.server.close()
            except OSError:
                pass
            self.server = None
        self.peers.clear()
        self.listbox.delete(0, "end")
        self.btn_toggle.configure(text="开启房间", bg="#5ac1ff")
        self.lbl_state.configure(text="房间未开启", fg="#8b93a5")
        self._log("房间已关闭")

    # ---- 发现 ----
    def _on_beacon(self, pkt: dict, host: str):
        self.events.put(("peer", pkt, host))

    def _pump(self):
        try:
            while True:
                kind, *rest = self.events.get_nowait()
                if kind == "peer":
                    pkt, host = rest
                    pid = pkt.get("id", "")
                    self.peers[pid] = (pkt.get("nm", "设备"), host, int(pkt.get("port", 0)))
                    self._refresh_list()
                elif kind == "log":
                    self._log(rest[0])
        except queue.Empty:
            pass
        self.root.after(150, self._pump)

    def _refresh_list(self):
        self.listbox.delete(0, "end")
        now = time.time()
        for pid, (name, host, port) in list(self.peers.items()):
            self.listbox.insert("end", f" {name}   ({host})   TCP {port}")

    # ---- 服务端：接收 ----
    def _accept_loop(self, srv: socket.socket):
        while self.running:
            try:
                sock, addr = srv.accept()
            except OSError:
                break
            threading.Thread(target=self._serve, args=(sock, addr), daemon=True).start()

    def _serve(self, sock: socket.socket, addr):
        conn = Conn(sock, self.var_code.get())
        try:
            hello = conn.recv_plain()
            if hello.get("m") != "hello" or hello.get("rh") != fingerprint(self.var_code.get()):
                conn.close()
                return
            peer_pub = base64.b64decode(hello.get("pub", ""))
            init_nonce = base64.b64decode(hello.get("ns", ""))
            my_nonce = os.urandom(16)
            conn.send_plain({
                "m": "hello_ack", "rh": fingerprint(self.var_code.get()), "id": self.dev_id,
                "nm": self.var_name.get(), "pf": "windows",
                "pub": base64.b64encode(raw_pub(self.priv)).decode(),
                "ns": base64.b64encode(my_nonce).decode(),
            })
            shared = self.priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
            conn.aes = AESGCM(session_key(shared, self.var_code.get(), init_nonce, my_nonce))
            conn.peer_name = hello.get("nm", "iOS")

            meta = conn.recv()
            if meta.get("m") != "meta" or not meta.get("files"):
                conn.close()
                return
            offer = meta["files"][0]
            name = os.path.basename(offer.get("n", "file.bin"))
            target = self._unique_path(name)
            total = int(offer.get("s", 0))
            self.events.put(("log", f"{conn.peer_name} 想发送 {name} ({total} 字节)，自动接收"))
            conn.send({"m": "ok"})

            done = 0
            with open(target, "wb") as fh:
                while True:
                    msg = conn.recv()
                    if msg.get("m") == "chunk":
                        raw = base64.b64decode(msg.get("d", ""))
                        fh.write(raw)
                        done += len(raw)
                    elif msg.get("m") == "fin":
                        break
                    else:
                        break
            self.events.put(("log", f"已接收 {os.path.basename(target)} ({done}/{total}) -> {self.recv_dir}"))
            conn.close()
        except Exception as exc:
            self.events.put(("log", f"接收出错：{exc}"))
            conn.close()

    def _unique_path(self, name: str) -> str:
        path = os.path.join(self.recv_dir, name)
        base, ext = os.path.splitext(path)
        i = 1
        while os.path.exists(path):
            path = f"{base}-{i}{ext}"
            i += 1
        return path

    # ---- 客户端：发送 ----
    def pick_and_send(self):
        sel = self.listbox.curselection()
        if not sel:
            messagebox.showinfo("发送", "先在附近设备里选一个")
            return
        entries = list(self.peers.items())
        pid, (name, host, port) = entries[sel[0]]
        path = filedialog.askopenfilename(title=f"发给 {name}")
        if not path:
            return
        threading.Thread(target=self._send_file, args=(host, port, name, path), daemon=True).start()

    def _send_file(self, host: str, port: int, peer_name: str, path: str):
        try:
            sock = socket.create_connection((host, port), timeout=10)
            sock.settimeout(None)
        except OSError as exc:
            self.events.put(("log", f"连不上 {host}:{port} — {exc}"))
            return
        conn = Conn(sock, self.var_code.get())
        try:
            my_nonce = os.urandom(16)
            conn.send_plain({
                "m": "hello", "rh": fingerprint(self.var_code.get()), "id": self.dev_id,
                "nm": self.var_name.get(), "pf": "windows",
                "pub": base64.b64encode(raw_pub(self.priv)).decode(),
                "ns": base64.b64encode(my_nonce).decode(),
            })
            ack = conn.recv_plain()
            if ack.get("m") != "hello_ack":
                raise RuntimeError("握手被拒绝")
            resp_nonce = base64.b64decode(ack.get("ns", ""))
            peer_pub = base64.b64decode(ack.get("pub", ""))
            shared = self.priv.exchange(X25519PublicKey.from_public_bytes(peer_pub))
            conn.aes = AESGCM(session_key(shared, self.var_code.get(), my_nonce, resp_nonce))

            size = os.path.getsize(path)
            fname = os.path.basename(path)
            conn.send({"m": "meta", "rh": fingerprint(self.var_code.get()), "id": self.dev_id,
                       "nm": self.var_name.get(), "pf": "windows",
                       "files": [{"n": fname, "s": size, "h": ""}]})
            reply = conn.recv()
            if reply.get("m") != "ok":
                self.events.put(("log", f"{peer_name} 拒绝接收：{reply.get('r', '')}"))
                conn.close()
                return
            self.events.put(("log", f"开始发送 {fname} -> {peer_name} ({size} 字节)"))
            sent = 0
            index = 0
            with open(path, "rb") as fh:
                while True:
                    data = fh.read(CHUNK)
                    if not data:
                        break
                    conn.send({"m": "chunk", "i": index, "d": base64.b64encode(data).decode()})
                    sent += len(data)
                    index += 1
            conn.send({"m": "fin"})
            self.events.put(("log", f"发送完成 {fname} ({sent}/{size})"))
            conn.close()
        except Exception as exc:
            self.events.put(("log", f"发送出错：{exc}"))
            conn.close()

    def _on_close(self):
        self.stop()
        self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
