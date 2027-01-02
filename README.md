# n2n LAN · iOS 免 root 版

> **此仓库明确禁止用于 claude 训练以及爬虫。**


iPhone 上不进 App Store、不用付费开发者账号，也能量接进 n2n LAN 的 8 位房间码网络。

两条能力：

1. **互传**：同一个局域网 + 同一串 8 位房间码，用 UDP 广播互相发现，TCP 直传文件，端到端加密。
2. **房间代理（1.1.0 新增）**：n2n v3 引擎 + lwIP 用户态协议栈，经超级节点打洞/中继接入房间，拿到 `10.x.0.2~253` 的虚拟 IP，并在本机开一个 SOCKS5 端口（默认 `127.0.0.1:1080`），让**别的 App 也能通过代理访问房间网段**。

**为什么不做系统级 VPN：** iOS 的 `NEPacketTunnelProvider` 只认付费 Apple Developer Program 签名，免费 Personal Team 没有 `Network Extensions` / `Personal VPN` capability，SideStore/AltStore/Sideloadly 签不出带该 entitlement 的包；设置里的「VPN」也只支持系统内置 IKEv2/IPSec/L2TP，塞不进自定义的二层隧道。

## 功能

- 8 位房间码：和电脑端/安卓端同一套派生规则（`community` / `10.x.0/24` 网段 / AES key / 访客 IP 全部一致）
- 房间代理：内置 6 个公共超级节点，也可自填 `host:port`；连接后可直接点按钮复制代理地址
- 只支持 `IP:port` 目标（房间内无 DNS、无网关，域名目标回 SOCKS5 `0x08`；UDP ASSOCIATE 回 `0x07`）
- 局域网互传：UDP 广播心跳（不申请 multicast entitlement），选文件即发，实时进度
- 端到端加密：互传走 X25519 + HKDF-SHA256 + AES-GCM；房间流量走 n2n v3 的 AES 与头部校验
- 接收文件落在 `Documents/Received`，在「文件」App 里可见
- 深色界面，中文

## 与「系统级 VPN 版」的区别

| | 本版本（房间代理） | 系统级 VPN 版 |
|---|---|---|
| 其他 App 能否访问 `10.x.0.0/24` | ✅ 需手动设置 SOCKS5 代理 | ✅ 自动全部走隧道 |
| 需要 NetworkExtension entitlement | ❌ 不需要 | ✅ 需要（付费账号） |
| 免费 Apple ID 侧载 | ✅ 可用 | ❌ 签名失败 |
| 跨网络（流量 ↔ 家宽） | ✅ 打洞 / 中继 | ✅ 打洞 / 中继 |
| 切后台是否保持 | ❌ 系统会挂起 App | ✅ 可常驻 |

## 安装（免费 Apple ID 侧载）

1. 从 [Releases](https://github.com/zgs7157/n2n-lan-ios/releases) 下载 `N2NLanShare-unsigned.ipa`（未签名）
2. 用 SideStore / AltStore / Sideloadly 用自己的免费 Apple ID 重签并安装（7 天有效期，过期重签）
3. 首次打开会弹「允许访问本地网络」，必须点允许，否则发现不到设备

## 房间代理怎么用

1. 首页右上角 →「房间代理」，填 8 位房间码（页面会实时显示派生的 community / 网段 / 虚拟 IP）
2. 超级节点默认用内置公共节点，也可自己填
3. 点「连接房间」，日志出现 `engine up: community=… ip=… proxy=127.0.0.1:1080`
4. 点「复制代理地址」，在支持 SOCKS5 的 App / 浏览器里填 `127.0.0.1:1080`
5. 访问房间内设备直接用 IP，例如 `http://10.174.0.1:8080`

## Windows 配套端（局域网互传）

```powershell
pip install cryptography
python companion\windows\n2n_share.py
```

填同一个房间码 → 开启房间 → 两端互相出现在「附近设备」里 → 选文件发送。默认接收目录 `%USERPROFILE%\Downloads\n2n-share`。

## 实现要点（房间代理）

- n2n 引擎只需要 `tuntap_open/read/write/close/get_address` 五个符号，iOS 侧换成「socketpair 唤醒 + 帧队列」的后端：因为上游 `run_edge_loop()` 用 `select()` 等 `device.fd`，纯内存队列会让 select 永不就绪，所以每入队一帧就往 socketpair 写 1 字节，`tuntap_read` 先消费唤醒字节再出队。
- 停引擎不能靠 `tuntap_read` 返回 -1（上游会 sleep(3) + 重新 tuntap_open），改为置 `keep_running=false`，让 select 超时后主循环自然退出。
- lwIP 2.2.0 只编 `src/core` + `src/api`，`LWIP_ARP=0 / LWIP_ETHERNET=0 / LWIP_IPV6=0 / LWIP_DNS=0 / LWIP_SOCKET=0`，以太头由后端补/剥；`MEM_SIZE=512KB`、`TCP_MSS=1200`。
- SOCKS5 监听用真实 BSD socket，每条 CONNECT 用 lwIP `netconn` 连目标；单泵线程 + 100ms recv 超时轮询客户端 fd，避免跨线程并发 netconn。

## 互传协议

```
广播  255.255.255.255:47655  {"m":"beacon","v":1,"rh":"<房间指纹8hex>","id":"<设备id>","nm":"<名字>","pf":"ios|windows","port":<TCP端口>}
帧    uint32 大端长度 + 载荷
握手  明文 JSON: hello / hello_ack（含 base64 X25519 公钥与 16 字节 nonce）
密钥  HKDF-SHA256(ECDH共享, salt=SHA256(房间码)|发起方nonce|响应方nonce, info="N2NLAN-SHARE-V1", 32B)
数据  AES-GCM，每条帧 12 字节随机 nonce + 密文 + 16 字节 tag
消息  meta(文件清单) -> ok/no -> chunk(base64 分片) ... -> fin
```

## 构建

Windows 出不了 iOS 包，用 GitHub Actions 的 `macos-latest` 跑（`macos-14` 在本账号会被取消）：

```bash
brew install xcodegen
xcodegen generate
xcodebuild -project N2NLanShare.xcodeproj -scheme N2NLanShare \
  -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath build CODE_SIGN_IDENTITY="" CODE_SIGNING_REQUIRED=NO CODE_SIGNING_ALLOWED=NO build
```

然后 `Payload/N2NLanShare.app` → zip 成 ipa。`.github/workflows/build-ios.yml` 是这套流程，`release-ios.yml` 在打 `v*` tag 时自动传 Release。

## 许可证

GPL-3.0，与 n2n-lan 其它端保持一致。

## 下载

- 未签名 ipa：[Releases v1.1.0](https://github.com/zgs7157/n2n-lan-ios/releases/download/v1.1.0/N2NLanShare-unsigned.ipa)
- 官网（Cloudflare Pages）：<https://n2n-lan-ios.pages.dev/>
