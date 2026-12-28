# n2n LAN 互传 · iOS 免 root 版

iPhone 和电脑/别的手机在同一个局域网里，用同一串 8 位房间码就能互相发现、互传文件。

**这一版有意不用 NetworkExtension。** 原因很实在：iOS 上的「VPN 模式」（`NEPacketTunnelProvider`）必须用付费 Apple Developer 账号签名，免费 Apple ID 侧载拿不到 `Network Extensions` / `Personal VPN` 这两项 capability。而这个版本只做「在本 App 内跟同一个房间的设备互传文件」，用普通的 UDP 广播发现 + TCP 传输就够了，免费账号签名后能正常跑。

## 功能

- 8 位房间码配对：和电脑端/安卓端同一套字母表，不含容易看错的 `0 1 I O`
- 局域网自动发现：UDP 广播心跳（不申请 multicast entitlement，组播才需要）
- 端到端加密：X25519 临时密钥协商 + HKDF-SHA256 派生会话密钥 + AES-GCM 分片加密；房间码当口令，广播里只有 4 字节指纹
- 文件互传：48 KB 分片、实时进度、接收方先确认再落盘
- 接收的文件存到 App 的 `Documents/Received`，已在「文件」App 里可见（`UIFileSharingEnabled`）
- 深色界面，中文

## 与「VPN 模式」的区别（重要）

| | 本版本（应用内互传） | 完整 VPN 版（未做） |
|---|---|---|
| 手机上的其他 App 能否访问 `10.x.0.0/24` | ❌ 只有本 App 能收发文件 | ✅ 系统级隧道 |
| 需要 NetworkExtension entitlement | ❌ 不需要 | ✅ 需要，且必须付费账号 |
| 免费 Apple ID 侧载 | ✅ 可用 | ❌ 签名失败 |
| 跨网络（一个在流量、一个在家宽） | ❌ 仅同局域网 | ✅ 可打洞/中继 |

## 安装（免费 Apple ID 侧载）

1. 从 [Releases](https://github.com/zgs7157/n2n-lan-ios/releases) 下载 `N2NLanShare-unsigned.ipa`（未签名）
2. 用 SideStore / AltStore / Sideloadly 用自己的免费 Apple ID 重签并安装（7 天有效期，过期重签）
3. 首次打开会弹「允许访问本地网络」，必须点允许，否则发现不到设备

## Windows 配套端

```powershell
pip install cryptography
python companion\windows\n2n_share.py
```

填同一个房间码 → 开启房间 → 两端互相出现在「附近设备」里 → 选文件发送。默认接收目录 `%USERPROFILE%\Downloads\n2n-share`。

## 协议

```
广播  255.255.255.255:47655  {"m":"beacon","v":1,"rh":"<房间指纹8hex>","id":"<设备id>","nm":"<名字>","pf":"ios|windows","port":<TCP端口>}
帧    uint32 大端长度 + 载荷
握手  明文 JSON: hello / hello_ack（含 base64 X25519 公钥与 16 字节 nonce）
密钥  HKDF-SHA256(ECDH共享, salt=SHA256(房间码)|发起方nonce|响应方nonce, info="N2NLAN-SHARE-V1", 32B)
数据  AES-GCM，每条帧 12 字节随机 nonce + 密文 + 16 字节 tag
消息  meta(文件清单) -> ok/no -> chunk(base64 分片) ... -> fin
```

## 构建

Windows 出不了 iOS 包，用 GitHub Actions 的 `macos-14` 跑：

```bash
brew install xcodegen
xcodegen generate
xcodebuild -project N2NLanShare.xcodeproj -scheme N2NLanShare \
  -configuration Release -sdk iphoneos -destination 'generic/platform=iOS' \
  -derivedDataPath build CODE_SIGNING_ALLOWED=NO build
```

然后 `Payload/N2NLanShare.app` → zip 成 ipa。仓库里 `.github/workflows/build-ios.yml` 已经是这套流程，打 `v*` tag 会自动传 Release。

## 许可证

GPL-3.0，与 n2n-lan 其它端保持一致。

## 下载

- 未签名 ipa：[Releases v1.0.0](https://github.com/zgs7157/n2n-lan-ios/releases/download/v1.0.0/N2NLanShare-unsigned.ipa)
- 官网（Cloudflare Pages）：<https://n2n-lan-ios.pages.dev/>
