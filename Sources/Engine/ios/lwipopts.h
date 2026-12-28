/*
 * lwIP 配置：iOS 用户态协议栈（承接 SOCKS5 客户端的连接，走 n2n 房间）
 *
 * 关键取向：
 *   - 只做 IPv4；房间 overlay 是 10.x.0.0/24
 *   - 关闭 ARP/以太网：netif 输出直接拿 IP 包，以太头由 tuntap_ios 补
 *   - 关闭 DHCP/DNS：房间内没有网关与 DNS，只支持 IP:port 目标
 *   - 保留 netconn API（给 SOCKS5 桥接用），不用 lwIP 自带 socket API
 */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

#define NO_SYS                      0
#define SYS_LIGHTWEIGHT_PROT        1
#define LWIP_NETCONN                1
#define LWIP_SOCKET                 0
#define LWIP_NETIF_API              0

#define LWIP_IPV4                   1
#define LWIP_IPV6                   0
#define LWIP_ARP                    0
#define LWIP_ETHERNET               0
#define LWIP_DHCP                   0
#define LWIP_AUTOIP                 0
#define LWIP_DNS                    0
#define LWIP_ICMP                   1
#define LWIP_RAW                    0
#define LWIP_UDP                    1
#define LWIP_TCP                    1
#define LWIP_TCP_KEEPALIVE          1

#define MEM_LIBC_MALLOC             0
#define MEMP_MEM_MALLOC             0
#define MEM_ALIGNMENT               4
#define MEM_SIZE                    (512 * 1024)

#define MEMP_NUM_PBUF               64
#define MEMP_NUM_TCP_PCB            32
#define MEMP_NUM_TCP_PCB_LISTEN     8
#define MEMP_NUM_TCP_SEG            96
#define MEMP_NUM_NETBUF             64
#define MEMP_NUM_NETCONN            48
#define PBUF_POOL_SIZE              128
#define PBUF_POOL_BUFSIZE           1600

#define TCP_MSS                     1200
#define TCP_WND                     (8 * TCP_MSS)
#define TCP_SND_BUF                 (8 * TCP_MSS)
#define TCP_SND_QUEUELEN            ((4 * TCP_SND_BUF) / TCP_MSS)

#define LWIP_SO_RCVTIMEO            1
#define LWIP_SO_RCVBUF              1
#define LWIP_NETIF_HOSTNAME         1
#define LWIP_NETIF_TX_SINGLE_PBUF   1
#define LWIP_STATS                  0
#define LWIP_DEBUG                  0
#define LWIP_CHKSUM_ALGORITHM       3
#define LWIP_NETIF_LOOPBACK         0
#define LWIP_TCPIP_TIMEOUT          0
#define LWIP_NETIF_STATUS_CALLBACK  0
#define LWIP_NETIF_LINK_CALLBACK    0

#endif
