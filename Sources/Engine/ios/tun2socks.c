/*
 * 用户态协议栈 + 本地 SOCKS5 代理
 *
 * 结构（对应方案二：n2n 引擎 + 用户态 TCP/IP 栈 + 本地代理端口）：
 *
 *   App（或别的 App 配了代理）--TCP--> 127.0.0.1:<port>  [BSD socket]
 *        │  每个 CONNECT 开一条 lwIP netconn
 *        ▼
 *   lwIP（本文件）──IP 包──> tuntap_ios 队列 ──> n2n 引擎 ──> 房间里的对端
 *        ▲                                          │
 *        └──────────── 对端回来的 IP 包 ─────────────┘
 *
 * iOS 侧不碰 NEPacketTunnelProvider：这里没有 tun 设备，也没有系统路由，
 * 只有一条"本地代理 → 用户态栈 → 房间"的通路，因此免费 Apple ID 也能签。
 */

#include "lwip/opt.h"
#include "lwip/tcpip.h"
#include "lwip/netif.h"
#include "lwip/ip.h"
#include "lwip/ip_addr.h"
#include "lwip/pbuf.h"
#include "lwip/api.h"
#include "lwip/err.h"

#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <unistd.h>
#include <errno.h>
#include <pthread.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <poll.h>

extern int n2nlan_tap_push(const unsigned char *ip, int len);
extern void n2nlan_tap_set_inbound(void (*cb)(const unsigned char *ip, int len));

static struct netif g_netif;
static volatile int g_up = 0;
static int g_listen_fd = -1;
static int g_port = 0;
static pthread_t g_accept_thread;
static volatile int g_accept_running = 0;

/* ------------------------------------------------------------------ netif */

static err_t ios_netif_output(struct netif *netif, struct pbuf *p, const ip4_addr_t *ipaddr) {
    (void)netif;
    (void)ipaddr;
    unsigned char buf[1600];
    if (p->tot_len > sizeof(buf)) {
        return ERR_BUF;
    }
    if (pbuf_copy_partial(p, buf, p->tot_len, 0) != p->tot_len) {
        return ERR_BUF;
    }
    return n2nlan_tap_push(buf, (int)p->tot_len) == 0 ? ERR_OK : ERR_IF;
}

static err_t ios_netif_init(struct netif *netif) {
    netif->name[0] = 'n';
    netif->name[1] = '2';
    netif->name[2] = 'n';
    netif->name[3] = '0';
    netif->output = ios_netif_output;
    netif->mtu = 1200;
    netif->flags |= NETIF_FLAG_UP | NETIF_FLAG_LINK_UP;
    return ERR_OK;
}

/* 引擎收到的 IP 包 → 塞进 lwIP */
static void ios_lwip_input(const unsigned char *ip, int len) {
    if (!g_up || ip == NULL || len <= 0) {
        return;
    }
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)len, PBUF_POOL);
    if (p == NULL) {
        return;
    }
    if (pbuf_take(p, ip, (u16_t)len) != ERR_OK) {
        pbuf_free(p);
        return;
    }
    if (tcpip_input(p, &g_netif) != ERR_OK) {
        pbuf_free(p);
    }
}

/* ------------------------------------------------------------------ socks5 */

static int io_read_full(int fd, void *buf, size_t n) {
    unsigned char *p = (unsigned char *)buf;
    size_t got = 0;
    while (got < n) {
        ssize_t r = recv(fd, p + got, n - got, 0);
        if (r > 0) {
            got += (size_t)r;
        } else if (r == 0) {
            return -1;
        } else if (errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static int io_write_full(int fd, const void *buf, size_t n) {
    const unsigned char *p = (const unsigned char *)buf;
    size_t sent = 0;
    while (sent < n) {
        ssize_t r = send(fd, p + sent, n - sent, 0);
        if (r > 0) {
            sent += (size_t)r;
        } else if (r < 0 && errno == EINTR) {
            continue;
        } else {
            return -1;
        }
    }
    return 0;
}

static void socks_reply(int fd, unsigned char code) {
    unsigned char r[10] = {5, code, 0, 1, 0, 0, 0, 0, 0, 0};
    io_write_full(fd, r, sizeof(r));
}

typedef struct {
    int fd;
} conn_arg_t;

static void *socks_conn(void *arg) {
    conn_arg_t *ca = (conn_arg_t *)arg;
    int fd = ca->fd;
    free(ca);

    unsigned char hdr[2];
    struct netconn *nc = NULL;
    struct netbuf *nb = NULL;

    /* 方法协商：只支持 0x00（无认证） */
    if (io_read_full(fd, hdr, 2) != 0 || hdr[0] != 5) {
        goto done;
    }
    unsigned char nm = hdr[1];
    unsigned char methods[32];
    if (nm == 0 || nm > sizeof(methods) || io_read_full(fd, methods, nm) != 0) {
        goto done;
    }
    {
        unsigned char r[2] = {5, 0x00};
        if (io_write_full(fd, r, 2) != 0) {
            goto done;
        }
    }

    /* 请求：VER CMD RSV ATYP */
    unsigned char req[4];
    if (io_read_full(fd, req, 4) != 0) {
        goto done;
    }
    if (req[0] != 5 || req[1] != 0x01) {
        socks_reply(fd, 0x07); /* 只支持 CONNECT */
        goto done;
    }

    unsigned char ipbytes[4];
    char domain[256];
    domain[0] = '\0';
    unsigned char portb[2];

    if (req[3] == 0x01) {
        if (io_read_full(fd, ipbytes, 4) != 0) goto done;
    } else if (req[3] == 0x03) {
        unsigned char dl = 0;
        if (io_read_full(fd, &dl, 1) != 0) goto done;
        if (dl == 0 || io_read_full(fd, domain, dl) != 0) goto done;
        domain[dl] = '\0';
        socks_reply(fd, 0x08); /* 房间内没有 DNS，只接受 IP 目标 */
        goto done;
    } else {
        socks_reply(fd, 0x08);
        goto done;
    }
    if (io_read_full(fd, portb, 2) != 0) goto done;
    int port = (portb[0] << 8) | portb[1];
    if (port <= 0) {
        socks_reply(fd, 0x01);
        goto done;
    }

    ip_addr_t dst;
    IP_ADDR4(&dst, ipbytes[0], ipbytes[1], ipbytes[2], ipbytes[3]);

    nc = netconn_new(NETCONN_TCP);
    if (nc == NULL) {
        socks_reply(fd, 0x01);
        goto done;
    }
    if (netconn_connect(nc, &dst, (u16_t)port) != ERR_OK) {
        socks_reply(fd, 0x05);
        goto done;
    }
    socks_reply(fd, 0x00);

    netconn_set_recvtimeout(nc, 100);

    int client_open = 1;
    int idle = 0;
    while (1) {
        /* 对端 → 客户端 */
        if (nc != NULL) {
            err_t er = netconn_recv(nc, &nb);
            if (er == ERR_OK && nb != NULL) {
                void *data;
                u16_t len;
                netbuf_data(nb, &data, &len);
                if (len > 0 && io_write_full(fd, data, len) != 0) {
                    netbuf_delete(nb);
                    break;
                }
                netbuf_delete(nb);
                nb = NULL;
            } else if (er == ERR_CLSD || er == ERR_RST || er == ERR_ABRT) {
                break;
            }
        }

        /* 客户端 → 对端 */
        if (client_open) {
            struct pollfd pfd = {fd, POLLIN, 0};
            int pr = poll(&pfd, 1, 0);
            if (pr > 0 && (pfd.revents & POLLIN)) {
                unsigned char buf[4096];
                ssize_t r = recv(fd, buf, sizeof(buf), 0);
                if (r > 0) {
                    if (netconn_write(nc, buf, (size_t)r, NETCONN_COPY) != ERR_OK) {
                        break;
                    }
                } else if (r == 0) {
                    client_open = 0;
                    netconn_shutdown(nc, 0, 1);
                } else if (errno != EINTR && errno != EAGAIN) {
                    break;
                }
            } else if (pr > 0 && (pfd.revents & (POLLERR | POLLHUP))) {
                client_open = 0;
                netconn_shutdown(nc, 0, 1);
            }
        } else {
            /* 客户端已半关：等对端收尾，最多再等 3 秒 */
            if (++idle > 30) break;
        }
    }

done:
    if (nc != NULL) {
        netconn_close(nc);
        netconn_delete(nc);
    }
    if (fd >= 0) {
        close(fd);
    }
    return NULL;
}

static void *socks_accept(void *arg) {
    (void)arg;
    while (g_accept_running) {
        struct sockaddr_in ca;
        socklen_t cl = sizeof(ca);
        int fd = accept(g_listen_fd, (struct sockaddr *)&ca, &cl);
        if (fd < 0) {
            if (!g_accept_running) break;
            if (errno == EINTR) continue;
            usleep(50 * 1000);
            continue;
        }
        conn_arg_t *arg2 = (conn_arg_t *)malloc(sizeof(conn_arg_t));
        if (arg2 == NULL) {
            close(fd);
            continue;
        }
        arg2->fd = fd;
        pthread_t th;
        if (pthread_create(&th, NULL, socks_conn, arg2) != 0) {
            close(fd);
            free(arg2);
            continue;
        }
        pthread_detach(th);
    }
    return NULL;
}

static int socks_start(int port) {
    int fd = socket(AF_INET, SOCK_STREAM, 0);
    if (fd < 0) return -1;
    int on = 1;
    setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &on, sizeof(on));

    struct sockaddr_in a;
    memset(&a, 0, sizeof(a));
    a.sin_family = AF_INET;
    a.sin_port = htons((uint16_t)port);
    a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (bind(fd, (struct sockaddr *)&a, sizeof(a)) != 0) {
        close(fd);
        return -1;
    }
    if (listen(fd, 16) != 0) {
        close(fd);
        return -1;
    }
    g_listen_fd = fd;
    g_port = port;
    g_accept_running = 1;
    if (pthread_create(&g_accept_thread, NULL, socks_accept, NULL) != 0) {
        g_accept_running = 0;
        close(fd);
        g_listen_fd = -1;
        return -1;
    }
    return 0;
}

static void socks_stop(void) {
    g_accept_running = 0;
    if (g_listen_fd >= 0) {
        shutdown(g_listen_fd, SHUT_RDWR);
        close(g_listen_fd);
        g_listen_fd = -1;
    }
    pthread_join(g_accept_thread, NULL);
    g_port = 0;
}

/* ------------------------------------------------------------------ 对外 */

int n2nlan_socks_port(void) {
    return g_port;
}

/*
 * 启动用户态栈与代理。ip/mask 形如 "10.x.0.2" / "255.255.255.0"。
 * mtu 为 overlay 的帧 MTU（默认 1290），netif 实际 MTU 扣掉以太头。
 */
int n2nlan_stack_start(const char *ip, const char *mask, int mtu, int socks_port) {
    if (g_up) {
        return 0;
    }

    ip4_addr_t a, m;
    if (ip == NULL || mask == NULL) return -1;
    if (!ip4addr_aton(ip, &a) || !ip4addr_aton(mask, &m)) {
        return -1;
    }

    tcpip_init(NULL, NULL);

    if (netif_add(&g_netif, &a, &m, NULL, NULL, ios_netif_init, ip_input) == NULL) {
        return -1;
    }
    g_netif.mtu = (u16_t)((mtu > 200 && mtu < 1600) ? (mtu - 16) : 1274);
    netif_set_default(&g_netif);
    netif_set_up(&g_netif);
    netif_set_link_up(&g_netif);

    n2nlan_tap_set_inbound(ios_lwip_input);

    if (socks_port > 0 && socks_start(socks_port) != 0) {
        netif_remove(&g_netif);
        return -1;
    }

    g_up = 1;
    return 0;
}

void n2nlan_stack_stop(void) {
    if (!g_up) {
        return;
    }
    socks_stop();
    g_up = 0;
    n2nlan_tap_set_inbound(NULL);
    netif_set_link_down(&g_netif);
    netif_set_down(&g_netif);
    netif_remove(&g_netif);
}
