/*
 * iOS 用户态 tuntap 后端（替代上游 tuntap_linux.c / tuntap_osx.c）
 *
 * 与安卓版思路一致：上游 edge 主循环只认 tuntap_open/read/write/close/get_address
 * 五个符号。这里不打开任何设备节点，改用「socketpair 唤醒 + 帧队列」：
 *   - 用户态协议栈（lwIP）要发的 IP 包 → n2nlan_tap_push() 入队，
 *     同时往 socketpair 写 1 字节，让主循环的 select() 立刻醒来；
 *   - tuntap_read 先收掉那 1 字节，再从队列取出以太帧交给上游；
 *   - tuntap_write 剥掉以太头，把纯 IP 包交给回调（送进 lwIP）。
 *
 * 之所以要 socketpair：上游 run_edge_loop() 的 select() 会监听
 * eee->device.fd，纯内存队列没有 fd，select 永远不会就绪、read 也就永远不被调用。
 *
 * 上游走二层 TAP（14 字节以太头），房间同一 /24，目的 MAC 一律广播，
 * 由 n2n 引擎按已知 peer 发出去，对端剥头后注入自己的协议栈。
 */

#include "n2n.h"

#ifdef _WIN32
#error "this backend is for iOS/POSIX only"
#endif

#include <pthread.h>
#include <string.h>
#include <unistd.h>
#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <arpa/inet.h>
#include <sys/socket.h>

#define FRAME_MAX   1700
#define QUEUE_LEN   128

typedef struct {
    int len;
    unsigned char data[FRAME_MAX];
} frame_t;

static frame_t g_q[QUEUE_LEN];
static int g_head = 0;
static int g_tail = 0;
static int g_count = 0;
static pthread_mutex_t g_mu = PTHREAD_MUTEX_INITIALIZER;

static int g_wake[2] = {-1, -1};   /* [0] 读端给 select，[1] 写端用于唤醒 */
static volatile int g_open = 0;

static unsigned char g_mac[ETH_ADDR_LEN];
static void (*g_inbound)(const unsigned char *ip, int len) = NULL;

void n2nlan_tap_set_inbound(void (*cb)(const unsigned char *ip, int len)) {
    g_inbound = cb;
}

/* 入队一帧并发一次唤醒字节；失败则丢弃，保持「帧数 == 唤醒字节数」 */
int n2nlan_tap_push(const unsigned char *ip, int len) {
    if (!g_open || ip == NULL || len <= 0 || len > FRAME_MAX - ETH_FRAMESIZE) {
        return -1;
    }
    pthread_mutex_lock(&g_mu);
    if (g_count == QUEUE_LEN) {
        pthread_mutex_unlock(&g_mu);
        return -1;
    }
    frame_t *f = &g_q[g_tail];
    ether_hdr_t *eh = (ether_hdr_t *)f->data;
    memset(eh->dhost, 0xff, ETH_ADDR_LEN);
    memcpy(eh->shost, g_mac, ETH_ADDR_LEN);
    eh->type = htons(0x0800);
    memcpy(f->data + ETH_FRAMESIZE, ip, (size_t)len);
    f->len = ETH_FRAMESIZE + len;
    g_tail = (g_tail + 1) % QUEUE_LEN;
    g_count++;

    unsigned char one = 1;
    ssize_t w = write(g_wake[1], &one, 1);
    if (w != 1) {
        /* 唤醒缓冲满了（实际上意味着主循环没在跑）：回滚这一帧 */
        g_tail = (g_tail + QUEUE_LEN - 1) % QUEUE_LEN;
        g_count--;
        pthread_mutex_unlock(&g_mu);
        return -1;
    }
    pthread_mutex_unlock(&g_mu);
    return 0;
}

int tuntap_open(tuntap_dev *device,
                char *dev,
                const char *address_mode,
                char *device_ip,
                char *device_mask,
                const char *device_mac,
                int mtu,
                int metric) {
    (void)address_mode;
    (void)metric;

    memset(device, 0, sizeof(*device));

    if (g_wake[0] < 0) {
        if (socketpair(AF_UNIX, SOCK_DGRAM, 0, g_wake) != 0) {
            traceEvent(TRACE_ERROR, "ios tuntap: socketpair failed (%s)", strerror(errno));
            return -1;
        }
        fcntl(g_wake[0], F_SETFL, O_NONBLOCK);
        fcntl(g_wake[1], F_SETFL, O_NONBLOCK);
    }

    device->fd = g_wake[0];
    device->mtu = (uint16_t)mtu;

    if (device_ip && device_ip[0]) {
        device->ip_addr = inet_addr(device_ip);
    }
    if (device_mask && device_mask[0]) {
        device->device_mask = inet_addr(device_mask);
    }

    if (device_mac && device_mac[0]) {
        str2mac(device->mac_addr, device_mac);
    } else {
        memrnd(device->mac_addr, N2N_MAC_SIZE);
        device->mac_addr[0] &= (uint8_t)~0x01;
        device->mac_addr[0] |= 0x02;
    }
    memcpy(g_mac, device->mac_addr, ETH_ADDR_LEN);

    if (dev && dev[0]) {
        strncpy(device->dev_name, dev, N2N_IFNAMSIZ - 1);
    } else {
        strncpy(device->dev_name, "n2n0", N2N_IFNAMSIZ - 1);
    }
    device->dev_name[N2N_IFNAMSIZ - 1] = '\0';

    pthread_mutex_lock(&g_mu);
    g_head = g_tail = g_count = 0;
    g_open = 1;
    /* 清掉可能残留的唤醒字节 */
    unsigned char drain[64];
    while (read(g_wake[0], drain, sizeof(drain)) > 0) { }
    pthread_mutex_unlock(&g_mu);

    traceEvent(TRACE_NORMAL, "ios tuntap: virtual dev %s mtu=%d", device->dev_name, mtu);
    return device->fd;
}

int tuntap_read(struct tuntap_dev *tuntap, unsigned char *buf, int len) {
    (void)tuntap;
    if (!g_open) {
        return -1;
    }

    /* 消费一次唤醒字节（select 已确认可读，这里最多短暂阻塞） */
    unsigned char one;
    while (read(g_wake[0], &one, 1) < 0) {
        if (errno == EAGAIN) {
            usleep(1000);
        } else {
            return -1;
        }
        if (!g_open) {
            return -1;
        }
    }

    pthread_mutex_lock(&g_mu);
    if (g_count == 0) {
        pthread_mutex_unlock(&g_mu);
        return -1;
    }
    frame_t *f = &g_q[g_head];
    int n = f->len;
    if (n > len) {
        n = len;
    }
    memcpy(buf, f->data, (size_t)n);
    g_head = (g_head + 1) % QUEUE_LEN;
    g_count--;
    pthread_mutex_unlock(&g_mu);
    return n;
}

int tuntap_write(struct tuntap_dev *tuntap, unsigned char *buf, int len) {
    if (len < ETH_FRAMESIZE) {
        return -1;
    }
    ether_hdr_t *eh = (ether_hdr_t *)buf;
    const uint16_t type = ntohs(eh->type);
    if (type == 0x0800 && g_inbound != NULL) {
        g_inbound(buf + ETH_FRAMESIZE, len - ETH_FRAMESIZE);
    }
    (void)tuntap;
    return len;
}

void tuntap_close(struct tuntap_dev *tuntap) {
    g_open = 0;
    if (tuntap) {
        tuntap->fd = -1;
    }
}

void tuntap_get_address(struct tuntap_dev *tuntap) {
    /* 地址在 tuntap_open 里已按入参设定，用户态没有内核接口可查 */
    (void)tuntap;
}

void n2nlan_tap_shutdown(void) {
    g_open = 0;
    if (g_wake[0] >= 0) {
        close(g_wake[0]);
        g_wake[0] = -1;
    }
    if (g_wake[1] >= 0) {
        close(g_wake[1]);
        g_wake[1] = -1;
    }
}
