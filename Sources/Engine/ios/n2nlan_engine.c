/*
 * n2n v3 引擎生命周期封装（iOS 版）
 *
 * 与安卓 JNI 层等价，只是换成普通 C 接口给 Swift 调：
 *   1. 参数校验 + 由房间码派生出的 community/key/ip 传入；
 *   2. edge_init_conf_defaults → edge_init；
 *   3. 挂用户态 tuntap 后端（tuntap_ios.c）；
 *   4. 起用户态协议栈 + 本地 SOCKS5（tun2socks.c）；
 *   5. 起主循环线程 run_edge_loop()。
 *
 * 与安卓的差别：iOS 不需要 VpnService.protect()（我们不接管系统路由，
 * 引擎的 UDP 走系统默认路由即可），所以没有 sock_opened 回调。
 */

#include "n2n.h"
#include "n2nlan_ios.h"

#include <pthread.h>
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <unistd.h>
#include <errno.h>
#include <stdbool.h>

typedef struct {
    n2n_edge_t *eee;
    pthread_t   thread;
    int         started;
    bool        keep_running;
} engine_ctx_t;

extern int  supernode_connect(n2n_edge_t *eee);
extern int  n2nlan_tap_push(const unsigned char *ip, int len);
extern void n2nlan_tap_shutdown(void);
extern int  n2nlan_stack_start(const char *ip, const char *mask, int mtu, int socks_port);
extern void n2nlan_stack_stop(void);

static engine_ctx_t *g_ctx = NULL;
static volatile int  g_running = 0;

static n2nlan_log_cb g_log_cb = NULL;
static int            g_log_pipe[2] = {-1, -1};
static FILE          *g_log_file = NULL;
static pthread_t      g_log_thread;
static volatile int   g_log_running = 0;

void n2nlan_set_log_cb(n2nlan_log_cb cb) {
    g_log_cb = cb;
}

static void *loop_thread(void *arg) {
    engine_ctx_t *ctx = (engine_ctx_t *)arg;
    run_edge_loop(ctx->eee);
    return NULL;
}

static void *log_reader_thread(void *arg) {
    (void)arg;
    char line[1024];
    while (g_log_running && fgets(line, sizeof(line), g_log_file) != NULL) {
        size_t n = strlen(line);
        while (n > 0 && (line[n - 1] == '\n' || line[n - 1] == '\r')) {
            line[--n] = '\0';
        }
        if (n == 0 || g_log_cb == NULL) {
            continue;
        }
        g_log_cb(line);
    }
    return NULL;
}

static void set_err(char *err, size_t errlen, const char *msg) {
    if (err != NULL && errlen > 0) {
        snprintf(err, errlen, "%s", msg);
    }
}

int n2nlan_running(void) {
    return g_running;
}

int n2nlan_start(const char *community,
                 const char *key,
                 const char *ip,
                 const char *mask,
                 int mtu,
                 const char *supernodes,
                 int socks_port,
                 char *err,
                 size_t errlen) {
    if (g_running) {
        set_err(err, errlen, "already running");
        return 1;
    }
    if (community == NULL || key == NULL || ip == NULL || mask == NULL || supernodes == NULL) {
        set_err(err, errlen, "missing argument");
        return 2;
    }

    n2n_edge_conf_t conf;
    int rv = 0;

    setTraceLevel(3);
    edge_init_conf_defaults(&conf);

    strncpy((char *)conf.community_name, community, N2N_COMMUNITY_SIZE - 1);
    conf.community_name[N2N_COMMUNITY_SIZE - 1] = '\0';

    conf.encrypt_key = strdup(key);
    conf.transop_id = N2N_TRANSFORM_ID_AES;
    conf.compression = N2N_COMPRESSION_ID_NONE;
    conf.header_encryption = HEADER_ENCRYPTION_NONE;
    conf.drop_multicast = 0;
    conf.allow_p2p = 1;

    /* supernode 列表：逗号分隔，逐个加入，引擎在候选间自动切换 */
    {
        char sn_buf[512];
        strncpy(sn_buf, supernodes, sizeof(sn_buf) - 1);
        sn_buf[sizeof(sn_buf) - 1] = '\0';
        char *p = sn_buf;
        while (*p != '\0') {
            char *start = p;
            while (*p != '\0' && *p != ',') {
                p++;
            }
            char save = *p;
            *p = '\0';
            while (*start == ' ' || *start == '\t') {
                start++;
            }
            if (*start != '\0') {
                edge_conf_add_supernode(&conf, start);
            }
            if (save == ',') {
                p++;
            }
        }
    }

    if (conf.sn_num == 0) {
        free(conf.encrypt_key);
        set_err(err, errlen, "no supernode configured");
        return 3;
    }
    if (edge_verify_conf(&conf) != 0) {
        free(conf.encrypt_key);
        set_err(err, errlen, "edge_verify_conf failed");
        return 4;
    }

    engine_ctx_t *ctx = (engine_ctx_t *)calloc(1, sizeof(engine_ctx_t));
    if (ctx == NULL) {
        free(conf.encrypt_key);
        set_err(err, errlen, "out of memory");
        return 5;
    }

    ctx->eee = edge_init(&conf, &rv);
    if (ctx->eee == NULL) {
        free(ctx);
        free(conf.encrypt_key);
        set_err(err, errlen, "edge_init failed");
        return 6;
    }

    if (tuntap_open(&ctx->eee->device, "n2n0", "static",
                    (char *)ip, (char *)mask, NULL, mtu, 0) < 0) {
        edge_term(ctx->eee);
        free(ctx);
        free(conf.encrypt_key);
        set_err(err, errlen, "virtual tuntap open failed");
        return 7;
    }

    /* 先起协议栈：引擎开始收包时就有 sink */
    if (n2nlan_stack_start(ip, mask, mtu, socks_port) != 0) {
        tuntap_close(&ctx->eee->device);
        edge_term(ctx->eee);
        free(ctx);
        free(conf.encrypt_key);
        set_err(err, errlen, "user-space stack / socks5 start failed");
        return 8;
    }

    /* 日志管道 → Swift 回调 */
    if (pipe(g_log_pipe) == 0) {
        g_log_file = fdopen(g_log_pipe[0], "r");
        if (g_log_file != NULL) {
            FILE *w = fdopen(g_log_pipe[1], "w");
            if (w != NULL) {
                setTraceFile(w);
                g_log_running = 1;
                pthread_create(&g_log_thread, NULL, log_reader_thread, NULL);
            }
        }
    }

    /* 主动建一次主 UDP socket，和安卓版保持一致（避免首包落到 -1 上白等） */
    supernode_connect(ctx->eee);

    ctx->keep_running = true;
    ctx->eee->keep_running = &ctx->keep_running;

    if (pthread_create(&ctx->thread, NULL, loop_thread, ctx) != 0) {
        n2nlan_stack_stop();
        tuntap_close(&ctx->eee->device);
        edge_term(ctx->eee);
        free(ctx);
        free(conf.encrypt_key);
        set_err(err, errlen, "engine thread create failed");
        return 9;
    }
    ctx->started = 1;
    g_ctx = ctx;
    g_running = 1;

    traceEvent(TRACE_NORMAL, "n2n engine started: community=%s ip=%s mtu=%d", community, ip, mtu);

    free(conf.encrypt_key);
    return 0;
}

void n2nlan_stop(void) {
    if (!g_running || g_ctx == NULL) {
        return;
    }
    engine_ctx_t *ctx = g_ctx;
    g_ctx = NULL;
    g_running = 0;

    /* 主循环 select 超时最长几秒，置 false 后等它自己退出，不走 read 错误分支 */
    ctx->keep_running = false;
    if (ctx->started) {
        pthread_join(ctx->thread, NULL);
        ctx->started = 0;
    }

    n2nlan_stack_stop();
    if (ctx->eee != NULL) {
        tuntap_close(&ctx->eee->device);
        edge_term(ctx->eee);
        ctx->eee = NULL;
    }
    n2nlan_tap_shutdown();

    g_log_running = 0;
    if (g_log_pipe[1] >= 0) {
        shutdown(g_log_pipe[1], SHUT_WR);
    }
    if (g_log_file != NULL) {
        fclose(g_log_file);
        g_log_file = NULL;
    }
    if (g_log_pipe[0] >= 0) {
        close(g_log_pipe[0]);
        g_log_pipe[0] = -1;
    }
    free(ctx);
}
