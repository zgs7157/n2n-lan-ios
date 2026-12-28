#ifndef N2NLAN_IOS_H
#define N2NLAN_IOS_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* 日志回调：一行一条，主线程外的引擎线程也会调用 */
typedef void (*n2nlan_log_cb)(const char *line);

/*
 * 启动引擎 + 用户态协议栈 + 本地 SOCKS5。
 * 返回 0 成功，非 0 失败并把原因写进 err。
 */
int n2nlan_start(const char *community,
                 const char *key,
                 const char *ip,
                 const char *mask,
                 int mtu,
                 const char *supernodes,
                 int socks_port,
                 char *err,
                 size_t errlen);

void n2nlan_stop(void);
int n2nlan_running(void);
int n2nlan_socks_port(void);
void n2nlan_set_log_cb(n2nlan_log_cb cb);

/* 用户态协议栈 + 本地代理（一般由 n2nlan_start 内部调用） */
int n2nlan_stack_start(const char *ip, const char *mask, int mtu, int socks_port);
void n2nlan_stack_stop(void);

#ifdef __cplusplus
}
#endif

#endif
