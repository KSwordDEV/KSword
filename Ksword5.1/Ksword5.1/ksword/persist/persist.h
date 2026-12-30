#pragma once

// ============================================================
// ksword/persist/persist.h
// 命名空间：ks::persist
// 作用：
// - 持久化内容管理器后端的聚合头，按依赖顺序包含下列头文件；
// - 由 ksword/ksword.h 末尾包含，业务代码经 Framework.h -> Ksword.h 引入；
// - 后端只依赖 Win32 与标准库，不依赖 Qt。
// ============================================================

// 数据类型：枚举、标志位、清单定义、检查与删除的请求和结果。
#include "persist_types.h"

// 编译期清单：Catalog() / FindEntry()。
#include "persist_catalog.h"

// 位置解析：根目录、模板、通配匹配、重解析点与空父级清理。
#include "persist_locate.h"

// 只读检查：文件、注册表、进程、服务、证书、ETW、计划任务、防火墙、附加判定。
#include "persist_probe.h"

// 检查流程：Scan() 与删除资格判断。
#include "persist_scan.h"

// 删除：Remove() 与退出阶段辅助判断。
#include "persist_remove.h"

// 退出时删除：内存队列与 main() 里的 RAII 守卫。
#include "persist_exit_queue.h"
