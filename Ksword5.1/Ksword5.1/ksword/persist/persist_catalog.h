#pragma once

// ============================================================
// ksword/persist/persist_catalog.h
// 命名空间：ks::persist
// 作用：
// - 编译期清单：KSword 可能写在本机的全部持久化内容；
// - 持久化内容管理器只处理清单里的位置，不做任何按名字猜测的扫描；
// - 实现分两个文件：persist_catalog.cpp（主程序设置、配置、布局、日志、缓存、转储、临时文件）、
//   persist_catalog_system.cpp（注册表、证书、服务、系统设置、驱动、兄弟程序、空父级）。
// ============================================================

#include "persist_types.h"

#include <string_view>
#include <vector>

namespace ks::persist
{
    // Catalog 作用：返回全部清单定义，顺序即界面默认顺序（按 Category 分组）。
    // 调用方式：const auto& entries = ks::persist::Catalog(); 任意线程可调用。
    // 传入：无。传出：静态表的只读引用，进程生命周期内有效、内容不变。
    const std::vector<EntryDef>& Catalog();

    // FindEntry 作用：按稳定 ID 查找清单定义。
    // 调用方式：const EntryDef* entry = ks::persist::FindEntry(target.entryId);
    // 传入：id 为清单 ID（区分大小写）。传出：找到时返回指向静态表的指针，找不到返回 nullptr。
    const EntryDef* FindEntry(std::string_view id);

    namespace detail
    {
        // AppendMainCatalogEntries 作用：追加主程序设置、配置、布局、日志、缓存、转储、临时文件条目。
        // 调用方式：只由 Catalog() 首次构造静态表时调用；实现在 persist_catalog.cpp。
        // 传入：entries 为非空输出表。传出：无返回值，条目按源码顺序追加到末尾。
        void AppendMainCatalogEntries(std::vector<EntryDef>* entries);

        // AppendSystemCatalogEntries 作用：追加注册表、证书、服务、系统设置、驱动、兄弟程序、自启与空父级条目。
        // 调用方式：只由 Catalog() 首次构造静态表时调用；实现在 persist_catalog_system.cpp。
        // 传入：entries 为非空输出表。传出：无返回值，条目按源码顺序追加到末尾。
        // 说明：Catalog() 追加两部分后按 Category 做稳定排序，同类别内保持源码顺序。
        void AppendSystemCatalogEntries(std::vector<EntryDef>* entries);
    }
}
