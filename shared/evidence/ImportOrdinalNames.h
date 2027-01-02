#pragma once

// ============================================================
// ImportOrdinalNames.h
// 作用：把按序号导入的系统函数换成名字，计算导入表哈希（imphash）时使用。
// 公开情报库里的 imphash 都按名字计算，不换算就对不上。
// ============================================================

#include <cstdint>
#include <string_view>

namespace Ksword::Evidence
{
    // ImportOrdinalName：查序号对应的函数名。
    // 传入 lowerDll：小写的 DLL 文件名，例如 ws2_32.dll；ordinal：导入序号。传出：函数名，没有收录时为空。
    std::string_view ImportOrdinalName(std::string_view lowerDll, std::uint16_t ordinal);
}
