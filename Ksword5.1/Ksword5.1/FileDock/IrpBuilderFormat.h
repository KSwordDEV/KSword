#pragma once

// ============================================================
// IrpBuilderFormat.h
// 作用：IRP 构造页的格式化与解析工具（不含任何控件）：
// 1) 请求类型、NTSTATUS、内核地址、协议状态与执行阶段的显示文字；
// 2) 控制码（CTL_CODE）拆解：设备类型、功能号、访问要求、缓冲方式，
//    位定义与内核页“IOCTLS 解码”一致；
// 3) 十六进制输入解析、输出数据十六进制转储、Win32 路径到 NT 路径的转换。
//
// 线程约定：formatHexDump / toNtPath / decodeControlCode / statusHex / pointerHex 只用 QString，
// 可在后台线程调用；带“Text”后缀、会查当前语言的函数只能在界面线程调用。
// ============================================================

#include <QString>
#include <QtGlobal>

#include <cstdint>
#include <vector>

namespace ks::file::irp
{
    // majorDisplayText：把主功能码格式化为“0x03  IRP_MJ_READ”，越界时显示“0x..  未知”。
    // 输入：major 主功能码。输出：已按当前语言渲染的文字（界面线程调用）。
    QString majorDisplayText(int major);

    // statusHex：NTSTATUS 固定格式化为 0x + 八位大写十六进制。
    QString statusHex(long statusValue);
    // ntStatusName：常见 NTSTATUS 的符号名（如 STATUS_ACCESS_DENIED）；未收录返回空串。
    QString ntStatusName(long statusValue);
    // ntStatusDisplay：“0xC0000022 STATUS_ACCESS_DENIED”；未收录时只显示十六进制。
    QString ntStatusDisplay(long statusValue);
    // pointerHex：内核地址格式化为 0x + 十六位十六进制，0 显示为“-”。
    QString pointerHex(std::uint64_t addressValue);

    // protocolStatusText：把 KSWORD_ARK_FILE_IRP_STATUS_* 翻译为当前语言的结论文字（界面线程调用）。
    QString protocolStatusText(std::uint32_t statusValue);
    // stageText：把 KSWORD_ARK_FILE_IRP_STAGE_* 位图展开为“CREATE / 目标请求 / …”（界面线程调用）。
    QString stageText(std::uint32_t stageFlags);

    // ControlCodeParts：CTL_CODE 的四个位段与两个标记位。
    struct ControlCodeParts
    {
        quint32 deviceType = 0; // deviceType：bit 16-31 设备类型。
        quint32 access = 0;     // access：bit 14-15 访问要求（FILE_*_ACCESS）。
        quint32 function = 0;   // function：bit 2-13 功能号。
        quint32 method = 0;     // method：bit 0-1 缓冲方式（METHOD_*）。
        bool common = false;    // common：bit 31，厂商自定义设备类型标记。
        bool custom = false;    // custom：bit 13，厂商自定义功能号标记。
    };
    // decodeControlCode：按 CTL_CODE 宏拆解 32 位控制码。
    ControlCodeParts decodeControlCode(quint32 controlCode);
    // controlCodeAccessName / controlCodeMethodName：访问要求与缓冲方式的 WDK 常量名。
    QString controlCodeAccessName(quint32 accessValue);
    QString controlCodeMethodName(quint32 methodValue);
    // controlCodeSummaryText：“设备 0x0009 · 功能 0x010 · FILE_ANY_ACCESS · METHOD_BUFFERED”（界面线程调用）。
    QString controlCodeSummaryText(quint32 controlCode);

    // parseHexPayload：解析十六进制输入；空白、逗号、短横线被忽略，允许整体带 0x 前缀。
    // 输入：text 原文。输出：bytesOut 解析结果；失败时 errorTextOut 为当前语言的原因并返回 false。
    // 空输入合法（返回 true，bytesOut 为空）。界面线程调用。
    bool parseHexPayload(const QString& text, std::vector<std::uint8_t>& bytesOut, QString& errorTextOut);
    // formatHexDump：16 字节一行的“偏移  十六进制 |ASCII|”转储；空数据返回空串（由调用方显示占位文字）。
    QString formatHexDump(const std::vector<std::uint8_t>& data);
    // toNtPath：Win32 / UNC / \\?\ 路径转换为 \??\ 命名空间路径；\??\ 与 \Device\ 开头的保持原样。
    QString toNtPath(const QString& rawPath);
}
