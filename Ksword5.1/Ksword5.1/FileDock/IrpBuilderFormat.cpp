#include "IrpBuilderFormat.h"

// ============================================================
// IrpBuilderFormat.cpp
// 作用：IrpBuilderFormat.h 声明的格式化与解析工具实现。
// - NTSTATUS 符号名只收录文件 IRP 常见的返回码；仓库内没有通用的符号名表，
//   未收录的值照常显示十六进制，不猜测含义；
// - 控制码位段与 KernelIoctlDecoderTab 的拆解公式一致（CTL_CODE 宏）。
// ============================================================

#include "IrpBuilderCatalog.h"

#include "../ArkDriverClient/ArkDriverClient.h"
#include "../Internationalization/LanguageManager.h"

#include <QDir>
#include <QStringList>

#include <algorithm>
#include <array>

namespace
{
    // NtStatusNameEntry：一个 NTSTATUS 数值与符号名。
    struct NtStatusNameEntry
    {
        quint32 value;     // value：NTSTATUS 的无符号表示。
        const char* name;  // name：WDK 符号名。
    };

    // kNtStatusNames：文件 IRP 常见的返回码，按数值升序排列以便二分查找。
    constexpr std::array<NtStatusNameEntry, 60> kNtStatusNames = { {
        { 0x00000000u, "STATUS_SUCCESS" },
        { 0x00000102u, "STATUS_TIMEOUT" },
        { 0x00000103u, "STATUS_PENDING" },
        { 0x00000104u, "STATUS_REPARSE" },
        { 0x0000010Bu, "STATUS_NOTIFY_CLEANUP" },
        { 0x0000010Cu, "STATUS_NOTIFY_ENUM_DIR" },
        { 0x40000000u, "STATUS_OBJECT_NAME_EXISTS" },
        { 0x80000005u, "STATUS_BUFFER_OVERFLOW" },
        { 0x80000006u, "STATUS_NO_MORE_FILES" },
        { 0x8000001Au, "STATUS_NO_MORE_ENTRIES" },
        { 0xC0000001u, "STATUS_UNSUCCESSFUL" },
        { 0xC0000002u, "STATUS_NOT_IMPLEMENTED" },
        { 0xC0000003u, "STATUS_INVALID_INFO_CLASS" },
        { 0xC0000004u, "STATUS_INFO_LENGTH_MISMATCH" },
        { 0xC0000005u, "STATUS_ACCESS_VIOLATION" },
        { 0xC0000008u, "STATUS_INVALID_HANDLE" },
        { 0xC000000Du, "STATUS_INVALID_PARAMETER" },
        { 0xC000000Eu, "STATUS_NO_SUCH_DEVICE" },
        { 0xC000000Fu, "STATUS_NO_SUCH_FILE" },
        { 0xC0000010u, "STATUS_INVALID_DEVICE_REQUEST" },
        { 0xC0000011u, "STATUS_END_OF_FILE" },
        { 0xC0000012u, "STATUS_WRONG_VOLUME" },
        { 0xC0000016u, "STATUS_MORE_PROCESSING_REQUIRED" },
        { 0xC0000017u, "STATUS_NO_MEMORY" },
        { 0xC0000022u, "STATUS_ACCESS_DENIED" },
        { 0xC0000023u, "STATUS_BUFFER_TOO_SMALL" },
        { 0xC0000024u, "STATUS_OBJECT_TYPE_MISMATCH" },
        { 0xC0000033u, "STATUS_OBJECT_NAME_INVALID" },
        { 0xC0000034u, "STATUS_OBJECT_NAME_NOT_FOUND" },
        { 0xC0000035u, "STATUS_OBJECT_NAME_COLLISION" },
        { 0xC0000039u, "STATUS_OBJECT_PATH_INVALID" },
        { 0xC000003Au, "STATUS_OBJECT_PATH_NOT_FOUND" },
        { 0xC0000043u, "STATUS_SHARING_VIOLATION" },
        { 0xC0000044u, "STATUS_QUOTA_EXCEEDED" },
        { 0xC000004Fu, "STATUS_EAS_NOT_SUPPORTED" },
        { 0xC0000052u, "STATUS_NO_EAS_ON_FILE" },
        { 0xC0000054u, "STATUS_FILE_LOCK_CONFLICT" },
        { 0xC0000055u, "STATUS_LOCK_NOT_GRANTED" },
        { 0xC0000056u, "STATUS_DELETE_PENDING" },
        { 0xC0000061u, "STATUS_PRIVILEGE_NOT_HELD" },
        { 0xC0000079u, "STATUS_INVALID_SECURITY_DESCR" },
        { 0xC000007Eu, "STATUS_RANGE_NOT_LOCKED" },
        { 0xC000007Fu, "STATUS_DISK_FULL" },
        { 0xC000009Au, "STATUS_INSUFFICIENT_RESOURCES" },
        { 0xC00000A2u, "STATUS_MEDIA_WRITE_PROTECTED" },
        { 0xC00000B5u, "STATUS_IO_TIMEOUT" },
        { 0xC00000BAu, "STATUS_FILE_IS_A_DIRECTORY" },
        { 0xC00000BBu, "STATUS_NOT_SUPPORTED" },
        { 0xC00000E8u, "STATUS_INVALID_USER_BUFFER" },
        { 0xC0000101u, "STATUS_DIRECTORY_NOT_EMPTY" },
        { 0xC0000102u, "STATUS_FILE_CORRUPT_ERROR" },
        { 0xC0000103u, "STATUS_NOT_A_DIRECTORY" },
        { 0xC0000106u, "STATUS_NAME_TOO_LONG" },
        { 0xC0000120u, "STATUS_CANCELLED" },
        { 0xC0000121u, "STATUS_CANNOT_DELETE" },
        { 0xC0000128u, "STATUS_FILE_CLOSED" },
        { 0xC0000184u, "STATUS_INVALID_DEVICE_STATE" },
        { 0xC0000225u, "STATUS_NOT_FOUND" },
        { 0xC000026Eu, "STATUS_VOLUME_DISMOUNTED" },
        { 0xC0000275u, "STATUS_NOT_A_REPARSE_POINT" }
    } };
}

namespace ks::file::irp
{
    QString majorDisplayText(const int major)
    {
        // 越界值保留原“0x..  未知”格式，便于和旧日志对照。
        const QString wdkName = majorWdkName(major);
        if (wdkName.isEmpty())
        {
            return ks::i18n::sourceText(QStringLiteral("0x%1  未知"))
                .arg(major, 2, 16, QChar('0'));
        }
        return QStringLiteral("0x%1  %2")
            .arg(major, 2, 16, QChar('0'))
            .arg(wdkName);
    }

    QString statusHex(const long statusValue)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(static_cast<unsigned long>(statusValue)), 8, 16, QChar('0'))
            .toUpper();
    }

    QString ntStatusName(const long statusValue)
    {
        // 表按数值升序，lower_bound 找到第一个不小于目标的项后再比对是否相等。
        const quint32 key = static_cast<quint32>(statusValue);
        const auto found = std::lower_bound(kNtStatusNames.begin(), kNtStatusNames.end(), key,
            [](const NtStatusNameEntry& entry, const quint32 value)
            {
                return entry.value < value;
            });
        if (found == kNtStatusNames.end() || found->value != key)
        {
            return QString();
        }
        return QString::fromLatin1(found->name);
    }

    QString ntStatusDisplay(const long statusValue)
    {
        const QString name = ntStatusName(statusValue);
        if (name.isEmpty())
        {
            return statusHex(statusValue);
        }
        return statusHex(statusValue) + QLatin1Char(' ') + name;
    }

    QString pointerHex(const std::uint64_t addressValue)
    {
        if (addressValue == 0U)
        {
            return QStringLiteral("-");
        }
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(addressValue), 16, 16, QChar('0'))
            .toUpper();
    }

    QString protocolStatusText(const std::uint32_t statusValue)
    {
        // 文字与原页面一致，按当前语言渲染。
        switch (statusValue)
        {
        case KSWORD_ARK_FILE_IRP_STATUS_OK:
            return ks::i18n::sourceText(QStringLiteral("完成"));
        case KSWORD_ARK_FILE_IRP_STATUS_INVALID_REQUEST:
            return ks::i18n::sourceText(QStringLiteral("请求参数被 R0 拒绝"));
        case KSWORD_ARK_FILE_IRP_STATUS_OPEN_FAILED:
            return ks::i18n::sourceText(QStringLiteral("目标打开失败"));
        case KSWORD_ARK_FILE_IRP_STATUS_LAYER_UNAVAILABLE:
            return ks::i18n::sourceText(QStringLiteral("目标栈层不可用"));
        case KSWORD_ARK_FILE_IRP_STATUS_ALLOC_FAILED:
            return ks::i18n::sourceText(QStringLiteral("内核内存不足"));
        case KSWORD_ARK_FILE_IRP_STATUS_MAJOR_NOT_ALLOWED:
            return ks::i18n::sourceText(QStringLiteral("该 major 需要额外确认"));
        case KSWORD_ARK_FILE_IRP_STATUS_CONFIRMATION_REQUIRED:
            return ks::i18n::sourceText(QStringLiteral("缺少写入确认令牌"));
        case KSWORD_ARK_FILE_IRP_STATUS_TIMEOUT:
            return ks::i18n::sourceText(QStringLiteral("等待超时，请求已取消"));
        case KSWORD_ARK_FILE_IRP_STATUS_IRP_FAILED:
            return ks::i18n::sourceText(QStringLiteral("IRP 构造失败"));
        case KSWORD_ARK_FILE_IRP_STATUS_BUFFER_TOO_SMALL:
            return ks::i18n::sourceText(QStringLiteral("输出缓冲不足"));
        case KSWORD_ARK_FILE_IRP_STATUS_DENIED_BY_POLICY:
            return ks::i18n::sourceText(QStringLiteral("被安全策略拒绝"));
        default:
            return ks::i18n::sourceText(QStringLiteral("未知状态(%1)")).arg(statusValue);
        }
    }

    QString stageText(const std::uint32_t stageFlags)
    {
        // 逐位展开，让“哪些阶段真的执行了”一目了然；阶段名按当前语言渲染。
        QStringList parts;
        if ((stageFlags & KSWORD_ARK_FILE_IRP_STAGE_CREATE) != 0U)
        {
            parts.append(QStringLiteral("CREATE"));
        }
        if ((stageFlags & KSWORD_ARK_FILE_IRP_STAGE_OPERATION) != 0U)
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("目标请求")));
        }
        if ((stageFlags & KSWORD_ARK_FILE_IRP_STAGE_CLEANUP) != 0U)
        {
            parts.append(QStringLiteral("CLEANUP"));
        }
        if ((stageFlags & KSWORD_ARK_FILE_IRP_STAGE_CLOSE) != 0U)
        {
            parts.append(QStringLiteral("CLOSE"));
        }
        if ((stageFlags & KSWORD_ARK_FILE_IRP_STAGE_CANCELLED) != 0U)
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("已取消")));
        }
        if ((stageFlags & KSWORD_ARK_FILE_IRP_STAGE_OUTPUT_TRUNCATED) != 0U)
        {
            parts.append(ks::i18n::sourceText(QStringLiteral("输出被截断")));
        }
        return parts.isEmpty() ? QStringLiteral("-") : parts.join(QStringLiteral(" / "));
    }

    ControlCodeParts decodeControlCode(const quint32 controlCode)
    {
        // 四个位段严格对应 CTL_CODE(DeviceType, Function, Method, Access) 宏。
        ControlCodeParts parts;
        parts.deviceType = (controlCode >> 16U) & 0xFFFFU;
        parts.access = (controlCode >> 14U) & 0x3U;
        parts.function = (controlCode >> 2U) & 0xFFFU;
        parts.method = controlCode & 0x3U;
        parts.common = ((controlCode >> 31U) & 0x1U) != 0U;
        parts.custom = ((controlCode >> 13U) & 0x1U) != 0U;
        return parts;
    }

    QString controlCodeAccessName(const quint32 accessValue)
    {
        switch (accessValue & 0x3U)
        {
        case 1U:
            return QStringLiteral("FILE_READ_ACCESS");
        case 2U:
            return QStringLiteral("FILE_WRITE_ACCESS");
        case 3U:
            return QStringLiteral("FILE_READ_ACCESS | FILE_WRITE_ACCESS");
        default:
            return QStringLiteral("FILE_ANY_ACCESS");
        }
    }

    QString controlCodeMethodName(const quint32 methodValue)
    {
        switch (methodValue & 0x3U)
        {
        case 1U:
            return QStringLiteral("METHOD_IN_DIRECT");
        case 2U:
            return QStringLiteral("METHOD_OUT_DIRECT");
        case 3U:
            return QStringLiteral("METHOD_NEITHER");
        default:
            return QStringLiteral("METHOD_BUFFERED");
        }
    }

    QString controlCodeSummaryText(const quint32 controlCode)
    {
        // 设备类型 4 位、功能号 3 位十六进制，与内核“IOCTLS 解码”页的显示宽度一致。
        const ControlCodeParts parts = decodeControlCode(controlCode);
        // deviceText / functionText：0x 前缀保持小写，数字部分大写补零。
        const QString deviceText = QStringLiteral("0x")
            + QStringLiteral("%1").arg(parts.deviceType, 4, 16, QChar('0')).toUpper();
        const QString functionText = QStringLiteral("0x")
            + QStringLiteral("%1").arg(parts.function, 3, 16, QChar('0')).toUpper();
        return ks::i18n::sourceText(QStringLiteral("设备 %1 · 功能 %2 · %3 · %4"))
            .arg(deviceText)
            .arg(functionText)
            .arg(controlCodeAccessName(parts.access))
            .arg(controlCodeMethodName(parts.method));
    }

    bool parseHexPayload(const QString& text, std::vector<std::uint8_t>& bytesOut, QString& errorTextOut)
    {
        bytesOut.clear();
        errorTextOut.clear();

        // 1) 去掉空白、逗号和短横线，方便直接粘贴各种转储格式。
        QString compact;
        compact.reserve(text.size());
        for (const QChar character : text)
        {
            if (character.isSpace() || character == QChar(',') || character == QChar('-'))
            {
                continue;
            }
            compact.append(character);
        }
        if (compact.isEmpty())
        {
            return true;
        }
        if (compact.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            compact = compact.mid(2);
        }

        // 2) 必须是偶数个十六进制字符。
        if ((compact.size() % 2) != 0)
        {
            errorTextOut = ks::i18n::sourceText(QStringLiteral("十六进制输入必须是偶数个字符。"));
            return false;
        }

        // 3) 逐字节转换，遇到非法字符立即报告位置附近的原文。
        bytesOut.reserve(static_cast<std::size_t>(compact.size() / 2));
        for (int index = 0; index < compact.size(); index += 2)
        {
            bool convertOk = false;
            const unsigned int byteValue = compact.mid(index, 2).toUInt(&convertOk, 16);
            if (!convertOk)
            {
                errorTextOut = ks::i18n::sourceText(QStringLiteral("十六进制输入含非法字符: %1"))
                    .arg(compact.mid(index, 2));
                bytesOut.clear();
                return false;
            }
            bytesOut.push_back(static_cast<std::uint8_t>(byteValue));
        }
        return true;
    }

    QString formatHexDump(const std::vector<std::uint8_t>& data)
    {
        if (data.empty())
        {
            return QString();
        }

        // 每行：8 位偏移 + 16 个字节的十六进制 + 可打印 ASCII。
        QString dumpText;
        dumpText.reserve(static_cast<int>(data.size() * 4 + 64));
        for (std::size_t offset = 0U; offset < data.size(); offset += 16U)
        {
            QString hexPart;
            QString asciiPart;
            for (std::size_t column = 0U; column < 16U; ++column)
            {
                if (offset + column >= data.size())
                {
                    hexPart += QStringLiteral("   ");
                    continue;
                }
                const std::uint8_t byteValue = data[offset + column];
                hexPart += QStringLiteral("%1 ").arg(byteValue, 2, 16, QChar('0')).toUpper();
                asciiPart += (byteValue >= 0x20U && byteValue < 0x7FU)
                    ? QChar(static_cast<char>(byteValue))
                    : QChar('.');
            }
            dumpText += QStringLiteral("%1  %2 |%3|\n")
                .arg(static_cast<qulonglong>(offset), 8, 16, QChar('0'))
                .arg(hexPart)
                .arg(asciiPart);
        }
        return dumpText;
    }

    QString toNtPath(const QString& rawPath)
    {
        // 与其它 R0 入口保持同一套 Win32 → NT 转换规则。
        QString ntPath = QDir::toNativeSeparators(rawPath.trimmed());
        if (ntPath.startsWith(QStringLiteral("\\??\\")) ||
            ntPath.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
        {
            return ntPath;
        }
        if (ntPath.startsWith(QStringLiteral("\\\\?\\UNC\\"), Qt::CaseInsensitive))
        {
            return QStringLiteral("\\??\\UNC\\") + ntPath.mid(8);
        }
        if (ntPath.startsWith(QStringLiteral("\\\\?\\")))
        {
            return QStringLiteral("\\??\\") + ntPath.mid(4);
        }
        if (ntPath.startsWith(QStringLiteral("\\\\")))
        {
            return QStringLiteral("\\??\\UNC\\") + ntPath.mid(2);
        }
        return QStringLiteral("\\??\\") + ntPath;
    }
}
