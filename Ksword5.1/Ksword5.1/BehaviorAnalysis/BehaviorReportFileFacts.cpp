#include "../Framework.h"
#include "BehaviorReportFileFacts.h"

#include <QByteArrayView>
#include <QCryptographicHash>
#include <QDir>
#include <QStringList>

#include <string>
#include <vector>

#include <Windows.h>

// ============================================================
// BehaviorReportFileFacts.cpp
// 作用：导出时对目标映像现算哈希与签名。先逐级检查路径（盘符类型、每一级是否为链接、
//      是否为云端占位文件），确认只会读本机磁盘后再打开文件；签名校验复用进程列表的同一函数
//      （只用本机缓存，不联网）。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    // kAttributeOffline / kAttributeRecallOnOpen / kAttributeRecallOnDataAccess：
    // 云端或分层存储占位文件的属性位；打开或读取会触发下载，报告不读这类文件。
    constexpr DWORD kAttributeOffline = 0x00001000;
    constexpr DWORD kAttributeRecallOnOpen = 0x00040000;
    constexpr DWORD kAttributeRecallOnDataAccess = 0x00400000;
    // kReadChunkBytes：每次读取的字节数，读完一块检查一次取消。
    constexpr DWORD kReadChunkBytes = 1u << 20;

    // HandleGuard：离开作用域时关闭文件句柄。
    class HandleGuard final
    {
    public:
        // 构造：接管句柄（可为 INVALID_HANDLE_VALUE）。
        explicit HandleGuard(HANDLE handle) noexcept
            : m_handle(handle)
        {
        }

        // 析构：句柄有效时关闭。
        ~HandleGuard()
        {
            if (m_handle != INVALID_HANDLE_VALUE && m_handle != nullptr)
            {
                ::CloseHandle(m_handle);
            }
        }

        HandleGuard(const HandleGuard&) = delete;
        HandleGuard& operator=(const HandleGuard&) = delete;

        // get：返回句柄。
        HANDLE get() const noexcept
        {
            return m_handle;
        }

    private:
        HANDLE m_handle = INVALID_HANDLE_VALUE; // 被管理的句柄。
    };

    // IsAsciiLetter：字符是否为 ASCII 字母（盘符）。
    bool IsAsciiLetter(QChar character)
    {
        const auto code = character.unicode(); // 字符编码。
        return (code >= u'A' && code <= u'Z') || (code >= u'a' && code <= u'z');
    }
}

// 逐项检查：格式 → 盘符类型 → 每一级路径是否存在、是否为链接 → 目标是否为文件、是否为云端占位。
QString ReportLocalPathProblem(const QString& path, quint32* error)
{
    if (error)
    {
        *error = 0;
    }
    const auto native = QDir::toNativeSeparators(path.trimmed()); // 统一为反斜杠的路径。
    if (native.isEmpty())
    {
        return QStringLiteral("no-path");
    }
    // 1) 设备路径、NT 路径与 UNC 路径都不访问。
    if (native.startsWith(QLatin1String("\\\\?\\")) || native.startsWith(QLatin1String("\\\\.\\"))
        || native.startsWith(QLatin1String("\\??\\")))
    {
        return QStringLiteral("device");
    }
    if (native.startsWith(QLatin1String("\\\\")))
    {
        return QStringLiteral("unc");
    }
    if (native.size() < 4 || !IsAsciiLetter(native.at(0)) || native.at(1) != QLatin1Char(':') || native.at(2) != QLatin1Char('\\'))
    {
        return QStringLiteral("relative");
    }
    // 2) 盘符映射到网络共享时同样不访问。
    const std::wstring root = native.left(3).toStdWString(); // 形如 C:\ 的根目录。
    const UINT driveType = ::GetDriveTypeW(root.c_str()); // 盘符类型。
    if (driveType == DRIVE_REMOTE)
    {
        return QStringLiteral("remote-drive");
    }
    if (driveType == DRIVE_NO_ROOT_DIR || driveType == DRIVE_UNKNOWN)
    {
        return QStringLiteral("missing");
    }
    // 3) 逐级检查：任何一级是链接（可能指向网络位置）就停止。
    const auto parts = native.mid(3).split(QLatin1Char('\\'), Qt::SkipEmptyParts); // 各级名称。
    if (parts.isEmpty())
    {
        return QStringLiteral("missing");
    }
    QString current = native.left(3); // 已检查到的前缀。
    for (qsizetype index = 0; index < parts.size(); ++index)
    {
        if (index > 0)
        {
            current += QLatin1Char('\\');
        }
        current += parts.at(index);
        const std::wstring prefix = current.toStdWString(); // 当前前缀。
        const DWORD attributes = ::GetFileAttributesW(prefix.c_str()); // 不跟随最后一级链接的属性。
        if (attributes == INVALID_FILE_ATTRIBUTES)
        {
            if (error)
            {
                *error = static_cast<quint32>(::GetLastError());
            }
            return QStringLiteral("missing");
        }
        if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
        {
            return QStringLiteral("link");
        }
        const bool last = index + 1 == parts.size(); // 是否为文件本身。
        if (last && (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        {
            return QStringLiteral("missing");
        }
        if (last && (attributes & (kAttributeOffline | kAttributeRecallOnOpen | kAttributeRecallOnDataAccess)) != 0)
        {
            return QStringLiteral("cloud");
        }
    }
    return {};
}

// 路径检查通过后流式计算 SHA-256，再做签名校验；任何一步失败都如实返回原因。
ReportFileFacts ComputeReportFileFacts(const QString& path, const CancelCheck& isCanceled)
{
    ReportFileFacts facts; // 结果。
    facts.attempted = true;
    // 1) 路径安全检查。
    quint32 error = 0; // 检查时的 Win32 错误码。
    const auto problem = ReportLocalPathProblem(path, &error); // 不能访问的原因。
    if (!problem.isEmpty())
    {
        facts.skipReason = problem;
        facts.error = error;
        return facts;
    }
    // 2) 共享读打开，不跟随最后一级链接。
    const auto native = QDir::toNativeSeparators(path.trimmed()); // 反斜杠路径。
    const std::wstring wide = native.toStdWString(); // Win32 路径。
    HandleGuard file(::CreateFileW(wide.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
        nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr)); // 文件句柄。
    if (file.get() == INVALID_HANDLE_VALUE)
    {
        facts.skipReason = QStringLiteral("read-failed");
        facts.error = static_cast<quint32>(::GetLastError());
        return facts;
    }
    LARGE_INTEGER size{}; // 文件大小。
    if (::GetFileSizeEx(file.get(), &size))
    {
        facts.size = static_cast<qint64>(size.QuadPart);
    }
    // 3) 逐块读取并计算摘要，每块检查一次取消。
    QCryptographicHash hash(QCryptographicHash::Sha256); // 摘要计算器。
    std::vector<std::uint8_t> content; // 供静态分析的内容；超过上限的文件只算摘要。
    bool analyze = facts.size >= 0 && static_cast<quint64>(facts.size) <= Ksword::BehaviorAnalysis::kStaticFileLimit; // 是否保留内容。
    content.reserve(analyze ? static_cast<std::size_t>(facts.size) : 0);
    std::vector<char> buffer(kReadChunkBytes); // 读缓冲。
    for (;;)
    {
        if (isCanceled && isCanceled())
        {
            facts.skipReason = QStringLiteral("canceled");
            return facts;
        }
        DWORD read = 0; // 本块读到的字节数。
        if (!::ReadFile(file.get(), buffer.data(), kReadChunkBytes, &read, nullptr))
        {
            facts.skipReason = QStringLiteral("read-failed");
            facts.error = static_cast<quint32>(::GetLastError());
            return facts;
        }
        if (read == 0)
        {
            break;
        }
        hash.addData(QByteArrayView(buffer.data(), static_cast<qsizetype>(read)));
        if (analyze && content.size() + read > Ksword::BehaviorAnalysis::kStaticFileLimit)
        {
            // 读取期间文件变大并超过上限：已保留的只是前一部分，继续分析会给出与 SHA-256 不对应的哈希。
            analyze = false;
            content = {};
        }
        if (analyze)
        {
            content.insert(content.end(), buffer.data(), buffer.data() + read);
        }
    }
    facts.computed = true;
    facts.sha256 = QString::fromLatin1(hash.result().toHex());
    if (analyze)
    {
        facts.details = Ksword::BehaviorAnalysis::AnalyzeStaticFile(content);
    }
    // 4) 签名：复用进程列表的校验（只用本机缓存，不联网）。
    const auto signature = ks::process::QueryImageSignatureSummary(native.toStdString()); // 签名摘要。
    facts.signatureEvaluated = signature.evaluated;
    facts.hasSignature = signature.hasSignature;
    facts.trusted = signature.trusted;
    facts.publisher = QString::fromStdString(signature.publisher);
    facts.computedUtc = ReportCurrentFiletime();
    return facts;
}
}
