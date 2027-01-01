#include "BehaviorReportFileWrite.h"

#include <QDir>
#include <QUuid>

#include <string>
#include <string_view>

#include <Windows.h>

// ============================================================
// BehaviorReportFileWrite.cpp
// 作用：报告两份文件（HTML + JSON）的写入与提交。
// 提交顺序（每一步都是同目录内改名，不覆盖任何已存在的文件）：
//   第 1 步 旧 JSON → JSON 备份名（没有旧 JSON 时跳过）；
//   第 2 步 旧 HTML → HTML 备份名（没有旧 HTML 时跳过）；
//   第 3 步 新 JSON 临时文件 → JSON 目标名；
//   第 4 步 新 HTML 临时文件 → HTML 目标名；
//   第 5 步 删除两份备份。
// 各失败点的结果：
//   写临时文件失败或取消：目标位置没动过，删除临时文件；
//   第 1 步失败：什么都没改名，两份都是旧的；
//   第 2 步失败：把 JSON 备份改回原名，两份都是旧的；
//   第 3 步失败：把两份备份改回原名，两份都是旧的；
//   第 4 步失败：先把新 JSON 挪回临时名再删除，然后把两份备份改回原名，两份都是旧的；
//   第 5 步删除备份失败：两份都是新的，删不掉的旧文件记进 leftovers；
//   回滚时某个备份改不回原名：旧文件仍在备份名下，路径记进 unrestored，不删除它。
// ============================================================

namespace ks::behavior_analysis::report
{
namespace
{
    namespace json = Ksword::Evidence;

    // kMaxWriteChunk：单次 WriteFile 的最大字节数（WriteFile 的长度参数是 32 位）。
    constexpr qint64 kMaxWriteChunk = 16 * 1024 * 1024;

    // SystemErrorText：
    // - 作用：取 Win32 错误码对应的系统说明文字（按系统语言）；
    // - 入参 code：Win32 错误码；返回：说明文字，0 或取不到时为空串。
    QString SystemErrorText(DWORD code)
    {
        if (code == 0)
        {
            return {};
        }
        LPWSTR buffer = nullptr; // FormatMessageW 分配的说明文字缓冲区。
        const DWORD length = ::FormatMessageW(
            FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
            nullptr, code, 0, reinterpret_cast<LPWSTR>(&buffer), 0, nullptr); // 返回的字符数，0 表示失败。
        QString text; // 去掉末尾换行后的说明文字。
        if (length != 0 && buffer != nullptr)
        {
            text = QString::fromWCharArray(buffer, static_cast<qsizetype>(length)).trimmed();
        }
        if (buffer != nullptr)
        {
            ::LocalFree(buffer);
        }
        return text;
    }

    // StageFile：一份正在写入的临时文件（独占打开的 Win32 句柄，析构时关闭）。
    // 调用方式：create → 多次 write → finish（刷盘并关闭）；中途失败时 close 或析构关闭句柄。
    class StageFile
    {
    public:
        StageFile() = default;
        StageFile(const StageFile&) = delete;
        StageFile& operator=(const StageFile&) = delete;

        // 析构：句柄还开着时关闭（不删除文件，删除由调用方按状态处理）。
        ~StageFile()
        {
            close();
        }

        // create：新建临时文件；同名文件已存在时失败，不覆盖任何文件。
        // 入参 path：临时文件路径；出参 error：失败时的 Win32 错误码。返回是否成功。
        bool create(const std::wstring& path, DWORD& error)
        {
            m_handle = ::CreateFileW(path.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
            if (m_handle == INVALID_HANDLE_VALUE)
            {
                error = ::GetLastError();
                return false;
            }
            return true;
        }

        // write：把 length 字节全部写入（短写时继续写剩余部分）。
        // 入参 data/length：要写的字节；出参 error：失败时的 Win32 错误码。返回是否全部写入。
        bool write(const char* data, qint64 length, DWORD& error)
        {
            qint64 written = 0; // 已写入的字节数。
            while (written < length)
            {
                const qint64 remaining = length - written; // 还没写的字节数。
                const DWORD chunk = static_cast<DWORD>(remaining > kMaxWriteChunk ? kMaxWriteChunk : remaining); // 本次写入长度。
                DWORD count = 0; // 本次实际写入的字节数。
                if (!::WriteFile(m_handle, data + written, chunk, &count, nullptr))
                {
                    error = ::GetLastError();
                    return false;
                }
                if (count == 0)
                {
                    error = ERROR_WRITE_FAULT;
                    return false;
                }
                written += static_cast<qint64>(count);
            }
            return true;
        }

        // finish：把内容刷到磁盘并关闭句柄；出参 error：失败时的 Win32 错误码。返回是否成功。
        bool finish(DWORD& error)
        {
            if (!::FlushFileBuffers(m_handle))
            {
                error = ::GetLastError();
                return false;
            }
            const BOOL closed = ::CloseHandle(m_handle); // 关闭结果。
            m_handle = INVALID_HANDLE_VALUE;
            if (!closed)
            {
                error = ::GetLastError();
                return false;
            }
            return true;
        }

        // close：放弃写入时关闭句柄（重复调用无副作用）。
        void close()
        {
            if (m_handle != INVALID_HANDLE_VALUE)
            {
                ::CloseHandle(m_handle);
                m_handle = INVALID_HANDLE_VALUE;
            }
        }

    private:
        HANDLE m_handle = INVALID_HANDLE_VALUE; // 临时文件句柄，INVALID_HANDLE_VALUE 表示未打开或已关闭。
    };

    // ReportFile：一份报告文件在提交过程中的三个名字与当前状态。
    struct ReportFile
    {
        const char* key = "";        // 失败环节键前缀："html" 或 "json"。
        std::wstring targetPath;     // 最终文件路径（本地分隔符）。
        std::wstring stagePath;      // 新内容临时文件路径（目标名 + ".ksword-new-" + 随机串）。
        std::wstring backupPath;     // 旧文件备份路径（目标名 + ".ksword-old-" + 随机串）。
        bool hadOld = false;         // 开始时目标位置已有旧文件。
        bool staged = false;         // 临时文件名下现在有本次创建的文件（需要清理）。
        bool backedUp = false;       // 旧文件现在位于备份名下。
        bool placed = false;         // 新文件现在位于目标名下。
    };

    // MakeReportFile：按目标路径和本次随机串生成三个名字。
    // 入参 key：环节键前缀；target：目标路径；token：本次导出的随机串。返回初始状态。
    ReportFile MakeReportFile(const char* key, const QString& target, const QString& token)
    {
        ReportFile file; // 初始状态。
        file.key = key;
        const QString native = QDir::toNativeSeparators(target); // 本地分隔符形式的目标路径。
        file.targetPath = native.toStdWString();
        file.stagePath = (native + QStringLiteral(".ksword-new-") + token).toStdWString();
        file.backupPath = (native + QStringLiteral(".ksword-old-") + token).toStdWString();
        return file;
    }

    // Fail：记下失败环节、错误码与系统说明。
    // 入参 file：出错的文件；stage：环节名（open/write/readonly/commit）；code：Win32 错误码（0 表示不附带）。
    void Fail(ReportWriteResult& result, const ReportFile& file, const char* stage, DWORD code)
    {
        result.error = QString::fromLatin1(file.key) + QLatin1Char('-') + QString::fromLatin1(stage);
        result.errorCode = static_cast<quint32>(code);
        result.errorText = SystemErrorText(code);
    }

    // MoveName：同目录改名；目标名已存在时失败（不覆盖）。
    // 入参 from/to：原名与新名；出参 error：失败时的 Win32 错误码。返回是否成功。
    bool MoveName(const std::wstring& from, const std::wstring& to, DWORD& error)
    {
        if (::MoveFileExW(from.c_str(), to.c_str(), MOVEFILE_WRITE_THROUGH))
        {
            return true;
        }
        error = ::GetLastError();
        return false;
    }

    // InspectTarget：查询目标位置现状，填 file.hadOld。
    // 返回 true 表示可以继续；false 时已记下失败原因（目标只读、是文件夹或查询失败）。
    bool InspectTarget(ReportFile& file, ReportWriteResult& result)
    {
        const DWORD attributes = ::GetFileAttributesW(file.targetPath.c_str()); // 目标属性。
        if (attributes == INVALID_FILE_ATTRIBUTES)
        {
            const DWORD code = ::GetLastError(); // 查询失败的原因。
            if (code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND)
            {
                file.hadOld = false;
                return true;
            }
            Fail(result, file, "open", code);
            return false;
        }
        if ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
        {
            // 同名文件夹占着目标位置：和直接创建文件失败时一样报告。
            Fail(result, file, "open", ERROR_ACCESS_DENIED);
            return false;
        }
        if ((attributes & FILE_ATTRIBUTE_READONLY) != 0)
        {
            // 改名能绕过只读属性；保持原来的约定：只读文件不替换，由用户决定是否取消只读。
            Fail(result, file, "readonly", 0);
            return false;
        }
        file.hadOld = true;
        return true;
    }

    // RemoveStage：删除本次创建的临时文件；删不掉时记进 leftovers。
    void RemoveStage(ReportFile& file, ReportWriteResult& result)
    {
        if (!file.staged)
        {
            return;
        }
        file.staged = false;
        if (::DeleteFileW(file.stagePath.c_str()) || ::GetLastError() == ERROR_FILE_NOT_FOUND)
        {
            return;
        }
        result.leftovers.append(QString::fromStdWString(file.stagePath));
    }

    // RollBack：撤销这一份文件已做的改名，恢复到提交前；改不回的旧文件记进 unrestored（不删除）。
    void RollBack(ReportFile& file, ReportWriteResult& result)
    {
        // 1) 新文件已就位：挪回临时名，腾出目标位置；挪不动时再尝试直接删除新文件。
        if (file.placed)
        {
            DWORD moveError = 0; // 挪回失败的错误码（只用于决定下一步）。
            if (MoveName(file.targetPath, file.stagePath, moveError))
            {
                file.placed = false;
                file.staged = true;
            }
            else if (::DeleteFileW(file.targetPath.c_str()))
            {
                file.placed = false;
            }
        }
        // 2) 旧文件在备份名下：目标位置空出来后改回原名。
        if (file.backedUp && !file.placed)
        {
            DWORD restoreError = 0; // 改回失败的错误码（只用于决定下一步）。
            if (MoveName(file.backupPath, file.targetPath, restoreError))
            {
                file.backedUp = false;
            }
        }
        // 3) 仍在备份名下的旧文件：保留并告诉用户，让用户手动改回原名。
        if (file.backedUp)
        {
            result.unrestored.append(QString::fromStdWString(file.backupPath));
            result.unrestoredTargets.append(QString::fromStdWString(file.targetPath));
        }
        // 4) 删除临时文件（包括刚挪回临时名的新文件）。
        RemoveStage(file, result);
    }

    // DropBackup：两份新文件都就位后删除旧文件备份；删不掉时记进 leftovers。
    void DropBackup(ReportFile& file, ReportWriteResult& result)
    {
        if (!file.backedUp)
        {
            return;
        }
        file.backedUp = false;
        if (::DeleteFileW(file.backupPath.c_str()))
        {
            return;
        }
        result.leftovers.append(QString::fromStdWString(file.backupPath));
    }
}

// 两份文件：检查目标 → 写 HTML 临时文件 → 写 JSON 临时文件 → 按文件头注释的顺序改名提交。
ReportWriteResult WriteBehaviorReportFiles(const QString& htmlPath, const QString& jsonPath,
    const QByteArray& html, const json::JsonValue& document, const CancelCheck& isCanceled)
{
    ReportWriteResult result; // 结果。
    result.htmlPath = htmlPath;
    result.jsonPath = jsonPath;
    const auto canceled = [&isCanceled]() { return isCanceled && isCanceled(); }; // 取消查询（允许为空）。
    const QString token = QUuid::createUuid().toString(QUuid::WithoutBraces).left(8); // 本次临时名与备份名的随机串。
    ReportFile htmlFile = MakeReportFile("html", htmlPath, token); // HTML 的三个名字与状态。
    ReportFile jsonFile = MakeReportFile("json", jsonPath, token); // JSON 的三个名字与状态。

    // 0) 目标现状：只读文件、同名文件夹或查询失败时不写任何东西。
    if (!InspectTarget(htmlFile, result) || !InspectTarget(jsonFile, result))
    {
        return result;
    }

    // 1) HTML 临时文件：写完并刷盘。
    StageFile htmlStage; // HTML 临时文件句柄。
    DWORD htmlError = 0; // HTML 临时文件失败时的错误码。
    if (!htmlStage.create(htmlFile.stagePath, htmlError))
    {
        Fail(result, htmlFile, "open", htmlError);
        return result;
    }
    htmlFile.staged = true;
    if (!htmlStage.write(html.constData(), html.size(), htmlError) || !htmlStage.finish(htmlError))
    {
        htmlStage.close();
        Fail(result, htmlFile, "write", htmlError);
        RemoveStage(htmlFile, result);
        return result;
    }
    if (canceled())
    {
        result.canceled = true;
        RemoveStage(htmlFile, result);
        return result;
    }

    // 2) JSON 临时文件：流式写出，每块检查一次取消，写完后刷盘。
    StageFile jsonStage; // JSON 临时文件句柄。
    DWORD jsonError = 0; // JSON 临时文件失败时的错误码。
    if (!jsonStage.create(jsonFile.stagePath, jsonError))
    {
        Fail(result, jsonFile, "open", jsonError);
        RemoveStage(htmlFile, result);
        return result;
    }
    jsonFile.staged = true;
    bool sinkCanceled = false; // 写入途中被取消。
    const bool streamed = json::WriteJsonToSink(document, [&](std::string_view chunk)
    {
        if (canceled())
        {
            sinkCanceled = true;
            return false;
        }
        return jsonStage.write(chunk.data(), static_cast<qint64>(chunk.size()), jsonError);
    }, 2); // JSON 是否完整写出。
    const bool finished = streamed && !sinkCanceled && !canceled() && jsonStage.finish(jsonError); // 写出并刷盘成功。
    if (!finished)
    {
        jsonStage.close();
        result.canceled = sinkCanceled || canceled();
        if (!result.canceled)
        {
            Fail(result, jsonFile, "write", jsonError);
        }
        RemoveStage(htmlFile, result);
        RemoveStage(jsonFile, result);
        return result;
    }

    // 3) 开始改名前最后一次检查取消；开始改名后不再响应取消，保证两份一起提交或一起撤销。
    if (canceled())
    {
        result.canceled = true;
        RemoveStage(htmlFile, result);
        RemoveStage(jsonFile, result);
        return result;
    }

    // 4) 改名提交。rollBackAll：记下失败的文件与错误码，再把两份文件都撤回到提交前。
    const auto rollBackAll = [&result, &htmlFile, &jsonFile](const ReportFile& failed, DWORD code)
    {
        Fail(result, failed, "commit", code);
        RollBack(htmlFile, result);
        RollBack(jsonFile, result);
    };
    DWORD commitError = 0; // 改名失败时的错误码。
    // 第 1 步：旧 JSON → 备份名。
    if (jsonFile.hadOld)
    {
        if (!MoveName(jsonFile.targetPath, jsonFile.backupPath, commitError))
        {
            rollBackAll(jsonFile, commitError);
            return result;
        }
        jsonFile.backedUp = true;
    }
    // 第 2 步：旧 HTML → 备份名。
    if (htmlFile.hadOld)
    {
        if (!MoveName(htmlFile.targetPath, htmlFile.backupPath, commitError))
        {
            rollBackAll(htmlFile, commitError);
            return result;
        }
        htmlFile.backedUp = true;
    }
    // 第 3 步：新 JSON → 目标名（目标名此时应为空；意外出现同名文件时失败并撤回，不覆盖）。
    if (!MoveName(jsonFile.stagePath, jsonFile.targetPath, commitError))
    {
        rollBackAll(jsonFile, commitError);
        return result;
    }
    jsonFile.staged = false;
    jsonFile.placed = true;
    // 第 4 步：新 HTML → 目标名。
    if (!MoveName(htmlFile.stagePath, htmlFile.targetPath, commitError))
    {
        rollBackAll(htmlFile, commitError);
        return result;
    }
    htmlFile.staged = false;
    htmlFile.placed = true;

    // 5) 两份新文件都已就位：删除旧文件备份；删不掉的记进 leftovers，报告仍算保存成功。
    DropBackup(jsonFile, result);
    DropBackup(htmlFile, result);
    result.saved = true;
    return result;
}
}
