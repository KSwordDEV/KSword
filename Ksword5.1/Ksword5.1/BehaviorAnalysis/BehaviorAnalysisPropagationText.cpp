#include "../Framework.h"
#include "BehaviorAnalysisPropagationText.h"
#include "../Internationalization/LanguageManager.h"

#include <QDateTime>
#include <limits>

namespace ks::behavior_analysis
{
namespace
{
    using ks::i18n::sourceText;

    // FILETIME 与 Unix 纪元之间相差的 100ns 计数，用于换算成毫秒时间戳。
    constexpr quint64 kUnixEpochFileTime = 116444736000000000ULL;

    // FileStateReason：
    // - 作用：把未完成保存的内部状态码翻译成一句原因；
    // - 入参 artifact：落地文件记录；
    // - 返回：原因短句；未知状态返回“原因未知（状态码）”。
    QString FileStateReason(const Ksword::BehaviorAnalysis::FileArtifact& artifact)
    {
        const auto& state = artifact.state; // 写入端记录的内部状态码，只在这里翻译。
        if (state == "sampled")
        {
            return sourceText(QStringLiteral("内容没有通过完整性检查"));
        }
        if (state == "path-unavailable")
        {
            return sourceText(QStringLiteral("没有记录到文件路径"));
        }
        if (state == "path-unsupported")
        {
            return sourceText(QStringLiteral("路径不是本地磁盘文件"));
        }
        if (state == "source-time-unavailable")
        {
            return sourceText(QStringLiteral("缺少写入时间，无法确认是同一个文件"));
        }
        // 以下几种由读取文件时的系统调用失败产生，末尾会追加 Win32 码。
        if (state == "unreadable")
        {
            return sourceText(QStringLiteral("无法打开文件"));
        }
        if (state == "identity-unavailable")
        {
            return sourceText(QStringLiteral("无法确认文件身份"));
        }
        if (state == "changed")
        {
            return sourceText(QStringLiteral("文件在写入后又被修改"));
        }
        if (state == "too-large")
        {
            return sourceText(QStringLiteral("文件太大"));
        }
        if (state == "failed")
        {
            return sourceText(QStringLiteral("读取中途失败"));
        }
        return sourceText(QStringLiteral("原因未知（%1）")).arg(QString::fromStdString(state));
    }
}

    // 输入节点，返回“PID · TID”与名称两行；只用采样里记录的名称，不查询当前进程。
    QString PropagationNodeLabel(const PropagationNode& node)
    {
        const QString identity = node.tid
            ? QStringLiteral("PID %1 · TID %2").arg(node.pid).arg(node.tid)
            : QStringLiteral("PID %1").arg(node.pid); // 进程与线程编号分开写明。
        const QString name = node.name.isEmpty()
            ? sourceText(QStringLiteral("名称未记录")) : node.name; // 第二行：进程名。
        return identity + u'\n' + name;
    }

    // 输入节点，返回进程（及线程）启动时间的本地时间说明。
    QString PropagationNodeTimeText(const PropagationNode& node)
    {
        const QString processTime = PropagationLocalTimeText(node.processCreation); // 进程启动时间。
        QString text = processTime.isEmpty()
            ? sourceText(QStringLiteral("进程启动时间未记录"))
            : sourceText(QStringLiteral("进程启动于 %1")).arg(processTime);
        if (node.tid)
        {
            const QString threadTime = PropagationLocalTimeText(node.threadCreation); // 线程启动时间。
            text += QLatin1Char('\n');
            text += threadTime.isEmpty()
                ? sourceText(QStringLiteral("线程启动时间未记录"))
                : sourceText(QStringLiteral("线程启动于 %1")).arg(threadTime);
        }
        return text;
    }

    // 输入关系类型编号，返回界面短词；编号含义与 BehaviorAnalysisPropagationProjection.h 一致。
    QString PropagationRelationKindText(int kind)
    {
        switch (kind)
        {
        case 0:
            return sourceText(QStringLiteral("远程创建线程"));
        case 1:
            return sourceText(QStringLiteral("插入 APC"));
        case 2:
            return sourceText(QStringLiteral("修改线程上下文"));
        case 3:
            return sourceText(QStringLiteral("写入或映射内存"));
        case 4:
            return sourceText(QStringLiteral("恢复挂起线程"));
        case 5:
            return sourceText(QStringLiteral("创建子进程"));
        case 6:
            return sourceText(QStringLiteral("恢复线程上下文"));
        case 7:
            return sourceText(QStringLiteral("进入回调"));
        case -1:
            return sourceText(QStringLiteral("执行确认记录"));
        default:
            return sourceText(QStringLiteral("其他调用"));
        }
    }

    // 输入类型、API 名和次数，返回“类型 ×次数（API）”；次数为 1 时同样显示，便于比较。
    QString PropagationEdgeEntryText(int kind, const QString& api, std::size_t count)
    {
        const QString kindText = PropagationRelationKindText(kind); // 关系类型短词。
        if (api.isEmpty())
        {
            return sourceText(QStringLiteral("%1 ×%2")).arg(kindText).arg(static_cast<qulonglong>(count));
        }
        return sourceText(QStringLiteral("%1 ×%2（%3）"))
            .arg(kindText).arg(static_cast<qulonglong>(count)).arg(api);
    }

    // 输入 FILETIME 原值，返回本地时间文字；无效值返回空串，由调用方写“未记录”。
    QString PropagationLocalTimeText(quint64 fileTime)
    {
        if (fileTime <= kUnixEpochFileTime)
        {
            return {};
        }
        const quint64 milliseconds = (fileTime - kUnixEpochFileTime) / 10000ULL; // 自 1970 年起的毫秒数。
        if (milliseconds > static_cast<quint64>(std::numeric_limits<qint64>::max()))
        {
            return {};
        }
        return QDateTime::fromMSecsSinceEpoch(static_cast<qint64>(milliseconds)).toLocalTime()
            .toString(QStringLiteral("yyyy-MM-dd HH:mm:ss"));
    }

    // 输入落地文件记录，返回“已保存 / 读取中 / 失败：原因（Win32 N）”。
    QString PropagationFileStateText(const Ksword::BehaviorAnalysis::FileArtifact& artifact)
    {
        if (artifact.complete)
        {
            return sourceText(QStringLiteral("已保存"));
        }
        if (artifact.state == "reading")
        {
            return sourceText(QStringLiteral("读取中"));
        }
        // 失败：先写原因，Win32 原始码放在末尾括号里。
        QString text = sourceText(QStringLiteral("失败：%1")).arg(FileStateReason(artifact)); // 失败结论与原因。
        if (artifact.win32Error)
        {
            text += sourceText(QStringLiteral("（Win32 %1）")).arg(artifact.win32Error);
        }
        return text;
    }

    // 输入落地文件记录，返回线上的动作标签；复制与写入分开显示。
    QString PropagationFileOperationText(const Ksword::BehaviorAnalysis::FileArtifact& artifact)
    {
        const auto& operation = artifact.observation.operation; // write-file、copy-file、rename-file 或 etw-file-complete。
        if (operation == "copy-file")
        {
            return sourceText(QStringLiteral("文件复制"));
        }
        if (operation == "rename-file")
        {
            return sourceText(QStringLiteral("文件改名"));
        }
        if (artifact.observation.selectedReference)
        {
            return sourceText(QStringLiteral("手动选择的文件"));
        }
        return sourceText(QStringLiteral("文件写入"));
    }
}
