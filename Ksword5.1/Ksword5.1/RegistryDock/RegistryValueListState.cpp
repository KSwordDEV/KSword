// ============================================================
// RegistryValueListState.cpp
// 作用：
// 1) 值列表读取失败时，在值列表区域本身显示失败状态：
//    标题写“无法读取这个键的值”，说明写原因、怎么办，错误码放在末尾，并给“重试”按钮；
// 2) 读取成功但键下没有值时显示空态，与读取失败在外观和文字上区分开；
// 3) 把 Win32 / R0 错误码翻译成用户能看懂的原因（例如 5 是没有权限，2 是键已不存在）。
// 说明：状态覆盖层复用共享组件 ks::ui::ResultViewStateOverlay，本文件只负责注册表业务文字。
// ============================================================

#include "RegistryDock.h"
#include "RegistryWorkbenchAccess.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/ResultViewStateOverlay.h"

#include <QPointer>
#include <QTableWidget>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace
{
    // effectiveWin32Error：
    // - 作用：R0 通道只回传 NTSTATUS 时，把常见失败折算成对应的 Win32 错误码，统一后续文字判断；
    // - 传入 failure：读取失败的结构化错误码；
    // - 返回：可用于判断原因的 Win32 错误码；无法折算时返回 0。
    quint32 effectiveWin32Error(const RegistryAccessFailure& failure)
    {
        if (failure.win32Error != 0U)
        {
            return failure.win32Error;
        }
        switch (static_cast<quint32>(failure.ntStatus))
        {
        case 0xC0000022U: // STATUS_ACCESS_DENIED
            return ERROR_ACCESS_DENIED;
        case 0xC0000034U: // STATUS_OBJECT_NAME_NOT_FOUND
            return ERROR_FILE_NOT_FOUND;
        case 0xC000003AU: // STATUS_OBJECT_PATH_NOT_FOUND
            return ERROR_PATH_NOT_FOUND;
        case 0xC000017CU: // STATUS_KEY_DELETED
            return ERROR_KEY_DELETED;
        default:
            return 0U;
        }
    }

    // failureCodeSuffix：
    // - 作用：生成放在说明末尾的错误码括注；
    // - 传入 failure：读取失败的结构化错误码；
    // - 返回：“（错误 5）”或“（状态码 0xC0000022）”；没有任何错误码时返回空字符串。
    QString failureCodeSuffix(const RegistryAccessFailure& failure)
    {
        if (failure.win32Error != 0U)
        {
            return ks::i18n::sourceText(QStringLiteral("（错误 %1）")).arg(failure.win32Error);
        }
        if (failure.ntStatus != 0)
        {
            // ntStatusText：NTSTATUS 按 8 位大写十六进制书写，与系统文档一致。
            const QString ntStatusText = QStringLiteral("%1")
                .arg(static_cast<quint32>(failure.ntStatus), 8, 16, QLatin1Char('0'))
                .toUpper();
            return ks::i18n::sourceText(QStringLiteral("（状态码 0x%1）")).arg(ntStatusText);
        }
        return QString();
    }

    // failureReasonText：
    // - 作用：按错误码写出“原因 + 怎么办”（不含句末标点，后面接错误码括注）；
    // - 传入 failure：读取失败的结构化错误码；
    // - 返回：已翻译的原因文字；没有可判断的错误码时返回空字符串，由调用方改用原始诊断文本。
    QString failureReasonText(const RegistryAccessFailure& failure)
    {
        // 1) 驱动设备打不开：与具体错误码无关，内核读取根本没有进行。
        if (failure.driverUnavailable)
        {
            return ks::i18n::sourceText(QStringLiteral(
                "连接不上驱动，内核读取没有进行。确认驱动已加载后点重试"));
        }

        // 2) 其余按（折算后的）Win32 错误码分类。
        const quint32 code = effectiveWin32Error(failure); // code：用于判断原因的错误码。
        switch (code)
        {
        case ERROR_ACCESS_DENIED:
            if (failure.viaDriver)
            {
                return ks::i18n::sourceText(QStringLiteral(
                    "通过驱动读取也被拒绝。可在键树右键 › 键权限 中查看这个键的权限"));
            }
            return ks::i18n::sourceText(QStringLiteral(
                "当前账户没有读取这个键的权限。以管理员身份运行 KSword，或加载驱动后在“本机视图”下读取"));
        case ERROR_FILE_NOT_FOUND:
        case ERROR_PATH_NOT_FOUND:
        case ERROR_KEY_DELETED:
            return ks::i18n::sourceText(QStringLiteral(
                "这个键已不存在，可能已被删除或重命名。在左侧键树刷新上一级键后重新选择"));
        case ERROR_NOT_ENOUGH_MEMORY:
        case ERROR_OUTOFMEMORY:
        case ERROR_NO_SYSTEM_RESOURCES:
            return ks::i18n::sourceText(QStringLiteral(
                "系统资源不足，读取没有完成。关闭一些程序后点重试"));
        case ERROR_BADDB:
        case ERROR_REGISTRY_CORRUPT:
        case ERROR_REGISTRY_IO_FAILED:
            return ks::i18n::sourceText(QStringLiteral(
                "读取注册表文件时出错，数据可能已损坏。点重试；反复失败时检查系统盘是否有错误"));
        case ERROR_PRIVILEGE_NOT_HELD:
            return ks::i18n::sourceText(QStringLiteral(
                "缺少读取这个键所需的系统特权。以管理员身份运行 KSword 后重试"));
        case ERROR_INVALID_DATA:
            if (failure.viaDriver)
            {
                return ks::i18n::sourceText(QStringLiteral(
                    "驱动返回的数据无法识别，驱动版本可能与主程序不一致。重新加载 KSword 自带的驱动后重试"));
            }
            break;
        default:
            break;
        }

        // 3) 有错误码但不在上面几类：给通用建议；完全没有错误码时交给调用方。
        if (failure.win32Error != 0U || failure.ntStatus != 0)
        {
            return ks::i18n::sourceText(QStringLiteral(
                "读取这个键时出错。点重试；仍然失败时到日志里查看详情"));
        }
        return QString();
    }

    // valueListFailureContent：
    // - 作用：生成值列表失败态的全部文字（标题、说明、重试按钮）；
    // - 传入 failure：结构化错误码；rawError：原始诊断文本（没有错误码时作为原因显示）；
    // - 返回：当前界面语言下的状态文字。
    ks::ui::ResultViewStateContent valueListFailureContent(
        const RegistryAccessFailure& failure,
        const QString& rawError)
    {
        ks::ui::ResultViewStateContent content;
        content.title = ks::i18n::sourceText(QStringLiteral("无法读取这个键的值"));

        // 说明：原因 + 怎么办 + 末尾错误码；没有错误码（例如路径校验失败）时显示原始原因并提示检查路径。
        const QString reasonText = failureReasonText(failure); // reasonText：按错误码翻译的原因与建议。
        if (!reasonText.isEmpty())
        {
            content.detail = reasonText + failureCodeSuffix(failure);
        }
        else
        {
            content.detail = ks::i18n::packedSourceText(rawError)
                + QLatin1Char('\n')
                + ks::i18n::sourceText(QStringLiteral("检查地址栏中的路径和所选视图后点重试。"));
        }
        content.retryText = ks::i18n::sourceText(QStringLiteral("重试"));
        content.retryToolTip = ks::i18n::sourceText(QStringLiteral("重新读取这个键的值"));
        return content;
    }
}

void RegistryDock::showValueListFailure(
    const QString& path,
    const RegistryAccessFailure& failure,
    const QString& rawError)
{
    // 1) 日志保留原始诊断与错误码，界面只显示翻译后的原因。
    {
        kLogEvent logEvent; // logEvent：本次读取失败的日志事件。
        // ntStatusText：NTSTATUS 的十六进制写法，便于对照系统文档。
        const QString ntStatusText = QStringLiteral("%1")
            .arg(static_cast<quint32>(failure.ntStatus), 8, 16, QLatin1Char('0'));
        // viaDriverText：失败是否发生在驱动通道。
        const QString viaDriverText = failure.viaDriver ? QStringLiteral("true") : QStringLiteral("false");
        // 多参数 arg 一次替换全部占位符：路径或诊断文本里的“%数字”不会被二次替换。
        warn << logEvent
            << QStringLiteral("[RegistryDock] 值列表读取失败，路径=%1，Win32=%2，NTSTATUS=0x%3，驱动通道=%4，详情=%5")
                .arg(path, QString::number(failure.win32Error), ntStatusText, viaDriverText, rawError)
            << eol;
    }

    // 2) 底部状态栏保留原诊断文本（与以前一致），值列表区域显示可操作的失败状态。
    updateStatusBar(rawError);
    auto* const overlay = ks::ui::ResultViewStateOverlay::ensure(m_valueTable); // overlay：值列表上的状态覆盖层。
    if (overlay == nullptr)
    {
        return;
    }

    // 3) 重试：与工具栏“刷新”相同，重新判断读取通道并重读当前键。
    const QPointer<RegistryDock> guarded(this); // guarded：重试回调执行时核验页面仍存活。
    overlay->showState(
        ks::ui::ResultViewStateKind::Failed,
        [failure, rawError]() { return valueListFailureContent(failure, rawError); },
        [guarded]() {
            if (guarded)
            {
                guarded->refreshCurrentKey(true);
            }
        });
}

void RegistryDock::showValueListEmpty(const bool complete, const QString& warning)
{
    auto* const overlay = ks::ui::ResultViewStateOverlay::ensure(m_valueTable); // overlay：值列表上的状态覆盖层。
    if (overlay == nullptr)
    {
        return;
    }

    // 1) 读取完整且没有值：只显示一行说明，不给重试按钮。
    if (complete)
    {
        overlay->showState(ks::ui::ResultViewStateKind::Empty, []() {
            ks::ui::ResultViewStateContent content;
            content.detail = ks::i18n::sourceText(QStringLiteral("这个键下没有值。"));
            return content;
        });
        return;
    }

    // 2) 读取不完整且一个值也没拿到：不能说“没有值”，写明结果不完整并允许重试。
    const QPointer<RegistryDock> guarded(this); // guarded：重试回调执行时核验页面仍存活。
    overlay->showState(
        ks::ui::ResultViewStateKind::Empty,
        [warning]() {
            ks::ui::ResultViewStateContent content;
            content.title = ks::i18n::sourceText(QStringLiteral("没有读到任何值，结果不完整"));
            content.detail = ks::i18n::packedSourceText(warning);
            content.retryText = ks::i18n::sourceText(QStringLiteral("重试"));
            content.retryToolTip = ks::i18n::sourceText(QStringLiteral("重新读取这个键的值"));
            return content;
        },
        [guarded]() {
            if (guarded)
            {
                guarded->refreshCurrentKey(true);
            }
        });
}

void RegistryDock::clearValueListState()
{
    // 覆盖层不存在时 ensure 会创建一个隐藏实例（只是三个控件），随后的读取结果直接复用它。
    auto* const overlay = ks::ui::ResultViewStateOverlay::ensure(m_valueTable); // overlay：值列表上的状态覆盖层。
    if (overlay != nullptr)
    {
        overlay->clearState();
    }
}
