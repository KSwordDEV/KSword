#include "FullEventStreamConfirm.h"

// ============================================================
// FullEventStreamConfirm.cpp
// 作用：实现“完整信息流”开关的共享文字与开启前风险确认。
// 确认框复用 Framework 的不可逆操作确认框（无记忆版），每次开启都要确认，不提供“不再弹出”。
// ============================================================

#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"

namespace ks::ui
{
    QString FullEventStreamButtonText()
    {
        // 按钮文字：动词短语以外的名词开关，和“暂停”“清空”等同排按钮并列，保持简短。
        return ks::i18n::sourceText(QStringLiteral("完整信息流"));
    }

    QString FullEventStreamToolTip()
    {
        // 悬停说明：一句话写清效果和前提（开启前会确认风险）。
        return ks::i18n::sourceText(QStringLiteral("显示全部事件，不限条数、不丢弃积压；开启前会提示内存风险。"));
    }

    QString FullEventStreamActiveText()
    {
        // 状态提示：开启期间常驻显示，提醒用户随时可以关闭恢复上限。
        return ks::i18n::sourceText(QStringLiteral("完整信息流已开启：事件不限条数，内存占用会持续增长，关闭开关即恢复上限。"));
    }

    bool ConfirmFullEventStream(QWidget* const parent, const QString& pageName)
    {
        // request：确认框的全部文字；所有文字在这里翻译好再交给共享确认框。
        DestructiveConfirmRequest request;
        request.windowTitle = ks::i18n::sourceText(QStringLiteral("开启完整信息流"));
        request.headline = ks::i18n::sourceText(QStringLiteral("即将在“%1”显示完整信息流。")).arg(pageName);
        request.actionTitle = ks::i18n::sourceText(QStringLiteral("开启完整信息流"));
        request.targetDescription = ks::i18n::sourceText(
            QStringLiteral("不再限制显示的事件条数，积压的事件也不再丢弃，全部保留在内存里显示。"));
        request.riskDescription = ks::i18n::sourceText(
            QStringLiteral("事件量大时可能很快占满电脑内存，甚至让 KSword 崩溃。关闭开关后恢复原来的上限。"));
        return confirmDestructiveAction(parent, request);
    }
}
