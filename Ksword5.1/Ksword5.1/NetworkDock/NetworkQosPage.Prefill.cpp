// ============================================================
// NetworkQosPage.Prefill.cpp
// 作用：
// 1) 为指定程序新建“按程序限速”的 QoS 策略草稿（报文表、Cross-View 右键“为此程序限速”使用）；
// 2) 判断编辑区有没有尚未保存的修改，替换前先请用户确认。
// 本文件只填编辑区，不保存策略；写入系统仍由用户点击“保存策略”完成。
// ============================================================

#include "NetworkQosPage.h"

#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"

#include <QDir>
#include <QDoubleSpinBox>
#include <QFileInfo>
#include <QLabel>
#include <QLineEdit>
#include <QPointer>

#include <tuple>

namespace
{
    using ks::r3::network::QosPolicy;

    // draftFieldsEqual：
    // - 作用：比较两份草稿里用户能在编辑区改动的字段是否全部相同；
    // - 入参 left/right：form() 得到的草稿；来源、只读说明等编辑区改不了的字段不参与比较；
    // - 返回：全部相同为 true。
    bool draftFieldsEqual(const QosPolicy& left, const QosPolicy& right)
    {
        // 两边按同一顺序打包成引用元组后整体比较，避免逐字段手写比较时漏掉某一项。
        return std::tie(left.policyId, left.applicationPath, left.outboundBytesPerSecond, left.scope,
                   left.protocol, left.sourcePrefix, left.destinationPrefix, left.sourcePortStart,
                   left.sourcePortEnd, left.destinationPortStart, left.destinationPortEnd, left.dscp,
                   left.priority8021, left.precedence, left.enabled)
            == std::tie(right.policyId, right.applicationPath, right.outboundBytesPerSecond, right.scope,
                   right.protocol, right.sourcePrefix, right.destinationPrefix, right.sourcePortStart,
                   right.sourcePortEnd, right.destinationPortStart, right.destinationPortEnd, right.dscp,
                   right.priority8021, right.precedence, right.enabled);
    }
}

bool NetworkQosPage::hasUnsavedDraft() const
{
    // 只读的系统 / 提供者策略在编辑区里改不了，替换它不会丢失任何内容。
    if (!m_managed)
    {
        return false;
    }
    // current：编辑区当前内容；与最近一次新建 / 载入时的快照比较。
    const QosPolicy current = form();
    return !draftFieldsEqual(current, m_draftBaseline);
}

bool NetworkQosPage::prefillApplicationDraft(const QString& applicationPath)
{
    // nativePath：统一成反斜杠格式的程序路径，与“选择程序…”按钮填入的格式一致。
    const QString nativePath = QDir::toNativeSeparators(applicationPath.trimmed());
    if (nativePath.isEmpty())
    {
        return false;
    }
    // programName：只取文件名，用在编辑区说明里。
    const QString programName = QFileInfo(nativePath).fileName();

    // 1) 编辑区有未保存的修改：先确认；取消时保留原内容并在状态行说明。
    if (hasUnsavedDraft())
    {
        // request：确认框的全部文字；确认按钮写动作本身，默认按钮与 Esc 都落在“取消”。
        ks::ui::DestructiveConfirmRequest request;
        request.windowTitle = ks::i18n::sourceText(QStringLiteral("替换 QoS 草稿"));
        request.headline = ks::i18n::sourceText(QStringLiteral("编辑区里有尚未保存的修改。"));
        request.actionTitle = ks::i18n::sourceText(QStringLiteral("替换为新草稿"));
        request.targetDescription = ks::i18n::sourceText(QStringLiteral("新草稿的程序：%1")).arg(nativePath);
        request.riskDescription = ks::i18n::sourceText(
            QStringLiteral("替换后，编辑区里未保存的修改会丢失；已保存的策略不受影响。"));
        // owner：确认框是模态的，关闭前页面可能被销毁。
        const QPointer<NetworkQosPage> owner(this);
        const bool confirmed = ks::ui::confirmDestructiveAction(this, request);
        if (!owner)
        {
            return false;
        }
        if (!confirmed)
        {
            m_status->setText(ks::i18n::sourceText(QStringLiteral("已取消，编辑区保留原来的内容。")));
            return false;
        }
    }

    // 2) 新建草稿：reset() 清空编辑区并选回“指定应用映像”，再填入程序路径。
    //    代次加一：保存中的旧策略回写时不再改动这份新草稿。
    reset();
    ++m_draftGeneration;
    m_path->setText(nativePath);
    // 预填后的内容作为新快照：只填了路径、尚未改动时，再次预填不必确认。
    m_draftBaseline = form();

    // 3) 说明下一步：只预填，填好上限并点击“保存策略”才写入系统。
    m_identity->setText(ks::i18n::sourceText(
        QStringLiteral("为 %1 新建的限速草稿：填写上行带宽上限后点击“保存策略”，才会写入系统。"))
        .arg(programName));
    m_status->setText(ks::i18n::sourceText(QStringLiteral("已填入程序路径，尚未保存。")));
    updateButtons();

    // 4) 焦点放到上行带宽上限，用户可直接输入；页面仍在读取策略时输入框不可用，跳过。
    if (m_rate->isEnabled())
    {
        m_rate->setFocus(Qt::OtherFocusReason);
        m_rate->selectAll();
    }
    return true;
}
