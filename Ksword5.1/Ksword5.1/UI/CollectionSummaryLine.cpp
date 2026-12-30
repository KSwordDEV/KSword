#include "CollectionSummaryLine.h"

#include "ThemeStatusRole.h"
#include "../Internationalization/LanguageManager.h"

#include <QLocale>
#include <QSizePolicy>

namespace ks::ui
{
    namespace
    {
        // usesFullWidthPunctuation 作用：中文界面用全角括号与逗号，其它语言用半角，避免英文界面混入中文标点。
        bool usesFullWidthPunctuation()
        {
            return ks::i18n::LanguageManager::instance().currentLanguageId().startsWith(
                QStringLiteral("zh"), Qt::CaseInsensitive);
        }
    }

    CollectionSummaryLine::CollectionSummaryLine(QWidget* parent)
        : QLabel(parent)
    {
        // 摘要行允许换行与选中复制，窄窗下不会把文字挤成省略号。
        setWordWrap(true);
        setTextInteractionFlags(Qt::TextSelectableByMouse);
        setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        setObjectName(QStringLiteral("ksCollectionSummaryLine"));
    }

    void CollectionSummaryLine::setIdleText(const QString& text)
    {
        // 未采集：次级文字色，提示用户下一步可以做什么。
        setText(text);
        ApplyStatusRole(this, StatusRole::Idle);
    }

    void CollectionSummaryLine::setCollecting(const QString& stageText)
    {
        // 采集中：信息色；阶段说明由页面翻译后传入。
        QString text = ks::i18n::sourceText(QStringLiteral("正在采集…"));
        if (!stageText.isEmpty())
        {
            text += QStringLiteral(" ") + stageText;
        }
        setText(text);
        ApplyStatusRole(this, StatusRole::Info);
    }

    void CollectionSummaryLine::setCollecting(const QString& stageText, const qint64 done, const qint64 total)
    {
        // 计数拼进阶段说明后复用旧写法，颜色与前缀保持一致。
        setCollecting(formatStageProgress(stageText, done, total));
    }

    QString CollectionSummaryLine::formatStageProgress(const QString& stageText, const qint64 done, const qint64 total)
    {
        // count：按界面语言分组的计数；总量未知时只写已完成量。
        const QLocale locale;
        QString count;
        if (total > 0)
        {
            const qint64 clampedDone = qBound<qint64>(0, done, total);
            count = locale.toString(clampedDone) + QStringLiteral("/") + locale.toString(total);
        }
        else if (done >= 0)
        {
            count = locale.toString(done);
        }

        // 只有一部分可用时直接返回那一部分，避免出现空括号或孤立括号。
        if (count.isEmpty())
        {
            return stageText;
        }
        if (stageText.isEmpty())
        {
            return count;
        }

        // 中文界面用全角括号，其它语言用半角括号加空格。
        if (usesFullWidthPunctuation())
        {
            return stageText + QStringLiteral("（") + count + QStringLiteral("）");
        }
        return stageText + QStringLiteral(" (") + count + QStringLiteral(")");
    }

    void CollectionSummaryLine::setSummary(const CollectionSummary& summary)
    {
        // 不完整或存在需关注项时用警告色，否则用信息色；
        // 不用成功色，避免把“未发现异常”渲染成“已确认安全”。
        setText(formatSummary(summary));
        if (summary.partial || summary.attention > 0)
        {
            ApplyStatusRole(this, StatusRole::Warning);
            return;
        }
        ApplyStatusRole(this, StatusRole::Info);
    }

    void CollectionSummaryLine::setFailed(const QString& reason)
    {
        // 失败：错误色，原因放在冒号后面。
        QString text = ks::i18n::sourceText(QStringLiteral("采集失败"));
        if (!reason.isEmpty())
        {
            QString separator = QStringLiteral(": ");
            if (usesFullWidthPunctuation())
            {
                separator = QStringLiteral("：");
            }
            text += separator + reason;
        }
        setText(text);
        ApplyStatusRole(this, StatusRole::Error);
    }

    QString CollectionSummaryLine::formatSummary(const CollectionSummary& summary)
    {
        // head：结论在前，先写完成/不完整，再写总数与需关注数。
        QString head;
        if (summary.partial)
        {
            head = ks::i18n::sourceText(QStringLiteral("采集不完整：共 %1 项，需关注 %2 项"));
        }
        else
        {
            head = ks::i18n::sourceText(QStringLiteral("采集完成：共 %1 项，需关注 %2 项"));
        }
        QString text = head.arg(summary.total).arg(summary.attention);

        // breakdown：分项计数放在括号内，页面已翻译好每一项。
        if (!summary.breakdown.isEmpty())
        {
            if (usesFullWidthPunctuation())
            {
                text += QStringLiteral("（") + summary.breakdown.join(QStringLiteral("，")) + QStringLiteral("）");
            }
            else
            {
                text += QStringLiteral(" (") + summary.breakdown.join(QStringLiteral(", ")) + QStringLiteral(")");
            }
        }

        // shown：筛选后显示的行数，让用户知道表里少了多少。
        if (summary.shown >= 0)
        {
            text += QStringLiteral(" · ") + ks::i18n::sourceText(QStringLiteral("显示 %1 项")).arg(summary.shown);
        }

        // sampledAt：采集完成时间，只显示时分秒。
        if (summary.sampledAt.isValid())
        {
            text += QStringLiteral(" · ") + ks::i18n::sourceText(QStringLiteral("采集于 %1"))
                .arg(summary.sampledAt.toLocalTime().toString(QStringLiteral("HH:mm:ss")));
        }

        // elapsedMs：耗时按秒保留一位小数。
        if (summary.elapsedMs >= 0)
        {
            const double seconds = static_cast<double>(summary.elapsedMs) / 1000.0;
            text += QStringLiteral(" · ") + ks::i18n::sourceText(QStringLiteral("用时 %1 秒"))
                .arg(seconds, 0, 'f', 1);
        }

        // partialReason：不完整的原因放在最后。
        if (summary.partial && !summary.partialReason.isEmpty())
        {
            text += QStringLiteral(" · ") + summary.partialReason;
        }
        return text;
    }
}
