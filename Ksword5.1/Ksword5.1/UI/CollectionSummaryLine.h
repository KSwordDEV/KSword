#pragma once

// ============================================================
// CollectionSummaryLine.h
// 作用：
// 1) 各列表页与首页底部统一的“采集摘要行”，固定说明这次结果的来源：
//    共多少项、需关注多少、显示多少、什么时候采集、用了多久；
// 2) 区分采集中 / 完成 / 不完整 / 失败四种状态，颜色走全局语义状态色
//    （ApplyStatusRole），控件自身不持有颜色样式；
// 3) 页面只填数字和已翻译的分项文字，摘要句式由组件统一生成。
// ============================================================

#include <QDateTime>
#include <QLabel>
#include <QString>
#include <QStringList>

namespace ks::ui
{
    // CollectionSummary 作用：一次采集结果的摘要数据。
    struct CollectionSummary
    {
        int total = 0;            // total：本次采集到的对象总数。
        int attention = 0;        // attention：其中需要关注的数量。
        QStringList breakdown;    // breakdown：已翻译的分项文字，如“可疑 2”“隐藏 1”，按顺序拼接。
        int shown = -1;           // shown：当前筛选后显示的行数；-1 表示不显示这一段。
        QDateTime sampledAt;      // sampledAt：采集完成时间；无效时不显示。
        qint64 elapsedMs = -1;    // elapsedMs：采集耗时毫秒；负数时不显示。
        bool partial = false;     // partial：本次采集是否不完整（超时、取消、部分来源失败）。
        QString partialReason;    // partialReason：不完整的原因（已翻译），partial 为真时追加。
    };

    // ============================================================
    // CollectionSummaryLine
    // 调用方式：页面底部 new 一个，采集开始调用 setCollecting，
    //          结束调用 setSummary 或 setFailed。
    // ============================================================
    class CollectionSummaryLine final : public QLabel
    {
    public:
        explicit CollectionSummaryLine(QWidget* parent = nullptr);

        // setIdleText 作用：显示尚未采集时的提示文字（已翻译），使用次级文字色。
        void setIdleText(const QString& text);

        // setCollecting 作用：显示“正在采集”，可附加已翻译的阶段说明。
        void setCollecting(const QString& stageText = QString());

        // setCollecting（带计数版本）作用：显示“正在采集… 阶段（done/total）”。
        // 调用方式：进度回调里调用，例如 setCollecting(阶段文字, 3, 7)。
        // 传入：stageText 为已翻译的阶段说明；done 为已完成量；total 为总量，<= 0 时只显示 done，
        //      done 也小于 0 时退化为不带计数的旧写法。
        void setCollecting(const QString& stageText, qint64 done, qint64 total);

        // setSummary 作用：按摘要数据生成完成/不完整状态文字并着色。
        void setSummary(const CollectionSummary& summary);

        // setFailed 作用：显示采集失败与原因（已翻译）。
        void setFailed(const QString& reason);

        // formatSummary 作用：只生成摘要文字不改控件，供导出或提示复用。
        // 返回：当前语言下的完整摘要句。
        static QString formatSummary(const CollectionSummary& summary);

        // formatStageProgress 作用：把阶段文字与计数拼成“阶段（3/7）”，中文界面用全角括号。
        // 调用方式：InlineProgressStrip 等进度控件共用，保证计数写法一致。
        // 传入：stageText 为已翻译阶段文字（可空）；done/total 含义同 setCollecting 带计数版本。
        // 返回：拼好的文字；阶段为空时只返回计数本身，计数无效时只返回阶段文字。
        static QString formatStageProgress(const QString& stageText, qint64 done, qint64 total);
    };
}
