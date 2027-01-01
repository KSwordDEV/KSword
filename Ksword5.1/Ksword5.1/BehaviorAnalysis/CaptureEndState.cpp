#include "CaptureEndState.h"

#include "../Internationalization/LanguageManager.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QJsonParseError>
#include <QJsonValue>

// ============================================================
// CaptureEndState.cpp
// 作用：把采集后端发布的收尾说明 JSON 翻成“类别 + 说明”的收尾项。
// 说明 JSON 的来源：CooperativeApiReceipt::CleanupJson()，由 PassiveApiCaptureOwner 写进回执的
//   captureRecovery 字段。顶层字段 api / etwComplete / networkComplete / handoffComplete / handoff /
//   exceptionPending 分别对应 API 采集、ETW、网络记录、交接模块和重试异常。
// 只读字段、不补推断：字段缺失或类型不符时不算没完成；全部读不出时由调用方给出兜底说明。
// ============================================================

namespace ks::behavior_analysis
{
    namespace
    {
        using ks::i18n::sourceText;

        // JsonUnsigned 作用：读取非负整数；后端有的字段写成 JSON 数字，有的写成十进制字符串。
        // 传入：value 为 JSON 值；传出：读到的数值，缺失、负数或无法解析时返回 0。
        quint64 JsonUnsigned(const QJsonValue& value)
        {
            if (value.isString())
            {
                bool ok = false; // 字符串是否为合法十进制整数。
                const qulonglong parsed = value.toString().toULongLong(&ok); // 十进制解析结果。
                return ok ? static_cast<quint64>(parsed) : 0;
            }
            if (value.isDouble())
            {
                const double number = value.toDouble(); // JSON 数字统一按 double 读取，错误码远小于精度上限。
                if (number <= 0.0 || number >= 18446744073709551615.0)
                {
                    return 0;
                }
                return static_cast<quint64>(number);
            }
            return 0;
        }

        // IsFalse 作用：字段存在且明确为 false 时返回 true；缺字段或不是布尔值都不算没完成。
        // 传入：object 为所在对象；key 为字段名。
        bool IsFalse(const QJsonObject& object, const QString& key)
        {
            const QJsonValue value = object.value(key); // 字段原值。
            return value.isBool() && !value.toBool();
        }

        // IsTrue 作用：字段存在且明确为 true 时返回 true。
        // 传入：object 为所在对象；key 为字段名。
        bool IsTrue(const QJsonObject& object, const QString& key)
        {
            const QJsonValue value = object.value(key); // 字段原值。
            return value.isBool() && value.toBool();
        }

        // AppendApiItems 作用：API 采集没停下时，逐项写出停止信号、各目标进程的拦截卸下与剩余数据。
        // 传入：api 为收尾说明中的 api 对象（ApiCaptureCleanupJson）；items 为输出列表。
        void AppendApiItems(const QJsonObject& api, QVector<CaptureCleanupItem>& items)
        {
            if (!IsFalse(api, QStringLiteral("complete")))
            {
                return; // API 采集已确认收尾，或没有这项责任。
            }
            const QString category = sourceText(QStringLiteral("API 采集")); // 本组各项的类别名。
            const qsizetype before = items.size(); // 用来判断是否写出了具体项。
            if (IsFalse(api, QStringLiteral("stopMarkerWritten")))
            {
                items.push_back({category, sourceText(QStringLiteral("停止信号还没送达目标里的监控组件"))});
            }
            // 逐个目标进程：已确认收尾（卸下拦截并读完数据，或进程退出且连接断开）的跳过。
            const QJsonArray processes = api.value(QStringLiteral("processes")).toArray(); // 原读端的各进程事实。
            for (const QJsonValue& entry : processes)
            {
                const QJsonObject process = entry.toObject(); // 单个目标进程。
                const QJsonObject termination = process.value(QStringLiteral("termination")).toObject(); // 结束依据。
                if (IsTrue(termination, QStringLiteral("cleanupSettled")))
                {
                    continue;
                }
                const quint64 pid = JsonUnsigned(process.value(QStringLiteral("pid"))); // 目标进程 PID。
                const QJsonObject targetExit = process.value(QStringLiteral("targetExit")).toObject(); // 退出事实。
                if (IsTrue(targetExit, QStringLiteral("exited")))
                {
                    items.push_back({category, sourceText(QStringLiteral("PID %1 已退出，监控连接还没断开")).arg(pid)});
                    continue;
                }
                if (IsFalse(process, QStringLiteral("hooksRemoved")))
                {
                    items.push_back({category, sourceText(QStringLiteral("PID %1 里的 API 拦截还没卸下")).arg(pid)});
                }
                if (IsFalse(process, QStringLiteral("cleanPipeEof")))
                {
                    const quint64 pipeError = JsonUnsigned(process.value(QStringLiteral("pipeError"))); // 读管道的 Win32 错误。
                    items.push_back({category, AppendCaptureErrorCode(
                        sourceText(QStringLiteral("PID %1 的剩余数据还没读完")).arg(pid), pipeError)});
                }
            }
            if (IsTrue(api, QStringLiteral("brokerTransferPending")))
            {
                // brokerTransferPending：子进程的监控仍由原交接方持有，还没收回。
                items.push_back({category, sourceText(QStringLiteral("子进程的监控交接还没完成"))});
            }
            if (IsTrue(api, QStringLiteral("exceptionPending")))
            {
                items.push_back({category, sourceText(QStringLiteral("停止采集时出错"))});
            }
            if (items.size() == before)
            {
                items.push_back({category, sourceText(QStringLiteral("采集还没停下"))}); // 没有可细分的字段时给总述。
            }
        }

        // AppendHandoffItems 作用：交接模块没收尾时，按管道、Hook 释放、线程/进程控制、执行记录写入细分。
        // 传入：handoff 为收尾说明中的 handoff 对象（交接模块的当前状态）；items 为输出列表。
        void AppendHandoffItems(const QJsonObject& handoff, QVector<CaptureCleanupItem>& items)
        {
            // 本组各项的类别名：交接模块承担自动跟踪、暂停/继续与执行断点，界面用用户熟悉的说法。
            const QString category = sourceText(QStringLiteral("自动跟踪与进程控制"));
            const qsizetype before = items.size(); // 用来判断是否写出了具体项。

            // 1) 管道：各被跟踪来源的监控连接；首个管道错误码附在第一条上。
            const quint64 pipeError = JsonUnsigned(handoff.value(QStringLiteral("firstPipeError"))); // 首个管道错误。
            bool pipeErrorShown = false; // 错误码只写一次。
            const QJsonArray sources = handoff.value(QStringLiteral("sources")).toArray(); // 原来源与跟踪来源。
            for (const QJsonValue& entry : sources)
            {
                const QJsonObject source = entry.toObject(); // 单个来源；首个原来源没有 cleanupComplete 字段。
                if (!IsFalse(source, QStringLiteral("cleanupComplete")))
                {
                    continue;
                }
                QString text = sourceText(QStringLiteral("PID %1 的监控连接还没关闭"))
                    .arg(JsonUnsigned(source.value(QStringLiteral("pid")))); // 本条说明。
                if (!pipeErrorShown)
                {
                    text = AppendCaptureErrorCode(text, pipeError);
                    pipeErrorShown = true;
                }
                items.push_back({category, text});
            }
            if (IsTrue(handoff, QStringLiteral("closeWaitTimedOut")))
            {
                items.push_back({category, sourceText(QStringLiteral("等待监控连接关闭超时"))});
            }

            // 2) Hook 释放：窗口 Hook 还有释放没完成。
            if (IsTrue(handoff, QStringLiteral("windowHookReleasesPending")) ||
                IsTrue(handoff, QStringLiteral("windowHookReleasesIncomplete")))
            {
                items.push_back({category, sourceText(QStringLiteral("窗口 Hook 还没释放"))});
            }

            // 3) 线程与进程控制：仍由交接模块挂起的线程、暂停中的进程。
            qsizetype suspendedThreads = 0; // 交接模块仍持有挂起的线程数。
            const QJsonArray threadControls = handoff.value(QStringLiteral("threadControls")).toArray(); // 各线程控制状态。
            for (const QJsonValue& entry : threadControls)
            {
                if (IsTrue(entry.toObject(), QStringLiteral("suspendOwned")))
                {
                    ++suspendedThreads;
                }
            }
            if (suspendedThreads > 0)
            {
                items.push_back({category, sourceText(QStringLiteral("还有 %1 个线程处于暂停，还没恢复")).arg(suspendedThreads)});
            }
            const quint64 heldMembers = JsonUnsigned(handoff.value(QStringLiteral("heldMembers"))); // 暂停中的进程数。
            const bool collection = !handoff.value(QStringLiteral("collectionId")).toString().isEmpty(); // 是否建立过进程集合。
            if (heldMembers > 0)
            {
                items.push_back({category, sourceText(QStringLiteral("还有 %1 个进程处于暂停，还没恢复")).arg(heldMembers)});
            }
            else if (collection && IsFalse(handoff, QStringLiteral("clean")))
            {
                items.push_back({category, sourceText(QStringLiteral("进程控制还没释放"))});
            }
            if (IsTrue(handoff, QStringLiteral("explicitTargetsIncomplete")))
            {
                items.push_back({category, sourceText(QStringLiteral("追加目标的收尾还没完成"))});
            }

            // 4) 执行记录写入：执行停点、异常记录或最后一批原生记录还没写进项目。
            const bool executionPending = IsTrue(handoff, QStringLiteral("executionArchivePending")) ||
                IsTrue(handoff, QStringLiteral("exceptionArchivePending")) ||
                IsTrue(handoff, QStringLiteral("nativePublicationPending")) ||
                (collection && IsFalse(handoff, QStringLiteral("nativeFinalDrainConfirmed"))); // 执行记录是否还没写完。
            if (executionPending)
            {
                quint64 archiveError = JsonUnsigned(handoff.value(QStringLiteral("firstExecutionArchiveError"))); // 写入错误码。
                if (archiveError == 0)
                {
                    archiveError = JsonUnsigned(handoff.value(QStringLiteral("exceptionArchiveError")));
                }
                if (archiveError == 0)
                {
                    archiveError = JsonUnsigned(handoff.value(QStringLiteral("archiveError")));
                }
                items.push_back({category, AppendCaptureErrorCode(sourceText(QStringLiteral("执行记录还没写完")), archiveError)});
            }
            if (items.size() == before)
            {
                items.push_back({category, sourceText(QStringLiteral("还没收尾"))}); // 没有可细分的字段时给总述。
            }
        }
    }

    // 解析收尾说明并按固定顺序输出：API 采集 → ETW → 网络记录 → 交接模块 → 重试异常。
    QVector<CaptureCleanupItem> DescribeCaptureCleanupJson(const QString& cleanupJson)
    {
        QVector<CaptureCleanupItem> items; // 没完成的收尾项。
        if (cleanupJson.isEmpty())
        {
            return items;
        }
        QJsonParseError parseError{}; // 解析失败时不猜测任何一项。
        const QJsonDocument document = QJsonDocument::fromJson(cleanupJson.toUtf8(), &parseError); // 回执原文。
        if (parseError.error != QJsonParseError::NoError || !document.isObject())
        {
            return items;
        }
        const QJsonObject root = document.object(); // 收尾说明顶层对象。
        const QJsonValue api = root.value(QStringLiteral("api")); // API 采集的收尾状态，未启动时为 null。
        if (api.isObject())
        {
            AppendApiItems(api.toObject(), items);
        }
        if (IsFalse(root, QStringLiteral("etwComplete")))
        {
            items.push_back({sourceText(QStringLiteral("ETW 事件")), sourceText(QStringLiteral("采集还没停止"))});
        }
        if (IsFalse(root, QStringLiteral("networkComplete")))
        {
            items.push_back({sourceText(QStringLiteral("网络记录")), sourceText(QStringLiteral("采集还没停止"))});
        }
        if (IsFalse(root, QStringLiteral("handoffComplete")))
        {
            const QJsonValue handoff = root.value(QStringLiteral("handoff")); // 交接模块的当前状态。
            if (handoff.isObject())
            {
                AppendHandoffItems(handoff.toObject(), items);
            }
            else
            {
                items.push_back({sourceText(QStringLiteral("自动跟踪与进程控制")), sourceText(QStringLiteral("还没收尾"))});
            }
        }
        if (IsTrue(root, QStringLiteral("exceptionPending")))
        {
            items.push_back({sourceText(QStringLiteral("收尾出错")), sourceText(QStringLiteral("重试收尾时出错"))});
        }
        return items;
    }

    // 运行屏逐行显示“类别：说明”；两段一次替换，说明里的数字不会被当成占位符。
    QString CaptureCleanupItemLine(const CaptureCleanupItem& item)
    {
        return ks::i18n::sourceText(QStringLiteral("%1：%2")).arg(item.category, item.detail);
    }

    // 错误码统一放在说明末尾的括号里；说明与错误码一次替换。
    QString AppendCaptureErrorCode(const QString& text, quint64 error)
    {
        if (error == 0)
        {
            return text;
        }
        return ks::i18n::sourceText(QStringLiteral("%1（错误 %2）")).arg(text, QString::number(error));
    }
}
