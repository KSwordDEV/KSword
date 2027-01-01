// ============================================================
// HttpsRootTrustRow.cpp
// 作用：HttpsRootTrustRow 的实现（声明与调用方式见 HttpsRootTrustRow.h）。
// 约定：
// - 读取与删除只走“KSword 留下的内容”的同一条目（cert_https_root_trusted）：
//   按主题 CN=Ksword HTTPS Root CA 匹配当前用户自己的受信任根存储，按指纹删除；
// - 删除前冻结上一次读取到的证书行为目标，Remove 会按条目重新检查一遍，目标不在其中时拒绝；
// - 删除后在同一个后台任务里立即重新读取，界面直接显示删除后的真实状态；
// - 只删除受信任根存储里的副本，KSword 自己保存的证书副本和私钥不动（仍可在“KSword 留下的内容”里删除）。
// ============================================================

#include "HttpsRootTrustRow.h"

#include "../Framework.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/AsyncOperation.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ThemedMessageBox.h"
#include "../UI/ToolbarMetrics.h"
#include "../ksword/persist/persist_catalog.h"
#include "../ksword/persist/persist_locate.h"
#include "../ksword/persist/persist_remove.h"
#include "../ksword/persist/persist_scan.h"
#include "../theme.h"

#include <QCoreApplication>
#include <QDir>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QMessageBox>
#include <QPointer>
#include <QPushButton>
#include <QShowEvent>
#include <QString>
#include <QStringList>

#include <exception> // std::exception_ptr：后台任务异常的失败回调参数。
#include <string>    // std::wstring：证书位置与主程序目录。
#include <utility>   // std::move：回调与结果转交。

namespace network_dock_detail
{
    namespace
    {
        // kTrustedRootEntryId：“KSword 留下的内容”里“HTTPS 解析根证书（受信任的根）”条目的稳定 ID。
        constexpr char kTrustedRootEntryId[] = "cert_https_root_trusted";

        // kRootCertificateName：根证书主题名；Windows 自己的删除确认框也显示这个名字，确认框照写便于对照。
        constexpr char kRootCertificateName[] = "Ksword HTTPS Root CA";

        // TrustQueryResult：一次后台读取的结果，只含值，可跨线程传递。
        struct TrustQueryResult
        {
            int trustedCount = 0;                               // trustedCount：受信任根存储里 KSword 根证书的张数。
            std::vector<ks::persist::ScanRow> removableRows;    // removableRows：现在可以删除的证书行。
            std::uint32_t readErrorCode = 0;                    // readErrorCode：无法读取时的错误码；0 表示读取成功。
        };

        // RemovalRequest：一次删除事务的值请求；后台线程只读它。
        struct RemovalRequest
        {
            std::vector<ks::persist::RemoveTarget> targets;     // targets：确认时冻结的删除目标。
            ks::persist::RemoveOptions options;                 // options：删除环境（父窗口、主程序目录、权限、PID）。
            ks::persist::ScanRequest verifyRequest;             // verifyRequest：删除后重新读取用的检查请求。
        };

        // RemovalResult：一次删除事务的结果：每个目标的回执，以及删除后重新读取到的状态。
        struct RemovalResult
        {
            std::vector<ks::persist::RemoveOutcome> outcomes;   // outcomes：与 targets 同序的删除回执。
            TrustQueryResult after;                             // after：删除后重新读取的信任状态。
        };

        // RemovalSummary：把删除回执归成三类，界面据此写结果。
        struct RemovalSummary
        {
            int removedCount = 0;        // removedCount：已删除或本来就已不存在的证书数。
            int canceledCount = 0;       // canceledCount：用户在 Windows 确认框里选了“否”的证书数。
            int failedCount = 0;         // failedCount：其它原因没有删除的证书数。
            std::uint32_t firstErrorCode = 0; // firstErrorCode：第一个失败的错误码；0 表示没有错误码。
        };

        // makeScanRequest 作用：在界面线程生成检查请求（主程序目录、权限、PID），交给后台线程使用。
        // 调用方式：const ks::persist::ScanRequest request = makeScanRequest();
        // 传入：无。传出：不统计大小、非救援实例的检查请求。
        ks::persist::ScanRequest makeScanRequest()
        {
            ks::persist::ScanRequest scanRequest;
            // 主程序目录：与“KSword 留下的内容”同一来源（主模块路径），取不到时退回 Qt 的程序目录。
            scanRequest.exeDir = ks::persist::ModuleDirectory();
            if (scanRequest.exeDir.empty())
            {
                scanRequest.exeDir = QDir::toNativeSeparators(QCoreApplication::applicationDirPath()).toStdWString();
            }
            scanRequest.elevated = ks::persist::IsProcessElevatedNative();
            scanRequest.rescue = false;
            scanRequest.selfPid = static_cast<std::uint32_t>(::GetCurrentProcessId());
            scanRequest.measureSizes = false;
            return scanRequest;
        }

        // queryTrustedRoot 作用：在后台线程读取受信任根存储里的 KSword 根证书（复用持久化内容清单的同一条目）。
        // 调用方式：只在后台 worker 里调用：TrustQueryResult result = queryTrustedRoot(request);
        // 传入：scanRequest 为检查请求。传出：张数、可删除的行与读取错误码。
        TrustQueryResult queryTrustedRoot(const ks::persist::ScanRequest& scanRequest)
        {
            TrustQueryResult result;
            const ks::persist::EntryDef* entry = ks::persist::FindEntry(kTrustedRootEntryId);
            if (entry == nullptr)
            {
                // 清单里没有这个条目属于构建错误；按“无法读取”显示，不猜测状态。
                result.readErrorCode = static_cast<std::uint32_t>(ERROR_NOT_FOUND);
                return result;
            }

            // 每张证书一行；未发现时只有一行“未发现”，存储打不开时一行“无法读取”。
            const std::vector<ks::persist::ScanRow> rows = ks::persist::ScanEntryRows(scanRequest, *entry);
            for (const ks::persist::ScanRow& row : rows)
            {
                if (row.state == ks::persist::RowState::Unreadable)
                {
                    if (result.readErrorCode == 0)
                    {
                        result.readErrorCode = row.errorCode != 0
                            ? row.errorCode
                            : static_cast<std::uint32_t>(ERROR_GEN_FAILURE);
                    }
                    continue;
                }

                // present：这一行对应的证书确实在存储里（含已登记退出时删除的行）。
                const bool present = !row.items.empty()
                    && (row.state == ks::persist::RowState::Exists
                        || row.state == ks::persist::RowState::InUse
                        || row.state == ks::persist::RowState::QueuedForExit);
                if (present)
                {
                    ++result.trustedCount;
                }
                if (ks::persist::IsRemovableNow(row))
                {
                    result.removableRows.push_back(row);
                }
            }
            return result;
        }

        // isUserCanceled 作用：判断错误码是否表示用户在 Windows 确认框里选了“否”。
        // 传入：code 为 Win32 错误码或 HRESULT。传出：是“已取消”返回 true。
        bool isUserCanceled(const std::uint32_t code)
        {
            return code == static_cast<std::uint32_t>(ERROR_CANCELLED)
                || code == static_cast<std::uint32_t>(HRESULT_FROM_WIN32(ERROR_CANCELLED));
        }

        // errorCodeText 作用：Win32 错误码按十进制显示，HRESULT 按 0x 十六进制显示。
        // 传入：code 为错误码。传出：显示文字（不翻译）。
        QString errorCodeText(const std::uint32_t code)
        {
            if (code > 0xFFFFu)
            {
                return QStringLiteral("0x") + QString::number(code, 16).toUpper().rightJustified(8, QLatin1Char('0'));
            }
            return QString::number(code);
        }

        // thumbprintOf 作用：从证书位置“CurrentUser\Root\<指纹>”取出指纹部分。
        // 传入：item 为证书位置。传出：指纹文字；没有反斜杠时原样返回。
        QString thumbprintOf(const std::wstring& item)
        {
            const QString text = QString::fromStdWString(item);
            const qsizetype slashIndex = text.lastIndexOf(QLatin1Char('\\'));
            return slashIndex >= 0 ? text.mid(slashIndex + 1) : text;
        }

        // summarizeOutcomes 作用：把删除回执归成“已删除 / 已取消 / 失败”三类。
        // 传入：outcomes 为删除回执。传出：三类计数与第一个失败的错误码。
        RemovalSummary summarizeOutcomes(const std::vector<ks::persist::RemoveOutcome>& outcomes)
        {
            RemovalSummary summary;
            for (const ks::persist::RemoveOutcome& outcome : outcomes)
            {
                // removed：证书已删除；本来就已不存在的也算达成目标。
                const bool removed = outcome.status == ks::persist::RemoveStatus::Removed
                    || outcome.status == ks::persist::RemoveStatus::PartlyRemoved
                    || outcome.failure == ks::persist::RemoveFailure::NoLongerExists;
                if (removed)
                {
                    ++summary.removedCount;
                    continue;
                }
                if (isUserCanceled(outcome.errorCode))
                {
                    ++summary.canceledCount;
                    continue;
                }
                ++summary.failedCount;
                if (summary.firstErrorCode == 0)
                {
                    summary.firstErrorCode = outcome.errorCode;
                }
            }
            return summary;
        }
    }

    HttpsRootTrustRow::HttpsRootTrustRow(QWidget* parent)
        : QWidget(parent)
    {
        // rowLayout：单行工具布局；外边距由父工具区负责，这里归零。
        auto* rowLayout = new QHBoxLayout(this);
        rowLayout->setContentsMargins(0, 0, 0, 0);

        // 状态文字：悬停说明受信任期间的后果，让用户知道为什么用完要移除。
        m_statusLabel = new QLabel(this);
        m_statusLabel->setToolTip(QStringLiteral("受信任期间，持有其私钥的程序可以冒充任意 HTTPS 网站"));

        // 刷新：纯图标按钮，读取失败时用来重试，也可在别处改动后手动重新读取。
        m_refreshButton = new QPushButton(this);
        m_refreshButton->setIcon(QIcon(QStringLiteral(":/Icon/process_refresh.svg")));
        m_refreshButton->setToolTip(QStringLiteral("重新读取根证书信任状态"));
        ks::ui::ApplyFlatButtonTheme(m_refreshButton, ks::ui::FlatButtonTone::Neutral,
            ks::ui::FlatButtonAppearance::Solid);
        KswordTheme::ApplyCompactIconButtonMetrics(m_refreshButton);

        // 移除：危险语义，点击后先弹确认框，确认后才删除。
        m_removeButton = new QPushButton(QIcon(QStringLiteral(":/Icon/log_clear.svg")),
            QStringLiteral("移除根证书"), this);
        ks::ui::ApplyFlatButtonTheme(m_removeButton, ks::ui::FlatButtonTone::Danger,
            ks::ui::FlatButtonAppearance::Solid);
        m_removeButton->setToolTip(QStringLiteral("从当前用户的受信任根证书颁发机构删除 KSword 根证书，删除前会确认"));

        // 状态文字、刷新、移除依次靠左排列，右侧留空，与上一行的“信任证书”保持就近。
        rowLayout->addWidget(m_statusLabel);
        rowLayout->addWidget(m_refreshButton);
        rowLayout->addWidget(m_removeButton);
        rowLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(rowLayout);

        // 两个控制器以本行为所有者；析构第一步显式关闭。
        m_queryOperation = new ks::ui::AsyncOperation(this);
        m_removeOperation = new ks::ui::AsyncOperation(this);

        connect(m_refreshButton, &QPushButton::clicked, this, [this]()
            {
                refreshTrustState();
            });
        connect(m_removeButton, &QPushButton::clicked, this, [this]()
            {
                requestRemoval();
            });
        updateControls();
    }

    HttpsRootTrustRow::~HttpsRootTrustRow()
    {
        // 先关控制器门禁：之后排队中的回调一律丢弃，不会访问已析构的成员。
        if (m_queryOperation != nullptr)
        {
            m_queryOperation->close();
        }
        if (m_removeOperation != nullptr)
        {
            m_removeOperation->close();
        }
    }

    void HttpsRootTrustRow::refreshTrustState()
    {
        // 删除进行中不读取：删除任务结束时会自带一次删除后的读取结果。
        if (m_removing || m_queryOperation == nullptr)
        {
            return;
        }

        // worker：后台读取，只接值请求；令牌不需要（单次读取很快，不分段检查取消）。
        const auto worker = [](const ks::persist::ScanRequest& scanRequest, const ks::ui::AsyncOperationToken&)
            {
                return queryTrustedRoot(scanRequest);
            };
        // apply：界面线程应用最新一次结果；删除开始后到达的旧结果丢弃。
        const auto apply = [this](const TrustQueryResult& result, const std::uint64_t ticket) -> bool
            {
                if (m_removing || !m_queryOperation->isCurrent(ticket))
                {
                    return true;
                }
                applyTrustState(result.trustedCount, result.removableRows, result.readErrorCode);
                return true;
            };
        // failure：后台读取抛异常时按“无法读取”显示，用户可点刷新重试。
        const auto failure = [this](std::exception_ptr)
            {
                if (m_removing)
                {
                    return;
                }
                applyTrustState(0, {}, static_cast<std::uint32_t>(ERROR_GEN_FAILURE));
            };
        m_queryOperation->submit<ks::persist::ScanRequest, TrustQueryResult>(
            makeScanRequest(), worker, apply, failure);
    }

    void HttpsRootTrustRow::setExternalBusy(const bool busy)
    {
        // 状态没变时不刷新，避免页面每次更新状态文字都重写按钮。
        if (m_externalBusy == busy)
        {
            return;
        }
        m_externalBusy = busy;
        updateControls();
    }

    bool HttpsRootTrustRow::isRemoving() const
    {
        return m_removing;
    }

    void HttpsRootTrustRow::setLogCallback(std::function<void(const QString&)> callback)
    {
        m_logCallback = std::move(callback);
    }

    void HttpsRootTrustRow::setRemovingChangedCallback(std::function<void()> callback)
    {
        m_removingChangedCallback = std::move(callback);
    }

    void HttpsRootTrustRow::showEvent(QShowEvent* event)
    {
        QWidget::showEvent(event);
        // 每次回到本页都重新读取：用户可能刚在“KSword 留下的内容”或系统证书管理器里改过。
        refreshTrustState();
    }

    void HttpsRootTrustRow::requestRemoval()
    {
        if (m_removing || m_externalBusy || m_removableRows.empty() || m_removeOperation == nullptr)
        {
            return;
        }

        // targets：冻结确认前看到的证书行；确认框列出的就是将要删除的这几张。
        const std::vector<ks::persist::ScanRow> targets = m_removableRows;
        const qulonglong targetCount = static_cast<qulonglong>(targets.size());

        // targetLines：确认框目标清单：证书名、位置、每张证书的指纹。
        QStringList targetLines;
        targetLines << ks::i18n::sourceText(QStringLiteral("证书：%1")).arg(QString::fromLatin1(kRootCertificateName));
        targetLines << ks::i18n::sourceText(QStringLiteral("位置：当前用户的“受信任的根证书颁发机构”"));
        for (const ks::persist::ScanRow& row : targets)
        {
            for (const std::wstring& item : row.items)
            {
                targetLines << ks::i18n::sourceText(QStringLiteral("SHA-1 指纹：%1")).arg(thumbprintOf(item));
            }
        }

        // riskLines：会发生什么、Windows 的二次确认、能否撤销、哪些内容不受影响。
        QStringList riskLines;
        riskLines << ks::i18n::sourceText(QStringLiteral(
            "移除后，浏览器等程序不再信任 KSword 签发的证书，经过 HTTPS 代理的网站会提示证书错误。"));
        riskLines << ks::i18n::sourceText(QStringLiteral("Windows 还会弹出一次确认，选择“是”才会移除。"));
        riskLines << ks::i18n::sourceText(QStringLiteral("可以撤销：需要时在本页点击“信任证书”重新信任。"));
        riskLines << ks::i18n::sourceText(QStringLiteral(
            "KSword 保存的证书副本和私钥仍会保留，可在标题栏“KSword 留下的内容”中删除。"));

        // confirmRequest：无记忆版确认框；确认按钮写动作本身，默认按钮与 Esc 落在取消。
        ks::ui::DestructiveConfirmRequest confirmRequest;
        confirmRequest.windowTitle = ks::i18n::sourceText(QStringLiteral("移除 HTTPS 根证书"));
        confirmRequest.headline = ks::i18n::sourceText(
            QStringLiteral("即将从当前用户的“受信任的根证书颁发机构”移除 %1 张 KSword 根证书。")).arg(targetCount);
        confirmRequest.actionTitle = ks::i18n::sourceText(QStringLiteral("移除根证书"));
        confirmRequest.targetDescription = targetLines.join(QLatin1Char('\n'));
        confirmRequest.riskDescription = riskLines.join(QLatin1Char('\n'));

        // guard：确认框打开期间本行可能随页面销毁，返回后先确认仍在。
        const QPointer<HttpsRootTrustRow> guard(this);
        const bool confirmed = ks::ui::confirmDestructiveAction(this, confirmRequest);
        if (guard.isNull() || !confirmed || m_removing || m_externalBusy)
        {
            return;
        }

        // job：值请求；目标由冻结的行生成，删除环境与删除后的重新读取共用同一份检查请求。
        RemovalRequest job;
        job.targets.reserve(targets.size());
        for (const ks::persist::ScanRow& row : targets)
        {
            job.targets.push_back(ks::persist::MakeRemoveTarget(row));
        }
        job.verifyRequest = makeScanRequest();
        job.options.owner = reinterpret_cast<HWND>(window()->winId());
        job.options.exeDir = job.verifyRequest.exeDir;
        job.options.elevated = job.verifyRequest.elevated;
        job.options.exitPhase = false;
        job.options.selfPid = job.verifyRequest.selfPid;
        job.options.deadlineTick = 0;

        // removeEvent：本次移除的日志事件；提交、完成、失败三条日志共用它，便于追踪整次操作。
        kLogEvent removeEvent;

        // worker：后台删除（Remove 自备 COM 套间、从不抛异常），随后立即重新读取删除后的状态。
        const auto worker = [](const RemovalRequest& removalJob)
            {
                RemovalResult removalResult;
                removalResult.outcomes = ks::persist::Remove(removalJob.targets, removalJob.options);
                removalResult.after = queryTrustedRoot(removalJob.verifyRequest);
                return removalResult;
            };
        // apply：先显示删除后的真实状态，再写结果，最后结束“正在移除”并通知页面。
        const auto apply = [this, removeEvent](const RemovalResult& removalResult, std::uint64_t) -> bool
            {
                applyTrustState(removalResult.after.trustedCount, removalResult.after.removableRows,
                    removalResult.after.readErrorCode);
                const RemovalSummary summary = summarizeOutcomes(removalResult.outcomes);
                if (summary.removedCount > 0)
                {
                    writeLog(ks::i18n::sourceText(
                        QStringLiteral("已从当前用户的“受信任的根证书颁发机构”移除 %1 张 KSword 根证书。"))
                        .arg(summary.removedCount));
                }
                if (summary.canceledCount > 0)
                {
                    writeLog(ks::i18n::sourceText(
                        QStringLiteral("已取消移除：在 Windows 确认框中选择了“否”，根证书仍受信任。")));
                }
                if (summary.failedCount > 0)
                {
                    // reason：先说结果再说怎么做，错误码放最后的括号里；没有错误码时多半是证书已变化。
                    const QString reason = summary.firstErrorCode != 0
                        ? ks::i18n::sourceText(QStringLiteral(
                            "根证书没有移除，刷新后重试；仍失败可在标题栏“KSword 留下的内容”中删除（错误 %1）"))
                            .arg(errorCodeText(summary.firstErrorCode))
                        : ks::i18n::sourceText(QStringLiteral("根证书没有移除，证书可能已变化，刷新后重试"));
                    writeLog(reason);
                    ks::ui::OpenThemedTextMessage(this, QMessageBox::Warning,
                        ks::i18n::sourceText(QStringLiteral("移除 HTTPS 根证书")), reason);
                }
                info << removeEvent
                    << QStringLiteral("[NetworkDock] HTTPS 根证书移除结束, removed=%1, canceled=%2, failed=%3, error=%4")
                        .arg(summary.removedCount)
                        .arg(summary.canceledCount)
                        .arg(summary.failedCount)
                        .arg(summary.firstErrorCode)
                    << eol;
                setRemoving(false);
                return true;
            };
        // failure：后台任务异常时结束“正在移除”，写一行结果并重新读取当前状态。
        const auto failure = [this, removeEvent](std::exception_ptr)
            {
                warn << removeEvent << QStringLiteral("[NetworkDock] HTTPS 根证书移除未完成。") << eol;
                setRemoving(false);
                writeLog(ks::i18n::sourceText(QStringLiteral("移除根证书没有完成，已重新读取当前状态")));
                refreshTrustState();
            };

        setRemoving(true);
        const std::uint64_t ticket = m_removeOperation->submitTransaction<RemovalRequest, RemovalResult>(
            std::move(job), worker, apply, failure);
        if (ticket == 0)
        {
            // 控制器忙或已关闭：没有做任何修改，恢复按钮并提示稍后重试。
            setRemoving(false);
            writeLog(ks::i18n::sourceText(QStringLiteral("移除根证书没有开始，请稍后重试")));
            warn << removeEvent << QStringLiteral("[NetworkDock] HTTPS 根证书移除未被接受。") << eol;
            return;
        }
        info << removeEvent << QStringLiteral("[NetworkDock] 已提交移除 HTTPS 根证书, count=%1").arg(targetCount) << eol;
    }

    void HttpsRootTrustRow::applyTrustState(
        const int trustedCount,
        std::vector<ks::persist::ScanRow> removableRows,
        const std::uint32_t readErrorCode)
    {
        m_trustedCount = trustedCount;
        m_removableRows = std::move(removableRows);
        m_readErrorCode = readErrorCode;
        m_stateKnown = true;
        updateControls();
    }

    void HttpsRootTrustRow::setRemoving(const bool removing)
    {
        if (m_removing == removing)
        {
            return;
        }
        m_removing = removing;
        // 开始删除时取消在途读取，避免删除前的旧结果在删除后到达、把状态改回“已受信任”。
        if (removing && m_queryOperation != nullptr)
        {
            m_queryOperation->cancel();
        }
        updateControls();
        // 通知页面：删除期间禁用“信任证书”，结束后恢复。
        if (m_removingChangedCallback)
        {
            m_removingChangedCallback();
        }
    }

    void HttpsRootTrustRow::updateControls()
    {
        // statusText：按“正在移除 > 尚未读取 > 已受信任 > 读取失败 > 未受信任”的优先级选一句。
        QString statusText;
        if (m_removing)
        {
            statusText = ks::i18n::sourceText(QStringLiteral("根证书：正在移除..."));
        }
        else if (!m_stateKnown)
        {
            statusText = ks::i18n::sourceText(QStringLiteral("根证书：正在读取信任状态..."));
        }
        else if (m_trustedCount > 0)
        {
            statusText = ks::i18n::sourceText(QStringLiteral("根证书：已受信任（%1 张）")).arg(m_trustedCount);
        }
        else if (m_readErrorCode != 0)
        {
            statusText = ks::i18n::sourceText(QStringLiteral("根证书：无法读取信任状态，点刷新按钮重试（错误 %1）"))
                .arg(errorCodeText(m_readErrorCode));
        }
        else
        {
            statusText = ks::i18n::sourceText(QStringLiteral("根证书：未受信任"));
        }
        if (m_statusLabel != nullptr && m_statusLabel->text() != statusText)
        {
            m_statusLabel->setText(statusText);
        }

        // 刷新只在删除期间禁用；移除需要已读到可删除的证书，且本行与页面都不忙。
        if (m_refreshButton != nullptr)
        {
            m_refreshButton->setEnabled(!m_removing);
        }
        if (m_removeButton != nullptr)
        {
            m_removeButton->setEnabled(m_stateKnown && !m_removableRows.empty() && !m_removing && !m_externalBusy);
        }
    }

    void HttpsRootTrustRow::writeLog(const QString& line) const
    {
        if (m_logCallback)
        {
            m_logCallback(line);
        }
    }
}
