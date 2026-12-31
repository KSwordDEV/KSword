#pragma once

#include "../UI/AsyncOperation.h"
#include "../UI/CompleteExport.h"
#include "../UI/InlineProgressStrip.h" // 导出准备与写入阶段的页内进度行。

#include <QEvent>
#include <QPointer>
#include <QTimer>
#include <QStringList>
#include <memory>
#include <type_traits>
#include <vector>

namespace ks::monitor
{
    template<class Value> std::shared_ptr<const Value> MakeCanonicalExportSnapshot(Value value)
    {
        return ks::ui::RetainCompleteExportSnapshot<Value>(
            std::make_shared<const Value>(std::move(value)));
    }
    enum class CanonicalExportOutcomeKind { Empty, Canceled, PreparationFailed, NotAccepted, FileFinished };
    struct CanonicalExportOutcome
    {
        CanonicalExportOutcomeKind kind = CanonicalExportOutcomeKind::PreparationFailed;
        ks::ui::CompleteExportReceipt receipt;
    };
    enum class CanonicalExportFormat { Tsv, FlatTsv, QuotedCsv };
    template<class Snapshot> struct PreparedCanonicalExport
    {
        using Ref = typename std::decay_t<decltype(std::declval<Snapshot>().rows)>::value_type;
        std::shared_ptr<const Snapshot> source;
        std::vector<Ref> rows;
        QString comment;
        CanonicalExportFormat format = CanonicalExportFormat::Tsv;
    };
    template<class Snapshot, class Sink>
    bool FormatCanonicalMonitorExport(const PreparedCanonicalExport<Snapshot>& value, Sink& sink)
    {
        if (!value.source) return false;
        if (!value.comment.isEmpty() && !sink.writeText(value.comment + QChar('\n'))) return false;
        const bool csv = value.format == CanonicalExportFormat::QuotedCsv;
        auto encode = [csv, &value](QString text, bool header) {
            if (csv) { text.replace(QChar('"'), QStringLiteral("\"\"")); return QChar('"') + text + QChar('"'); }
            if (!header) {
                text.replace(QChar('\t'), QChar(' '));
                if (value.format == CanonicalExportFormat::FlatTsv) text.replace(QChar('\n'), QChar(' '));
            }
            return text;
        };
        QStringList header;
        for (const auto& cell : value.source->headers) header.push_back(encode(cell, true));
        const QChar separator(csv ? ',' : '\t');
        if (!sink.writeText(header.join(separator) + QChar('\n'))) return false;
        for (const auto& record : value.rows) {
            auto cells = value.source->displayedCells(record);
            for (auto& cell : cells) cell = encode(std::move(cell), false);
            if (!sink.writeText(cells.join(separator) + QChar('\n')) || !sink.rowsCompleted()) return false;
        }
        return true;
    }

    // Pure canonical snapshots make preparation independent of model mutation.
    // Match/sort stay in a cancelable value job; only the complete selected set
    // is accepted as a noncancelable complete-file side-effect transaction.
    class MonitorCanonicalExport final : public QObject
    {
    public:
        using Completion = std::function<void(const CanonicalExportOutcome&)>;
        explicit MonitorCanonicalExport(QObject* owner)
            : QObject(owner), m_prepare(new ks::ui::AsyncOperation(this)), m_writer(new ks::ui::CompleteExportOperation(this)), m_observed(owner)
        {
            const QPointer<MonitorCanonicalExport> guard(this);
            // 准备与写入的状态回调：除通知页面外，两者都空闲时收起进度行，
            // 覆盖准备结果未回投、写入回执丢失后由对账结束等不经 finish() 的结局。
            m_prepare->setStateChangedCallback([guard]()
            {
                if (!guard)
                {
                    return;
                }
                if (!guard->isBusy())
                {
                    guard->finishProgress();
                }
                guard->notify();
            });
            m_writer->setStateChangedCallback([guard]()
            {
                if (!guard)
                {
                    return;
                }
                if (!guard->isBusy())
                {
                    guard->finishProgress();
                }
                guard->notify();
            });
            if (m_observed) m_observed->installEventFilter(this);
        }
        ~MonitorCanonicalExport() override { close(); }
        void close()
        {
            if (m_closed) return;
            m_closed = true; m_changed = {}; m_completion = {}; m_prepare->close(); m_writer->close();
            if (m_observed) m_observed->removeEventFilter(this);
            // 页面关闭：进度行若仍存在则立即收起，不再接收迟到的进度。
            finishProgress();
        }

        // setProgressStrip 作用：登记页内进度行，之后每次导出由本对象负责开始、更新与结束进度行。
        // 调用方式：页面创建导出对象后调用一次，例如
        //   exporter->setProgressStrip(ks::ui::InsertInlineProgressStripAfter(page, key, exportButton));
        // 传入：strip 为页面布局里的进度行；传 nullptr 表示不显示页内进度（导出照常进行）。
        // 传出：无。准备阶段显示“已整理/总数”并允许停止；写入阶段只显示忙碌滑块，不可取消。
        void setProgressStrip(ks::ui::InlineProgressStrip* strip)
        {
            m_progressStrip = strip;
            // guard：回调里确认导出对象仍存活，避免页面销毁后访问已释放成员。
            const QPointer<MonitorCanonicalExport> guard(this);
            m_prepare->setProgressCallback([guard](const ks::ui::AsyncProgress& progress)
            {
                // 准备阶段的计数由后台合并投递；进度行未在运行时会自行忽略迟到的更新。
                if (guard && guard->m_progressStrip)
                {
                    guard->m_progressStrip->setProgress(progress);
                }
            });
        }
        bool isBusy() const { return m_prepare->isBusy() || m_writer->isBusy(); }
        bool isPreparing() const { return m_prepare->isBusy() && !m_writer->isBusy(); }
        void cancelPreparation()
        {
            if (!isPreparing()) return;
            const QPointer<MonitorCanonicalExport> guard(this);
            const auto completion = std::move(m_completion);
            m_prepare->cancel();
            // 准备已停止且不会写入文件：进度行随即收起。
            finishProgress();
            if (guard) notify();
            if (guard && !m_closed && completion) completion({CanonicalExportOutcomeKind::Canceled, {}});
        }
        void reconcile() { m_writer->reconcile(); }
        void setStateChangedCallback(std::function<void()> callback) { m_changed = std::move(callback); }

        template<class Snapshot>
        bool start(std::shared_ptr<const Snapshot> source, QString identity, QString path, QString comment, Completion completion,
            CanonicalExportFormat format = CanonicalExportFormat::Tsv, bool requireRows = true)
        {
            if (m_closed || isBusy() || !source) return false;
            using Prepared = PreparedCanonicalExport<Snapshot>;
            struct Request { std::shared_ptr<const Snapshot> source; QString comment; CanonicalExportFormat format; };
            m_completion = std::move(completion);
            const QPointer<MonitorCanonicalExport> guard(this);
            const auto ticket = m_prepare->submit<Request, std::shared_ptr<const Prepared>>({std::move(source), std::move(comment), format},
                [](const Request& request, const ks::ui::AsyncOperationToken& token) {
                    Prepared result;
                    result.source = request.source; result.comment = request.comment; result.format = request.format;
                    const auto ordered = request.source->orderedRows(); result.rows.reserve(ordered.size());
                    // totalRows：本次要逐条核对的事件总数，作为进度行的总量。
                    const qint64 totalRows = static_cast<qint64>(ordered.size());
                    // checkedRows：已核对的事件数；每 1024 条报告一次，避免逐条加锁。
                    qint64 checkedRows = 0;
                    for (const auto& record : ordered) {
                        if (token.isCanceled()) return std::shared_ptr<const Prepared>{};
                        if ((checkedRows % 1024) == 0)
                        {
                            token.reportProgress(checkedRows, totalRows, QStringLiteral("正在整理导出事件"));
                        }
                        ++checkedRows;
                        if (request.source->matches(record)) result.rows.push_back(record);
                    }
                    // 核对完成：补报一次满值，界面在进入写入阶段前看到完整计数。
                    token.reportProgress(totalRows, totalRows);
                    return MakeCanonicalExportSnapshot(std::move(result));
                },
                [guard, identity = std::move(identity), path = std::move(path), requireRows](const std::shared_ptr<const Prepared>& prepared, std::uint64_t) {
                    if (guard && !prepared) guard->finishProgress(); // 没有准备结果时不会写文件，进度行收起。
                    if (!guard || guard->m_closed || !prepared) return true;
                    if (requireRows && prepared->rows.empty()) { guard->finish({CanonicalExportOutcomeKind::Empty, {}}); return true; }
                    // 进入写入阶段：写入事务一旦接受就不能取消，进度行改为忙碌滑块。
                    guard->enterWriteProgress();
                    const auto& snapshot = *prepared->source;
                    auto input = ks::ui::MakeCompleteExportInput(prepared, identity, snapshot.archiveRevision,
                        std::optional<std::uint64_t>(prepared->rows.size()), snapshot.language,
                        [](const Prepared& value, ks::ui::CompleteExportSink& sink, const ks::i18n::SourceTextSnapshot&) {
                            return FormatCanonicalMonitorExport(value, sink);
                        });
                    input.fileMode = ks::ui::CompleteExportFileMode::NativeText;
                    input.utf8Bom = prepared->format == CanonicalExportFormat::QuotedCsv;
                    const auto journal = guard->m_writer->journal();
                    if (!guard->m_writer->startFile(path, std::move(input), [guard, journal](const auto& receipt) {
                        if (guard && !guard->m_closed) guard->finish({CanonicalExportOutcomeKind::FileFinished, receipt});
                        if (guard && !guard->m_closed && receipt.phase != ks::ui::CompleteExportPhase::OutcomeUnavailable)
                            journal->acknowledge(receipt.id);
                    })) guard->finish({CanonicalExportOutcomeKind::NotAccepted, {}});
                    return true;
                },
                [guard](std::exception_ptr) { if (guard && !guard->m_closed) guard->finish({CanonicalExportOutcomeKind::PreparationFailed, {}}); });
            // 准备任务已受理：显示页内进度行（约 400ms 后才出现，短导出不闪）。
            if (ticket != 0)
            {
                beginProgress();
            }
            return ticket != 0;
        }

    protected:
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (!m_closed && watched == m_observed && !m_reconcileQueued
                && (event->type() == QEvent::Show || event->type() == QEvent::WindowActivate))
            {
                m_reconcileQueued = true;
                const QPointer<MonitorCanonicalExport> guard(this);
                QTimer::singleShot(0, this, [guard]() {
                    if (!guard) return;
                    guard->m_reconcileQueued = false;
                    if (!guard->m_closed) guard->reconcile();
                });
            }
            return QObject::eventFilter(watched, event);
        }
    private:
        void notify() { if (!m_closed && m_changed) m_changed(); }
        void finish(CanonicalExportOutcome value)
        {
            // 任一结局（空结果、未受理、写入完成或失败）都先收起进度行，再交给页面提示。
            finishProgress();
            const QPointer<MonitorCanonicalExport> guard(this);
            const auto completion = std::move(m_completion);
            notify();
            if (guard && !m_closed && completion) completion(value);
        }

        // beginProgress 作用：准备阶段开始时启动进度行，并把取消按钮接到“停止准备”。
        // 调用方式：start() 受理准备任务后调用；未登记进度行时什么也不做。
        void beginProgress()
        {
            if (!m_progressStrip)
            {
                return;
            }
            // guard：取消回调执行时确认导出对象仍存活。
            const QPointer<MonitorCanonicalExport> guard(this);
            m_progressStrip->setCancelToolTip(ks::i18n::sourceText(QStringLiteral("停止准备导出，不写入文件")));
            m_progressStrip->setCancelHandler([guard]()
            {
                if (guard)
                {
                    guard->cancelPreparation();
                }
            });
            m_progressStrip->start(QStringLiteral("正在整理导出事件"), 0);
        }

        // enterWriteProgress 作用：切换到不可取消的写入阶段，隐藏取消按钮并改为忙碌滑块。
        // 调用方式：准备结果回到界面线程、提交写入事务之前调用。
        void enterWriteProgress()
        {
            if (!m_progressStrip)
            {
                return;
            }
            m_progressStrip->setCancelHandler({});
            m_progressStrip->setStage(QStringLiteral("正在写入导出文件"));
            m_progressStrip->setProgress(0, 0);
        }

        // finishProgress 作用：结束进度行；可以重复调用，进度行已销毁时忽略。
        void finishProgress()
        {
            if (m_progressStrip)
            {
                m_progressStrip->finish();
            }
        }

        ks::ui::AsyncOperation* m_prepare;
        ks::ui::CompleteExportOperation* m_writer;
        QPointer<QObject> m_observed;
        std::function<void()> m_changed;
        Completion m_completion;
        QPointer<ks::ui::InlineProgressStrip> m_progressStrip; // m_progressStrip：页面登记的导出进度行，可为空。
        bool m_closed = false, m_reconcileQueued = false;
    };
}
