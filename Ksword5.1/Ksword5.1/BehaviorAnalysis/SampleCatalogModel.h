#pragma once

#include "OfflineProjectReader.h"
#include <QAbstractTableModel>
#include <QHash>
#include <functional>

namespace ks::behavior_analysis
{
    // 将已保存 FILETIME 转成本地时间文本（yyyy-MM-dd HH:mm:ss），列表与详情使用同一格式。
    // 原始 FILETIME 只放在详情的“技术信息”和复制/导出内容里。
    QString DisplaySampleTime(quint64 ticks);

    // SampleReadSummary：选中并读取过的采样留下的记录数和状态，供列表对应列显示。
    struct SampleReadSummary
    {
        QString records;     // 记录数文字，例如“1234”或“API 1200 · ETW 34”。
        QString status;      // 状态短词，例如“完整”“未收尾”“读取失败”。
        QString statusHint;  // 状态的完整说明，作为悬停提示。
        bool problem = false; // 读取失败或数据不完整时为 true，用于提示色。
    };

    // 项目页采样列表：序号、时间、名称、记录数、状态、备注；模型不持有文件句柄，保存由宿主异步提交。
    class SampleCatalogModel final : public QAbstractTableModel
    {
    public:
        static constexpr int kOrdinalColumn = 0; // 序号列。
        static constexpr int kTimeColumn = 1;    // 创建时间列（本地时间）。
        static constexpr int kTitleColumn = 2;   // 采样名称列（监控时记录的标题，含方式和目标 PID）。
        static constexpr int kRecordsColumn = 3; // 记录数列；未读取过的采样显示“—”。
        static constexpr int kStatusColumn = 4;  // 状态列；未读取过的采样显示“—”。
        static constexpr int kNotesColumn = 5;   // 备注列，唯一可编辑列。
        static constexpr int kColumnCount = 6;   // 列总数。

        explicit SampleCatalogModel(QObject* parent); // parent为采样表，模型随表销毁。
        int rowCount(const QModelIndex& parent = {}) const override; // 平面目录根层的采样数。
        int columnCount(const QModelIndex& parent = {}) const override; // 根层固定六列。
        QVariant data(const QModelIndex& index, int role) const override; // 返回显示、编辑原文或悬停提示。
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override; // 本地化表头。
        Qt::ItemFlags flags(const QModelIndex& index) const override; // 只有备注列可编辑，写入中保持只读。
        bool setData(const QModelIndex& index, const QVariant& value, int role) override; // 冻结身份并请求保存草稿。
        void replaceRows(const QList<SampleSummary>& rows); // 发布新目录，由宿主按 UUID 恢复选择。
        void retranslate(); // 更新表头及提示，不重建采样行。
        const SampleSummary* sampleAt(int row) const; // 同步借用目录行，异步请求必须先复制。
        void setNotes(const QString& sampleId, const QString& notes); // 保存或放弃后按 UUID 更新原文。
        void setNoteEditState(const QString& sampleId, bool saving); // 保留失败草稿的唯一编辑对象。
        // setReadSummary 作用：记录某个采样读取后的记录数与状态，并刷新该行对应两列。
        // 入参 sampleId：采样 UUID；summary：要显示的文字。目录重读后同一 UUID 的结果继续保留。
        void setReadSummary(const QString& sampleId, const SampleReadSummary& summary);
        std::function<bool(const SampleSummary&, const QString&)> saveNotes; // 宿主接收冻结原行与新备注，返回是否受理。

    private:
        QList<SampleSummary> m_rows; // 已发布目录与可见备注草稿，原始采样身份保持不变。
        QHash<QString, SampleReadSummary> m_readSummaries; // 按采样 UUID 保存的读取结果，未读取过的采样没有条目。
        QString m_pendingSample; // 有待保存或失败草稿时，只允许继续编辑同一采样。
        bool m_saving = false; // 当前备注写入在途，不接收第二份编辑请求。
    };
}
