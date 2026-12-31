#pragma once

#include "OfflineProjectReader.h"
#include <QAbstractTableModel>
#include <functional>

namespace ks::behavior_analysis
{
    // 将已保存 FILETIME 转成 UTC 时间文本，列表与详情使用同一格式。
    QString DisplaySampleTime(quint64 ticks);

    // 项目页仅展示序号、时间、备注；模型不持有文件句柄，保存由宿主异步提交。
    class SampleCatalogModel final : public QAbstractTableModel
    {
    public:
        explicit SampleCatalogModel(QObject* parent); // parent为采样表，模型随表销毁。
        int rowCount(const QModelIndex& parent = {}) const override; // 平面目录根层的采样数。
        int columnCount(const QModelIndex& parent = {}) const override; // 根层固定三列。
        QVariant data(const QModelIndex& index, int role) const override; // 返回显示、编辑原文或悬停提示。
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override; // 本地化表头。
        Qt::ItemFlags flags(const QModelIndex& index) const override; // 只有备注列可编辑，写入中保持只读。
        bool setData(const QModelIndex& index, const QVariant& value, int role) override; // 冻结身份并请求保存草稿。
        void replaceRows(const QList<SampleSummary>& rows); // 发布新目录，由宿主按 UUID 恢复选择。
        void retranslate(); // 更新表头及提示，不重建采样行。
        const SampleSummary* sampleAt(int row) const; // 同步借用目录行，异步请求必须先复制。
        void setNotes(const QString& sampleId, const QString& notes); // 保存或放弃后按 UUID 更新原文。
        void setNoteEditState(const QString& sampleId, bool saving); // 保留失败草稿的唯一编辑对象。
        std::function<bool(const SampleSummary&, const QString&)> saveNotes; // 宿主接收冻结原行与新备注，返回是否受理。

    private:
        QList<SampleSummary> m_rows; // 已发布目录与可见备注草稿，原始采样身份保持不变。
        QString m_pendingSample; // 有待保存或失败草稿时，只允许继续编辑同一采样。
        bool m_saving = false; // 当前备注写入在途，不接收第二份编辑请求。
    };
}
