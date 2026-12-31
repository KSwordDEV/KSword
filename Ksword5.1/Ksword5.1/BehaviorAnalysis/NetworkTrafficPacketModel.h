#pragma once

// ============================================================
// NetworkTrafficPacketModel.h
// 作用：网络流量页“数据包”表的只读模型：时间、方向、本地/远端地址、协议、长度、进程七列。
// 调用方式：页面拿到后台结果后调用 SetView；选中行时用 Row 取该行的字段详情与十六进制预览。
// ============================================================

#include "NetworkTrafficWorker.h"

#include <QAbstractTableModel>

#include <memory>

namespace ks::behavior_analysis {

class NetworkTrafficPacketModel final : public QAbstractTableModel {
public:
    using QAbstractTableModel::QAbstractTableModel;

    int rowCount(const QModelIndex& parent = {}) const override;    // 输入父节点，返回报文行数。
    int columnCount(const QModelIndex& parent = {}) const override; // 固定七列。
    QVariant data(const QModelIndex& index, int role) const override; // 显示文字与悬停提示；方向在界面线程翻译。
    QVariant headerData(int section, Qt::Orientation orientation, int role) const override; // 动态双语表头。

    // SetView：替换整份结果（重置模型）；传空指针清空表格。
    void SetView(std::shared_ptr<const NetworkTrafficView> view);
    // Row：返回指定行的报文；越界返回 nullptr。
    const NetworkPacketRow* Row(int row) const;
    // Relocalize：语言切换后通知表头与方向列重译，不改变数据。
    void Relocalize();

private:
    std::shared_ptr<const NetworkTrafficView> m_view; // 当前显示的整份结果，与摘要同源。
};

} // namespace ks::behavior_analysis
