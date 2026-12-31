#pragma once

#include "../MonitorDock/MonitorDock.h"
#include "../../../shared/evidence/ArchivedEtwObservation.h"
#include "../../../shared/usermode/backend/monitor/EtwEventModel.h"
#include <evntcons.h>

#include <QByteArray>

#include <memory>

namespace ks::r3::monitor
{
    struct PassiveEtwRecord;
}

namespace ks::behavior_analysis
{
    // SegmentEtwFilterProjection 保存一条已经由 MonitorDock 原解码器生成的 ETW 行。
    // 工厂输入是已冻结的归档或 Passive 记录；返回值拥有全部 Qt 字段和详情对象。
    class SegmentEtwFilterProjection final
    {
    public:
        // 输入完整归档元字段和实际内联负载，复用共享严格读侧及原Qt解码器。
        // 旧档仅保留确知报头；坏元字段返回空值，截断载荷不伪装完整属性输入。
        static std::shared_ptr<const SegmentEtwFilterProjection> FromArchived(
            const Ksword::Evidence::JsonValue& metadata,
            const QByteArray& inlinePayload);

        // 从 PassiveEtwRecord 重建完整报头和拥有的负载前缀，再调用原 Qt 解码器。
        // payloadPrefix短于originalPayloadBytes时保留原始行，但不把解码标记为完整。
        static std::shared_ptr<const SegmentEtwFilterProjection> FromPassive(
            const ks::r3::monitor::PassiveEtwRecord& record);

        // 在原生回调仍借用 EVENT_RECORD 时立即生成自持有的 MonitorDock 行。
        static std::shared_ptr<const SegmentEtwFilterProjection> FromRecord(
            const EVENT_RECORD& record, const QString& providerName = QString());

        // 直接活采保留回调同次EtwEvent作为规则输入，Qt解码只供原筛选/详情使用。
        static std::shared_ptr<const SegmentEtwFilterProjection> FromRecord(
            const EVENT_RECORD& record, const ks::r3::monitor::EtwEvent& event);

        // row返回已解码的原 MonitorDock 行；调用者只读，不修改 projection 身份。
        const MonitorDock::EtwCapturedEventRow& row() const noexcept;

        // 规则读取与筛选同次Qt解码的标量投影，不再次调用TDH，不解析rawFallback或摘要。
        const ks::r3::monitor::EtwEvent& ruleEvent() const noexcept;

    private:
        // 接管原MonitorDock行及同包报头；preserveEvent为真时规则完整保留回调event，否则复用Qt已解码字段。
        explicit SegmentEtwFilterProjection(MonitorDock::EtwCapturedEventRow row,
            ks::r3::monitor::EtwEvent event, bool preserveEvent = false);

        MonitorDock::EtwCapturedEventRow m_row; // 自持有解码结果，与公开row()访问函数分开命名。
        ks::r3::monitor::EtwEvent m_ruleEvent; // 仅复制同次Qt已解码标量和已知报头，供后台原规则共享。
    };
}
