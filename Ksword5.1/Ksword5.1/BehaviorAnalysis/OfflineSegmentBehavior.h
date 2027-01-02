#pragma once

#include "OfflineProjectReader.h"
#include "../../../KswordCLI/BehaviorAnalysis/Rules/BehaviorPresets.h"
#include <QStringList>
#include <map>

namespace ks::behavior_analysis
{
    struct SegmentSnapshot;
    struct SegmentRow;
    struct SegmentRowWindow;
    struct SegmentBehaviorHistory;

    // 总览只发布当前窗口的行为命中；没有请求、成功空结果与规则失败分别保留。
    enum class SegmentBehaviorState { NotRequested, Ready, Failed };

    struct SegmentBehaviorMatch
    {
        qsizetype rowOffset = 0; // 同一不可变快照中的原始行下标。
        quint64 segment = 0; // 原包所在 raw 段，独立于求值窗口位置。
        quint64 rawSequence = 0; // Stored 原记录序号，不重新编号。
        quint64 sourceSequence = 0; // 原 API 来源行号或合作流水号。
        Ksword::BehaviorAnalysis::Rules::ApiPresetBehavior behavior; // 同次求值拥有的 ID、证据与双语释义。
        Ksword::BehaviorAnalysis::ProjectEvidenceLane lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary; // 通道与段/序号共同绑定。
    };

    struct SegmentBehaviorDiagnostic
    {
        qsizetype rowOffset = 0; // 当前快照原行下标，不跨窗口解释。
        Ksword::BehaviorAnalysis::ProjectEvidenceLane lane = Ksword::BehaviorAnalysis::ProjectEvidenceLane::Primary;
        quint64 segment = 0, sequence = 0; // 原通道物理坐标，避免不同lane同序号串用。
        Ksword::Evidence::JsonValue document; // 有限三值诊断，不复制逐条Unknown规则原文。
    };

    struct SegmentBehaviorProjection
    {
        SegmentBehaviorState state = SegmentBehaviorState::NotRequested; // 本快照的规则请求状态。
        QString error; // 规则加载或求值失败的原始诊断。
        QString presetSet; // 本次实际加载的规则集标识。
        QString sourceSha256; // 本次规则文件内容身份，不冒充采集时的规则。
        QStringList disabledRules; // 规则文件里停用的规则 ID（规则选择器）。
        QStringList disabledSources; // 规则文件里停用的来源 ID。
        qsizetype disabledRuleCount = 0; // 因停用而不运行的规则条数（含来源规则包）。
        qsizetype analyzedRows = 0; // 当前窗口中实际提交求值的API/ETW/网络观测数。
        QList<SegmentBehaviorMatch> matches; // 只保留 behavior 存在的真实命中。
        QList<SegmentBehaviorDiagnostic> diagnostics; // 与原行坐标绑定的原引擎聚合诊断。
    };

    // 原 ReadOfflineSegment 工作线程在最终窗口形成后调用一次；只使用已解码原包，不读归档。
    // snapshot 原位接收规则状态和命中，isCanceled 沿用原任务取消条件。
    void ProjectOfflineSegmentBehavior(SegmentSnapshot& snapshot, const CancelCheck& isCanceled,
        Ksword::BehaviorAnalysis::Rules::ApiPresetLoadCache* cache = nullptr);
    // 原活采worker持有一份数据库和有界行缓存；project只求新增原行，按最终窗口重定位结果。
    // 暂存求值只归属待核验段，整段核验成功后才能合并、发布。
    void RetainSegmentBehavior(SegmentBehaviorHistory& history, const SegmentRow& row,
        const SegmentRowWindow& window, const Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase& database);
    void MergeSegmentBehaviorHistory(SegmentBehaviorHistory& target, const SegmentBehaviorHistory& page);
    void PublishSegmentBehaviorHistory(SegmentSnapshot& snapshot);

    class LiveSegmentBehaviorProjector final
    {
    public:
        // 在采集worker首次发布前构造，规则文件仅在此加载一次，失败身份同样固定。
        LiveSegmentBehaviorProjector();
        // 输入真实live快照与原取消条件，输出同快照行为结果；不改变归档完成状态或坐标。
        void project(SegmentSnapshot& snapshot, const CancelCheck& isCanceled);

    private:
        Ksword::BehaviorAnalysis::Rules::ApiPresetDatabase m_database; // 本次采集固定的原规则数据库。
        std::map<quint64, SegmentBehaviorProjection> m_rows; // 仅保留最终窗口内已求值行，含成功零命中。
    };

    // 将一条原始行重建为与规则求值相同的字段投影，仅用于原详情显示，不重新加载规则库。
    QString OfflineSegmentBehaviorInputs(const SegmentRow& row);

}
