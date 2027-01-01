#include "OfflineSegmentOverview.h"
#include "CallbackArchivePresentation.h"
#include "ObjectContextMenu.h"
#include "OfflineSegmentObjects.h"
#include "NativeExecutionPresentation.h"
#include "OfflineSegmentBehaviorPresentation.h"
#include "../UI/StructuredFieldView.h"

#include "../Internationalization/LanguageManager.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/TableColumnAutoFit.h"
#include "../UI/TablePresentation.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/FlowLayout.h"
#include "../UI/VisibleTableWidget.h"

#include <QAbstractItemModel>
#include <QFrame>
#include <QHeaderView>
#include <QHashFunctions>
#include <QHostAddress>
#include <QLabel>
#include <QPushButton>
#include <QItemSelectionModel>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QStringList>
#include <QToolButton>
#include <QTreeView>
#include <QVBoxLayout>
#include <algorithm>
#include <array>
#include <utility>
#include <unordered_set>

namespace ks::behavior_analysis
{
namespace
{
    namespace archive = ks::cli::behavior_analysis::archive;
    using ks::i18n::sourceText;

    // 关系树恢复键保存真实位置与包内来源会话，不把同序号的新物理记录认作旧选择。
    struct RelationRecordKey
    {
        SegmentRowAnchor anchor; // lane、段号及原记录序号。
        quint64 offset = 0; // 同段中真实记录头偏移。
        std::optional<quint64> session; // 原API包已存的来源会话；非API保持未知。
        bool operator==(const RelationRecordKey&) const = default;
    };

    // 候选双方的来源代次与物理坐标共同恢复分支；不从当前采样推造缺失的段SHA。
    struct RelationCandidateKey
    {
        RelationRecordKey write; // 原写入包的物理位置及来源会话。
        RelationRecordKey request; // 创建、APC或上下文请求包的位置及来源会话。
        Ksword::BehaviorAnalysis::Detection::EvidenceRef writeSource; // 写入方完整sourceId/sourceEpoch等来源字段。
        Ksword::BehaviorAnalysis::Detection::EvidenceRef requestSource; // 请求方独立来源身份，不能借用写入方。
        std::string writeSha256; // 写入引用所属已核验raw前缀的真实摘要。
        std::string requestSha256; // 请求引用自己的摘要，空值不具有跨读取恢复资格。
        bool operator==(const RelationCandidateKey&) const = default;
    };

    // 用原包物理坐标及摘要分桶；完整相等比较仍核对双方EvidenceRef，哈希碰撞不恢复错误分支。
    struct RelationCandidateHash
    {
        // 输入拥有型候选键，返回展开状态集合的哈希；省略的来源字段继续由operator==核对。
        std::size_t operator()(const RelationCandidateKey& key) const
        {
            return qHashMulti(0,
                static_cast<int>(key.write.anchor.lane), key.write.anchor.segment, key.write.anchor.sequence,
                key.write.offset, key.write.session.has_value(), key.write.session.value_or(0),
                static_cast<int>(key.request.anchor.lane), key.request.anchor.segment, key.request.anchor.sequence,
                key.request.offset, key.request.session.has_value(), key.request.session.value_or(0),
                std::hash<std::string>{}(key.writeSha256), std::hash<std::string>{}(key.requestSha256));
        }
    };

    // 输入已发布原行，返回拥有型恢复键；不会借用即将替换的快照内存。
    RelationRecordKey RelationRecordIdentity(const SegmentRow& row)
    {
        return {RowAnchor(row), row.offset, row.archivedApi
            ? std::optional<quint64>(row.archivedApi->sessionIdentity) : std::nullopt};
    }

    // 输入两次发布的原行，返回完整物理坐标是否相同；正文仍从本轮快照读取。
    bool SameRelationRecord(const SegmentRow& before, const SegmentRow& after)
    {
        return RelationRecordIdentity(before) == RelationRecordIdentity(after);
    }

    // 输入原执行规范文档，返回双方来源代次及现有API段摘要；不序列化整份历史正文。
    QString NativeRelationSources(const Ksword::Evidence::JsonValue& source)
    {
        Ksword::Evidence::JsonArray fields; // 与Light使用同一组身份字段，缺失值保持null。
        for (const auto name : {"write", "request", "writeSha256", "requestSha256", "mappingSha256"})
        {
            const auto* field = source.find(name); // 双方sourceEpoch保留在原引用中，不借用当前会话。
            fields.push_back(field ? *field : Ksword::Evidence::JsonValue{});
        }
        return QString::fromStdString(Ksword::Evidence::WriteJson(
            Ksword::Evidence::JsonValue::makeArray(std::move(fields))));
    }

    // 输入执行规范来源及写入存在位，返回双方是否具有真实摘要；兼容旧请求摘要键，不补造缺失摘要。
    bool KnownNativeRelationSources(const Ksword::Evidence::JsonValue& source, bool hasWrite)
    {
        const auto known = [](const Ksword::Evidence::JsonValue* field) {
            std::string hash; // 只判断读侧已提供的非空字符串，null和空串均为Unknown。
            return field && field->tryGetString(hash) && !hash.empty();
        };
        const auto* write = source.find("write"); // 没有前置写入的执行候选无需写入摘要。
        const auto* request = source.find("request"); // 请求摘要始终属于真实请求引用。
        return (!hasWrite || known(write ? write->find("sha256") : nullptr) || known(source.find("writeSha256"))) &&
            (known(request ? request->find("sha256") : nullptr) || known(source.find("requestSha256")) ||
                known(source.find("mappingSha256")));
    }

    // 输入恢复请求的规范源，返回恢复前实际读取的 IP 与原挂起计数；缺失字段不补造。
    QString ResumeRequestText(const Ksword::Evidence::JsonValue& source)
    {
        const auto* entry = source.find("entryRequest"); // 与详情共用的原恢复请求字段。
        const auto number = [entry](std::string_view name) { // 原字段允许零值，未知时保留问号。
            const auto* field = entry ? entry->find(name) : nullptr; // 当前规范字段，不从后续原生观察补值。
            std::uint64_t value = 0; // 当前字段无损整数值。
            return field && field->tryGetU64(value) ? QString::number(value) : QStringLiteral("?");
        };
        return sourceText(QStringLiteral("恢复前 IP %1 · 原挂起计数 %2"))
            .arg(number("observedIp")).arg(number("previousSuspendCount"));
    }

    // ObjectScopeText：
    // - 作用：生成筛选摘要和选中证据范围里的对象说明；
    // - 入参 object：采样内对象引用；snapshot：当前快照，可为空；
    // - 返回：进程对象能在对象字典里解析时写“PID 1234 · 进程名”，否则写对象类型与记录编号。
    QString ObjectScopeText(const ArchivedObjectObservation& object, const SegmentSnapshot* snapshot)
    {
        const auto* identity = snapshot && object.kind == ArchivedObjectKind::Process
            ? FindOfflineProcessObject(snapshot->objects, object.id) : nullptr; // 同一条记录给出的进程实例。
        if (identity)
        {
            return identity->processName.isEmpty() ? QStringLiteral("PID %1").arg(identity->pid)
                : QStringLiteral("PID %1 · %2").arg(identity->pid).arg(identity->processName);
        }
        return object.kind == ArchivedObjectKind::Process
            ? sourceText(QStringLiteral("进程（记录编号 %1）")).arg(object.id)
            : sourceText(QStringLiteral("线程（记录编号 %1）")).arg(object.id);
    }

    // 把菜单冻结的样本内引用转换为当前视图的同值范围。
    ArchivedObjectObservation FromMenu(const ObjectMenuRef& ref)
    {
        const auto kind = ref.kind == ObjectMenuKind::Process ? ArchivedObjectKind::Process : ArchivedObjectKind::Thread; // 保持进程和线程编号空间。
        return {ref.sample.projectId, ref.sample.sampleId, kind, ref.objectId};
    }

    // 同一归档行的分类供 AA-01 标签及关系树共用。段号为零时没有原始坐标。
    std::optional<ArchivedRelationAnchor> RelationAnchor(const SegmentRow& row)
    {
        if (row.segmentOrdinal && row.archivedApi)
        {
            return ArchivedRelationAnchor{ArchivedRelationKind::ApiCandidate, RowAnchor(row)};
        }
        if (row.segmentOrdinal && (row.archivedEtw || row.network || row.archivedCallback))
        {
            return ArchivedRelationAnchor{ArchivedRelationKind::SourceContext, RowAnchor(row)};
        }
        return std::nullopt;
    }

    // 按已核验的归档地址字段解码数字端点；不做 DNS 或实时查询。
    QString NetworkEndpointText(archive::NetworkFamily family, const archive::NetworkEndpointMetadata& endpoint)
    {
        QHostAddress address; // 当前归档端点对应的 IPv4 或 IPv6 地址。
        if (family == archive::NetworkFamily::IPv4)
        {
            quint32 ipv4 = 0; // 将网络字节序的四个地址字节折叠为 IPv4 数值。
            for (std::size_t index = 0; index < 4; ++index)
            {
                ipv4 = (ipv4 << 8) | endpoint.address[index];
            }
            address.setAddress(ipv4);
        }
        else
        {
            Q_IPV6ADDR ipv6{}; // 保留归档中的十六进制 IPv6 地址字节顺序。
            std::copy(endpoint.address.cbegin(), endpoint.address.cend(), ipv6.c);
            address.setAddress(ipv6);
        }
        if (!endpoint.port)
        {
            return address.toString();
        }
        return family == archive::NetworkFamily::IPv6
            ? QStringLiteral("[%1]:%2").arg(address.toString()).arg(*endpoint.port)
            : QStringLiteral("%1:%2").arg(address.toString()).arg(*endpoint.port);
    }

    // 将归档中的 PID 归属强度转成可见线索，避免把弱线索说成强实例。
    QString NetworkAttributionText(archive::NetworkFlowMetadata::ProcessAttribution attribution)
    {
        using Attribution = archive::NetworkFlowMetadata::ProcessAttribution;
        switch (attribution)
        {
        case Attribution::VerifiedInstance:
            return sourceText(QStringLiteral("已确认的进程"));
        case Attribution::EndpointTableHint:
            return sourceText(QStringLiteral("按端口表推断的 PID"));
        case Attribution::NativePidHint:
            return sourceText(QStringLiteral("按系统记录推断的 PID"));
        }
        return sourceText(QStringLiteral("未知"));
    }

    // 生成关系树中网络叶项的紧凑标题，保留协议、方向、端点和 PID 线索。
    QString NetworkRelationTitle(const SegmentNetworkEvidence& evidence)
    {
        const auto& flow = evidence.flow.observation; // 读取归档检查后的网络流元数据。
        const auto protocol = flow.transport == archive::NetworkTransport::Tcp ? QStringLiteral("TCP") : QStringLiteral("UDP"); // 传输协议名称。
        const auto direction = flow.direction == archive::NetworkDirection::Outbound ? sourceText(QStringLiteral("出站")) : sourceText(QStringLiteral("入站")); // 记录方向。
        const auto source = NetworkEndpointText(flow.family, flow.sourceField); // 数字源端点。
        const auto destination = NetworkEndpointText(flow.family, flow.destinationField); // 数字目的端点。
        const auto attribution = NetworkAttributionText(flow.processAttribution); // PID 归属强度。
        return QStringLiteral("%1 %2 %3 → %4 · PID %5（%6）")
            .arg(protocol).arg(direction).arg(source).arg(destination).arg(flow.processId).arg(attribution);
    }

    // 生成悬停详情，补充端点、PID 归属及可选的采样内进程对象线索。
    QString NetworkRelationTooltip(const SegmentNetworkEvidence& evidence)
    {
        const auto& flow = evidence.flow.observation; // 复用同一条已核验网络流，不重新读取来源。
        const auto protocol = flow.transport == archive::NetworkTransport::Tcp ? QStringLiteral("TCP") : QStringLiteral("UDP"); // 协议字段。
        const auto direction = flow.direction == archive::NetworkDirection::Outbound ? sourceText(QStringLiteral("出站")) : sourceText(QStringLiteral("入站")); // 方向字段。
        const auto source = NetworkEndpointText(flow.family, flow.sourceField); // 源端点的数字显示。
        const auto destination = NetworkEndpointText(flow.family, flow.destinationField); // 目的端点的数字显示。
        QString tooltip = sourceText(QStringLiteral("协议：%1 · 方向：%2\n源端点：%3\n目的端点：%4\nPID：%5 · %6"))
            .arg(protocol).arg(direction).arg(source).arg(destination).arg(flow.processId)
            .arg(NetworkAttributionText(flow.processAttribution)); // 悬停主信息。
        if (flow.processObjectId)
        {
            tooltip += sourceText(QStringLiteral("\n进程记录编号：%1")).arg(*flow.processObjectId); // 仅展示归档中实际存在的对象线索。
        }
        return tooltip;
    }

    // 给定类型化的归档叶项，返回带真实段号和序号的浏览名称。
    QString RelationRowText(const SegmentRow& row)
    {
        QString label; // 根据已核验的记录种类返回叶项标题。
        if (row.archivedApi)
        {
            label = row.archivedApi->api;
        }
        else if (row.archivedEtw && row.liveEtw)
        {
            label = sourceText(QStringLiteral("ETW 事件 %1 / v%2"))
                .arg(row.liveEtw->eventId).arg(row.liveEtw->version);
        }
        else if (row.archivedCallback)
        {
            label = CallbackArchiveRowLabel();
        }
        else if (row.network)
        {
            label = NetworkRelationTitle(*row.network);
        }
        else
        {
            label = QStringLiteral("ETW");
        }
        return QStringLiteral("%1/%2 #%3 · %4").arg(RawLaneName(row.evidenceLane)).arg(row.segmentOrdinal).arg(row.sequence).arg(label);
    }

    // 为网络叶项追加详情；其它记录沿用原来的关系树文案。
    QString RelationRowTooltip(const SegmentRow& row)
    {
        if (!row.network)
        {
            return RelationRowText(row);
        }
        return RelationRowText(row) + QStringLiteral("\n") + NetworkRelationTooltip(*row.network);
    }
}

// 归档关系借用当前有界快照；行为组与普通 API 组分别索引同一原包，不生成第二份读档。
class ArchiveRelationModel final : public QAbstractItemModel
{
    using Groups = std::array<QList<qsizetype>, 2>; // 两组在当前快照中的行索引。
    using ExecutionGroups = std::array<std::vector<std::size_t>, 7>; // 七类执行候选按原顺序索引，不复制正文或限制历史条数。

public:
    using QAbstractItemModel::QAbstractItemModel;

    // 输入已发布快照和范围身份；候选拓扑未变时增量更新，否则重置并由页面恢复选区。
    void setSnapshot(std::shared_ptr<const SegmentSnapshot> snapshot, bool sameScope)
    {
        if (m_snapshot == snapshot)
        {
            return;
        }
        Groups next; // 与事件表共享同一份有界窗口，显示筛选独立于这里的分组。
        if (snapshot && !snapshot->live) // 活预览仅消费worker行为结果，不生成归档关系分组。
        {
            for (qsizetype offset = 0; offset < snapshot->rows.size(); ++offset)
            {
                const auto anchor = RelationAnchor(snapshot->rows.at(offset)); // 只采纳已分类且可定位的归档行。
                if (anchor)
                {
                    const auto group = anchor->kind == ArchivedRelationKind::ApiCandidate ? 0 : 1; // 与两类根节点顺序一致。
                    next[group].append(offset);
                }
            }
        }
        const bool hasGroups = !next[0].isEmpty() || !next[1].isEmpty() ||
            (snapshot && (!snapshot->transferCandidates.empty() || !snapshot->apcTransferCandidates.empty() ||
                !snapshot->contextTransferCandidates.empty() || snapshot->evictedTransferWrites ||
                snapshot->behavior.state != SegmentBehaviorState::NotRequested ||
                snapshot->nativeExecution.state != Ksword::Evidence::NativeHistoryState::NotRequested)); // 原生失败和成功空结果也保留入口。
        if (sameScope && m_hasGroups && hasGroups && m_snapshot->live == snapshot->live &&
            sameCandidates(*snapshot) && applyPrefix(snapshot, next))
        {
            return;
        }
        beginResetModel();
        m_snapshot = std::move(snapshot);
        m_groups = std::move(next);
        m_executionGroups = {};
        if (m_snapshot)
        {
            // 拓扑重置时只扫描一次完整候选；视图的rowCount、取值和选择恢复随后均直接访问下标。
            const auto& candidates = m_snapshot->nativeExecution.candidates; // 索引只借用当前快照的稳定顺序。
            for (std::size_t member = 0; member < candidates.size(); ++member)
            {
                const auto kind = candidates[member].kind; // 未知类型不占用现有七类的身份空间。
                if (kind >= 0 && static_cast<std::size_t>(kind) < m_executionGroups.size())
                {
                    m_executionGroups[kind].push_back(member);
                }
            }
        }
        m_hasGroups = hasGroups;
        endResetModel();
    }

    // AACB1追加第十四根及独立叶空间；所有旧根和旧候选编码保持不变。
    QModelIndex index(int row, int column, const QModelIndex& parent = {}) const override
    {
        if (!hasIndex(row, column, parent))
        {
            return {};
        }
        // 执行候选使用独立 ID 空间，保留既有 API 三类分支的身份和定位语义。
        if (parent.isValid() && parent.internalId() == 0 && parent.row() == 10)
        {
            return createIndex(row, column, quintptr(300000));
        }
        if (parent.isValid() && parent.internalId() == 0 && parent.row() == 9)
        {
            return createIndex(row, column, quintptr(200000));
        }
        if (parent.isValid() && parent.internalId() == 0 && parent.row() == 11)
        {
            return createIndex(row, column, quintptr(100004)); // 第五类不占用原历史或行为根。
        }
        if (parent.isValid() && parent.internalId() == 0 && parent.row() == 12)
        {
            return createIndex(row, column, quintptr(100005)); // AACR1独立于AACT1和AATR1。
        }
        if (parent.isValid() && parent.internalId() == 0 && parent.row() == 13)
        {
            return createIndex(row, column, quintptr(100006)); // AACB1只追加，不复用AACR1根。
        }
        if (parent.isValid() && parent.internalId() == 0 && parent.row() >= 5)
        {
            return createIndex(row, column, quintptr(100000 + parent.row() - 5));
        }
        if (parent.isValid() && parent.internalId() == 100006)
        {
            return createIndex(row, column, quintptr(4000000 + parent.row() * 4)); // AACB1独立三角色叶空间。
        }
        if (parent.isValid() && parent.internalId() == 100005)
        {
            return createIndex(row, column, quintptr(3000000 + parent.row() * 4)); // 不重编任何旧三角色叶键。
        }
        if (parent.isValid() && parent.internalId() == 100004)
        {
            return createIndex(row, column, quintptr(2000000 + parent.row() * 4)); // 独立叶空间保留旧四类的步长。
        }
        if (parent.isValid() && parent.internalId() >= 100000 && parent.internalId() < 100004)
        {
            return createIndex(row, column, quintptr(1000000 + parent.row() * 4 + parent.internalId() - 100000));
        }
        const auto groupId = !parent.isValid() ? quintptr(0) : parent.internalId() >= 3
            ? static_cast<quintptr>(6 + parent.row() * 3 + parent.internalId() - 3)
            : static_cast<quintptr>(parent.row() + 1); // 3/4/5 是创建/APC/上下文父项，6 起为叶项。
        return createIndex(row, column, groupId);
    }

    // 把叶项的内部 ID 转回分组节点，顶级分组没有父节点。
    QModelIndex parent(const QModelIndex& index) const override
    {
        if (index.internalId() == 300000)
        {
            return createIndex(10, 0, quintptr(0));
        }
        if (index.internalId() == 200000)
        {
            return createIndex(9, 0, quintptr(0));
        }
        if (index.internalId() >= 4000000)
        {
            return createIndex(static_cast<int>((index.internalId() - 4000000) / 4), 0, quintptr(100006));
        }
        if (index.internalId() >= 3000000)
        {
            return createIndex(static_cast<int>((index.internalId() - 3000000) / 4), 0, quintptr(100005));
        }
        if (index.internalId() >= 2000000)
        {
            return createIndex(static_cast<int>((index.internalId() - 2000000) / 4), 0, quintptr(100004));
        }
        if (index.internalId() >= 1000000)
        {
            return createIndex(static_cast<int>((index.internalId() - 1000000) / 4), 0,
                quintptr(100000 + (index.internalId() - 1000000) % 4));
        }
        if (index.internalId() == 100006)
        {
            return createIndex(13, 0, quintptr(0)); // AACB1观察与旧请求根分别恢复。
        }
        if (index.internalId() == 100005)
        {
            return createIndex(12, 0, quintptr(0)); // 新根仅追加，不占用原历史、行为或恢复线程根。
        }
        if (index.internalId() == 100004)
        {
            return createIndex(11, 0, quintptr(0));
        }
        if (index.internalId() >= 100000 && index.internalId() < 100004)
        {
            return createIndex(static_cast<int>(index.internalId() - 100000 + 5), 0, quintptr(0));
        }
        if (index.internalId() >= 6)
        {
            const auto encoded = index.internalId() - 6; // 除三为窗口下标，余数为候选类型。
            return createIndex(static_cast<int>(encoded / 3), 0, quintptr(3 + encoded % 3));
        }
        return index.internalId() ? createIndex(static_cast<int>(index.internalId() - 1), 0, quintptr(0)) : QModelIndex();
    }

    // 只有快照包含归档关系时才显示根节点，各组中的行数取实际归档索引。
    int rowCount(const QModelIndex& parent = {}) const override
    {
        if (!parent.isValid())
        {
            return m_hasGroups ? 14 : 0;
        }
        if (parent.internalId() == 300000)
        {
            return 0;
        }
        if (parent.internalId() == 200000)
        {
            return 0;
        }
        if (parent.internalId() >= 1000000)
        {
            return 0;
        }
        if (parent.internalId() >= 100000 && parent.internalId() < 100007)
        {
            return 3; // 写入（映射为空）、请求、独立原生观察各保留自己的身份。
        }
        if (parent.internalId() >= 3 && parent.internalId() <= 5)
        {
            return 2; // 每个候选固定展开同一对写入和请求返回原包。
        }
        if (parent.internalId())
        {
            return 0;
        }
        if (parent.row() >= 2)
        {
            if (parent.row() == 10)
            {
                return static_cast<int>(m_snapshot->behavior.matches.size());
            }
            if (parent.row() == 9)
            {
                return static_cast<int>(m_snapshot->nativeExecution.observations.size());
            }
            if (parent.row() >= 5)
            {
                const auto kind = parent.row() >= 11 ? parent.row() - 7 : parent.row() - 5; // 新根不移动历史与行为原行号。
                return static_cast<int>(m_executionGroups[kind].size()); // 分类完整下标已在快照重置时建立。
            }
            if (parent.row() == 4)
            {
                return static_cast<int>(m_snapshot->contextTransferCandidates.size());
            }
            return parent.row() == 2 ? static_cast<int>(m_snapshot->transferCandidates.size())
                : static_cast<int>(m_snapshot->apcTransferCandidates.size());
        }
        return static_cast<int>(m_groups[parent.row()].size());
    }

    // 一个字段并列原始坐标和来源名称，窄窗可由提示查看完整名称。
    int columnCount(const QModelIndex& = {}) const override
    {
        return 1;
    }

    // 只给当前快照中有效的叶项提供原始行，根分组不提供定位目标。
    const SegmentRow* record(const QModelIndex& index, const SegmentSnapshot* snapshot) const
    {
        const auto groupId = index.internalId(); // 0 根，1/2 普通叶，3/4/5 候选父，6 起为双方叶项。
        if (groupId == 300000)
        {
            const auto* match = behavior(index); // 行下标只属于模型当前持有的不可变快照。
            if (!match || (snapshot && snapshot != m_snapshot.get()) || match->rowOffset < 0 ||
                match->rowOffset >= m_snapshot->rows.size())
            {
                return nullptr;
            }
            const auto& row = m_snapshot->rows.at(match->rowOffset); // 树定位按三维坐标复核，不能跨lane复用序号。
            return row.evidenceLane == match->lane && row.segmentOrdinal == match->segment && row.sequence == match->rawSequence
                ? &row : nullptr;
        }
        if (groupId >= 100000)
        {
            const auto* candidate = execution(index, snapshot); // 原生分支 API 叶仍返回原行而不是投影行。
            if (!candidate || groupId < 1000000)
            {
                return nullptr;
            }
            return index.row() == 0 ? (candidate->write ? &*candidate->write : nullptr)
                : index.row() == 1 ? &candidate->request : nullptr;
        }
        if (m_snapshot && (!snapshot || m_snapshot.get() == snapshot) && index.model() == this && groupId >= 6)
        {
            const auto candidate = (groupId - 6) / 3; // 对应类型窗口中的候选下标。
            const auto kind = (groupId - 6) % 3; // 0 创建，1 APC，2 上下文，不因共享写入跳组。
            if (kind == 2 && candidate < m_snapshot->contextTransferCandidates.size() && index.row() >= 0 && index.row() < 2)
            {
                const auto& pair = m_snapshot->contextTransferCandidates[candidate]; // 请求与写入的真实双方。
                return index.row() == 0 ? &pair.write : &pair.context;
            }
            if (kind == 1 && candidate < m_snapshot->apcTransferCandidates.size() && index.row() >= 0 && index.row() < 2)
            {
                const auto& pair = m_snapshot->apcTransferCandidates[candidate]; // APC 的写入与入队返回双方。
                return index.row() == 0 ? &pair.write : &pair.queue;
            }
            if (kind == 0 && candidate < m_snapshot->transferCandidates.size() && index.row() >= 0 && index.row() < 2)
            {
                const auto& pair = m_snapshot->transferCandidates[candidate]; // 同一候选的双方详情。
                return index.row() == 0 ? &pair.write : &pair.threadCreate;
            }
            return nullptr;
        }
        if (!m_snapshot || (snapshot && m_snapshot.get() != snapshot) || index.model() != this || !groupId || groupId > m_groups.size())
        {
            return nullptr;
        }
        const auto& group = m_groups[groupId - 1]; // 叶项所属的快照内索引组。
        return index.row() >= 0 && index.row() < group.size() ? &m_snapshot->rows.at(group.at(index.row())) : nullptr;
    }

    // 仅查询展示和悬停文字，原包数据仍由原详情文档提供。
    QVariant data(const QModelIndex& index, int role) const override
    {
        if (!index.isValid() || (role != Qt::DisplayRole && role != Qt::ToolTipRole))
        {
            return {};
        }
        if ((!index.internalId() && index.row() == 10) || index.internalId() == 300000)
        {
            if (!index.internalId())
            {
                return m_snapshot->behavior.state == SegmentBehaviorState::NotRequested
                    ? sourceText(QStringLiteral("未使用行为规则")) : SegmentBehaviorStatus(m_snapshot->behavior);
            }
            const auto* match = behavior(index); // 只显示真实 behavior 命中，不使用普通分类代替。
            return match ? SegmentBehaviorRowText(*match) : QString();
        }
        if ((!index.internalId() && index.row() == 9) || index.internalId() == 200000)
        {
            if (role == Qt::ToolTipRole)
            {
                return sourceText(QStringLiteral("断点命中时保存的记录，只能查看，不能控制当前进程。"));
            }
            if (!index.internalId())
            {
                return sourceText(QStringLiteral("断点命中记录（显示 %1 / 共 %2）"))
                    .arg(m_snapshot->nativeExecution.observations.size()).arg(m_snapshot->nativeExecution.verifiedNativeCount);
            }
            const auto* entry = history(index); // 只取当前不可变快照中的真实观察。
            return entry ? QStringLiteral("raw-native/%1 #%2 @%3 · %4")
                .arg(entry->nativeOrdinal).arg(entry->nativeSequence).arg(entry->nativeRecordOffset)
                .arg(NativeExecutionObservationText(entry->sourceDocument)) : QString();
        }
        if ((index.internalId() == 0 && index.row() >= 5) || index.internalId() >= 100000)
        {
            const QStringList types{QStringLiteral("线程创建"), QStringLiteral("APC 入队"),
                QStringLiteral("上下文请求"), QStringLiteral("内存范围（映射／分配／保护）")}; // 共用第四范围根，不改变旧节点编码。
            if (!index.internalId())
            {
                if (index.row() == 11)
                {
                    return sourceText(QStringLiteral("恢复线程后执行（%1）")).arg(rowCount(index));
                }
                if (index.row() == 12)
                {
                    return sourceText(QStringLiteral("恢复上下文后执行（%1）")).arg(rowCount(index));
                }
                if (index.row() == 13)
                {
                    return sourceText(QStringLiteral("用户回调执行（%1）")).arg(rowCount(index));
                }
                return sourceText(QStringLiteral("%1 → 执行记录（%2）"))
                    .arg(sourceText(types[index.row() - 5])).arg(rowCount(index));
            }
            const auto* candidate = execution(index, m_snapshot.get()); // 当前已发布候选。
            if (!candidate)
            {
                return {};
            }
            const auto* sameProcess = candidate->sourceDocument.find("sameProcess"); // 只读规范源的显式作用域，不用 PID 推断旧档。
            bool localContinuation = false; // 仅在布尔字段读取成功后区分本地接续和跨进程请求。
            const QString scope = candidate->kind != 3 && sameProcess && sameProcess->tryGetBool(localContinuation)
                ? sourceText(candidate->kind == 6 ? QStringLiteral("同进程观察")
                    : localContinuation ? QStringLiteral("本地接续") : QStringLiteral("跨进程请求"))
                : QString(); // 内存范围与未知旧档保留原标题，不强行归入入口请求作用域。
            if (role == Qt::ToolTipRole)
            {
                if (candidate->kind == 6)
                {
                    return sourceText(QStringLiteral("记录到即将调用用户回调；执行结果和耗时没有记录。"));
                }
                if (candidate->kind == 5)
                {
                    return sourceText(QStringLiteral("记录到调用前的请求；调用结果、耗时和最终恢复位置没有记录。"));
                }
                if (candidate->kind == 4)
                {
                    return (scope.isEmpty() ? QString() : scope + u'\n') + ResumeRequestText(candidate->sourceDocument) + u'\n' +
                        sourceText(QStringLiteral("“恢复前 IP”是调用前读取的值。原挂起计数为 1 表示这次调用解除了最后一次挂起；后面的执行记录说明同一线程在同一地址运行过。"));
                }
                return (scope.isEmpty() ? QString() : scope + u'\n') +
                    sourceText(QStringLiteral("“候选”表示这些记录在进程、线程和地址上能对上；是否属于注入、先后顺序如何，需要结合其它证据判断。"));
            }
            if (index.internalId() < 1000000)
            {
                const auto requestText = role == Qt::ToolTipRole ? RelationRowTooltip(candidate->request) : RelationRowText(candidate->request); // 请求叶项按角色选择标题或详情。
                return (scope.isEmpty() ? QString() : scope + QStringLiteral(" · ")) + requestText +
                    (candidate->kind == 4 ? QStringLiteral(" · ") + ResumeRequestText(candidate->sourceDocument) : QString()) +
                    QStringLiteral(" → raw-native/%1 #%2")
                    .arg(candidate->nativeOrdinal).arg(candidate->nativeSequence);
            }
            if (const auto* row = record(index, m_snapshot.get()))
            {
                const auto rowText = role == Qt::ToolTipRole ? RelationRowTooltip(*row) : RelationRowText(*row); // 候选侧网络叶项悬停时显示端点详情。
                return (index.row() == 0 ? sourceText(QStringLiteral("写入：")) : candidate->kind == 6
                    ? sourceText(QStringLiteral("回调进入前观察：")) : sourceText(QStringLiteral("API 请求："))) + rowText;
            }
            if (index.row() == 0)
            {
                return sourceText(QStringLiteral("没有找到与之对应的写入记录；写入可能发生在记录范围之外。"));
            }
            const auto* native = candidate->sourceDocument.find("native"); // 真实原生观察，不从请求地址填补。
            const auto* target = native ? native->find("target") : nullptr; // 实际进程代次。
            const auto* thread = native ? native->find("thread") : nullptr; // 实际执行线程代次。
            const auto number = [](const auto* object, std::string_view field) { // 已核验文档中的无损字段原值。
                const auto* value = object ? object->find(field) : nullptr;
                std::uint64_t decoded = 0; // 本字段的真实整数值。
                return value && value->tryGetU64(decoded) ? QString::number(decoded) : QStringLiteral("?");
            };
            return QStringLiteral("raw-native/%1 #%2 @%3 · %4 · PID %5/%6 · TID %7/%8 · IP %9")
                .arg(candidate->nativeOrdinal).arg(candidate->nativeSequence)
                .arg(number(&candidate->sourceDocument, "nativeRecordOffset"))
                .arg(NativeExecutionObservationText(candidate->sourceDocument))
                .arg(number(target, "pid")).arg(number(target, "creationFileTime"))
                .arg(number(thread, "tid")).arg(number(thread, "creationFileTime"))
                .arg(number(native, "instructionAddress"));
        }
        // 上下文三层均保留请求边界，不能把写入一致性候选解释为 contextApplied 或执行。
        if (role == Qt::ToolTipRole && ((index.internalId() == 0 && index.row() == 4) ||
            index.internalId() == 5 || (index.internalId() >= 6 && (index.internalId() - 6) % 3 == 2)))
        {
            return sourceText(QStringLiteral("IP、SP、ContextFlags 和 ABI 是请求里的值；上下文是否生效、是否执行，要看后面的执行记录。"));
        }
        // APC 根、父项和双方叶项均在提示中说明边界，写入叶项也不冒充投递或执行证据。
        if (role == Qt::ToolTipRole && ((index.internalId() == 0 && index.row() == 3) ||
            index.internalId() == 4 || (index.internalId() >= 6 && (index.internalId() - 6) % 3 == 1)))
        {
            return sourceText(QStringLiteral("APC 已排队；是否投递和执行要看后面的执行记录。例程地址是请求里的值。"));
        }
        if (index.internalId())
        {
            if (index.internalId() == 5)
            {
                const auto& link = m_snapshot->contextTransferCandidates[index.row()].link; // 只描述请求 IP 与先前写入区间一致。
                return sourceText(QStringLiteral("可能的上下文修改 · PID %1 → %2 / TID %3 · 请求 IP %4"))
                    .arg(link.actorPid).arg(link.targetPid).arg(link.targetTid).arg(QString::number(link.requestedIp, 16));
            }
            if (index.internalId() == 4)
            {
                const auto& link = m_snapshot->apcTransferCandidates[index.row()].link; // 队列接受只构成来源声明。
                return sourceText(QStringLiteral("可能的 APC 注入 · PID %1 → %2 / TID %3 · 例程 %4"))
                    .arg(link.actorPid).arg(link.targetPid).arg(link.targetTid).arg(QString::number(link.requestedRoutineAddress, 16));
            }
            if (index.internalId() == 3)
            {
                const auto& link = m_snapshot->transferCandidates[index.row()].link; // 共享匹配器的区间候选。
                return sourceText(QStringLiteral("可能的远程线程 · PID %1 → %2 · 入口 %3"))
                    .arg(link.actorPid).arg(link.targetPid).arg(QString::number(link.requestedStartAddress, 16));
            }
            const auto* row = record(index, m_snapshot.get()); // 叶项按当前发布的行解释。
            if (!row)
            {
                return {};
            }
            QString prefix; // 候选双方角色标签；普通原行不追加前缀。
            if (index.internalId() >= 6)
            {
                const auto kind = (index.internalId() - 6) % 3; // 当前叶项的候选类型。
                prefix = index.row() == 0 ? sourceText(QStringLiteral("写入：")) : kind == 2
                    ? sourceText(QStringLiteral("上下文请求：")) : kind == 1
                        ? sourceText(QStringLiteral("APC 入队：")) : sourceText(QStringLiteral("线程创建："));
            }
            const auto rowText = role == Qt::ToolTipRole ? RelationRowTooltip(*row) : RelationRowText(*row); // 普通关系叶项按展示角色保留身份前缀。
            return prefix + rowText;
        }
        if (index.row() == 2)
        {
            return sourceText(QStringLiteral("写入后创建线程（显示 %1 / 共 %2，较早写入已移出 %3）"))
                .arg(m_snapshot->transferCandidates.size()).arg(m_snapshot->transferCandidateCount).arg(m_snapshot->evictedTransferWrites);
        }
        if (index.row() == 3)
        {
            return sourceText(QStringLiteral("写入后排队 APC（显示 %1 / 共 %2，较早写入已移出 %3）"))
                .arg(m_snapshot->apcTransferCandidates.size()).arg(m_snapshot->apcTransferCandidateCount).arg(m_snapshot->evictedTransferWrites);
        }
        if (index.row() == 4)
        {
            return sourceText(QStringLiteral("写入后修改上下文（显示 %1 / 共 %2，较早写入已移出 %3）"))
                .arg(m_snapshot->contextTransferCandidates.size()).arg(m_snapshot->contextTransferCandidateCount).arg(m_snapshot->evictedTransferWrites);
        }
        const auto count = m_groups[index.row()].size(); // 候选与上下文按其实际行数标记。
        return index.row() == 0 ? sourceText(QStringLiteral("未归类的可能路径（%1）")).arg(count)
            : sourceText(QStringLiteral("相关记录（%1）")).arg(count);
    }

    // 输入当前树叶索引，返回同一快照拥有的行为结果；失败和未请求没有叶项。
    const SegmentBehaviorMatch* behavior(const QModelIndex& index) const
    {
        if (!m_snapshot || index.model() != this || index.internalId() != 300000 || index.row() < 0 ||
            index.row() >= m_snapshot->behavior.matches.size())
        {
            return nullptr;
        }
        return &m_snapshot->behavior.matches.at(index.row());
    }

    // 更新本地化投影时保留展开状态与当前叶项。
    void retranslate()
    {
        if (const int count = rowCount())
        {
            emit dataChanged(index(0, 0), index(count - 1, 0));
            for (int row = 0; row < count; ++row)
            {
                const auto group = index(row, 0); // 当前分组限定叶项变更范围。
                if (const int children = rowCount(group))
                {
                    emit dataChanged(index(0, 0, group), index(children - 1, 0, group));
                    if ((row >= 2 && row < 9) || row >= 11)
                    {
                        for (int candidate = 0; candidate < children; ++candidate)
                        {
                            const auto pair = index(candidate, 0, group); // 双方角色标签随语言更新。
                            emit dataChanged(index(0, 0, pair), index(rowCount(pair) - 1, 0, pair));
                        }
                    }
                }
            }
        }
    }

    // 输入独立历史叶，返回当前已发布观察；根、旧模型及越界节点均没有历史来源。
    const Ksword::Evidence::NativeExecutionHistoryEntry* history(const QModelIndex& index) const
    {
        if (!m_snapshot || index.model() != this || index.internalId() != 200000 || index.row() < 0 ||
            static_cast<std::size_t>(index.row()) >= m_snapshot->nativeExecution.observations.size())
        {
            return nullptr;
        }
        return &m_snapshot->nativeExecution.observations[static_cast<std::size_t>(index.row())];
    }

    // 输入树节点及可选快照身份，常量次下标访问返回同一已发布候选；不扫描或裁减完整历史。
    const Ksword::Evidence::ApiNativeExecutionCandidate<SegmentRow>* execution(
        const QModelIndex& index, const SegmentSnapshot* snapshot) const
    {
        if (!m_snapshot || (snapshot && snapshot != m_snapshot.get()) || index.model() != this ||
            index.internalId() < 100000 || index.internalId() == 300000)
        {
            return nullptr;
        }
        const auto kind = index.internalId() >= 4000000 ? quintptr(6) : index.internalId() >= 3000000 ? quintptr(5) : index.internalId() >= 2000000 ? quintptr(4) : index.internalId() >= 1000000
            ? (index.internalId() - 1000000) % 4 : index.internalId() - 100000; // 第五类使用新叶空间，不重编旧叶身份。
        const auto member = index.internalId() >= 4000000 ? (index.internalId() - 4000000) / 4
            : index.internalId() >= 3000000 ? (index.internalId() - 3000000) / 4
            : index.internalId() >= 2000000 ? (index.internalId() - 2000000) / 4
            : index.internalId() >= 1000000 ? (index.internalId() - 1000000) / 4 : static_cast<quintptr>(index.row());
        if (kind >= m_executionGroups.size() || member >= m_executionGroups[kind].size())
        {
            return nullptr; // 历史、行为和无效节点不能落入任何执行候选分类。
        }
        return &m_snapshot->nativeExecution.candidates[m_executionGroups[kind][member]];
    }

    // 选择与展开使用类型、双方坐标及原生坐标；不同分支共享原包也不会互相替代。
    QString identity(const QModelIndex& index) const
    {
        if (!index.isValid())
        {
            return {};
        }
        if (!index.parent().isValid())
        {
            return QStringLiteral("root:%1").arg(index.row());
        }
        if (const auto* match = behavior(index))
        {
            return QStringLiteral("behavior:%1:%2:%3:%4:%5:%6").arg(static_cast<int>(match->lane)).arg(match->segment).arg(match->rawSequence)
                .arg(match->sourceSequence).arg(QString::fromStdString(match->behavior.ruleId), m_snapshot->behavior.sourceSha256);
        }
        if (const auto* entry = history(index))
        {
            return QStringLiteral("history:%1:%2:%3:%4").arg(entry->nativeOrdinal).arg(entry->nativeSequence)
                .arg(entry->nativeRecordOffset).arg(QString::fromStdString(entry->nativeSha256));
        }
        if (const auto* candidate = execution(index, nullptr))
        {
            if (candidate->nativeSha256.empty() || !KnownNativeRelationSources(candidate->sourceDocument, candidate->write.has_value()))
            {
                return {}; // 摘要缺失不能把同坐标的另一次读取认作原分支。
            }
            return QStringLiteral("native:%1:%2:%3:%4:%5:%6:%7:%8").arg(candidate->kind)
                .arg(candidate->write ? candidate->write->segmentOrdinal : 0).arg(candidate->write ? candidate->write->sequence : 0)
                .arg(candidate->request.segmentOrdinal).arg(candidate->request.sequence)
                .arg(candidate->nativeOrdinal).arg(candidate->nativeSequence)
                .arg(index.internalId() >= 1000000 ? index.row() : -1) +
                QStringLiteral(":%1:%2:%3:%4").arg(candidate->write ? candidate->write->offset : 0)
                    .arg(candidate->request.offset).arg(candidate->nativeRecordOffset).arg(QString::fromStdString(candidate->nativeSha256)) +
                QStringLiteral(":%1:%2:%3").arg(candidate->write.has_value())
                    .arg(candidate->write ? static_cast<int>(candidate->write->evidenceLane) : -1)
                    .arg(static_cast<int>(candidate->request.evidenceLane)) + u':' +
                NativeRelationSources(candidate->sourceDocument); // 双方来源代次或请求SHA变化不能认领旧选择。
        }
        if (const auto* row = record(index, nullptr))
        {
            return identity(index.parent()) + QStringLiteral(":%1:%2:%3")
                .arg(static_cast<int>(row->evidenceLane)).arg(row->segmentOrdinal).arg(row->sequence);
        }
        const auto* write = record(this->index(0, 0, index), nullptr); // 原有来源候选双方。
        const auto* request = record(this->index(1, 0, index), nullptr);
        return write && request ? QStringLiteral("pair:%1:%2:%3:%4:%5").arg(index.parent().row())
            .arg(write->segmentOrdinal).arg(write->sequence).arg(request->segmentOrdinal).arg(request->sequence) : QString();
    }

    // 输入普通API候选父项或双方叶项，返回双方来源与物理键；其它分类返回空。
    std::optional<RelationCandidateKey> candidateIdentity(const QModelIndex& index) const
    {
        if (!m_snapshot || index.model() != this)
        {
            return std::nullopt;
        }
        const auto node = index.internalId() >= 6 && index.internalId() < 100000
            ? index.parent() : index; // 叶项先回到原候选父项，不按叶行号解释候选。
        const auto member = node.row(); // 当前类型中的真实候选下标。
        if (member < 0)
        {
            return std::nullopt;
        }
        const auto key = [](const auto& pair, const auto& request, const auto& reference) -> std::optional<RelationCandidateKey> {
            if (pair.writeSha256.empty() || pair.requestSha256.empty())
            {
                return std::nullopt; // 双方必须有独立已核验摘要，空串相等不证明内容相同。
            }
            return RelationCandidateKey{RelationRecordIdentity(pair.write), RelationRecordIdentity(request),
                pair.link.write, reference, pair.writeSha256, pair.requestSha256}; // 保留每侧来源代次和真实摘要。
        };
        if (node.internalId() == 3 && static_cast<std::size_t>(member) < m_snapshot->transferCandidates.size())
        {
            const auto& pair = m_snapshot->transferCandidates[member]; // 创建请求的写入/请求双方。
            return key(pair, pair.threadCreate, pair.link.threadCreate);
        }
        if (node.internalId() == 4 && static_cast<std::size_t>(member) < m_snapshot->apcTransferCandidates.size())
        {
            const auto& pair = m_snapshot->apcTransferCandidates[member]; // APC请求双方独立于创建候选。
            return key(pair, pair.queue, pair.link.queue);
        }
        if (node.internalId() == 5 && static_cast<std::size_t>(member) < m_snapshot->contextTransferCandidates.size())
        {
            const auto& pair = m_snapshot->contextTransferCandidates[member]; // 上下文请求双方来源。
            return key(pair, pair.context, pair.link.context);
        }
        return std::nullopt;
    }

private:
    // 候选拓扑未变时才能复用旧树持久索引；来源计数变化通过根文字刷新。
    bool sameCandidates(const SegmentSnapshot& next) const
    {
        const auto& beforeBehavior = m_snapshot->behavior; // 旧快照中的规则内容身份与行为叶顺序。
        const auto& afterBehavior = next.behavior; // 新快照下标允许变化，叶项仍须对应原坐标。
        if (beforeBehavior.state != afterBehavior.state || beforeBehavior.error != afterBehavior.error ||
            beforeBehavior.sourceSha256 != afterBehavior.sourceSha256 ||
            !std::ranges::equal(beforeBehavior.matches, afterBehavior.matches,
                [](const SegmentBehaviorMatch& before, const SegmentBehaviorMatch& after) {
                    return before.lane == after.lane && before.segment == after.segment && before.rawSequence == after.rawSequence &&
                        before.sourceSequence == after.sourceSequence && before.behavior.ruleId == after.behavior.ruleId;
                }))
        {
            return false; // 拓扑或规则改变才重置，稳定叶项继续沿用原增量发布链。
        }
        const auto& beforeNative = m_snapshot->nativeExecution; // 状态/计数独立于叶拓扑，原生不变时不重置。
        const auto& afterNative = next.nativeExecution; // 新快照总会接管详情来源，即使规范文档重新分配。
        if (!std::ranges::equal(beforeNative.observations, afterNative.observations,
                Ksword::Evidence::SameNativeExecutionHistory) ||
            !std::ranges::equal(beforeNative.candidates, afterNative.candidates,
                [](const auto& before, const auto& after) {
                    return !before.nativeSha256.empty() &&
                        KnownNativeRelationSources(before.sourceDocument, before.write.has_value()) &&
                        KnownNativeRelationSources(after.sourceDocument, after.write.has_value()) &&
                        before.kind == after.kind && before.nativeOrdinal == after.nativeOrdinal &&
                        before.nativeSequence == after.nativeSequence && before.nativeRecordOffset == after.nativeRecordOffset &&
                        before.nativeSha256 == after.nativeSha256 && SameRelationRecord(before.request, after.request) &&
                        NativeRelationSources(before.sourceDocument) == NativeRelationSources(after.sourceDocument) &&
                        before.write.has_value() == after.write.has_value() &&
                        (!before.write || SameRelationRecord(*before.write, *after.write));
                }))
        {
            return false; // 真正的来源/顺序变化才按完整键恢复，不能只比较数量或末条序号。
        }
        const auto sameHashes = [](const auto& before, const auto& after) {
            return !before.writeSha256.empty() && !before.requestSha256.empty() &&
                before.writeSha256 == after.writeSha256 && before.requestSha256 == after.requestSha256;
        }; // 双方摘要已知且相等才允许跨快照复用，link仍核对完整EvidenceRef。
        return std::ranges::equal(m_snapshot->transferCandidates, next.transferCandidates,
            [&](const auto& before, const auto& after) { return sameHashes(before, after) && before.link == after.link &&
                SameRelationRecord(before.write, after.write) && SameRelationRecord(before.threadCreate, after.threadCreate); }) &&
            std::ranges::equal(m_snapshot->apcTransferCandidates, next.apcTransferCandidates,
                [&](const auto& before, const auto& after) { return sameHashes(before, after) && before.link == after.link &&
                    SameRelationRecord(before.write, after.write) && SameRelationRecord(before.queue, after.queue); }) &&
            std::ranges::equal(m_snapshot->contextTransferCandidates, next.contextTransferCandidates,
                [&](const auto& before, const auto& after) { return sameHashes(before, after) && before.link == after.link &&
                    SameRelationRecord(before.write, after.write) && SameRelationRecord(before.context, after.context); });
    }

    // 对同一来源比较旧后缀和新前缀。返回 false 时模型仍属于旧快照。
    bool applyPrefix(const std::shared_ptr<const SegmentSnapshot>& snapshot, const Groups& next)
    {
        const auto sameLeaf = [&](qsizetype oldOffset, qsizetype newOffset) {
            const auto& before = m_snapshot->rows.at(oldOffset); // 旧快照原包。
            const auto& after = snapshot->rows.at(newOffset); // 新快照中的候选原包。
            if (!SameRelationRecord(before, after))
            {
                return false;
            }
            if (before.archivedApi && after.archivedApi)
            {
                return before.archivedApi->api == after.archivedApi->api;
            }
            // 比较上下文的显示信息，重读内容已变化时让模型重新发布旧分组。
            return RelationRowText(before) == RelationRowText(after);
        };
        std::array<qsizetype, 2> removed{}; // 每组失去的连续前缀长度。
        for (int group = 0; group < static_cast<int>(m_groups.size()); ++group)
        {
            const auto& before = m_groups[group]; // 旧快照中该组的叶项顺序。
            const auto& after = next[group]; // 新快照中该组的叶项顺序。
            const auto first = after.isEmpty() ? before.cend() : std::find_if(before.cbegin(), before.cend(),
                [&](qsizetype offset) { return sameLeaf(offset, after.front()); }); // 第一个仍存在的旧叶项。
            removed[group] = first - before.cbegin();
            if (before.cend() - first > after.size() || !std::equal(first, before.cend(), after.cbegin(), sameLeaf))
            {
                return false;
            }
        }

        // 删除信号发出时，旧叶项仍能查询旧快照。根节点在两组暂时为空时也保持有效。
        for (int group = 0; group < static_cast<int>(m_groups.size()); ++group)
        {
            if (removed[group])
            {
                const int count = static_cast<int>(removed[group]); // 快照窗口有固定上限。
                beginRemoveRows(index(group, 0), 0, count - 1);
                m_groups[group].remove(0, count);
                endRemoveRows();
            }
        }

        // 同时切换两组保留叶项的下标，保证新增信号期间只借用这份新快照。
        for (int group = 0; group < static_cast<int>(m_groups.size()); ++group)
        {
            auto& members = m_groups[group]; // 保留项先换为新快照下标，后续通知可同步读取模型。
            std::copy_n(next[group].cbegin(), members.size(), members.begin());
        }
        const auto previous = std::exchange(m_snapshot, snapshot); // 索引继续有效，但所有详情指针立即属于新正文。
        emit dataChanged(index(2, 0), index(4, 0), {Qt::DisplayRole, Qt::ToolTipRole});
        emit dataChanged(index(10, 0), index(10, 0), {Qt::DisplayRole, Qt::ToolTipRole}); // 行为数与分析窗口随同一快照刷新。
        emit dataChanged(index(9, 0), index(9, 0), {Qt::DisplayRole, Qt::ToolTipRole}); // 历史累计数/状态不能被稳定叶键短路。
        for (std::size_t member = 0; member < snapshot->nativeExecution.observations.size(); ++member)
        {
            const auto& before = previous->nativeExecution.observations[member]; // 原模型的规范来源对象。
            const auto& after = snapshot->nativeExecution.observations[member]; // 已接管本轮详情的规范来源对象。
            if (before.sourceDocument.asObject() != after.sourceDocument.asObject())
            {
                const auto leaf = index(static_cast<int>(member), 0, index(9, 0)); // 同一来源键对应的持久叶项。
                emit dataChanged(leaf, leaf, {Qt::DisplayRole, Qt::ToolTipRole});
            }
        }
        // 候选原行或包装文档可在同坐标重读后更新，逐分类通知原节点，不复制第二份详情正文。
        for (int kind = 0; kind < 7; ++kind)
        {
            const auto root = index(kind >= 4 ? kind + 7 : kind + 5, 0); // 保留既有根编号与三角色叶空间。
            if (const int count = rowCount(root))
            {
                emit dataChanged(index(0, 0, root), index(count - 1, 0, root), {Qt::DisplayRole, Qt::ToolTipRole});
                for (int member = 0; member < count; ++member)
                {
                    const auto node = index(member, 0, root); // 写入、请求和原生观察均沿新快照取值。
                    emit dataChanged(index(0, 0, node), index(2, 0, node), {Qt::DisplayRole, Qt::ToolTipRole});
                }
            }
        }
        for (int group = 0; group < static_cast<int>(m_groups.size()); ++group)
        {
            auto& members = m_groups[group]; // 把新后缀追加到原有关系根。
            const auto parent = index(group, 0); // 现有分组根索引。
            const auto retained = members.size(); // 追加前已有的叶项数。
            if (retained < next[group].size())
            {
                beginInsertRows(parent, static_cast<int>(retained), static_cast<int>(next[group].size() - 1));
                members = next[group];
                endInsertRows();
            }
            if (removed[group] || retained != members.size())
            {
                emit dataChanged(parent, parent, {Qt::DisplayRole, Qt::ToolTipRole});
            }
        }
        return true;
    }

    std::shared_ptr<const SegmentSnapshot> m_snapshot; // 与事件表共享的已发布归档，不复制正文。
    Groups m_groups; // 根节点对应的快照行索引，按读取顺序保留。
    ExecutionGroups m_executionGroups; // 拓扑相同则原序下标仍有效；拓扑重置时一次性重建。
    bool m_hasGroups = false; // 只在发布新拓扑时变动，批量增删叶项期间保持有效。
};

// 详情槽右列“相关对象”：事件与对象节点 → 查看回执 → 可能的执行路径（树与断点草稿按钮）。
// 每个有明确身份的对象节点使用统一菜单；正文在列内滚动，详情槽较矮时各块不互相挤压遮挡。
// 入参 parent：临时父控件（createDetailsPane 随后把返回的面板放进两列分隔器）；返回：相关对象面板。
QWidget* OfflineSegmentOverview::createObjectEvidence(QWidget* parent)
{
    auto* panel = new QWidget(parent); // 已选记录的对象引用、执行路径与查看回执。
    panel->setObjectName(QStringLiteral("aa_archive_related_objects"));
    ks::ui::StylePrimaryContentPanel(panel, false);
    auto* panelLayout = new QVBoxLayout(panel); // 共享内容面的留白；正文放在下面的滚动区里。
    panelLayout->setContentsMargins(8, 8, 8, 8);
    panelLayout->setSpacing(0);
    auto* scroll = new QScrollArea(panel); // 与左侧瀑布栏同一写法：无边框、正文随宽度伸缩，只在放不下时滚动。
    scroll->setObjectName(QStringLiteral("aa_archive_related_objects_scroll"));
    scroll->setFrameShape(QFrame::NoFrame);
    scroll->setWidgetResizable(true);
    scroll->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
    auto* body = new QWidget(scroll); // 滚动正文：各块按自然高度自上而下排列，多余高度留在底部。
    auto* layout = new QVBoxLayout(body); // 块与块之间 8px。
    layout->setContentsMargins(0, 0, 0, 0);
    layout->setSpacing(8);
    m_objectStatus = new QLabel(body);
    m_objectStatus->setTextFormat(Qt::PlainText);
    m_objectStatus->setWordWrap(true);
    m_objectStatus->setTextInteractionFlags(Qt::TextSelectableByMouse);
    ObjectMenuCallbacks callbacks; // 图节点统一使用这些只读证据动作。
    callbacks.capabilities = [this](const ObjectMenuRef& ref) {
        ObjectMenuCapabilities state; // Dump 保持未解析，等待已验证的归档诊断目录。
        const bool current = matchesSample(FromMenu(ref)); // 菜单阅读时只查询当前快照。
        state.viewEvidence.available = current;
        state.filterByObject.available = current;
        // 进程对象按采样对象字典解析出 PID、名称与路径；只查内存，不读盘。
        const auto* identity = current && ref.kind == ObjectMenuKind::Process
            ? FindOfflineProcessObject(m_snapshot->objects, ref.objectId) : nullptr; // 同一条记录给出的进程实例。
        if (identity)
        {
            state.processName = identity->processName;
            state.imagePath = identity->imagePath;
            state.recordedProcess = ObjectRecordedProcess{identity->pid, identity->createTime100ns};
            // 采样登记了机器与启动标识时才凑成强身份；缺任一项时只保留上面的进程实例。
            ObjectSelection subject; // 由字典条目和采样环境组成的强对象。
            subject.sample = ref.sample;
            subject.process = ProcessObjectRef{ref.objectId, m_snapshot->objects.machineId, m_snapshot->objects.bootId,
                identity->pid, identity->createTime100ns};
            if (subject.isValid())
            {
                state.verifiedSubject = subject;
            }
        }
        return state;
    };
    callbacks.viewEvidence = [this](const ObjectMenuRef& ref) {
        const auto object = FromMenu(ref); // 菜单可以在排队执行前失去当前来源。
        if (matchesSample(object))
        {
            m_viewedObject = object;
            updateDetails();
        }
    };
    callbacks.filterByObject = [this](const ObjectMenuRef& ref) {
        const auto object = FromMenu(ref); // 身份由菜单打开时冻结。
        if (matchesSample(object))
        {
            m_objectFilter = object;
            applyFilters();
        }
    };
    auto* menu = new ObjectContextMenu(panel, std::move(callbacks)); // 唯一菜单处理器。
    m_objectMenu = menu; // 关系图节点菜单借同一个处理器填充“对象证据”子菜单。
    m_objects = new OfflineObjectEvidence(body, menu);
    // 节点身份由采样对象字典解析：进程节点显示“PID · 进程名”；线程对象编号没有来源，保持“身份未确认”。
    m_objects->setObjectResolver([this](const ArchivedObjectObservation& object) -> std::optional<EvidenceObjectLabel> {
        if (!matchesSample(object) || object.kind != ArchivedObjectKind::Process)
        {
            return std::nullopt;
        }
        const auto* identity = FindOfflineProcessObject(m_snapshot->objects, object.id); // 同一条记录给出的进程实例。
        if (!identity)
        {
            return std::nullopt;
        }
        return EvidenceObjectLabel{identity->pid, 0, identity->processName};
    });
    // 1) 事件标题与对象节点（含未选事件、无关系记录的空态），下面是“查看证据”的回执。
    layout->addWidget(m_objects);
    layout->addWidget(m_objectStatus);
    auto& language = ks::i18n::LanguageManager::instance(); // 与原页面共用动态双语绑定。

    // 2) 可能的执行路径：展开按钮 + 路径面板（状态、说明、树、断点草稿按钮）。原图、对象菜单和窄窗换行继续由原控件负责。
    m_archiveRelationToggle = new QToolButton(body);
    m_archiveRelationToggle->setObjectName(QStringLiteral("aa_archive_relation_toggle"));
    m_archiveRelationToggle->setCheckable(true);
    m_archiveRelationToggle->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_archiveRelationToggle->setArrowType(Qt::RightArrow);
    ks::ui::NormalizeToolbarControl(m_archiveRelationToggle);
    layout->addWidget(m_archiveRelationToggle, 0, Qt::AlignLeft);
    m_archiveRelationToggle->hide();

    // 与相关对象列等宽，树视口限高并独立滚动，不把全部分组行加入列高度。
    m_archiveRelationPanel = new QWidget(body);
    auto* relationLayout = new QVBoxLayout(m_archiveRelationPanel); // 复用外侧证据面的留白，行距与外层一致。
    relationLayout->setContentsMargins(0, 0, 0, 0);
    relationLayout->setSpacing(8);
    m_archiveRelationStatus = new QLabel(m_archiveRelationPanel);
    m_archiveRelationStatus->setTextFormat(Qt::PlainText);
    m_archiveRelationStatus->setWordWrap(true);
    relationLayout->addWidget(m_archiveRelationStatus);
    // 适用范围说明合并成一条可折叠说明，默认收起，不在每行状态里重复免责句。
    auto* noteToggle = new QToolButton(m_archiveRelationPanel);
    noteToggle->setObjectName(QStringLiteral("aa_archive_relation_note_toggle"));
    noteToggle->setCheckable(true);
    noteToggle->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    noteToggle->setArrowType(Qt::RightArrow);
    ks::ui::NormalizeToolbarControl(noteToggle);
    language.bindText(noteToggle, {}, QStringLiteral("关于“候选”"));
    auto* note = new QLabel(m_archiveRelationPanel); // 折叠说明正文。
    note->setTextFormat(Qt::PlainText);
    note->setWordWrap(true);
    language.bindText(note, {}, QStringLiteral("这里列出写入内存后创建线程、排队 APC、修改上下文等可能的执行路径。“候选”表示只记录到这些调用；目标是否真的执行，看下面的执行记录。"));
    note->hide();
    relationLayout->addWidget(noteToggle, 0, Qt::AlignLeft);
    relationLayout->addWidget(note);
    connect(noteToggle, &QToolButton::toggled, note, [noteToggle, note](bool expanded)
    {
        noteToggle->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
        note->setVisible(expanded);
    });

    m_archiveRelationTree = new QTreeView(m_archiveRelationPanel);
    m_archiveRelationTree->setObjectName(QStringLiteral("aa_archive_relation_tree"));
    m_archiveRelationTree->setProperty("ks_i18n_preserve_model_data", true);
    m_archiveRelationTree->setProperty(ks::ui::TableActionBarModeProperty,
        static_cast<int>(ks::ui::TableActionBarMode::None));
    m_archiveRelationModel = new ArchiveRelationModel(m_archiveRelationTree);
    m_archiveRelationTree->setModel(m_archiveRelationModel);
    m_archiveRelationTree->setHeaderHidden(true);
    m_archiveRelationTree->header()->setSectionResizeMode(QHeaderView::Stretch);
    m_archiveRelationTree->setUniformRowHeights(true);
    m_archiveRelationTree->setAlternatingRowColors(true);
    m_archiveRelationTree->setEditTriggers(QAbstractItemView::NoEditTriggers);
    m_archiveRelationTree->setExpandsOnDoubleClick(false);
    m_archiveRelationTree->setMinimumWidth(0);
    m_archiveRelationTree->setMaximumHeight(m_archiveRelationTree->fontMetrics().lineSpacing() * 7);
    ks::ui::SetTableColumnAutoFitEnabled(m_archiveRelationTree, false);
    ks::ui::SetTablePresentationDensity(m_archiveRelationTree, ks::ui::TablePresentationDensity::Compact);
    ks::ui::ApplyTablePresentation(m_archiveRelationTree);
    relationLayout->addWidget(m_archiveRelationTree);

    // 断点草稿按钮作用于树里选中的执行记录，放在树正下方；路径面板收起时一起收起，不再压在上方说明文字上。
    auto* draftActions = new QWidget(m_archiveRelationPanel); // 按钮行，窄列时自动换行。
    auto* draftFlow = new ks::ui::FlowLayout(draftActions, 0, 8, 8);
    m_prepareExecutionAddress = new QPushButton(draftActions);
    m_prepareExecutionRange = new QPushButton(draftActions);
    m_prepareExecutionAddress->setObjectName(QStringLiteral("aa_relation_set_exec_breakpoint"));
    m_prepareExecutionRange->setObjectName(QStringLiteral("aa_relation_set_range_breakpoint"));
    // 按钮文字随语言切换；悬停提示随当前选择变化，由 updateExecutionDraftActions 设置。
    language.bindText(m_prepareExecutionAddress, {}, QStringLiteral("设为执行断点"));
    language.bindText(m_prepareExecutionRange, {}, QStringLiteral("设为范围断点"));
    draftFlow->addWidget(m_prepareExecutionAddress);
    draftFlow->addWidget(m_prepareExecutionRange);
    ks::ui::NormalizeToolbarLayout(draftFlow);
    relationLayout->addWidget(draftActions);
    connect(m_prepareExecutionAddress, &QPushButton::clicked, this, [this] { prepareSelectedExecutionDraft(false); });
    connect(m_prepareExecutionRange, &QPushButton::clicked, this, [this] { prepareSelectedExecutionDraft(true); });
    layout->addWidget(m_archiveRelationPanel);
    m_archiveRelationPanel->hide();
    layout->addStretch(1); // 多余高度留在列底部，各块保持自然高度。
    scroll->setWidget(body);
    panelLayout->addWidget(scroll, 1);

    // Qt 原生方向键浏览。双击或 Enter 激活叶项，分组自身只改变展开状态。
    connect(m_archiveRelationToggle, &QToolButton::toggled, this, [this](bool expanded) {
        m_archiveRelationToggle->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
        m_archiveRelationPanel->setVisible(expanded);
    });
    connect(m_archiveRelationTree, &QTreeView::activated, this, [this](const QModelIndex& index) {
        if (const auto* entry = m_archiveRelationModel->history(index))
        {
            selectNativeHistory(*entry);
        }
        else if (index.internalId() >= 1000000 && index.row() == 2)
        {
            if (const auto* candidate = m_archiveRelationModel->execution(index, m_snapshot.get()))
            {
                selectNativeExecution(*candidate);
            }
        }
        else if (const auto* row = m_archiveRelationModel->record(index, m_snapshot.get()))
        {
            locateArchiveRecord(RowAnchor(*row), row); // 显式激活才读窗口外原包，返回路径与翻页共用。
        }
        else if (m_archiveRelationModel->hasChildren(index))
        {
            m_archiveRelationTree->setExpanded(index, !m_archiveRelationTree->isExpanded(index));
        }
    });
    connect(m_archiveRelationTree->selectionModel(), &QItemSelectionModel::currentChanged, this,
        [this](const QModelIndex& index) {
            updateExecutionDraftActions(); // 当前树选择决定准备来源，不沿用旧详情选择。
            if (const auto* entry = m_archiveRelationModel->history(index))
            {
                selectNativeHistory(*entry);
            }
            else if (index.internalId() >= 1000000 && index.row() == 2)
            {
                if (const auto* candidate = m_archiveRelationModel->execution(index, m_snapshot.get()))
                {
                    selectNativeExecution(*candidate);
                }
            }
            else if (const auto* row = m_archiveRelationModel->record(index, m_snapshot.get()))
            {
                // 普通、行为和传播双方叶只显示已核验原依据；Enter/双击才允许跨窗口读档。
                selectRecord(RowAnchor(*row), false);
            }
        });
    updateExecutionDraftActions(); // 首次无来源时禁用动作，不将空树冒充可执行草稿。
    retranslateArchiveRelations();
    return panel;
}

// 用户在已发布树上显式选择观察；草稿由共享核心准备，不触碰目标进程。
void OfflineSegmentOverview::updateExecutionDraftActions()
{
    const auto index = m_archiveRelationTree->currentIndex(); // 模型索引只在本次同步调用中使用。
    const auto* history = m_archiveRelationModel->history(index); // 独立原生历史叶。
    const auto* candidate = m_archiveRelationModel->execution(index, m_snapshot.get()); // 已核验的一致性候选。
    const auto* source = history ? &history->sourceDocument : candidate ? &candidate->sourceDocument : nullptr;
    // 没有断点页接线时两个按钮都隐藏，不显示无效入口。
    const bool wired = bool(prepareExecutionDraft); // 工作台是否接入了断点页草稿入口。
    m_prepareExecutionAddress->setVisible(wired);
    m_prepareExecutionRange->setVisible(wired);
    const bool addressReady = wired && source &&
        Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source, false).has_value(); // 记录带可用的指令地址。
    const bool rangeReady = wired && source &&
        Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source, true).has_value(); // 记录带可用的内存范围。
    m_prepareExecutionAddress->setEnabled(addressReady);
    m_prepareExecutionRange->setEnabled(rangeReady);
    // 可用时写会发生什么，不可用时写下一步。
    const auto pickHint = sourceText(QStringLiteral("先在“可能的执行路径”中选中一条执行记录。")); // 未选执行记录。
    const auto missingHint = sourceText(QStringLiteral("这条记录缺少地址或范围，无法设为断点。")); // 选中了但字段不全。
    m_prepareExecutionAddress->setToolTip(addressReady
        ? sourceText(QStringLiteral("在断点页新建执行断点：所选记录的进程与指令地址；不会立即启用。"))
        : source ? missingHint : pickHint);
    m_prepareExecutionRange->setToolTip(rangeReady
        ? sourceText(QStringLiteral("在断点页新建范围断点：包含该指令的整段内存；不会立即启用。"))
        : source ? missingHint : pickHint);
}

// 点击冻结草稿后交原集合页；成功才导航，失败保持原树、旧详情及编辑输入。
void OfflineSegmentOverview::prepareSelectedExecutionDraft(bool range)
{
    const auto index = m_archiveRelationTree->currentIndex(); // 不按先前选过的旧原生详情补来源。
    const auto* history = m_archiveRelationModel->history(index);
    const auto* candidate = m_archiveRelationModel->execution(index, m_snapshot.get());
    const auto* source = history ? &history->sourceDocument : candidate ? &candidate->sourceDocument : nullptr;
    const auto draft = source ? Ksword::Evidence::PrepareNativeExecutionSiteDraft(*source, range) : std::nullopt;
    if (draft && prepareExecutionDraft && !prepareExecutionDraft(*draft))
    {
        m_objectStatus->setText(sourceText(QStringLiteral("断点页没有接收这个断点：可能已有同一进程的断点在运行，先在断点页结束它再试。")));
    }
}

// 归档读取成功后更新关系树，切换采样时清除旧叶项。
void OfflineSegmentOverview::updateArchiveRelations(bool sameScope)
{
    const QSignalBlocker selectionGuard(m_archiveRelationTree->selectionModel()); // 发布恢复不等同用户选择，避免中途切换详情。
    std::optional<RelationRecordKey> selected; // 模型重置时按原包offset与来源会话保留选择。
    std::optional<RelationCandidateKey> selectedCandidate; // 候选双方完整来源与坐标共同区分分支。
    int selectedCandidateSide = -1; // 写入和请求即使引用同一原包，也保留原先选择的角色。
    int selectedGroup = -1; // 普通叶项恢复到原分类，候选叶项不跳到同坐标的普通行。
    bool selectedRoot = false; // 分类根的键盘选择也在模型重置后保留。
    const int previousRootCount = m_archiveRelationModel->rowCount(); // 旧模型的实际根数量，追加分类不越界。
    std::vector<bool> expanded(static_cast<std::size_t>(previousRootCount)); // 根展开状态不再维护第二份固定根数。
    QString selectedNativeKey; // 完整分支来源键，不将原生坐标误作 API 坐标。
    QSet<QString> expandedNativeKeys; // 新旧模型之间不保存节点地址或 QModelIndex。
    std::array<std::unordered_set<RelationCandidateKey, RelationCandidateHash>, 3> expandedCandidates; // 完整键恢复展开，避免每个新候选线性扫描所有旧展开项。
    if (sameScope)
    {
        const auto current = m_archiveRelationTree->currentIndex(); // 旧树的选择仍由旧快照解释。
        if (current.internalId() >= 100000)
        {
            selectedNativeKey = m_archiveRelationModel->identity(current);
        }
        for (int kind = 0; kind < 7; ++kind)
        {
            const auto root = m_archiveRelationModel->index(kind >= 4 ? kind + 7 : kind + 5, 0); // 七类根各自保存分支来源。
            for (int member = 0; member < m_archiveRelationModel->rowCount(root); ++member)
            {
                const auto node = m_archiveRelationModel->index(member, 0, root); // 当前执行候选分支。
                if (m_archiveRelationTree->isExpanded(node))
                {
                    const auto key = m_archiveRelationModel->identity(node); // 未知摘要返回空键，不传播展开身份。
                    if (!key.isEmpty())
                    {
                        expandedNativeKeys.insert(key);
                    }
                }
            }
        }
        if (const auto* row = m_archiveRelationModel->record(current, nullptr); row && current.internalId() < 100000)
        {
            selected = RelationRecordIdentity(*row);
            const auto parent = current.parent(); // 普通叶项的分类根，或候选叶项的候选父项。
            selectedGroup = parent.parent().isValid() ? parent.parent().row() : parent.row();
            if (selectedGroup >= 2 && selectedGroup < 5)
            {
                const auto* write = m_archiveRelationModel->record(m_archiveRelationModel->index(0, 0, parent), nullptr);
                const auto* create = m_archiveRelationModel->record(m_archiveRelationModel->index(1, 0, parent), nullptr);
                if (write && create)
                {
                    selectedCandidate = m_archiveRelationModel->candidateIdentity(parent);
                    selectedCandidateSide = current.row(); // 双方叶项的行号仅表示角色，不作为记录身份。
                    if (!selectedCandidate)
                    {
                        selected.reset(); // 缺摘要时禁止退回单侧物理坐标认领新候选。
                    }
                }
            }
        }
        else if (current.isValid())
        {
            selectedRoot = !current.parent().isValid();
            selectedGroup = selectedRoot ? current.row() : current.parent().row();
            if (!selectedRoot && selectedGroup >= 2 && selectedGroup < 5)
            {
                const auto* write = m_archiveRelationModel->record(m_archiveRelationModel->index(0, 0, current), nullptr);
                const auto* create = m_archiveRelationModel->record(m_archiveRelationModel->index(1, 0, current), nullptr);
                if (write && create)
                {
                    selectedCandidate = m_archiveRelationModel->candidateIdentity(current);
                }
            }
        }
        for (int group = 0; group < m_archiveRelationModel->rowCount(); ++group)
        {
            expanded[group] = m_archiveRelationTree->isExpanded(m_archiveRelationModel->index(group, 0));
        }
        for (int kind = 0; kind < 3; ++kind) // kind 分别保存创建/APC/上下文，避免相同写入跨组跳转。
        {
            const auto root = m_archiveRelationModel->index(kind + 2, 0); // 旧模型持有自身不可变快照。
            for (int member = 0; member < m_archiveRelationModel->rowCount(root); ++member)
            {
                const auto pair = m_archiveRelationModel->index(member, 0, root); // 当前候选父项。
                const auto* write = m_archiveRelationModel->record(m_archiveRelationModel->index(0, 0, pair), nullptr); // 写入原行。
                const auto* request = m_archiveRelationModel->record(m_archiveRelationModel->index(1, 0, pair), nullptr); // 创建或入队原行。
                if (write && request && m_archiveRelationTree->isExpanded(pair))
                {
                    if (const auto key = m_archiveRelationModel->candidateIdentity(pair))
                    {
                        expandedCandidates[kind].insert(*key); // 保存值，不保留旧模型节点或行指针。
                    }
                }
            }
        }
    }
    const bool archive = m_snapshot && !m_snapshot->live; // 仅已发布文件快照可以浏览关系。
    const bool liveBehavior = m_snapshot && m_snapshot->live &&
        m_snapshot->behavior.state != SegmentBehaviorState::NotRequested; // 只消费原worker已发布的行为状态。
    const bool relations = archive || liveBehavior; // 活行为复用既有树，原归档资格仍由archive单独判断。
    m_archiveRelationModel->setSnapshot(relations ? m_snapshot : nullptr, sameScope);
    m_archiveRelationToggle->setVisible(relations);
    if (!relations)
    {
        m_archiveRelationToggle->setChecked(false);
    }
    m_archiveRelationTree->setVisible(relations && m_archiveRelationModel->rowCount() > 0);
    for (int group = 0; group < m_archiveRelationModel->rowCount(); ++group)
    {
        m_archiveRelationTree->setExpanded(m_archiveRelationModel->index(group, 0),
            sameScope && group < previousRootCount && expanded[group]);
    }
    for (int kind = 0; kind < 3; ++kind) // kind 与双方坐标及叶项角色共同恢复旧分支。
    {
        const auto candidateRoot = m_archiveRelationModel->index(kind + 2, 0); // 新模型对应类型的候选根。
        for (int member = 0; member < m_archiveRelationModel->rowCount(candidateRoot); ++member)
        {
            const auto pair = m_archiveRelationModel->index(member, 0, candidateRoot); // 候选父项。
            const auto* write = m_archiveRelationModel->record(m_archiveRelationModel->index(0, 0, pair), m_snapshot.get()); // 写入原行。
            const auto* request = m_archiveRelationModel->record(m_archiveRelationModel->index(1, 0, pair), m_snapshot.get()); // 请求原行。
            const auto key = m_archiveRelationModel->candidateIdentity(pair); // 新快照的双方来源与物理坐标。
            if (write && request && key && expandedCandidates[kind].contains(*key))
            {
                m_archiveRelationTree->setExpanded(pair, true);
            }
            if (!selected && selectedCandidate && selectedGroup == kind + 2 && write && request &&
                key == selectedCandidate)
            {
                m_archiveRelationTree->setCurrentIndex(pair);
            }
        }
    }
    if (selectedRoot)
    {
        m_archiveRelationTree->setCurrentIndex(m_archiveRelationModel->index(selectedGroup, 0));
    }
    for (int kind = 0; kind < 7; ++kind)
    {
        const auto root = m_archiveRelationModel->index(kind >= 4 ? kind + 7 : kind + 5, 0); // 新模型按原根及追加根恢复选择。
        for (int member = 0; member < m_archiveRelationModel->rowCount(root); ++member)
        {
            const auto node = m_archiveRelationModel->index(member, 0, root); // 与双方及 native 坐标共同匹配。
            m_archiveRelationTree->setExpanded(node, expandedNativeKeys.contains(m_archiveRelationModel->identity(node)));
            for (int side = -1; side < 3; ++side)
            {
                const auto leaf = side < 0 ? node : m_archiveRelationModel->index(side, 0, node); // 父项与三个角色独立选择。
                if (!selectedNativeKey.isEmpty() && selectedNativeKey == m_archiveRelationModel->identity(leaf))
                {
                    m_archiveRelationTree->setCurrentIndex(leaf);
                }
            }
        }
    }
    if (!sameScope)
    {
        m_nativeSelection.reset(); // 新采样不能继承任何旧原生历史文档。
        m_nativeHistorySelection.reset();
    }
    const auto historyRoot = m_archiveRelationModel->index(9, 0); // 历史叶按原物理来源恢复，不按列表位置恢复。
    for (int member = 0; member < m_archiveRelationModel->rowCount(historyRoot); ++member)
    {
        const auto leaf = m_archiveRelationModel->index(member, 0, historyRoot); // 新快照的历史叶。
        if (!selectedNativeKey.isEmpty() && selectedNativeKey == m_archiveRelationModel->identity(leaf))
        {
            m_archiveRelationTree->setCurrentIndex(leaf);
        }
    }
    const auto behaviorRoot = m_archiveRelationModel->index(10, 0); // 行为叶还须匹配同一规则内容身份。
    for (int member = 0; member < m_archiveRelationModel->rowCount(behaviorRoot); ++member)
    {
        const auto leaf = m_archiveRelationModel->index(member, 0, behaviorRoot); // 新冻结窗口中的行为结果。
        if (!selectedNativeKey.isEmpty() && selectedNativeKey == m_archiveRelationModel->identity(leaf))
        {
            m_archiveRelationTree->setCurrentIndex(leaf);
        }
    }
    if (selected && selectedNativeKey.isEmpty())
    {
        // 遍历完整已发布候选及近期行索引，不进行归档I/O或使用旧显示上限裁剪历史。
        for (int group = 0; group < m_archiveRelationModel->rowCount(); ++group)
        {
            if (group != selectedGroup)
            {
                continue;
            }
            const auto root = m_archiveRelationModel->index(group, 0); // 稳定的关系分类根。
            for (int member = 0; member < m_archiveRelationModel->rowCount(root); ++member)
            {
                const auto node = m_archiveRelationModel->index(member, 0, root); // 普通原包或候选对。
                const int count = m_archiveRelationModel->rowCount(node); // 候选有两个原包子项。
                if (selectedCandidate)
                {
                    const auto* write = m_archiveRelationModel->record(m_archiveRelationModel->index(0, 0, node), m_snapshot.get());
                    const auto* create = m_archiveRelationModel->record(m_archiveRelationModel->index(1, 0, node), m_snapshot.get());
                    if (!write || !create || selectedCandidate != m_archiveRelationModel->candidateIdentity(node))
                    {
                        continue;
                    }
                }
                for (int side = -1; side < count; ++side)
                {
                    if (selectedCandidate && side != selectedCandidateSide)
                    {
                        continue; // 完整分支匹配后仍须恢复原角色，不能被同包另一侧覆盖。
                    }
                    const auto leaf = side < 0 ? node : m_archiveRelationModel->index(side, 0, node); // 实际可定位节点。
                    const auto* row = m_archiveRelationModel->record(leaf, m_snapshot.get()); // 新快照中的原始行。
                    if (row && RelationRecordIdentity(*row) == *selected)
                    {
                        m_archiveRelationTree->setCurrentIndex(leaf);
                    }
                }
            }
        }
    }
    updateExecutionDraftActions(); // 模型重置期间信号被阻断，在最终恢复选择后统一刷新资格。
}

// 更新归档操作及树项文案，保持当前采样、节点与展开状态。
void OfflineSegmentOverview::retranslateArchiveRelations()
{
    if (!m_archiveRelationToggle)
    {
        return;
    }
    const auto title = sourceText(QStringLiteral("可能的执行路径")); // 展开按钮与树共享的无障碍入口名称。
    m_archiveRelationToggle->setText(title);
    m_archiveRelationToggle->setToolTip(sourceText(QStringLiteral("展开或收起写入、创建线程、APC 等可能的执行路径。")));
    m_archiveRelationTree->setAccessibleName(title);
    m_archiveRelationTree->setAccessibleDescription(sourceText(QStringLiteral("双击或按 Enter 跳到对应事件。")));
    m_archiveRelationModel->retranslate();
    if (m_prepareExecutionAddress)
    {
        updateExecutionDraftActions(); // 断点按钮的悬停提示随语言更新。
    }
}

// 将当前已核验的表行投影成归档图。空行转换成同一工作台的空态。
void OfflineSegmentOverview::updateObjectEvidence(const SegmentRow* row, bool filteredOut)
{
    EvidenceGraphSnapshot graph; // 归档与实时使用相同接口，默认来源为归档。
    if (m_snapshot && m_snapshot->live)
    {
        graph.source = EvidenceGraphSource::Live;
    }
    if (m_snapshot && row)
    {
        const QUuid project(m_snapshot->projectId); // 已校验段头中的项目身份。
        const QUuid sample(m_snapshot->sampleId); // 已校验段头中的采样身份。
        graph.event = EvidenceGraphEvent{project, sample, row->ordinal, m_snapshot->live
            ? std::nullopt : std::optional<quint64>(row->sequence)};
        graph.event->sourcePid = row->pid; // 只用于标题“来自 PID n”，不参与对象推断。
        graph.event->sourceProcessName = row->processName; // 同一记录已匹配的进程名，空值不现场补全。
        // 只使用回放器已经分类的原始记录。来源报头和 PID 不参与对象推断。
        if (!m_snapshot->live)
        {
            graph.archivedRelation = RelationAnchor(*row);
        }
        if (row->network)
        {
            graph.associatedProcessId = row->network->flow.observation.processObjectId;
        }
        else if (!row->archivedCallback)
        {
            // 规范事件里的执行者、目标及观测线程是独立引用。
            graph.actorProcessId = row->actorId;
            graph.targetProcessId = row->targetId;
            graph.observedThreadId = row->threadId;
        }
    }

    m_objects->setEvidence(graph);
    if (m_snapshot && !m_snapshot->live)
    {
        if (!m_archiveRelationModel->rowCount())
        {
            m_archiveRelationStatus->setText(sourceText(QStringLiteral("当前窗口没有可能的执行路径。")));
        }
        else if (filteredOut && graph.archivedRelation)
        {
            m_archiveRelationStatus->setText(sourceText(QStringLiteral("所选记录被筛选隐藏，详情仍可查看。")));
        }
        else
        {
            m_archiveRelationStatus->setText(sourceText(QStringLiteral("双击或按 Enter 跳到对应事件。"))); // 适用范围说明合并进下方可折叠说明。
        }
        const auto nativeStatus = NativeExecutionStatus(m_snapshot->nativeExecution); // 与 API 状态分别显示。
        if (!nativeStatus.isEmpty())
        {
            m_archiveRelationStatus->setText(m_archiveRelationStatus->text() + u' ' + nativeStatus);
        }
        if (m_snapshot->behavior.state != SegmentBehaviorState::NotRequested)
        {
            // 规则加载失败保留原始诊断；成功空结果明确显示当前窗口零命中。
            m_archiveRelationStatus->setText(m_archiveRelationStatus->text() + u' ' +
                SegmentBehaviorStatus(m_snapshot->behavior));
        }
    }
    else if (m_snapshot && m_snapshot->live && m_snapshot->behavior.state != SegmentBehaviorState::NotRequested)
    {
        m_archiveRelationStatus->setText(SegmentBehaviorStatus(m_snapshot->behavior)); // 原live快照的真实规则状态，不补归档文案。
    }
    const bool viewing = m_viewedObject && matchesSample(*m_viewedObject); // 显式查看的对象身份。
    m_objectStatus->setVisible(viewing);
    if (viewing)
    {
        qsizetype references = 0; // 归档预览内直接引用该对象的记录数。
        for (const auto& record : m_snapshot->rows)
        {
            references += RowReferencesObject(record, *m_viewedObject) ? 1 : 0;
        }
        m_objectStatus->setText(sourceText(QStringLiteral("%1 · 当前窗口有 %2 条记录涉及这个对象。"))
            .arg(ObjectScopeText(*m_viewedObject, m_snapshot.get()), QString::number(references)));
    }
}

// 菜单打开后切换归档时，旧范围不能作用于另一个项目或采样。
bool OfflineSegmentOverview::matchesSample(const ArchivedObjectObservation& object) const
{
    return m_snapshot && !object.projectId.isNull() && !object.sampleId.isNull() && object.id &&
        QUuid(m_snapshot->projectId) == object.projectId && QUuid(m_snapshot->sampleId) == object.sampleId;
}

// 显示实际生效的样本内对象范围，清除筛选可恢复全部对象。
QString OfflineSegmentOverview::objectFilterSummary() const
{
    return m_objectFilter ? ObjectScopeText(*m_objectFilter, m_snapshot.get()) : QString();
}
}
