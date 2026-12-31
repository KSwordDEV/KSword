#include "KernelObjectObservation.h"
#include "ProjectStorage.h"

namespace Ksword::BehaviorAnalysis {
namespace {
using namespace ProjectStorage;
using V = Evidence::JsonValue;

// 原16字节代次的无损十六进制显示，不把它解释为本地主机GUID。
std::string Epoch(const unsigned char* bytes)
{
    constexpr char digits[] = "0123456789abcdef"; // 固定字节展示表。
    std::string result; // 原字节顺序。
    for (std::size_t index = 0; index < 16; ++index)
    {
        result.push_back(digits[bytes[index] >> 4]);
        result.push_back(digits[bytes[index] & 15]);
    }
    return result;
}

// 输出全部原完成字段，64位数用文本保持精度，弱身份保持零而不补采。
V Fact(const KSWORD_ARK_OBJECT_HANDLE_FACT& f)
{
    return Object({{"sequence", Number(f.sequence)}, {"timeUtc100ns", Text(std::to_string(f.timeUtc100ns))},
        {"requestQpc", Text(std::to_string(f.requestQpc))}, {"completionQpc", Text(std::to_string(f.completionQpc))},
        {"qpcFrequency", Text(std::to_string(f.qpcFrequency))}, {"sourcePid", V::makeUInt(f.sourcePid)},
        {"sourceTid", V::makeUInt(f.sourceTid)}, {"targetPid", V::makeUInt(f.targetPid)}, {"targetTid", V::makeUInt(f.targetTid)},
        {"sourceProcessCreation", Number(f.sourceProcessCreation)}, {"sourceThreadCreation", Number(f.sourceThreadCreation)},
        {"targetProcessCreation", Number(f.targetProcessCreation)}, {"targetThreadCreation", Number(f.targetThreadCreation)},
        {"recipientPid", V::makeUInt(f.recipientPid)}, {"duplicateSourcePid", V::makeUInt(f.duplicateSourcePid)},
        {"recipientCreation", Number(f.recipientCreation)}, {"duplicateSourceCreation", Number(f.duplicateSourceCreation)},
        {"operation", V::makeUInt(f.operation)}, {"objectType", V::makeUInt(f.objectType)}, {"flags", V::makeUInt(f.flags)},
        {"originalAccess", V::makeUInt(f.originalAccess)}, {"grantedAccess", V::makeUInt(f.grantedAccess)},
        {"resultStatus", V::makeInt(f.resultStatus)}});
}

// 完整原响应头包含所有源状态，不将原wire size改写为归档正文大小。
V Header(const KSWORD_ARK_OBJECT_HANDLE_HEADER& h)
{
    return Object({{"version", V::makeUInt(h.version)}, {"size", V::makeUInt(h.size)}, {"state", V::makeUInt(h.state)},
        {"returnedCount", V::makeUInt(h.returnedCount)}, {"categoryMask", V::makeUInt(h.categoryMask)},
        {"registeredMask", V::makeUInt(h.registeredMask)}, {"responseFlags", V::makeUInt(h.responseFlags)},
        {"reserved0", V::makeUInt(h.reserved0)}, {"requestedAfter", Number(h.requestedAfter)},
        {"firstAvailableSequence", Number(h.firstAvailableSequence)}, {"latestSequence", Number(h.latestSequence)},
        {"nextSequence", Number(h.nextSequence)}, {"droppedCount", Number(h.droppedCount)},
        {"lostBeforeFirst", Number(h.lostBeforeFirst)}, {"categoryRevision", Number(h.categoryRevision)},
        {"captureEpoch", Text(Epoch(h.captureEpoch))}, {"requestedEpoch", Text(Epoch(h.requestedEpoch))}});
}
}

// 展示独立strict通过的原批次和位置，不产生任何目标接续或执行权限。
Evidence::JsonValue KernelObjectObservationDocument(const KernelObjectObservationBatch& batch)
{
    Evidence::JsonArray facts; // 完整本段事实，不截断行。
    for (const auto& fact : batch.facts) facts.push_back(Fact(fact));
    return Object({{"schema", Text("ksword-object-handle-read-v1")}, {"stream", Text("raw-object-handle")},
        {"segmentVerified", V::makeBool(true)}, {"migrationEvidence", V::makeBool(false)},
        {"destinationExecutionQualified", V::makeBool(false)}, {"preExecutionBarrier", V::makeBool(false)},
        {"segmentOrdinal", Number(batch.evidence.segmentOrdinal)}, {"rawSequence", Number(batch.evidence.rawSequence)},
        {"inlineOffset", Number(batch.evidence.inlineOffset)}, {"recordOffset", Number(batch.recordOffset)},
        {"blockOrdinal", Number(batch.blockOrdinal)}, {"endOffset", Number(batch.endOffset)},
        {"sha256", Text(batch.evidence.sha256)}, {"context", batch.context},
        {"header", batch.header ? Header(*batch.header) : V{}}, {"facts", V::makeArray(std::move(facts))}});
}
} // namespace Ksword::BehaviorAnalysis
