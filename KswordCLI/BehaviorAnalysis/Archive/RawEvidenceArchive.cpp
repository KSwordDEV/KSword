#include "RawEvidenceArchive.h"

#include <array>
#include <limits>
#include <Windows.h>
#include <bcrypt.h>
#include <stdexcept>
#include <algorithm>
#pragma comment(lib, "bcrypt.lib")

namespace ks::cli::behavior_analysis::archive {
namespace {

// 分配器在上限前检查可用序号，禁止跨 u64 回绕。
constexpr auto kLastSequence = (std::numeric_limits<std::uint64_t>::max)();
// 只使用 A0 已分配的 RawRecord v1 记录类型。
constexpr std::uint16_t kRawRecordType = 3;

class StreamDigest {
    BCRYPT_ALG_HANDLE algorithm_ = nullptr;
    BCRYPT_HASH_HANDLE state_ = nullptr;
public:
    StreamDigest() {
        if (BCryptOpenAlgorithmProvider(&algorithm_, BCRYPT_SHA256_ALGORITHM, nullptr, 0) < 0) throw std::runtime_error("archive-document-hash-create");
        if (BCryptCreateHash(algorithm_, &state_, nullptr, 0, nullptr, 0, 0) < 0) { BCryptCloseAlgorithmProvider(algorithm_, 0); algorithm_ = nullptr; throw std::runtime_error("archive-document-hash-create"); }
    }
    ~StreamDigest() { if (state_) BCryptDestroyHash(state_); if (algorithm_) BCryptCloseAlgorithmProvider(algorithm_, 0); }
    void Add(std::string_view bytes) {
        while (!bytes.empty()) {
            const auto count = static_cast<ULONG>((std::min)(bytes.size(), static_cast<std::size_t>((std::numeric_limits<ULONG>::max)())));
            if (BCryptHashData(state_, reinterpret_cast<PUCHAR>(const_cast<char*>(bytes.data())), count, 0) < 0) throw std::runtime_error("archive-document-hash-data");
            bytes.remove_prefix(count);
        }
    }
    std::string Finish() {
        unsigned char hash[32]{};
        if (BCryptFinishHash(state_, hash, sizeof(hash), 0) < 0) throw std::runtime_error("archive-document-hash-finish");
        static constexpr char hex[] = "0123456789abcdef"; std::string result; result.reserve(64);
        for (auto byte : hash) { result.push_back(hex[byte >> 4]); result.push_back(hex[byte & 15]); } return result;
    }
};
} // namespace

RawEvidenceArchive::RawEvidenceArchive(const std::filesystem::path& validatedSegmentPath,
    SegmentHeader header, std::optional<std::uint64_t> previousSequence, bool compressBlocks)
    : writer_(validatedSegmentPath, header, previousSequence, compressBlocks),
      validStream_(header.identity.stream == StreamKind::Raw),
      lastSequence_(previousSequence.value_or(0))
{
}

RawEvidenceReceipt RawEvidenceArchive::Snapshot(SegmentWriteResult result) const noexcept
{
    return {failure_.value_or(result), BodyIssue::None, std::nullopt, written_, flushed_};
}

RawEvidenceReceipt RawEvidenceArchive::Append(std::span<const RawEvidenceInput> inputs,
                                             std::optional<QpcRange> receiveQpc)
{
    if (finish_) return Snapshot({SegmentWriteStatus::Closed, {}});
    if (failure_) return Snapshot(*failure_);
    const auto offset = written_ ? written_->byteOffset : kSegmentHeaderBytes;
    if (!validStream_) return Snapshot({SegmentWriteStatus::InvalidInput, {SegmentIssue::Stream, offset}});
    if (inputs.empty()) return Snapshot({SegmentWriteStatus::InvalidInput, {SegmentIssue::RecordCount, offset}});
    if (inputs.size() > kLastSequence - lastSequence_) return Snapshot({SegmentWriteStatus::InvalidInput, {SegmentIssue::Sequence, offset}});
    if (receiveQpc && receiveQpc->minimum > receiveQpc->maximum) return Snapshot({SegmentWriteStatus::InvalidInput, {SegmentIssue::QpcRange, offset}});
    std::vector<StoredRecord> block;
    std::size_t bytes = 0;
    auto sequence = lastSequence_;
    const auto recordResult = [&](SegmentWriteResult result, std::uint64_t last) {
        if (result.status == SegmentWriteStatus::Ok) {
            lastSequence_ = last;
            written_ = RawEvidenceBoundary{writer_.WrittenBytes(), written_ ? written_->blockOrdinal + 1 : 1, lastSequence_};
        } else if (result.status == SegmentWriteStatus::IoError) failure_ = result;
        return result;
    };
    constexpr std::size_t maxBatchRecords = 64;
    static_assert(maxBatchRecords * (detail::kSmallRawPayload + kRecordHeaderBytes) <= kMaxDecodedBlockBytes &&
        maxBatchRecords <= kMaxBlockRecords && SegmentWriter::PreparedRaw::type == kRawRecordType);
    if (detail::SmallRawBatch(inputs.size()) && inputs.size() <= maxBatchRecords &&
        std::all_of(inputs.begin(), inputs.end(), [](const auto& input) {
            constexpr auto limit = detail::kSmallRawPayload - kRawRecordV1PrefixBytes;
            return input.metadataJson.size() <= limit && input.inlineRawData.size() <= limit - input.metadataJson.size();
        })) {
        // One bounded block. Allocate before dispatch and borrow disjoint
        // payload slots only; the writer alone issues headers and file I/O.
        std::array<SegmentWriter::PreparedRaw, maxBatchRecords> prepared{};
        std::size_t total = 0;
        for (const auto& input : inputs)
            total += kRecordHeaderBytes + kRawRecordV1PrefixBytes + input.metadataJson.size() + input.inlineRawData.size();
        auto* next = writer_.BlockBuffer(total);
        for (std::size_t i = 0; i < inputs.size(); ++i) {
            const auto size = kRawRecordV1PrefixBytes + inputs[i].metadataJson.size() + inputs[i].inlineRawData.size();
            prepared[i].sequence = sequence + i + 1;
            prepared[i].payload = std::span(next + kRecordHeaderBytes, size);
            next += kRecordHeaderBytes + size;
        }
        const auto error = detail::CheckRawBatch(inputs.size(), [&](std::size_t i) {
            auto& slot = prepared[i];
            const auto issue = detail::EncodeRawRecordInto(inputs[i].metadataJson, inputs[i].inlineRawData, slot.payload);
            if (issue == BodyIssue::None) slot.payloadCrc = Crc32c(slot.payload.data(), slot.payload.size());
            return issue;
        });
        if (error.issue != BodyIssue::None) {
            auto receipt = Snapshot({SegmentWriteStatus::InvalidInput, {SegmentIssue::RecordSchema, writer_.WrittenBytes()}});
            receipt.inputIssue = error.issue;
            receipt.rejectedInput = error.index;
            return receipt;
        }
        const auto records = std::span(prepared).first(inputs.size());
        return Snapshot(recordResult(writer_.AppendPrepared(records, receiveQpc), records.back().sequence));
    }
    const auto flush = [&]() {
        if (block.empty()) return SegmentWriteResult{};
        const auto result = recordResult(writer_.AppendBlock(block, receiveQpc), block.back().sequence);
        if (result.status == SegmentWriteStatus::Ok) { block.clear(); bytes = 0; }
        return result;
    };
    for (std::size_t index = 0; index < inputs.size(); ++index) {
        const auto& input = inputs[index];
        StoredRecord record; record.type = kRawRecordType; record.sequence = ++sequence;
        const auto issue = EncodeRawRecordV1(input.metadataJson, input.inlineRawData, record.payload);
        if (issue != BodyIssue::None) {
            auto receipt = Snapshot({SegmentWriteStatus::InvalidInput, {SegmentIssue::RecordSchema, writer_.WrittenBytes()}});
            receipt.inputIssue = issue; receipt.rejectedInput = index; return receipt;
        }
        const auto recordBytes = kRecordHeaderBytes + record.payload.size();
        if (!block.empty() && (recordBytes > kMaxDecodedBlockBytes - bytes || block.size() == kMaxBlockRecords)) {
            const auto result = flush(); if (result.status != SegmentWriteStatus::Ok) return Snapshot(result);
        }
        bytes += recordBytes; block.push_back(std::move(record));
    }
    return Snapshot(flush());
}

RawEvidenceReceipt RawEvidenceArchive::Flush() noexcept
{
    if (finish_) {
        return Snapshot({SegmentWriteStatus::Closed, {}});
    }
    // 刷盘失败保留先前的完整端点和首个故障，方便调用者停采并重开检查。
    const auto result = writer_.Flush();
    if (result.status == SegmentWriteStatus::Ok) {
        flushed_ = written_;
    } else if (result.status == SegmentWriteStatus::IoError) {
        failure_ = result;
    }
    return Snapshot(result);
}

RawEvidenceReceipt RawEvidenceArchive::Finish() noexcept
{
    if (!finish_) {
        const auto flush = Flush().result;
        const auto close = writer_.Close();
        finish_ = flush.status == SegmentWriteStatus::Ok ? close : flush;
    }
    return Snapshot(*finish_);
}

namespace {
RawEvidenceReceipt InvalidDocument(BodyIssue issue = BodyIssue::Json) {
    RawEvidenceReceipt result; result.result.status = SegmentWriteStatus::InvalidInput;
    result.result.error.issue = SegmentIssue::RecordSchema; result.inputIssue = issue; return result;
}
bool DocumentKind(const Ksword::Evidence::JsonValue& value, std::string& kind) {
    const auto* field = value.find("kind"); return value.asObject() && field && field->tryGetString(kind) && !kind.empty();
}
template<class Producer> RawEvidenceReceipt AppendDocument(RawEvidenceArchive& writer, const std::string& kind, Producer&& produce) {
    std::string pending; std::uint64_t offset = 0; RawEvidenceReceipt last;
    const auto part = [&](bool final) {
        if (pending.empty()) { last = InvalidDocument(); return false; }
        if (pending.size() > UINT64_MAX - offset) { last = InvalidDocument(BodyIssue::Length); return false; }
        using V = Ksword::Evidence::JsonValue;
        const auto metadata = Ksword::Evidence::WriteJson(V::makeObject({{"kind", V::makeString(kRawJsonDocumentPartKind)},
            {"documentKind", V::makeString(kind)}, {"byteOffset", V::makeString(std::to_string(offset))}, {"finalPart", V::makeBool(final)}}));
        const RawEvidenceInput input{metadata, pending}; last = writer.Append(std::span(&input, 1));
        if (last.result.status != SegmentWriteStatus::Ok) return false;
        offset += pending.size(); pending.clear(); return true;
    };
    const auto consume = [&](std::string_view bytes) {
        if (!pending.empty() && !part(false)) return false;
        pending.assign(bytes); return true;
    };
    if (!produce(consume)) return last.result.status == SegmentWriteStatus::Ok ? InvalidDocument() : last;
    if (!part(true)) return last;
    return last;
}
}
RawEvidenceReceipt AppendRawJsonDocument(RawEvidenceArchive& writer, const Ksword::Evidence::JsonValue& document) {
    std::string kind; if (!DocumentKind(document, kind)) return InvalidDocument();
    return AppendDocument(writer, kind, [&](const auto& consume) { return Ksword::Evidence::WriteJsonToSink(document, consume); });
}
RawEvidenceReceipt AppendRawJsonDocumentBytes(RawEvidenceArchive& writer, std::string_view originalJson) {
    const auto parsed = Ksword::Evidence::ParseJson(originalJson); std::string kind;
    if (!parsed.ok() || !DocumentKind(parsed.value, kind)) return InvalidDocument();
    return AppendDocument(writer, kind, [&](const auto& consume) {
        while (!originalJson.empty()) { const auto count = (std::min)(originalJson.size(), std::size_t{65536}); if (!consume(originalJson.substr(0, count))) return false; originalJson.remove_prefix(count); } return true;
    });
}
std::uint64_t MeasureRawJsonDocumentRecords(const Ksword::Evidence::JsonValue& document) {
    std::uint64_t count = 0;
    Ksword::Evidence::WriteJsonToSink(document, [&](auto) { if (count == UINT64_MAX) throw std::overflow_error("raw-document-record-overflow"); ++count; return true; });
    return count;
}
std::string RawJsonDocumentSha256(const Ksword::Evidence::JsonValue& document) {
    StreamDigest hash; Ksword::Evidence::WriteJsonToSink(document, [&](auto bytes) { hash.Add(bytes); return true; }); return hash.Finish();
}
std::string RawJsonBytesSha256(std::string_view bytes) { StreamDigest hash; hash.Add(bytes); return hash.Finish(); }
bool DecodeRawJsonDocumentPart(const RawRecordV1& raw, RawJsonDocumentPart& part) {
    const auto parsed = Ksword::Evidence::ParseJson(raw.metadataJson);
    if (!parsed.ok() || !parsed.value.asObject() || parsed.value.asObject()->size() != 4) return false;
    const auto* kind = parsed.value.find("kind"); const auto* role = parsed.value.find("documentKind");
    const auto* offset = parsed.value.find("byteOffset"); const auto* final = parsed.value.find("finalPart");
    std::string tag, text; RawJsonDocumentPart draft;
    if (!kind || !kind->tryGetString(tag) || tag != kRawJsonDocumentPartKind || !role || !role->tryGetString(draft.documentKind) || draft.documentKind.empty() ||
        !offset || !offset->tryGetString(text) || !offset->tryGetU64(draft.byteOffset) || text != std::to_string(draft.byteOffset) || !final || !final->tryGetBool(draft.finalPart)) return false;
    part = std::move(draft); return true;
}
struct RawJsonDocumentReader::State {
    std::unique_ptr<Ksword::Evidence::JsonStreamParser> parser;
    std::unique_ptr<StreamDigest> hash;
    RawJsonDocument document;
    bool failed = false;
};
RawJsonDocumentReader::RawJsonDocumentReader() : state_(std::make_unique<State>()) {}
RawJsonDocumentReader::~RawJsonDocumentReader() = default;
RawJsonDocumentReader::RawJsonDocumentReader(RawJsonDocumentReader&&) noexcept = default;
RawJsonDocumentReader& RawJsonDocumentReader::operator=(RawJsonDocumentReader&&) noexcept = default;
bool RawJsonDocumentReader::Active() const noexcept { return state_->failed || static_cast<bool>(state_->parser); }
bool RawJsonDocumentReader::Accept(const RawRecordV1& raw, std::uint64_t segment, std::uint64_t sequence,
    std::uint64_t recordOffset, std::optional<RawJsonDocument>& completed) {
    completed.reset(); auto& state = *state_; RawJsonDocumentPart part;
    const auto fail = [&] { state.failed = true; return false; };
    if (state.failed || !DecodeRawJsonDocumentPart(raw, part) || !segment || !sequence ||
        recordOffset < kSegmentHeaderBytes + kBlockHeaderBytes || raw.inlineRawData.empty() || raw.inlineRawData.size() != raw.inlineRawBytes) return fail();
    if (!state.parser) {
        if (part.byteOffset) return fail();
        state.document = {}; state.document.kind = part.documentKind;
        state.document.first = {segment, sequence, recordOffset};
        state.parser = std::make_unique<Ksword::Evidence::JsonStreamParser>(); state.hash = std::make_unique<StreamDigest>();
    } else if (state.document.last.recordSequence == UINT64_MAX || sequence != state.document.last.recordSequence + 1 ||
        segment < state.document.last.segmentOrdinal ||
        (segment != state.document.last.segmentOrdinal && (state.document.last.segmentOrdinal == UINT64_MAX || segment != state.document.last.segmentOrdinal + 1)) ||
        (segment == state.document.last.segmentOrdinal && recordOffset <= state.document.last.recordOffset)) return fail();
    if (part.documentKind != state.document.kind || part.byteOffset != state.document.byteCount || raw.inlineRawData.size() > UINT64_MAX - state.document.byteCount || !state.parser->Feed(raw.inlineRawData)) return fail();
    state.hash->Add(raw.inlineRawData); state.document.byteCount += raw.inlineRawData.size(); state.document.last = {segment, sequence, recordOffset};
    if (part.finalPart) {
        auto parsed = state.parser->Finish(); std::string kind;
        if (!parsed.ok() || !DocumentKind(parsed.value, kind) || kind != state.document.kind) return fail();
        state.document.value = std::move(parsed.value); state.document.sha256 = state.hash->Finish();
        completed = std::move(state.document); state.parser.reset(); state.hash.reset();
    }
    return true;
}

bool RawEvidenceScanResult::VerifiedBoundary(const RawEvidenceBoundary& expected) const noexcept
{
    return checked && segment.framing.status == SegmentScanStatus::FramingComplete &&
        segment.bodyFailure.issue == BodyIssue::None && issue == RawEvidenceScanIssue::None &&
        checked->byteOffset == expected.byteOffset && checked->blockOrdinal == expected.blockOrdinal &&
        checked->lastSequence == expected.lastSequence;
}

RawEvidenceScanResult ScanOpenRawEvidence(void* fileHandle, const SegmentIdentity& expectedIdentity,
    std::optional<std::uint64_t> endOffset, std::optional<std::uint64_t> previousSequence,
    const SegmentBodyVisitor& visitor, bool retainRawMetadata, const SegmentSnapshotVisitor* snapshot)
{
    RawEvidenceScanResult result;
    if (expectedIdentity.stream != StreamKind::Raw) {
        result.issue = RawEvidenceScanIssue::WrongStream;
        return result;
    }

    // 仅在完整块通过正文和顺序核对后推进本适配层端点。底层封装回执仍保留。
    auto sequence = previousSequence;
    result.segment = ScanOpenSegmentBodies(fileHandle, expectedIdentity, endOffset,
        [&](const SegmentIdentity& identity, const BlockInfo& block, const std::vector<DecodedRecord>& records) {
            for (const auto& record : records) {
                if (!std::holds_alternative<RawRecordV1>(record.body)) {
                    result.issue = RawEvidenceScanIssue::UnsupportedRecord;
                } else if (sequence && (*sequence == kLastSequence || record.recordSequence != *sequence + 1)) {
                    result.issue = RawEvidenceScanIssue::UnexpectedSequence;
                }
                if (result.issue != RawEvidenceScanIssue::None) {
                    result.invalidRecordOffset = record.recordOffset;
                    return false;
                }
                sequence = record.recordSequence;
            }
            result.checked = RawEvidenceBoundary{block.endOffset, block.ordinal, block.lastSequence};
            return !visitor || visitor(identity, block, records);
        }, retainRawMetadata, snapshot);
    return result;
}

} // namespace ks::cli::behavior_analysis::archive
