#include "ProcessCreateFactV2Tests.h"
#include "../../Project/ProjectProcessCreateEvidence.h"
#include "../../../../shared/driver/KswordArkProcessCreateFactValidation.h"

#include <array>
#include <cstring>
#include <fstream>
#include <iterator>
#include <string>
#include <vector>

namespace {

using namespace Ksword::BehaviorAnalysis;
namespace Archive = ks::cli::behavior_analysis::archive;
using Fact = KSWORD_ARK_PROCESS_CREATE_FACT_HEADER;
constexpr auto kLane = ProjectEvidenceLane::CallbackProcessCreate;

// 所有身份和时钟均为固定合成值；不读取当前进程、当前PID或系统时间。
Fact CompleteFact(std::uint64_t sequence, std::size_t bytes)
{
    Fact fact{};
    fact.version = KSWORD_ARK_PROCESS_CREATE_FACT_VERSION;
    fact.size = static_cast<unsigned long>(sizeof(fact) + bytes);
    fact.availability = KSWORD_ARK_PROCESS_CREATE_FOUND;
    fact.flags = KSWORD_ARK_PROCESS_CREATE_IDENTITY_PRESENT;
    fact.captureEpoch[0] = 0x51;
    fact.captureEpoch[15] = 0x92;
    std::memcpy(fact.requestedEpoch, fact.captureEpoch, sizeof(fact.captureEpoch));
    fact.sequence = sequence;
    fact.latestSequence = 43;
    fact.droppedCount = 7; // 非零原生诊断须原样往返，不能默认为无丢失。
    fact.timeUtc100ns = 134408160000020000LL;
    fact.receiveQpc = 123456789;
    fact.qpcFrequency = 10000000;
    fact.processCreationTime = 134408160000000000ULL;
    fact.targetProcessId = 4040;
    fact.parentProcessId = 3030;
    fact.originatingProcessId = 2020;
    fact.originatingThreadId = 2021;
    fact.commandLineState = KSWORD_ARK_PROCESS_COMMAND_COMPLETE;
    fact.creationStatusAtNotify = -1073741790L; // 合成STATUS_ACCESS_DENIED；回调所见状态不能被改写为最终成功。
    fact.copyStatus = 0;
    fact.originalBytes = static_cast<unsigned long>(bytes);
    fact.capturedBytes = static_cast<unsigned long>(bytes);
    return fact;
}

// 直接按回执偏移核对实际文件中的原头和字节，不借用产品的反序列化器自证坐标。
bool InlineBytesMatch(const std::filesystem::path& path, const ProjectProcessCreateEvidenceReceipt& receipt,
    const Fact& expected, std::span<const std::uint8_t> payload)
{
    std::ifstream stream(path, std::ios::binary);
    if (!stream.is_open()) return false;
    const std::vector<std::uint8_t> bytes{std::istreambuf_iterator<char>(stream), std::istreambuf_iterator<char>()};
    if (stream.bad() || receipt.inlineOffset > bytes.size()) return false;
    const auto offset = static_cast<std::size_t>(receipt.inlineOffset);
    if (bytes.size() - offset < sizeof(expected) + payload.size()) return false;
    return std::memcmp(bytes.data() + offset, &expected, sizeof(expected)) == 0 &&
        (payload.empty() || std::memcmp(bytes.data() + offset + sizeof(expected), payload.data(), payload.size()) == 0);
}

} // namespace

void TestProcessCreateFactV2(const std::filesystem::path& root, void (*check)(bool, const char*))
{
    // 人工写出LE字节以独立检查保真：A、嵌入NUL、中、有效代理对、空格与引号。
    const std::vector<std::uint8_t> utf16{0x41, 0x00, 0x00, 0x00, 0x2d, 0x4e, 0x3d, 0xd8,
        0x00, 0xde, 0x20, 0x00, 0x22, 0x00};
    const auto empty = CompleteFact(41, 0);
    auto missing = CompleteFact(42, 0);
    missing.commandLineState = KSWORD_ARK_PROCESS_COMMAND_MISSING;
    missing.copyStatus = -1073741275L; // 合成STATUS_NOT_FOUND，与完整零长度正文区分。
    const auto text = CompleteFact(43, utf16.size());
    check(ksword::ark::process_create_fact::Valid(empty, 0) &&
        empty.commandLineState == KSWORD_ARK_PROCESS_COMMAND_COMPLETE, "v2-complete-empty-is-known-empty");
    check(ksword::ark::process_create_fact::Valid(missing, 0) &&
        missing.commandLineState != empty.commandLineState && missing.copyStatus < 0, "v2-missing-is-not-complete-empty");

    ProjectDocument writer;
    const auto created = writer.Create(root.wstring(), {"Process create v2 fixture", "Synthetic raw files only; no live collection"});
    check(static_cast<bool>(created), "v2-project-create-new-only");
    if (!created) return;
    SampleInfo sample;
    const auto registered = writer.CreateSample("Synthetic process-create facts", sample);
    check(static_cast<bool>(registered), "v2-sample-create");
    if (!registered) return;
    SampleInfo otherSample;
    const auto otherRegistered = writer.CreateSample("No process-create facts", otherSample);
    check(static_cast<bool>(otherRegistered), "v2-other-sample-create");
    if (!otherRegistered) return;
    const auto projectId = writer.Info()->projectId;

    // 只测下半链结构矛盾，不把合法但不同的PID/创建时间冒作上层scope准入测试。
    auto badLength = text;
    ++badLength.originalBytes;
    auto badIdentity = text;
    badIdentity.processCreationTime = 0; // 与仍置位的IDENTITY_PRESENT矛盾。
    const auto rejectWrite = [&](const Fact& fact, const char* label) {
        ProjectProcessCreateEvidenceReceipt rejected;
        rejected.segmentOrdinal = 99;
        const auto status = WriteProcessCreateEvidence(writer, sample.sampleId, 1, fact, utf16, rejected);
        check(!status && status.error == ProjectError::InvalidArgument && rejected.segmentOrdinal == 0 &&
            rejected.header.version == 0 && rejected.commandLineUtf16.empty(), label);
    };
    rejectWrite(badLength, "v2-inconsistent-length-write-rejected");
    rejectWrite(badIdentity, "v2-strong-identity-flag-without-filetime-write-rejected");

    // 三条新事实各自落独立lane；同一次写入同步回执之外，再核关闭项目后的正式读入口。
    const std::array facts{empty, missing, text};
    std::array<ProjectProcessCreateEvidenceReceipt, 3> written;
    for (std::size_t index = 0; index < facts.size(); ++index) {
        const auto payload = index == 2 ? std::span<const std::uint8_t>(utf16) : std::span<const std::uint8_t>{};
        const auto status = WriteProcessCreateEvidence(writer, sample.sampleId, index + 1, facts[index], payload, written[index]);
        check(static_cast<bool>(status), "v2-independent-lane-write");
        if (!status) return;
    }

    // 原生跨代FOUND必须拒绝。用公共raw写者落合法CRC封装，确保随后测的是事实严格读侧，而不是坏CRC。
    auto crossedEpoch = text;
    crossedEpoch.requestedEpoch[0] ^= 1;
    check(!ksword::ark::process_create_fact::Valid(crossedEpoch, utf16.size()), "v2-found-cross-epoch-structure-rejected");
    std::string metadata;
    const ProjectRawEvidenceRead source{projectId, sample.sampleId, 3, std::nullopt, 2,
        [&](const Archive::SegmentIdentity&, const Archive::BlockInfo&, const std::vector<Archive::DecodedRecord>& rows) {
            if (rows.size() != 1) return false;
            metadata = std::get<Archive::RawRecordV1>(rows.front().body).metadataJson;
            return true;
        }, std::nullopt, kLane};
    Archive::RawEvidenceScanResult sourceScan;
    const auto sourceStatus = writer.ReadRawEvidenceSegment(source, sourceScan);
    check(sourceStatus && !metadata.empty(), "v2-use-actual-raw-metadata-for-negative-file");
    if (!sourceStatus || metadata.empty()) return;
    std::string badPacket(sizeof(crossedEpoch) + utf16.size(), '\0');
    std::memcpy(badPacket.data(), &crossedEpoch, sizeof(crossedEpoch));
    std::memcpy(badPacket.data() + sizeof(crossedEpoch), utf16.data(), utf16.size());
    const Archive::RawEvidenceInput badInput{metadata, badPacket};
    const ProjectRawEvidenceWrite malformed{projectId, sample.sampleId, 4, 3,
        [&](Archive::RawEvidenceArchive& archive) {
            const auto appended = archive.Append(std::span<const Archive::RawEvidenceInput>(&badInput, 1));
            return appended.result.status == Archive::SegmentWriteStatus::Ok ? ProjectResult{} :
                ProjectResult{ProjectError::IoError, appended.result.error.win32Error, "v2FixtureRawAppend"};
        }, kLane};
    Archive::RawEvidenceReceipt rawWritten;
    const auto rawStatus = writer.WriteRawEvidenceSegment(malformed, rawWritten);
    check(rawStatus && rawWritten.flushed.has_value(), "v2-negative-file-has-valid-raw-framing");
    if (!rawStatus || !rawWritten.flushed) return;
    writer.Close();

    ProjectDocument reader;
    const auto opened = reader.Open(root.wstring());
    check(static_cast<bool>(opened), "v2-reopen-read-only");
    if (!opened) return;
    for (std::size_t index = 0; index < facts.size(); ++index) {
        ProjectProcessCreateEvidenceReceipt read;
        const auto status = ReadProcessCreateEvidence(reader, sample.sampleId, index + 1, read);
        check(static_cast<bool>(status), "v2-independent-lane-read");
        if (!status) return;
        check(read.projectId == projectId && read.sampleId == sample.sampleId && read.descriptionHash == sample.descriptionHash &&
            read.lane == kLane && read.segmentOrdinal == index + 1 && read.rawSequence == index + 1 &&
            read.header.sequence == 41 + index && read.prefixSha256.size() == 64 &&
            read.prefixSha256 == written[index].prefixSha256 && read.rawOffset == written[index].rawOffset &&
            read.inlineOffset == written[index].inlineOffset && read.inlineOffset > read.rawOffset &&
            read.boundary.byteOffset == written[index].boundary.byteOffset &&
            read.boundary.blockOrdinal == 1 && read.boundary.lastSequence == read.rawSequence &&
            std::memcmp(&read.header, &facts[index], sizeof(Fact)) == 0, "v2-scope-source-and-formal-coordinates-preserved");
        check(index == 2 ? read.commandLineUtf16 == utf16 : read.commandLineUtf16.empty(), "v2-raw-utf16-and-zero-byte-states-preserved");
    }
    const auto laneRoot = root / "samples" / sample.sampleId / "raw-process-create";
    check(InlineBytesMatch(laneRoot / "00000000000000000003.ksaseg", written[2], text, utf16),
        "v2-inline-offset-points-to-exact-header-and-utf16-file-bytes");
    check(!std::filesystem::exists(root / "samples" / sample.sampleId / "raw" / "00000000000000000001.ksaseg"),
        "v2-independent-lane-does-not-write-primary-raw");

    ProjectProcessCreateEvidenceReceipt rejected = written[2]; // 失败读侧不得留下先前成功事实的坐标或正文。
    const auto crossed = ReadProcessCreateEvidence(reader, sample.sampleId, 4, rejected);
    check(!crossed && rejected.segmentOrdinal == 0 && rejected.header.version == 0 &&
        rejected.prefixSha256.empty() && rejected.commandLineUtf16.empty(), "v2-framed-cross-epoch-file-rejected-without-fact");
    rejected = written[2];
    const auto absent = ReadProcessCreateEvidence(reader, otherSample.sampleId, 1, rejected);
    check(!absent && rejected.segmentOrdinal == 0 && rejected.header.version == 0 &&
        rejected.prefixSha256.empty() && rejected.commandLineUtf16.empty(), "v2-sample-without-facts-stays-missing");
}
