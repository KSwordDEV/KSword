#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <variant>
#include <vector>

namespace ks::files::ntfs
{
    enum class RecordFormat
    {
        RawDisk,
        FileSystemControl
    };

    struct ParsedName
    {
        std::uint64_t parentReference = 0;
        std::u16string name;
    };

    // NTFS order: created, written, MFT changed, accessed. Values are UTC
    // FILETIME ticks (100 ns since 1601), not nanosecond storage values.
    struct ParsedFileName
    {
        std::uint64_t recordReference = 0;
        std::uint64_t parentReference = 0;
        std::u16string name;
        std::uint16_t attributeId = 0;
        std::uint8_t nameSpace = 0;
        std::array<std::uint64_t, 4> times{};
        std::uint64_t allocatedSize = 0;
        std::uint64_t logicalSize = 0;
        std::uint32_t attributes = 0;
        std::uint32_t eaOrReparse = 0;
    };

    struct ParsedStandardInformation
    {
        std::uint32_t attributes = 0;
        std::optional<std::uint32_t> maximumVersions;
        std::optional<std::uint32_t> versionNumber;
        std::optional<std::uint32_t> classId;
        std::optional<std::uint32_t> ownerId;
        std::optional<std::uint32_t> securityId;
        std::optional<std::uint64_t> quotaCharged;
        std::optional<std::uint64_t> usn;
    };

    enum class AttributeValueDecodeStatus { NotApplicable, Nonresident, Decoded, Invalid, Limited };

    struct ParsedObjectId
    {
        std::array<std::byte, 16> objectId{};
        // The on-record value can contain only the ID. Preserve optional data
        // as bytes since Windows permits user-defined extended information.
        std::optional<std::array<std::byte, 48>> extendedData;
    };

    struct ParsedEaInformation
    {
        std::uint16_t packedBytes = 0;
        std::uint16_t requiredCount = 0;
        std::uint32_t unpackedBytes = 0;
    };

    struct ParsedEaEntry
    {
        std::string name; // Exact EA name bytes; no locale-dependent conversion.
        std::uint8_t flags = 0;
        std::uint16_t valueBytes = 0;
        std::vector<std::byte> valuePreview;
    };

    struct ParsedEaList
    {
        std::vector<ParsedEaEntry> entries;
        std::size_t totalEntries = 0; // Verified entries, including those beyond preview limit.
    };

    struct ParsedReparsePoint
    {
        std::uint32_t tag = 0;
        std::uint16_t dataBytes = 0;
        std::uint16_t reserved = 0;
        std::optional<std::array<std::byte, 16>> guid;
        std::optional<std::uint32_t> flags; // Present for a Windows symbolic link.
        std::optional<std::u16string> substituteName;
        std::optional<std::u16string> printName;
    };

    struct ParsedVolumeName
    {
        std::u16string name;
    };

    struct ParsedVolumeInformation
    {
        std::uint8_t majorVersion = 0;
        std::uint8_t minorVersion = 0;
        std::uint16_t flags = 0;
    };

    struct DataExtent
    {
        std::uint64_t startVcn = 0;
        std::uint64_t startLcn = 0;
        std::uint64_t clusterCount = 0;
        bool sparse = false;
    };

    struct ParsedMappingPairs
    {
        std::size_t totalExtents = 0;
        std::vector<DataExtent> preview;
    };

    using DecodedAttributeValue = std::variant<std::monostate, ParsedObjectId, ParsedEaInformation,
        ParsedEaList, ParsedReparsePoint, ParsedVolumeName, ParsedVolumeInformation, ParsedMappingPairs>;

    struct ParsedAttribute
    {
        std::uint64_t recordReference = 0;
        std::uint32_t type = 0;
        std::uint16_t id = 0;
        std::uint16_t flags = 0;
        bool nonresident = false;
        std::uint32_t recordOffset = 0;
        std::uint32_t recordLength = 0;
        // Record-relative byte offset, to the resident value or mapping pairs.
        std::uint32_t valueOffset = 0;
        std::uint8_t residentFlags = 0;
        std::uint8_t compressionUnit = 0;
        std::uint64_t lowestVcn = 0;
        std::uint64_t highestVcn = 0;
        bool valueSizeKnown = false;
        std::uint64_t valueBytes = 0;
        std::uint64_t allocatedBytes = 0;
        std::uint64_t initializedBytes = 0;
        std::optional<std::uint64_t> diskAllocatedBytes;
        std::u16string name;
        // First 64 bytes of the value of a resident attribute.
        std::vector<std::byte> residentPreview;
        AttributeValueDecodeStatus valueDecodeStatus = AttributeValueDecodeStatus::NotApplicable;
        DecodedAttributeValue decodedValue;
    };

    struct ParsedAttributeListEntry
    {
        std::uint64_t recordReference = 0;
        std::uint64_t lowestVcn = 0;
        std::uint32_t type = 0;
        std::uint16_t id = 0;
        std::u16string name;
    };

    struct ParsedRecord
    {
        std::uint64_t reference = 0;
        std::uint64_t baseReference = 0;
        std::uint64_t logSequenceNumber = 0;
        std::uint32_t usedBytes = 0;
        std::uint32_t allocatedRecordBytes = 0;
        std::uint16_t sequenceNumber = 0;
        std::uint16_t hardLinkCount = 0;
        std::uint16_t recordFlags = 0;
        std::uint16_t nextAttributeId = 0;
        std::uint16_t firstAttributeOffset = 0;
        std::uint16_t updateSequenceOffset = 0;
        std::uint16_t updateSequenceCount = 0;
        std::vector<ParsedName> names;
        std::vector<ParsedFileName> fileNames;
        std::vector<ParsedAttribute> attributeDirectory;
        std::vector<ParsedAttributeListEntry> attributeListEntries;
        ParsedStandardInformation standardInfo;
        std::array<std::uint64_t, 4> standardTimes{};
        bool standardTimesKnown = false;
        std::vector<std::uint64_t> attributeReferences;
        std::uint32_t attributes = 0;
        std::uint64_t logicalBytes = 0;
        std::uint64_t allocatedBytes = 0;
        bool sizeKnown = false;
        bool directory = false;
        bool inUse = false;
        bool baseRecord = false;
        bool hasAttributeList = false;
        bool attributeListResident = true;
    };

    // Parses one FILE record. RawDisk strictly verifies/restores 512-byte USA
    // strides; bytesPerSector is volume I/O geometry, never the fixup stride.
    // FileSystemControl requires NTFS's already-fixed-up logical API output:
    // preserve its tail bytes, which may have changed since the USA was built.
    // False means malformed/torn data; output is reset on failure. Valid unused
    // and extension records return true with inUse/baseRecord identifying them.
    // Only unnamed $DATA contributes sizes. Resident data occupies no separate
    // clusters; attribute-list files have unknown sizes until extents are resolved.
    bool ParseRecord(const std::byte* bytes, std::size_t length,
        std::uint32_t bytesPerSector, std::uint64_t recordIndex,
        ParsedRecord& output, RecordFormat format = RecordFormat::RawDisk,
        bool includeForensicDetails = false);

    // Requires forensic details on both logical records. The extension's full
    // reference, back-reference and attribute directory must match the base list.
    bool MatchesAttributeListRecord(const ParsedRecord& base, const ParsedRecord& extension);

    struct MftStreamPart
    {
        std::uint64_t lowestVcn = 0;
        std::uint64_t highestVcn = 0;
        std::uint64_t logicalBytes = 0;
        std::vector<DataExtent> extents;
    };

    struct DirectoryIndexNode
    {
        // Each name carries the indexed file's complete FRN in recordReference.
        // parentReference is the FRN stored in the key, not a synthesized value.
        std::vector<ParsedFileName> names;
        std::vector<std::uint64_t> childVcns;
    };

    struct DirectoryIndex
    {
        std::uint32_t blockBytes = 0;
        std::uint8_t vcnsPerBlock = 0;
        DirectoryIndexNode root;
        std::vector<MftStreamPart> allocations;
        std::uint64_t initializedBytes = 0;
        bool hasAttributeList = false;
    };

    // Parse the parent's resident $I30 root and any $I30 allocation mapping
    // in the base FILE record. hasAttributeList flags possible external parts.
    bool ParseDirectoryIndex(const std::byte* bytes, std::size_t length,
        std::uint32_t bytesPerSector, std::uint64_t parentReference, DirectoryIndex& output,
        RecordFormat format = RecordFormat::FileSystemControl);

    // Validate and fix up a raw INDX block before decoding active entries.
    // Do not pass bytes from an already fixed-up logical data source.
    bool ParseDirectoryIndexBlock(const std::byte* bytes, std::size_t length,
        std::uint64_t vcn, std::uint64_t parentReference, DirectoryIndexNode& output);

    // Extracts $MFT's unnamed stream mapping pairs and extension-record refs.
    // Nonresident attribute lists require an external stream reader. When
    // attributeListParts is supplied their mapping is returned separately;
    // otherwise they retain the unsupported/false result. References include
    // sequence numbers and must be revalidated.
    bool ParseMftStreamParts(const std::byte* bytes, std::size_t length,
        std::uint32_t bytesPerSector, std::vector<MftStreamPart>& parts,
        std::vector<std::uint64_t>& extensionReferences,
        RecordFormat format = RecordFormat::RawDisk,
        std::vector<MftStreamPart>* attributeListParts = nullptr);

    // Parses a complete externally read $ATTRIBUTE_LIST value and returns only
    // unnamed $DATA references. Every entry is validated before publication;
    // malformed/truncated input returns false and clears the output.
    bool ParseMftAttributeList(const std::byte* bytes, std::size_t length,
        std::vector<std::uint64_t>& extensionReferences);
}
