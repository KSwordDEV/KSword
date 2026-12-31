#include "NtfsIndexRecord.h"

#include <algorithm>
#include <limits>
#include <utility>
#include <unordered_set>

namespace ks::files::ntfs
{
    namespace
    {
        // NTFS multi-sector protection uses 512-byte strides, independently of
        // the volume's logical/physical sector size used for raw device I/O.
        constexpr std::size_t kUsaStride = 512;

        // Byte-wise loads also work on unaligned fields and non-little-endian hosts.
        std::uint64_t Load(const std::vector<std::byte>& bytes,
            const std::size_t offset, const std::size_t width)
        {
            std::uint64_t value = 0;
            for (std::size_t i = 0; i < width; ++i)
                value |= static_cast<std::uint64_t>(bytes[offset + i]) << (i * 8);
            return value;
        }

        bool Within(const std::size_t offset, const std::size_t size,
            const std::size_t limit)
        {
            return offset <= limit && size <= limit - offset;
        }

        bool HasValueDecoder(const std::uint32_t type)
        {
            return type == 0x40U || type == 0x60U || type == 0x70U
                || type == 0xC0U || type == 0xD0U || type == 0xE0U;
        }

        std::u16string ReadUtf16(const std::vector<std::byte>& bytes,
            const std::size_t offset, const std::size_t length)
        {
            std::u16string text;
            text.reserve(length / 2);
            for (std::size_t i = 0; i < length; i += 2)
                text.push_back(static_cast<char16_t>(Load(bytes, offset + i, 2)));
            return text;
        }

        AttributeValueDecodeStatus DecodeEaList(const std::vector<std::byte>& bytes,
            const std::size_t offset, const std::size_t length, ParsedEaList& output)
        {
            using Status = AttributeValueDecodeStatus;
            constexpr std::size_t entryLimit = 128;
            constexpr std::size_t valuePreviewLimit = 128;
            const auto end = offset + length;
            for (auto position = offset; position < end;)
            {
                constexpr std::size_t header = 8;
                if (!Within(position, header, end)) return Status::Invalid;
                const auto stored = static_cast<std::size_t>(Load(bytes, position, 4));
                const auto nameBytes = static_cast<std::size_t>(Load(bytes, position + 5, 1));
                const auto valueBytes = static_cast<std::size_t>(Load(bytes, position + 6, 2));
                const auto minimum = header + nameBytes + 1 + valueBytes;
                const auto aligned = (minimum + 3U) & ~std::size_t{3};
                // On disk the first word is the unpacked span. A missing span
                // can be derived from the bounded entry data and its padding.
                const auto span = stored != 0 ? stored
                    : end - position == minimum ? minimum : aligned;
                if (nameBytes == 0 || span < minimum || (stored != 0 && (span & 3U) != 0)
                    || !Within(position, span, end))
                    return Status::Invalid;
                const auto name = position + header;
                if (Load(bytes, name + nameBytes, 1) != 0
                    || std::find(bytes.begin() + name, bytes.begin() + name + nameBytes, std::byte{})
                        != bytes.begin() + name + nameBytes)
                    return Status::Invalid;
                ++output.totalEntries;
                if (output.entries.size() < entryLimit)
                {
                    ParsedEaEntry entry;
                    entry.name.assign(reinterpret_cast<const char*>(bytes.data() + name), nameBytes);
                    entry.flags = static_cast<std::uint8_t>(Load(bytes, position + 4, 1));
                    entry.valueBytes = static_cast<std::uint16_t>(valueBytes);
                    const auto value = bytes.begin() + name + nameBytes + 1;
                    entry.valuePreview.assign(value, value + std::min(valueBytes, valuePreviewLimit));
                    output.entries.push_back(std::move(entry));
                }
                position += span;
            }
            return output.totalEntries > entryLimit ? Status::Limited : Status::Decoded;
        }

        AttributeValueDecodeStatus DecodeReparsePoint(const std::vector<std::byte>& bytes,
            const std::size_t offset, const std::size_t length, ParsedReparsePoint& output)
        {
            using Status = AttributeValueDecodeStatus;
            constexpr std::uint32_t mountPoint = 0xA0000003U;
            constexpr std::uint32_t symlink = 0xA000000CU;
            constexpr std::size_t commonHeader = 8;
            if (length < commonHeader) return Status::Invalid;
            output.tag = static_cast<std::uint32_t>(Load(bytes, offset, 4));
            output.dataBytes = static_cast<std::uint16_t>(Load(bytes, offset + 4, 2));
            output.reserved = static_cast<std::uint16_t>(Load(bytes, offset + 6, 2));
            const bool microsoft = (output.tag & 0x80000000U) != 0;
            const std::size_t payloadOffset = microsoft ? commonHeader : commonHeader + 16;
            if (!Within(payloadOffset, output.dataBytes, length)
                || payloadOffset + output.dataBytes != length)
                return Status::Invalid;
            if (!microsoft)
            {
                auto& guid = output.guid.emplace();
                std::copy_n(bytes.begin() + offset + commonHeader, guid.size(), guid.begin());
            }
            if (output.tag != mountPoint && output.tag != symlink) return Status::Decoded;
            const std::size_t fields = output.tag == symlink ? 12 : 8;
            if (output.dataBytes < fields) return Status::Invalid;
            const auto paths = offset + payloadOffset + fields;
            const auto pathBytes = static_cast<std::size_t>(output.dataBytes) - fields;
            const auto substituteOffset = static_cast<std::size_t>(Load(bytes, offset + payloadOffset, 2));
            const auto substituteBytes = static_cast<std::size_t>(Load(bytes, offset + payloadOffset + 2, 2));
            const auto printOffset = static_cast<std::size_t>(Load(bytes, offset + payloadOffset + 4, 2));
            const auto printBytes = static_cast<std::size_t>(Load(bytes, offset + payloadOffset + 6, 2));
            if (((substituteOffset | substituteBytes | printOffset | printBytes) & 1U)
                || !Within(substituteOffset, substituteBytes, pathBytes)
                || !Within(printOffset, printBytes, pathBytes))
                return Status::Invalid;
            if (output.tag == symlink)
                output.flags = static_cast<std::uint32_t>(Load(bytes, offset + payloadOffset + 8, 4));
            output.substituteName = ReadUtf16(bytes, paths + substituteOffset, substituteBytes);
            output.printName = ReadUtf16(bytes, paths + printOffset, printBytes);
            return Status::Decoded;
        }

        void DecodeAttributeValue(const std::vector<std::byte>& bytes,
            const std::size_t offset, const std::size_t length, ParsedAttribute& output)
        {
            using Status = AttributeValueDecodeStatus;
            if (!HasValueDecoder(output.type)) return;
            if (output.nonresident)
            {
                output.valueDecodeStatus = Status::Nonresident;
                return;
            }
            constexpr std::size_t maximumValue = 65536;
            if (length > maximumValue)
            {
                output.valueDecodeStatus = Status::Limited;
                return;
            }

            output.valueDecodeStatus = Status::Invalid;
            switch (output.type)
            {
            case 0x40U: // $OBJECT_ID
                if (length == 16 || length == 64)
                {
                    auto& value = output.decodedValue.emplace<ParsedObjectId>();
                    std::copy_n(bytes.begin() + offset, value.objectId.size(), value.objectId.begin());
                    if (length == 64)
                    {
                        auto& extended = value.extendedData.emplace();
                        std::copy_n(bytes.begin() + offset + 16, extended.size(), extended.begin());
                    }
                    output.valueDecodeStatus = Status::Decoded;
                }
                break;
            case 0x60U: // $VOLUME_NAME
                if ((length & 1U) == 0)
                {
                    output.decodedValue = ParsedVolumeName{ ReadUtf16(bytes, offset, length) };
                    output.valueDecodeStatus = Status::Decoded;
                }
                break;
            case 0x70U: // $VOLUME_INFORMATION
                if (length == 12)
                {
                    output.decodedValue = ParsedVolumeInformation{
                        static_cast<std::uint8_t>(Load(bytes, offset + 8, 1)),
                        static_cast<std::uint8_t>(Load(bytes, offset + 9, 1)),
                        static_cast<std::uint16_t>(Load(bytes, offset + 10, 2)) };
                    output.valueDecodeStatus = Status::Decoded;
                }
                break;
            case 0xC0U: // $REPARSE_POINT
                output.valueDecodeStatus = DecodeReparsePoint(bytes, offset, length,
                    output.decodedValue.emplace<ParsedReparsePoint>());
                break;
            case 0xD0U: // $EA_INFORMATION
                if (length == 8)
                {
                    output.decodedValue = ParsedEaInformation{
                        static_cast<std::uint16_t>(Load(bytes, offset, 2)),
                        static_cast<std::uint16_t>(Load(bytes, offset + 2, 2)),
                        static_cast<std::uint32_t>(Load(bytes, offset + 4, 4)) };
                    output.valueDecodeStatus = Status::Decoded;
                }
                break;
            case 0xE0U: // $EA
                output.valueDecodeStatus = DecodeEaList(bytes, offset, length,
                    output.decodedValue.emplace<ParsedEaList>());
                break;
            }
        }

        bool ValidSize(const std::uint64_t value)
        {
            // NTFS size fields are signed LARGE_INTEGER values.
            return value <= static_cast<std::uint64_t>(
                std::numeric_limits<std::int64_t>::max());
        }

        bool ParseAttributeList(const std::vector<std::byte>& bytes,
            const std::size_t start, const std::size_t end,
            const bool unnamedDataOnly, std::vector<std::uint64_t>& references,
            std::vector<ParsedAttributeListEntry>* const forensicEntries = nullptr)
        {
            std::unordered_set<std::uint64_t> seen(references.begin(), references.end());
            auto entry = start;
            while (entry < end)
            {
                if (!Within(entry, 26, end))
                    return false;
                const auto entryLength = static_cast<std::size_t>(Load(bytes, entry + 4, 2));
                const auto entryNameLength = static_cast<std::size_t>(Load(bytes, entry + 6, 1));
                const auto entryNameOffset = static_cast<std::size_t>(Load(bytes, entry + 7, 1));
                if (entryLength < 26 || !Within(entry, entryLength, end)
                    || (entryNameLength && (entryNameOffset < 26
                        || !Within(entryNameOffset, entryNameLength * 2, entryLength))))
                    return false;
                const auto type = static_cast<std::uint32_t>(Load(bytes, entry, 4));
                const auto reference = Load(bytes, entry + 16, 8);
                if (!unnamedDataOnly || (type == 0x80U && entryNameLength == 0))
                {
                    if (seen.insert(reference).second)
                        references.push_back(reference);
                }
                if (forensicEntries)
                {
                    ParsedAttributeListEntry row;
                    row.type = type;
                    row.recordReference = reference;
                    row.lowestVcn = Load(bytes, entry + 8, 8);
                    row.id = static_cast<std::uint16_t>(Load(bytes, entry + 24, 2));
                    for (std::size_t i = 0; i < entryNameLength; ++i)
                        row.name.push_back(static_cast<char16_t>(Load(bytes, entry + entryNameOffset + i * 2, 2)));
                    forensicEntries->push_back(std::move(row));
                }
                entry += entryLength;
            }
            return true;
        }

        bool ParseMappingPairs(const std::vector<std::byte>& bytes,
            std::size_t position, const std::size_t end, MftStreamPart& part)
        {
            std::uint64_t currentVcn = part.lowestVcn;
            std::uint64_t currentLcn = 0;
            while (position < end)
            {
                const auto header = Load(bytes, position++, 1);
                if (header == 0)
                    return !part.extents.empty() && currentVcn == part.highestVcn + 1;
                const auto lengthWidth = static_cast<std::size_t>(header & 15U);
                const auto offsetWidth = static_cast<std::size_t>(header >> 4);
                if (lengthWidth == 0 || lengthWidth > 8 || offsetWidth > 8
                    || !Within(position, lengthWidth + offsetWidth, end))
                    return false;
                const auto clusters = Load(bytes, position, lengthWidth);
                position += lengthWidth;
                if (clusters == 0 || clusters > part.highestVcn + 1 - currentVcn)
                    return false;
                DataExtent extent;
                extent.startVcn = currentVcn;
                extent.clusterCount = clusters;
                extent.sparse = offsetWidth == 0;
                if (offsetWidth)
                {
                    auto delta = Load(bytes, position, offsetWidth);
                    const bool negative = (delta & (std::uint64_t{1} << (offsetWidth * 8 - 1))) != 0;
                    if (negative)
                    {
                        if (offsetWidth < 8)
                            delta |= std::numeric_limits<std::uint64_t>::max() << (offsetWidth * 8);
                        const auto magnitude = ~delta + 1;
                        if (magnitude > currentLcn)
                            return false;
                        currentLcn -= magnitude;
                    }
                    else
                    {
                        if (delta > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - currentLcn)
                            return false;
                        currentLcn += delta;
                    }
                    if (clusters - 1 > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()) - currentLcn)
                        return false;
                    extent.startLcn = currentLcn;
                }
                position += offsetWidth;
                currentVcn += clusters;
                part.extents.push_back(extent);
            }
            return false; // A terminator is mandatory, even at exact attribute end.
        }

        void DecodeStreamMapping(const std::vector<std::byte>& bytes, ParsedAttribute& output)
        {
            if (!output.nonresident || (output.type != 0x80U && output.type != 0xA0U)) return;
            using Status = AttributeValueDecodeStatus;
            const auto end = static_cast<std::size_t>(output.recordOffset) + output.recordLength;
            constexpr std::size_t mappingLimit = 65536;
            constexpr std::size_t extentPreviewLimit = 16;
            if (end - output.valueOffset > mappingLimit)
            {
                output.valueDecodeStatus = Status::Limited;
                return;
            }
            output.valueDecodeStatus = Status::Invalid;
            if (output.lowestVcn == 0 && output.highestVcn == std::numeric_limits<std::uint64_t>::max()
                && output.valueBytes == 0 && output.allocatedBytes == 0 && output.initializedBytes == 0)
            {
                if (Load(bytes, output.valueOffset, 1) != 0 || output.diskAllocatedBytes.value_or(0) != 0) return;
                output.decodedValue.emplace<ParsedMappingPairs>();
                output.valueDecodeStatus = Status::Decoded;
                return;
            }
            if (!ValidSize(output.lowestVcn) || !ValidSize(output.highestVcn)
                || output.highestVcn < output.lowestVcn)
                return;
            MftStreamPart part{output.lowestVcn, output.highestVcn, output.valueBytes, {}};
            if (!ParseMappingPairs(bytes, output.valueOffset, end, part)) return;
            auto& mapping = output.decodedValue.emplace<ParsedMappingPairs>();
            mapping.totalExtents = part.extents.size();
            mapping.preview.assign(part.extents.begin(),
                part.extents.begin() + std::min(part.extents.size(), extentPreviewLimit));
            output.valueDecodeStatus = mapping.totalExtents > mapping.preview.size() ? Status::Limited : Status::Decoded;
        }

        void RestoreSectorTails(std::vector<std::byte>& bytes, const std::size_t usa)
        {
            for (std::size_t sector = 1; sector <= bytes.size() / kUsaStride; ++sector)
            {
                const auto tail = sector * kUsaStride - 2;
                bytes[tail] = bytes[usa + sector * 2];
                bytes[tail + 1] = bytes[usa + sector * 2 + 1];
            }
        }

        bool ParseDirectoryNode(const std::vector<std::byte>& bytes, const std::size_t header,
            const std::size_t end, const std::size_t minFirstEntry,
            const std::uint64_t parentReference, DirectoryIndexNode& node)
        {
            if (!Within(header, 16, end)) return false;
            const auto first = static_cast<std::size_t>(Load(bytes, header, 4));
            const auto used = static_cast<std::size_t>(Load(bytes, header + 4, 4));
            const auto allocated = static_cast<std::size_t>(Load(bytes, header + 8, 4));
            const auto flags = Load(bytes, header + 12, 1);
            if (first < 16 || (first & 7U) || (used & 7U) || !Within(header, allocated, end)
                || flags > 1 || used > allocated || !Within(first, 16, used)
                || header + first < minFirstEntry)
                return false;
            const std::size_t entriesEnd = header + used;
            auto pos = header + first;
            while (Within(pos, 16, entriesEnd))
            {
                const auto entryBytes = static_cast<std::size_t>(Load(bytes, pos + 8, 2));
                const auto keyBytes = static_cast<std::size_t>(Load(bytes, pos + 10, 2));
                const auto entryFlags = Load(bytes, pos + 12, 2);
                const bool hasChild = (entryFlags & 1U) != 0;
                const bool last = (entryFlags & 2U) != 0;
                const std::size_t fixedBytes = hasChild ? 24 : 16;
                if (entryFlags > 3 || hasChild != (flags == 1) || entryBytes < fixedBytes
                    || (entryBytes & 7U) || !Within(pos, entryBytes, entriesEnd)
                    || keyBytes > entryBytes - fixedBytes)
                    return false;
                if (hasChild)
                {
                    const auto childVcn = Load(bytes, pos + entryBytes - 8, 8);
                    // A flagged entry can encode an absent child as VCN -1.
                    if (childVcn != std::numeric_limits<std::uint64_t>::max())
                    {
                        if (!ValidSize(childVcn)) return false;
                        node.childVcns.push_back(childVcn);
                    }
                }
                if (last)
                    return keyBytes == 0 && entryBytes == fixedBytes && pos + entryBytes == entriesEnd;

                const auto key = pos + 16;
                if (keyBytes < 66) return false;
                const auto count = static_cast<std::size_t>(Load(bytes, key + 64, 1));
                const auto nameSpace = Load(bytes, key + 65, 1);
                if (count == 0 || nameSpace > 3 || keyBytes != 66 + count * 2)
                    return false;
                ParsedFileName name;
                name.recordReference = Load(bytes, pos, 8);
                name.parentReference = Load(bytes, key, 8);
                if (name.parentReference != parentReference) return false;
                name.nameSpace = static_cast<std::uint8_t>(nameSpace);
                for (std::size_t i = 0; i < name.times.size(); ++i)
                    name.times[i] = Load(bytes, key + 8 + i * 8, 8);
                name.allocatedSize = Load(bytes, key + 40, 8);
                name.logicalSize = Load(bytes, key + 48, 8);
                name.attributes = static_cast<std::uint32_t>(Load(bytes, key + 56, 4));
                name.eaOrReparse = static_cast<std::uint32_t>(Load(bytes, key + 60, 4));
                name.name.reserve(count);
                for (std::size_t i = 0; i < count; ++i)
                {
                    const auto character = static_cast<char16_t>(Load(bytes, key + 66 + i * 2, 2));
                    if (character == 0 || character == u'/' || character == u'\\') return false;
                    name.name.push_back(character);
                }
                node.names.push_back(std::move(name));
                pos += entryBytes;
            }
            return false; // An active node always terminates in an explicit sentinel.
        }
    }

    bool ParseRecord(const std::byte* const input, const std::size_t length,
        const std::uint32_t bytesPerSector, const std::uint64_t recordIndex,
        ParsedRecord& output, const RecordFormat format, const bool includeForensicDetails)
    {
        output = {};
        constexpr std::uint64_t indexMask = 0x0000ffffffffffffULL;
        // Cap a single untrusted allocation; NTFS records are normally 1/4 KiB.
        if (!input || length < 48 || length > 1024U * 1024U
            || bytesPerSector < 512 || bytesPerSector > 65536
            || (bytesPerSector & (bytesPerSector - 1U)) != 0
            || length % bytesPerSector != 0 || recordIndex > indexMask)
            return false;

        std::vector<std::byte> bytes(input, input + length);
        if (Load(bytes, 0, 4) != 0x454c4946U) // FILE
            return false;
        const auto usaOffset = static_cast<std::size_t>(Load(bytes, 4, 2));
        const auto usaCount = static_cast<std::size_t>(Load(bytes, 6, 2));
        const auto sectors = length / kUsaStride;
        if (usaCount != sectors + 1 || usaOffset < 42 || (usaOffset & 1U)
            || !Within(usaOffset, usaCount * 2, length)
            || usaOffset + usaCount * 2 > kUsaStride - 2)
            return false;
        if (format == RecordFormat::RawDisk)
        {
            const auto updateSequence = Load(bytes, usaOffset, 2);
            for (std::size_t sector = 0; sector < sectors; ++sector)
            {
                const auto tail = (sector + 1) * kUsaStride - 2;
                if (Load(bytes, tail, 2) != updateSequence) return false;
                bytes[tail] = bytes[usaOffset + (sector + 1) * 2];
                bytes[tail + 1] = bytes[usaOffset + (sector + 1) * 2 + 1];
            }
        }
        // FSCTL returns NTFS's logical, already-fixed-up cache record. Its tail
        // bytes can change after fixup without updating the old USA array. Keep
        // that content, even when a logical tail happens to equal the USN word.

        ParsedRecord parsed;
        parsed.reference = (Load(bytes, 16, 2) << 48) | recordIndex;
        const auto recordFlags = Load(bytes, 22, 2);
        parsed.baseReference = Load(bytes, 32, 8);
        parsed.inUse = (recordFlags & 1U) != 0;
        parsed.directory = (recordFlags & 2U) != 0;
        parsed.baseRecord = parsed.baseReference == 0;
        // An unused record can contain stale/partially replaced attributes.
        if (!parsed.inUse)
        {
            output = std::move(parsed);
            return true;
        }

        const auto used = static_cast<std::size_t>(Load(bytes, 24, 4));
        const auto allocated = static_cast<std::size_t>(Load(bytes, 28, 4));
        auto position = static_cast<std::size_t>(Load(bytes, 20, 2));
        if (allocated > length || used > allocated || used < 48
            || position < 48 || (position & 7U) != 0 || position > used
            || position < usaOffset + usaCount * 2)
            return false;
        if (includeForensicDetails)
        {
            parsed.logSequenceNumber = Load(bytes, 8, 8);
            parsed.sequenceNumber = static_cast<std::uint16_t>(Load(bytes, 16, 2));
            parsed.hardLinkCount = static_cast<std::uint16_t>(Load(bytes, 18, 2));
            parsed.recordFlags = static_cast<std::uint16_t>(recordFlags);
            parsed.usedBytes = static_cast<std::uint32_t>(used);
            parsed.allocatedRecordBytes = static_cast<std::uint32_t>(allocated);
            parsed.nextAttributeId = static_cast<std::uint16_t>(Load(bytes, 40, 2));
            parsed.firstAttributeOffset = static_cast<std::uint16_t>(position);
            parsed.updateSequenceOffset = static_cast<std::uint16_t>(usaOffset);
            parsed.updateSequenceCount = static_cast<std::uint16_t>(usaCount);
        }

        bool hasStandardInformation = false;
        bool hasData = false;
        bool ambiguousData = false;
        bool terminated = false;
        std::uint32_t filenameAttributes = 0;
        while (Within(position, 4, used))
        {
            const auto type = Load(bytes, position, 4);
            if (type == 0xffffffffU)
            {
                terminated = true;
                break;
            }
            if (!Within(position, 16, used))
                return false;
            const auto attributeLength = static_cast<std::size_t>(Load(bytes, position + 4, 4));
            const auto nonresident = Load(bytes, position + 8, 1);
            const auto nameLength = static_cast<std::size_t>(Load(bytes, position + 9, 1));
            const auto nameOffset = static_cast<std::size_t>(Load(bytes, position + 10, 2));
            const auto flags = Load(bytes, position + 12, 2);
            const std::size_t headerLength = nonresident ? 64U : 24U;
            if (nonresident > 1 || attributeLength < headerLength
                || (attributeLength & 7U) != 0
                || !Within(position, attributeLength, used)
                || (nameLength && (nameOffset < headerLength
                    || !Within(nameOffset, nameLength * 2, attributeLength))))
                return false;

            std::size_t valueLength = 0;
            std::size_t valueOffset = 0;
            if (!nonresident)
            {
                valueLength = static_cast<std::size_t>(Load(bytes, position + 16, 4));
                valueOffset = static_cast<std::size_t>(Load(bytes, position + 20, 2));
                if (valueOffset < headerLength
                    || !Within(valueOffset, valueLength, attributeLength)
                    || (nameLength && valueOffset < nameOffset + nameLength * 2))
                    return false;
            }
            else
            {
                valueOffset = static_cast<std::size_t>(Load(bytes, position + 32, 2));
                if (valueOffset < headerLength || valueOffset >= attributeLength
                    || (nameLength && valueOffset < nameOffset + nameLength * 2))
                    return false;
            }

            if (includeForensicDetails)
            {
                ParsedAttribute descriptor;
                descriptor.recordReference = parsed.reference;
                descriptor.type = static_cast<std::uint32_t>(type);
                descriptor.id = static_cast<std::uint16_t>(Load(bytes, position + 14, 2));
                descriptor.flags = static_cast<std::uint16_t>(flags);
                descriptor.nonresident = nonresident != 0;
                descriptor.recordOffset = static_cast<std::uint32_t>(position);
                descriptor.recordLength = static_cast<std::uint32_t>(attributeLength);
                descriptor.valueOffset = static_cast<std::uint32_t>(position + valueOffset);
                if (nonresident)
                {
                    descriptor.lowestVcn = Load(bytes, position + 16, 8);
                    descriptor.highestVcn = Load(bytes, position + 24, 8);
                    descriptor.compressionUnit = static_cast<std::uint8_t>(Load(bytes, position + 34, 1));
                    if (descriptor.lowestVcn == 0)
                    {
                        descriptor.valueSizeKnown = true;
                        descriptor.allocatedBytes = Load(bytes, position + 40, 8);
                        descriptor.valueBytes = Load(bytes, position + 48, 8);
                        descriptor.initializedBytes = Load(bytes, position + 56, 8);
                        if ((flags & 0x8001U) != 0 && valueOffset >= 72)
                            descriptor.diskAllocatedBytes = Load(bytes, position + 64, 8);
                    }
                }
                else
                {
                    descriptor.residentFlags = static_cast<std::uint8_t>(Load(bytes, position + 22, 1));
                    descriptor.valueSizeKnown = true;
                    descriptor.valueBytes = valueLength;
                    constexpr std::size_t previewLimit = 64;
                    const auto begin = bytes.begin() + descriptor.valueOffset;
                    descriptor.residentPreview.assign(begin, begin + std::min(valueLength, previewLimit));
                }
                descriptor.name.reserve(nameLength);
                for (std::size_t i = 0; i < nameLength; ++i)
                    descriptor.name.push_back(static_cast<char16_t>(Load(bytes, position + nameOffset + i * 2, 2)));
                DecodeAttributeValue(bytes, descriptor.valueOffset, valueLength, descriptor);
                DecodeStreamMapping(bytes, descriptor);
                parsed.attributeDirectory.push_back(std::move(descriptor));
            }

            if (type == 0x10U) // $STANDARD_INFORMATION
            {
                if (nonresident || valueLength < 36 || hasStandardInformation)
                    return false;
                parsed.attributes = static_cast<std::uint32_t>(Load(bytes,
                    position + valueOffset + 32, 4));
                if (includeForensicDetails)
                {
                    const auto value = position + valueOffset;
                    for (std::size_t i = 0; i < parsed.standardTimes.size(); ++i)
                        parsed.standardTimes[i] = Load(bytes, value + i * 8, 8);
                    parsed.standardTimesKnown = true;
                    auto& info = parsed.standardInfo;
                    info.attributes = parsed.attributes;
                    if (valueLength >= 40) info.maximumVersions = static_cast<std::uint32_t>(Load(bytes, value + 36, 4));
                    if (valueLength >= 44) info.versionNumber = static_cast<std::uint32_t>(Load(bytes, value + 40, 4));
                    if (valueLength >= 48) info.classId = static_cast<std::uint32_t>(Load(bytes, value + 44, 4));
                    if (valueLength >= 72)
                    {
                        info.ownerId = static_cast<std::uint32_t>(Load(bytes, value + 48, 4));
                        info.securityId = static_cast<std::uint32_t>(Load(bytes, value + 52, 4));
                        info.quotaCharged = Load(bytes, value + 56, 8);
                        info.usn = Load(bytes, value + 64, 8);
                    }
                }
                hasStandardInformation = true;
            }
            else if (type == 0x20U) // $ATTRIBUTE_LIST
            {
                parsed.hasAttributeList = true;
                if (nonresident)
                    parsed.attributeListResident = false;
                else if (!ParseAttributeList(bytes, position + valueOffset,
                    position + valueOffset + valueLength, false, parsed.attributeReferences,
                    includeForensicDetails ? &parsed.attributeListEntries : nullptr))
                    return false;
            }
            else if (type == 0x30U) // $FILE_NAME
            {
                if (nonresident || valueLength < 66)
                    return false;
                const auto value = position + valueOffset;
                const auto characters = static_cast<std::size_t>(Load(bytes, value + 64, 1));
                const auto nameSpace = Load(bytes, value + 65, 1);
                if (nameSpace > 3 || characters == 0
                    || !Within(66, characters * 2, valueLength))
                    return false;
                if (nameSpace != 2) // Ignore a separate DOS 8.3 alias.
                {
                    ParsedName name;
                    name.parentReference = Load(bytes, value, 8);
                    name.name.reserve(characters);
                    for (std::size_t i = 0; i < characters; ++i)
                    {
                        const auto character = static_cast<char16_t>(Load(bytes,
                            value + 66 + i * 2, 2));
                        if (character == 0 || character == u'\\' || character == u'/')
                            return false;
                        name.name.push_back(character);
                    }
                    const auto duplicate = std::find_if(parsed.names.begin(), parsed.names.end(),
                        [&name](const ParsedName& existing) {
                            return existing.parentReference == name.parentReference
                                && existing.name == name.name;
                        });
                    if (duplicate == parsed.names.end())
                        parsed.names.push_back(std::move(name));
                }
                if (includeForensicDetails)
                {
                    ParsedFileName fileName;
                    fileName.recordReference = parsed.reference;
                    fileName.parentReference = Load(bytes, value, 8);
                    fileName.attributeId = static_cast<std::uint16_t>(Load(bytes, position + 14, 2));
                    fileName.nameSpace = static_cast<std::uint8_t>(nameSpace);
                    fileName.name.reserve(characters);
                    for (std::size_t i = 0; i < characters; ++i)
                        fileName.name.push_back(static_cast<char16_t>(Load(bytes, value + 66 + i * 2, 2)));
                    for (std::size_t i = 0; i < fileName.times.size(); ++i)
                        fileName.times[i] = Load(bytes, value + 8 + i * 8, 8);
                    fileName.allocatedSize = Load(bytes, value + 40, 8);
                    fileName.logicalSize = Load(bytes, value + 48, 8);
                    fileName.attributes = static_cast<std::uint32_t>(Load(bytes, value + 56, 4));
                    fileName.eaOrReparse = static_cast<std::uint32_t>(Load(bytes, value + 60, 4));
                    parsed.fileNames.push_back(std::move(fileName));
                }
                filenameAttributes = static_cast<std::uint32_t>(Load(bytes, value + 56, 4));
            }
            else if (type == 0x80U && nameLength == 0) // Unnamed $DATA only.
            {
                if (hasData)
                    ambiguousData = true;
                hasData = true;
                if (!nonresident)
                {
                    parsed.logicalBytes = valueLength;
                    parsed.allocatedBytes = 0; // Resident bytes share the MFT record.
                    parsed.sizeKnown = flags == 0;
                }
                else
                {
                    const auto lowestVcn = Load(bytes, position + 16, 8);
                    const auto highestVcn = Load(bytes, position + 24, 8);
                    // Stream sizes belong only to the first extent. Later
                    // sparse/compressed segments can start mapping pairs at
                    // +64, with no TotalAllocated field and undefined sizes.
                    const bool firstExtent = lowestVcn == 0;
                    const auto logical = firstExtent ? Load(bytes, position + 48, 8) : 0;
                    const auto initialized = firstExtent ? Load(bytes, position + 56, 8) : 0;
                    auto diskBytes = firstExtent ? Load(bytes, position + 40, 8) : 0;
                    const bool emptyMapping = firstExtent
                        && highestVcn == std::numeric_limits<std::uint64_t>::max()
                        && logical == 0 && initialized == 0 && diskBytes == 0;
                    if (!ValidSize(logical) || !ValidSize(initialized)
                        || initialized > logical || !ValidSize(diskBytes)
                        || !ValidSize(lowestVcn) || (!ValidSize(highestVcn) && !emptyMapping)
                        || highestVcn < lowestVcn)
                        return false;
                    // Compressed/sparse headers carry TotalAllocated at +64;
                    // AllocatedLength at +40 is their logical cluster allocation.
                    if (firstExtent && (flags & 0x8001U) != 0)
                    {
                        const auto mappingOffset = Load(bytes, position + 32, 2);
                        if (attributeLength < 72 || mappingOffset < 72)
                            return false;
                        diskBytes = Load(bytes, position + 64, 8);
                        if (!ValidSize(diskBytes) || (emptyMapping && diskBytes != 0))
                            return false;
                    }
                    parsed.logicalBytes = logical;
                    parsed.allocatedBytes = diskBytes;
                    // Only the first extent contains authoritative stream sizes.
                    parsed.sizeKnown = firstExtent && (flags & 0x00feU) == 0;
                }
            }
            position += attributeLength;
        }
        if (!terminated)
            return false;
        if (!hasStandardInformation)
            parsed.attributes = filenameAttributes;
        if (parsed.directory)
        {
            parsed.attributes |= 0x10U;
            parsed.logicalBytes = 0;
            parsed.allocatedBytes = 0;
            parsed.sizeKnown = true;
        }
        if (parsed.hasAttributeList || ambiguousData)
            parsed.sizeKnown = false;
        output = std::move(parsed);
        return true;
    }

    bool MatchesAttributeListRecord(const ParsedRecord& base, const ParsedRecord& extension)
    {
        if (!base.inUse || !base.baseRecord || !extension.inUse || extension.baseRecord
            || extension.baseReference != base.reference || extension.reference == base.reference
            || extension.attributeDirectory.empty())
            return false;

        const auto matches = [](const ParsedAttributeListEntry& entry, const ParsedAttribute& attribute)
        {
            // Continuation entries identify the extent by the lowest VCN.
            // Their list instance field need not carry the actual record ID.
            return entry.type == attribute.type && entry.name == attribute.name
                && entry.lowestVcn == attribute.lowestVcn
                && (entry.lowestVcn != 0 || entry.id == attribute.id);
        };
        std::vector<bool> covered(extension.attributeDirectory.size());
        for (const auto& entry : base.attributeListEntries)
        {
            if (entry.recordReference != extension.reference) continue;
            std::size_t matched = extension.attributeDirectory.size();
            for (std::size_t i = 0; i < extension.attributeDirectory.size(); ++i)
            {
                if (!matches(entry, extension.attributeDirectory[i])) continue;
                if (matched != extension.attributeDirectory.size() || covered[i]) return false;
                matched = i;
            }
            if (matched == extension.attributeDirectory.size()) return false;
            covered[matched] = true;
        }
        return std::all_of(covered.begin(), covered.end(), [](const bool value) { return value; });
    }

    bool ParseMftStreamParts(const std::byte* const input, const std::size_t length,
        const std::uint32_t bytesPerSector, std::vector<MftStreamPart>& parts,
        std::vector<std::uint64_t>& extensionReferences, const RecordFormat format,
        std::vector<MftStreamPart>* const attributeListParts)
    {
        parts.clear();
        extensionReferences.clear();
        if (attributeListParts) attributeListParts->clear();
        ParsedRecord record;
        if (!ParseRecord(input, length, bytesPerSector, 0, record, format) || !record.inUse)
            return false;
        std::vector<std::byte> bytes(input, input + length);
        if (format == RecordFormat::RawDisk)
        {
            const auto usa = static_cast<std::size_t>(Load(bytes, 4, 2));
            for (std::size_t sector = 0; sector < length / kUsaStride; ++sector)
            {
                const auto tail = (sector + 1) * kUsaStride - 2;
                bytes[tail] = bytes[usa + (sector + 1) * 2];
                bytes[tail + 1] = bytes[usa + (sector + 1) * 2 + 1];
            }
        }
        std::vector<MftStreamPart> foundParts;
        std::vector<MftStreamPart> foundAttributeListParts;
        std::vector<std::uint64_t> foundReferences;
        auto position = static_cast<std::size_t>(Load(bytes, 20, 2));
        const auto used = static_cast<std::size_t>(Load(bytes, 24, 4));
        while (Within(position, 4, used) && Load(bytes, position, 4) != 0xffffffffU)
        {
            // ParseRecord already validated every outer attribute boundary.
            const auto type = Load(bytes, position, 4);
            const auto attributeLength = static_cast<std::size_t>(Load(bytes, position + 4, 4));
            const auto nonresident = Load(bytes, position + 8, 1);
            const auto nameLength = Load(bytes, position + 9, 1);
            if (type == 0x80U && nameLength == 0)
            {
                if (!nonresident || (Load(bytes, position + 12, 2) & 0xc0ffU) != 0)
                    return false; // $MFT cannot be resident/compressed/encrypted.
                MftStreamPart part;
                part.lowestVcn = Load(bytes, position + 16, 8);
                part.highestVcn = Load(bytes, position + 24, 8);
                part.logicalBytes = part.lowestVcn == 0 ? Load(bytes, position + 48, 8) : 0;
                if (part.highestVcn < part.lowestVcn
                    || !ParseMappingPairs(bytes,
                        position + static_cast<std::size_t>(Load(bytes, position + 32, 2)),
                        position + attributeLength, part))
                    return false;
                foundParts.push_back(std::move(part));
            }
            else if (type == 0x20U)
            {
                if (nameLength != 0) return false;
                if (nonresident)
                {
                    if (!attributeListParts || Load(bytes, position + 12, 2) != 0
                        || Load(bytes, position + 34, 2) != 0)
                        return false;
                    MftStreamPart part;
                    part.lowestVcn = Load(bytes, position + 16, 8);
                    part.highestVcn = Load(bytes, position + 24, 8);
                    part.logicalBytes = Load(bytes, position + 48, 8);
                    const auto allocated = Load(bytes, position + 40, 8);
                    const auto initialized = Load(bytes, position + 56, 8);
                    if (!ValidSize(part.lowestVcn) || !ValidSize(part.highestVcn)
                        || part.highestVcn < part.lowestVcn
                        || !ValidSize(part.logicalBytes) || !ValidSize(allocated)
                        || !ValidSize(initialized) || initialized > part.logicalBytes
                        || (part.lowestVcn == 0
                            && (part.logicalBytes == 0 || initialized != part.logicalBytes))
                        || !ParseMappingPairs(bytes,
                            position + static_cast<std::size_t>(Load(bytes, position + 32, 2)),
                            position + attributeLength, part)
                        || std::any_of(part.extents.begin(), part.extents.end(),
                            [](const DataExtent& extent) { return extent.sparse; }))
                        return false;
                    foundAttributeListParts.push_back(std::move(part));
                }
                else
                {
                    const auto value = position + static_cast<std::size_t>(Load(bytes, position + 20, 2));
                    const auto end = value + static_cast<std::size_t>(Load(bytes, position + 16, 4));
                    if (!ParseAttributeList(bytes, value, end, true, foundReferences))
                        return false;
                }
            }
            position += attributeLength;
        }
        parts = std::move(foundParts);
        extensionReferences = std::move(foundReferences);
        if (attributeListParts) *attributeListParts = std::move(foundAttributeListParts);
        return true;
    }

    bool ParseMftAttributeList(const std::byte* const input, const std::size_t length,
        std::vector<std::uint64_t>& extensionReferences)
    {
        extensionReferences.clear();
        // The caller reads the complete bounded stream, never an allocation
        // rounded to clusters whose tail may contain unrelated old bytes.
        if (!input || length < 26 || length > 16U * 1024U * 1024U)
            return false;
        const std::vector<std::byte> bytes(input, input + length);
        std::vector<std::uint64_t> foundReferences;
        if (!ParseAttributeList(bytes, 0, length, true, foundReferences)) return false;
        extensionReferences = std::move(foundReferences);
        return true;
    }

    bool ParseDirectoryIndex(const std::byte* const input, const std::size_t length,
        const std::uint32_t bytesPerSector, const std::uint64_t parentReference,
        DirectoryIndex& output, const RecordFormat format)
    {
        output = {};
        constexpr std::uint64_t indexMask = 0x0000ffffffffffffULL;
        ParsedRecord parent;
        if (!ParseRecord(input, length, bytesPerSector, parentReference & indexMask, parent, format, true)
            || parent.reference != parentReference || !parent.inUse || !parent.baseRecord || !parent.directory)
            return false;
        std::vector<std::byte> bytes(input, input + length);
        if (format == RecordFormat::RawDisk)
            RestoreSectorTails(bytes, static_cast<std::size_t>(Load(bytes, 4, 2)));
        DirectoryIndex index;
        index.hasAttributeList = parent.hasAttributeList;
        for (const auto& attribute : parent.attributeDirectory)
        {
            if (attribute.name != u"$I30") continue;
            const std::size_t value = attribute.valueOffset;
            if (attribute.type == 0x90)
            {
                if (index.blockBytes || attribute.nonresident || attribute.flags != 0
                    || attribute.valueBytes < 32 || Load(bytes, value, 4) != 0x30
                    || Load(bytes, value + 4, 4) != 1)
                    return false;
                const auto blockBytes = Load(bytes, value + 8, 4);
                if (blockBytes < 512 || blockBytes > 65536 || (blockBytes & (blockBytes - 1)) != 0)
                    return false;
                index.blockBytes = static_cast<std::uint32_t>(blockBytes);
                index.vcnsPerBlock = static_cast<std::uint8_t>(Load(bytes, value + 12, 1));
                if (!ParseDirectoryNode(bytes, value + 16, value + static_cast<std::size_t>(attribute.valueBytes),
                        value + 32, parentReference, index.root))
                    return false;
            }
            else if (attribute.type == 0xa0)
            {
                if (!attribute.nonresident || attribute.flags != 0 || attribute.compressionUnit != 0
                    || !ValidSize(attribute.lowestVcn) || !ValidSize(attribute.highestVcn)
                    || attribute.highestVcn < attribute.lowestVcn)
                    return false;
                if (attribute.lowestVcn == 0)
                {
                    if (index.initializedBytes != 0 || !ValidSize(attribute.valueBytes)
                        || attribute.initializedBytes == 0 || attribute.initializedBytes > attribute.valueBytes
                        || attribute.valueBytes > attribute.allocatedBytes || !ValidSize(attribute.allocatedBytes))
                        return false;
                    index.initializedBytes = attribute.initializedBytes;
                }
                MftStreamPart part{attribute.lowestVcn, attribute.highestVcn, attribute.valueBytes, {}};
                if (!ParseMappingPairs(bytes, value, static_cast<std::size_t>(attribute.recordOffset) + attribute.recordLength, part)
                    || std::any_of(part.extents.begin(), part.extents.end(),
                        [](const DataExtent& extent) { return extent.sparse; }))
                    return false;
                index.allocations.push_back(std::move(part));
            }
        }
        if (!index.blockBytes) return false;
        output = std::move(index);
        return true;
    }

    bool ParseDirectoryIndexBlock(const std::byte* const input, const std::size_t length,
        const std::uint64_t vcn, const std::uint64_t parentReference, DirectoryIndexNode& output)
    {
        output = {};
        if (!input || length < kUsaStride || length > 65536 || (length & (length - 1)) != 0
            || !ValidSize(vcn))
            return false;
        std::vector<std::byte> bytes(input, input + length);
        if (Load(bytes, 0, 4) != 0x58444e49U || Load(bytes, 16, 8) != vcn) // INDX
            return false;
        const auto usa = static_cast<std::size_t>(Load(bytes, 4, 2));
        const auto count = static_cast<std::size_t>(Load(bytes, 6, 2));
        if (count != length / kUsaStride + 1 || usa < 40 || (usa & 1U)
            || !Within(usa, count * 2, kUsaStride - 2))
            return false;
        const auto signature = Load(bytes, usa, 2);
        for (std::size_t sector = 1; sector < count; ++sector)
            if (Load(bytes, sector * kUsaStride - 2, 2) != signature) return false;
        RestoreSectorTails(bytes, usa);
        DirectoryIndexNode node;
        if (!ParseDirectoryNode(bytes, 24, length, usa + count * 2, parentReference, node))
            return false;
        output = std::move(node);
        return true;
    }
}
