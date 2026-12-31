#pragma once
#include "NtfsIndexRecord.h"

#include <QByteArray>
#include <QDateTime>
#include <QHash>
#include <QString>
#include <QVector>
#include <QtGlobal>

#include <atomic>
#include <functional>
#include <memory>
#include <optional>

namespace ks::files {

struct NtfsIndexName {
    quint64 parentReference = 0;
    QString name;
};

struct NtfsIndexEntry {
    quint64 fileReference = 0; // Full NTFS reference, including sequence number.
    quint64 parentReference = 0;
    QString name;             // Deterministic canonical hard link.
    QVector<NtfsIndexName> names; // Non-DOS names; storage is counted once per reference.
    QVector<NtfsIndexName> baseNames; // Names physically present in the base record.
    QVector<quint64> attributeReferences;
    bool hasAttributeList = false;
    bool attributeListResident = true;
    quint32 attributes = 0;
    quint64 logicalBytes = 0; // Unnamed $DATA stream only.
    quint64 allocatedBytes = 0;
    bool sizeKnown = false;
    bool isDirectory() const { return (attributes & 0x10U) != 0; }
};

struct NtfsIndexExtension {
    quint64 baseReference = 0;
    QVector<NtfsIndexName> names;
};

struct NtfsIndexSnapshot {
    QString volumeRoot; // Drive root including its trailing separator.
    QHash<quint64, NtfsIndexEntry> entries;
    QHash<quint64, NtfsIndexExtension> extensions; // Needed to update extension FILE_NAME links correctly.
    quint64 journalId = 0;
    qint64 nextUsn = 0;
    quint64 volumeSerial = 0;
    quint64 rootReference = 0;
    quint64 unknownSizeCount = 0;
    quint64 namesIncompleteCount = 0;
    bool complete = false;
    bool journalAvailable = false;
    bool cancelled = false;
    bool rebuildRequired = false;
    QString error;
    QString status;
};

enum class NtfsJournalStatus {
    NotRequested,
    AnchorMissing,
    JournalUnavailable,
    AnchorOutsideRetention,
    ReadFailed,
    UnsupportedRecord,
    MalformedRecord,
    AnchorNotFound,
    IdentityMismatch,
    JournalChanged,
    Captured
};

struct NtfsJournalEvent {
    qint64 usn = 0;
    quint64 timestamp = 0; // UTC FILETIME of the journal event.
    quint64 fileReference = 0; // Includes the MFT sequence number.
    quint64 parentReference = 0;
    quint32 reason = 0;
    quint32 sourceInfo = 0;
    quint32 securityId = 0;
    quint32 attributes = 0;
    QString name;
};

struct NtfsJournalEvidence {
    NtfsJournalStatus status = NtfsJournalStatus::NotRequested;
    quint32 win32Error = 0;
    quint64 anchorUsn = 0;
    quint64 journalId = 0;
    qint64 firstRetainedUsn = 0;
    qint64 nextUsn = 0;
    std::optional<NtfsJournalEvent> event;
};

enum class NtfsDirectoryEvidenceStatus { Unavailable, NotFound, Incomplete, Captured };

struct NtfsDirectoryEvidence {
    NtfsDirectoryEvidenceStatus status = NtfsDirectoryEvidenceStatus::Unavailable;
    std::optional<ntfs::ParsedFileName> entry; // Exact target FRN, parent FRN, name and namespace.
    std::optional<quint64> indexBlockVcn; // Empty for a resident INDEX_ROOT entry.
};

struct NtfsFileInspection {
    bool ok = false;
    QString error;
    QString path;
    QString volumeRoot;
    QDateTime capturedUtc;
    quint32 volumeSerial = 0;
    quint64 fileReference = 0;
    bool extensionsComplete = false;
    QString extensionWarning;
    NtfsJournalEvidence journal;
    // Base logical FILE record, exactly as returned by FSCTL.
    QByteArray recordBytes;
    ntfs::ParsedRecord record;
    // Populated only for correlated inspection. Same order as record.fileNames.
    QVector<NtfsDirectoryEvidence> directoryIndex;
    QString witnessWarning;
};

enum class NtfsForensicFindingKind {
    StandardInformationMissing,
    FileNameMissing,
    StandardZeroTimes,
    NameZeroTimes,
    StandardOutOfRangeTimes,
    NameOutOfRangeTimes,
    NameTimeDifferences,
    NameFlagDifferences,
    NameParentIdentityMissing,
    AttributeListIncomplete,
    DirectoryIndexNameMissing,
    DirectoryIndexTimeDifferences,
    DirectoryIndexFlagDifferences,
    JournalIdentityMismatch,
    AttributeValueInvalid
};

struct NtfsForensicFinding {
    NtfsForensicFindingKind kind;
    qsizetype count;
};

// Evidence clues only. No assumptions about timestamp order or frequency.
QVector<NtfsForensicFinding> summarizeNtfsForensicFindings(const NtfsFileInspection& inspection);

class NtfsFastIndex final {
public:
    using Cancel = std::shared_ptr<std::atomic_bool>;
    using Progress = std::function<void(quint64 processed, quint64 total)>;
    using Snapshot = std::shared_ptr<const NtfsIndexSnapshot>;

    // Blocking read-only operations. Call on a worker, never on the GUI thread.
    static Snapshot build(const QString& volumeRoot, const Cancel& cancel = {},
                          const Progress& progress = {});
    // Journal identity/gap changes return rebuildRequired=true, keeping the old snapshot usable.
    static Snapshot refresh(const Snapshot& previous, const Cancel& cancel = {},
                            const Progress& progress = {});
    // Resolves cached references only, with cycle/stale-parent detection; no file-system I/O.
    static QString fullPath(const NtfsIndexSnapshot& snapshot, quint64 reference);
    // Reads the selected live file's logical FILE record without scanning the
    // whole MFT. Identity is checked on the same handle before publication.
    static NtfsFileInspection inspectFile(const QString& path, bool correlateSources = false);
};

} // namespace ks::files
