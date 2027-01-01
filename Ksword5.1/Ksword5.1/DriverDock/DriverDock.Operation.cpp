#include "../UI/StructuredFieldView.h"
#include "../UI/TableContextMenu.h"
#include "DriverDock.Internal.h"

#include <QScopedValueRollback>
#include <QScrollBar>
#include "DriverDock.ModuleDumpFile.h"
#include "DriverDock.ServiceAction.h"
#include "../UI/AsyncOperation.h"
#include "../UI/DriverLoadFailureDialog.h"
#include "../MemoryDock/MemoryAccessBackend.h"
#include "../Framework/PrivilegeElevationPrompt.h"
#include "../Framework/DestructiveActionConfirmation.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../UI/IntegrityRiskPresentation.h"
#include "../UI/TableInteractionSupport.h"
#include "../KernelDock/KernelDeviceDriverObjectsTab.h"
#include "../UI/InlineProgressStrip.h"
#include "DriverDock.ProgressStrip.h"

#include <QDesktopServices>
#include <QElapsedTimer>
#include <QUrl>
#include <QUrlQuery>
#include <QVariant>

#include <atomic>     // std::atomic_bool：模块 Dump 取消标记（UI 线程置位、工作线程读取）。
#include <functional>

// 说明：由原聚合式实现迁移为独立 .cpp，成员函数实现保持原样。
using namespace ksword::driver_dock_internal;

namespace
{
    ks::ui::FieldDocument imageSignatureDocument(const ksword::ark::ImageSignatureQueryResult& result)
    {
        ks::ui::FieldDocument document;
        document.section(QStringLiteral("R0 direct PE Security Directory"));
        document.note(QStringLiteral("WinTrust not used"));
        document.field(QStringLiteral("communication.ok"), result.io.ok ? QStringLiteral("true") : QStringLiteral("false"));
        document.field(QStringLiteral("communication.win32_error"), QString::number(result.io.win32Error));
        document.field(QStringLiteral("communication.bytes_returned"), QString::number(result.io.bytesReturned));
        document.field(QStringLiteral("communication.unsupported"), result.unsupported ? QStringLiteral("true") : QStringLiteral("false"));
        document.field(QStringLiteral("communication.detail"), QString::fromStdString(result.io.message));
        if (!result.io.ok) return document;
        const auto& response = result.response;
        document.field(QStringLiteral("protocol.version"), QString::number(response.version));
        document.field(QStringLiteral("protocol.size"), QString::number(response.size));
        document.field(QStringLiteral("query.status"), QString::number(response.queryStatus));
        document.field(QStringLiteral("query.flags"), QStringLiteral("0x%1").arg(response.requestFlags, 0, 16));
        document.field(QStringLiteral("query.field_flags"), QStringLiteral("0x%1").arg(response.fieldFlags, 0, 16));
        document.field(QStringLiteral("pe.structural_flags"), QStringLiteral("0x%1").arg(response.structuralFlags, 0, 16));
        document.field(QStringLiteral("file.size"), QString::number(response.fileSize));
        document.field(QStringLiteral("pe.header_offset"), QStringLiteral("0x%1").arg(response.peHeaderOffset, 0, 16));
        document.field(QStringLiteral("pe.machine"), QStringLiteral("0x%1").arg(response.peMachine, 0, 16));
        document.field(QStringLiteral("pe.optional_magic"), QStringLiteral("0x%1").arg(response.optionalHeaderMagic, 0, 16));
        document.field(QStringLiteral("pe.size_of_headers"), QStringLiteral("0x%1").arg(response.sizeOfHeaders, 0, 16));
        document.field(QStringLiteral("certificate_table.file_offset"), QStringLiteral("0x%1").arg(response.certificateTableOffset, 0, 16));
        document.field(QStringLiteral("certificate_table.size"), QStringLiteral("0x%1").arg(response.certificateTableSize, 0, 16));
        document.field(QStringLiteral("certificate_table.count"), QString::number(response.certificateCount));
        document.field(QStringLiteral("certificate_table.returned_count"), QString::number(response.returnedCertificateCount));
        document.field(QStringLiteral("certificate_table.pkcs7_count"), QString::number(response.pkcs7CertificateCount));
        document.field(QStringLiteral("certificate_table.nested_signature_oid_count"), QString::number(response.nestedSignatureCount));
        document.field(QStringLiteral("certificate_table.bytes_scanned"), QString::number(response.certificateBytesScanned));
        document.field(QStringLiteral("loaded.expected_base"), QStringLiteral("0x%1").arg(response.expectedModuleBase, 0, 16));
        document.field(QStringLiteral("loaded.matched_base"), QStringLiteral("0x%1").arg(response.matchedModuleBase, 0, 16));
        document.field(QStringLiteral("loaded.matched_size"), QStringLiteral("0x%1").arg(response.matchedModuleSize, 0, 16));
        document.field(QStringLiteral("ci.cached_signing_level"), QString::number(response.signingLevel));
        document.field(QStringLiteral("ci.cached_signing_flags"), QStringLiteral("0x%1").arg(response.signingLevelFlags, 0, 16));
        document.field(QStringLiteral("ci.thumbprint_algorithm"), QStringLiteral("0x%1").arg(response.thumbprintAlgorithm, 0, 16));
        document.field(QStringLiteral("status.open"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(response.openStatus), 8, 16, QLatin1Char('0')));
        document.field(QStringLiteral("status.file_size"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(response.fileSizeStatus), 8, 16, QLatin1Char('0')));
        document.field(QStringLiteral("status.file_object"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(response.objectStatus), 8, 16, QLatin1Char('0')));
        document.field(QStringLiteral("status.pe_parse"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(response.parseStatus), 8, 16, QLatin1Char('0')));
        document.field(QStringLiteral("status.certificate_table"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(response.certificateStatus), 8, 16, QLatin1Char('0')));
        document.field(QStringLiteral("status.cached_signing_level"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(response.signingLevelStatus), 8, 16, QLatin1Char('0')));
        document.field(QStringLiteral("status.loaded_module_match"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(response.loadedModuleStatus), 8, 16, QLatin1Char('0')));
        document.field(QStringLiteral("pe.certificate_table_present"), (response.fieldFlags & KSWORD_ARK_IMAGE_SIGNATURE_FIELD_CERTIFICATE_TABLE) != 0 ? QStringLiteral("true") : QStringLiteral("false"));
        document.field(QStringLiteral("pe.nested_signature_oid_present"), (response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_NESTED_SIGNATURE_PRESENT) != 0 ? QStringLiteral("true") : QStringLiteral("false"));
        document.field(QStringLiteral("loaded.module_base_match"), (response.fieldFlags & KSWORD_ARK_IMAGE_SIGNATURE_FIELD_LOADED_MODULE) != 0 ? QStringLiteral("true") : QStringLiteral("false"));
        document.field(QStringLiteral("loaded.module_name_match"), (response.fieldFlags & KSWORD_ARK_IMAGE_SIGNATURE_FIELD_LOADED_MODULE_NAME_MATCH) != 0 ? QStringLiteral("true") : QStringLiteral("false"));
        document.field(QStringLiteral("ci.cached_signing_level_present"), (response.fieldFlags & KSWORD_ARK_IMAGE_SIGNATURE_FIELD_SIGNING_LEVEL) != 0 ? QStringLiteral("true") : QStringLiteral("false"));
        document.section(QStringLiteral("pe.structural_findings"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_CERT_TABLE_UNALIGNED) != 0) document.note(QStringLiteral("cert_table_unaligned"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_CERT_TABLE_OUT_OF_RANGE) != 0) document.note(QStringLiteral("cert_table_out_of_range"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_ENTRY_HEADER_TRUNCATED) != 0) document.note(QStringLiteral("entry_header_truncated"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_ENTRY_LENGTH_INVALID) != 0) document.note(QStringLiteral("entry_length_invalid"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_ENTRY_RANGE_INVALID) != 0) document.note(QStringLiteral("entry_range_invalid"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_UNKNOWN_REVISION) != 0) document.note(QStringLiteral("unknown_revision"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_UNKNOWN_TYPE) != 0) document.note(QStringLiteral("unknown_certificate_type"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_ENTRY_OUTPUT_TRUNCATED) != 0) document.note(QStringLiteral("entry_output_truncated"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_TRAILING_BYTES) != 0) document.note(QStringLiteral("trailing_bytes"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_CERT_PADDING_NONZERO) != 0) document.note(QStringLiteral("certificate_padding_nonzero"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_SCAN_LIMIT_REACHED) != 0) document.note(QStringLiteral("scan_limit_reached"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_NESTED_SIGNATURE_PRESENT) != 0) document.note(QStringLiteral("nested_signature_oid_present"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_MULTIPLE_PKCS7_ENTRIES) != 0) document.note(QStringLiteral("multiple_pkcs7_entries"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_CERTIFICATE_READ_FAILED) != 0) document.note(QStringLiteral("certificate_read_failed"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_LOADED_NAME_MISMATCH) != 0) document.note(QStringLiteral("loaded_name_mismatch"));
        if ((response.structuralFlags & KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_CERT_TABLE_OVERLAPS_HEADERS) != 0) document.note(QStringLiteral("cert_table_overlaps_headers"));
        if (document.nodes.last().children.isEmpty()) document.note(QStringLiteral("none"));
        const auto thumbprintSize = std::min<std::size_t>(response.thumbprintSize, sizeof(response.thumbprint));
        document.field(QStringLiteral("ci.thumbprint"), thumbprintSize ? QString::fromLatin1(QByteArray(reinterpret_cast<const char*>(response.thumbprint), static_cast<int>(thumbprintSize)).toHex()) : QStringLiteral("<unavailable>"));
        const auto count = std::min<std::size_t>(response.returnedCertificateCount, KSWORD_ARK_IMAGE_SIGNATURE_MAX_ENTRIES);
        for (std::size_t index = 0; index < count; ++index) {
            const auto& entry = response.certificates[index];
            document.section(QStringLiteral("certificate[%1]").arg(index));
            document.field(QStringLiteral("file_offset"), QStringLiteral("0x%1").arg(static_cast<qulonglong>(entry.fileOffset), 0, 16));
            document.field(QStringLiteral("length"), QStringLiteral("0x%1").arg(static_cast<qulonglong>(entry.length), 0, 16));
            document.field(QStringLiteral("aligned_length"), QStringLiteral("0x%1").arg(static_cast<qulonglong>(entry.alignedLength), 0, 16));
            document.field(QStringLiteral("revision"), QStringLiteral("0x%1").arg(static_cast<qulonglong>(entry.revision), 0, 16));
            document.field(QStringLiteral("type"), QStringLiteral("0x%1").arg(static_cast<qulonglong>(entry.certificateType), 0, 16));
            document.field(QStringLiteral("flags"), QStringLiteral("0x%1").arg(static_cast<qulonglong>(entry.flags), 0, 16));
            document.field(QStringLiteral("content_fnv1a64_noncrypto"), QStringLiteral("0x%1").arg(static_cast<qulonglong>(entry.contentHashFnv1a64), 0, 16));
            document.field(QStringLiteral("nested_signature_oid_count"), QString::number(entry.nestedSignatureCount));
            document.field(QStringLiteral("content_bytes_scanned"), QString::number(entry.contentBytesScanned));
            document.field(QStringLiteral("read_status"), QStringLiteral("0x%1").arg(static_cast<unsigned long>(entry.readStatus), 8, 16, QLatin1Char('0')));
        }
        return document;
    }

    void applyDriverObjectEditorActionState(
        QAction* const dispatchEditorAction,
        QAction* const imageEditorAction,
        const QString& driverObjectName,
        const QString& unavailableReason)
    {
        // applyDriverObjectEditorActionState：
        // - 输入：两个编辑器菜单项、推导出的驱动对象名和不可用原因；
        // - 处理：有目标时启用并在 tooltip 中写明目标；没有目标时灰显并说明原因；
        // - 调用方式：服务表、模块表右键菜单在 exec 前调用；
        // - 返回：无。
        // targetReady：是否已有可打开的驱动对象名。
        const bool targetReady = !driverObjectName.isEmpty();
        // tooltipText：启用时显示目标，灰显时显示原因。
        const QString tooltipText = targetReady
            ? driverText(
                "driver.menu.driver_object_editor.target",
                QStringLiteral("目标：%1")).arg(driverObjectName)
            : unavailableReason;
        for (QAction* const editorAction : { dispatchEditorAction, imageEditorAction })
        {
            if (editorAction == nullptr)
            {
                continue;
            }
            editorAction->setEnabled(targetReady);
            editorAction->setToolTip(tooltipText);
        }
    }

    bool openDriverBingSearch(
        const QString& driverName,
        const QString& driverImagePath)
    {
        // openDriverBingSearch：
        // - 输入：右键菜单打开前快照的驱动名与镜像路径；
        // - 处理：只构造 Bing 查询 URL 并交给系统默认浏览器，不读取任何搜索结果；
        // - 返回：系统是否接受了 URL 打开请求。
        QStringList queryTerms;
        const QString normalizedName = driverName.trimmed();
        if (!normalizedName.isEmpty())
        {
            queryTerms.push_back(normalizedName);
        }

        // 路径只取文件名，避免把用户机器目录或设备路径发送给搜索引擎。
        const QString imageFileName = QFileInfo(driverImagePath.trimmed()).fileName();
        if (!imageFileName.isEmpty() &&
            imageFileName.compare(normalizedName, Qt::CaseInsensitive) != 0)
        {
            queryTerms.push_back(imageFileName);
        }
        queryTerms.push_back(QStringLiteral("Windows driver"));

        QUrl searchUrl(QStringLiteral("https://www.bing.com/search"));
        QUrlQuery searchQuery;
        searchQuery.addQueryItem(QStringLiteral("q"), queryTerms.join(QLatin1Char(' ')));
        searchUrl.setQuery(searchQuery);
        return QDesktopServices::openUrl(searchUrl);
    }

    QString driverOperationTableCellText(QTableWidget* table, const int rowIndex, const int columnIndex)
    {
        // driverOperationTableCellText：
        // - 输入：表格、行号、列号；
        // - 处理：安全读取单元格文本；
        // - 返回：单元格不存在时返回空字符串。
        if (table == nullptr)
        {
            return QString();
        }
        const QTableWidgetItem* item = table->item(rowIndex, columnIndex);
        return item != nullptr ? item->text() : QString();
    }

    void copyDriverOperationCurrentRow(QTableWidget* table)
    {
        // copyDriverOperationCurrentRow：
        // - 输入：服务表或模块表；
        // - 处理：复制当前行 TSV；
        // - 返回：无，不触发任何驱动操作。
        if (table == nullptr || QGuiApplication::clipboard() == nullptr)
        {
            return;
        }

        const int rowIndex = table->currentRow();
        if (rowIndex < 0 || rowIndex >= table->rowCount())
        {
            return;
        }

        QStringList fields;
        fields.reserve(table->columnCount());
        for (int columnIndex = 0; columnIndex < table->columnCount(); ++columnIndex)
        {
            fields.push_back(driverOperationTableCellText(table, rowIndex, columnIndex));
        }
        QGuiApplication::clipboard()->setText(fields.join(QLatin1Char('\t')));
    }

    QString buildKernelSignatureNtPath(const QString& rawPathText)
    {
        QString pathText = ks::online_scan::normalizeKernelImagePathForUpload(rawPathText).trimmed();
        pathText.replace(QLatin1Char('/'), QLatin1Char('\\'));
        if (pathText.isEmpty())
        {
            return QString();
        }
        if (pathText.startsWith(QStringLiteral("\\??\\")) ||
            pathText.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive) ||
            pathText.startsWith(QStringLiteral("\\SystemRoot\\"), Qt::CaseInsensitive))
        {
            return pathText;
        }
        if (pathText.startsWith(QStringLiteral("\\\\?\\")))
        {
            return QStringLiteral("\\??\\") + pathText.mid(4);
        }
        if (pathText.startsWith(QStringLiteral("\\\\")))
        {
            return QStringLiteral("\\??\\UNC\\") + pathText.mid(2);
        }
        return QStringLiteral("\\??\\") + pathText;
    }

    // integrityClassText / integrityRiskText 已收口到 UI/IntegrityRiskPresentation（此处不再自带一份，
    // 调用点直接用 ks::ui::integrity::classText / riskText），避免新增风险位只补进别处时，
    // 本页的风险单元格显示为空。

    constexpr int kFastIoEvidenceRiskRole = Qt::UserRole + 1;
    constexpr int kDriverObjectEvidenceIdentityRole = Qt::UserRole + 2;
    // kFastIoEvidenceConfidenceRole：FastIo 证据表第 0 列保存该行置信度（quint32），
    // 着色与完整性页判定同一张共享判定表，需要置信度与证据类（证据类存在同一单元格的 Qt::UserRole）。
    constexpr int kFastIoEvidenceConfidenceRole = Qt::UserRole + 3;

    // appendEvidenceRow：
    // - 输入：通用证据表、行号和字段内容；
    // - 处理：在 6 列证据表中写入一条只读行；
    // - 返回：无。
    void appendEvidenceRow(
        QTableWidget* table,
        const int rowIndex,
        const QString& evidenceText,
        const QString& objectText,
        const QString& targetText,
        const QString& riskText,
        const QString& confidenceText,
        const QString& detailText)
    {
        if (table == nullptr)
        {
            return;
        }
        table->setItem(rowIndex, 0, createReadOnlyItem(evidenceText));
        table->setItem(rowIndex, 1, createReadOnlyItem(objectText));
        table->setItem(rowIndex, 2, createReadOnlyItem(targetText));
        table->setItem(rowIndex, 3, createReadOnlyItem(riskText));
        table->setItem(rowIndex, 4, createReadOnlyItem(confidenceText));
        table->setItem(rowIndex, 5, createReadOnlyItem(detailText));
    }

    constexpr std::uint32_t kDriverModuleDumpHeaderProbeBytes = 64U * 1024U;
    constexpr std::uint32_t kDriverModuleDumpHardMaxBytes = 512U * 1024U * 1024U;

    enum class DriverModuleDumpError : std::uint32_t
    {
        None = 0U,
        InvalidTarget,
        TargetExists,
        IdentityCheck,
        DeviceOpen,
        MemoryRead,
        PeValidation,
        DestinationDirectory,
        TemporaryFileCreate,
        TemporaryFileWrite,
        TemporaryFileFlush,
        AtomicCommit,
        Canceled          // Canceled：用户在分块读取之间取消，临时文件随析构删除，目标文件未创建。
    };

    struct DriverModuleDumpResult
    {
        bool ok = false;
        DriverModuleDumpError error = DriverModuleDumpError::None;
        QString technicalDetail;
        QString targetPath;
        std::uint64_t moduleBase = 0U;
        std::uint32_t moduleSize = 0U;
        // zeroFilledChunkCount：记录 R0 因不可读或已释放页面而补零的读取分块数。
        std::uint32_t zeroFilledChunkCount = 0U;
        unsigned long win32Error = ERROR_SUCCESS;
    };

    QString driverModuleDumpErrorText(const DriverModuleDumpError error)
    {
        switch (error)
        {
        case DriverModuleDumpError::InvalidTarget:
            return driverText(
                "driver.dump_module.error.invalid_target",
                QStringLiteral("模块身份参数或保存路径不安全，操作已拒绝。"));
        case DriverModuleDumpError::TargetExists:
            return driverText(
                "driver.dump_module.error.target_exists",
                QStringLiteral("目标文件已存在或在提交前被创建；为避免覆盖，操作已取消。"));
        case DriverModuleDumpError::IdentityCheck:
            return driverText(
                "driver.dump_module.error.identity_check",
                QStringLiteral("R0 无法确认读取前后的模块基址、名称和大小完全一致。"));
        case DriverModuleDumpError::DeviceOpen:
            return driverText(
                "driver.dump_module.error.device_open",
                QStringLiteral("无法打开 KswordARK R0 控制设备。"));
        case DriverModuleDumpError::MemoryRead:
            return driverText(
                "driver.dump_module.error.memory_read",
                QStringLiteral("内存读取失败或响应未通过完整性校验，未保留无效数据。"));
        case DriverModuleDumpError::PeValidation:
            return driverText(
                "driver.dump_module.error.pe_validation",
                QStringLiteral("内存中的 PE 头或 SizeOfImage 与 R0 模块边界不一致。"));
        case DriverModuleDumpError::DestinationDirectory:
            return driverText(
                "driver.dump_module.error.destination_directory",
                QStringLiteral("目标目录不存在或不可安全使用。"));
        case DriverModuleDumpError::TemporaryFileCreate:
            return driverText(
                "driver.dump_module.error.temp_create",
                QStringLiteral("无法在目标目录创建原子临时文件。"));
        case DriverModuleDumpError::TemporaryFileWrite:
            return driverText(
                "driver.dump_module.error.temp_write",
                QStringLiteral("写入原子临时文件失败，临时文件已取消。"));
        case DriverModuleDumpError::TemporaryFileFlush:
            return driverText(
                "driver.dump_module.error.temp_flush",
                QStringLiteral("原子临时文件无法完整刷新到磁盘，提交已取消。"));
        case DriverModuleDumpError::AtomicCommit:
            return driverText(
                "driver.dump_module.error.atomic_commit",
                QStringLiteral("最终无覆盖原子提交失败，目标文件未创建。"));
        case DriverModuleDumpError::Canceled:
            return driverText(
                "driver.dump_module.error.canceled",
                QStringLiteral("已取消导出，临时文件已删除，目标文件未创建。"));
        case DriverModuleDumpError::None:
        default:
            return driverText(
                "driver.dump_module.error.unknown",
                QStringLiteral("模块内存 Dump 在安全校验中失败。"));
        }
    }

    template <typename ValueType>
    bool driverModuleDumpReadValue(
        const std::vector<std::uint8_t>& bytes,
        const std::size_t offset,
        ValueType& valueOut)
    {
        if (offset > bytes.size() || sizeof(ValueType) > bytes.size() - offset)
        {
            return false;
        }
        std::memcpy(&valueOut, bytes.data() + offset, sizeof(ValueType));
        return true;
    }

    // driverModuleDumpValidateRead：
    // - 输入：一次 R0 内核读取响应及期望的地址、长度；
    // - 处理：严格校验协议 framing，并只接受完整读取或由 R0 明确标记的补零读取；
    // - 输出：zeroFilledOut 表示该分块包含不可读/已释放页面的 00 占位数据。
    bool driverModuleDumpValidateRead(
        const ksword::ark::VirtualMemoryReadResult& readResult,
        const std::uint64_t expectedAddress,
        const std::uint32_t expectedBytes,
        QString& technicalDetailOut,
        bool& zeroFilledOut)
    {
        zeroFilledOut = false;
        const std::uint32_t requiredFields =
            KSWORD_ARK_MEMORY_FIELD_READ_DATA_PRESENT |
            KSWORD_ARK_MEMORY_FIELD_ADDRESS_KERNEL_RANGE;
        const std::uint32_t zeroFillFields =
            KSWORD_ARK_MEMORY_FIELD_PARTIAL_COPY |
            KSWORD_ARK_MEMORY_FIELD_ZERO_FILLED_UNREADABLE;
        const bool completeRead =
            readResult.readStatus == KSWORD_ARK_MEMORY_READ_STATUS_OK &&
            readResult.copyStatus == 0 &&
            (readResult.fieldFlags & zeroFillFields) == 0U;
        const bool zeroFilledRead =
            (readResult.readStatus == KSWORD_ARK_MEMORY_READ_STATUS_PARTIAL_COPY ||
             readResult.readStatus == KSWORD_ARK_MEMORY_READ_STATUS_ZERO_FILLED) &&
            readResult.copyStatus != 0 &&
            (readResult.fieldFlags & zeroFillFields) == zeroFillFields;
        if (!readResult.io.ok ||
            readResult.version != KSWORD_ARK_MEMORY_PROTOCOL_VERSION ||
            readResult.headerSize !=
                offsetof(KSWORD_ARK_READ_VIRTUAL_MEMORY_RESPONSE, data) ||
            readResult.processId != 0U ||
            readResult.source != KSWORD_ARK_MEMORY_SOURCE_R0_MM_COPY_KERNEL_VIRTUAL ||
            readResult.requestedBaseAddress != expectedAddress ||
            readResult.requestedBytes != expectedBytes ||
            readResult.maxBytesPerRequest != KSWORD_ARK_MEMORY_READ_MAX_BYTES ||
            readResult.lookupStatus != 0 ||
            (readResult.fieldFlags & requiredFields) != requiredFields ||
            (readResult.fieldFlags & KSWORD_ARK_MEMORY_FIELD_ADDRESS_USER_RANGE) != 0U ||
            (!completeRead && !zeroFilledRead) ||
            readResult.bytesRead != expectedBytes ||
            readResult.data.size() != static_cast<std::size_t>(expectedBytes) ||
            readResult.io.bytesReturned !=
                offsetof(KSWORD_ARK_READ_VIRTUAL_MEMORY_RESPONSE, data) + expectedBytes)
        {
            technicalDetailOut = QString::fromLatin1(
                "R0 read response rejected: io=%1, win32=%2, version=%3, "
                "pid=%4, source=%5, address=0x%6/0x%7, requested=%8/%9, "
                "returned=%10, bytesRead=%11, data=%12, status=%13, "
                "copyStatus=0x%14, fields=0x%15, max=%16.")
                .arg(readResult.io.ok ? 1 : 0)
                .arg(readResult.io.win32Error)
                .arg(readResult.version)
                .arg(readResult.processId)
                .arg(readResult.source)
                .arg(readResult.requestedBaseAddress, 0, 16)
                .arg(expectedAddress, 0, 16)
                .arg(readResult.requestedBytes)
                .arg(expectedBytes)
                .arg(readResult.io.bytesReturned)
                .arg(readResult.bytesRead)
                .arg(readResult.data.size())
                .arg(readResult.readStatus)
                .arg(static_cast<unsigned long>(readResult.copyStatus), 0, 16)
                .arg(readResult.fieldFlags, 0, 16)
                .arg(readResult.maxBytesPerRequest);
            return false;
        }
        zeroFilledOut = zeroFilledRead;
        return true;
    }

    bool driverModuleDumpQueryIdentity(
        const ksword::ark::DriverClient& driverClient,
        const QString& ntPath,
        const std::uint64_t moduleBase,
        const std::uint32_t expectedSize,
        std::uint32_t& moduleSizeOut,
        QString& technicalDetailOut)
    {
        const ksword::ark::ImageSignatureQueryResult identityResult =
            driverClient.queryImageSignature(
                ntPath.toStdWString(),
                moduleBase,
                KSWORD_ARK_IMAGE_SIGNATURE_QUERY_FLAG_MATCH_LOADED_MODULE);
        const KSWORD_ARK_QUERY_IMAGE_SIGNATURE_RESPONSE& response =
            identityResult.response;
        const unsigned long requiredFields =
            KSWORD_ARK_IMAGE_SIGNATURE_FIELD_REQUEST_PATH |
            KSWORD_ARK_IMAGE_SIGNATURE_FIELD_LOADED_MODULE |
            KSWORD_ARK_IMAGE_SIGNATURE_FIELD_LOADED_MODULE_NAME_MATCH;
        std::size_t responsePathLength = 0U;
        while (responsePathLength < KSWORD_ARK_TRUST_PATH_MAX_CHARS &&
               response.ntPath[responsePathLength] != L'\0')
        {
            ++responsePathLength;
        }
        const QString responseNtPath =
            responsePathLength < KSWORD_ARK_TRUST_PATH_MAX_CHARS
            ? QString::fromWCharArray(
                response.ntPath,
                static_cast<int>(responsePathLength))
            : QString();
        if (!identityResult.io.ok ||
            response.requestFlags !=
                KSWORD_ARK_IMAGE_SIGNATURE_QUERY_FLAG_MATCH_LOADED_MODULE ||
            response.expectedModuleBase != moduleBase ||
            response.matchedModuleBase != moduleBase ||
            response.loadedModuleStatus != 0 ||
            responseNtPath.compare(ntPath, Qt::CaseSensitive) != 0 ||
            (response.structuralFlags &
                KSWORD_ARK_IMAGE_SIGNATURE_STRUCT_LOADED_NAME_MISMATCH) != 0U ||
            (response.fieldFlags & requiredFields) != requiredFields ||
            response.matchedModuleSize == 0U ||
            response.matchedModuleSize > kDriverModuleDumpHardMaxBytes ||
            (expectedSize != 0U && response.matchedModuleSize != expectedSize) ||
            moduleBase > (std::numeric_limits<std::uint64_t>::max)() -
                static_cast<std::uint64_t>(response.matchedModuleSize))
        {
            technicalDetailOut = QString::fromLatin1(
                "R0 loaded-module identity rejected: io=%1, win32=%2, "
                "expectedBase=0x%3, responseExpected=0x%4, matchedBase=0x%5, "
                "matchedSize=%6, expectedSize=%7, loadedStatus=0x%8, fields=0x%9.")
                .arg(identityResult.io.ok ? 1 : 0)
                .arg(identityResult.io.win32Error)
                .arg(moduleBase, 0, 16)
                .arg(response.expectedModuleBase, 0, 16)
                .arg(response.matchedModuleBase, 0, 16)
                .arg(response.matchedModuleSize)
                .arg(expectedSize)
                .arg(static_cast<unsigned long>(response.loadedModuleStatus), 0, 16)
                .arg(response.fieldFlags, 0, 16);
            return false;
        }
        moduleSizeOut = response.matchedModuleSize;
        return true;
    }

    bool driverModuleDumpValidatePeImage(
        const std::vector<std::uint8_t>& headerBytes,
        const std::uint32_t authoritativeSize,
        QString& technicalDetailOut)
    {
        std::uint16_t dosMagic = 0U;
        std::uint32_t peOffset = 0U;
        if (!driverModuleDumpReadValue(headerBytes, 0U, dosMagic) ||
            !driverModuleDumpReadValue(headerBytes, 0x3CU, peOffset) ||
            dosMagic != 0x5A4DU ||
            peOffset < 0x40U)
        {
            technicalDetailOut = QString::fromLatin1(
                "Loaded image DOS header is invalid (magic=0x%1, e_lfanew=0x%2).")
                .arg(dosMagic, 0, 16)
                .arg(peOffset, 0, 16);
            return false;
        }

        std::uint32_t peSignature = 0U;
        std::uint16_t machine = 0U;
        std::uint16_t sectionCount = 0U;
        std::uint16_t optionalHeaderBytes = 0U;
        const std::size_t fileHeaderOffset = static_cast<std::size_t>(peOffset) + 4U;
        const std::size_t optionalHeaderOffset = fileHeaderOffset + 20U;
        if (!driverModuleDumpReadValue(headerBytes, peOffset, peSignature) ||
            !driverModuleDumpReadValue(headerBytes, fileHeaderOffset, machine) ||
            !driverModuleDumpReadValue(headerBytes, fileHeaderOffset + 2U, sectionCount) ||
            !driverModuleDumpReadValue(headerBytes, fileHeaderOffset + 16U, optionalHeaderBytes) ||
            peSignature != 0x00004550U ||
            machine == 0U ||
            sectionCount == 0U ||
            sectionCount > 96U ||
            optionalHeaderBytes < 64U ||
            optionalHeaderOffset > headerBytes.size() ||
            optionalHeaderBytes > headerBytes.size() - optionalHeaderOffset)
        {
            technicalDetailOut = QString::fromLatin1(
                "Loaded image NT headers are invalid (PE=0x%1, machine=0x%2, "
                "sections=%3, optionalBytes=%4, e_lfanew=0x%5).")
                .arg(peSignature, 0, 16)
                .arg(machine, 0, 16)
                .arg(sectionCount)
                .arg(optionalHeaderBytes)
                .arg(peOffset, 0, 16);
            return false;
        }

        std::uint16_t optionalMagic = 0U;
        std::uint32_t sectionAlignment = 0U;
        std::uint32_t sizeOfImage = 0U;
        std::uint32_t sizeOfHeaders = 0U;
        if (!driverModuleDumpReadValue(headerBytes, optionalHeaderOffset, optionalMagic) ||
            !driverModuleDumpReadValue(headerBytes, optionalHeaderOffset + 32U, sectionAlignment) ||
            !driverModuleDumpReadValue(headerBytes, optionalHeaderOffset + 56U, sizeOfImage) ||
            !driverModuleDumpReadValue(headerBytes, optionalHeaderOffset + 60U, sizeOfHeaders) ||
            (optionalMagic != 0x10BU && optionalMagic != 0x20BU) ||
            sectionAlignment == 0U ||
            (sectionAlignment & (sectionAlignment - 1U)) != 0U ||
            sizeOfHeaders == 0U ||
            sizeOfHeaders > sizeOfImage ||
            sizeOfImage == 0U ||
            sizeOfImage > kDriverModuleDumpHardMaxBytes ||
            sizeOfImage % sectionAlignment != 0U ||
            sizeOfImage != authoritativeSize)
        {
            technicalDetailOut = QString::fromLatin1(
                "Loaded image SizeOfImage cross-check failed (magic=0x%1, "
                "alignment=%2, headers=%3, PE size=%4, R0 module size=%5).")
                .arg(optionalMagic, 0, 16)
                .arg(sectionAlignment)
                .arg(sizeOfHeaders)
                .arg(sizeOfImage)
                .arg(authoritativeSize);
            return false;
        }
        return true;
    }

    bool driverOperationHasUnsafeWin32PathSyntax(
        const QString& pathText,
        const bool allowUnc)
    {
        const QString nativePath =
            QDir::toNativeSeparators(pathText.trimmed());
        if (nativePath.isEmpty() ||
            nativePath.startsWith(QStringLiteral("\\\\?\\")) ||
            nativePath.startsWith(QStringLiteral("\\\\.\\")) ||
            nativePath.startsWith(QStringLiteral("\\??\\")) ||
            nativePath.startsWith(QStringLiteral("\\Device\\"), Qt::CaseInsensitive))
        {
            return true;
        }

        const QFileInfo pathInfo(nativePath);
        if (!pathInfo.isAbsolute())
        {
            return true;
        }

        QString pathWithoutRoot;
        if (nativePath.startsWith(QStringLiteral("\\\\")))
        {
            if (!allowUnc || nativePath.contains(QLatin1Char(':')))
            {
                return true;
            }
            pathWithoutRoot = nativePath.mid(2);
        }
        else
        {
            if (nativePath.size() < 3 ||
                !nativePath.at(0).isLetter() ||
                nativePath.at(1) != QLatin1Char(':') ||
                nativePath.at(2) != QLatin1Char('\\') ||
                nativePath.indexOf(QLatin1Char(':'), 2) >= 0)
            {
                return true;
            }
            pathWithoutRoot = nativePath.mid(2);
        }

        if (pathWithoutRoot.contains(
            QRegularExpression(QStringLiteral(R"([<>:"|?*\x00-\x1F])"))))
        {
            return true;
        }
        const QStringList pathParts =
            QDir::fromNativeSeparators(pathWithoutRoot)
                .split(QLatin1Char('/'), Qt::SkipEmptyParts);
        const QRegularExpression reservedDosNameExpression(
            QStringLiteral(R"(^(CON|PRN|AUX|NUL|CLOCK\$|COM[1-9]|LPT[1-9])$)"),
            QRegularExpression::CaseInsensitiveOption);
        for (const QString& pathPart : pathParts)
        {
            const int extensionSeparator = pathPart.indexOf(QLatin1Char('.'));
            const QString deviceStem =
                (extensionSeparator >= 0
                    ? pathPart.left(extensionSeparator)
                    : pathPart)
                .trimmed();
            if (pathPart.endsWith(QLatin1Char('.')) ||
                pathPart.endsWith(QLatin1Char(' ')) ||
                reservedDosNameExpression.match(deviceStem).hasMatch())
            {
                return true;
            }
        }
        return false;
    }

    QString driverModuleDumpPathIdentityKey(const QString& pathText)
    {
        const QFileInfo pathInfo(pathText);
        const QString canonicalPath = pathInfo.canonicalFilePath();
        const QString identityPath = canonicalPath.isEmpty()
            ? pathInfo.absoluteFilePath()
            : canonicalPath;
        if (identityPath.isEmpty())
        {
            return QString();
        }
        return QDir::toNativeSeparators(
            QDir::cleanPath(QDir::fromNativeSeparators(identityPath)))
            .toCaseFolded();
    }

    QString driverModuleDumpExtendedPath(const QString& pathText)
    {
        QString nativePath = QDir::toNativeSeparators(
            QFileInfo(pathText).absoluteFilePath());
        if (nativePath.startsWith(QStringLiteral("\\\\?\\")))
        {
            return nativePath;
        }
        if (nativePath.startsWith(QStringLiteral("\\\\")))
        {
            return QStringLiteral("\\\\?\\UNC\\") + nativePath.mid(2);
        }
        return QStringLiteral("\\\\?\\") + nativePath;
    }

    // 两种读取共享 PE、身份、文件提交校验；HVM 只接受真实完整的私有窗口字节。
    bool driverModuleDumpReadChunk(
        const ksword::ark::DriverClient& client,
        ksword::ark::DriverHandle& handle,
        const bool useHvm,
        const std::uint64_t address,
        const std::uint32_t length,
        std::vector<std::uint8_t>& bytesOut,
        QString& errorTextOut,
        bool& zeroFilledOut)
    {
        bytesOut.clear();
        zeroFilledOut = false;
        if (useHvm)
        {
            const auto read = ksword::memory_backend::readVirtual(
                ksword::memory_backend::MemoryAccessBackend::Hvm,
                {}, 0U, address, length, true);
            if (!read.ok || read.partial || read.bytesDone != length ||
                static_cast<std::uint64_t>(read.data.size()) != length)
            {
                errorTextOut = read.failureText.isEmpty()
                    ? QStringLiteral("HVM 未完整读取模块分块，已取消导出。")
                    : read.failureText;
                return false;
            }
            const auto* begin = reinterpret_cast<const std::uint8_t*>(
                read.data.constData());
            bytesOut.assign(begin, begin + read.data.size());
            return true;
        }

        const auto read = client.readVirtualMemory(
            0U, address, length,
            KSWORD_ARK_MEMORY_READ_FLAG_KERNEL_ADDRESS |
                KSWORD_ARK_MEMORY_READ_FLAG_ZERO_FILL_UNREADABLE,
            &handle);
        if (!driverModuleDumpValidateRead(
            read, address, length, errorTextOut, zeroFilledOut))
        {
            return false;
        }
        bytesOut = read.data;
        return true;
    }

    // driverModuleDumpToFile：
    // - 作用：校验模块身份后分块读取整个模块映像，写入原子临时文件并无覆盖提交；
    // - 调用方式：只在线程池工作线程调用；
    // - 传入：ntPath/moduleBase 为模块身份；targetPath 为目标文件；useHvm 选择读取后端；
    //         reportBytes（可空）在每写完一块后以“已写字节, 映像总字节”回调，调用方自行节流；
    //         isCanceled（可空）在每块读取前检查，返回 true 时放弃导出（临时文件随析构删除）；
    // - 传出：导出结果；取消时 error 为 Canceled。
    DriverModuleDumpResult driverModuleDumpToFile(
        const QString& ntPath,
        const std::uint64_t moduleBase,
        const QString& targetPath,
        const bool useHvm,
        const std::function<void(std::uint64_t, std::uint64_t)>& reportBytes = {},
        const std::function<bool()>& isCanceled = {})
    {
        DriverModuleDumpResult dumpResult;
        dumpResult.targetPath = QFileInfo(targetPath).absoluteFilePath();
        dumpResult.moduleBase = moduleBase;
        if (moduleBase == 0U ||
            ntPath.isEmpty() ||
            dumpResult.targetPath.isEmpty() ||
            driverOperationHasUnsafeWin32PathSyntax(
                dumpResult.targetPath,
                true))
        {
            dumpResult.error = DriverModuleDumpError::InvalidTarget;
            dumpResult.technicalDetail = QString::fromLatin1("Module dump parameters are invalid.");
            return dumpResult;
        }
        if (QFileInfo::exists(dumpResult.targetPath))
        {
            dumpResult.error = DriverModuleDumpError::TargetExists;
            dumpResult.win32Error = ERROR_FILE_EXISTS;
            dumpResult.technicalDetail = QString::fromLatin1(
                "The destination already exists; overwrite is forbidden.");
            return dumpResult;
        }

        const ksword::ark::DriverClient driverClient;
        std::uint32_t moduleSize = 0U;
        if (!driverModuleDumpQueryIdentity(
            driverClient,
            ntPath,
            moduleBase,
            0U,
            moduleSize,
            dumpResult.technicalDetail))
        {
            dumpResult.error = DriverModuleDumpError::IdentityCheck;
            return dumpResult;
        }
        dumpResult.moduleSize = moduleSize;

        ksword::ark::DriverHandle driverHandle = driverClient.open();
        if (!driverHandle.isValid())
        {
            dumpResult.error = DriverModuleDumpError::DeviceOpen;
            dumpResult.win32Error = ::GetLastError();
            dumpResult.technicalDetail = QString::fromLatin1(
                "Opening the KswordARK R0 control device failed.");
            return dumpResult;
        }

        const std::uint32_t headerBytesToRead =
            std::min<std::uint32_t>(moduleSize, kDriverModuleDumpHeaderProbeBytes);
        if (headerBytesToRead < 256U)
        {
            dumpResult.error = DriverModuleDumpError::PeValidation;
            dumpResult.technicalDetail = QString::fromLatin1(
                "The authoritative module image size is too small for a PE image.");
            return dumpResult;
        }
        std::vector<std::uint8_t> headerBytes;
        bool headerReadZeroFilled = false;
        if (!driverModuleDumpReadChunk(
            driverClient, driverHandle, useHvm,
            moduleBase,
            headerBytesToRead,
            headerBytes,
            dumpResult.technicalDetail,
            headerReadZeroFilled))
        {
            dumpResult.error = DriverModuleDumpError::MemoryRead;
            return dumpResult;
        }
        if (headerReadZeroFilled)
        {
            ++dumpResult.zeroFilledChunkCount;
        }
        if (!driverModuleDumpValidatePeImage(
            headerBytes,
            moduleSize,
            dumpResult.technicalDetail))
        {
            dumpResult.error = DriverModuleDumpError::PeValidation;
            return dumpResult;
        }

        const QFileInfo targetInfo(dumpResult.targetPath);
        QDir targetDirectory = targetInfo.dir();
        if (!targetDirectory.exists())
        {
            dumpResult.error = DriverModuleDumpError::DestinationDirectory;
            dumpResult.win32Error = ERROR_PATH_NOT_FOUND;
            dumpResult.technicalDetail = QString::fromLatin1(
                "The destination directory does not exist.");
            return dumpResult;
        }
        DriverModuleDumpFile temporaryFile;
        if (!temporaryFile.create(dumpResult.targetPath))
        {
            dumpResult.error =
                temporaryFile.error() == DriverModuleDumpFileError::TargetExists
                ? DriverModuleDumpError::TargetExists
                : DriverModuleDumpError::TemporaryFileCreate;
            dumpResult.win32Error = temporaryFile.win32Error();
            dumpResult.technicalDetail = temporaryFile.technicalDetail();
            return dumpResult;
        }

        const auto writeChunk =
            [&temporaryFile, &dumpResult](const std::vector<std::uint8_t>& bytes) -> bool
            {
                if (!temporaryFile.write(bytes.data(), bytes.size()))
                {
                    dumpResult.error = DriverModuleDumpError::TemporaryFileWrite;
                    dumpResult.win32Error = temporaryFile.win32Error();
                    dumpResult.technicalDetail = temporaryFile.technicalDetail();
                    return false;
                }
                return true;
            };
        if (!writeChunk(headerBytes))
        {
            return dumpResult;
        }

        // 头部已写入：先报告一次进度，让界面从“总量未知”切换为字节比例。
        std::uint64_t offset = headerBytesToRead;
        if (reportBytes)
        {
            reportBytes(offset, moduleSize);
        }
        while (offset < moduleSize)
        {
            // 每块读取前检查取消；已提交的内容只在临时文件中，返回后由析构删除。
            if (isCanceled && isCanceled())
            {
                dumpResult.error = DriverModuleDumpError::Canceled;
                return dumpResult;
            }
            const std::uint32_t chunkBytes = static_cast<std::uint32_t>(
                std::min<std::uint64_t>(
                    KSWORD_ARK_MEMORY_READ_MAX_BYTES,
                    static_cast<std::uint64_t>(moduleSize) - offset));
            const std::uint64_t chunkAddress = moduleBase + offset;
            std::vector<std::uint8_t> chunkData;
            bool readZeroFilled = false;
            if (!driverModuleDumpReadChunk(
                driverClient, driverHandle, useHvm,
                chunkAddress,
                chunkBytes,
                chunkData,
                dumpResult.technicalDetail,
                readZeroFilled))
            {
                dumpResult.error = DriverModuleDumpError::MemoryRead;
                return dumpResult;
            }
            if (readZeroFilled)
            {
                ++dumpResult.zeroFilledChunkCount;
            }
            if (!writeChunk(chunkData))
            {
                return dumpResult;
            }
            offset += chunkBytes;
            // 本块已写入临时文件：报告累计字节数（节流由调用方负责）。
            if (reportBytes)
            {
                reportBytes(offset, moduleSize);
            }
        }

        std::uint32_t finalModuleSize = 0U;
        if (!driverModuleDumpQueryIdentity(
            driverClient,
            ntPath,
            moduleBase,
            moduleSize,
            finalModuleSize,
            dumpResult.technicalDetail))
        {
            dumpResult.error = DriverModuleDumpError::IdentityCheck;
            dumpResult.technicalDetail.prepend(QString::fromLatin1(
                "Final loaded-module identity check failed. "));
            return dumpResult;
        }
        if (!temporaryFile.commit(moduleSize))
        {
            switch (temporaryFile.error())
            {
            case DriverModuleDumpFileError::Flush:
                dumpResult.error = DriverModuleDumpError::TemporaryFileFlush;
                break;
            case DriverModuleDumpFileError::TargetExists:
                dumpResult.error = DriverModuleDumpError::TargetExists;
                break;
            case DriverModuleDumpFileError::Commit:
            default:
                dumpResult.error = DriverModuleDumpError::AtomicCommit;
                break;
            }
            dumpResult.win32Error = temporaryFile.win32Error();
            dumpResult.technicalDetail = temporaryFile.technicalDetail();
            return dumpResult;
        }

        dumpResult.ok = true;
        return dumpResult;
    }

    enum class DriverScCleanupStage : std::uint32_t
    {
        TargetValidation = 0U,
        PreflightConfig,
        PreflightSharing,
        StopRequest,
        StopWait,
        PostflightConfig,
        PostflightSharing,
        ServiceDelete,
        FileDelete,
        Complete
    };

    struct DriverScCleanupResult
    {
        DriverScCleanupStage stage = DriverScCleanupStage::TargetValidation;
        bool ok = false;
        bool stopReached = false;
        bool serviceDeleted = false;
        bool fileDeletedOrMissing = false;
        bool fileWasMissing = false;
        std::uint32_t win32Error = 0U;
        std::uint32_t finalServiceState = 0U;
        QString normalizedPath;
        QString technicalDetail;
        QStringList sharedServiceNames;
    };

    struct DriverScCleanupFileIdentity
    {
        bool exists = false;
        std::uint32_t volumeSerialNumber = 0U;
        std::uint32_t fileIndexHigh = 0U;
        std::uint32_t fileIndexLow = 0U;
        QString finalPath;
    };

    QString driverScCleanupStageText(const DriverScCleanupStage stage)
    {
        switch (stage)
        {
        case DriverScCleanupStage::TargetValidation:
            return driverText(
                "driver.cleanup.stage.target_validation",
                QStringLiteral("目标校验"));
        case DriverScCleanupStage::PreflightConfig:
            return driverText(
                "driver.cleanup.stage.preflight_config",
                QStringLiteral("停止前服务配置复核"));
        case DriverScCleanupStage::PreflightSharing:
            return driverText(
                "driver.cleanup.stage.preflight_sharing",
                QStringLiteral("停止前共享路径复核"));
        case DriverScCleanupStage::StopRequest:
            return driverText(
                "driver.cleanup.stage.stop_request",
                QStringLiteral("SCM 停止请求"));
        case DriverScCleanupStage::StopWait:
            return driverText(
                "driver.cleanup.stage.stop_wait",
                QStringLiteral("等待 SERVICE_STOPPED"));
        case DriverScCleanupStage::PostflightConfig:
            return driverText(
                "driver.cleanup.stage.postflight_config",
                QStringLiteral("停止后服务配置复核"));
        case DriverScCleanupStage::PostflightSharing:
            return driverText(
                "driver.cleanup.stage.postflight_sharing",
                QStringLiteral("停止后共享路径复核"));
        case DriverScCleanupStage::ServiceDelete:
            return driverText(
                "driver.cleanup.stage.service_delete",
                QStringLiteral("删除服务注册"));
        case DriverScCleanupStage::FileDelete:
            return driverText(
                "driver.cleanup.stage.file_delete",
                QStringLiteral("删除驱动文件"));
        case DriverScCleanupStage::Complete:
            return driverText(
                "driver.cleanup.stage.complete",
                QStringLiteral("完成"));
        default:
            return driverText(
                "driver.cleanup.stage.unknown",
                QStringLiteral("未知阶段"));
        }
    }

    QString driverScCleanupWindowsDirectory()
    {
        std::vector<wchar_t> pathBuffer(32768U, L'\0');
        const UINT pathLength = ::GetWindowsDirectoryW(
            pathBuffer.data(),
            static_cast<UINT>(pathBuffer.size()));
        if (pathLength == 0U ||
            pathLength >= static_cast<UINT>(pathBuffer.size()))
        {
            return QString();
        }
        return QDir::toNativeSeparators(
            QString::fromWCharArray(pathBuffer.data(), static_cast<int>(pathLength)));
    }

    QString driverScCleanupNormalizePath(const QString& rawPathText)
    {
        QString pathText =
            ks::online_scan::normalizeKernelImagePathForUpload(rawPathText).trimmed();
        if (pathText.isEmpty() ||
            pathText.compare(QStringLiteral("<unknown>"), Qt::CaseInsensitive) == 0)
        {
            return QString();
        }

        pathText = QDir::toNativeSeparators(pathText);
        if (QFileInfo(pathText).isRelative())
        {
            const QString portablePath = QDir::fromNativeSeparators(pathText);
            if (!portablePath.startsWith(
                QStringLiteral("System32/"),
                Qt::CaseInsensitive))
            {
                return QString();
            }

            const QString windowsDirectory = driverScCleanupWindowsDirectory();
            if (windowsDirectory.isEmpty())
            {
                return QString();
            }
            pathText = QDir::toNativeSeparators(
                windowsDirectory + QLatin1Char('/') + portablePath);
        }

        pathText = QDir::toNativeSeparators(
            QDir::cleanPath(QDir::fromNativeSeparators(pathText)));
        const QFileInfo pathInfo(pathText);
        if (!pathInfo.isAbsolute() ||
            pathInfo.suffix().compare(QStringLiteral("sys"), Qt::CaseInsensitive) != 0 ||
            (pathInfo.exists() && !pathInfo.isFile()))
        {
            return QString();
        }
        const QString absolutePath =
            QDir::toNativeSeparators(pathInfo.absoluteFilePath());
        if (driverOperationHasUnsafeWin32PathSyntax(absolutePath, false))
        {
            return QString();
        }
        return absolutePath;
    }

    QString driverScCleanupPathIdentityKey(const QString& normalizedPath)
    {
        const QFileInfo pathInfo(normalizedPath);
        const QString canonicalPath = pathInfo.canonicalFilePath();
        const QString identityPath =
            canonicalPath.isEmpty() ? normalizedPath : canonicalPath;
        return QDir::toNativeSeparators(
            QDir::cleanPath(QDir::fromNativeSeparators(identityPath)))
            .toCaseFolded();
    }

    bool driverScCleanupQueryFileIdentity(
        const QString& normalizedPath,
        const DWORD desiredAccess,
        DriverScCleanupFileIdentity& identityOut,
        HANDLE* const handleOut,
        std::uint32_t& win32ErrorOut,
        QString& technicalDetailOut)
    {
        identityOut = DriverScCleanupFileIdentity{};
        win32ErrorOut = ERROR_SUCCESS;
        if (handleOut != nullptr)
        {
            *handleOut = INVALID_HANDLE_VALUE;
        }

        if (driverOperationHasUnsafeWin32PathSyntax(normalizedPath, false))
        {
            win32ErrorOut = ERROR_INVALID_NAME;
            technicalDetailOut = QString::fromLatin1(
                "The driver path contains unsafe Win32 path syntax.");
            return false;
        }

        const QString extendedPath =
            driverModuleDumpExtendedPath(normalizedPath);
        HANDLE fileHandle = ::CreateFileW(
            reinterpret_cast<LPCWSTR>(extendedPath.utf16()),
            desiredAccess,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            nullptr,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr);
        if (fileHandle == INVALID_HANDLE_VALUE)
        {
            const DWORD openError = ::GetLastError();
            if (openError == ERROR_FILE_NOT_FOUND ||
                openError == ERROR_PATH_NOT_FOUND)
            {
                return true;
            }
            win32ErrorOut = openError;
            technicalDetailOut = QString::fromLatin1(
                "Opening the driver path for identity verification failed.");
            return false;
        }

        BY_HANDLE_FILE_INFORMATION fileInformation{};
        if (!::GetFileInformationByHandle(fileHandle, &fileInformation))
        {
            win32ErrorOut = ::GetLastError();
            technicalDetailOut = QString::fromLatin1(
                "GetFileInformationByHandle failed for the driver path.");
            ::CloseHandle(fileHandle);
            return false;
        }
        if ((fileInformation.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U)
        {
            win32ErrorOut = ERROR_REPARSE_POINT_ENCOUNTERED;
            technicalDetailOut = QString::fromLatin1(
                "The driver path ends at a reparse point; cleanup was refused.");
            ::CloseHandle(fileHandle);
            return false;
        }

        std::vector<wchar_t> finalPathBuffer(32768U, L'\0');
        const DWORD finalPathLength = ::GetFinalPathNameByHandleW(
            fileHandle,
            finalPathBuffer.data(),
            static_cast<DWORD>(finalPathBuffer.size()),
            FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
        if (finalPathLength == 0U ||
            finalPathLength >= static_cast<DWORD>(finalPathBuffer.size()))
        {
            win32ErrorOut = finalPathLength == 0U
                ? ::GetLastError()
                : ERROR_INSUFFICIENT_BUFFER;
            technicalDetailOut = QString::fromLatin1(
                "GetFinalPathNameByHandleW failed for the driver path.");
            ::CloseHandle(fileHandle);
            return false;
        }

        identityOut.exists = true;
        identityOut.volumeSerialNumber = fileInformation.dwVolumeSerialNumber;
        identityOut.fileIndexHigh = fileInformation.nFileIndexHigh;
        identityOut.fileIndexLow = fileInformation.nFileIndexLow;
        identityOut.finalPath = QDir::toNativeSeparators(
            QString::fromWCharArray(
                finalPathBuffer.data(),
                static_cast<int>(finalPathLength)));
        if (handleOut != nullptr)
        {
            *handleOut = fileHandle;
        }
        else
        {
            ::CloseHandle(fileHandle);
        }
        return true;
    }

    bool driverScCleanupSameFileIdentity(
        const DriverScCleanupFileIdentity& left,
        const DriverScCleanupFileIdentity& right)
    {
        if (left.exists != right.exists)
        {
            return false;
        }
        if (!left.exists)
        {
            return true;
        }
        return left.volumeSerialNumber == right.volumeSerialNumber &&
            left.fileIndexHigh == right.fileIndexHigh &&
            left.fileIndexLow == right.fileIndexLow &&
            left.finalPath.compare(right.finalPath, Qt::CaseInsensitive) == 0;
    }

    bool driverScCleanupValidateLiveTarget(
        const std::wstring& serviceName,
        const QString& expectedNormalizedPath,
        const bool afterStop,
        DriverScCleanupResult& result)
    {
        result.stage = afterStop
            ? DriverScCleanupStage::PostflightConfig
            : DriverScCleanupStage::PreflightConfig;

        ks::service::ServiceRecord liveRecord;
        std::string serviceErrorText;
        std::uint32_t serviceErrorCode = 0U;
        if (!ks::service::QueryServiceRecord(
            serviceName,
            &liveRecord,
            &serviceErrorText,
            &serviceErrorCode))
        {
            result.win32Error = serviceErrorCode;
            result.technicalDetail = QString::fromUtf8(serviceErrorText.c_str());
            return false;
        }
        if (!liveRecord.hasConfig ||
            (liveRecord.config.serviceType & SERVICE_DRIVER) == 0U)
        {
            result.win32Error = ERROR_INVALID_DATA;
            result.technicalDetail = QString::fromLatin1(
                "The live SCM record is not a queryable driver service.");
            return false;
        }
        if (afterStop &&
            (!liveRecord.hasStatus ||
             liveRecord.status.currentState != SERVICE_STOPPED))
        {
            result.win32Error = ERROR_BUSY;
            result.finalServiceState = liveRecord.hasStatus
                ? liveRecord.status.currentState
                : 0U;
            result.technicalDetail = QString::fromLatin1(
                "The live SCM service state is no longer SERVICE_STOPPED (hasStatus=%1, currentState=%2).")
                .arg(liveRecord.hasStatus ? 1 : 0)
                .arg(result.finalServiceState);
            return false;
        }

        const QString currentPath = driverScCleanupNormalizePath(
            QString::fromStdWString(liveRecord.config.binaryPath));
        if (currentPath.isEmpty())
        {
            result.win32Error = ERROR_INVALID_DATA;
            result.technicalDetail = QString::fromLatin1(
                "The live SCM ImagePath is empty, relative, non-.sys, or otherwise unsafe.");
            return false;
        }
        if (currentPath.compare(expectedNormalizedPath, Qt::CaseInsensitive) != 0)
        {
            result.win32Error = ERROR_INVALID_DATA;
            result.technicalDetail = QString::fromLatin1(
                "The live SCM ImagePath changed after confirmation (expected=%1, current=%2).")
                .arg(expectedNormalizedPath, currentPath);
            return false;
        }
        result.normalizedPath = currentPath;

        result.stage = afterStop
            ? DriverScCleanupStage::PostflightSharing
            : DriverScCleanupStage::PreflightSharing;
        std::vector<ks::service::ServiceRecord> serviceRecords;
        std::string enumerationErrorText;
        std::uint32_t enumerationErrorCode = 0U;
        if (!ks::service::EnumerateServiceRecords(
            SERVICE_DRIVER,
            SERVICE_STATE_ALL,
            &serviceRecords,
            &enumerationErrorText,
            &enumerationErrorCode))
        {
            result.win32Error = enumerationErrorCode;
            result.technicalDetail = QString::fromUtf8(enumerationErrorText.c_str());
            return false;
        }

        const QString expectedPathKey =
            driverScCleanupPathIdentityKey(expectedNormalizedPath);
        if (expectedPathKey.isEmpty())
        {
            result.win32Error = ERROR_INVALID_DATA;
            result.technicalDetail = QString::fromLatin1(
                "The confirmed driver path has no stable comparison key.");
            return false;
        }
        DriverScCleanupFileIdentity expectedFileIdentity;
        std::uint32_t identityError = ERROR_SUCCESS;
        QString identityDetail;
        if (!driverScCleanupQueryFileIdentity(
            expectedNormalizedPath,
            FILE_READ_ATTRIBUTES,
            expectedFileIdentity,
            nullptr,
            identityError,
            identityDetail))
        {
            result.win32Error = identityError;
            result.technicalDetail = identityDetail;
            return false;
        }

        const QString serviceNameText = QString::fromStdWString(serviceName);
        QStringList sharedServiceNames;
        for (const ks::service::ServiceRecord& serviceRecord : serviceRecords)
        {
            const QString candidateServiceName =
                QString::fromStdWString(serviceRecord.serviceName).trimmed();
            if (candidateServiceName.compare(
                serviceNameText,
                Qt::CaseInsensitive) == 0)
            {
                continue;
            }
            if (!serviceRecord.hasConfig)
            {
                result.win32Error = ERROR_ACCESS_DENIED;
                result.technicalDetail = QString::fromLatin1(
                    "The driver target cannot be proven unshared because SCM config "
                    "is unavailable for service %1: %2")
                    .arg(
                        candidateServiceName,
                        QString::fromUtf8(serviceRecord.configErrorText.c_str()));
                return false;
            }

            const QString rawCandidatePath =
                QString::fromStdWString(serviceRecord.config.binaryPath).trimmed();
            if (rawCandidatePath.isEmpty())
            {
                continue;
            }
            const QString candidatePath =
                driverScCleanupNormalizePath(rawCandidatePath);
            if (candidatePath.isEmpty())
            {
                result.win32Error = ERROR_INVALID_DATA;
                result.technicalDetail = QString::fromLatin1(
                    "The driver target cannot be proven unshared because service %1 "
                    "has an unresolvable ImagePath: %2")
                    .arg(candidateServiceName, rawCandidatePath);
                return false;
            }
            DriverScCleanupFileIdentity candidateFileIdentity;
            identityError = ERROR_SUCCESS;
            identityDetail.clear();
            if (!driverScCleanupQueryFileIdentity(
                candidatePath,
                FILE_READ_ATTRIBUTES,
                candidateFileIdentity,
                nullptr,
                identityError,
                identityDetail))
            {
                result.win32Error = identityError;
                result.technicalDetail = QString::fromLatin1(
                    "The driver target cannot be proven unshared because the file identity for service %1 could not be queried.")
                    .arg(candidateServiceName);
                return false;
            }
            const bool sameExistingFile =
                expectedFileIdentity.exists &&
                candidateFileIdentity.exists &&
                expectedFileIdentity.volumeSerialNumber ==
                    candidateFileIdentity.volumeSerialNumber &&
                expectedFileIdentity.fileIndexHigh ==
                    candidateFileIdentity.fileIndexHigh &&
                expectedFileIdentity.fileIndexLow ==
                    candidateFileIdentity.fileIndexLow;
            if (driverScCleanupPathIdentityKey(candidatePath) == expectedPathKey ||
                sameExistingFile)
            {
                sharedServiceNames.push_back(candidateServiceName);
            }
        }
        if (!sharedServiceNames.isEmpty())
        {
            sharedServiceNames.sort(Qt::CaseInsensitive);
            result.sharedServiceNames = sharedServiceNames;
            result.win32Error = ERROR_SHARING_VIOLATION;
            result.technicalDetail = QString::fromLatin1(
                "The same driver file is referenced by other SCM services: %1")
                .arg(sharedServiceNames.join(QStringLiteral(", ")));
            return false;
        }
        return true;
    }

    DriverScCleanupResult driverScUnloadAndCleanup(
        const QString& serviceNameText,
        const QString& expectedNormalizedPath)
    {
        DriverScCleanupResult result;
        result.normalizedPath =
            driverScCleanupNormalizePath(expectedNormalizedPath);
        if (serviceNameText.trimmed().isEmpty() ||
            result.normalizedPath.isEmpty() ||
            result.normalizedPath.compare(
                expectedNormalizedPath,
                Qt::CaseInsensitive) != 0)
        {
            result.win32Error = ERROR_INVALID_PARAMETER;
            result.technicalDetail = QString::fromLatin1(
                "The immutable service name or confirmed driver path is invalid.");
            return result;
        }

        const std::wstring serviceName = toWideString(serviceNameText);
        if (!driverScCleanupValidateLiveTarget(
            serviceName,
            result.normalizedPath,
            false,
            result))
        {
            return result;
        }

        DriverScCleanupFileIdentity confirmedFileIdentity;
        std::uint32_t fileIdentityError = ERROR_SUCCESS;
        QString fileIdentityDetail;
        if (!driverScCleanupQueryFileIdentity(
            result.normalizedPath,
            FILE_READ_ATTRIBUTES,
            confirmedFileIdentity,
            nullptr,
            fileIdentityError,
            fileIdentityDetail))
        {
            result.stage = DriverScCleanupStage::PreflightConfig;
            result.win32Error = fileIdentityError;
            result.technicalDetail = fileIdentityDetail;
            return result;
        }

        result.stage = DriverScCleanupStage::StopRequest;
        ks::service::ServiceStatus finalStatus{};
        std::string stopErrorText;
        std::uint32_t stopErrorCode = 0U;
        const bool stopOk = ks::service::StopServiceByName(
            serviceName,
            10000U,
            SERVICE_STOPPED,
            &finalStatus,
            &stopErrorText,
            &stopErrorCode);
        result.finalServiceState = finalStatus.currentState;
        if (!stopOk)
        {
            result.win32Error = stopErrorCode;
            result.technicalDetail = QString::fromUtf8(stopErrorText.c_str());
            return result;
        }
        if (finalStatus.currentState != SERVICE_STOPPED)
        {
            result.stage = DriverScCleanupStage::StopWait;
            result.win32Error = ERROR_TIMEOUT;
            result.technicalDetail = QString::fromLatin1(
                "StopServiceByName returned without reaching SERVICE_STOPPED "
                "(finalState=%1).")
                .arg(finalStatus.currentState);
            return result;
        }
        result.stopReached = true;

        if (!driverScCleanupValidateLiveTarget(
            serviceName,
            result.normalizedPath,
            true,
            result))
        {
            return result;
        }

        DriverScCleanupFileIdentity postStopFileIdentity;
        fileIdentityError = ERROR_SUCCESS;
        fileIdentityDetail.clear();
        if (!driverScCleanupQueryFileIdentity(
            result.normalizedPath,
            FILE_READ_ATTRIBUTES,
            postStopFileIdentity,
            nullptr,
            fileIdentityError,
            fileIdentityDetail))
        {
            result.stage = DriverScCleanupStage::PostflightConfig;
            result.win32Error = fileIdentityError;
            result.technicalDetail = fileIdentityDetail;
            return result;
        }
        if (postStopFileIdentity.exists &&
            !driverScCleanupSameFileIdentity(
                confirmedFileIdentity,
                postStopFileIdentity))
        {
            result.stage = DriverScCleanupStage::PostflightConfig;
            result.win32Error = ERROR_FILE_INVALID;
            result.technicalDetail = QString::fromLatin1(
                "The driver file identity changed while the service was stopping.");
            return result;
        }
        confirmedFileIdentity = postStopFileIdentity;

        // 把状态、配置路径和共享引用的最终复核尽量贴近 DeleteService，
        // 避免 STOPPED 后被其它进程重新启动或重新绑定路径时继续清理。
        if (!driverScCleanupValidateLiveTarget(
            serviceName,
            result.normalizedPath,
            true,
            result))
        {
            return result;
        }
        DriverScCleanupFileIdentity deleteGateFileIdentity;
        fileIdentityError = ERROR_SUCCESS;
        fileIdentityDetail.clear();
        if (!driverScCleanupQueryFileIdentity(
            result.normalizedPath,
            FILE_READ_ATTRIBUTES,
            deleteGateFileIdentity,
            nullptr,
            fileIdentityError,
            fileIdentityDetail))
        {
            result.stage = DriverScCleanupStage::PostflightConfig;
            result.win32Error = fileIdentityError;
            result.technicalDetail = fileIdentityDetail;
            return result;
        }
        if (deleteGateFileIdentity.exists &&
            !driverScCleanupSameFileIdentity(
                confirmedFileIdentity,
                deleteGateFileIdentity))
        {
            result.stage = DriverScCleanupStage::PostflightConfig;
            result.win32Error = ERROR_FILE_INVALID;
            result.technicalDetail = QString::fromLatin1(
                "The driver file identity changed immediately before service deletion.");
            return result;
        }
        confirmedFileIdentity = deleteGateFileIdentity;

        result.stage = DriverScCleanupStage::ServiceDelete;
        std::string deleteServiceErrorText;
        std::uint32_t deleteServiceErrorCode = 0U;
        if (!ks::service::DeleteServiceByName(
            serviceName,
            false,
            0U,
            &deleteServiceErrorText,
            &deleteServiceErrorCode))
        {
            result.win32Error = deleteServiceErrorCode;
            result.technicalDetail =
                QString::fromUtf8(deleteServiceErrorText.c_str());
            return result;
        }
        result.finalServiceState = SERVICE_STOPPED;
        result.serviceDeleted = true;

        result.stage = DriverScCleanupStage::FileDelete;
        DriverScCleanupFileIdentity deleteFileIdentity;
        HANDLE deleteFileHandle = INVALID_HANDLE_VALUE;
        fileIdentityError = ERROR_SUCCESS;
        fileIdentityDetail.clear();
        if (!driverScCleanupQueryFileIdentity(
            result.normalizedPath,
            DELETE | FILE_READ_ATTRIBUTES,
            deleteFileIdentity,
            &deleteFileHandle,
            fileIdentityError,
            fileIdentityDetail))
        {
            result.win32Error = fileIdentityError;
            result.technicalDetail = fileIdentityDetail;
            return result;
        }
        if (!deleteFileIdentity.exists)
        {
            result.fileWasMissing = true;
        }
        else
        {
            if (!driverScCleanupSameFileIdentity(
                confirmedFileIdentity,
                deleteFileIdentity))
            {
                ::CloseHandle(deleteFileHandle);
                result.win32Error = ERROR_FILE_INVALID;
                result.technicalDetail = QString::fromLatin1(
                    "The driver path now refers to a different file; deletion was refused.");
                return result;
            }

            FILE_DISPOSITION_INFO dispositionInformation{};
            dispositionInformation.DeleteFile = TRUE;
            if (!::SetFileInformationByHandle(
                deleteFileHandle,
                FileDispositionInfo,
                &dispositionInformation,
                sizeof(dispositionInformation)))
            {
                result.win32Error = ::GetLastError();
                result.technicalDetail = QString::fromLatin1(
                    "Deleting the identity-verified driver file failed after the service registration was deleted.");
                ::CloseHandle(deleteFileHandle);
                return result;
            }
            ::CloseHandle(deleteFileHandle);
        }
        result.fileDeletedOrMissing = true;
        result.stage = DriverScCleanupStage::Complete;
        result.ok = true;
        result.win32Error = ERROR_SUCCESS;
        result.technicalDetail.clear();
        return result;
    }

    // DriverDock 后台刷新/SCM 操作的实例级状态属性名：
    // - 作用：服务列表刷新、模块列表刷新与挂载/卸载/删除都改为线程池执行后，
    //   需要按 DriverDock 实例记录“最新一次请求票据”和“SCM 操作进行中”标记；
    // - 承载方式：不新增 DriverDock 头文件成员，改用 QObject 动态属性，随实例析构自动释放；
    // - 线程约束：只在 UI 线程读写（请求下发与结果回投都发生在 UI 线程），无需额外加锁。
    constexpr const char* kDriverServiceRefreshTicketProperty = "kswordDriverServiceRefreshTicket";
    constexpr const char* kLoadedModuleRefreshTicketProperty = "kswordLoadedModuleRefreshTicket";
    constexpr const char* kDriverServiceControlBusyProperty = "kswordDriverServiceControlBusy";

    quint64 allocateDriverDockRefreshTicket(
        QObject* ticketOwnerObject,
        const char* ticketPropertyName)
    {
        // allocateDriverDockRefreshTicket：
        // - 入参：承载票据的 DriverDock 实例、动态属性名；
        // - 处理：在 UI 线程把票据自增一次并写回动态属性；
        // - 返回：本次后台请求应携带的票据值。
        if (ticketOwnerObject == nullptr)
        {
            return 0U;
        }
        const quint64 nextTicketValue =
            static_cast<quint64>(ticketOwnerObject->property(ticketPropertyName).toULongLong()) + 1U;
        ticketOwnerObject->setProperty(ticketPropertyName, QVariant::fromValue(nextTicketValue));
        return nextTicketValue;
    }

    bool isDriverDockRefreshTicketCurrent(
        const QObject* ticketOwnerObject,
        const char* ticketPropertyName,
        const quint64 requestTicketValue)
    {
        // isDriverDockRefreshTicketCurrent：
        // - 入参：承载票据的 DriverDock 实例、动态属性名、后台任务携带的请求票据；
        // - 处理：与动态属性里的最新票据比较，识别已被新请求取代的旧结果；
        // - 返回：true 表示结果仍然有效，false 表示应直接丢弃。
        if (ticketOwnerObject == nullptr)
        {
            return false;
        }
        return static_cast<quint64>(
            ticketOwnerObject->property(ticketPropertyName).toULongLong()) == requestTicketValue;
    }

    bool tryBeginDriverServiceControlOperation(QObject* controlOwnerObject)
    {
        // tryBeginDriverServiceControlOperation：
        // - 入参：发起挂载/卸载/删除的 DriverDock 实例；
        // - 处理：检查并置位“SCM 操作进行中”标记，避免同一目标服务被并发下发多次控制请求；
        // - 返回：true 表示本次请求可以下发，false 表示已有同类操作在跑。
        if (controlOwnerObject == nullptr)
        {
            return false;
        }
        if (controlOwnerObject->property(kDriverServiceControlBusyProperty).toBool())
        {
            return false;
        }
        controlOwnerObject->setProperty(kDriverServiceControlBusyProperty, true);
        return true;
    }

    void endDriverServiceControlOperation(QObject* controlOwnerObject)
    {
        // endDriverServiceControlOperation：
        // - 入参：发起挂载/卸载/删除的 DriverDock 实例；
        // - 处理：清除“SCM 操作进行中”标记，允许下一次控制请求；
        // - 返回：无。
        if (controlOwnerObject == nullptr)
        {
            return;
        }
        controlOwnerObject->setProperty(kDriverServiceControlBusyProperty, false);
    }

    // isDriverServiceControlBusy：
    // - 入参：发起挂载/卸载/注册/删除的 DriverDock 实例；
    // - 处理：只读取“SCM 操作进行中”标记，不置位；弹确认框前先用它判断，忙时不让用户白确认一次；
    // - 返回：true 表示已有服务控制操作在进行。
    bool isDriverServiceControlBusy(const QObject* controlOwnerObject)
    {
        if (controlOwnerObject == nullptr)
        {
            return false;
        }
        return controlOwnerObject->property(kDriverServiceControlBusyProperty).toBool();
    }

    void setDriverServiceControlButtonsEnabled(
        QPushButton* loadDriverButton,
        QPushButton* unloadDriverButton,
        QPushButton* deleteServiceButton,
        const bool enabledState,
        QPushButton* registerOrUpdateButton,
        QPushButton* refreshStateButton)
    {
        // setDriverServiceControlButtonsEnabled：
        // - 入参：挂载/卸载/删除三个按钮指针与目标可用状态；
        // - 处理：逐个判空后设置 enabled，让后台 SCM 操作期间的“进行中”状态对用户可见；
        // - 返回：无。
        if (registerOrUpdateButton != nullptr) { registerOrUpdateButton->setEnabled(enabledState); }
        if (refreshStateButton != nullptr) { refreshStateButton->setEnabled(enabledState); }
        if (loadDriverButton != nullptr)
        {
            loadDriverButton->setEnabled(enabledState);
        }
        if (unloadDriverButton != nullptr)
        {
            unloadDriverButton->setEnabled(enabledState);
        }
        if (deleteServiceButton != nullptr)
        {
            deleteServiceButton->setEnabled(enabledState);
        }
    }

}

void DriverDock::refreshDriverServiceRecords()
{
    // 驱动服务列表刷新：
    // - 入参：无；过滤条件仍由服务表自身的过滤器承担；
    // - 处理：SCM 全量枚举与逐条 QueryServiceConfig 搬到线程池执行，UI 线程只负责结果落地；
    // - 返回：无返回值；结果通过服务表与概览状态标签体现，过期票据的快照会被丢弃。
    const QPointer<DriverDock> guardThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("driver-service-record-refresh"),
        { m_serviceTable, m_moduleTable },
        [guardThis]()
        {
            if (!guardThis.isNull())
            {
                guardThis->refreshDriverServiceRecords();
            }
        }))
    {
        return;
    }

    kLogEvent refreshEvent;
    info << refreshEvent
        << driverText("driver.log.refresh_services_start", QStringLiteral("[DriverDock] 开始刷新驱动服务列表。"))
        << eol;

    // 服务页进度行：SCM 枚举的总数事先未知，显示忙碌状态与用时；
    // 多次刷新复用同一行，最新一次请求的结果落地（成功或失败）时结束。
    ks::ui::InlineProgressStrip* const serviceStrip = ensureDriverPageProgressStrip(
        m_serviceRefreshStrip, m_servicePage, m_serviceLayout, m_overviewToolLayout);
    if (serviceStrip != nullptr)
    {
        serviceStrip->start(driverText(
            "driver.service.progress.refreshing",
            QStringLiteral("正在枚举驱动服务")), 0);
    }

    // 刷新票据：刷新按钮连点、挂载/卸载/删除后的连带刷新都可能并发下发采集，
    // 只有最后一次请求的结果允许落地，避免旧快照覆盖新快照。
    const quint64 requestTicket =
        allocateDriverDockRefreshTicket(this, kDriverServiceRefreshTicketProperty);

    QRunnable* collectServiceTask = QRunnable::create(
        [guardThis, requestTicket, refreshEvent]()
        {
            // 后台线程只做纯数据采集：queryDriverServiceRecords 是静态成员函数，
            // 只访问 SCM 并产出值类型记录，不触碰任何 QWidget。
            std::vector<DriverServiceRecord> collectedServiceRecords;
            std::string collectErrorText;
            const bool collectSucceeded = DriverDock::queryDriverServiceRecords(
                collectedServiceRecords,
                &collectErrorText);

            // 回投使用长生命周期的 QCoreApplication 作为 receiver，并在 UI 线程重新校验 QPointer，
            // 这样 DriverDock 在采集期间析构时不会把悬垂指针传给 invokeMethod。
            QCoreApplication* const applicationInstance = QCoreApplication::instance();
            if (applicationInstance == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                applicationInstance,
                [guardThis,
                 requestTicket,
                 refreshEvent,
                 collectSucceeded,
                 collectedServiceRecords = std::move(collectedServiceRecords),
                 collectErrorText]() mutable
                {
                    if (guardThis.isNull())
                    {
                        return;
                    }
                    if (!isDriverDockRefreshTicketCurrent(
                        guardThis.data(),
                        kDriverServiceRefreshTicketProperty,
                        requestTicket))
                    {
                        return;
                    }

                    // 采集期间用户可能打开右键菜单：此时丢弃本次快照，
                    // 菜单关闭后由屏障回投重新发起一次完整刷新，避免菜单依赖的行索引被重建打乱。
                    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                        guardThis.data(),
                        QStringLiteral("driver-service-record-refresh"),
                        { guardThis->m_serviceTable, guardThis->m_moduleTable },
                        [guardThis]()
                        {
                            if (!guardThis.isNull())
                            {
                                guardThis->refreshDriverServiceRecords();
                            }
                        }))
                    {
                        return;
                    }

                    // 最新一次请求的结果即将落表：结束服务页进度行（成功与失败都走到这里）。
                    if (guardThis->m_serviceRefreshStrip != nullptr)
                    {
                        guardThis->m_serviceRefreshStrip->finish();
                    }

                    if (!collectSucceeded)
                    {
                        guardThis->m_serviceEnumerationFailed = true;
                        guardThis->m_driverServiceCache.clear();
                        guardThis->rebuildDriverServiceTableByFilter();
                        guardThis->appendOperateLogLine(
                            driverText(
                                "driver.operation.refresh.service_failed",
                                QStringLiteral("刷新服务失败：%1"))
                            .arg(QString::fromUtf8(collectErrorText.c_str())));
                        if (guardThis->m_overviewStatusLabel != nullptr)
                        {
                            guardThis->m_overviewStatusLabel->setText(
                                driverText(
                                    "driver.operation.refresh.service_failed_status",
                                    QStringLiteral("状态：服务刷新失败（%1）"))
                                .arg(QString::fromUtf8(collectErrorText.c_str())));
                        }
                        warn << refreshEvent
                            << driverText(
                                "driver.log.refresh_services_failed",
                                QStringLiteral("[DriverDock] 刷新服务失败, detail="))
                            << collectErrorText << eol;
                        return;
                    }

                    guardThis->m_serviceEnumerationFailed = false;
                    guardThis->m_driverServiceCache = std::move(collectedServiceRecords);
                    guardThis->rebuildDriverServiceTableByFilter();

                    if (guardThis->m_overviewStatusLabel != nullptr &&
                        !guardThis->m_serviceEnumerationFailed && !guardThis->m_moduleEnumerationFailed)
                    {
                        guardThis->m_overviewStatusLabel->setText(
                            driverText(
                                "driver.overview.count.filtered",
                                QStringLiteral("状态：驱动服务 %1 条（显示 %2 条），模块 %3 条（显示 %4 条）"))
                            .arg(guardThis->m_driverServiceCache.size())
                            .arg(guardThis->m_visibleServiceCount)
                            .arg(guardThis->m_loadedModuleCache.size())
                            .arg(guardThis->m_visibleModuleCount));
                    }

                    info << refreshEvent
                        << driverText(
                            "driver.log.refresh_services_completed",
                            QStringLiteral("[DriverDock] 刷新服务完成, count="))
                        << guardThis->m_driverServiceCache.size() << eol;
                },
                Qt::QueuedConnection);
        });
    collectServiceTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(collectServiceTask);
}

void DriverDock::refreshLoadedKernelModuleRecords()
{
    // 已加载内核模块列表刷新：
    // - 入参：无；
    // - 处理：EnumDeviceDrivers 与逐模块 GetDeviceDriverBaseNameW/GetDeviceDriverFileNameW
    //   搬到线程池执行，UI 线程只负责结果落地并接续模块证据聚合；
    // - 返回：无返回值；结果通过模块表与概览状态标签体现，过期票据的快照会被丢弃。
    const QPointer<DriverDock> guardThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("driver-loaded-module-refresh"),
        { m_serviceTable, m_moduleTable },
        [guardThis]()
        {
            if (!guardThis.isNull())
            {
                guardThis->refreshLoadedKernelModuleRecords();
            }
        }))
    {
        return;
    }

    kLogEvent refreshEvent;
    info << refreshEvent
        << driverText("driver.log.refresh_modules_start", QStringLiteral("[DriverDock] 开始刷新已加载模块列表。"))
        << eol;

    // 新模块请求立即取消旧证据的后续阶段；实际 worker 仍由控制器串行收尾。
    cancelLoadedModuleEvidenceQuery();

    // 刷新票据：与服务列表同理，模块刷新按钮连点或操作后的连带刷新只保留最后一次结果。
    const quint64 requestTicket =
        allocateDriverDockRefreshTicket(this, kLoadedModuleRefreshTicketProperty);

    const std::string progressCompleted = driverText(
        "driver.evidence.status.modules_refreshed", QStringLiteral("证据：模块列表已刷新。")).toStdString();
    const std::string progressFailed = driverText(
        "driver.evidence.status.scan_failed", QStringLiteral("扫描失败")).toStdString();
    // The same value owner travels through worker and delivery. A stale/dropped
    // result retires its finite task even when the UI callback never executes.
    const auto progress = std::shared_ptr<int>(new int(kPro.add(this,
        driverText("driver.tab.kernel_modules", QStringLiteral("内核模块")).toStdString(),
        driverText("driver.toolbar.refresh_modules.tooltip", QStringLiteral("刷新已加载内核模块")).toStdString())),
        [](int* pid) { kPro.finish(*pid, kProgressState::Canceled, {}); delete pid; });
    // 模块枚举总数事先未知：卡片显示忙碌滑块，不再停在 0%；完成/失败仍由原 finish 收尾。
    kPro.set(*progress,
        driverText("driver.toolbar.refresh_modules.tooltip", QStringLiteral("刷新已加载内核模块")).toStdString(),
        0,
        kProgress::kIndeterminateProgress);

    // 内核模块页操作进度行：模块枚举是单次系统调用，总数未知，只显示忙碌状态与用时；
    // 枚举结果落表后由证据进度行接续显示已校验模块数。
    const DriverPageTask moduleListProgress = beginDriverPageTask(
        this,
        kDriverModuleTaskProgressKey,
        m_refreshModuleButton,
        QStringLiteral("driver_module_list"),
        QStringLiteral("正在枚举内核模块"));

    QRunnable* collectModuleTask = QRunnable::create(
        [guardThis, requestTicket, refreshEvent, progress, progressCompleted, progressFailed, moduleListProgress]()
        {
            // 后台线程只做纯数据采集：queryLoadedKernelModuleRecords 是静态成员函数，
            // 只访问 psapi 并产出值类型记录，不触碰任何 QWidget。
            std::vector<LoadedKernelModuleRecord> collectedModuleRecords;
            std::string collectErrorText;
            const bool collectSucceeded = DriverDock::queryLoadedKernelModuleRecords(
                collectedModuleRecords,
                &collectErrorText);

            QCoreApplication* const applicationInstance = QCoreApplication::instance();
            if (applicationInstance == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                applicationInstance,
                [guardThis,
                 requestTicket,
                 refreshEvent,
                 progress, progressCompleted, progressFailed,
                 moduleListProgress,
                 collectSucceeded,
                 collectedModuleRecords = std::move(collectedModuleRecords),
                 collectErrorText]() mutable
                {
                    if (guardThis.isNull())
                    {
                        return;
                    }
                    // 本轮枚举已返回：结束本轮进度行（较新的刷新已开始新一轮时，这里自动忽略）。
                    finishDriverPageTask(moduleListProgress);
                    if (!isDriverDockRefreshTicketCurrent(
                        guardThis.data(),
                        kLoadedModuleRefreshTicketProperty,
                        requestTicket))
                    {
                        return;
                    }

                    // 采集期间用户可能打开右键菜单：此时丢弃本次快照，菜单关闭后重新发起完整刷新。
                    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                        guardThis.data(),
                        QStringLiteral("driver-loaded-module-refresh"),
                        { guardThis->m_serviceTable, guardThis->m_moduleTable },
                        [guardThis]()
                        {
                            if (!guardThis.isNull())
                            {
                                guardThis->refreshLoadedKernelModuleRecords();
                            }
                        }))
                    {
                        return;
                    }

                    if (!collectSucceeded)
                    {
                        kPro.finish(*progress, kProgressState::Failure, progressFailed);
                        guardThis->cancelLoadedModuleEvidenceQuery();
                        guardThis->m_moduleEnumerationFailed = true;
                        // 失败原因交给页底摘要行显示（“采集失败”加原始错误信息），表格清空后不会退回等待提示。
                        guardThis->m_moduleEnumerationErrorText = QString::fromUtf8(collectErrorText.c_str());
                        guardThis->m_moduleEvidenceSampledAt = QDateTime();
                        guardThis->m_loadedModuleCache.clear();
                        guardThis->m_loadedModuleEvidenceCache.clear();
                        guardThis->rebuildLoadedModuleTable();
                        guardThis->appendOperateLogLine(
                            driverText(
                                "driver.operation.refresh.module_failed",
                                QStringLiteral("刷新模块失败：%1"))
                            .arg(QString::fromUtf8(collectErrorText.c_str())));
                        if (guardThis->m_overviewStatusLabel != nullptr)
                        {
                            guardThis->m_overviewStatusLabel->setText(
                                driverText(
                                    "driver.operation.refresh.module_failed_status",
                                    QStringLiteral("状态：模块刷新失败（%1）"))
                                .arg(QString::fromUtf8(collectErrorText.c_str())));
                        }
                        warn << refreshEvent
                            << driverText(
                                "driver.log.refresh_modules_failed",
                                QStringLiteral("[DriverDock] 刷新模块失败, detail="))
                            << collectErrorText << eol;
                        return;
                    }

                    guardThis->cancelLoadedModuleEvidenceQuery();

                    guardThis->m_moduleEnumerationFailed = false;
                    // 新模块列表的证据全部回到待检查：清掉上次的失败信息、中断标记和采集时间。
                    guardThis->m_moduleEnumerationErrorText.clear();
                    guardThis->m_moduleEvidenceInterruption = ModuleEvidenceInterruption::None;
                    guardThis->m_moduleEvidenceSampledAt = QDateTime();
                    guardThis->m_loadedModuleCache = std::move(collectedModuleRecords);
                    guardThis->m_loadedModuleEvidenceCache.clear();
                    guardThis->m_loadedModuleEvidenceCache.reserve(guardThis->m_loadedModuleCache.size());
                    for (const LoadedKernelModuleRecord& moduleRecord : guardThis->m_loadedModuleCache)
                    {
                        guardThis->m_loadedModuleEvidenceCache.push_back(
                            DriverDock::buildPendingModuleEvidenceRecord(moduleRecord));
                    }
                    guardThis->rebuildLoadedModuleTable();

                    if (guardThis->m_overviewStatusLabel != nullptr &&
                        !guardThis->m_serviceEnumerationFailed && !guardThis->m_moduleEnumerationFailed)
                    {
                        guardThis->m_overviewStatusLabel->setText(
                            driverText(
                                "driver.overview.count.filtered",
                                QStringLiteral("状态：驱动服务 %1 条（显示 %2 条），模块 %3 条（显示 %4 条）"))
                            .arg(guardThis->m_driverServiceCache.size())
                            .arg(guardThis->m_visibleServiceCount)
                            .arg(guardThis->m_loadedModuleCache.size())
                            .arg(guardThis->m_visibleModuleCount));
                    }
                    if (!guardThis->m_loadedModuleCache.empty())
                    {
                        // 模块证据聚合只在已有模块快照时启动：
                        // - 输入：当前 EnumDeviceDrivers 枚举出的模块缓存；
                        // - 处理：交给后台线程调用现有 ArkDriverClient 只读接口；
                        // - 返回：无；空列表时页底摘要行停留在等待提示，避免刷新函数互相递归。
                        guardThis->refreshLoadedModuleEvidenceAsync();
                    }

                    info << refreshEvent
                        << driverText(
                            "driver.log.refresh_modules_completed",
                            QStringLiteral("[DriverDock] 刷新模块完成, count="))
                        << guardThis->m_loadedModuleCache.size() << eol;
                    kPro.finish(*progress, kProgressState::Success, progressCompleted);
                },
                Qt::QueuedConnection);
        });
    collectModuleTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(collectModuleTask);
}

// fillObjectDriverNameFromSelection 已移至 DriverDock.TargetEntry.cpp，
// 与完整性页、Cross-View 页的“填充/填入”共用 resolveDriverTargetFromSelection。

void DriverDock::showServiceTableContextMenu(const QPoint& localPosition)
{
    // 右键菜单入口：
    // - 普通 SCM 操作仍使用既有按钮/函数；
    // - 三种卸载互相独立：SCM 标准卸载、直接调用 DriverUnload、DriverObject 强拆。
    if (m_serviceTable == nullptr)
    {
        return;
    }

    const QModelIndex clickedIndex = m_serviceTable->indexAt(localPosition);
    if (clickedIndex.isValid())
    {
        // 右键只选中行，不再回填驱动操作页；需要带入时用菜单里的“填入驱动操作页”。
        m_serviceTable->selectRow(clickedIndex.row());
    }

    const QModelIndexList selectedRows =
        (m_serviceTable->selectionModel() == nullptr)
        ? QModelIndexList()
        : m_serviceTable->selectionModel()->selectedRows(0);
    if (selectedRows.isEmpty())
    {
        return;
    }
    // 右键选中本身就是用户选择，记为最近一次选择来源（完整性页“填充”按钮使用）。
    noteDriverSelectionSource(m_serviceTable, DriverSelectionSource::Service, true);

    // QMenu::exec 会进入嵌套事件循环；清理操作必须在进入前复制不可变目标，
    // 不能在用户确认后重新按可能已刷新的 rowIndex 读取服务名或路径。
    const int selectedServiceRowIndex = selectedRows.front().row();
    const QTableWidgetItem* selectedServiceNameItem =
        m_serviceTable->item(selectedServiceRowIndex, 0);
    const QTableWidgetItem* selectedServicePathItem =
        m_serviceTable->item(selectedServiceRowIndex, 5);
    const QString selectedCleanupServiceName =
        selectedServiceNameItem != nullptr
        ? selectedServiceNameItem->data(Qt::UserRole).toString().trimmed()
        : QString();
    const QString selectedSearchServiceName =
        !selectedCleanupServiceName.isEmpty()
        ? selectedCleanupServiceName
        : (selectedServiceNameItem != nullptr
            ? selectedServiceNameItem->text().trimmed()
            : QString());
    const QString selectedCleanupServicePath =
        selectedServicePathItem != nullptr
        ? driverScCleanupNormalizePath(selectedServicePathItem->text())
        : QString();

    QMenu contextMenu(this);
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // QMenu 默认不显示 QAction 的 tooltip；下列卸载项的风险说明与禁用原因都写在 tooltip 里。
    contextMenu.setToolTipsVisible(true);
    QAction* fillObjectNameAction = contextMenu.addAction(
        QIcon(":/Icon/process_details.svg"),
        driverText("driver.menu.fill_driver_object", QStringLiteral("填充 DriverObject 名称")));
    QAction* queryObjectAction = contextMenu.addAction(
        QIcon(":/Icon/process_refresh.svg"),
        driverText("driver.menu.query_driver_object", QStringLiteral("查询 DriverObject 信息")));
    QAction* copyRowAction = contextMenu.addAction(
        QIcon(":/Icon/process_copy_row.svg"),
        driverText("driver.menu.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* searchDriverOnlineAction = contextMenu.addAction(
        QIcon(":/Icon/file_find.svg"),
        driverText(
            "driver.menu.search_bing",
            QStringLiteral("使用 Bing 搜索驱动信息")));
    searchDriverOnlineAction->setToolTip(driverText(
        "driver.menu.search_bing.tooltip",
        QStringLiteral("仅在默认浏览器中打开与所选驱动有关的 Bing 搜索，不读取或处理搜索结果。")));
    contextMenu.addSeparator();
    // fillOperateFormAction：把右键行的服务配置带入驱动操作页（单击、右键本身不再回填）。
    QAction* fillOperateFormAction = contextMenu.addAction(
        QIcon(":/Icon/process_main.svg"),
        ks::i18n::sourceText(QStringLiteral("填入驱动操作页")));
    fillOperateFormAction->setToolTip(ks::i18n::sourceText(QStringLiteral(
        "把这个服务的配置填入驱动操作页，覆盖那里正在填写的内容。")));
    fillOperateFormAction->setEnabled(!selectedCleanupServiceName.isEmpty());
    if (selectedCleanupServiceName.isEmpty())
    {
        // 灰显时悬停提示写明原因。
        fillOperateFormAction->setToolTip(ks::i18n::sourceText(QStringLiteral("当前行没有服务名。")));
    }
    // startServiceAction：与“标准卸载”对称的 SCM 启动入口，调用驱动操作页现成的挂载实现。
    QAction* startServiceAction = contextMenu.addAction(
        QIcon(":/Icon/process_start.svg"),
        ks::i18n::sourceText(QStringLiteral("标准启动（SCM / sc start）")));
    startServiceAction->setToolTip(ks::i18n::sourceText(QStringLiteral(
        "通过服务控制管理器启动这个驱动服务，驱动随即在内核中运行。")));
    QAction* stopServiceAction = contextMenu.addAction(
        QIcon(":/Icon/process_terminate.svg"),
        driverText("driver.menu.stop_service", QStringLiteral("标准卸载（SCM / sc stop）")));
    stopServiceAction->setToolTip(
        driverText(
            "driver.menu.stop_service.tooltip",
            QStringLiteral("通过服务控制管理器发送 SERVICE_CONTROL_STOP，走 Windows 标准驱动卸载路径。")));
    // 启动与卸载共用同一套资格判断：没有服务名、已有服务操作进行中、状态不符时灰显，原因写进悬停提示。
    applyServiceLifecycleActionState(
        startServiceAction,
        stopServiceAction,
        selectedCleanupServiceName,
        isDriverServiceControlBusy(this));
    QAction* scCleanupAction = contextMenu.addAction(
        QIcon(":/Icon/process_terminate.svg"),
        driverText(
            "driver.menu.sc_unload_cleanup",
            QStringLiteral("sc卸载并清理文件注册表")));
    scCleanupAction->setToolTip(driverText(
        "driver.menu.sc_unload_cleanup.tooltip",
        QStringLiteral("严格等待 SCM 到达 SERVICE_STOPPED；停前停后均复核服务路径与独占引用，随后删除服务注册和驱动文件。")));
    const bool serviceCleanupTargetReady =
        !selectedCleanupServiceName.isEmpty() &&
        !selectedCleanupServicePath.isEmpty();
    scCleanupAction->setEnabled(
        serviceCleanupTargetReady && !m_scCleanupRunning);
    if (m_scCleanupRunning)
    {
        scCleanupAction->setToolTip(driverText(
            "driver.menu.sc_unload_cleanup.running",
            QStringLiteral("已有 sc 卸载清理任务正在后台运行，请等待完成。")));
    }
    else if (!serviceCleanupTargetReady)
    {
        scCleanupAction->setToolTip(driverText(
            "driver.menu.sc_unload_cleanup.invalid_service_target",
            QStringLiteral("当前服务缺少可安全解析的绝对 .sys 路径，无法执行清理。")));
    }
    QAction* forceUnloadAction = contextMenu.addAction(
        QIcon(":/Icon/process_terminate.svg"),
        driverText("driver.menu.force_unload_driver_object", QStringLiteral("直接调用 DriverUnload")));
    forceUnloadAction->setToolTip(
        driverText(
            "driver.menu.force_unload_driver_object.tooltip",
            QStringLiteral("跳过 SCM/ZwUnloadDriver，仅调用 DriverObject->DriverUnload；不修改 MajorFunction，不强停线程，不强删设备。")));
    QAction* forceDestructiveUnloadAction = contextMenu.addAction(
        QIcon(":/Icon/process_terminate.svg"),
        driverText("driver.menu.destructive_unload_driver_object", QStringLiteral("DriverObject 强拆")));
    forceDestructiveUnloadAction->setToolTip(
        driverText(
            "driver.menu.destructive_unload_driver_object.tooltip",
            QStringLiteral("固定顺序：封 MajorFunction → 终止目标驱动线程 → 调 DriverUnload → 解除并删除设备链至 DeviceObject 为空。")));

    // 末尾追加两个驱动对象编辑器入口：
    // - 驱动对象由 I/O 管理器按服务键名创建，名称从服务名推导；
    // - 编辑器复用“设备与驱动”页已有的对话框，本页不另写一套。
    contextMenu.addSeparator();
    // serviceDriverStopped：服务缓存显示该驱动已停止，此时没有驱动对象可打开。
    bool serviceDriverStopped = false;
    // serviceEditorTarget：由服务名推导出的驱动对象完整名，在 exec 前固定下来。
    const QString serviceEditorTarget =
        serviceDriverObjectName(selectedCleanupServiceName, &serviceDriverStopped);
    // serviceEditorUnavailableReason：编辑器项灰显时 tooltip 中的原因。
    QString serviceEditorUnavailableReason;
    if (serviceEditorTarget.isEmpty())
    {
        serviceEditorUnavailableReason = driverText(
            "driver.menu.driver_object_editor.no_service",
            QStringLiteral("当前行没有服务名。"));
    }
    else if (serviceDriverStopped)
    {
        serviceEditorUnavailableReason = driverText(
            "driver.menu.driver_object_editor.service_stopped",
            QStringLiteral("驱动未运行，没有驱动对象。"));
    }
    // serviceDispatchEditorAction / serviceImageEditorAction：两个编辑器入口菜单项。
    QAction* serviceDispatchEditorAction = contextMenu.addAction(
        driverText(
            "driver.menu.dispatch_editor",
            QStringLiteral("打开 IRP / MajorFunction 编辑器")));
    QAction* serviceImageEditorAction = contextMenu.addAction(
        driverText(
            "driver.menu.image_editor",
            QStringLiteral("打开 DriverObject / KLDR 镜像编辑器")));
    applyDriverObjectEditorActionState(
        serviceDispatchEditorAction,
        serviceImageEditorAction,
        serviceDriverStopped ? QString() : serviceEditorTarget,
        serviceEditorUnavailableReason);

    QAction* selectedAction = contextMenu.exec(m_serviceTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == nullptr)
    {
        return;
    }

    if (selectedAction == fillObjectNameAction)
    {
        // 名称取自菜单弹出前由服务名推导的 serviceEditorTarget；切到对象信息页并填写，不查询。
        prefillObjectDriverName(serviceEditorTarget, true);
        return;
    }
    if (selectedAction == queryObjectAction)
    {
        // 先按同一快照切页并填写；写入成功后才查询，避免查询输入框里残留的上一个目标。
        if (prefillObjectDriverName(serviceEditorTarget, true))
        {
            querySelectedDriverObjectInfo();
        }
        return;
    }
    if (selectedAction == copyRowAction)
    {
        copyDriverOperationCurrentRow(m_serviceTable);
        return;
    }
    if (selectedAction == searchDriverOnlineAction)
    {
        if (!openDriverBingSearch(
            selectedSearchServiceName,
            selectedCleanupServicePath))
        {
            QMessageBox::warning(
                this,
                driverText(
                    "driver.search_bing.failed.title",
                    QStringLiteral("无法打开浏览器")),
                driverText(
                    "driver.search_bing.failed.body",
                    QStringLiteral("系统未能打开 Bing 搜索页面，请检查默认浏览器设置。")));
        }
        return;
    }
    if (selectedAction == fillOperateFormAction)
    {
        // 使用菜单弹出前固定的服务名回填，不按可能已刷新的行号重新读取；随后切到操作页让用户看到结果。
        const bool formFilled = fillOperateFormFromService(selectedCleanupServiceName);
        if (m_tabWidget != nullptr && m_operatePage != nullptr)
        {
            m_tabWidget->setCurrentWidget(m_operatePage);
        }
        if (!formFilled)
        {
            appendOperateLogLine(ks::i18n::sourceText(QStringLiteral(
                "服务 %1 已不在服务列表中，没有填入。刷新服务列表后重试。"))
                .arg(selectedCleanupServiceName));
        }
        return;
    }
    if (selectedAction == startServiceAction)
    {
        // 与驱动操作页的“挂载”同一确认框；确认后调用同一个启动实现，进度行显示在服务页。
        if (!confirmDriverServiceControl(
            DriverServiceControlKind::Load,
            selectedCleanupServiceName,
            QString()))
        {
            return;
        }
        // startRecord：确认结束后重新查一次缓存，只取已登记的驱动文件，供签名错误提示显示。
        const DriverServiceRecord* const startRecord = findCachedDriverService(selectedCleanupServiceName);
        startDriverService(
            selectedCleanupServiceName,
            startRecord != nullptr ? trimQuotedText(startRecord->binaryPath) : QString(),
            DriverServiceActionOrigin::ServiceList);
        return;
    }
    if (selectedAction == scCleanupAction)
    {
        scUnloadAndCleanupDriver(
            selectedCleanupServiceName,
            selectedCleanupServicePath);
        return;
    }
    if (selectedAction == serviceDispatchEditorAction || selectedAction == serviceImageEditorAction)
    {
        // 使用菜单弹出前固定的目标名打开已有编辑器，不按可能已刷新的行号重新读取。
        KernelDeviceDriverObjectsTab::openDriverObjectEditor(
            selectedAction == serviceDispatchEditorAction
                ? KernelDeviceDriverObjectsTab::DriverObjectEditorKind::DispatchTable
                : KernelDeviceDriverObjectsTab::DriverObjectEditorKind::ImageMetadata,
            serviceEditorTarget,
            this);
        return;
    }
    // 目标 DriverObject 名称与 forceUnloadDriverFromServiceRow 的推导规则一致：\Driver\<服务短名>。
    const QString selectedDriverObjectTargetText =
        QStringLiteral("\\Driver\\%1").arg(selectedCleanupServiceName);
    // serviceRowStillMatches 用途：
    // - 确认框是模态的，期间服务列表可能被异步刷新重排；
    // - 强制卸载按行号重新读取服务名，执行前核对该行仍是确认框里显示的服务；
    // - 不一致时提示并返回 false，避免把内核卸载打到另一个驱动上。
    const auto serviceRowStillMatches = [this, selectedServiceRowIndex, selectedCleanupServiceName]() -> bool
    {
        // currentNameItem 用途：确认结束后该行当前的服务名单元格。
        const QTableWidgetItem* currentNameItem =
            (m_serviceTable != nullptr && selectedServiceRowIndex < m_serviceTable->rowCount())
            ? m_serviceTable->item(selectedServiceRowIndex, 0)
            : nullptr;
        const bool rowMatched = currentNameItem != nullptr
            && currentNameItem->data(Qt::UserRole).toString().trimmed() == selectedCleanupServiceName;
        if (!rowMatched)
        {
            QMessageBox::warning(
                this,
                ks::i18n::sourceText(QStringLiteral("目标已变化")),
                ks::i18n::sourceText(QStringLiteral(
                    "确认期间驱动列表已刷新，选中行对应的驱动已经变化。本次操作已取消，请重新选择目标后再试。")));
        }
        return rowMatched;
    };
    if (selectedAction == stopServiceAction)
    {
        // 标准卸载与驱动操作页的“卸载”同一确认框；停止流程按行号读服务名，确认后先核对该行未变。
        if (!confirmDriverServiceControl(
            DriverServiceControlKind::Unload,
            selectedCleanupServiceName,
            QString()))
        {
            return;
        }
        if (!serviceRowStillMatches())
        {
            return;
        }
        stopDriverServiceFromServiceRow(selectedRows.front().row());
        return;
    }
    if (selectedAction == forceUnloadAction)
    {
        // 直接调用第三方 DriverUnload 会绕过 SCM/PnP 生命周期，执行前必须确认目标。
        if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("driver-direct-unload-call"),
            ks::i18n::sourceText(QStringLiteral("直接调用 DriverUnload")),
            ks::i18n::sourceText(QStringLiteral("服务 %1（DriverObject：%2）"))
                .arg(selectedSearchServiceName, selectedDriverObjectTargetText),
            ks::i18n::sourceText(QStringLiteral(
                "将跳过 SCM/ZwUnloadDriver，在内核中直接调用该驱动的 DriverUnload。"
                "目标驱动若仍有 IRP 在处理、线程在运行或回调未注销，可能立即或延迟蓝屏。"
                "此操作不可撤销，请确认目标无误后再继续。"))))
        {
            return;
        }
        if (!serviceRowStillMatches())
        {
            return;
        }
        forceUnloadDriverFromServiceRow(selectedRows.front().row(), false);
        return;
    }
    if (selectedAction == forceDestructiveUnloadAction)
    {
        const QMessageBox::StandardButton confirmResult = QMessageBox::warning(
            this,
            driverText("driver.confirm.destructive_unload.title", QStringLiteral("DriverObject 强拆")),
            ks::i18n::sourceText(QStringLiteral("目标驱动：服务 %1（DriverObject：%2）"))
                .arg(selectedSearchServiceName, selectedDriverObjectTargetText) +
            QStringLiteral("\n\n") +
            driverText(
                "driver.confirm.destructive_unload.body",
                QStringLiteral("该操作会绕过 SCM/PnP 生命周期，并严格按以下顺序执行：\n\n1. 将 MajorFunction/FastIo 改为拒绝入口\n2. 强制终止并等待该驱动镜像内的所有系统线程退出\n3. 调用 DriverObject->DriverUnload（若存在）\n4. 解除上下层设备关联并删除全部 DeviceObject，直至 DriverObject->DeviceObject 为空\n\n任一线程无法确认退出时不会继续调用 DriverUnload。该操作可能立即导致蓝屏，仅用于恶意驱动处置。\n\n是否继续？")),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (confirmResult == QMessageBox::Yes && serviceRowStillMatches())
        {
            forceUnloadDriverFromServiceRow(selectedRows.front().row(), true);
        }
        return;
    }
}

void DriverDock::stopDriverServiceFromServiceRow(const int rowIndex)
{
    // 服务列表停驱流程：
    // - 输入：服务表格行号。
    // - 处理：读取 SCM 服务短名，在后台线程调用 ControlService(SERVICE_CONTROL_STOP)；
    // - 返回：无返回值；结果通过操作日志和刷新后的服务/模块表体现。
    // 注意：这里刻意不调用 R0 DriverObject 强卸载。直接调用第三方 DriverUnload
    // 或清理 DriverObject/DeviceObject 会绕过 SCM/PnP 生命周期，目标仍在处理 IRP
    // 时容易导致 bugcheck。
    if (m_serviceTable == nullptr || rowIndex < 0 || rowIndex >= m_serviceTable->rowCount())
    {
        return;
    }

    QTableWidgetItem* serviceNameItem = m_serviceTable->item(rowIndex, 0);
    if (serviceNameItem == nullptr)
    {
        return;
    }

    const QString serviceNameText = serviceNameItem->data(Qt::UserRole).toString().trimmed();
    if (serviceNameText.isEmpty())
    {
        appendOperateLogLine(
            driverText("driver.operation.stop.empty_name", QStringLiteral("停止服务失败：服务名为空。")));
        return;
    }

    appendOperateLogLine(
        driverText("driver.operation.stop.starting", QStringLiteral("开始停止驱动服务（SCM）：%1"))
        .arg(serviceNameText));

    // 服务页操作进度行：SCM 停止最长等待 10 秒，无法中途撤回，只显示忙碌状态与用时（不提供取消）。
    const DriverPageTask stopProgress = beginDriverPageTask(
        this,
        kDriverServiceTaskProgressKey,
        m_refreshServiceButton,
        QStringLiteral("driver_service_stop"),
        QStringLiteral("正在停止驱动服务"));

    QPointer<DriverDock> guardThis(this);
    const std::wstring serviceNameWide = toWideString(serviceNameText);
    auto* stopTask = QRunnable::create([guardThis, serviceNameText, serviceNameWide, stopProgress]()
        {
            ks::service::ServiceStatus finalStatus{};
            std::string errorText;
            std::uint32_t errorCode = 0U;
            const bool stopOk = ks::service::StopServiceByName(
                serviceNameWide,
                10000U,
                SERVICE_STOPPED,
                &finalStatus,
                &errorText,
                &errorCode);

            QMetaObject::invokeMethod(
                guardThis,
                [guardThis, serviceNameText, stopOk, finalStatus, errorText, errorCode, stopProgress]()
                {
                    if (guardThis == nullptr)
                    {
                        return;
                    }
                    // 停止请求已返回：先收起进度行，再写日志或弹出权限提示。
                    finishDriverPageTask(stopProgress);

                    if (stopOk)
                    {
                        guardThis->appendOperateLogLine(
                            finalStatus.currentState == SERVICE_STOPPED
                            ? driverText("driver.operation.stop.success", QStringLiteral("停止服务成功：service=%1"))
                                .arg(serviceNameText)
                            : driverText(
                                "driver.operation.stop.completed",
                                QStringLiteral("停止服务结束：service=%1，当前状态=%2"))
                            .arg(serviceNameText)
                            .arg(guardThis->serviceStateToText(finalStatus.currentState)));
                    }
                    else
                    {
                        (void)ks::ui::promptForPrivilegeFailure(
                            guardThis,
                            QStringLiteral("停止驱动服务"),
                            errorCode);
                        guardThis->appendOperateLogLine(
                            driverText(
                                "driver.operation.stop.failed",
                                QStringLiteral("停止服务失败：service=%1，error=%2，detail=%3"))
                            .arg(serviceNameText)
                            .arg(errorCode)
                            .arg(QString::fromUtf8(errorText.c_str())));
                    }
                    guardThis->refreshDriverServiceRecords();
                    guardThis->refreshLoadedKernelModuleRecords();
                },
                Qt::QueuedConnection);
        });
    stopTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(stopTask);
}

void DriverDock::scUnloadAndCleanupDriver(
    const QString& serviceName,
    const QString& normalizedBinaryPath)
{
    if (m_scCleanupRunning)
    {
        appendOperateLogLine(driverText(
            "driver.cleanup.already_running",
            QStringLiteral("已有 sc 卸载清理任务正在运行，本次请求未执行。")));
        return;
    }

    const QString serviceNameText = serviceName.trimmed();
    const QString confirmedPath =
        driverScCleanupNormalizePath(normalizedBinaryPath);
    if (serviceNameText.isEmpty() ||
        confirmedPath.isEmpty() ||
        confirmedPath.compare(
            normalizedBinaryPath,
            Qt::CaseInsensitive) != 0)
    {
        QMessageBox::warning(
            this,
            driverText(
                "driver.cleanup.title",
                QStringLiteral("sc 卸载并清理")),
            driverText(
                "driver.cleanup.invalid_target",
                QStringLiteral("目标服务名或驱动路径无效。仅允许清理可解析为绝对 .sys 文件的 SCM 驱动服务。")));
        return;
    }

    const QString featureName = driverText(
        "driver.cleanup.feature_name",
        QStringLiteral("sc 卸载并清理驱动文件和服务注册"));
    if (!ks::ui::requestAdministratorRestartForFeature(this, featureName))
    {
        return;
    }

    const QMessageBox::StandardButton confirmation =
        QMessageBox::warning(
            this,
            driverText(
                "driver.cleanup.title",
                QStringLiteral("sc 卸载并清理")),
            driverText(
                "driver.cleanup.confirm_body",
                QStringLiteral(
                    "目标服务：%1\n"
                    "驱动文件：%2\n\n"
                    "该操作不可逆，将严格按以下顺序执行：\n"
                    "1. 复核当前 SCM 配置路径，确认没有其它驱动服务共享该文件；\n"
                    "2. 通过 SCM 发送 SERVICE_CONTROL_STOP，并等待 SERVICE_STOPPED；\n"
                    "3. 停止后再次复核配置路径和非共享状态；\n"
                    "4. 删除服务注册；仅删除成功后才删除驱动文件。\n\n"
                    "如果停止失败或未到 SERVICE_STOPPED，服务注册和文件都不会被删除。"
                    "如果服务注册已删除但文件删除失败，将保留孤立文件且不会自动恢复服务注册，"
                    "需要手动处理该部分成功状态。\n\n是否继续？"))
                .arg(serviceNameText, confirmedPath),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
    if (confirmation != QMessageBox::Yes)
    {
        return;
    }

    // 强确认改为直接点击：不再要求输入确认短语，默认聚焦“否”避免误触。
    const auto strongConfirmation = QMessageBox::warning(
        this,
        driverText(
            "driver.cleanup.strong_confirm_title",
            QStringLiteral("不可逆清理强确认")),
        driverText(
            "driver.cleanup.strong_confirm_final",
            QStringLiteral("确认执行卸载并清理？服务注册与驱动文件将被删除，且无法撤销。")),
        QMessageBox::Yes | QMessageBox::No,
        QMessageBox::No);
    if (strongConfirmation != QMessageBox::Yes)
    {
        return;
    }

    appendOperateLogLine(
        driverText(
            "driver.cleanup.started",
            QStringLiteral("开始 sc 卸载并清理：service=%1，path=%2"))
        .arg(serviceNameText, confirmedPath));
    m_scCleanupRunning = true;

    // 服务页操作进度行：停止、删除注册与删除文件依次执行且不可逆，只显示忙碌状态与用时（不提供取消）。
    const DriverPageTask cleanupProgress = beginDriverPageTask(
        this,
        kDriverServiceTaskProgressKey,
        m_refreshServiceButton,
        QStringLiteral("driver_service_sc_cleanup"),
        QStringLiteral("正在卸载并清理驱动"));

    QPointer<DriverDock> guardThis(this);
    auto* cleanupTask = QRunnable::create(
        [guardThis, serviceNameText, confirmedPath, cleanupProgress]()
        {
            const DriverScCleanupResult cleanupResult =
                driverScUnloadAndCleanup(serviceNameText, confirmedPath);

            // 结果先投递到长生命周期 GUI receiver；到 GUI 线程后再检查 QPointer，
            // 避免 worker 线程把可能已析构的 DriverDock raw pointer 当 receiver。
            QCoreApplication* application = QCoreApplication::instance();
            if (application == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                application,
                [guardThis, serviceNameText, cleanupResult, cleanupProgress]()
                {
                    if (guardThis == nullptr)
                    {
                        return;
                    }

                    // 清理流程已结束：先收起进度行，再弹出结果对话框。
                    finishDriverPageTask(cleanupProgress);
                    guardThis->m_scCleanupRunning = false;
                    const QString stageText =
                        driverScCleanupStageText(cleanupResult.stage);
                    if (cleanupResult.ok)
                    {
                        const QString fileStateText = cleanupResult.fileWasMissing
                            ? driverText(
                                "driver.cleanup.file_already_missing",
                                QStringLiteral("文件原本已不存在（视为已清理）"))
                            : driverText(
                                "driver.cleanup.file_deleted",
                                QStringLiteral("文件已删除"));
                        const QString successText = driverText(
                            "driver.cleanup.success",
                            QStringLiteral(
                                "sc 卸载清理完成。\n\n"
                                "服务：%1\n"
                                "服务注册：已删除或已标记删除\n"
                                "驱动文件：%2\n"
                                "文件状态：%3"))
                            .arg(
                                serviceNameText,
                                cleanupResult.normalizedPath,
                                fileStateText);
                        guardThis->appendOperateLogLine(
                            driverText(
                                "driver.cleanup.success_log",
                                QStringLiteral("sc 卸载清理完成：service=%1，path=%2，file=%3"))
                            .arg(
                                serviceNameText,
                                cleanupResult.normalizedPath,
                                fileStateText));
                        QMessageBox::information(
                            guardThis,
                            driverText(
                                "driver.cleanup.title",
                                QStringLiteral("sc 卸载并清理")),
                            successText);
                    }
                    else
                    {
                        (void)ks::ui::promptForPrivilegeFailure(
                            guardThis,
                            driverText(
                                "driver.cleanup.feature_name",
                                QStringLiteral("sc 卸载并清理驱动文件和服务注册")),
                            cleanupResult.win32Error);

                        QString detailText;
                        if (!cleanupResult.sharedServiceNames.isEmpty())
                        {
                            detailText = driverText(
                                "driver.cleanup.shared_services_detail",
                                QStringLiteral("同一驱动文件仍被这些服务引用：%1"))
                                .arg(cleanupResult.sharedServiceNames.join(
                                    QStringLiteral(", ")));
                        }
                        else
                        {
                            detailText = driverText(
                                "driver.cleanup.failure_detail",
                                QStringLiteral("该阶段的实时安全校验或系统调用未通过；后续删除已按安全策略中止。"));
                            if (cleanupResult.win32Error != ERROR_SUCCESS)
                            {
                                detailText = driverText(
                                    "driver.cleanup.failure_detail_with_system",
                                    QStringLiteral("%1\n系统消息：%2"))
                                    .arg(
                                        detailText,
                                        DriverDock::formatWin32ErrorText(
                                            cleanupResult.win32Error));
                            }
                        }
                        QString failureText;
                        if (cleanupResult.serviceDeleted)
                        {
                            failureText = driverText(
                                "driver.cleanup.partial_failure",
                                QStringLiteral(
                                    "sc 卸载清理部分成功：服务已停止且服务注册已删除或已标记删除，"
                                    "但驱动文件删除失败。不会自动恢复已删除的服务注册。\n\n"
                                    "服务：%1\n驱动文件：%2\n"
                                    "失败阶段：%3\nWin32：%4\n详情：%5"))
                                .arg(serviceNameText)
                                .arg(cleanupResult.normalizedPath)
                                .arg(stageText)
                                .arg(cleanupResult.win32Error)
                                .arg(detailText);
                        }
                        else if (cleanupResult.stopReached)
                        {
                            failureText = driverText(
                                "driver.cleanup.post_stop_failure",
                                QStringLiteral(
                                    "sc 卸载清理已中止：服务已到达 SERVICE_STOPPED，"
                                    "但后续复核或服务注册删除失败。"
                                    "服务注册和驱动文件均未删除。\n\n"
                                    "服务：%1\n驱动文件：%2\n"
                                    "失败阶段：%3\nWin32：%4\n详情：%5"))
                                .arg(serviceNameText)
                                .arg(cleanupResult.normalizedPath)
                                .arg(stageText)
                                .arg(cleanupResult.win32Error)
                                .arg(detailText);
                        }
                        else
                        {
                            failureText = driverText(
                                "driver.cleanup.pre_stop_failure",
                                QStringLiteral(
                                    "sc 卸载清理未执行破坏性清理：停止前复核失败，"
                                    "或未确认服务到达 SERVICE_STOPPED。"
                                    "服务注册和驱动文件均未删除；服务可能仍在停止过程中。\n\n"
                                    "服务：%1\n驱动文件：%2\n"
                                    "失败阶段：%3\nWin32：%4\n详情：%5"))
                                .arg(serviceNameText)
                                .arg(cleanupResult.normalizedPath)
                                .arg(stageText)
                                .arg(cleanupResult.win32Error)
                                .arg(detailText);
                        }
                        guardThis->appendOperateLogLine(
                            driverText(
                                "driver.cleanup.failure_log",
                                QStringLiteral("sc 卸载清理失败：service=%1，stage=%2，error=%3，detail=%4"))
                            .arg(serviceNameText)
                            .arg(stageText)
                            .arg(cleanupResult.win32Error)
                            .arg(detailText));
                        QMessageBox::warning(
                            guardThis,
                            driverText(
                                "driver.cleanup.title",
                                QStringLiteral("sc 卸载并清理")),
                            failureText);
                    }

                    guardThis->refreshDriverServiceRecords();
                    guardThis->refreshLoadedKernelModuleRecords();
                },
                Qt::QueuedConnection);
        });
    cleanupTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(cleanupTask);
}

void DriverDock::forceUnloadDriverFromServiceRow(const int rowIndex, const bool destructiveCleanup)
{
    // 强制卸载流程：
    // - 使用服务名推导 \Driver\ServiceName；
    // - R0 内部再通过 ObReferenceObjectByName 引用对象；
    // - destructiveCleanup=false：跳过系统路径，只调用 DriverUnload；
    // - destructiveCleanup=true：执行固定顺序的 DriverObject 强拆。
    if (m_serviceTable == nullptr || rowIndex < 0 || rowIndex >= m_serviceTable->rowCount())
    {
        return;
    }

    QTableWidgetItem* serviceNameItem = m_serviceTable->item(rowIndex, 0);
    if (serviceNameItem == nullptr)
    {
        return;
    }

    const QString serviceNameText = serviceNameItem->data(Qt::UserRole).toString().trimmed();
    if (serviceNameText.isEmpty())
    {
        appendOperateLogLine(
            driverText("driver.operation.force_unload.empty_name", QStringLiteral("强制卸载失败：服务名为空。")));
        return;
    }

    const QString driverObjectNameText = QStringLiteral("\\Driver\\%1").arg(serviceNameText);
    appendOperateLogLine(
        driverText("driver.operation.force_unload.starting", QStringLiteral("开始 R0 强制卸载：%1"))
        .arg(driverObjectNameText));

    // 服务页操作进度行：内核卸载请求一经发出无法撤回，只显示忙碌状态与用时（不提供取消）。
    const DriverPageTask unloadProgress = beginDriverPageTask(
        this,
        kDriverServiceTaskProgressKey,
        m_refreshServiceButton,
        QStringLiteral("driver_service_force_unload"),
        QStringLiteral("正在强制卸载驱动"));

    QPointer<DriverDock> guardThis(this);
    const std::wstring driverObjectNameWide = driverObjectNameText.toStdWString();
    auto* unloadTask = QRunnable::create([guardThis, driverObjectNameText, driverObjectNameWide, destructiveCleanup, unloadProgress]()
        {
            unsigned long cleanupFlags = KSWORD_ARK_DRIVER_UNLOAD_FLAG_DIRECT_UNLOAD_CALL;
            if (destructiveCleanup)
            {
                cleanupFlags = KSWORD_ARK_DRIVER_UNLOAD_FLAG_ALLOW_DESTRUCTIVE_CLEANUP |
                    KSWORD_ARK_DRIVER_UNLOAD_FLAG_DRIVER_OBJECT_TEARDOWN;
            }
            const ksword::ark::DriverForceUnloadResult result =
                ksword::ark::DriverClient().forceUnloadDriver(
                    driverObjectNameWide,
                    cleanupFlags,
                    3000UL);

            QMetaObject::invokeMethod(
                guardThis,
                [guardThis, driverObjectNameText, destructiveCleanup, result, unloadProgress]()
                {
                    if (guardThis == nullptr)
                    {
                        return;
                    }
                    // 卸载请求已返回：收起进度行，随后写日志并连带刷新列表。
                    finishDriverPageTask(unloadProgress);

                    const QString resultLine = driverText(
                        "driver.operation.force_unload.result",
                        QStringLiteral(
                            "驱动卸载完成：%1 | IO说明=%2 | Status=%3 | Flags=%4 | Applied=%5 | Deleted=%6 | Detached=%7 | Threads=%8/%9 fail=%10 last=%11 | Last=%12 | Wait=%13 | Object=%14 | Unload=%15 | Name=%16"))
                        .arg(driverObjectNameText)
                        .arg(describeDriverCollection(result.io))
                        .arg(driverForceUnloadStatusText(result.status))
                        .arg(formatHex32(result.flags))
                        .arg(formatHex32(result.cleanupFlagsApplied))
                        .arg(result.deletedDeviceCount)
                        .arg(result.detachedDeviceCount)
                        .arg(result.threadsTerminated)
                        .arg(result.threadCandidates)
                        .arg(result.threadFailures)
                        .arg(formatNtStatusText(result.threadLastStatus))
                        .arg(formatNtStatusText(result.lastStatus))
                        .arg(formatNtStatusText(result.waitStatus))
                        .arg(formatCompactAddress(result.driverObjectAddress))
                        .arg(formatCompactAddress(result.driverUnloadAddress))
                        .arg(QString::fromStdWString(result.driverName));
                    guardThis->appendOperateLogLine(resultLine);
                    if (destructiveCleanup)
                    {
                        guardThis->appendOperateLogLine(
                            driverText(
                                "driver.operation.high_risk_notice",
                                QStringLiteral("已执行 DriverObject 强拆请求：封 MajorFunction → 停目标线程 → 调 DriverUnload → 拆空 DeviceObject 链。")));
                    }
                    guardThis->refreshDriverServiceRecords();
                    guardThis->refreshLoadedKernelModuleRecords();
                },
                Qt::QueuedConnection);
        });
    unloadTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(unloadTask);
}

void DriverDock::showModuleTableContextMenu(const QPoint& localPosition)
{
    // 模块表右键入口：
    // - 服务已停止但模块仍残留时，服务名路径可能已经失效；
    // - 这里改用模块基址，让 R0 扫描对象目录反查 DriverObject。
    if (m_moduleTable == nullptr)
    {
        return;
    }

    const QModelIndex clickedIndex = m_moduleTable->indexAt(localPosition);
    if (clickedIndex.isValid())
    {
        m_moduleTable->selectRow(clickedIndex.row());
    }

    const QModelIndexList selectedRows =
        (m_moduleTable->selectionModel() == nullptr)
        ? QModelIndexList()
        : m_moduleTable->selectionModel()->selectedRows(0);
    if (selectedRows.isEmpty())
    {
        return;
    }
    // 右键选中本身就是用户选择，记为最近一次选择来源（完整性页“填充”按钮使用）。
    noteDriverSelectionSource(m_moduleTable, DriverSelectionSource::Module, true);

    QMenu contextMenu(this);
    contextMenu.setStyleSheet(KswordTheme::ContextMenuStyle());
    // QMenu 默认不显示 QAction 的 tooltip；下列 Dump/卸载/致盲项的风险说明与禁用原因都写在 tooltip 里。
    contextMenu.setToolTipsVisible(true);
    QAction* refreshEvidenceAction = contextMenu.addAction(
        QIcon(":/Icon/process_refresh.svg"),
        driverText("driver.menu.refresh_module_evidence", QStringLiteral("刷新模块证据聚合")));
    QAction* copyEvidenceAction = contextMenu.addAction(
        QIcon(":/Icon/process_copy_row.svg"),
        driverText("driver.menu.copy_module_evidence", QStringLiteral("复制当前模块证据详情")));
    QAction* copyRowAction = contextMenu.addAction(
        QIcon(":/Icon/process_copy_row.svg"),
        driverText("driver.menu.copy_row", QStringLiteral("复制当前行")));
    // 声明业务菜单已提供此能力，避免共享表格菜单追加重复项。
    ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
    QAction* searchDriverOnlineAction = contextMenu.addAction(
        QIcon(":/Icon/file_find.svg"),
        driverText(
            "driver.menu.search_bing",
            QStringLiteral("使用 Bing 搜索驱动信息")));
    searchDriverOnlineAction->setToolTip(driverText(
        "driver.menu.search_bing.tooltip",
        QStringLiteral("仅在默认浏览器中打开与所选驱动有关的 Bing 搜索，不读取或处理搜索结果。")));
    QAction* dumpModuleMemoryAction = contextMenu.addAction(
        QIcon(":/Icon/disk_save.svg"),
        driverText("driver.menu.dump_module_memory", QStringLiteral("R0 Dump 模块内存…")));
    dumpModuleMemoryAction->setToolTip(driverText(
        "driver.menu.dump_module_memory.tooltip",
        QStringLiteral("按已加载模块基址读取完整内存映像；不可读或已释放页面按 00 保留地址布局，并在协议、PE 与身份复核通过后原子保存。")));
    QAction* dumpModuleHvmAction = contextMenu.addAction(
        QIcon(":/Icon/disk_save.svg"),
        driverText("driver.menu.dump_module_hvm", QStringLiteral("HVM Dump 模块内存…")));
    dumpModuleHvmAction->setToolTip(driverText(
        "driver.menu.dump_module_hvm.tooltip",
        QStringLiteral("通过 HVM 私有页表窗口读取模块映像，保留 R0 模块身份及 PE 校验；任何分块失败、部分读取或回退均取消导出。")));
    QAction* queryKernelSignatureAction = contextMenu.addAction(
        driverText("driver.menu.query_kernel_signature", QStringLiteral("R0 读取内核签名证据")));
    QAction* uploadVirusTotalAction = ks::online_scan::addVirusTotalSandboxMenu(
        &contextMenu,
        this,
        [this]() -> ks::online_scan::SandboxUploadTarget
        {
            // 输入：DriverDock 已加载模块表当前行。
            // 处理：读取路径列并规范化 \SystemRoot/\Device 等内核路径。
            // 返回：待上传驱动文件路径和来源说明。
            ks::online_scan::SandboxUploadTarget uploadTarget;
            const int rowIndex = m_moduleTable != nullptr ? m_moduleTable->currentRow() : -1;
            const QTableWidgetItem* pathItem =
                (m_moduleTable != nullptr && rowIndex >= 0)
                ? m_moduleTable->item(rowIndex, ModuleImagePathColumn)
                : nullptr;
            const QTableWidgetItem* nameItem =
                (m_moduleTable != nullptr && rowIndex >= 0) ? m_moduleTable->item(rowIndex, 0) : nullptr;
            if (pathItem == nullptr)
            {
                uploadTarget.errorText = driverText(
                    "driver.upload.module_path_missing",
                    QStringLiteral("当前模块行没有可用路径。"));
                return uploadTarget;
            }
            uploadTarget.filePath = ks::online_scan::normalizeKernelImagePathForUpload(pathItem->text());
            uploadTarget.sourceText = driverText("driver.upload.module_source", QStringLiteral("驱动模块 %1"))
                .arg(nameItem != nullptr ? nameItem->text() : QStringLiteral("<未知模块>"));
            return uploadTarget;
        });
    if (uploadVirusTotalAction != nullptr)
    {
        uploadVirusTotalAction->setEnabled(!selectedRows.isEmpty());
    }
    contextMenu.addSeparator();
    QAction* scCleanupAction = contextMenu.addAction(
        QIcon(":/Icon/process_terminate.svg"),
        driverText(
            "driver.menu.sc_unload_cleanup",
            QStringLiteral("sc卸载并清理文件注册表")));
    scCleanupAction->setToolTip(driverText(
        "driver.menu.sc_unload_cleanup.module_tooltip",
        QStringLiteral("仅当模块完整路径在当前 SCM 驱动服务缓存中唯一匹配时，才允许走标准 sc 停止并清理。")));
    QAction* forceCleanupByBaseAction = contextMenu.addAction(
        QIcon(":/Icon/process_terminate.svg"),
        driverText("driver.menu.force_unload_by_base", QStringLiteral("按模块基址直接调用 DriverUnload")));
    forceCleanupByBaseAction->setToolTip(
        driverText(
            "driver.menu.force_unload_by_base.tooltip",
            QStringLiteral("按模块基址反查 DriverObject，跳过系统卸载路径，仅调用 DriverUnload。")));
    QAction* forceDeepCleanupByBaseAction = contextMenu.addAction(
        QIcon(":/Icon/process_terminate.svg"),
        driverText("driver.menu.deep_cleanup_by_base", QStringLiteral("按模块基址 DriverObject 强拆")));
    forceDeepCleanupByBaseAction->setToolTip(
        driverText(
            "driver.menu.deep_cleanup_by_base.tooltip",
            QStringLiteral("先封 MajorFunction、终止并确认目标线程退出，再清理可验证回调、调用 DriverUnload，并解除/删除设备链。")));
    contextMenu.addSeparator();
    QAction* blindCommunicationAction = contextMenu.addAction(
        QIcon(":/Icon/process_critical.svg"),
        driverText("driver.menu.blind_irp", QStringLiteral("致盲 IRP 通信…")));
    blindCommunicationAction->setToolTip(
        driverText(
            "driver.menu.blind_irp.tooltip",
            QStringLiteral("按模块基址精确定位 DriverObject，只拒绝 CREATE/READ/WRITE/DEVICE_CONTROL/INTERNAL_DEVICE_CONTROL；保留 Cleanup、Close、PnP、Power 和 FastIo。")));
    QAction* restoreCommunicationAction = contextMenu.addAction(
        QIcon(":/Icon/process_resume.svg"),
        driverText("driver.menu.restore_irp", QStringLiteral("恢复 IRP 通信")));
    restoreCommunicationAction->setToolTip(
        driverText(
            "driver.menu.restore_irp.tooltip",
            QStringLiteral("只恢复仍由本功能接管的 MajorFunction；检测到第三方改写时不会覆盖对方入口。")));

    // 致盲是危险写操作：只有证据缓存证明 canonical DriverObject 与模块基址一致时启用。
    // 恢复按 R0 保存的模块基址记录查找，因此即使证据刷新失败也必须保留逃生入口。
    const int selectedRowIndex = selectedRows.front().row();
    QString selectedModuleName;
    QString selectedModulePath;
    std::uint64_t selectedModuleBase = 0U;
    std::size_t sourceIndex = m_loadedModuleEvidenceCache.size();
    {
        // QMenu::exec 会运行嵌套事件循环；所有表项指针仅在进入该循环前使用。
        const QTableWidgetItem* selectedModuleNameItem =
            m_moduleTable->item(selectedRowIndex, 0);
        const QTableWidgetItem* selectedModuleBaseItem =
            m_moduleTable->item(selectedRowIndex, 1);
        const QTableWidgetItem* selectedModulePathItem =
            m_moduleTable->item(selectedRowIndex, ModuleImagePathColumn);
        selectedModuleName =
            selectedModuleNameItem != nullptr
            ? selectedModuleNameItem->text().trimmed()
            : QString();
        selectedModulePath =
            selectedModulePathItem != nullptr
            ? selectedModulePathItem->text().trimmed()
            : QString();
        selectedModuleBase =
            selectedModuleBaseItem != nullptr
            ? selectedModuleBaseItem->data(Qt::UserRole).toULongLong()
            : 0U;
        sourceIndex =
            selectedModuleNameItem != nullptr
            ? static_cast<std::size_t>(
                selectedModuleNameItem->data(ModuleRecordIndexRole).toULongLong())
            : m_loadedModuleEvidenceCache.size();
    }

    // 仅按规范化完整路径做唯一匹配；不使用模块名/文件名猜测 SCM 服务，
    // 防止同名驱动位于不同目录时停止并删除错误目标。
    const QString normalizedModulePath =
        driverScCleanupNormalizePath(selectedModulePath);
    QString selectedCleanupServiceName;
    QString selectedCleanupServicePath;
    std::size_t cleanupServiceMatchCount = 0U;
    if (!normalizedModulePath.isEmpty())
    {
        for (const DriverServiceRecord& serviceRecord : m_driverServiceCache)
        {
            const QString candidatePath =
                driverScCleanupNormalizePath(serviceRecord.binaryPath);
            if (!candidatePath.isEmpty() &&
                candidatePath.compare(
                    normalizedModulePath,
                    Qt::CaseInsensitive) == 0)
            {
                ++cleanupServiceMatchCount;
                selectedCleanupServiceName = serviceRecord.serviceName.trimmed();
                selectedCleanupServicePath = candidatePath;
            }
        }
    }
    const bool moduleCleanupTargetReady =
        cleanupServiceMatchCount == 1U &&
        !selectedCleanupServiceName.isEmpty() &&
        !selectedCleanupServicePath.isEmpty();
    scCleanupAction->setEnabled(
        moduleCleanupTargetReady && !m_scCleanupRunning);
    if (m_scCleanupRunning)
    {
        scCleanupAction->setToolTip(driverText(
            "driver.menu.sc_unload_cleanup.running",
            QStringLiteral("已有 sc 卸载清理任务正在后台运行，请等待完成。")));
    }
    else if (!moduleCleanupTargetReady)
    {
        scCleanupAction->setToolTip(driverText(
            "driver.menu.sc_unload_cleanup.module_unresolved",
            QStringLiteral("当前模块完整路径无法在驱动服务缓存中唯一匹配 SCM 服务；请刷新服务和模块后重试。")));
    }

    QString selectedDriverObjectName;
    std::uint64_t selectedDriverObjectAddress = 0U;
    bool selectedDriverObjectResolved = false;
    bool selectedDriverStartMatchesBase = false;
    if (sourceIndex < m_loadedModuleEvidenceCache.size())
    {
        const LoadedModuleEvidenceRecord& evidence =
            m_loadedModuleEvidenceCache[sourceIndex];
        selectedDriverObjectName = evidence.driverObjectName.trimmed();
        selectedDriverObjectAddress = evidence.driverObjectAddress;
        selectedDriverObjectResolved = evidence.driverObjectResolved;
        selectedDriverStartMatchesBase = evidence.driverStartMatchesBase;
    }
    const bool exactTargetReady =
        selectedDriverObjectResolved &&
        selectedDriverStartMatchesBase &&
        !selectedDriverObjectName.isEmpty() &&
        selectedDriverObjectAddress != 0U;
    dumpModuleMemoryAction->setEnabled(
        selectedModuleBase != 0U && !m_moduleDumpRunning);
    dumpModuleHvmAction->setEnabled(
        selectedModuleBase != 0U && !m_moduleDumpRunning);
    if (m_moduleDumpRunning)
    {
        dumpModuleMemoryAction->setToolTip(driverText(
            "driver.menu.dump_module_memory.running",
            QStringLiteral("已有模块内存 Dump 正在后台运行，请等待完成。")));
        dumpModuleHvmAction->setToolTip(dumpModuleMemoryAction->toolTip());
    }
    blindCommunicationAction->setEnabled(selectedModuleBase != 0U && exactTargetReady);
    restoreCommunicationAction->setEnabled(selectedModuleBase != 0U);
    if (!exactTargetReady)
    {
        blindCommunicationAction->setToolTip(
            driverText(
                "driver.menu.blind_irp.requires_evidence",
                QStringLiteral("请先刷新模块证据；仅当 canonical DriverObject、对象地址已解析且 DriverStart 与模块基址一致时允许致盲。")));
    }

    // 末尾追加完整性检查、填充 DriverObject 名称与驱动对象编辑器入口：
    // - “检查完整性”切到完整性页并填好名称与基址，由用户点击查询；
    // - “填充 DriverObject 名称”切到对象信息页并填好名称，由用户点击查询；
    // - 填充与编辑器只接受证据中与模块基址一致的驱动对象，不按文件名猜测；
    // - 编辑器复用“设备与驱动”页已有的对话框，本页不另写一套。
    contextMenu.addSeparator();
    // checkIntegrityAction：切到完整性页并填好目标的菜单项。
    QAction* checkIntegrityAction = contextMenu.addAction(
        QIcon(":/Icon/process_critical.svg"),
        driverText("driver.menu.check_integrity", QStringLiteral("检查完整性")));
    checkIntegrityAction->setEnabled(selectedModuleBase != 0U);
    if (selectedModuleBase != 0U)
    {
        checkIntegrityAction->setToolTip(driverText(
            "driver.menu.check_integrity.tooltip",
            QStringLiteral("打开驱动完整性页，并填入这个模块的名称和基址。")));
    }
    else
    {
        checkIntegrityAction->setToolTip(driverText(
            "driver.menu.check_integrity.no_base",
            QStringLiteral("当前行没有模块基址。")));
    }
    // moduleEditorUnavailableReason：编辑器项灰显时 tooltip 中的原因。
    QString moduleEditorUnavailableReason;
    // moduleEditorTarget：与模块基址一致的驱动对象名，在 exec 前固定下来；也用于完整性页名称框。
    const QString moduleEditorTarget =
        moduleDriverObjectName(selectedRowIndex, &moduleEditorUnavailableReason);
    // moduleFillObjectNameAction：与服务表右键同名同行为，切到对象信息页并填入驱动对象名，不查询；
    // 只在证据里有与模块基址一致的驱动对象时启用，否则灰显并在 tooltip 写明原因。
    QAction* moduleFillObjectNameAction = contextMenu.addAction(
        QIcon(":/Icon/process_details.svg"),
        driverText("driver.menu.fill_driver_object", QStringLiteral("填充 DriverObject 名称")));
    // moduleFillTargetReady：exec 前是否已固定可填入的驱动对象名。
    const bool moduleFillTargetReady = !moduleEditorTarget.isEmpty();
    moduleFillObjectNameAction->setEnabled(moduleFillTargetReady);
    if (moduleFillTargetReady)
    {
        moduleFillObjectNameAction->setToolTip(driverText(
            "driver.menu.driver_object_editor.target",
            QStringLiteral("目标：%1")).arg(moduleEditorTarget));
    }
    else
    {
        // 原因句已说明发生了什么，这里补上用户还能怎么做。
        moduleFillObjectNameAction->setToolTip(driverText(
            "driver.menu.fill_driver_object.unavailable",
            QStringLiteral("%1可以在对象信息页手动输入对象名。")).arg(moduleEditorUnavailableReason));
    }
    // moduleDispatchEditorAction / moduleImageEditorAction：两个编辑器入口菜单项。
    QAction* moduleDispatchEditorAction = contextMenu.addAction(
        driverText(
            "driver.menu.dispatch_editor",
            QStringLiteral("打开 IRP / MajorFunction 编辑器")));
    QAction* moduleImageEditorAction = contextMenu.addAction(
        driverText(
            "driver.menu.image_editor",
            QStringLiteral("打开 DriverObject / KLDR 镜像编辑器")));
    applyDriverObjectEditorActionState(
        moduleDispatchEditorAction,
        moduleImageEditorAction,
        moduleEditorTarget,
        moduleEditorUnavailableReason);

    QAction* selectedAction = contextMenu.exec(m_moduleTable->viewport()->mapToGlobal(localPosition));
    if (selectedAction == refreshEvidenceAction)
    {
        refreshLoadedModuleEvidenceAsync();
        return;
    }
    if (selectedAction == copyEvidenceAction)
    {
        showSelectedModuleEvidenceDetail();
        if (m_moduleEvidenceDetailEditor != nullptr && QGuiApplication::clipboard() != nullptr)
        {
            QGuiApplication::clipboard()->setText(m_moduleEvidenceDetailEditor->plainText());
        }
        return;
    }
    if (selectedAction == copyRowAction)
    {
        copyDriverOperationCurrentRow(m_moduleTable);
        return;
    }
    if (selectedAction == searchDriverOnlineAction)
    {
        if (!openDriverBingSearch(selectedModuleName, selectedModulePath))
        {
            QMessageBox::warning(
                this,
                driverText(
                    "driver.search_bing.failed.title",
                    QStringLiteral("无法打开浏览器")),
                driverText(
                    "driver.search_bing.failed.body",
                    QStringLiteral("系统未能打开 Bing 搜索页面，请检查默认浏览器设置。")));
        }
        return;
    }
    if (selectedAction == dumpModuleMemoryAction || selectedAction == dumpModuleHvmAction)
    {
        dumpSelectedModuleMemory(
            selectedModuleName,
            selectedModulePath,
            selectedModuleBase,
            selectedAction == dumpModuleHvmAction);
        return;
    }
    if (selectedAction == queryKernelSignatureAction)
    {
        querySelectedModuleKernelSignature();
        return;
    }
    if (selectedAction == uploadVirusTotalAction)
    {
        return;
    }
    if (selectedAction == scCleanupAction)
    {
        scUnloadAndCleanupDriver(
            selectedCleanupServiceName,
            selectedCleanupServicePath);
        return;
    }
    if (selectedAction == blindCommunicationAction)
    {
        const QMessageBox::StandardButton confirmResult = QMessageBox::warning(
            this,
            driverText(
                "driver.confirm.blind_irp.title",
                QStringLiteral("致盲 IRP 通信")),
            driverText(
                "driver.confirm.blind_irp.body",
                QStringLiteral(
                    "目标模块：%1\nDriverObject：%2\n对象地址：%3\n模块基址：%4\n\n"
                    "将把以下 5 个通信入口替换为系统拒绝入口：\n"
                    "CREATE / READ / WRITE / DEVICE_CONTROL / INTERNAL_DEVICE_CONTROL\n\n"
                    "不会卸载驱动，也不会停止线程、回调、DPC、共享内存通信或已在途 IRP；"
                    "Cleanup、Close、PnP、Power、SystemControl、Shutdown 和 FastIo 保持不变。"
                    "该操作仍可能导致应用访问失败、设备异常、系统卡死或蓝屏。\n\n"
                    "未被第三方改写且仍由本功能持有的入口可通过“恢复 IRP 通信”撤销；"
                    "冲突槽只报告、不覆盖。是否继续？"))
                .arg(selectedModuleName)
                .arg(selectedDriverObjectName)
                .arg(formatCompactAddress(selectedDriverObjectAddress))
                .arg(formatCompactAddress(selectedModuleBase)),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (confirmResult == QMessageBox::Yes)
        {
            controlDriverCommunication(
                selectedModuleBase,
                selectedModuleName,
                selectedDriverObjectName,
                selectedDriverObjectAddress,
                false);
        }
        return;
    }
    if (selectedAction == restoreCommunicationAction)
    {
        controlDriverCommunication(
            selectedModuleBase,
            selectedModuleName,
            selectedDriverObjectName,
            selectedDriverObjectAddress,
            true);
        return;
    }
    if (selectedAction == checkIntegrityAction)
    {
        // 名称、基址和模块名都取自菜单弹出前的快照；只填写不查询。
        prefillIntegrityTarget(
            moduleEditorTarget,
            selectedModuleBase,
            selectedModuleName,
            true);
        return;
    }
    if (selectedAction == moduleFillObjectNameAction)
    {
        // 名称取自菜单弹出前固定的 moduleEditorTarget；切到对象信息页并填写，不查询。
        prefillObjectDriverName(moduleEditorTarget, true);
        return;
    }
    if (selectedAction == moduleDispatchEditorAction || selectedAction == moduleImageEditorAction)
    {
        // 使用菜单弹出前固定的驱动对象名打开已有编辑器。
        KernelDeviceDriverObjectsTab::openDriverObjectEditor(
            selectedAction == moduleDispatchEditorAction
                ? KernelDeviceDriverObjectsTab::DriverObjectEditorKind::DispatchTable
                : KernelDeviceDriverObjectsTab::DriverObjectEditorKind::ImageMetadata,
            moduleEditorTarget,
            this);
        return;
    }
    // 模块基址类卸载的目标描述：模块名、基址与镜像路径均取自菜单弹出前的快照。
    const QString selectedModuleTargetText =
        ks::i18n::sourceText(QStringLiteral("模块 %1（基址 %2）\n路径：%3"))
            .arg(selectedModuleName,
                formatCompactAddress(selectedModuleBase),
                selectedModulePath);
    // moduleRowStillMatches 用途：
    // - 确认框是模态的，期间模块列表可能被异步刷新重排；
    // - 按基址卸载会按行号重新读取基址，执行前核对该行仍是确认框里显示的模块；
    // - 不一致时提示并返回 false，避免把内核卸载打到另一个模块上。
    const auto moduleRowStillMatches = [this, selectedRowIndex, selectedModuleBase]() -> bool
    {
        // currentBaseItem 用途：确认结束后该行当前的基址单元格（UserRole 存放数值基址）。
        const QTableWidgetItem* currentBaseItem =
            (m_moduleTable != nullptr && selectedRowIndex < m_moduleTable->rowCount())
            ? m_moduleTable->item(selectedRowIndex, 1)
            : nullptr;
        const bool rowMatched = currentBaseItem != nullptr
            && currentBaseItem->data(Qt::UserRole).toULongLong() == selectedModuleBase;
        if (!rowMatched)
        {
            QMessageBox::warning(
                this,
                ks::i18n::sourceText(QStringLiteral("目标已变化")),
                ks::i18n::sourceText(QStringLiteral(
                    "确认期间驱动列表已刷新，选中行对应的驱动已经变化。本次操作已取消，请重新选择目标后再试。")));
        }
        return rowMatched;
    };
    if (selectedAction == forceCleanupByBaseAction)
    {
        // 按基址反查后直接调用第三方 DriverUnload，同样绕过 SCM/PnP 生命周期，执行前确认目标。
        if (!ks::ui::confirmDestructiveAction(
            this,
            QStringLiteral("driver-direct-unload-call-by-base"),
            ks::i18n::sourceText(QStringLiteral("按模块基址直接调用 DriverUnload")),
            selectedModuleTargetText,
            ks::i18n::sourceText(QStringLiteral(
                "将按模块基址反查 DriverObject，跳过系统卸载路径，在内核中直接调用该驱动的 DriverUnload。"
                "目标驱动若仍有 IRP 在处理、线程在运行或回调未注销，可能立即或延迟蓝屏。"
                "此操作不可撤销，请确认目标无误后再继续。"))))
        {
            return;
        }
        if (!moduleRowStillMatches())
        {
            return;
        }
        forceUnloadDriverFromModuleRow(selectedRows.front().row(), false, false);
        return;
    }
    if (selectedAction == forceDeepCleanupByBaseAction)
    {
        // 强力清理是高风险动作，因此保留二次确认：
        // - 全局 QMessageBox 主题器已不再拦截 Close 事件；
        // - 这里可以恢复使用标准按钮返回值，避免业务层绕过全局弹窗语义。
        const QMessageBox::StandardButton confirmResult = QMessageBox::warning(
            this,
            driverText("driver.confirm.deep_cleanup.title", QStringLiteral("R0 强力清理")),
            ks::i18n::sourceText(QStringLiteral("目标驱动：%1"))
                .arg(selectedModuleTargetText) +
            QStringLiteral("\n\n") +
            driverText(
                "driver.confirm.deep_cleanup.body",
                QStringLiteral("该操作会按模块基址反查 DriverObject，并执行完整强拆：封 MajorFunction、终止并等待目标驱动线程、清理可验证回调、调用 DriverUnload、解除并删除全部设备对象。\n\n不会摘 PsLoadedModuleList，但可能立即导致系统崩溃。\n\n是否继续？")),
            QMessageBox::Yes | QMessageBox::No,
            QMessageBox::No);
        if (confirmResult == QMessageBox::Yes && moduleRowStillMatches())
        {
            forceUnloadDriverFromModuleRow(selectedRows.front().row(), true, true);
        }
        return;
    }
}

void DriverDock::dumpSelectedModuleMemory(
    const QString& moduleNameSnapshot,
    const QString& rawPathSnapshot,
    const std::uint64_t moduleBase,
    const bool useHvm)
{
    if (m_moduleDumpRunning)
    {
        return;
    }
    const QString dumpTitle = useHvm
        ? driverText("driver.dump_module.hvm_title", QStringLiteral("HVM Dump 模块内存"))
        : driverText("driver.dump_module.title", QStringLiteral("R0 Dump 模块内存"));
    const QString backendName = useHvm ? QStringLiteral("HVM") : QStringLiteral("R0");
    const QString moduleName = moduleNameSnapshot.trimmed();
    const QString rawPath = rawPathSnapshot.trimmed();
    const QString ntPath = buildKernelSignatureNtPath(rawPath);
    if (moduleBase == 0U ||
        rawPath.isEmpty() ||
        rawPath == QStringLiteral("<unknown>") ||
        ntPath.isEmpty())
    {
        QMessageBox::warning(
            this,
            dumpTitle,
            driverText(
                "driver.dump_module.invalid_selection",
                QStringLiteral("当前模块缺少有效的加载基址或映像路径，无法执行内存 Dump。")));
        return;
    }

    QString safeModuleName = moduleName;
    safeModuleName.replace(
        QRegularExpression(QStringLiteral(R"([<>:"/\\|?*\x00-\x1F])")),
        QStringLiteral("_"));
    if (safeModuleName.isEmpty())
    {
        safeModuleName = QStringLiteral("kernel-module");
    }
    const QString targetPath = QFileDialog::getSaveFileName(
        this,
        driverText(
            "driver.dump_module.browse_title",
            QStringLiteral("选择模块内存 Dump 保存路径")),
        QDir::home().filePath(safeModuleName + QStringLiteral(".memory.bin")),
        driverText(
            "driver.dump_module.file_filter",
            QStringLiteral("模块内存镜像 (*.bin *.dmp);;所有文件 (*.*)")));
    if (targetPath.trimmed().isEmpty())
    {
        return;
    }

    // 保存对话框运行嵌套事件循环，另一个菜单可能已经启动导出。
    if (m_moduleDumpRunning)
    {
        return;
    }

    const QString normalizedTargetPath =
        QFileInfo(targetPath).absoluteFilePath();
    if (driverOperationHasUnsafeWin32PathSyntax(
        normalizedTargetPath,
        true))
    {
        QMessageBox::warning(
            this,
            dumpTitle,
            driverText(
                "driver.dump_module.unsafe_path",
                QStringLiteral("保存路径包含设备命名空间、备用数据流或其它不安全的 Win32 路径语法。请选择普通的本地或 UNC 文件路径。")));
        return;
    }
    const QString sourceWin32Path =
        ks::online_scan::normalizeKernelImagePathForUpload(rawPath);
    const QString sourcePathKey =
        driverModuleDumpPathIdentityKey(sourceWin32Path);
    const QString targetPathKey =
        driverModuleDumpPathIdentityKey(normalizedTargetPath);
    const bool sameSourcePath =
        !sourcePathKey.isEmpty() &&
        sourcePathKey == targetPathKey;
    if (sameSourcePath || QFileInfo::exists(normalizedTargetPath))
    {
        // 所有已存在目标（包括原始 .sys 及其硬链接）均拒绝，因此不存在覆盖窗口。
        QMessageBox::warning(
            this,
            dumpTitle,
            driverText(
                "driver.dump_module.no_overwrite",
                QStringLiteral("目标文件已经存在。为保护原始驱动及已有证据，本功能绝不覆盖文件；请选择新的文件名。")));
        return;
    }

    m_moduleDumpRunning = true;
    if (m_overviewStatusLabel != nullptr)
    {
        m_overviewStatusLabel->setText(driverText(
            "driver.dump_module.status.running",
            QStringLiteral("状态：正在后台通过 %2 Dump 模块 %1…"))
            .arg(moduleName).arg(backendName));
    }
    appendOperateLogLine(driverText(
        "driver.dump_module.log.started",
        QStringLiteral("开始 %4 Dump 模块内存：%1，基址=%2，目标=%3"))
        .arg(moduleName)
        .arg(formatCompactAddress(moduleBase))
        .arg(normalizedTargetPath).arg(backendName));

    QPointer<DriverDock> guardThis(this);

    // 导出进度行：放在内核模块页工具栏下方，按字节百分比显示，可在两个读取分块之间取消。
    // cancelFlag 只在本次导出内共享：UI 线程置位，工作线程每块读取前检查。
    const auto cancelFlag = std::make_shared<std::atomic_bool>(false);
    ks::ui::InlineProgressStrip* const dumpStrip = ensureDriverPageProgressStrip(
        m_moduleDumpStrip, m_kernelModulePage, m_kernelModuleLayout, m_kernelModuleToolLayout);
    if (dumpStrip != nullptr)
    {
        dumpStrip->setValueFormat(ks::ui::InlineProgressStrip::ValueFormat::Percent);
        dumpStrip->setCancelToolTip(driverText(
            "driver.dump_module.progress.cancel_tooltip",
            QStringLiteral("停止导出，不会生成目标文件")));
        dumpStrip->setCancelHandler([cancelFlag]()
        {
            cancelFlag->store(true);
        });
        dumpStrip->start(driverText(
            "driver.dump_module.progress.stage",
            QStringLiteral("正在导出模块内存：%1")).arg(moduleName), 0);
    }

    auto* dumpTask = QRunnable::create(
        [guardThis, moduleName, ntPath, moduleBase, normalizedTargetPath, useHvm, dumpTitle, backendName, cancelFlag]()
        {
            QCoreApplication* application = QCoreApplication::instance();

            // reportBytes：在工作线程里节流（约 100ms 一次，最后一块必发），排队投递到 UI 线程；
            // UI 端只在导出仍在运行时更新进度行，不在工作线程触碰任何控件。
            QElapsedTimer throttle;
            throttle.start();
            qint64 lastPostMs = -1000;
            const auto reportBytes = [&throttle, &lastPostMs, application, guardThis](
                const std::uint64_t doneBytes,
                const std::uint64_t totalBytes)
            {
                const qint64 nowMs = throttle.elapsed();
                if (application == nullptr || (doneBytes < totalBytes && nowMs - lastPostMs < 100))
                {
                    return;
                }
                lastPostMs = nowMs;
                QMetaObject::invokeMethod(
                    application,
                    [guardThis, doneBytes, totalBytes]()
                    {
                        if (guardThis == nullptr || !guardThis->m_moduleDumpRunning ||
                            guardThis->m_moduleDumpStrip == nullptr)
                        {
                            return;
                        }
                        guardThis->m_moduleDumpStrip->setProgress(
                            static_cast<qint64>(doneBytes),
                            static_cast<qint64>(totalBytes));
                    },
                    Qt::QueuedConnection);
            };
            const auto isCanceled = [cancelFlag]()
            {
                return cancelFlag->load();
            };

            const DriverModuleDumpResult dumpResult =
                driverModuleDumpToFile(ntPath, moduleBase, normalizedTargetPath, useHvm, reportBytes, isCanceled);
            if (application == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                application,
                [guardThis, moduleName, dumpResult, dumpTitle, backendName]()
                {
                    if (guardThis == nullptr)
                    {
                        return;
                    }
                    guardThis->m_moduleDumpRunning = false;
                    // 成功、失败、取消都先结束导出进度行。
                    if (guardThis->m_moduleDumpStrip != nullptr)
                    {
                        guardThis->m_moduleDumpStrip->finish();
                    }
                    // 用户取消：只更新状态与日志，不弹失败框（临时文件已删除，目标文件未创建）。
                    if (dumpResult.error == DriverModuleDumpError::Canceled)
                    {
                        const QString canceledText = driverModuleDumpErrorText(dumpResult.error);
                        if (guardThis->m_overviewStatusLabel != nullptr)
                        {
                            guardThis->m_overviewStatusLabel->setText(driverText(
                                "driver.dump_module.status.canceled",
                                QStringLiteral("状态：已取消模块 %1 的 %2 Dump，未生成目标文件。"))
                                .arg(moduleName, backendName));
                        }
                        // 多参数 arg 一次替换，模块名中的 % 不会被再次当作占位符。
                        guardThis->appendOperateLogLine(driverText(
                            "driver.dump_module.log.canceled",
                            QStringLiteral("%2 Dump 模块内存已取消：%1；%3"))
                            .arg(moduleName, backendName, canceledText));
                        return;
                    }
                    if (dumpResult.ok)
                    {
                        if (guardThis->m_overviewStatusLabel != nullptr)
                        {
                            guardThis->m_overviewStatusLabel->setText(driverText(
                                "driver.dump_module.status.complete",
                                QStringLiteral("状态：模块 %1 的 %3 Dump 已完成（%2 字节）"))
                                .arg(moduleName)
                                .arg(dumpResult.moduleSize).arg(backendName));
                        }
                        guardThis->appendOperateLogLine(driverText(
                            "driver.dump_module.log.complete",
                            QStringLiteral("%5 Dump 模块内存完成：%1，%2 字节，补零分块=%3，保存到 %4"))
                            .arg(moduleName)
                            .arg(dumpResult.moduleSize)
                            .arg(dumpResult.zeroFilledChunkCount)
                            .arg(dumpResult.targetPath).arg(backendName));
                        QString completionText = driverText(
                            "driver.dump_module.complete",
                            QStringLiteral(
                                "模块内存 Dump 完成。\n\n"
                                "读取后端：%5\n"
                                "模块：%1\n"
                                "基址：%2\n"
                                "映像大小：%3 字节\n"
                                "保存路径：%4\n\n"
                                "R0 已在读取前后复核同一已加载模块的基址、名称和大小；"
                                "内存 PE 的 SizeOfImage 也与 R0 模块边界一致。"))
                            .arg(moduleName)
                            .arg(formatCompactAddress(dumpResult.moduleBase))
                            .arg(dumpResult.moduleSize)
                            .arg(dumpResult.targetPath).arg(backendName);
                        if (dumpResult.zeroFilledChunkCount > 0U)
                        {
                            completionText += QString::fromLatin1("\n\n") + driverText(
                                "driver.dump_module.zero_fill_notice",
                                QStringLiteral(
                                    "其中 %1 个读取分块包含不可读或已释放页面；R0 已用 00 保留这些页面的地址布局。"))
                                .arg(dumpResult.zeroFilledChunkCount);
                        }
                        QMessageBox::information(
                            guardThis,
                            dumpTitle,
                            completionText);
                        return;
                    }

                    QString failureDetail =
                        driverModuleDumpErrorText(dumpResult.error);
                    if (dumpResult.win32Error != ERROR_SUCCESS)
                    {
                        failureDetail = driverText(
                            "driver.dump_module.error.with_win32",
                            QStringLiteral("%1\nWin32：%2"))
                            .arg(
                                failureDetail,
                                DriverDock::formatWin32ErrorText(
                                    dumpResult.win32Error));
                    }
                    if (!dumpResult.technicalDetail.trimmed().isEmpty())
                    {
                        failureDetail += QString::fromLatin1("\n\n") +
                            ks::i18n::sourceText(dumpResult.technicalDetail.trimmed());
                    }
                    if (guardThis->m_overviewStatusLabel != nullptr)
                    {
                        guardThis->m_overviewStatusLabel->setText(driverText(
                            "driver.dump_module.status.failed",
                            QStringLiteral("状态：模块 %1 的 %2 Dump 失败，未生成目标文件。"))
                            .arg(moduleName).arg(backendName));
                    }
                    guardThis->appendOperateLogLine(driverText(
                        "driver.dump_module.log.failed",
                        QStringLiteral("%3 Dump 模块内存失败：%1；%2"))
                        .arg(moduleName)
                        .arg(failureDetail).arg(backendName));
                    QMessageBox::critical(
                        guardThis,
                        dumpTitle,
                        driverText(
                            "driver.dump_module.failed",
                            QStringLiteral(
                                "模块内存 Dump 失败，原子临时文件已取消，目标文件未创建。\n\n"
                                "模块：%1\n详情：%2"))
                            .arg(moduleName)
                            .arg(failureDetail));
                },
                Qt::QueuedConnection);
        });
    dumpTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(dumpTask);
}

void DriverDock::querySelectedModuleKernelSignature()
{
    if (m_moduleTable == nullptr)
    {
        return;
    }
    const int rowIndex = m_moduleTable->currentRow();
    const QTableWidgetItem* nameItem = rowIndex >= 0 ? m_moduleTable->item(rowIndex, 0) : nullptr;
    const QTableWidgetItem* baseItem = rowIndex >= 0 ? m_moduleTable->item(rowIndex, 1) : nullptr;
    const QTableWidgetItem* pathItem = rowIndex >= 0
        ? m_moduleTable->item(rowIndex, ModuleImagePathColumn)
        : nullptr;
    const QString moduleName = nameItem != nullptr ? nameItem->text().trimmed() : QString();
    const QString rawPath = pathItem != nullptr ? pathItem->text().trimmed() : QString();
    const QString ntPath = buildKernelSignatureNtPath(rawPath);
    const std::uint64_t moduleBase = baseItem != nullptr
        ? baseItem->data(Qt::UserRole).toULongLong()
        : 0U;
    if (rowIndex < 0 || ntPath.isEmpty() || moduleBase == 0U)
    {
        // 选中行缺少路径或基址：失败原因写进详情区，与查询结果显示在同一位置。
        if (m_moduleEvidenceDetailEditor != nullptr)
        {
            m_moduleEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(driverText(
                "driver.signature.status.invalid_selection",
                QStringLiteral("内核签名查询失败：当前模块缺少有效路径或基址。"))));
        }
        return;
    }

    // 查询中提示直接显示在详情区，完成后由签名报告替换。
    if (m_moduleEvidenceDetailEditor != nullptr)
    {
        m_moduleEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(QStringLiteral("R0 签名证据查询中...")));
    }

    const std::uint64_t signatureTicket = ++m_moduleSignatureQueryTicket;
    const std::uint64_t evidenceTicket = m_moduleEvidenceQueryTicket;
    // 内核模块页操作进度行：单次 R0 签名查询，只显示忙碌状态与用时；再次查询会开始新一轮。
    const DriverPageTask signatureProgress = beginDriverPageTask(
        this,
        kDriverModuleTaskProgressKey,
        m_refreshModuleButton,
        QStringLiteral("driver_module_signature"),
        QStringLiteral("正在查询内核签名"));
    QPointer<DriverDock> guardThis(this);
    auto* queryTask = QRunnable::create([guardThis, moduleName, rawPath, ntPath, moduleBase, signatureTicket, evidenceTicket, signatureProgress]()
        {
            const ksword::ark::ImageSignatureQueryResult signatureResult =
                ksword::ark::DriverClient().queryImageSignature(ntPath.toStdWString(), moduleBase);
            QMetaObject::invokeMethod(
                qApp,
                [guardThis, moduleName, rawPath, ntPath, moduleBase, signatureTicket, evidenceTicket, signatureResult, signatureProgress]()
                {
                    // 查询已返回：无论结果是否仍对应当前选中行，都结束本轮进度行。
                    finishDriverPageTask(signatureProgress);
                    if (guardThis.isNull() || guardThis->m_moduleSignatureQueryTicket != signatureTicket
                        || guardThis->m_moduleEvidenceQueryTicket != evidenceTicket)
                    {
                        return;
                    }
                    const int selectedRow = guardThis->m_moduleTable != nullptr ? guardThis->m_moduleTable->currentRow() : -1;
                    const QTableWidgetItem* selectedBase = selectedRow >= 0 ? guardThis->m_moduleTable->item(selectedRow, 1) : nullptr;
                    const QTableWidgetItem* selectedPath = selectedRow >= 0 ? guardThis->m_moduleTable->item(selectedRow, ModuleImagePathColumn) : nullptr;
                    if (selectedBase == nullptr || selectedPath == nullptr
                        || selectedBase->data(Qt::UserRole).toULongLong() != moduleBase
                        || selectedPath->text().trimmed() != rawPath)
                    {
                        return;
                    }
                    ks::ui::FieldDocument report;
                    // 读取结论放在报告最前面：成功写“读取完成”，失败写模块名与 Win32 错误码。
                    report.note(signatureResult.io.ok
                        ? driverText(
                            "driver.signature.status.complete",
                            QStringLiteral("R0 内核签名证据读取完成：%1"))
                            .arg(moduleName)
                        : driverText(
                            "driver.signature.status.failed",
                            QStringLiteral("R0 内核签名证据读取失败：%1（Win32=%2）"))
                            .arg(moduleName)
                            .arg(signatureResult.io.win32Error));
                    report.section(QStringLiteral("R0 内核签名证据"));
                    report.field(QStringLiteral("模块"), QStringLiteral("%1").arg(moduleName));
                    report.field(QStringLiteral("原始路径"), QStringLiteral("%1").arg(rawPath));
                    report.field(QStringLiteral("NT 路径"), QStringLiteral("%1").arg(ntPath));
                    report.field(QStringLiteral("模块基址"), QStringLiteral("%1").arg(formatCompactAddress(moduleBase)));
                    report.nodes += imageSignatureDocument(signatureResult).nodes;

                    report.field(QStringLiteral("结论边界"), QStringLiteral("PE 证书表结构不等于证书链可信；CI cached signing level 是独立的内核缓存结果。此查询未调用 WinTrust。已加载模块绑定仅核对枚举基址和文件名；证书表仍来自当前磁盘文件。"), true);
                    if (guardThis->m_moduleEvidenceDetailEditor != nullptr)
                    {
                        guardThis->m_moduleEvidenceDetailEditor->setDocument(report);
                    }
                },
                Qt::QueuedConnection);
        });
    queryTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(queryTask);
}

void DriverDock::forceUnloadDriverFromModuleRow(
    const int rowIndex,
    const bool removeCallbacksFirst,
    const bool destructiveCleanup)
{
    // 按模块基址清理：
    // - R3 只传模块基址和模块名兜底文本；
    // - R0 先按 DriverStart 反查真实 DriverObject，再执行分级强制卸载；
    // - removeCallbacksFirst 为 true 时请求 R0 在 DriverObject 处理成功后移除可验证回调；
    // - destructiveCleanup=false：按模块基址反查后只调用 DriverUnload；
    // - destructiveCleanup=true：执行封 dispatch、停线程、调 unload、拆设备的固定强拆顺序。
    if (m_moduleTable == nullptr || rowIndex < 0 || rowIndex >= m_moduleTable->rowCount())
    {
        return;
    }

    QTableWidgetItem* moduleNameItem = m_moduleTable->item(rowIndex, 0);
    QTableWidgetItem* moduleBaseItem = m_moduleTable->item(rowIndex, 1);
    if (moduleNameItem == nullptr || moduleBaseItem == nullptr)
    {
        return;
    }

    const QString moduleNameText = moduleNameItem->text().trimmed();
    const std::uint64_t moduleBaseValue = moduleBaseItem->data(Qt::UserRole).toULongLong();
    if (moduleBaseValue == 0U)
    {
        appendOperateLogLine(
            driverText("driver.operation.module_cleanup.empty_base", QStringLiteral("模块基址清理失败：模块基址为空。")));
        return;
    }

    QString fallbackNameText = moduleNameText;
    if (fallbackNameText.endsWith(QStringLiteral(".sys"), Qt::CaseInsensitive))
    {
        fallbackNameText.chop(4);
    }

    appendOperateLogLine(
        driverText("driver.operation.module_cleanup.starting", QStringLiteral("开始 R0 按模块基址%1：%2 | base=%3"))
        .arg(removeCallbacksFirst
            ? driverText(
                "driver.operation.module_cleanup.mode.callbacks",
                QStringLiteral("强力清理回调+DriverObject"))
            : driverText(
                "driver.operation.module_cleanup.mode.force_unload",
                QStringLiteral("强制卸载 DriverObject")))
        .arg(moduleNameText, formatCompactAddress(moduleBaseValue)));

    // 内核模块页操作进度行：内核清理请求一经发出无法撤回，只显示忙碌状态与用时（不提供取消）。
    const DriverPageTask moduleUnloadProgress = beginDriverPageTask(
        this,
        kDriverModuleTaskProgressKey,
        m_refreshModuleButton,
        QStringLiteral("driver_module_force_unload"),
        QStringLiteral("正在强制卸载驱动"));

    QPointer<DriverDock> guardThis(this);
    const std::wstring fallbackNameWide = fallbackNameText.toStdWString();
    auto* unloadTask = QRunnable::create([guardThis, moduleNameText, moduleBaseValue, fallbackNameWide, removeCallbacksFirst, destructiveCleanup, moduleUnloadProgress]()
        {
            unsigned long cleanupFlags =
                KSWORD_ARK_DRIVER_UNLOAD_FLAG_TARGET_MODULE_BASE_PRESENT |
                KSWORD_ARK_DRIVER_UNLOAD_FLAG_DIRECT_UNLOAD_CALL;
            if (destructiveCleanup)
            {
                cleanupFlags |= KSWORD_ARK_DRIVER_UNLOAD_FLAG_ALLOW_DESTRUCTIVE_CLEANUP |
                    KSWORD_ARK_DRIVER_UNLOAD_FLAG_DRIVER_OBJECT_TEARDOWN;
            }
            if (removeCallbacksFirst)
            {
                cleanupFlags |= KSWORD_ARK_DRIVER_UNLOAD_FLAG_REMOVE_CALLBACKS_BY_MODULE_BASE;
            }
            const ksword::ark::DriverForceUnloadResult result =
                ksword::ark::DriverClient().forceUnloadDriverByModuleBase(
                    moduleBaseValue,
                    fallbackNameWide,
                    cleanupFlags,
                    3000UL);

            QMetaObject::invokeMethod(
                guardThis,
                [guardThis, moduleNameText, moduleBaseValue, removeCallbacksFirst, destructiveCleanup, result, moduleUnloadProgress]()
                {
                    if (guardThis == nullptr)
                    {
                        return;
                    }
                    // 清理请求已返回：收起进度行，随后写日志并连带刷新列表。
                    finishDriverPageTask(moduleUnloadProgress);

                    const QString resultLine = driverText(
                        "driver.operation.module_cleanup.result",
                        QStringLiteral(
                            "R0 模块基址%1完成：%2 | Base=%3 | IO说明=%4 | Status=%5 | Flags=%6 | Applied=%7 | Deleted=%8 | Detached=%9 | Threads=%10/%11 fail=%12 last=%13 | Last=%14 | Wait=%15 | Object=%16 | Unload=%17 | Callbacks=%18/%19 fail=%20 last=%21 | Name=%22"))
                        .arg(removeCallbacksFirst
                            ? driverText("driver.operation.module_cleanup.mode.deep", QStringLiteral("强力清理"))
                            : driverText("driver.operation.module_cleanup.mode.clean", QStringLiteral("清理")))
                        .arg(moduleNameText)
                        .arg(formatCompactAddress(moduleBaseValue))
                        .arg(describeDriverCollection(result.io))
                        .arg(driverForceUnloadStatusText(result.status))
                        .arg(formatHex32(result.flags))
                        .arg(formatHex32(result.cleanupFlagsApplied))
                        .arg(result.deletedDeviceCount)
                        .arg(result.detachedDeviceCount)
                        .arg(result.threadsTerminated)
                        .arg(result.threadCandidates)
                        .arg(result.threadFailures)
                        .arg(formatNtStatusText(result.threadLastStatus))
                        .arg(formatNtStatusText(result.lastStatus))
                        .arg(formatNtStatusText(result.waitStatus))
                        .arg(formatCompactAddress(result.driverObjectAddress))
                        .arg(formatCompactAddress(result.driverUnloadAddress))
                        .arg(result.callbacksRemoved)
                        .arg(result.callbackCandidates)
                        .arg(result.callbackFailures)
                        .arg(formatNtStatusText(result.callbackLastStatus))
                        .arg(QString::fromStdWString(result.driverName));
                    guardThis->appendOperateLogLine(resultLine);
                    if (destructiveCleanup)
                    {
                        guardThis->appendOperateLogLine(
                            driverText(
                                "driver.operation.high_risk_notice",
                                QStringLiteral("已执行 DriverObject 强拆请求：封 MajorFunction → 停目标线程 → 调 DriverUnload → 拆空 DeviceObject 链。")));
                    }
                    guardThis->refreshDriverServiceRecords();
                    guardThis->refreshLoadedKernelModuleRecords();
                },
                Qt::QueuedConnection);
        });
    unloadTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(unloadTask);
}

void DriverDock::querySelectedDriverObjectInfo()
{
    // DriverObject 查询：
    // - 只接受对象名，不接受地址；
    // - 后台线程中通过 ArkDriverClient 访问 KswordARK，避免阻塞 UI。
    if (m_objectInfoQuerying || m_objectDriverNameEdit == nullptr)
    {
        return;
    }

    const QString driverNameText = m_objectDriverNameEdit->text().trimmed();
    if (driverNameText.isEmpty())
    {
        if (m_objectInfoStatusLabel != nullptr)
        {
            m_objectInfoStatusLabel->setText(
                driverText("driver.object.status.name_empty", QStringLiteral("状态：DriverObject 名称不能为空。")));
        }
        return;
    }

    m_objectInfoQuerying = true;
    const std::uint64_t ticketValue = ++m_objectInfoQueryTicket;
    if (m_queryObjectInfoButton != nullptr)
    {
        m_queryObjectInfoButton->setEnabled(false);
    }
    if (m_objectInfoStatusLabel != nullptr)
    {
        m_objectInfoStatusLabel->setText(
            driverText("driver.object.status.querying", QStringLiteral("状态：正在查询 DriverObject...")));
    }

    // 对象信息页操作进度行：单次 R0 对象查询，只显示忙碌状态与用时（不提供取消）。
    const DriverPageTask objectProgress = beginDriverPageTask(
        this,
        kDriverObjectTaskProgressKey,
        m_queryObjectInfoButton,
        QStringLiteral("driver_object_query"),
        QStringLiteral("正在查询驱动对象"));

    QPointer<DriverDock> guardThis(this);
    const std::wstring driverNameWide = driverNameText.toStdWString();
    auto* queryTask = QRunnable::create([guardThis, ticketValue, driverNameWide, objectProgress]()
        {
            const ksword::ark::DriverObjectQueryResult result =
                ksword::ark::DriverClient().queryDriverObject(
                    driverNameWide,
                    KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_ALL,
                    KSWORD_ARK_DRIVER_DEVICE_LIMIT_DEFAULT,
                    KSWORD_ARK_DRIVER_ATTACHED_LIMIT_DEFAULT);

            QMetaObject::invokeMethod(
                guardThis,
                [guardThis, ticketValue, result, objectProgress]()
                {
                    // 查询已返回：先结束本轮进度行，过期票据的结果随后丢弃。
                    finishDriverPageTask(objectProgress);
                    if (guardThis == nullptr ||
                        guardThis->m_objectInfoQueryTicket != ticketValue)
                    {
                        return;
                    }
                    guardThis->applyDriverObjectQueryResult(result);
                },
                Qt::QueuedConnection);
        });
    queryTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(queryTask);
}

void DriverDock::applyDriverObjectQueryResult(const ksword::ark::DriverObjectQueryResult& result)
{
    // 保留五张对象表的菜单提交屏障；接受快照后由当前可见页消费新的投影代次。
    const QPointer<DriverDock> guardThis(this);
    const auto deferredResult =
        std::make_shared<ksword::ark::DriverObjectQueryResult>(result);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this,
        QStringLiteral("driver-object-evidence-apply"),
        {
            m_driverObjectEvidenceTable,
            m_majorFunctionTable,
            m_deviceObjectTable,
            m_driverExtensionEvidenceTable,
            m_fastIoEvidenceTable
        },
        [guardThis, deferredResult]()
        {
            if (!guardThis.isNull())
            {
                guardThis->applyDriverObjectQueryResult(*deferredResult);
            }
        }))
    {
        return;
    }

    // 查询结果回填：
    // - 所有地址都作为诊断文本展示；
    // - 不在 UI 中将地址作为任何二次操作输入。
    m_objectInfoQuerying = false;
    m_lastDriverObjectQueryResult = result;
    m_hasDriverObjectQueryResult = true;
    if (m_queryObjectInfoButton != nullptr)
    {
        m_queryObjectInfoButton->setEnabled(true);
    }

    ++m_driverObjectEvidenceRevision;
    refreshDriverObjectQueryPresentation();
    rebuildDriverObjectEvidenceViews();
}

void DriverDock::refreshDriverObjectQueryPresentation()
{
    if (!m_hasDriverObjectQueryResult)
    {
        return;
    }
    const auto& result = m_lastDriverObjectQueryResult;
    // 语言变化不能把仍在执行的新查询状态改成上一次查询的状态。
    if (!m_objectInfoQuerying && m_objectInfoStatusLabel != nullptr)
    {
        const QString readableIoText = describeDriverCollection(result.io);
        m_objectInfoStatusLabel->setText(
            driverText("driver.object.status.io", QStringLiteral("状态：%1 | %2"))
            .arg(result.io.ok ? driverObjectQueryStatusText(result.queryStatus) : QStringLiteral("IO failed"))
            .arg(readableIoText));
    }

    if (m_objectInfoSummaryEdit != nullptr)
    {
        const QString readableIoText = describeDriverCollection(result.io);
        ks::ui::FieldDocument summary;
        summary.section(QStringLiteral("DriverObject"));
        summary.field(QStringLiteral("IO说明"), readableIoText);
        summary.field(QStringLiteral("QueryStatus"), driverObjectQueryStatusText(result.queryStatus));
        summary.field(QStringLiteral("LastStatus"), formatNtStatusText(result.lastStatus));
        summary.field(QStringLiteral("DriverName"), QString::fromStdWString(result.driverName));
        summary.field(QStringLiteral("ServiceKey"), QString::fromStdWString(result.serviceKeyName));
        summary.field(QStringLiteral("ImagePath"), QString::fromStdWString(result.imagePath));
        summary.field(QStringLiteral("DriverObject"), formatCompactAddress(result.driverObjectAddress));
        summary.field(QStringLiteral("DriverStart"), formatCompactAddress(result.driverStart));
        summary.field(QStringLiteral("DriverSize"), formatHex32(result.driverSize));
        summary.field(QStringLiteral("DriverSection"), formatCompactAddress(result.driverSection));
        summary.field(QStringLiteral("DriverUnload"), formatCompactAddress(result.driverUnload));
        summary.field(QStringLiteral("DriverFlags"), formatHex32(result.driverFlags));
        summary.field(QStringLiteral("FieldFlags"), formatHex32(result.fieldFlags));
        summary.field(QStringLiteral("DriverStartIo"), result.startIo.state == KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT
            ? formatCompactAddress(result.startIo.address) : QStringLiteral("-"));
        summary.field(QStringLiteral("StartIoState"), driverStartIoStateText(result.startIo, result.io.ok));
        summary.field(QStringLiteral("MajorFunctions"), QString::number(result.majorFunctions.size()));
        summary.field(QStringLiteral("DeviceObjects"), QString::number(result.devices.size()));
        summary.field(QStringLiteral("TotalDeviceObjects"), QString::number(result.totalDeviceCount));
        m_objectInfoSummaryEdit->setDocument(summary);
    }
}

void DriverDock::rebuildDriverObjectEvidenceViews()
{
    // 输入：当前 DriverObject 缓存与完整性缓存。
    // 处理：仅在 UI 线程投影为只读表格，不重新访问驱动。
    // 返回：无；无数据/语言变化的热切不触碰文档、表项、排序、选区或滚动位置。
    if (m_driverObjectEvidenceProjecting || m_objectInfoPage == nullptr ||
        !m_objectInfoPage->isVisible() || m_objectDetailTabWidget == nullptr)
    {
        return;
    }
    QWidget* const currentPage = m_objectDetailTabWidget->currentWidget();
    const std::array<QWidget*, 5> pages = {
        m_driverObjectPage, m_deviceObjectPage, m_driverExtensionPage, m_majorFunctionPage, m_fastIoPage
    };
    const auto page = std::find(pages.begin(), pages.end(), currentPage);
    if (page == pages.end())
    {
        return;
    }
    const std::size_t pageIndex = static_cast<std::size_t>(page - pages.begin());
    const DriverObjectProjectionRevision revision = {
        m_driverObjectEvidenceRevision,
        pageIndex == 4 ? m_driverIntegrityEvidenceRevision : 0,
        m_driverObjectLanguageRevision
    };
    const auto& applied = m_driverObjectProjectionRevisions[pageIndex];
    if (applied.object == revision.object && applied.integrity == revision.integrity &&
        applied.language == revision.language)
    {
        if (pageIndex == 4)
        {
            refreshFastIoEvidenceTheme();
        }
        return;
    }

    const std::array<QTableWidget*, 5> tables = {
        m_driverObjectEvidenceTable, m_deviceObjectTable, m_driverExtensionEvidenceTable,
        m_majorFunctionTable, m_fastIoEvidenceTable
    };
    const QPointer<DriverDock> guardThis(this);
    if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
        this, QStringLiteral("driver-object-evidence-projection"), { tables[pageIndex] },
        [guardThis]()
        {
            if (guardThis != nullptr)
            {
                guardThis->rebuildDriverObjectEvidenceViews();
            }
        }))
    {
        return;
    }
    const QScopedValueRollback<bool> projecting(m_driverObjectEvidenceProjecting, true);
    QTableWidget* const currentTable = tables[pageIndex];
    const int previousColumn = currentTable != nullptr ? currentTable->currentColumn() : -1;
    const bool previouslySorting = currentTable != nullptr && currentTable->isSortingEnabled();
    const int previousSortColumn = currentTable != nullptr ? currentTable->horizontalHeader()->sortIndicatorSection() : -1;
    const Qt::SortOrder previousSortOrder = currentTable != nullptr
        ? currentTable->horizontalHeader()->sortIndicatorOrder() : Qt::AscendingOrder;
    const QTableWidgetItem* const previousItem = currentTable != nullptr
        ? currentTable->item(currentTable->currentRow(), 0) : nullptr;
    const QVariant previousIdentity = previousItem != nullptr
        ? previousItem->data(kDriverObjectEvidenceIdentityRole) : QVariant();
    const int previousVerticalScroll = currentTable != nullptr ? currentTable->verticalScrollBar()->value() : 0;
    const int previousHorizontalScroll = currentTable != nullptr ? currentTable->horizontalScrollBar()->value() : 0;
    if (!m_hasDriverObjectQueryResult)
    {
        if (pageIndex == 0 && m_driverObjectPageSummaryEdit != nullptr)
        {
            m_driverObjectPageSummaryEdit->setDocument(ks::ui::FieldDocument{}.note(
                QStringLiteral("请先执行 DriverObject 查询。")));
        }
        if (pageIndex == 2 && m_driverExtensionStatusLabel != nullptr)
        {
            m_driverExtensionStatusLabel->setText(
                driverText(
                    "driver.object.driver_extension.status.waiting",
                    QStringLiteral("状态：等待 DriverObject 查询。")));
        }
        if (pageIndex == 4 && m_fastIoStatusLabel != nullptr)
        {
            m_fastIoStatusLabel->setText(
                driverText(
                    "driver.object.fast_io.status.waiting",
                    QStringLiteral("状态：等待 Driver Integrity 证据。")));
        }
        m_driverObjectProjectionRevisions[pageIndex] = revision;
        return;
    }

    const ksword::ark::DriverObjectQueryResult& result = m_lastDriverObjectQueryResult;
    if (pageIndex == 0 && m_driverObjectPageSummaryEdit != nullptr)
    {
        ks::ui::FieldDocument summary;
        summary.field(QStringLiteral("DriverObject"), formatCompactAddress(result.driverObjectAddress));
        summary.field(QStringLiteral("DriverStart"), formatCompactAddress(result.driverStart));
        summary.field(QStringLiteral("DriverSection"), formatCompactAddress(result.driverSection));
        summary.field(QStringLiteral("DriverUnload"), formatCompactAddress(result.driverUnload));
        summary.field(QStringLiteral("DriverStartIo"), result.startIo.state == KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT
            ? formatCompactAddress(result.startIo.address) : QStringLiteral("-"));
        summary.field(QStringLiteral("StartIoState"), driverStartIoStateText(result.startIo, result.io.ok));
        summary.field(QStringLiteral("DriverSize"), formatHex32(result.driverSize));
        summary.field(QStringLiteral("DriverFlags"), formatHex32(result.driverFlags));
        summary.field(QStringLiteral("MajorFunctions"), QString::number(result.majorFunctions.size()));
        summary.field(QStringLiteral("DeviceObjects"), QString::number(result.devices.size()));
        summary.field(QStringLiteral("TotalDeviceObjects"), QString::number(result.totalDeviceCount));
        m_driverObjectPageSummaryEdit->setDocument(summary);
    }

    if (pageIndex == 0 && m_driverObjectEvidenceTable != nullptr)
    {
        const QSignalBlocker blocker(m_driverObjectEvidenceTable);
        m_driverObjectEvidenceTable->setSortingEnabled(false);
        m_driverObjectEvidenceTable->setRowCount(0);
        const QStringList rows = {
            QStringLiteral("DriverObject"),
            QStringLiteral("DriverStart"),
            QStringLiteral("DriverSection"),
            QStringLiteral("DriverUnload"),
            QStringLiteral("DriverStartIo"),
            QStringLiteral("DriverSize"),
            QStringLiteral("DriverFlags"),
            QStringLiteral("FieldFlags"),
            QStringLiteral("MajorFunctionCount"),
            QStringLiteral("DeviceCount")
        };
        const QStringList values = {
            formatCompactAddress(result.driverObjectAddress),
            formatCompactAddress(result.driverStart),
            formatCompactAddress(result.driverSection),
            formatCompactAddress(result.driverUnload),
            result.startIo.state == KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT
                ? formatCompactAddress(result.startIo.address)
                : QStringLiteral("-"),
            formatHex32(result.driverSize),
            formatHex32(result.driverFlags),
            formatHex32(result.fieldFlags),
            QString::number(result.majorFunctions.size()),
            QStringLiteral("%1/%2").arg(result.devices.size()).arg(result.totalDeviceCount)
        };
        // DriverStartIo 的“-”同时代表空值与读取失败，所以状态必须写进说明列，
        // 否则两种完全不同的结论在表上长得一样。
        const QString readOnlySummaryText =
            driverText("driver.object.evidence.read_only_summary", QStringLiteral("DriverObject 只读摘要"));
        const int startIoRowIndex = rows.indexOf(QStringLiteral("DriverStartIo"));
        m_driverObjectEvidenceTable->setRowCount(rows.size());
        for (int index = 0; index < rows.size(); ++index)
        {
            appendEvidenceRow(
                m_driverObjectEvidenceTable,
                index,
                rows[index],
                values[index],
                QStringLiteral("-"),
                driverText("driver.integrity.risk.normal", QStringLiteral("正常")),
                QStringLiteral("100"),
                index == startIoRowIndex
                    ? driverStartIoStateText(result.startIo, result.io.ok)
                    : readOnlySummaryText);
            m_driverObjectEvidenceTable->item(index, 0)->setData(kDriverObjectEvidenceIdentityRole,
                QVariantList{ QVariant::fromValue(static_cast<qulonglong>(result.driverObjectAddress)), rows[index] });
        }
        m_driverObjectEvidenceTable->setSortingEnabled(true);
    }

    if (pageIndex == 3 && m_majorFunctionTable != nullptr)
    {
        const QSignalBlocker blocker(m_majorFunctionTable);
        m_majorFunctionTable->setSortingEnabled(false);
        m_majorFunctionTable->setRowCount(0);
        /*
         * DriverObject 自身的地址挂在表上，供右键的 HVM 监视用。
         *
         * 存在表上而不是每行一份：它对整张表是同一个值。
         *
         * 这里原本写着"MajorFunction 槽位与 DriverObject 落在同一个 4 KiB 页
         * 上，所以监视某一项与监视整个对象在硬件上是一回事"——**那句话是错的**。
         * DRIVER_OBJECT 是池分配、按 16 字节对齐，x64 上 sizeof 为 0x150 而
         * MajorFunction 数组在偏移 0x70；对象基址的页内偏移超过 0xE90 时，
         * 尾部若干项就落到下一页去了，而一条 watch 恒定只覆盖一页。照那句话
         * 做，用户以为自己盯住了 IRP_MJ_DEVICE_CONTROL，实际那一项根本不在被
         * 监视的页上——而这种错的表现不是报错，是一句"没人动过"。
         *
         * 所以槽位地址由驱动逐项回报（slotAddress），随行存下，不在这里推导。
         */
        m_majorFunctionTable->setProperty(
            "ks_driver_object_address",
            static_cast<qulonglong>(result.driverObjectAddress));
        m_majorFunctionTable->setProperty(
            "ks_driver_object_name",
            QString::fromStdWString(result.driverName));
        for (const ksword::ark::DriverMajorFunctionEntry& majorEntry : result.majorFunctions)
        {
            const int rowIndex = m_majorFunctionTable->rowCount();
            m_majorFunctionTable->insertRow(rowIndex);
            QTableWidgetItem* const majorItem =
                createReadOnlyItem(driverMajorFunctionName(majorEntry.majorFunction));
            /* dispatch 入口地址随行走：监视"谁执行了它"要用它，不是槽位地址。 */
            majorItem->setData(Qt::UserRole,
                static_cast<qulonglong>(majorEntry.dispatchAddress));
            /*
             * 槽位地址另存一格：监视"谁改了这一项"要用的是它。
             *
             * 两个地址分开存而不是共用一格：它们回答不同的问题，而混用的后果
             * 是监视装到了一段毫不相干的代码上，并且看起来完全正常。
             * 旧驱动不回报 slotAddress，此时为 0，菜单据此禁用该入口。
             */
            majorItem->setData(Qt::UserRole + 1,
                static_cast<qulonglong>(majorEntry.slotAddress));
            majorItem->setData(kDriverObjectEvidenceIdentityRole,
                QVariantList{ QVariant::fromValue(static_cast<qulonglong>(result.driverObjectAddress)), majorEntry.majorFunction });
            m_majorFunctionTable->setItem(rowIndex, 0, majorItem);
            m_majorFunctionTable->setItem(rowIndex, 1, createReadOnlyItem(formatCompactAddress(majorEntry.dispatchAddress)));
            m_majorFunctionTable->setItem(rowIndex, 2, createReadOnlyItem(QString::fromStdWString(majorEntry.moduleName).isEmpty()
                ? QStringLiteral("-")
                : QString::fromStdWString(majorEntry.moduleName)));
            m_majorFunctionTable->setItem(rowIndex, 3, createReadOnlyItem(formatCompactAddress(majorEntry.moduleBase)));
            m_majorFunctionTable->setItem(rowIndex, 4, createReadOnlyItem(driverDispatchLocationText(majorEntry.flags)));
            if ((majorEntry.flags & 0x00000002U) == 0U)
            {
                for (int columnIndex = 0; columnIndex < m_majorFunctionTable->columnCount(); ++columnIndex)
                {
                    QTableWidgetItem* cellItem = m_majorFunctionTable->item(rowIndex, columnIndex);
                    if (cellItem != nullptr)
                    {
                        cellItem->setToolTip(
                            driverText(
                                "driver.object.major_function.external_tooltip",
                                QStringLiteral("Dispatch 不在 DriverObject 自身镜像范围内。")));
                    }
                }
            }
        }
        if (result.startIo.state != KSWORD_ARK_DRIVER_START_IO_STATE_NOT_QUERIED)
        {
            /* DriverStartIo 与 dispatch 同表展示：三态（空值/读取失败/非空）在“位置”列说清，
             * 空值不是异常，多数驱动不用 StartIo 队列。 */
            const ksword::ark::DriverStartIoEntry& startIo = result.startIo;
            const bool present = startIo.state == KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT;
            const int rowIndex = m_majorFunctionTable->rowCount();
            m_majorFunctionTable->insertRow(rowIndex);
            QTableWidgetItem* const startIoItem = createReadOnlyItem(QStringLiteral("DriverStartIo"));
            startIoItem->setData(Qt::UserRole, static_cast<qulonglong>(startIo.address));
            startIoItem->setData(kDriverObjectEvidenceIdentityRole,
                QVariantList{ QVariant::fromValue(static_cast<qulonglong>(result.driverObjectAddress)),
                    std::numeric_limits<quint32>::max() });
            m_majorFunctionTable->setItem(rowIndex, 0, startIoItem);
            m_majorFunctionTable->setItem(rowIndex, 1, createReadOnlyItem(
                present ? formatCompactAddress(startIo.address) : QStringLiteral("-")));
            m_majorFunctionTable->setItem(rowIndex, 2, createReadOnlyItem(
                QString::fromStdWString(startIo.moduleName).isEmpty()
                    ? QStringLiteral("-")
                    : QString::fromStdWString(startIo.moduleName)));
            m_majorFunctionTable->setItem(rowIndex, 3, createReadOnlyItem(
                present ? formatCompactAddress(startIo.moduleBase) : QStringLiteral("-")));
            m_majorFunctionTable->setItem(rowIndex, 4, createReadOnlyItem(driverStartIoStateText(startIo, result.io.ok)));
        }
        m_majorFunctionTable->setSortingEnabled(true);
    }

    if (pageIndex == 1 && m_deviceObjectTable != nullptr)
    {
        const QSignalBlocker blocker(m_deviceObjectTable);
        m_deviceObjectTable->setSortingEnabled(false);
        m_deviceObjectTable->setRowCount(0);
        for (const ksword::ark::DriverDeviceEntry& deviceEntry : result.devices)
        {
            const int rowIndex = m_deviceObjectTable->rowCount();
            m_deviceObjectTable->insertRow(rowIndex);
            m_deviceObjectTable->setItem(rowIndex, 0, createReadOnlyItem(deviceEntry.relationDepth == 0U
                ? QStringLiteral("Root")
                : QStringLiteral("Attached +%1").arg(deviceEntry.relationDepth)));
            m_deviceObjectTable->item(rowIndex, 0)->setData(kDriverObjectEvidenceIdentityRole,
                QVariantList{ QVariant::fromValue(static_cast<qulonglong>(deviceEntry.rootDeviceObjectAddress)),
                    QVariant::fromValue(static_cast<qulonglong>(deviceEntry.deviceObjectAddress)), deviceEntry.relationDepth });
            m_deviceObjectTable->setItem(rowIndex, 1, createReadOnlyItem(formatCompactAddress(deviceEntry.deviceObjectAddress)));
            QTableWidgetItem* nameItem = createReadOnlyItem(QString::fromStdWString(deviceEntry.deviceName).isEmpty()
                ? QStringLiteral("(unnamed)")
                : QString::fromStdWString(deviceEntry.deviceName));
            nameItem->setToolTip(QStringLiteral("NameStatus=%1").arg(formatNtStatusText(deviceEntry.nameStatus)));
            m_deviceObjectTable->setItem(rowIndex, 2, nameItem);
            m_deviceObjectTable->setItem(rowIndex, 3, createReadOnlyItem(driverDeviceTypeText(deviceEntry.deviceType)));
            m_deviceObjectTable->setItem(rowIndex, 4, createReadOnlyItem(formatHex32(deviceEntry.flags)));
            m_deviceObjectTable->setItem(rowIndex, 5, createReadOnlyItem(formatHex32(deviceEntry.characteristics)));
            m_deviceObjectTable->setItem(rowIndex, 6, createReadOnlyItem(QString::number(deviceEntry.stackSize)));
            m_deviceObjectTable->setItem(rowIndex, 7, createReadOnlyItem(formatCompactAddress(deviceEntry.nextDeviceObjectAddress)));
            m_deviceObjectTable->setItem(rowIndex, 8, createReadOnlyItem(formatCompactAddress(deviceEntry.attachedDeviceObjectAddress)));
            m_deviceObjectTable->setItem(rowIndex, 9, createReadOnlyItem(formatCompactAddress(deviceEntry.driverObjectAddress)));
        }
        m_deviceObjectTable->setSortingEnabled(true);
    }

    if (pageIndex == 2 && m_driverExtensionStatusLabel != nullptr)
    {
        m_driverExtensionStatusLabel->setText(
            driverText(
                "driver.object.driver_extension.status.projected",
                QStringLiteral("状态：DriverExtension 未直接暴露；当前仅展示 DriverObject / DeviceChain / FastIo 关联证据。")));
    }
    if (pageIndex == 2 && m_driverExtensionEvidenceTable != nullptr)
    {
        const QSignalBlocker blocker(m_driverExtensionEvidenceTable);
        m_driverExtensionEvidenceTable->setSortingEnabled(false);
        m_driverExtensionEvidenceTable->setRowCount(0);
        const QStringList evidenceNames = {
            QStringLiteral("DriverExtension"),
            QStringLiteral("DeviceChain"),
            QStringLiteral("MajorFunction"),
            QStringLiteral("FastIo")
        };
        const QStringList detailTexts = {
            driverText(
                "driver.object.driver_extension.detail.unavailable",
                QStringLiteral("当前 R3 协议未直接返回 DriverExtension 指针。")),
            driverText(
                "driver.object.driver_extension.detail.device_chain",
                QStringLiteral("DeviceObject 链已由对象页展示。")),
            driverText(
                "driver.object.driver_extension.detail.major_function",
                QStringLiteral("MajorFunction 表已由对象页展示。")),
            driverText(
                "driver.object.driver_extension.detail.fast_io",
                QStringLiteral("FastIo 仅在完整性页中作为证据归档。"))
        };
        m_driverExtensionEvidenceTable->setRowCount(evidenceNames.size());
        for (int index = 0; index < evidenceNames.size(); ++index)
        {
            appendEvidenceRow(
                m_driverExtensionEvidenceTable,
                index,
                evidenceNames[index],
                QStringLiteral("Unavailable"),
                QStringLiteral("-"),
                driverText("driver.evidence.status.unknown", QStringLiteral("未知")),
                QStringLiteral("0"),
                detailTexts[index]);
            m_driverExtensionEvidenceTable->item(index, 0)->setData(kDriverObjectEvidenceIdentityRole,
                QVariantList{ QVariant::fromValue(static_cast<qulonglong>(result.driverObjectAddress)), evidenceNames[index] });
        }
        m_driverExtensionEvidenceTable->setSortingEnabled(true);
    }

    if (pageIndex == 4 && m_fastIoStatusLabel != nullptr)
    {
        m_fastIoStatusLabel->setText(
            driverText(
                "driver.object.fast_io.status.projected",
                QStringLiteral("状态：FastIo 关联证据由 Driver Integrity 页回填，当前记录数 %1。"))
            .arg(m_driverIntegrityCache.size()));
    }
    if (pageIndex == 4 && m_fastIoEvidenceTable != nullptr)
    {
        const QSignalBlocker blocker(m_fastIoEvidenceTable);
        m_fastIoEvidenceTable->setSortingEnabled(false);
        m_fastIoEvidenceTable->setRowCount(0);
        int visibleRows = 0;
        for (const auto& row : m_driverIntegrityCache)
        {
            if (row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_FAST_IO &&
                row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_OBJECT &&
                row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_MAJOR_FUNCTION &&
                row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_START_IO &&
                row.evidenceClass != KSWORD_ARK_DRIVER_INTEGRITY_CLASS_DRIVER_SECTION)
            {
                continue;
            }
            const int rowIndex = m_fastIoEvidenceTable->rowCount();
            m_fastIoEvidenceTable->insertRow(rowIndex);
            appendEvidenceRow(
                m_fastIoEvidenceTable,
                rowIndex,
                ks::ui::integrity::classText(row.evidenceClass),
                formatCompactAddress(row.objectAddress),
                formatCompactAddress(row.targetAddress),
                ks::ui::integrity::riskText(row.riskFlags),
                QString::number(row.confidence),
                QString::fromStdWString(row.detail));
            /*
             * 原始地址随行存一份，供右键的 HVM 监视用。
             *
             * 表里显示的是压缩过的地址文本，从文本回解地址会在格式变一次之后
             * 悄悄错位；而监视装错了页的表现不是报错，是一句"你的目标被访问了"
             * 指着一段不相干的内存。所以存的是数值本身：
             *   第 0 列 —— 证据类别，用来判断这一行是不是 FastIo（这张表混装
             *              DRIVER_OBJECT / MAJOR_FUNCTION / START_IO / FAST_IO /
             *              DRIVER_SECTION 五类）；
             *   第 1 列 —— objectAddress，也就是槽位本身的地址；
             *   第 2 列 —— targetAddress，槽位当前指向的例程入口。
             */
            if (QTableWidgetItem* const classItem =
                    m_fastIoEvidenceTable->item(rowIndex, 0))
            {
                classItem->setData(Qt::UserRole,
                    static_cast<qulonglong>(row.evidenceClass));
                classItem->setData(kFastIoEvidenceRiskRole, static_cast<quint32>(row.riskFlags));
                classItem->setData(kFastIoEvidenceConfidenceRole, static_cast<quint32>(row.confidence));
                classItem->setData(kDriverObjectEvidenceIdentityRole,
                    QVariantList{ row.evidenceClass,
                        QVariant::fromValue(static_cast<qulonglong>(row.objectAddress)), row.ordinal });
            }
            if (QTableWidgetItem* const slotItem =
                    m_fastIoEvidenceTable->item(rowIndex, 1))
            {
                slotItem->setData(Qt::UserRole,
                    static_cast<qulonglong>(row.objectAddress));
            }
            if (QTableWidgetItem* const targetItem =
                    m_fastIoEvidenceTable->item(rowIndex, 2))
            {
                targetItem->setData(Qt::UserRole,
                    static_cast<qulonglong>(row.targetAddress));
            }
            // 风险位随原表项保存；数据提交结束后统一着色，换主题时仅更新这些角色。
            ++visibleRows;
        }
        if (visibleRows == 0)
        {
            m_fastIoEvidenceTable->setRowCount(1);
            appendEvidenceRow(
                m_fastIoEvidenceTable,
                0,
                QStringLiteral("FastIo"),
                QStringLiteral("Unavailable"),
                QStringLiteral("-"),
                driverText("driver.integrity.risk.normal", QStringLiteral("正常")),
                QStringLiteral("0"),
                driverText(
                    "driver.object.fast_io.empty",
                    QStringLiteral("当前 Driver Integrity 缓存未返回 FastIo 证据。")));
        }
        refreshFastIoEvidenceTheme(true);
        m_fastIoEvidenceTable->setSortingEnabled(true);
    }
    if (currentTable != nullptr && previouslySorting && previousSortColumn >= 0 &&
        previousSortColumn < currentTable->columnCount())
    {
        currentTable->sortItems(previousSortColumn, previousSortOrder);
    }
    if (currentTable != nullptr && previousIdentity.isValid())
    {
        const QSignalBlocker blocker(currentTable);
        for (int row = 0; row < currentTable->rowCount(); ++row)
        {
            const QTableWidgetItem* const item = currentTable->item(row, 0);
            if (item != nullptr && item->data(kDriverObjectEvidenceIdentityRole) == previousIdentity)
            {
                currentTable->setCurrentCell(row, std::clamp(previousColumn, 0, currentTable->columnCount() - 1));
                break;
            }
        }
        currentTable->verticalScrollBar()->setValue(previousVerticalScroll);
        currentTable->horizontalScrollBar()->setValue(previousHorizontalScroll);
    }
    m_driverObjectProjectionRevisions[pageIndex] = revision;
}

void DriverDock::refreshFastIoEvidenceTheme(const bool freshlyProjected)
{
    if (m_fastIoEvidenceTable == nullptr || m_fastIoPage == nullptr ||
        (!freshlyProjected && !m_fastIoPage->isVisible()))
    {
        return;
    }
    const std::array<std::uint32_t, 4> colors = {
        KswordTheme::ErrorColor().rgba(), KswordTheme::ErrorBackgroundColor().rgba(),
        KswordTheme::WarningColor().rgba(), KswordTheme::WarningBackgroundColor().rgba()
    };
    const bool darkMode = KswordTheme::IsDarkModeEnabled();
    if (!freshlyProjected && m_hasFastIoRiskTheme &&
        m_fastIoRiskThemeColors == colors && m_fastIoRiskThemeDarkMode == darkMode)
    {
        return;
    }
    const QSignalBlocker blocker(m_fastIoEvidenceTable);
    const bool sortingEnabled = m_fastIoEvidenceTable->isSortingEnabled();
    m_fastIoEvidenceTable->setSortingEnabled(false);
    for (int row = 0; row < m_fastIoEvidenceTable->rowCount(); ++row)
    {
        const QTableWidgetItem* const classItem = m_fastIoEvidenceTable->item(row, 0);
        if (classItem != nullptr)
        {
            const QVariant riskFlags = classItem->data(kFastIoEvidenceRiskRole);
            if (riskFlags.isValid())
            {
                // 着色按共享判定表（风险位 + 置信度 + 证据类）：派遣类上的“Owner不匹配”为提示色，
                // DriverObject / KLDR 上的为可疑（与提示同为警示色），与完整性页判定一致。
                const quint32 confidence = classItem->data(kFastIoEvidenceConfidenceRole).toUInt();
                const quint32 evidenceClass = static_cast<quint32>(classItem->data(Qt::UserRole).toULongLong());
                ks::ui::integrity::applyRiskRowHighlight(
                    m_fastIoEvidenceTable, row, riskFlags.toUInt(), confidence, evidenceClass);
            }
        }
    }
    m_fastIoEvidenceTable->setSortingEnabled(sortingEnabled);
    m_fastIoRiskThemeColors = colors;
    m_fastIoRiskThemeDarkMode = darkMode;
    m_hasFastIoRiskTheme = true;
}

void DriverDock::rebuildDriverServiceTableByFilter()
{
    if (m_serviceTable == nullptr)
    {
        return;
    }
    const QSignalBlocker blocker(m_serviceTable);
    const bool sortingEnabled = m_serviceTable->isSortingEnabled();
    m_serviceTable->setSortingEnabled(false);
    m_serviceTable->setRowCount(0);
    auto filterRows = std::make_shared<TableFilterRows>();
    filterRows->reserve(m_driverServiceCache.size());
    for (std::size_t sourceIndex = 0; sourceIndex < m_driverServiceCache.size(); ++sourceIndex)
    {
        const DriverServiceRecord& serviceRecord = m_driverServiceCache[sourceIndex];
        filterRows->push_back({ serviceRecord.serviceName, serviceRecord.displayName,
            serviceRecord.binaryPath, serviceRecord.description });
        const int rowIndex = m_serviceTable->rowCount();
        m_serviceTable->insertRow(rowIndex);
        QTableWidgetItem* serviceNameItem = createReadOnlyItem(serviceRecord.serviceName);
        serviceNameItem->setData(Qt::UserRole, serviceRecord.serviceName);
        serviceNameItem->setData(Qt::UserRole + 42,
            QVariant::fromValue<qulonglong>(static_cast<qulonglong>(sourceIndex)));
        m_serviceTable->setItem(rowIndex, 0, serviceNameItem);
        m_serviceTable->setItem(rowIndex, 1, createReadOnlyItem(serviceRecord.displayName));
        m_serviceTable->setItem(rowIndex, 2, createReadOnlyItem(serviceStateToText(serviceRecord.currentState)));
        m_serviceTable->setItem(rowIndex, 3, createReadOnlyItem(startTypeToText(serviceRecord.startType)));
        m_serviceTable->setItem(rowIndex, 4, createReadOnlyItem(errorControlToText(serviceRecord.errorControl)));
        QTableWidgetItem* pathItem = createReadOnlyItem(serviceRecord.binaryPath);
        pathItem->setToolTip(serviceRecord.binaryPath);
        m_serviceTable->setItem(rowIndex, 5, pathItem);
        QTableWidgetItem* descriptionItem = createReadOnlyItem(serviceRecord.description);
        descriptionItem->setToolTip(serviceRecord.description);
        m_serviceTable->setItem(rowIndex, 6, descriptionItem);
        if (serviceRecord.currentState == SERVICE_RUNNING)
        {
            for (int columnIndex = 0; columnIndex < m_serviceTable->columnCount(); ++columnIndex)
            {
                if (QTableWidgetItem* item = m_serviceTable->item(rowIndex, columnIndex))
                {
                    item->setBackground(KswordTheme::NewRowBackgroundColor());
                }
            }
        }
    }
    m_serviceFilterRows = std::move(filterRows);
    m_serviceTable->setSortingEnabled(sortingEnabled);
    queueDriverTableFilter(TableFilterTarget::Services, false);
}

void DriverDock::rebuildLoadedModuleTable()
{
    if (m_moduleTable == nullptr)
    {
        return;
    }
    QString selectedName;
    std::uint64_t selectedBase = 0;
    if (QTableWidgetItem* selectedItem = m_moduleTable->item(m_moduleTable->currentRow(), ModuleNameColumn))
    {
        selectedName = selectedItem->text();
        if (QTableWidgetItem* baseItem = m_moduleTable->item(selectedItem->row(), ModuleBaseColumn))
        {
            selectedBase = baseItem->data(Qt::UserRole).toULongLong();
        }
    }
    const QSignalBlocker blocker(m_moduleTable);
    const bool sortingEnabled = m_moduleTable->isSortingEnabled();
    m_moduleTable->setSortingEnabled(false);
    ks::ui::DetailLayoutRegistry::prepareDataRebuild(m_moduleEvidenceDetailEditor);
    m_moduleTable->setRowCount(0);
    auto filterRows = std::make_shared<TableFilterRows>();
    filterRows->reserve(m_loadedModuleCache.size());
    QTableWidgetItem* restoreItem = nullptr;
    for (std::size_t sourceIndex = 0U; sourceIndex < m_loadedModuleCache.size(); ++sourceIndex)
    {
        const LoadedKernelModuleRecord& moduleRecord = m_loadedModuleCache[sourceIndex];
        const LoadedModuleEvidenceRecord* evidencePointer = sourceIndex < m_loadedModuleEvidenceCache.size()
            ? &m_loadedModuleEvidenceCache[sourceIndex] : nullptr;
        const QString signatureStatusText = evidencePointer != nullptr
            ? moduleSignatureStatusText(*evidencePointer)
            : driverText("driver.evidence.pending", QStringLiteral("待扫描"));
        filterRows->push_back({ moduleRecord.moduleName, moduleRecord.imagePath, signatureStatusText });
        const int rowIndex = m_moduleTable->rowCount();
        m_moduleTable->insertRow(rowIndex);
        QTableWidgetItem* moduleNameItem = createReadOnlyItem(moduleRecord.moduleName);
        moduleNameItem->setData(ModuleRecordIndexRole,
            QVariant::fromValue<qulonglong>(static_cast<qulonglong>(sourceIndex)));
        m_moduleTable->setItem(rowIndex, ModuleNameColumn, moduleNameItem);
        QTableWidgetItem* baseItem = createReadOnlyItem(formatAddress(moduleRecord.baseAddress));
        baseItem->setData(Qt::UserRole, QVariant::fromValue<qulonglong>(static_cast<qulonglong>(moduleRecord.baseAddress)));
        m_moduleTable->setItem(rowIndex, ModuleBaseColumn, baseItem);
        m_moduleTable->setItem(rowIndex, ModuleSignatureColumn, createReadOnlyItem(signatureStatusText));
        for (int evidenceColumn = ModuleEvidenceFirstColumn; evidenceColumn <= ModuleEvidenceLastColumn; ++evidenceColumn)
        {
            m_moduleTable->setItem(rowIndex, evidenceColumn,
                createReadOnlyItem(driverText("driver.evidence.pending", QStringLiteral("待扫描"))));
        }
        QTableWidgetItem* pathItem = createReadOnlyItem(moduleRecord.imagePath);
        pathItem->setToolTip(moduleRecord.imagePath);
        m_moduleTable->setItem(rowIndex, ModuleImagePathColumn, pathItem);
        if (moduleRecord.moduleName == selectedName && moduleRecord.baseAddress == selectedBase)
        {
            restoreItem = moduleNameItem;
        }
    }
    m_moduleFilterRows = std::move(filterRows);
    // 回填证据时禁止动态排序，避免回填列改变后其余单元格写入另一行。
    rebuildLoadedModuleEvidenceViews();
    m_moduleTable->setSortingEnabled(sortingEnabled);
    if (restoreItem != nullptr)
    {
        m_moduleTable->setCurrentItem(restoreItem);
    }
    m_selectFirstFilteredModule = restoreItem == nullptr && selectedName.isEmpty();
    queueDriverTableFilter(TableFilterTarget::Modules, false);
    showSelectedModuleEvidenceDetail();
}

void DriverDock::syncOperateFormBySelectedService()
{
    if (m_serviceTable == nullptr || m_serviceTable->selectionModel() == nullptr)
    {
        return;
    }

    const QModelIndexList rowList = m_serviceTable->selectionModel()->selectedRows(0);
    if (rowList.isEmpty())
    {
        return;
    }

    const int rowIndex = rowList.front().row();
    QTableWidgetItem* serviceNameItem = m_serviceTable->item(rowIndex, 0);
    if (serviceNameItem == nullptr)
    {
        return;
    }

    // 六个字段的回填集中在 fillOperateFormFromService（右键“填入驱动操作页”共用）。
    const QString serviceNameText = serviceNameItem->data(Qt::UserRole).toString();
    (void)fillOperateFormFromService(serviceNameText);
}

void DriverDock::recoverServiceFormDeliveryState()
{
    // A Qt queue can discard a completed delivery while the owner remains alive.
    // Observe only our two explicit controllers; never release another action's gate.
    if (!m_serviceFormOwnsBusy)
    {
        return;
    }
    if (m_serviceStatusOperation->isInFlight() || m_serviceRegistrationOperation->isInFlight())
    {
        return;
    }
    // 结果投递被丢弃时拿不到轮次号：按操作种类结束操作页进度行，避免进度行一直显示。
    finishDriverPageTaskOwner(this, kDriverOperateTaskProgressKey, QStringLiteral("driver_service_status"));
    finishDriverPageTaskOwner(this, kDriverOperateTaskProgressKey, QStringLiteral("driver_service_register"));
    m_serviceFormOwnsBusy = false;
    endDriverServiceControlOperation(this);
    setDriverServiceControlButtonsEnabled(m_loadDriverButton, m_unloadDriverButton,
        m_deleteServiceButton, true, m_registerOrUpdateButton, m_refreshStateButton);
    appendOperateLogLine(driverText("driver.operation.service.delivery_dropped",
        QStringLiteral("服务 %1 的结果未能回投；请刷新核对实际状态或配置，再决定是否重试。"))
        .arg(m_serviceFormSubmittedName));
}

void DriverDock::refreshSelectedServiceStateToForm()
{
    if (m_serviceNameEdit == nullptr || m_serviceStatusOperation == nullptr)
    {
        return;
    }
    kLogEvent queryEvent;
    const QString serviceNameText = m_serviceNameEdit->text().trimmed();
    if (serviceNameText.isEmpty())
    {
        appendOperateLogLine(driverText("driver.operation.query.empty_name", QStringLiteral("查询失败：服务名不能为空。")));
        warn << queryEvent << driverText("driver.log.query.empty_name", QStringLiteral("[DriverDock] 查询状态失败：服务名为空。")) << eol;
        return;
    }
    if (m_serviceStatusOperation->isInFlight() ||
        !tryBeginDriverServiceControlOperation(this))
    {
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
        return;
    }
    m_serviceFormOwnsBusy = true;
    m_serviceFormSubmittedName = serviceNameText;
    setDriverServiceControlButtonsEnabled(m_loadDriverButton, m_unloadDriverButton,
        m_deleteServiceButton, false, m_registerOrUpdateButton, m_refreshStateButton);
    appendOperateLogLine(driverText("driver.operation.query.running", QStringLiteral("正在查询服务 %1 的状态。"))
        .arg(serviceNameText));

    using namespace ksword::driver_service_action;
    const StatusRequest request{ toWideString(serviceNameText), m_serviceFormRevision };
    // 操作页进度行：单次 SCM 状态查询，只显示忙碌状态与用时；结果、失败与未提交都经 finishBusy 收尾。
    const DriverPageTask statusProgress = beginDriverPageTask(
        this,
        kDriverOperateTaskProgressKey,
        m_refreshStateButton,
        QStringLiteral("driver_service_status"),
        QStringLiteral("正在读取服务状态"));
    const auto finishBusy = [this, statusProgress]()
    {
        finishDriverPageTask(statusProgress);
        m_serviceFormOwnsBusy = false;
        endDriverServiceControlOperation(this);
        setDriverServiceControlButtonsEnabled(m_loadDriverButton, m_unloadDriverButton,
            m_deleteServiceButton, true, m_registerOrUpdateButton, m_refreshStateButton);
    };
    const std::uint64_t ticket = m_serviceStatusOperation->submit<StatusRequest, StatusReceipt>(
        request,
        [](const StatusRequest& value, const ks::ui::AsyncOperationToken&)
        {
            StatusReceipt receipt;
            receipt.request = value;
            receipt.succeeded = ks::service::QueryServiceStatus(value.serviceName,
                &receipt.status, &receipt.errorText, &receipt.errorCode);
            return receipt;
        },
        [this, queryEvent, finishBusy](const StatusReceipt& receipt, std::uint64_t)
        {
            finishBusy();
            const QString name = QString::fromStdWString(receipt.request.serviceName);
            if (receipt.request.formRevision != m_serviceFormRevision)
            {
                appendOperateLogLine(driverText("driver.operation.service.form_changed",
                    QStringLiteral("当前表单已更改；以下结果仅对应已提交的服务 %1，未回填当前输入。")) .arg(name));
            }
            if (!receipt.succeeded)
            {
                appendOperateLogLine(driverText("driver.operation.query.failed_target",
                    QStringLiteral("服务 %1 状态查询失败：%2（错误码 %3）。"))
                    .arg(name, QString::fromUtf8(receipt.errorText.c_str())).arg(receipt.errorCode));
                warn << queryEvent << driverText("driver.log.query.failed", QStringLiteral("[DriverDock] 查询状态失败, service="))
                    << name.toStdString() << ", error=" << receipt.errorCode
                    << ", detail=" << receipt.errorText << eol;
            }
            else
            {
                appendOperateLogLine(driverText("driver.operation.query.status", QStringLiteral("服务 %1 当前状态：%2"))
                    .arg(name, serviceStateToText(receipt.status.currentState)));
                info << queryEvent << driverText("driver.log.query.succeeded", QStringLiteral("[DriverDock] 查询状态成功, service="))
                    << name.toStdString() << ", state=" << receipt.status.currentState << eol;
            }
            return true;
        },
        [this, queryEvent, finishBusy, serviceNameText](std::exception_ptr failure)
        {
            finishBusy();
            QString detail;
            try { if (failure) { std::rethrow_exception(failure); } }
            catch (const std::exception& error) { detail = QString::fromUtf8(error.what()); }
            catch (...) { detail = QStringLiteral("unknown exception"); }
            appendOperateLogLine(driverText("driver.operation.query.failed_target",
                QStringLiteral("服务 %1 状态查询失败：%2（错误码 %3）。"))
                .arg(serviceNameText, detail).arg(0));
            err << queryEvent << driverText("driver.log.query.failed", QStringLiteral("[DriverDock] 查询状态失败, service="))
                << serviceNameText.toStdString() << ", detail=" << detail.toStdString() << eol;
        });
    if (ticket == 0)
    {
        finishBusy();
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
    }
}

void DriverDock::registerOrUpdateDriverService(const bool loadAfterRegister)
{
    // 注册 / 更新驱动服务：
    // - 入参 loadAfterRegister：true 表示来自“注册并挂载”，用户已确认，跳过注册确认并在成功后挂载；
    // - 处理：校验表单 → 确认（按钮入口）→ 事务式提交注册 → 结果写日志并刷新服务列表；
    // - 返回：无。
    if (m_serviceNameEdit == nullptr || m_binaryPathEdit == nullptr ||
        m_startTypeCombo == nullptr || m_errorControlCombo == nullptr ||
        m_serviceRegistrationOperation == nullptr)
    {
        return;
    }
    kLogEvent operationEvent;
    const QString serviceNameText = m_serviceNameEdit->text().trimmed();
    // 保留提交的路径文本，驱动路径的 SCM 格式由服务层统一处理。
    const QString binaryPathText = m_binaryPathEdit->text().trimmed();
    // 文件探测只用去掉外围引号的本地路径，不将探测结果写回表单。
    const QString unquotedPathText = QDir::toNativeSeparators(trimQuotedText(binaryPathText));
    if (serviceNameText.isEmpty())
    {
        appendOperateLogLine(driverText("driver.operation.register.empty_service", QStringLiteral("注册/更新失败：服务名不能为空。")));
        warn << operationEvent << driverText("driver.log.register.empty_service", QStringLiteral("[DriverDock] 注册/更新失败：服务名为空。")) << eol;
        return;
    }
    if (unquotedPathText.isEmpty())
    {
        appendOperateLogLine(driverText("driver.operation.register.empty_path", QStringLiteral("注册/更新失败：驱动路径不能为空。")));
        warn << operationEvent << driverText("driver.log.register.empty_path", QStringLiteral("[DriverDock] 注册/更新失败：路径为空。")) << eol;
        return;
    }
    // 按钮入口：先看是否已有服务操作在进行，忙时不弹确认；再写清服务、文件与启动方式请用户确认。
    if (!loadAfterRegister)
    {
        if (m_serviceRegistrationOperation->isInFlight() || isDriverServiceControlBusy(this))
        {
            appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
            return;
        }
        if (!confirmDriverServiceControl(DriverServiceControlKind::Register, serviceNameText, binaryPathText))
        {
            return;
        }
    }
    if (m_serviceRegistrationOperation->isInFlight() ||
        !tryBeginDriverServiceControlOperation(this))
    {
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
        return;
    }

    using namespace ksword::driver_service_action;
    RegistrationRequest request;
    request.config.serviceName = toWideString(serviceNameText);
    request.config.displayName = toWideString(m_displayNameEdit ? m_displayNameEdit->text().trimmed() : QString());
    request.config.description = toWideString(m_descriptionEdit ? m_descriptionEdit->text().trimmed() : QString());
    request.config.binaryPath = toWideString(binaryPathText);
    request.config.startType = static_cast<std::uint32_t>(m_startTypeCombo->currentData().toInt());
    request.config.errorControl = static_cast<std::uint32_t>(m_errorControlCombo->currentData().toInt());
    request.unquotedPath = toWideString(unquotedPathText);
    request.systemRootPath =
        unquotedPathText.startsWith(QStringLiteral("\\SystemRoot\\"), Qt::CaseInsensitive) ||
        unquotedPathText.startsWith(QStringLiteral("%SystemRoot%"), Qt::CaseInsensitive);
    request.formRevision = m_serviceFormRevision;

    m_serviceFormOwnsBusy = true;
    m_serviceFormSubmittedName = serviceNameText;
    setDriverServiceControlButtonsEnabled(m_loadDriverButton, m_unloadDriverButton,
        m_deleteServiceButton, false, m_registerOrUpdateButton, m_refreshStateButton);
    appendOperateLogLine(driverText("driver.operation.register.running",
        QStringLiteral("正在注册/更新服务 %1；提交参数已固定。")) .arg(serviceNameText));
    // 操作页进度行：注册/更新是已接受的写入，不可取消，只显示忙碌状态与用时；全部出口经 finishBusy 收尾。
    const DriverPageTask registerProgress = beginDriverPageTask(
        this,
        kDriverOperateTaskProgressKey,
        m_refreshStateButton,
        QStringLiteral("driver_service_register"),
        QStringLiteral("正在注册驱动服务"));
    const auto finishBusy = [this, registerProgress]()
    {
        finishDriverPageTask(registerProgress);
        m_serviceFormOwnsBusy = false;
        endDriverServiceControlOperation(this);
        setDriverServiceControlButtonsEnabled(m_loadDriverButton, m_unloadDriverButton,
            m_deleteServiceButton, true, m_registerOrUpdateButton, m_refreshStateButton);
    };
    // A dedicated transaction controller never uses latest-only submit/cancel.
    // The shared API guarantees that an accepted worker runs even after close.
    const std::uint64_t ticket = m_serviceRegistrationOperation->submitTransaction<RegistrationRequest, RegistrationReceipt>(
        std::move(request),
        [](const RegistrationRequest& value)
        {
            return RunRegistration(value,
                [](const std::wstring& path) { return QFileInfo::exists(QString::fromStdWString(path)); },
                [](const ks::service::KernelDriverServiceConfig& config, bool* created,
                    std::string* error, std::uint32_t* code)
                {
                    // Preserve every backend allowScmMutation gate.
                    return ks::service::CreateOrUpdateKernelDriverService(config, created, error, code);
                },
                [](const std::wstring& name, ks::service::ServiceStatus* status,
                    std::string* error, std::uint32_t* code)
                {
                    return ks::service::QueryServiceStatus(name, status, error, code);
                });
        },
        [this, operationEvent, finishBusy, loadAfterRegister](const RegistrationReceipt& receipt, std::uint64_t)
        {
            finishBusy();
            const QString name = QString::fromStdWString(receipt.request.config.serviceName);
            if (receipt.request.formRevision != m_serviceFormRevision)
            {
                appendOperateLogLine(driverText("driver.operation.service.form_changed",
                    QStringLiteral("当前表单已更改；以下结果仅对应已提交的服务 %1，未回填当前输入。")) .arg(name));
            }
            if (receipt.pathUnavailable)
            {
                appendOperateLogLine(driverText("driver.operation.register.path_unavailable_target",
                    QStringLiteral("驱动路径检查时不可访问；已按提交参数尝试服务 %1 的注册/更新。")) .arg(name));
            }
            if (!receipt.succeeded)
            {
                appendOperateLogLine(driverText("driver.operation.register.failed_target",
                    QStringLiteral("服务 %1 注册/更新失败：%2（错误码 %3）；请刷新核对实际配置。"))
                    .arg(name, QString::fromUtf8(receipt.errorText.c_str())).arg(receipt.errorCode));
                err << operationEvent << driverText("driver.log.register.failed", QStringLiteral("[DriverDock] 注册/更新失败, service="))
                    << name.toStdString() << ", error=" << receipt.errorCode
                    << ", detail=" << receipt.errorText << eol;
                (void)ks::ui::promptForPrivilegeFailure(this, QStringLiteral("注册或更新驱动服务"), receipt.errorCode);
                if (loadAfterRegister)
                {
                    // “注册并挂载”：注册没成功就不挂载，写明挂载没有执行。
                    appendOperateLogLine(ks::i18n::sourceText(QStringLiteral(
                        "服务 %1 没有注册成功，挂载没有执行。")).arg(name));
                }
                return true;
            }
            appendOperateLogLine(driverText("driver.operation.register.succeeded", QStringLiteral("%1成功：service=%2"))
                .arg(receipt.created
                    ? driverText("driver.operation.register.created", QStringLiteral("注册"))
                    : driverText("driver.operation.register.updated", QStringLiteral("更新")))
                .arg(name));
            info << operationEvent << driverText("driver.log.register.succeeded", QStringLiteral("[DriverDock] 注册/更新成功, created="))
                << (receipt.created ? "true" : "false") << ", service=" << name.toStdString() << eol;
            if (receipt.readbackSucceeded)
            {
                appendOperateLogLine(driverText("driver.operation.query.status", QStringLiteral("服务 %1 当前状态：%2"))
                    .arg(name, serviceStateToText(receipt.status.currentState)));
            }
            else
            {
                appendOperateLogLine(driverText("driver.operation.register.readback_failed",
                    QStringLiteral("服务 %1 注册/更新已成功，但状态回读失败：%2（错误码 %3）；请刷新核对。"))
                    .arg(name, QString::fromUtf8(receipt.readbackErrorText.c_str())).arg(receipt.readbackErrorCode));
            }
            refreshDriverServiceRecords();
            if (loadAfterRegister)
            {
                // “注册并挂载”：用户已在确认框同意，注册成功后直接挂载刚注册的服务，不再重复确认。
                startDriverService(
                    name,
                    QString::fromStdWString(receipt.request.config.binaryPath),
                    DriverServiceActionOrigin::OperatePage);
            }
            return true;
        },
        [this, operationEvent, finishBusy, serviceNameText, loadAfterRegister](std::exception_ptr failure)
        {
            finishBusy();
            QString detail;
            try { if (failure) { std::rethrow_exception(failure); } }
            catch (const std::exception& error) { detail = QString::fromUtf8(error.what()); }
            catch (...) { detail = QStringLiteral("unknown exception"); }
            appendOperateLogLine(driverText("driver.operation.register.exception",
                QStringLiteral("服务 %1 注册/更新发生异常，最终配置待核实：%2；请刷新后再决定是否重试。"))
                .arg(serviceNameText, detail));
            err << operationEvent << driverText("driver.log.register.failed", QStringLiteral("[DriverDock] 注册/更新失败, service="))
                << serviceNameText.toStdString() << ", detail=" << detail.toStdString() << eol;
            if (loadAfterRegister)
            {
                // 注册结果不明时不挂载，避免对未确认的配置启动驱动。
                appendOperateLogLine(ks::i18n::sourceText(QStringLiteral(
                    "服务 %1 没有注册成功，挂载没有执行。")).arg(serviceNameText));
            }
        });
    if (ticket == 0)
    {
        finishBusy();
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
    }
}


void DriverDock::loadSelectedDriverService()
{
    // 挂载驱动服务（操作页按钮）：
    // - 入参：无；服务名与镜像路径取自操作页输入框，下发前完成快照；
    // - 处理：校验服务名 → 已有服务操作时直接提示 → 弹确认框写清服务与驱动文件 → 交给 startDriverService；
    // - 返回：无返回值；结果通过操作日志、权限提示与随后的服务/模块刷新体现。
    if (m_serviceNameEdit == nullptr)
    {
        return;
    }

    kLogEvent operationEvent;
    const QString serviceNameText = m_serviceNameEdit->text().trimmed();
    if (serviceNameText.isEmpty())
    {
        appendOperateLogLine(
            driverText("driver.operation.load.empty_name", QStringLiteral("挂载失败：服务名不能为空。")));
        warn << operationEvent
            << driverText("driver.log.load.empty_name", QStringLiteral("[DriverDock] 挂载失败：服务名为空。"))
            << eol;
        return;
    }

    // 忙时不弹确认框，直接说明本次没有提交。
    if (isDriverServiceControlBusy(this))
    {
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
        return;
    }

    // binaryPathText：操作页填写的驱动文件，确认框用它提示与已登记文件不一致，签名错误提示也显示它。
    const QString binaryPathText =
        (m_binaryPathEdit == nullptr) ? QString() : m_binaryPathEdit->text().trimmed();
    if (!confirmDriverServiceControl(DriverServiceControlKind::Load, serviceNameText, binaryPathText))
    {
        return;
    }
    startDriverService(serviceNameText, binaryPathText, DriverServiceActionOrigin::OperatePage);
}

void DriverDock::startDriverService(
    const QString& serviceNameText,
    const QString& binaryPathText,
    const DriverServiceActionOrigin origin)
{
    // 启动（挂载）驱动服务的现成实现：
    // - 入参：服务名、用于提示的驱动文件、请求入口（操作页 / 服务列表右键）；确认已由调用方完成；
    // - 处理：StartServiceW 会同步等待 DriverEntry 返回，并在内部轮询最长 6 秒，
    //   因此整段 SCM 调用放到线程池，UI 线程只保留按钮禁用与结果落地；
    // - 返回：无返回值；结果通过操作日志、权限提示与随后的服务/模块刷新体现。
    if (serviceNameText.trimmed().isEmpty())
    {
        return;
    }
    // operationEvent：本次挂载的日志事件，后台结果与 1060 后的“注册并挂载”提示沿用它。
    kLogEvent operationEvent;

    // 忙标记 + 按钮禁用：挂载/卸载/删除针对同一服务，后台执行期间不允许重复下发。
    if (!tryBeginDriverServiceControlOperation(this))
    {
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
        return;
    }
    setDriverServiceControlButtonsEnabled(
        m_loadDriverButton,
        m_unloadDriverButton,
        m_deleteServiceButton,
        false, m_registerOrUpdateButton, m_refreshStateButton);

    const std::wstring serviceNameWide = toWideString(serviceNameText);
    // 进度行：StartService 会等待 DriverEntry 返回，无法中途撤回，只显示忙碌状态与用时；
    // 操作页入口显示在操作页，服务列表右键入口显示在服务页工具栏下方。
    const bool fromServiceList = origin == DriverServiceActionOrigin::ServiceList;
    const DriverPageTask loadProgress = beginDriverPageTask(
        this,
        fromServiceList ? kDriverServiceTaskProgressKey : kDriverOperateTaskProgressKey,
        fromServiceList ? m_refreshServiceButton : m_refreshStateButton,
        QStringLiteral("driver_service_load"),
        QStringLiteral("正在加载驱动"));
    const QPointer<DriverDock> guardThis(this);
    QRunnable* loadTask = QRunnable::create(
        [guardThis, operationEvent, serviceNameText, binaryPathText, serviceNameWide, loadProgress, origin]()
        {
            ks::service::ServiceStatus finalStatus{};
            std::string errorText;
            std::uint32_t errorCode = 0U;
            const bool startSucceeded = ks::service::StartServiceByName(
                serviceNameWide,
                6000,
                SERVICE_RUNNING,
                &finalStatus,
                &errorText,
                &errorCode);

            QCoreApplication* const applicationInstance = QCoreApplication::instance();
            if (applicationInstance == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                applicationInstance,
                [guardThis,
                 operationEvent,
                 serviceNameText,
                 binaryPathText,
                 startSucceeded,
                 finalStatus,
                 errorText,
                 errorCode,
                 loadProgress,
                 origin]()
                {
                    if (guardThis.isNull())
                    {
                        return;
                    }
                    // 挂载请求已返回：先收起进度行，再处理失败提示或连带刷新。
                    finishDriverPageTask(loadProgress);
                    endDriverServiceControlOperation(guardThis.data());
                    setDriverServiceControlButtonsEnabled(
                        guardThis->m_loadDriverButton,
                        guardThis->m_unloadDriverButton,
                        guardThis->m_deleteServiceButton,
                        true, guardThis->m_registerOrUpdateButton, guardThis->m_refreshStateButton);

                    if (!startSucceeded)
                    {
                        // 仅 4551 进入新增策略提示；签名错误及其他错误继续走下方旧流程。
                        if (ks::ui::IsDriverPolicyLoadFailure(errorCode))
                        {
                            guardThis->appendOperateLogLine(ks::ui::DriverLoadFailureAdvice(errorCode));
                            ks::ui::ShowDriverLoadFailureDialog(guardThis.data(), errorCode);
                            return;
                        }
                        // 服务未注册（1060）：写原因与做法；从操作页发起时提供“注册并挂载”。
                        if (errorCode == static_cast<std::uint32_t>(ERROR_SERVICE_DOES_NOT_EXIST))
                        {
                            err << operationEvent
                                << driverText(
                                    "driver.log.load.failed",
                                    QStringLiteral("[DriverDock] 挂载失败, service="))
                                << serviceNameText.toStdString()
                                << ", error=" << errorCode
                                << ", detail=" << errorText
                                << eol;
                            guardThis->handleMissingDriverServiceOnLoad(operationEvent, serviceNameText, origin);
                            return;
                        }
                        (void)ks::ui::promptForPrivilegeFailure(
                            guardThis,
                            QStringLiteral("挂载驱动服务"),
                            errorCode);
                        if (isDriverSignatureLoadError(static_cast<DWORD>(errorCode)))
                        {
                            const QString adviceText = buildDriverSignatureLoadAdvice(
                                static_cast<DWORD>(errorCode),
                                serviceNameText,
                                binaryPathText);
                            guardThis->appendOperateLogLine(adviceText);
                            err << operationEvent
                                << driverText(
                                    "driver.log.load.signature_failed",
                                    QStringLiteral("[DriverDock] 挂载失败：驱动签名/镜像校验失败, service="))
                                << serviceNameText.toStdString()
                                << ", error=" << errorCode
                                << ", path=" << binaryPathText.toStdString()
                                << eol;
                            return;
                        }

                        // 其它失败：写成“原因 + 怎么办 + 错误码”，常见错误码给出具体做法。
                        guardThis->appendOperateLogLine(DriverDock::driverServiceLoadFailureText(
                            serviceNameText,
                            errorCode,
                            QString::fromUtf8(errorText.c_str()),
                            origin));
                        err << operationEvent
                            << driverText(
                                "driver.log.load.failed",
                                QStringLiteral("[DriverDock] 挂载失败, service="))
                            << serviceNameText.toStdString()
                            << ", error=" << errorCode
                            << ", detail=" << errorText
                            << eol;
                        return;
                    }

                    guardThis->appendOperateLogLine(finalStatus.currentState == SERVICE_RUNNING
                        ? driverText("driver.operation.load.success", QStringLiteral("挂载成功：service=%1"))
                            .arg(serviceNameText)
                        : driverText("driver.operation.load.completed", QStringLiteral("挂载结束：当前状态=%1"))
                            .arg(guardThis->serviceStateToText(finalStatus.currentState)));

                    info << operationEvent
                        << driverText(
                            "driver.log.load.completed",
                            QStringLiteral("[DriverDock] 挂载执行完成, service="))
                        << serviceNameText.toStdString()
                        << ", finalState=" << finalStatus.currentState
                        << eol;

                    guardThis->refreshDriverServiceRecords();
                    guardThis->refreshLoadedKernelModuleRecords();
                },
                Qt::QueuedConnection);
        });
    loadTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(loadTask);
}


void DriverDock::unloadSelectedDriverService()
{
    // 卸载驱动服务：
    // - 入参：无；服务名取自操作页输入框，下发前完成快照；
    // - 处理：ControlService(SERVICE_CONTROL_STOP) 会同步执行目标 DriverUnload，
    //   并在内部轮询最长 6 秒，因此整段 SCM 调用放到线程池，UI 线程只留校验与结果落地；
    // - 返回：无返回值；结果通过操作日志、权限提示与随后的服务/模块刷新体现。
    if (m_serviceNameEdit == nullptr)
    {
        return;
    }

    kLogEvent operationEvent;
    const QString serviceNameText = m_serviceNameEdit->text().trimmed();
    if (serviceNameText.isEmpty())
    {
        appendOperateLogLine(
            driverText("driver.operation.unload.empty_name", QStringLiteral("卸载失败：服务名不能为空。")));
        warn << operationEvent
            << driverText("driver.log.unload.empty_name", QStringLiteral("[DriverDock] 卸载失败：服务名为空。"))
            << eol;
        return;
    }

    // 忙时不弹确认框，直接说明本次没有提交。
    if (isDriverServiceControlBusy(this))
    {
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
        return;
    }
    // 卸载前写清服务与驱动文件并请用户确认；在置忙和派发后台任务之前确认，取消时无需回滚。
    if (!confirmDriverServiceControl(DriverServiceControlKind::Unload, serviceNameText, QString()))
    {
        return;
    }

    // 忙标记 + 按钮禁用：挂载/卸载/删除针对同一服务，后台执行期间不允许重复下发。
    if (!tryBeginDriverServiceControlOperation(this))
    {
        appendOperateLogLine(driverText("driver.operation.service.busy", QStringLiteral("服务操作正在进行，本次请求未提交。")));
        return;
    }
    setDriverServiceControlButtonsEnabled(
        m_loadDriverButton,
        m_unloadDriverButton,
        m_deleteServiceButton,
        false, m_registerOrUpdateButton, m_refreshStateButton);

    const std::wstring serviceNameWide = toWideString(serviceNameText);
    // 操作页进度行：停止请求会等待目标 DriverUnload 返回，无法中途撤回，只显示忙碌状态与用时。
    const DriverPageTask unloadProgress = beginDriverPageTask(
        this,
        kDriverOperateTaskProgressKey,
        m_refreshStateButton,
        QStringLiteral("driver_service_unload"),
        QStringLiteral("正在卸载驱动"));
    const QPointer<DriverDock> guardThis(this);
    QRunnable* unloadTask = QRunnable::create(
        [guardThis, operationEvent, serviceNameText, serviceNameWide, unloadProgress]()
        {
            ks::service::ServiceStatus finalStatus{};
            std::string errorText;
            std::uint32_t errorCode = 0U;
            const bool stopSucceeded = ks::service::StopServiceByName(
                serviceNameWide,
                6000,
                SERVICE_STOPPED,
                &finalStatus,
                &errorText,
                &errorCode);

            QCoreApplication* const applicationInstance = QCoreApplication::instance();
            if (applicationInstance == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                applicationInstance,
                [guardThis,
                 operationEvent,
                 serviceNameText,
                 stopSucceeded,
                 finalStatus,
                 errorText,
                 errorCode,
                 unloadProgress]()
                {
                    if (guardThis.isNull())
                    {
                        return;
                    }
                    // 卸载请求已返回：先收起进度行，再处理失败提示或连带刷新。
                    finishDriverPageTask(unloadProgress);
                    endDriverServiceControlOperation(guardThis.data());
                    setDriverServiceControlButtonsEnabled(
                        guardThis->m_loadDriverButton,
                        guardThis->m_unloadDriverButton,
                        guardThis->m_deleteServiceButton,
                        true, guardThis->m_registerOrUpdateButton, guardThis->m_refreshStateButton);

                    if (!stopSucceeded)
                    {
                        (void)ks::ui::promptForPrivilegeFailure(
                            guardThis,
                            QStringLiteral("卸载驱动服务"),
                            errorCode);
                        guardThis->appendOperateLogLine(
                            driverText("driver.operation.unload.failed", QStringLiteral("卸载失败：%1"))
                            .arg(QString::fromUtf8(errorText.c_str())));
                        err << operationEvent
                            << driverText(
                                "driver.log.unload.failed",
                                QStringLiteral("[DriverDock] 卸载失败, service="))
                            << serviceNameText.toStdString()
                            << ", error=" << errorCode
                            << ", detail=" << errorText
                            << eol;
                        return;
                    }

                    guardThis->appendOperateLogLine(finalStatus.currentState == SERVICE_STOPPED
                        ? driverText("driver.operation.unload.success", QStringLiteral("卸载成功：service=%1"))
                            .arg(serviceNameText)
                        : driverText("driver.operation.unload.completed", QStringLiteral("卸载结束：当前状态=%1"))
                            .arg(guardThis->serviceStateToText(finalStatus.currentState)));

                    info << operationEvent
                        << driverText(
                            "driver.log.unload.completed",
                            QStringLiteral("[DriverDock] 卸载执行完成, service="))
                        << serviceNameText.toStdString()
                        << ", finalState=" << finalStatus.currentState
                        << eol;

                    guardThis->refreshDriverServiceRecords();
                    guardThis->refreshLoadedKernelModuleRecords();
                },
                Qt::QueuedConnection);
        });
    unloadTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(unloadTask);
}


void DriverDock::deleteSelectedDriverService()
{
    // 删除驱动服务注册：
    // - 入参：无；服务名取自操作页输入框，下发前完成快照；
    // - 处理：DeleteServiceByName 会先尝试停服并轮询等待最长 4 秒，随后调用 DeleteService，
    //   整段 SCM 调用放到线程池，UI 线程只留校验、按钮禁用与结果落地；
    // - 返回：无返回值；结果通过操作日志、权限提示与随后的服务/模块刷新体现。
    if (m_serviceNameEdit == nullptr)
    {
        return;
    }

    kLogEvent operationEvent;
    const QString serviceNameText = m_serviceNameEdit->text().trimmed();
    if (serviceNameText.isEmpty())
    {
        appendOperateLogLine(
            driverText("driver.operation.delete.empty_name", QStringLiteral("删除失败：服务名不能为空。")));
        warn << operationEvent
            << driverText("driver.log.delete.empty_name", QStringLiteral("[DriverDock] 删除失败：服务名为空。"))
            << eol;
        return;
    }

    // 删除服务注册不可撤销：在置忙标记、禁用按钮和派发后台任务之前确认，取消时无需任何回滚。
    if (!ks::ui::confirmDestructiveAction(
        this,
        QStringLiteral("driver-service-delete"),
        ks::i18n::sourceText(QStringLiteral("删除驱动服务注册")),
        ks::i18n::sourceText(QStringLiteral("驱动服务 %1")).arg(serviceNameText),
        ks::i18n::sourceText(QStringLiteral(
            "将先向该服务发送停止请求（最长等待 4 秒），随后删除它在服务控制管理器中的注册，"
            "注册表中的对应服务项会被删除。此操作不可撤销，之后需要重新注册才能再次加载该驱动；"
            "驱动 .sys 文件不会被删除。若驱动未能停止，服务会被标记为待删除，可能需要重启后才会真正移除。"))))
    {
        return;
    }

    // 忙标记 + 按钮禁用：挂载/卸载/删除针对同一服务，后台执行期间不允许重复下发。
    if (!tryBeginDriverServiceControlOperation(this))
    {
        return;
    }
    setDriverServiceControlButtonsEnabled(
        m_loadDriverButton,
        m_unloadDriverButton,
        m_deleteServiceButton,
        false, m_registerOrUpdateButton, m_refreshStateButton);

    const std::wstring serviceNameWide = toWideString(serviceNameText);
    // 操作页进度行：先停止（最长 4 秒）再删除注册，删除不可撤销，只显示忙碌状态与用时。
    const DriverPageTask deleteProgress = beginDriverPageTask(
        this,
        kDriverOperateTaskProgressKey,
        m_refreshStateButton,
        QStringLiteral("driver_service_delete"),
        QStringLiteral("正在删除驱动服务"));
    const QPointer<DriverDock> guardThis(this);
    QRunnable* deleteTask = QRunnable::create(
        [guardThis, operationEvent, serviceNameText, serviceNameWide, deleteProgress]()
        {
            std::string errorText;
            std::uint32_t errorCode = 0U;
            const bool deleteSucceeded = ks::service::DeleteServiceByName(
                serviceNameWide,
                true,
                4000,
                &errorText,
                &errorCode);

            QCoreApplication* const applicationInstance = QCoreApplication::instance();
            if (applicationInstance == nullptr)
            {
                return;
            }
            QMetaObject::invokeMethod(
                applicationInstance,
                [guardThis,
                 operationEvent,
                 serviceNameText,
                 deleteSucceeded,
                 errorText,
                 errorCode,
                 deleteProgress]()
                {
                    if (guardThis.isNull())
                    {
                        return;
                    }
                    // 删除请求已返回：先收起进度行，再处理失败提示或连带刷新。
                    finishDriverPageTask(deleteProgress);
                    endDriverServiceControlOperation(guardThis.data());
                    setDriverServiceControlButtonsEnabled(
                        guardThis->m_loadDriverButton,
                        guardThis->m_unloadDriverButton,
                        guardThis->m_deleteServiceButton,
                        true, guardThis->m_registerOrUpdateButton, guardThis->m_refreshStateButton);

                    if (!deleteSucceeded)
                    {
                        (void)ks::ui::promptForPrivilegeFailure(
                            guardThis,
                            QStringLiteral("删除驱动服务"),
                            errorCode);
                        guardThis->appendOperateLogLine(
                            driverText("driver.operation.delete.failed", QStringLiteral("删除失败：%1"))
                            .arg(QString::fromUtf8(errorText.c_str())));
                        err << operationEvent
                            << driverText(
                                "driver.log.delete.failed",
                                QStringLiteral("[DriverDock] 删除失败, service="))
                            << serviceNameText.toStdString()
                            << ", error=" << errorCode
                            << ", detail=" << errorText
                            << eol;
                        return;
                    }

                    guardThis->appendOperateLogLine(
                        driverText(
                            "driver.operation.delete.succeeded",
                            QStringLiteral("删除成功（或已标记删除）：service=%1"))
                        .arg(serviceNameText));
                    info << operationEvent
                        << driverText(
                            "driver.log.delete.completed",
                            QStringLiteral("[DriverDock] 删除执行完成, service="))
                        << serviceNameText.toStdString() << eol;
                    guardThis->refreshDriverServiceRecords();
                    guardThis->refreshLoadedKernelModuleRecords();
                },
                Qt::QueuedConnection);
        });
    deleteTask->setAutoDelete(true);
    QThreadPool::globalInstance()->start(deleteTask);
}
