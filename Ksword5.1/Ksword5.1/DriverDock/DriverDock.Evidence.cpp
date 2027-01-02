#include "../UI/StructuredFieldView.h"
#include "DriverDock.Internal.h"
#include "../OnlineScan/SandboxUploadActions.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/AsyncOperation.h"
#include "../UI/InlineProgressStrip.h"
#include "DriverDock.ProgressStrip.h"

#include <Windows.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <mscat.h>
#include <Softpub.h>
#include <WinTrust.h>

#include <QByteArray>

#pragma comment(lib, "Wintrust.lib")

using namespace ksword::driver_dock_internal;

namespace
{
    class DriverEvidenceSourceTextScope final
    {
    public:
        DriverEvidenceSourceTextScope()
            : m_previousMode(swapDriverEvidenceSourceTextMode(true))
        {
        }

        ~DriverEvidenceSourceTextScope()
        {
            swapDriverEvidenceSourceTextMode(m_previousMode);
        }

        DriverEvidenceSourceTextScope(const DriverEvidenceSourceTextScope&) = delete;
        DriverEvidenceSourceTextScope& operator=(const DriverEvidenceSourceTextScope&) = delete;

    private:
        bool m_previousMode = false;
    };

    // EvidenceModuleKey：模块证据聚合使用的小写模块名 key。
    // 输入：模块名或路径叶子名；处理：去空白、取文件名、小写；返回：稳定比较 key。
    QString evidenceModuleKey(QString moduleNameText)
    {
        moduleNameText = moduleNameText.trimmed();
        const int slashIndex = std::max(moduleNameText.lastIndexOf(QLatin1Char('\\')), moduleNameText.lastIndexOf(QLatin1Char('/')));
        if (slashIndex >= 0 && slashIndex + 1 < moduleNameText.size())
        {
            moduleNameText = moduleNameText.mid(slashIndex + 1);
        }
        return moduleNameText.toLower();
    }

    // evidenceModuleStem：从 xxx.sys 生成 xxx，用作 DriverObject 名称候选。
    // 输入：模块文件名；处理：提取叶子名并裁掉 .sys 后缀；返回：候选对象叶子名。
    QString evidenceModuleStem(const QString& moduleNameText)
    {
        QString stemText = evidenceModuleKey(moduleNameText);
        if (stemText.endsWith(QStringLiteral(".sys"), Qt::CaseInsensitive))
        {
            stemText.chop(4);
        }
        return stemText.trimmed();
    }

    // evidenceYesNo：把证据布尔值转为短中文文本。
    // 输入：flag 表示命中或未命中；处理：选择两个中文短语；返回：单元格显示文本。
    QString evidenceYesNo(const bool flag, const QString& yesText, const QString& noText)
    {
        return flag ? yesText : noText;
    }

    // evidenceHookStatusText：把内核 Hook 状态转为 DriverDock 证据文本。
    // 输入：R0 共享协议状态；处理：按共享常量映射；返回：中文状态文本。
    QString evidenceHookStatusText(const std::uint32_t statusValue)
    {
        switch (statusValue)
        {
        case KSWORD_ARK_KERNEL_HOOK_STATUS_CLEAN:
            return driverText("driver.evidence.hook.clean", QStringLiteral("干净"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS:
            return driverText("driver.evidence.hook.suspicious_external", QStringLiteral("可疑外跳"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_INTERNAL_BRANCH:
            return driverText("driver.evidence.hook.internal_branch", QStringLiteral("模块内跳转"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_READ_FAILED:
            return driverText("driver.evidence.hook.read_failed", QStringLiteral("读取失败"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PARSE_FAILED:
            return driverText("driver.evidence.hook.parse_failed", QStringLiteral("解析失败"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_FORCE_REQUIRED:
            return driverText("driver.evidence.hook.force_required", QStringLiteral("需要强制确认"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PATCHED:
            return driverText("driver.evidence.hook.patched", QStringLiteral("已修复/摘除"));
        case KSWORD_ARK_KERNEL_HOOK_STATUS_PATCH_FAILED:
            return driverText("driver.evidence.hook.patch_failed", QStringLiteral("修复失败"));
        default:
            return driverText("driver.evidence.hook.unknown", QStringLiteral("未知(%1)")).arg(statusValue);
        }
    }

    // evidenceInlineHookTypeText：把 Inline Hook 类型转为简短文本。
    // 输入：共享协议 hookType；处理：映射常见跳转/补丁形态；返回：中文/汇编文本。
    QString evidenceInlineHookTypeText(const std::uint32_t hookType)
    {
        switch (hookType)
        {
        case KSWORD_ARK_INLINE_HOOK_TYPE_NONE:
            return driverText("driver.evidence.inline.none", QStringLiteral("无明显补丁"));
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_REL32:
            return QStringLiteral("JMP rel32");
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_REL8:
            return QStringLiteral("JMP rel8");
        case KSWORD_ARK_INLINE_HOOK_TYPE_JMP_RIP_INDIRECT:
            return QStringLiteral("JMP [RIP+rel32]");
        case KSWORD_ARK_INLINE_HOOK_TYPE_MOV_RAX_JMP_RAX:
            return QStringLiteral("MOV RAX; JMP RAX");
        case KSWORD_ARK_INLINE_HOOK_TYPE_MOV_R11_JMP_R11:
            return QStringLiteral("MOV R11; JMP R11");
        case KSWORD_ARK_INLINE_HOOK_TYPE_RET_PATCH:
            return driverText("driver.evidence.inline.ret_patch", QStringLiteral("RET 补丁"));
        case KSWORD_ARK_INLINE_HOOK_TYPE_INT3_PATCH:
            return driverText("driver.evidence.inline.int3_patch", QStringLiteral("INT3 补丁"));
        case KSWORD_ARK_INLINE_HOOK_TYPE_UNKNOWN_PATCH:
            return driverText("driver.evidence.inline.unknown_patch", QStringLiteral("未知补丁"));
        default:
            return driverText("driver.evidence.inline.unknown", QStringLiteral("未知(%1)")).arg(hookType);
        }
    }

    // evidenceIatEatClassText：把 IAT/EAT 类型转成详情文本。
    // 输入：共享协议 hookClass；处理：映射 IAT 或 EAT；返回：中文类别文本。
    QString evidenceIatEatClassText(const std::uint32_t hookClass)
    {
        switch (hookClass)
        {
        case KSWORD_ARK_IAT_EAT_HOOK_CLASS_IAT:
            return QStringLiteral("IAT");
        case KSWORD_ARK_IAT_EAT_HOOK_CLASS_EAT:
            return QStringLiteral("EAT");
        default:
            return driverText("driver.evidence.iat_eat.unknown", QStringLiteral("未知(%1)")).arg(hookClass);
        }
    }

    // evidenceCallbackClassText：把 Callback 类别转成详情文本。
    // 输入：共享协议 callbackClass；处理：映射已知回调类型；返回：中文类别文本。
    QString evidenceCallbackClassText(const std::uint32_t callbackClass)
    {
        switch (callbackClass)
        {
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_REGISTRY:
            return driverText("driver.evidence.callback.class.registry", QStringLiteral("注册表 CmCallback"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_PROCESS:
            return driverText("driver.evidence.callback.class.process", QStringLiteral("进程 Notify"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_THREAD:
            return driverText("driver.evidence.callback.class.thread", QStringLiteral("线程 Notify"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_IMAGE:
            return driverText("driver.evidence.callback.class.image", QStringLiteral("镜像加载 Notify"));
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_OBJECT:
            return QStringLiteral("Object Callback");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_MINIFILTER:
            return QStringLiteral("Minifilter");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_WFP_CALLOUT:
            return QStringLiteral("WFP Callout");
        case KSWORD_ARK_CALLBACK_ENUM_CLASS_ETW_PROVIDER:
            return QStringLiteral("ETW Provider/Consumer");
        default:
            return driverText("driver.evidence.callback.class.unknown", QStringLiteral("未知(%1)")).arg(callbackClass);
        }
    }

    // evidenceCallbackStatusText：把 Callback 枚举状态转成详情文本。
    // 输入：共享协议 status 和 NTSTATUS；处理：保留失败码；返回：中文状态文本。
    QString evidenceCallbackStatusText(const std::uint32_t statusValue, const long lastStatus)
    {
        switch (statusValue)
        {
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_OK:
            return driverText("driver.evidence.callback.status.ok", QStringLiteral("可见/成功"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_NOT_REGISTERED:
            return driverText("driver.evidence.callback.status.not_registered", QStringLiteral("未注册"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_UNSUPPORTED:
            return driverText("driver.evidence.callback.status.unsupported", QStringLiteral("当前不支持"));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_QUERY_FAILED:
            return driverText("driver.evidence.callback.status.query_failed", QStringLiteral("查询失败(%1)"))
                .arg(formatNtStatusText(lastStatus));
        case KSWORD_ARK_CALLBACK_ENUM_STATUS_BUFFER_TRUNCATED:
            return driverText("driver.evidence.callback.status.truncated", QStringLiteral("缓冲截断"));
        default:
            return driverText("driver.evidence.callback.status.unknown", QStringLiteral("未知(%1)"))
                .arg(statusValue);
        }
    }

    // evidenceAppendIoSummary：统一记录 ArkDriverClient 调用摘要。
    // 输入：标题、IoResult、输出列表；处理：追加一行可复制诊断；返回：无。
    void evidenceAppendIoSummary(
        ks::ui::FieldDocument& document,
        const QString& titleText,
        const ksword::ark::IoResult& ioResult)
    {
        document.section(titleText);
        document.field(QStringLiteral("ok"), ioResult.ok ? QStringLiteral("true") : QStringLiteral("false"));
        document.field(QStringLiteral("win32"), QString::number(ioResult.win32Error));
        document.field(QStringLiteral("nt"), formatNtStatusText(ioResult.ntStatus));
        document.field(QStringLiteral("bytes"), QString::number(ioResult.bytesReturned));
        document.field(QStringLiteral("说明"), describeDriverCollection(ioResult), true);
    }

    // evidenceModuleNameMatches：判断 R0 返回模块名是否对应目标模块。
    // 输入：R0 模块名、目标模块名；处理：取叶子名小写比较；返回：true 表示同模块。
    bool evidenceModuleNameMatches(const QString& leftText, const QString& rightText)
    {
        const QString leftKey = evidenceModuleKey(leftText);
        const QString rightKey = evidenceModuleKey(rightText);
        return !leftKey.isEmpty() && !rightKey.isEmpty() && leftKey == rightKey;
    }

    // evidenceAddressLooksInsideModule：用基址/大小兜底判断地址是否落在模块内。
    // 输入：地址、模块基址、模块大小；处理：开区间范围判断；返回：true 表示落在模块范围内。
    bool evidenceAddressLooksInsideModule(
        const std::uint64_t addressValue,
        const std::uint64_t moduleBase,
        const std::uint32_t moduleSize)
    {
        if (addressValue == 0U || moduleBase == 0U || moduleSize == 0U)
        {
            return false;
        }
        return addressValue >= moduleBase && addressValue < (moduleBase + moduleSize);
    }

    // evidenceCommunicationMaskForMajor：把 WDK MajorFunction 索引映射为 Issue #47 的五位协议掩码。
    // 输入：MajorFunction 数值；处理：仅识别本功能固定管理的五个通信槽；返回：对应掩码或 0。
    std::uint32_t evidenceCommunicationMaskForMajor(const std::uint32_t majorFunction)
    {
        switch (majorFunction)
        {
        case KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_INDEX_CREATE:
            return KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_MASK_CREATE;
        case KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_INDEX_READ:
            return KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_MASK_READ;
        case KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_INDEX_WRITE:
            return KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_MASK_WRITE;
        case KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_INDEX_DEVICE_CONTROL:
            return KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_MASK_DEVICE_CONTROL;
        case KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_INDEX_INTERNAL_DEVICE_CONTROL:
            return KSWORD_ARK_DRIVER_COMMUNICATION_MAJOR_MASK_INTERNAL_DEVICE_CONTROL;
        default:
            return 0U;
        }
    }

    // evidenceCommunicationMaskCount：计算五位通信槽掩码中的置位数。
    // 输入：共享协议掩码；处理：逐位清除最低置位；返回：置位数量。
    std::uint32_t evidenceCommunicationMaskCount(std::uint32_t maskValue)
    {
        std::uint32_t bitCount = 0U;
        while (maskValue != 0U)
        {
            maskValue &= (maskValue - 1U);
            ++bitCount;
        }
        return bitCount;
    }

    struct CatalogSignatureVerification
    {
        QString fileIdentifier;
        QString catalogPath;
        QString signerCertificateName;
        LONG trustStatus = 0;
        DWORD lookupError = ERROR_SUCCESS;
        bool trustStatusAvailable = false;
        bool trusted = false;
    };

    class CatalogAdminHandle final
    {
    public:
        CatalogAdminHandle() = default;

        ~CatalogAdminHandle()
        {
            if (value != nullptr)
            {
                ::CryptCATAdminReleaseContext(value, 0);
            }
        }

        CatalogAdminHandle(const CatalogAdminHandle&) = delete;
        CatalogAdminHandle& operator=(const CatalogAdminHandle&) = delete;

        HCATADMIN value = nullptr;
    };

    class ReadOnlyFileHandle final
    {
    public:
        explicit ReadOnlyFileHandle(const QString& filePath)
            : value(::CreateFileW(
                reinterpret_cast<LPCWSTR>(filePath.utf16()),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                nullptr,
                OPEN_EXISTING,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN,
                nullptr))
        {
        }

        ~ReadOnlyFileHandle()
        {
            if (value != INVALID_HANDLE_VALUE)
            {
                ::CloseHandle(value);
            }
        }

        ReadOnlyFileHandle(const ReadOnlyFileHandle&) = delete;
        ReadOnlyFileHandle& operator=(const ReadOnlyFileHandle&) = delete;

        HANDLE value = INVALID_HANDLE_VALUE;
    };

    // initializeStrictTrustData：
    // - whole-chain 吊销检查覆盖完整证书链（根证书除外）；
    // - 仅使用本机缓存，离线、未知或链不完整时 WinVerifyTrust 必须返回失败。
    void initializeStrictTrustData(WINTRUST_DATA& trustData)
    {
        trustData = WINTRUST_DATA{};
        trustData.cbStruct = sizeof(trustData);
        trustData.dwUIChoice = WTD_UI_NONE;
        trustData.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
        trustData.dwProvFlags =
            WTD_SAFER_FLAG |
            WTD_CACHE_ONLY_URL_RETRIEVAL |
            WTD_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT |
            WTD_DISABLE_MD2_MD4;
    }

    // extractSignerCertificateName：
    // - 输入：WinVerifyTrust 在 VERIFY 阶段保留的 provider state；
    // - 处理：读取首个 signer chain 的叶证书 simple display name；
    // - 返回：最终签名证书名称，链状态不可读时为空。
    QString extractSignerCertificateName(const WINTRUST_DATA& trustData)
    {
        if (trustData.hWVTStateData == nullptr)
        {
            return QString();
        }

        CRYPT_PROVIDER_DATA* providerData =
            ::WTHelperProvDataFromStateData(trustData.hWVTStateData);
        if (providerData == nullptr)
        {
            return QString();
        }
        CRYPT_PROVIDER_SGNR* signer =
            ::WTHelperGetProvSignerFromChain(providerData, 0, FALSE, 0);
        if (signer == nullptr ||
            signer->csCertChain == 0 ||
            signer->pasCertChain == nullptr ||
            signer->pasCertChain[0].pCert == nullptr)
        {
            return QString();
        }

        const CERT_CONTEXT* certificateContext =
            signer->pasCertChain[0].pCert;
        const DWORD requiredChars = ::CertGetNameStringW(
            certificateContext,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            nullptr,
            nullptr,
            0);
        if (requiredChars <= 1)
        {
            return QString();
        }

        std::vector<wchar_t> nameBuffer(requiredChars, L'\0');
        const DWORD writtenChars = ::CertGetNameStringW(
            certificateContext,
            CERT_NAME_SIMPLE_DISPLAY_TYPE,
            0,
            nullptr,
            nameBuffer.data(),
            requiredChars);
        if (writtenChars <= 1)
        {
            return QString();
        }
        return QString::fromWCharArray(
            nameBuffer.data(),
            static_cast<int>(writtenChars - 1)).trimmed();
    }

    // runWinTrustAndClose：所有 VERIFY 路径先提取叶证书名称，再执行 STATEACTION_CLOSE。
    LONG runWinTrustAndClose(
        WINTRUST_DATA& trustData,
        QString* const signerCertificateNameOut = nullptr)
    {
        GUID policyGuid = WINTRUST_ACTION_GENERIC_VERIFY_V2;
        trustData.dwStateAction = WTD_STATEACTION_VERIFY;
        const LONG trustStatus = ::WinVerifyTrust(nullptr, &policyGuid, &trustData);
        if (signerCertificateNameOut != nullptr)
        {
            *signerCertificateNameOut =
                extractSignerCertificateName(trustData);
        }
        trustData.dwStateAction = WTD_STATEACTION_CLOSE;
        ::WinVerifyTrust(nullptr, &policyGuid, &trustData);
        trustData.hWVTStateData = nullptr;
        return trustStatus;
    }

    bool calculateCatalogHash(
        const HCATADMIN catalogAdmin,
        const HANDLE fileHandle,
        std::vector<BYTE>& fileHash,
        const ks::ui::AsyncOperationToken& token)
    {
        if (token.isCanceled())
        {
            return false;
        }
        LARGE_INTEGER fileStart{};
        ::SetFilePointerEx(fileHandle, fileStart, nullptr, FILE_BEGIN);
        DWORD hashSize = 0U;
        if (!::CryptCATAdminCalcHashFromFileHandle2(
            catalogAdmin,
            fileHandle,
            &hashSize,
            nullptr,
            0) ||
            hashSize == 0U)
        {
            return false;
        }

        if (token.isCanceled())
        {
            return false;
        }
        fileHash.resize(hashSize);
        ::SetFilePointerEx(fileHandle, fileStart, nullptr, FILE_BEGIN);
        const BOOL hashResult = ::CryptCATAdminCalcHashFromFileHandle2(
            catalogAdmin,
            fileHandle,
            &hashSize,
            fileHash.data(),
            0);
        if (hashResult == FALSE)
        {
            return false;
        }
        fileHash.resize(hashSize);
        return true;
    }

    CatalogSignatureVerification verifyCatalogSignature(
        const QString& normalizedPath,
        const HANDLE fileHandle,
        const ks::ui::AsyncOperationToken& token)
    {
        CatalogSignatureVerification verification;
        if (token.isCanceled())
        {
            return verification;
        }
        CatalogAdminHandle catalogAdmin;
        GUID driverActionVerify = DRIVER_ACTION_VERIFY;
        if (!::CryptCATAdminAcquireContext2(
            &catalogAdmin.value,
            &driverActionVerify,
            BCRYPT_SHA256_ALGORITHM,
            nullptr,
            0))
        {
            verification.lookupError = ::GetLastError();
            return verification;
        }

        std::vector<BYTE> fileHash;
        if (!calculateCatalogHash(catalogAdmin.value, fileHandle, fileHash, token))
        {
            verification.lookupError = ::GetLastError();
            return verification;
        }

        const QByteArray fileIdentifierBytes = QByteArray(
            reinterpret_cast<const char*>(fileHash.data()),
            static_cast<qsizetype>(fileHash.size()))
            .toHex()
            .toUpper();
        verification.fileIdentifier = QString::fromLatin1(
            fileIdentifierBytes.constData(),
            fileIdentifierBytes.size());

        HCATINFO previousCatalog = nullptr;
        for (;;)
        {
            if (token.isCanceled())
            {
                if (previousCatalog != nullptr)
                {
                    ::CryptCATAdminReleaseCatalogContext(catalogAdmin.value, previousCatalog, 0);
                }
                return verification;
            }
            HCATINFO currentCatalog = ::CryptCATAdminEnumCatalogFromHash(
                catalogAdmin.value,
                fileHash.data(),
                static_cast<DWORD>(fileHash.size()),
                0,
                &previousCatalog);
            if (currentCatalog == nullptr)
            {
                const DWORD enumerationError = ::GetLastError();
                verification.lookupError = enumerationError == ERROR_SUCCESS
                    ? ERROR_NOT_FOUND
                    : enumerationError;
                // 把 previous 传给下一次枚举时，API 接管并释放该 context；
                // 自然耗尽返回 nullptr 后调用方已不再拥有 HCATINFO。
                previousCatalog = nullptr;
                break;
            }
            previousCatalog = currentCatalog;

            CATALOG_INFO catalogInfo{};
            catalogInfo.cbStruct = sizeof(catalogInfo);
            if (!::CryptCATCatalogInfoFromContext(
                currentCatalog,
                &catalogInfo,
                0))
            {
                verification.lookupError = ::GetLastError();
                continue;
            }

            verification.catalogPath = QString::fromWCharArray(
                catalogInfo.wszCatalogFile);
            WINTRUST_CATALOG_INFO trustCatalogInfo{};
            trustCatalogInfo.cbStruct = sizeof(trustCatalogInfo);
            trustCatalogInfo.pcwszCatalogFilePath =
                reinterpret_cast<LPCWSTR>(verification.catalogPath.utf16());
            trustCatalogInfo.pcwszMemberTag =
                reinterpret_cast<LPCWSTR>(verification.fileIdentifier.utf16());
            trustCatalogInfo.pcwszMemberFilePath =
                reinterpret_cast<LPCWSTR>(normalizedPath.utf16());
            trustCatalogInfo.hMemberFile = fileHandle;
            trustCatalogInfo.pbCalculatedFileHash = fileHash.data();
            trustCatalogInfo.cbCalculatedFileHash =
                static_cast<DWORD>(fileHash.size());
            trustCatalogInfo.hCatAdmin = catalogAdmin.value;

            WINTRUST_DATA trustData{};
            initializeStrictTrustData(trustData);
            trustData.dwUnionChoice = WTD_CHOICE_CATALOG;
            trustData.pCatalog = &trustCatalogInfo;
            // Catalog provider 读取同一只读句柄前回到文件起点，不依赖哈希 API 留下的游标。
            LARGE_INTEGER fileStart{};
            ::SetFilePointerEx(fileHandle, fileStart, nullptr, FILE_BEGIN);
            if (token.isCanceled())
            {
                ::CryptCATAdminReleaseCatalogContext(catalogAdmin.value, currentCatalog, 0);
                return verification;
            }
            verification.trustStatus = runWinTrustAndClose(
                trustData,
                &verification.signerCertificateName);
            verification.trustStatusAvailable = true;
            verification.trusted =
                verification.trustStatus == ERROR_SUCCESS;
            if (verification.trusted)
            {
                // 成功后提前结束枚举，按 mscat 契约显式释放最后一个 context。
                ::CryptCATAdminReleaseCatalogContext(
                    catalogAdmin.value,
                    currentCatalog,
                    0);
                previousCatalog = nullptr;
                verification.lookupError = ERROR_SUCCESS;
                break;
            }
        }
        return verification;
    }
}

DriverDock::LoadedModuleSignatureEvidence DriverDock::verifyLoadedModuleSignature(
    const QString& rawImagePath,
    const ks::ui::AsyncOperationToken& token)
{
    LoadedModuleSignatureEvidence evidence;
    if (token.isCanceled())
    {
        return evidence;
    }
    const QString normalizedPath =
        ks::online_scan::normalizeKernelImagePathForUpload(rawImagePath).trimmed();
    evidence.verificationPath =
        normalizedPath.isEmpty() ? rawImagePath : normalizedPath;
    if (normalizedPath.isEmpty() || !QFileInfo::exists(normalizedPath))
    {
        evidence.state = LoadedModuleSignatureState::PathUnavailable;
        return evidence;
    }

    WINTRUST_FILE_INFO fileInfo{};
    fileInfo.cbStruct = sizeof(fileInfo);
    fileInfo.pcwszFilePath =
        reinterpret_cast<LPCWSTR>(normalizedPath.utf16());

    WINTRUST_DATA embeddedTrustData{};
    initializeStrictTrustData(embeddedTrustData);
    embeddedTrustData.dwUnionChoice = WTD_CHOICE_FILE;
    embeddedTrustData.pFile = &fileInfo;
    if (token.isCanceled())
    {
        return evidence;
    }
    const LONG embeddedTrustStatus = runWinTrustAndClose(
        embeddedTrustData,
        &evidence.signerCertificateName);
    evidence.embeddedTrustStatus =
        static_cast<std::int32_t>(embeddedTrustStatus);
    if (embeddedTrustStatus == ERROR_SUCCESS)
    {
        evidence.state = LoadedModuleSignatureState::TrustedEmbedded;
        return evidence;
    }

    if (token.isCanceled())
    {
        return evidence;
    }

    // embedded 失败后必须继续查系统 Catalog，支持没有 PE 证书表的 catalog-only 驱动。
    evidence.catalogAttempted = true;
    ReadOnlyFileHandle fileHandle(normalizedPath);
    if (fileHandle.value == INVALID_HANDLE_VALUE)
    {
        evidence.catalogLookupError = ::GetLastError();
        evidence.state = LoadedModuleSignatureState::InvalidTrust;
        return evidence;
    }

    const CatalogSignatureVerification catalogVerification =
        verifyCatalogSignature(normalizedPath, fileHandle.value, token);
    evidence.fileIdentifier = catalogVerification.fileIdentifier;
    evidence.catalogPath = catalogVerification.catalogPath;
    evidence.signerCertificateName =
        catalogVerification.signerCertificateName;
    evidence.catalogTrustStatus =
        static_cast<std::int32_t>(catalogVerification.trustStatus);
    evidence.catalogLookupError = catalogVerification.lookupError;
    evidence.catalogTrustStatusAvailable =
        catalogVerification.trustStatusAvailable;
    evidence.state = catalogVerification.trusted
        ? LoadedModuleSignatureState::TrustedCatalog
        : LoadedModuleSignatureState::InvalidTrust;
    return evidence;
}

DriverDock::ModuleSignatureVerdict DriverDock::verifyKernelModuleSignatureForSummary(
    const QString& rawImagePath,
    const ks::ui::AsyncOperationToken& token)
{
    // 直接复用页面的签名校验，只把内部状态折叠成首页需要的四种结论。
    const LoadedModuleSignatureEvidence evidence = verifyLoadedModuleSignature(rawImagePath, token);
    if (token.isCanceled())
    {
        return ModuleSignatureVerdict::Canceled;
    }
    switch (evidence.state)
    {
    case LoadedModuleSignatureState::TrustedEmbedded:
    case LoadedModuleSignatureState::TrustedCatalog:
        return ModuleSignatureVerdict::Trusted;
    case LoadedModuleSignatureState::InvalidTrust:
        return ModuleSignatureVerdict::Invalid;
    case LoadedModuleSignatureState::PathUnavailable:
        return ModuleSignatureVerdict::PathUnavailable;
    case LoadedModuleSignatureState::Pending:
    default:
        // Pending 只会在校验前被取消时出现，按取消处理。
        return ModuleSignatureVerdict::Canceled;
    }
}

DriverDock::LoadedModuleEvidenceRecord DriverDock::buildPendingModuleEvidenceRecord(
    const LoadedKernelModuleRecord& moduleRecord)
{
    // 输入：模块记录；处理：填充各列等待文本；返回：占位证据记录。
    LoadedModuleEvidenceRecord evidence;
    evidence.moduleName = moduleRecord.moduleName;
    const QString pendingScanText = QStringLiteral("待扫描");
    evidence.driverObjectStatusText = pendingScanText;
    evidence.driverStartMatchText = pendingScanText;
    evidence.majorFunctionStatusText = pendingScanText;
    evidence.iatEatStatusText = pendingScanText;
    evidence.inlineHookStatusText = pendingScanText;
    evidence.callbackStatusText = pendingScanText;
    evidence.detailDocument.field(QStringLiteral("模块"), QStringLiteral("模块 %1 尚未执行证据聚合。").arg(QStringLiteral("%1").arg(moduleRecord.moduleName)));
    evidence.detailDocument.note(QStringLiteral("点击工具栏证据刷新按钮后，后台线程会只读查询 DriverObject / Hook / Callback。"));
    return evidence;
}

QColor DriverDock::moduleEvidenceStatusColor(const LoadedModuleEvidenceRecord& evidence)
{
    // 输入：证据行；处理：错误/可疑/普通三档颜色；返回：QColor 前景色。
    if (!evidence.queryAttempted)
    {
        return KswordTheme::TextSecondaryColor();
    }
    if ((moduleSignatureCheckAttempted(evidence) &&
            !moduleSignatureTrusted(evidence)) ||
        evidence.hasMajorFunctionExternalJump ||
        evidence.hasIatEatSuspicious ||
        evidence.hasInlineHookSuspicious ||
        evidence.communicationConflict)
    {
        return KswordTheme::ErrorColor();
    }
    if (evidence.hasScanError ||
        !evidence.driverObjectResolved ||
        (evidence.driverStartKnown && !evidence.driverStartMatchesBase) ||
        evidence.hasCallbackReference ||
        evidence.communicationActive)
    {
        return KswordTheme::WarningColor();
    }
    return KswordTheme::SuccessColor();
}

QColor DriverDock::moduleSignatureForegroundColor(const LoadedModuleEvidenceRecord& evidence)
{
    // 输入：证据行；处理：尚未校验用次要色，可信用成功色，其余（无效、路径缺失等）用错误色；
    // 返回：当前主题下的 QColor，建表回填与主题切换重新着色共用这一条规则。
    if (!moduleSignatureCheckAttempted(evidence))
    {
        return KswordTheme::TextSecondaryColor();
    }
    if (moduleSignatureTrusted(evidence))
    {
        return KswordTheme::SuccessColor();
    }
    return KswordTheme::ErrorColor();
}

bool DriverDock::moduleSignatureCheckAttempted(
    const LoadedModuleEvidenceRecord& evidence)
{
    return evidence.signatureEvidence.state !=
        LoadedModuleSignatureState::Pending;
}

bool DriverDock::moduleSignatureTrusted(
    const LoadedModuleEvidenceRecord& evidence)
{
    return evidence.signatureEvidence.state ==
            LoadedModuleSignatureState::TrustedEmbedded ||
        evidence.signatureEvidence.state ==
            LoadedModuleSignatureState::TrustedCatalog;
}

QString DriverDock::moduleSignatureStatusText(
    const LoadedModuleEvidenceRecord& evidence)
{
    if (!moduleSignatureCheckAttempted(evidence))
    {
        return driverText(
            "driver.evidence.pending",
            QStringLiteral("待扫描"));
    }
    // 找不到驱动文件（或拿不到模块地址）时签名根本没有检查：写“无法检查”，与判定列和“无法检查”筛选一致，
    // 不和真正校验失败的“无效”混在一起。只在界面线程调用，可直接取当前语言文字。
    if (evidence.signatureEvidence.state == LoadedModuleSignatureState::PathUnavailable)
    {
        return ks::i18n::sourceText(QStringLiteral("无法检查"));
    }
    if (!moduleSignatureTrusted(evidence))
    {
        return driverText(
            "driver.signature.invalid",
            QStringLiteral("无效"));
    }
    if (!evidence.signatureEvidence.signerCertificateName.isEmpty())
    {
        return evidence.signatureEvidence.signerCertificateName;
    }
    return driverText(
        "driver.signature.valid_signer_unknown",
        QStringLiteral("有效（签名者未知）"));
}

ks::ui::FieldDocument DriverDock::moduleSignatureDetailText(
    const LoadedModuleEvidenceRecord& evidence)
{
    const LoadedModuleSignatureEvidence& signature =
        evidence.signatureEvidence;
    const auto trustStatusHex = [](const std::int32_t statusValue)
    {
        return QString::number(
            static_cast<std::uint32_t>(statusValue),
            16)
            .rightJustified(8, QLatin1Char('0'))
            .toUpper();
    };
    const QString unavailableText = driverText(
        "driver.signature.not_available",
        QStringLiteral("<不可用>"));
    const QString verificationPath = signature.verificationPath.isEmpty()
        ? unavailableText
        : signature.verificationPath;
    const QString signerCertificateName =
        signature.signerCertificateName.isEmpty()
        ? unavailableText
        : signature.signerCertificateName;

    switch (signature.state)
    {
    case LoadedModuleSignatureState::Pending:
        { ks::ui::FieldDocument document;
        document.note(QStringLiteral("数字签名信任链等待后台验证。"));
        return document; }
    case LoadedModuleSignatureState::PathUnavailable:
        // 路径不可访问时签名没有检查：标题写“无法检查”，与签名列和判定列一致。
        { ks::ui::FieldDocument document;
        document.field(QStringLiteral("无法检查"), QStringLiteral("模块映像路径不可访问。"), true);
        document.field(QStringLiteral("路径"), QStringLiteral("%1").arg(verificationPath));
        return document; }
    case LoadedModuleSignatureState::TrustedEmbedded:
        { ks::ui::FieldDocument document;
        document.field(QStringLiteral("数字签名有效"), QStringLiteral("Windows 已验证嵌入式 Authenticode 完整信任链。"), true);
        document.field(QStringLiteral("签名者"), QStringLiteral("%1").arg(signerCertificateName));
        document.field(QStringLiteral("路径"), QStringLiteral("%1").arg(verificationPath));
        document.field(QStringLiteral("验证方式"), QStringLiteral("嵌入签名"), true);
        return document; }
    case LoadedModuleSignatureState::TrustedCatalog:
        { ks::ui::FieldDocument document;
        document.field(QStringLiteral("数字签名有效"), QStringLiteral("Windows 已通过系统目录验证完整信任链。"), true);
        document.field(QStringLiteral("签名者"), QStringLiteral("%1").arg(signerCertificateName));
        document.field(QStringLiteral("路径"), QStringLiteral("%1").arg(verificationPath));
        document.field(QStringLiteral("验证方式"), QStringLiteral("目录签名"), true);
        document.field(QStringLiteral("文件标识"), QStringLiteral("%1").arg(signature.fileIdentifier.isEmpty()
                ? unavailableText
                : signature.fileIdentifier));
        document.field(QStringLiteral("目录"), QStringLiteral("%1").arg(signature.catalogPath.isEmpty()
                ? unavailableText
                : signature.catalogPath));
        return document; }
    case LoadedModuleSignatureState::InvalidTrust:
    default:
        break;
    }

    const QString catalogTrustText =
        signature.catalogTrustStatusAvailable
        ? QStringLiteral("0x%1").arg(
            trustStatusHex(signature.catalogTrustStatus))
        : driverText(
            "driver.signature.not_performed",
            QStringLiteral("未执行"));
    const QString catalogLookupText = QStringLiteral("%1 (0x%2)")
        .arg(signature.catalogLookupError)
        .arg(
            QString::number(signature.catalogLookupError, 16)
                .rightJustified(8, QLatin1Char('0'))
                .toUpper());
    { ks::ui::FieldDocument document;
        document.note(QStringLiteral("数字签名无效或完整信任链无法验证。"));
        document.field(QStringLiteral("路径"), QStringLiteral("%1").arg(verificationPath));
        document.field(QStringLiteral("嵌入式 WinVerifyTrust"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(trustStatusHex(signature.embeddedTrustStatus))));
        document.field(QStringLiteral("目录 WinVerifyTrust"), QStringLiteral("%1").arg(catalogTrustText));
        document.field(QStringLiteral("目录查询错误"), QStringLiteral("%1").arg(catalogLookupText));
        document.field(QStringLiteral("文件标识"), QStringLiteral("%1").arg(signature.fileIdentifier.isEmpty()
            ? unavailableText
            : signature.fileIdentifier));
        document.field(QStringLiteral("说明"), QStringLiteral("吊销状态离线、未知或链不完整均按无效处理。"), true);
        return document; }
}

QString DriverDock::localizedModuleEvidenceText(const QString& sourceText)
{
    return ks::i18n::displayText(sourceText);
}

bool DriverDock::queryDriverObjectForModuleEvidence(
    const LoadedKernelModuleRecord& moduleRecord,
    ksword::ark::DriverObjectQueryResult& resultOut,
    QString& attemptedNamesTextOut,
    const ks::ui::AsyncOperationToken& token)
{
    // 输入：已加载模块行；处理：按常见 DriverObject 命名空间依次尝试查询；返回：是否解析成功。
    resultOut = ksword::ark::DriverObjectQueryResult{};
    attemptedNamesTextOut.clear();

    const QString stemText = evidenceModuleStem(moduleRecord.moduleName);
    if (stemText.isEmpty())
    {
        attemptedNamesTextOut = driverText("driver.evidence.module_name.empty", QStringLiteral("<模块名为空>"));
        return false;
    }

    const QStringList candidateNames = {
        QStringLiteral("\\Driver\\%1").arg(stemText),
        QStringLiteral("\\FileSystem\\%1").arg(stemText),
        QStringLiteral("\\FileSystem\\Filters\\%1").arg(stemText),
        stemText
    };

    QStringList attemptedNames;
    const ksword::ark::DriverClient driverClient;
    for (const QString& candidateName : candidateNames)
    {
        if (token.isCanceled())
        {
            return false;
        }
        if (attemptedNames.contains(candidateName, Qt::CaseInsensitive))
        {
            continue;
        }
        attemptedNames << candidateName;

        const ksword::ark::DriverObjectQueryResult queryResult = driverClient.queryDriverObject(
            candidateName.toStdWString(),
            KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_MAJOR_FUNCTIONS |
                KSWORD_ARK_DRIVER_OBJECT_QUERY_FLAG_INCLUDE_NAMES,
            1UL,
            1UL);

        resultOut = queryResult;
        if (queryResult.io.ok &&
            (queryResult.queryStatus == KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_OK ||
                queryResult.queryStatus == KSWORD_ARK_DRIVER_OBJECT_QUERY_STATUS_PARTIAL) &&
            queryResult.driverObjectAddress != 0U)
        {
            attemptedNamesTextOut = attemptedNames.join(QStringLiteral(", "));
            return true;
        }
    }

    attemptedNamesTextOut = attemptedNames.join(QStringLiteral(", "));
    return false;
}

std::vector<DriverDock::LoadedModuleEvidenceRecord> DriverDock::collectEvidenceForLoadedModules(
    const std::vector<LoadedKernelModuleRecord>& moduleRecords,
    const ks::ui::AsyncOperationToken& token)
{
    // 输入：当前模块快照；处理：调用现有 DriverClient 能力聚合证据；返回：与输入等长的证据数组。
    // 后台线程只缓存源文本和语义字段；LanguageManager 只允许 GUI 渲染阶段访问。
    const DriverEvidenceSourceTextScope sourceTextScope;
    std::vector<LoadedModuleEvidenceRecord> evidenceRecords;
    evidenceRecords.reserve(moduleRecords.size());

    // 进度报告：第 1 步为三次全局扫描（Inline Hook、IAT/EAT、回调），第 2 步逐模块校验签名与对象；
    // 阶段文字为固定中文源文，由 UI 线程翻译，工作线程不访问 LanguageManager。
    const qint64 moduleTotal = static_cast<qint64>(moduleRecords.size());
    constexpr int kEvidenceStageCount = 2;
    token.reportProgress(0, moduleTotal, QStringLiteral("扫描全局 Hook 与回调"), 0, kEvidenceStageCount);

    const ksword::ark::DriverClient driverClient;
    if (token.isCanceled())
    {
        return {};
    }
    const ksword::ark::KernelInlineHookScanResult inlineResult = driverClient.scanInlineHooks(
        0UL,
        KSWORD_ARK_KERNEL_HOOK_DEFAULT_MAX_ENTRIES,
        std::wstring());
    if (token.isCanceled())
    {
        return {};
    }
    const ksword::ark::KernelIatEatHookScanResult iatEatResult = driverClient.enumerateIatEatHooks(
        KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_IMPORTS | KSWORD_ARK_KERNEL_SCAN_FLAG_INCLUDE_EXPORTS,
        KSWORD_ARK_KERNEL_HOOK_DEFAULT_MAX_ENTRIES,
        std::wstring());
    if (token.isCanceled())
    {
        return {};
    }
    const ksword::ark::CallbackEnumResult callbackResult = driverClient.enumerateCallbacks(
        KSWORD_ARK_ENUM_CALLBACK_FLAG_INCLUDE_ALL);

    // completedModules：已完成证据聚合的模块数，作为第 2 步的“已完成 / 总数”。
    qint64 completedModules = 0;
    for (const LoadedKernelModuleRecord& moduleRecord : moduleRecords)
    {
        if (token.isCanceled())
        {
            return {};
        }
        // 每个模块开始前报告一次；控制器约每 100ms 合并投递，不会刷屏。
        token.reportProgress(completedModules, moduleTotal, QStringLiteral("校验模块签名与对象"), 1, kEvidenceStageCount);
        ++completedModules;
        LoadedModuleEvidenceRecord evidence = buildPendingModuleEvidenceRecord(moduleRecord);
        evidence.queryAttempted = true;
        if (moduleRecord.baseAddress == 0U)
        {
            // 系统没有返回加载地址的模块：认不出是哪个模块，按地址或模块名归属内核证据会张冠李戴
            // （扫描结果里 moduleBase 为 0 的条目都会被算到它头上），因此不查签名也不查内核证据，
            // 签名结论记为“无法检查”，与首页把这类模块计入“无法检查”一致。
            evidence.signatureEvidence.state = LoadedModuleSignatureState::PathUnavailable;
            evidence.signatureEvidence.verificationPath = moduleRecord.imagePath;
            // notQueriedText：六项证据的源文本，界面线程按当前语言显示。
            const QString notQueriedText = QStringLiteral("未查询");
            evidence.driverObjectStatusText = notQueriedText;
            evidence.driverStartMatchText = notQueriedText;
            evidence.majorFunctionStatusText = notQueriedText;
            evidence.iatEatStatusText = notQueriedText;
            evidence.inlineHookStatusText = notQueriedText;
            evidence.callbackStatusText = notQueriedText;
            // baseUnknownDetail：详情区说明，替换占位记录里“尚未执行证据聚合”的旧说明。
            ks::ui::FieldDocument baseUnknownDetail;
            baseUnknownDetail.note(QStringLiteral("系统没有返回这个模块的加载地址，签名和内核证据都没有检查。"));
            evidence.detailDocument = std::move(baseUnknownDetail);
            evidenceRecords.push_back(std::move(evidence));
            continue;
        }
        // signatureVerification 用途：把模块文件的 Windows 信任链结论纳入同一后台证据快照。
        evidence.signatureEvidence =
            verifyLoadedModuleSignature(moduleRecord.imagePath, token);
        if (token.isCanceled())
        {
            return {};
        }

        ks::ui::FieldDocument detailLines;

        ksword::ark::DriverObjectQueryResult objectResult;
        QString attemptedNamesText;
        evidence.driverObjectResolved = queryDriverObjectForModuleEvidence(
            moduleRecord,
            objectResult,
            attemptedNamesText, token);
        if (token.isCanceled())
        {
            return {};
        }
        evidenceAppendIoSummary(
            detailLines,
            driverText("driver.evidence.detail.driver_object_query", QStringLiteral("DriverObject 查询")),
            objectResult.io);
        detailLines.field(QStringLiteral("候选名称"), QStringLiteral("%1").arg(attemptedNamesText));
        detailLines.field(QStringLiteral("QueryStatus"), QStringLiteral("%1").arg(driverObjectQueryStatusText(objectResult.queryStatus)));
        detailLines.field(QStringLiteral("DriverName"), QStringLiteral("%1").arg(QString::fromStdWString(objectResult.driverName)));
        detailLines.field(QStringLiteral("DriverObject"), QStringLiteral("%1").arg(formatCompactAddress(objectResult.driverObjectAddress)));
        detailLines.field(QStringLiteral("DriverStart"), QStringLiteral("%1").arg(formatCompactAddress(objectResult.driverStart)));
        detailLines.field(QStringLiteral("DriverSize"), QStringLiteral("0x%1").arg(QStringLiteral("%1").arg(static_cast<qulonglong>(objectResult.driverSize), 8, 16, QChar('0')).toUpper()));
        detailLines.field(QStringLiteral("ImagePath"), QStringLiteral("%1").arg(QString::fromStdWString(objectResult.imagePath)));


        evidence.driverObjectName = QString::fromStdWString(objectResult.driverName);
        evidence.driverObjectAddress = objectResult.driverObjectAddress;
        evidence.driverObjectStatusText = evidence.driverObjectResolved
            ? driverText("driver.evidence.status.resolved", QStringLiteral("已解析"))
            : driverText("driver.evidence.status.unresolved", QStringLiteral("未解析"));
        evidence.driverStartKnown = objectResult.driverStart != 0U;
        evidence.driverStartMatchesBase = evidence.driverStartKnown &&
            objectResult.driverStart == moduleRecord.baseAddress;
        evidence.driverStartMatchText = !evidence.driverStartKnown
            ? driverText("driver.evidence.status.unknown", QStringLiteral("未知"))
            : evidenceYesNo(
                evidence.driverStartMatchesBase,
                driverText("driver.evidence.status.match", QStringLiteral("匹配")),
                driverText("driver.evidence.status.mismatch", QStringLiteral("不匹配")));
        if (!objectResult.io.ok)
        {
            evidence.hasScanError = true;
        }

        ksword::ark::DriverCommunicationControlResult communicationResult;
        const bool communicationQueryEligible =
            evidence.driverObjectResolved &&
            evidence.driverStartMatchesBase &&
            evidence.driverObjectAddress != 0U &&
            !evidence.driverObjectName.trimmed().isEmpty();
        detailLines.section(QStringLiteral("IRP 通信控制"));
        if (communicationQueryEligible)
        {
            if (token.isCanceled())
            {
                return {};
            }
            communicationResult = driverClient.queryDriverCommunication(
                moduleRecord.baseAddress,
                evidence.driverObjectName.toStdWString());
            if (token.isCanceled())
            {
                return {};
            }
            const bool operationSucceeded =
                communicationResult.io.ok &&
                communicationResult.lastStatus >= 0;
            const bool responseIdentityMatches =
                communicationResult.state ==
                    KSWORD_ARK_DRIVER_COMMUNICATION_STATE_INACTIVE ||
                (communicationResult.driverStart == moduleRecord.baseAddress &&
                    communicationResult.driverObjectAddress ==
                        evidence.driverObjectAddress);
            evidence.communicationStateKnown =
                operationSucceeded &&
                responseIdentityMatches;
            evidence.communicationActiveMask =
                evidence.communicationStateKnown
                ? communicationResult.activeMask
                : 0U;
            evidence.communicationOwnedMask =
                evidence.communicationStateKnown
                ? communicationResult.ownedMask
                : 0U;
            evidence.communicationConflictMask =
                evidence.communicationStateKnown
                ? communicationResult.conflictMask
                : 0U;
            evidence.communicationGeneration =
                evidence.communicationStateKnown
                ? communicationResult.generation
                : 0U;
            evidence.communicationRejectDispatchAddress =
                evidence.communicationStateKnown
                ? communicationResult.rejectDispatchAddress
                : 0U;
            evidence.communicationActive =
                evidence.communicationOwnedMask != 0U;
            evidence.communicationConflict =
                evidence.communicationConflictMask != 0U ||
                (evidence.communicationStateKnown &&
                    communicationResult.state ==
                        KSWORD_ARK_DRIVER_COMMUNICATION_STATE_CONFLICT);

            detailLines.field(QStringLiteral("查询"), QStringLiteral("ok=%1 Last=%2 说明=%3").arg(QStringLiteral("%1").arg(communicationResult.io.ok
                    ? QStringLiteral("true")
                    : QStringLiteral("false"))).arg(QStringLiteral("%1").arg(communicationResult.io.ok
                    ? formatNtStatusText(communicationResult.lastStatus)
                    : QStringLiteral("<不可用>"))).arg(QStringLiteral("%1").arg(describeDriverCollection(communicationResult.io))));
            detailLines.field(QStringLiteral("状态"), QStringLiteral("known=%1 state=%2 active=%3 owned=%4 conflict=%5 generation=%6").arg(QStringLiteral("%1").arg(evidence.communicationStateKnown
                    ? QStringLiteral("true")
                    : QStringLiteral("false"))).arg(QStringLiteral("%1").arg(communicationResult.state)).arg(QStringLiteral("%1").arg(formatHex32(communicationResult.activeMask))).arg(QStringLiteral("%1").arg(formatHex32(communicationResult.ownedMask))).arg(QStringLiteral("%1").arg(formatHex32(communicationResult.conflictMask))).arg(QStringLiteral("%1").arg(communicationResult.generation)));
            detailLines.field(QStringLiteral("身份"), QStringLiteral("DriverObject=%1 DriverStart=%2 Reject=%3").arg(QStringLiteral("%1").arg(formatCompactAddress(
                    communicationResult.driverObjectAddress))).arg(QStringLiteral("%1").arg(formatCompactAddress(communicationResult.driverStart))).arg(QStringLiteral("%1").arg(formatCompactAddress(
                    communicationResult.rejectDispatchAddress))));
            if (operationSucceeded && !responseIdentityMatches)
            {
                evidence.hasScanError = true;
                detailLines.note(QStringLiteral("通信控制记录与当前 DriverObject 证据不一致，已拒绝把该记录视为可信状态。"));
            }
        }
        else
        {
            detailLines.field(QStringLiteral("未查询"), QStringLiteral("需要已解析的 canonical DriverObject、对象地址及匹配的 DriverStart。"), true);
        }


        detailLines.section(QStringLiteral("MajorFunction"));
        if (objectResult.majorFunctions.empty())
        {
            detailLines.note(QStringLiteral("未返回 MajorFunction 表。"));
        }
        else
        {
            for (const ksword::ark::DriverMajorFunctionEntry& entry : objectResult.majorFunctions)
            {
                if (token.isCanceled())
                {
                    return {};
                }
                const bool outsideOwnImage = (entry.flags & 0x00000002U) == 0U;
                const std::uint32_t communicationMask =
                    evidenceCommunicationMaskForMajor(entry.majorFunction);
                const bool intentionalCommunicationBlind =
                    outsideOwnImage &&
                    evidence.communicationStateKnown &&
                    evidence.communicationRejectDispatchAddress != 0U &&
                    communicationMask != 0U &&
                    (evidence.communicationActiveMask & communicationMask) != 0U &&
                    (evidence.communicationOwnedMask & communicationMask) != 0U &&
                    entry.dispatchAddress ==
                        evidence.communicationRejectDispatchAddress;
                if (intentionalCommunicationBlind)
                {
                    ++evidence.majorFunctionIntentionalBlindCount;
                    detailLines.field(QStringLiteral("主动致盲"), QStringLiteral("%1 dispatch=%2 系统拒绝入口，由 Issue #47 通信控制持有").arg(QStringLiteral("%1").arg(driverMajorFunctionName(entry.majorFunction))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.dispatchAddress))));
                }
                else if (outsideOwnImage)
                {
                    ++evidence.majorFunctionExternalCount;
                    detailLines.field(QStringLiteral("外跳"), QStringLiteral("%1 dispatch=%2 module=%3 moduleBase=%4 location=%5").arg(QStringLiteral("%1").arg(driverMajorFunctionName(entry.majorFunction))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.dispatchAddress))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.moduleName))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.moduleBase))).arg(QStringLiteral("%1").arg(driverDispatchLocationText(entry.flags))));
                }
            }
            if (evidence.majorFunctionExternalCount == 0U &&
                evidence.majorFunctionIntentionalBlindCount == 0U)
            {
                detailLines.note(QStringLiteral("未发现 MajorFunction 外跳。"));
            }
            else
            {

            }
        }
        evidence.hasMajorFunctionExternalJump = evidence.majorFunctionExternalCount != 0U;

        // DriverStartIo 与 dispatch 表分开陈述：空值是常态（多数驱动不排队 IRP），
        // 只有非空且落在自身镜像外才算外跳线索；旧驱动协议不返回该字段时直说未查询。
        detailLines.section(QStringLiteral("DriverStartIo"));
        switch (objectResult.startIo.state)
        {
        case KSWORD_ARK_DRIVER_START_IO_STATE_NULL:
            detailLines.note(QStringLiteral("DriverStartIo 为空值，该驱动未安装 StartIo 例程。"));
            break;
        case KSWORD_ARK_DRIVER_START_IO_STATE_READ_FAILED:
            evidence.hasScanError = true;
            detailLines.note(QStringLiteral("DriverStartIo 读取失败，未取得该字段证据。"));
            break;
        case KSWORD_ARK_DRIVER_START_IO_STATE_PRESENT:
            detailLines.field(QStringLiteral("DriverStartIo"), QStringLiteral("%1 module=%2 moduleBase=%3 location=%4").arg(QStringLiteral("%1").arg(formatCompactAddress(objectResult.startIo.address))).arg(QStringLiteral("%1").arg(QString::fromStdWString(objectResult.startIo.moduleName).isEmpty()
                    ? QStringLiteral("-")
                    : QString::fromStdWString(objectResult.startIo.moduleName))).arg(QStringLiteral("%1").arg(formatCompactAddress(objectResult.startIo.moduleBase))).arg(QStringLiteral("%1").arg(driverDispatchLocationText(objectResult.startIo.flags))));
            break;
        default:
            detailLines.note((objectResult.io.ok
                ? driverText(
                    "driver.evidence.detail.start_io_not_queried",
                    QStringLiteral("DriverStartIo 未查询：当前驱动协议版本不返回该字段。"))
                : driverText(
                    "driver.evidence.detail.start_io_query_failed",
                    QStringLiteral("DriverStartIo 未查询：DriverObject 查询未成功。"))));
            break;
        }


        const std::uint32_t communicationConflictCount =
            evidenceCommunicationMaskCount(evidence.communicationConflictMask);
        if (evidence.communicationConflict)
        {
            evidence.majorFunctionStatusText = driverText(
                "driver.evidence.status.communication_conflict",
                QStringLiteral("主动致盲 %1/5 · 冲突 %2"))
                .arg(evidence.majorFunctionIntentionalBlindCount)
                .arg(communicationConflictCount);
        }
        else if (evidence.majorFunctionIntentionalBlindCount != 0U &&
            evidence.hasMajorFunctionExternalJump)
        {
            evidence.majorFunctionStatusText = driverText(
                "driver.evidence.status.communication_and_external",
                QStringLiteral("主动致盲 %1/5 · 未知外跳 %2"))
                .arg(evidence.majorFunctionIntentionalBlindCount)
                .arg(evidence.majorFunctionExternalCount);
        }
        else if (evidence.majorFunctionIntentionalBlindCount != 0U)
        {
            evidence.majorFunctionStatusText = driverText(
                "driver.evidence.status.communication_active",
                QStringLiteral("主动致盲 %1/5"))
                .arg(evidence.majorFunctionIntentionalBlindCount);
        }
        else
        {
            evidence.majorFunctionStatusText = evidence.hasMajorFunctionExternalJump
                ? driverText("driver.evidence.status.external_count", QStringLiteral("外跳 %1"))
                    .arg(evidence.majorFunctionExternalCount)
                : driverText("driver.evidence.status.no_external", QStringLiteral("未见外跳"));
        }

        detailLines.section(QStringLiteral("IAT/EAT"));
        if (!iatEatResult.io.ok)
        {
            evidence.hasScanError = true;
            detailLines.field(QStringLiteral("扫描失败"), QStringLiteral("%1").arg(describeDriverCollection(iatEatResult.io)));
        }
        else
        {
            for (const ksword::ark::KernelIatEatHookEntry& entry : iatEatResult.entries)
            {
                if (token.isCanceled())
                {
                    return {};
                }
                const bool sameModule = entry.moduleBase == moduleRecord.baseAddress ||
                    evidenceModuleNameMatches(QString::fromStdWString(entry.moduleName), moduleRecord.moduleName);
                if (!sameModule || entry.status != KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS)
                {
                    continue;
                }
                ++evidence.iatEatSuspiciousCount;
                detailLines.field(QStringLiteral("可疑"), QStringLiteral("%1 module=%2 import=%3 func=%4 thunk=%5 current=%6 expected=%7 targetModule=%8 status=%9").arg(QStringLiteral("%1").arg(evidenceIatEatClassText(entry.hookClass))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.moduleName))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.importModuleName))).arg(QStringLiteral("%1").arg(QString::fromLocal8Bit(entry.functionName.data(), static_cast<int>(entry.functionName.size())))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.thunkAddress))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.currentTarget))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.expectedTarget))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.targetModuleName))).arg(QStringLiteral("%1").arg(evidenceHookStatusText(entry.status))));
            }
            if (evidence.iatEatSuspiciousCount == 0U)
            {
                detailLines.note(QStringLiteral("未发现该模块 IAT/EAT 可疑项。"));
            }
            else
            {

            }
        }
        evidence.hasIatEatSuspicious = evidence.iatEatSuspiciousCount != 0U;
        evidence.iatEatStatusText = evidence.hasIatEatSuspicious
            ? driverText("driver.evidence.status.suspicious_count", QStringLiteral("可疑 %1"))
                .arg(evidence.iatEatSuspiciousCount)
            : (iatEatResult.io.ok
                ? driverText("driver.evidence.status.no_suspicious", QStringLiteral("未见可疑"))
                : driverText("driver.evidence.status.scan_failed", QStringLiteral("扫描失败")));

        detailLines.section(QStringLiteral("Inline Hook"));
        if (!inlineResult.io.ok)
        {
            evidence.hasScanError = true;
            detailLines.field(QStringLiteral("扫描失败"), QStringLiteral("%1").arg(describeDriverCollection(inlineResult.io)));
        }
        else
        {
            for (const ksword::ark::KernelInlineHookEntry& entry : inlineResult.entries)
            {
                if (token.isCanceled())
                {
                    return {};
                }
                const bool sameModule = entry.moduleBase == moduleRecord.baseAddress ||
                    evidenceModuleNameMatches(QString::fromStdWString(entry.moduleName), moduleRecord.moduleName);
                if (!sameModule || entry.status != KSWORD_ARK_KERNEL_HOOK_STATUS_SUSPICIOUS)
                {
                    continue;
                }
                ++evidence.inlineHookSuspiciousCount;
                detailLines.field(QStringLiteral("可疑"), QStringLiteral("module=%1 function=%2 address=%3 type=%4 target=%5 targetModule=%6 status=%7").arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.moduleName))).arg(QStringLiteral("%1").arg(QString::fromLocal8Bit(entry.functionName.data(), static_cast<int>(entry.functionName.size())))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.functionAddress))).arg(QStringLiteral("%1").arg(evidenceInlineHookTypeText(entry.hookType))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.targetAddress))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.targetModuleName))).arg(QStringLiteral("%1").arg(evidenceHookStatusText(entry.status))));
            }
            if (evidence.inlineHookSuspiciousCount == 0U)
            {
                detailLines.note(QStringLiteral("未发现该模块 Inline Hook 可疑项。"));
            }
            else
            {

            }
        }
        evidence.hasInlineHookSuspicious = evidence.inlineHookSuspiciousCount != 0U;
        evidence.inlineHookStatusText = evidence.hasInlineHookSuspicious
            ? driverText("driver.evidence.status.suspicious_count", QStringLiteral("可疑 %1"))
                .arg(evidence.inlineHookSuspiciousCount)
            : (inlineResult.io.ok
                ? driverText("driver.evidence.status.no_suspicious", QStringLiteral("未见可疑"))
                : driverText("driver.evidence.status.scan_failed", QStringLiteral("扫描失败")));

        detailLines.section(QStringLiteral("Callback"));
        if (!callbackResult.io.ok)
        {
            evidence.hasScanError = true;
            detailLines.field(QStringLiteral("枚举失败"), QStringLiteral("%1").arg(describeDriverCollection(callbackResult.io)));
        }
        else
        {
            for (const ksword::ark::CallbackEnumEntry& entry : callbackResult.entries)
            {
                if (token.isCanceled())
                {
                    return {};
                }
                const bool sameModule = entry.moduleBase == moduleRecord.baseAddress ||
                    evidenceAddressLooksInsideModule(entry.callbackAddress, moduleRecord.baseAddress, entry.moduleSize) ||
                    evidenceModuleNameMatches(QString::fromStdWString(entry.modulePath), moduleRecord.moduleName) ||
                    QString::fromStdWString(entry.modulePath).contains(moduleRecord.moduleName, Qt::CaseInsensitive);
                if (!sameModule)
                {
                    continue;
                }
                ++evidence.callbackReferenceCount;
                detailLines.field(QStringLiteral("引用"), QStringLiteral("class=%1 status=%2 callback=%3 context=%4 registration=%5 moduleBase=%6 modulePath=%7 name=%8 altitude=%9 detail=%10").arg(QStringLiteral("%1").arg(evidenceCallbackClassText(entry.callbackClass))).arg(QStringLiteral("%1").arg(evidenceCallbackStatusText(entry.status, entry.lastStatus))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.callbackAddress))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.contextAddress))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.registrationAddress))).arg(QStringLiteral("%1").arg(formatCompactAddress(entry.moduleBase))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.modulePath))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.name))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.altitude))).arg(QStringLiteral("%1").arg(QString::fromStdWString(entry.detail))));
            }
            if (evidence.callbackReferenceCount == 0U)
            {
                detailLines.note(QStringLiteral("未发现 Callback 引用该模块。"));
            }
            else
            {

            }
        }
        evidence.hasCallbackReference = evidence.callbackReferenceCount != 0U;
        evidence.callbackStatusText = evidence.hasCallbackReference
            ? driverText("driver.evidence.status.reference_count", QStringLiteral("引用 %1"))
                .arg(evidence.callbackReferenceCount)
            : (callbackResult.io.ok
                ? driverText("driver.evidence.status.no_reference", QStringLiteral("未见引用"))
                : driverText("driver.evidence.status.enumeration_failed", QStringLiteral("枚举失败")));

        detailLines.section(QStringLiteral("全局扫描摘要"));
        evidenceAppendIoSummary(detailLines, QStringLiteral("Inline Hook"), inlineResult.io);
        detailLines.field(QStringLiteral("Inline returned"), QStringLiteral("%1 total=%2 modules=%3 last=%4").arg(QStringLiteral("%1").arg(inlineResult.entries.size())).arg(QStringLiteral("%1").arg(inlineResult.totalCount)).arg(QStringLiteral("%1").arg(inlineResult.moduleCount)).arg(QStringLiteral("%1").arg(formatNtStatusText(inlineResult.lastStatus))));
        evidenceAppendIoSummary(detailLines, QStringLiteral("IAT/EAT"), iatEatResult.io);
        detailLines.field(QStringLiteral("IAT/EAT returned"), QStringLiteral("%1 total=%2 modules=%3 last=%4").arg(QStringLiteral("%1").arg(iatEatResult.entries.size())).arg(QStringLiteral("%1").arg(iatEatResult.totalCount)).arg(QStringLiteral("%1").arg(iatEatResult.moduleCount)).arg(QStringLiteral("%1").arg(formatNtStatusText(iatEatResult.lastStatus))));
        evidenceAppendIoSummary(detailLines, QStringLiteral("Callback"), callbackResult.io);
        detailLines.field(QStringLiteral("Callback returned"), QStringLiteral("%1 total=%2 last=%3").arg(QStringLiteral("%1").arg(callbackResult.entries.size())).arg(QStringLiteral("%1").arg(callbackResult.totalCount)).arg(QStringLiteral("%1").arg(formatNtStatusText(callbackResult.lastStatus))));

        evidence.detailDocument = detailLines;
        evidenceRecords.push_back(std::move(evidence));
    }

    // 全部模块完成：报告满进度，结果交付前控制器会补投这一最终值。
    token.reportProgress(moduleTotal, moduleTotal);
    return evidenceRecords;
}

void DriverDock::cancelLoadedModuleEvidenceQuery()
{
    ++m_moduleEvidenceQueryTicket;
    if (m_moduleEvidenceOperation != nullptr)
    {
        m_moduleEvidenceOperation->cancel();
    }
}

void DriverDock::refreshLoadedModuleEvidenceAsync()
{
    // 普通刷新仍保留完整自动证据；同一控制器仅运行一份只读采集，后续请求只保留最新快照。
    if (m_loadedModuleCache.empty())
    {
        // 没有模块可查：作废旧采集，页底摘要行按当前状态显示（枚举失败或等待刷新）。
        cancelLoadedModuleEvidenceQuery();
        refreshModuleVerdictSummary();
        return;
    }

    if (m_moduleEvidenceOperation == nullptr)
    {
        m_moduleEvidenceOperation = std::make_unique<ks::ui::AsyncOperation>(this);
        m_moduleEvidenceOperation->setStateChangedCallback([this]()
        {
            const bool wasQuerying = m_moduleEvidenceQuerying;
            m_moduleEvidenceQuerying = m_moduleEvidenceOperation->isBusy();
            if (m_refreshModuleEvidenceButton != nullptr)
            {
                m_refreshModuleEvidenceButton->setEnabled(!m_moduleEvidenceQuerying);
            }
            // 开始或结束采集时同步页底摘要行：开始显示“正在采集”，结束显示完成、不完整或中断原因。
            if (m_moduleEvidenceQuerying || wasQuerying)
            {
                refreshModuleVerdictSummary();
            }
            // 控制器空闲（完成、失败、取消或被新请求替换后全部收尾）时结束页面进度行。
            if (!m_moduleEvidenceQuerying && m_moduleEvidenceStrip != nullptr)
            {
                m_moduleEvidenceStrip->finish();
            }
        });
    }

    const std::uint64_t ticketValue = ++m_moduleEvidenceQueryTicket;
    // 新一轮刷新开始：清掉上一轮的失败或取消标记，摘要行改为跟随本轮结果。
    m_moduleEvidenceInterruption = ModuleEvidenceInterruption::None;
    const QPointer<DriverDock> guardThis(this);
    using EvidenceRecords = std::vector<LoadedModuleEvidenceRecord>;
    using EvidencePayload = std::shared_ptr<EvidenceRecords>;
    const std::string progressStep = driverText(
        "driver.evidence.status.aggregating", QStringLiteral("证据：正在刷新...")).toStdString();
    const std::string progressCompleted = driverText(
        "driver.evidence.status.modules_refreshed", QStringLiteral("证据：模块列表已刷新。")).toStdString();
    const std::string progressFailed = driverText(
        "driver.evidence.status.scan_failed", QStringLiteral("扫描失败")).toStdString();
    const int progressPid = kPro.add(this,
        driverText("driver.tab.kernel_modules", QStringLiteral("内核模块")).toStdString(), progressStep);
    // kPro 卡片先显示忙碌滑块，首次进度投递后改为“已校验模块 / 总数”的确定进度。
    kPro.set(progressPid, progressStep, 0, kProgress::kIndeterminateProgress);

    // 页面进度行：放在内核模块页工具栏下方，显示步骤与已校验模块数，可取消。
    const qint64 moduleTotal = static_cast<qint64>(m_loadedModuleCache.size());
    ks::ui::InlineProgressStrip* const evidenceStrip = ensureDriverPageProgressStrip(
        m_moduleEvidenceStrip, m_kernelModulePage, m_kernelModuleLayout, m_kernelModuleToolLayout);
    if (evidenceStrip != nullptr)
    {
        ks::ui::AsyncProgress firstStage;
        firstStage.total = moduleTotal;
        firstStage.stageSource = QStringLiteral("扫描全局 Hook 与回调");
        firstStage.stageIndex = 0;
        firstStage.stageCount = 2;
        evidenceStrip->setCancelHandler([guardThis]()
        {
            // 取消沿用既有入口：作废本轮票据并取消控制器，旧证据保持显示。
            if (!guardThis.isNull())
            {
                // 只有采集确实在进行时才记为“已取消”，避免结果已提交后迟到的点击误标。
                if (guardThis->m_moduleEvidenceQuerying)
                {
                    guardThis->m_moduleEvidenceInterruption = ModuleEvidenceInterruption::Canceled;
                }
                guardThis->cancelLoadedModuleEvidenceQuery();
            }
        });
        evidenceStrip->start(firstStage.stageSource, moduleTotal);
        evidenceStrip->setProgress(firstStage);
    }

    // 进度回调（UI 线程、约 100ms 合并、只投递当前代次）：同时驱动页面进度行与 kPro 卡片。
    m_moduleEvidenceOperation->setProgressCallback(
        [guardThis, progressPid](const ks::ui::AsyncProgress& progress)
        {
            if (guardThis.isNull())
            {
                return;
            }
            if (guardThis->m_moduleEvidenceStrip != nullptr)
            {
                guardThis->m_moduleEvidenceStrip->setProgress(progress);
            }
            const QString stageText = progress.stageSource.isEmpty()
                ? QString()
                : ks::i18n::displayText(progress.stageSource);
            const QString cardText = progress.total > 0
                ? QStringLiteral("%1 %2/%3").arg(stageText).arg(progress.done).arg(progress.total)
                : stageText;
            kPro.set(progressPid, cardText.trimmed().toStdString(), 0,
                driverProgressCardValue(progress.done, progress.total));
        });
    m_moduleEvidenceOperation->submit<std::vector<LoadedKernelModuleRecord>, EvidencePayload>(
        m_loadedModuleCache,
        [](const std::vector<LoadedKernelModuleRecord>& moduleSnapshot,
            const ks::ui::AsyncOperationToken& token)
        {
            // 进度由 collectEvidenceForLoadedModules 经令牌报告，worker 不再直接写 kPro。
            // 结果只含独立值；过期或延期 payload 的最后释放同样不在 GUI 销毁整份字段文档。
            return EvidencePayload(new EvidenceRecords(
                DriverDock::collectEvidenceForLoadedModules(moduleSnapshot, token)),
                [](EvidenceRecords* records)
                {
                    auto* releaseTask = QRunnable::create([records]() { delete records; });
                    releaseTask->setAutoDelete(true);
                    QThreadPool::globalInstance()->start(releaseTask, -1);
                });
        },
        [guardThis, ticketValue](const EvidencePayload& resultRecords, const std::uint64_t generation)
        {
            if (guardThis.isNull())
            {
                return true;
            }
            const auto commitEvidence = [guardThis, ticketValue, generation, resultRecords]()
            {
                if (guardThis.isNull() || guardThis->m_moduleEvidenceOperation == nullptr ||
                    !guardThis->m_moduleEvidenceOperation->isCurrent(generation) ||
                    guardThis->m_moduleEvidenceQueryTicket != ticketValue)
                {
                    return;
                }
                // swap 让上一份完整证据随 worker-owned payload 后台释放。
                guardThis->m_loadedModuleEvidenceCache.swap(*resultRecords);
                guardThis->m_moduleEvidenceQuerying = false;
                // 本轮正常完成：清除中断标记并记下采集完成时间，摘要行据此显示“采集于”。
                guardThis->m_moduleEvidenceInterruption = ModuleEvidenceInterruption::None;
                guardThis->m_moduleEvidenceSampledAt = QDateTime::currentDateTime();
                // 签名状态也是搜索字段；提交仍走现有规范表和共享过滤器。
                // 重建末尾会重算判定计数与页底摘要行。
                guardThis->rebuildLoadedModuleTable();
            };
            if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
                guardThis.data(),
                QStringLiteral("driver-loaded-module-evidence-apply"),
                { guardThis->m_moduleTable },
                [guardThis, generation, commitEvidence]()
                {
                    commitEvidence();
                    if (!guardThis.isNull() && guardThis->m_moduleEvidenceOperation != nullptr)
                    {
                        guardThis->m_moduleEvidenceOperation->completeDeferred(generation);
                    }
                }))
            {
                return false;
            }
            commitEvidence();
            return true;
        },
        [guardThis, ticketValue](std::exception_ptr)
        {
            if (!guardThis.isNull() && guardThis->m_moduleEvidenceQueryTicket == ticketValue)
            {
                // 采集出错：记下失败原因并立即刷新摘要行；中断标记保留到下一轮刷新开始，
                // 之后的空闲通知、筛选或语言切换重算摘要时都会继续显示这次失败。
                guardThis->m_moduleEvidenceQuerying = false;
                guardThis->m_moduleEvidenceInterruption = ModuleEvidenceInterruption::Failed;
                guardThis->refreshModuleVerdictSummary();
            }
        }, [progressPid, progressCompleted, progressFailed](const ks::ui::AsyncOperationOutcome outcome)
        {
            // AsyncOperation owns this one terminal callback, including menu-deferred
            // apply, superseding refreshes, owner close and discarded delivery.
            kPro.finish(progressPid,
                outcome == ks::ui::AsyncOperationOutcome::Applied ? kProgressState::Success
                    : outcome == ks::ui::AsyncOperationOutcome::Failed ? kProgressState::Failure
                    : kProgressState::Canceled,
                outcome == ks::ui::AsyncOperationOutcome::Applied ? progressCompleted
                    : outcome == ks::ui::AsyncOperationOutcome::Failed ? progressFailed : std::string());
        }, -1);
}

// 原工具栏“证据：已聚合…”状态文字已并入页底摘要行（refreshModuleVerdictSummary）：
// 采集中、失败/取消、尚未检查与证据读取出错的模块数都在那里显示，本文件不再单独维护状态文字。

void DriverDock::rebuildLoadedModuleEvidenceViews()
{
    // 输入：当前模块表和证据缓存；处理：逐行回填证据列颜色/文本；返回：无。
    if (m_moduleTable == nullptr)
    {
        return;
    }

    for (int rowIndex = 0; rowIndex < m_moduleTable->rowCount(); ++rowIndex)
    {
        QTableWidgetItem* moduleItem = m_moduleTable->item(rowIndex, 0);
        if (moduleItem == nullptr)
        {
            continue;
        }

        const std::size_t sourceIndex = static_cast<std::size_t>(
            moduleItem->data(ModuleRecordIndexRole).toULongLong());
        if (sourceIndex >= m_loadedModuleEvidenceCache.size())
        {
            continue;
        }

        const LoadedModuleEvidenceRecord& evidence = m_loadedModuleEvidenceCache[sourceIndex];
        // 整行底色由本行末尾的 applyModuleVerdictItem 按判定等级统一设置（签名无效、证据可疑都会着色）。

        QTableWidgetItem* signatureItem =
            m_moduleTable->item(rowIndex, ModuleSignatureColumn);
        const QString signatureStatusText =
            moduleSignatureStatusText(evidence);
        const QString signatureDetailText =
            moduleSignatureDetailText(evidence).toPlainText(true);
        if (signatureItem == nullptr)
        {
            signatureItem = createReadOnlyItem(signatureStatusText);
            m_moduleTable->setItem(rowIndex, ModuleSignatureColumn, signatureItem);
        }
        else
        {
            signatureItem->setText(signatureStatusText);
        }
        // 签名列文字色与主题切换重新着色共用同一条规则（moduleSignatureForegroundColor）。
        signatureItem->setForeground(QBrush(moduleSignatureForegroundColor(evidence)));
        signatureItem->setToolTip(signatureDetailText.left(4000));

        const QString pendingText = driverText(
            "driver.evidence.pending",
            QStringLiteral("待扫描"));
        const QString driverObjectStatusText = !evidence.queryAttempted
            ? pendingText
            : (evidence.driverObjectResolved
                ? driverText(
                    "driver.evidence.status.resolved",
                    QStringLiteral("已解析"))
                : driverText(
                    "driver.evidence.status.unresolved",
                    QStringLiteral("未解析")));
        const QString driverStartStatusText = !evidence.queryAttempted
            ? pendingText
            : (!evidence.driverStartKnown
                ? driverText(
                    "driver.evidence.status.unknown",
                    QStringLiteral("未知"))
                : (evidence.driverStartMatchesBase
                    ? driverText(
                        "driver.evidence.status.match",
                        QStringLiteral("匹配"))
                    : driverText(
                        "driver.evidence.status.mismatch",
                        QStringLiteral("不匹配"))));

        QString majorFunctionStatusText = pendingText;
        if (evidence.queryAttempted)
        {
            const std::uint32_t communicationConflictCount =
                evidenceCommunicationMaskCount(
                    evidence.communicationConflictMask);
            if (evidence.communicationConflict)
            {
                majorFunctionStatusText = driverText(
                    "driver.evidence.status.communication_conflict",
                    QStringLiteral("主动致盲 %1/5 · 冲突 %2"))
                    .arg(evidence.majorFunctionIntentionalBlindCount)
                    .arg(communicationConflictCount);
            }
            else if (evidence.majorFunctionIntentionalBlindCount != 0U &&
                evidence.hasMajorFunctionExternalJump)
            {
                majorFunctionStatusText = driverText(
                    "driver.evidence.status.communication_and_external",
                    QStringLiteral("主动致盲 %1/5 · 未知外跳 %2"))
                    .arg(evidence.majorFunctionIntentionalBlindCount)
                    .arg(evidence.majorFunctionExternalCount);
            }
            else if (evidence.majorFunctionIntentionalBlindCount != 0U)
            {
                majorFunctionStatusText = driverText(
                    "driver.evidence.status.communication_active",
                    QStringLiteral("主动致盲 %1/5"))
                    .arg(evidence.majorFunctionIntentionalBlindCount);
            }
            else
            {
                majorFunctionStatusText =
                    evidence.hasMajorFunctionExternalJump
                    ? driverText(
                        "driver.evidence.status.external_count",
                        QStringLiteral("外跳 %1"))
                        .arg(evidence.majorFunctionExternalCount)
                    : driverText(
                        "driver.evidence.status.no_external",
                        QStringLiteral("未见外跳"));
            }
        }

        const QString iatEatStatusText =
            evidence.queryAttempted && evidence.hasIatEatSuspicious
            ? driverText(
                "driver.evidence.status.suspicious_count",
                QStringLiteral("可疑 %1"))
                .arg(evidence.iatEatSuspiciousCount)
            : localizedModuleEvidenceText(evidence.iatEatStatusText);
        const QString inlineHookStatusText =
            evidence.queryAttempted && evidence.hasInlineHookSuspicious
            ? driverText(
                "driver.evidence.status.suspicious_count",
                QStringLiteral("可疑 %1"))
                .arg(evidence.inlineHookSuspiciousCount)
            : localizedModuleEvidenceText(evidence.inlineHookStatusText);
        const QString callbackStatusText =
            evidence.queryAttempted && evidence.hasCallbackReference
            ? driverText(
                "driver.evidence.status.reference_count",
                QStringLiteral("引用 %1"))
                .arg(evidence.callbackReferenceCount)
            : localizedModuleEvidenceText(evidence.callbackStatusText);
        QStringList columnTexts = {
            driverObjectStatusText,
            driverStartStatusText,
            majorFunctionStatusText,
            iatEatStatusText,
            inlineHookStatusText,
            callbackStatusText
        };
        // baseUnknown：系统没有返回这个模块的加载地址，本轮没有查询它的内核证据。
        // 六个证据列统一写“未查询”，不显示按空证据推出的“未解析”“未见外跳”等结论。
        const bool baseUnknown = evidence.queryAttempted
            && sourceIndex < m_loadedModuleCache.size()
            && m_loadedModuleCache[sourceIndex].baseAddress == 0U;
        if (baseUnknown)
        {
            const QString notQueriedText = ks::i18n::sourceText(QStringLiteral("未查询"));
            for (QString& columnText : columnTexts)
            {
                columnText = notQueriedText;
            }
        }
        const QColor foregroundColor = moduleEvidenceStatusColor(evidence);
        for (int columnOffset = 0; columnOffset < columnTexts.size(); ++columnOffset)
        {
            const int columnIndex = ModuleEvidenceFirstColumn + columnOffset;
            QTableWidgetItem* cellItem = m_moduleTable->item(rowIndex, columnIndex);
            if (cellItem == nullptr)
            {
                cellItem = createReadOnlyItem(columnTexts[columnOffset]);
                m_moduleTable->setItem(rowIndex, columnIndex, cellItem);
            }
            else
            {
                cellItem->setText(columnTexts[columnOffset]);
            }
            cellItem->setForeground(QBrush(foregroundColor));
            // 完整证据已经显示在表格下方的详情区；证据列不再重复挂载
            // 最长 4000 字符的悬停文本，避免 tooltip 遮挡整个主窗口。
            cellItem->setToolTip(QString());
        }
        // 判定徽章：签名与证据合成一个结论，供判定列与筛选标签使用。
        applyModuleVerdictItem(rowIndex, evidence);
    }

    showSelectedModuleEvidenceDetail();
    // 证据刷新后同步判定计数、页底摘要与选中行说明条。
    refreshModuleVerdictSummary();
    refreshModuleActionFooter();
}

void DriverDock::showSelectedModuleEvidenceDetail()
{
    // 输入：当前模块表选择；处理：读取缓存并显示详情；返回：无。
    if (m_moduleEvidenceDetailEditor == nullptr)
    {
        return;
    }
    if (m_moduleTable == nullptr || m_moduleTable->selectionModel() == nullptr)
    {
        m_moduleEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(driverText("driver.evidence.detail.table_unavailable", QStringLiteral("模块表不可用。"))));
        return;
    }

    const QModelIndexList selectedRows = m_moduleTable->selectionModel()->selectedRows(0);
    if (selectedRows.isEmpty())
    {
        m_moduleEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(driverText(
            "driver.evidence.detail.select_module",
            QStringLiteral("请选择一条已加载模块查看聚合证据。"))));
        return;
    }

    const int rowIndex = selectedRows.front().row();
    QTableWidgetItem* moduleItem = m_moduleTable->item(rowIndex, 0);
    if (moduleItem == nullptr)
    {
        m_moduleEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(driverText("driver.evidence.detail.module_name_missing", QStringLiteral("当前行没有模块名。"))));
        return;
    }

    const std::size_t sourceIndex = static_cast<std::size_t>(
        moduleItem->data(ModuleRecordIndexRole).toULongLong());
    if (sourceIndex >= m_loadedModuleEvidenceCache.size())
    {
        m_moduleEvidenceDetailEditor->setDocument(ks::ui::FieldDocument{}.note(driverText("driver.evidence.detail.not_generated", QStringLiteral("模块 %1 尚未生成证据详情。"))
            .arg(moduleItem->text())));
        return;
    }

    const LoadedModuleEvidenceRecord& evidence =
        m_loadedModuleEvidenceCache[sourceIndex];
    const LoadedKernelModuleRecord* moduleRecord =
        sourceIndex < m_loadedModuleCache.size()
        ? &m_loadedModuleCache[sourceIndex]
        : nullptr;
    ks::ui::FieldDocument document;
    document.section(QStringLiteral("模块证据聚合"));
    document.field(QStringLiteral("模块"), evidence.moduleName);
    if (moduleRecord != nullptr) {
        document.field(QStringLiteral("基址"), formatCompactAddress(moduleRecord->baseAddress));
        document.field(QStringLiteral("映像路径"), moduleRecord->imagePath);
    }
    document.field(QStringLiteral("数字签名"), moduleSignatureStatusText(evidence));
    // 六个证据列默认隐藏：把该行各证据列的当前结论逐项列进“模块证据聚合”分区，
    // 文字与表格单元格完全相同（含“待扫描”“未查询”“可疑 N”等），不另算一遍。
    // 字段名直接取表头文字（表头已是当前语言），因此关闭字段名翻译，避免二次翻译。
    for (int evidenceColumn = ModuleEvidenceFirstColumn; evidenceColumn <= ModuleEvidenceLastColumn; ++evidenceColumn)
    {
        // headerItem：该证据列的表头单元格，提供字段名；evidenceItem：本行该列的单元格，提供结论文字。
        const QTableWidgetItem* headerItem = m_moduleTable->horizontalHeaderItem(evidenceColumn);
        const QTableWidgetItem* evidenceItem = m_moduleTable->item(rowIndex, evidenceColumn);
        if (headerItem == nullptr || evidenceItem == nullptr)
        {
            continue;
        }
        // evidenceNode：一条“列名: 结论”字段，挂到最近的分区（即上面的“模块证据聚合”）下，
        // 归属规则与 FieldDocument::field 相同：没有分区时留在文档根部。
        ks::ui::FieldNode evidenceNode;
        evidenceNode.kind = ks::ui::FieldNode::Kind::Field;
        evidenceNode.name = headerItem->text();
        evidenceNode.value = evidenceItem->text();
        evidenceNode.translateName = false;
        if (!document.nodes.isEmpty() && document.nodes.last().kind == ks::ui::FieldNode::Kind::Section)
        {
            document.nodes.last().children.append(evidenceNode);
        }
        else
        {
            document.nodes.append(evidenceNode);
        }
    }
    document.nodes += moduleSignatureDetailText(evidence).nodes;
    document.note(QStringLiteral("说明: 本结果仅聚合证据，不执行卸载、移除或修复。"));
    document.nodes += evidence.detailDocument.nodes;
    m_moduleEvidenceDetailEditor->setDocument(document);
}
