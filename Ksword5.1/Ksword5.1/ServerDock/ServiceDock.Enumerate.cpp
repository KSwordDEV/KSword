#include "ServiceDock.Internal.h"

#include <QDateTime>
#include <QHash>
#include <QMutex>
#include <QMutexLocker>

#include <string> // std::string：签名校验接口使用 UTF-8 路径。

using namespace service_dock_detail;

namespace
{
    // ServiceSignatureState：服务程序文件签名结论的简写（定义在 ServiceDock.h）。
    using ServiceSignatureState = ServiceDock::ServiceSignatureState;

    // kSignatureCacheEntryLimit 作用：
    // - 限制签名结果缓存条目上限；
    // - 触顶后整体清空，避免进程长时间运行后缓存无界增长。
    constexpr int kSignatureCacheEntryLimit = 4096;

    // signatureCacheMutex 作用：保护签名结果缓存。
    // 入参：无。
    // 返回：进程级唯一互斥量引用；全量枚举线程与单条刷新任务会并发访问缓存。
    QMutex& signatureCacheMutex()
    {
        static QMutex mutexInstance;
        return mutexInstance;
    }

    // signatureCacheMap 作用：缓存签名校验的三态结论（受信任 / 无签名 / 不可信）。
    // 入参：无。
    // 返回：以“小写路径|最后写入毫秒|文件字节数”为键的结果表引用；“未检查”不入缓存，下次刷新会重试。
    QHash<QString, ServiceSignatureState>& signatureCacheMap()
    {
        static QHash<QString, ServiceSignatureState> cacheInstance;
        return cacheInstance;
    }

    // querySignatureStateByWindows 作用：真正执行一次签名校验并转成服务页的签名结论。
    // - 复用进程列表、首页体检共用的 ks::process::QueryImageSignatureSummary：
    //   先查嵌入签名，没有嵌入签名时再查系统签名目录（catalog），只有目录签名的系统文件按受信任处理；
    // - 入参 filePathText：已去掉首尾空白、确认存在的文件路径；
    // - 返回：受信任、无签名（不在系统签名目录中）、有签名但校验失败，或校验没有结论时的“未检查”。
    // 调用方式：只在后台线程调用（对文件做哈希，单个文件几十到数百毫秒）。
    ServiceSignatureState querySignatureStateByWindows(const QString& filePathText)
    {
        // utf8PathText：签名接口要求 UTF-8 路径；统一成反斜杠分隔。
        const std::string utf8PathText = QDir::toNativeSeparators(filePathText).toStdString();
        const ks::process::ImageSignatureSummary summary = ks::process::QueryImageSignatureSummary(utf8PathText);
        if (!summary.evaluated)
        {
            return ServiceSignatureState::NotChecked;
        }
        if (summary.trusted)
        {
            return ServiceSignatureState::Trusted;
        }
        // 没有受信任：检测到签名说明签名损坏、证书不受信任或已吊销，否则就是没有签名。
        return summary.hasSignature ? ServiceSignatureState::Untrusted : ServiceSignatureState::Unsigned;
    }

    // queryServiceImageSignature 作用：带缓存的签名校验入口。
    // 入参：filePathText 为服务程序路径文本。
    // 返回：签名结论；路径为空、文件不存在或不是普通文件时返回“未检查”。
    // 说明：目录签名（catalog）要搜 CatRoot 数据库并对文件做哈希，
    //       单个文件典型几十到数百毫秒；这里按“路径 + 最后写入时间 + 大小”
    //       缓存结论，避免同一个 exe 在列表刷新与单条刷新之间被反复验签。
    ServiceSignatureState queryServiceImageSignature(const QString& filePathText)
    {
        const QString normalizedPathText = filePathText.trimmed();
        if (normalizedPathText.isEmpty())
        {
            return ServiceSignatureState::NotChecked;
        }

        const QFileInfo targetFileInfo(normalizedPathText);
        if (!targetFileInfo.exists() || !targetFileInfo.isFile())
        {
            return ServiceSignatureState::NotChecked;
        }

        const QString cacheKeyText = QStringLiteral("%1|%2|%3")
            .arg(QDir::toNativeSeparators(normalizedPathText).toLower())
            .arg(targetFileInfo.lastModified().toMSecsSinceEpoch())
            .arg(targetFileInfo.size());

        {
            QMutexLocker cacheLocker(&signatureCacheMutex());
            const QHash<QString, ServiceSignatureState>::const_iterator cachedIterator =
                signatureCacheMap().constFind(cacheKeyText);
            if (cachedIterator != signatureCacheMap().constEnd())
            {
                return cachedIterator.value();
            }
        }

        const ServiceSignatureState signatureState = querySignatureStateByWindows(normalizedPathText);

        // 校验没有结论时不缓存：下一次刷新重新校验，避免一次偶发失败一直显示“无法检查”。
        if (signatureState != ServiceSignatureState::NotChecked)
        {
            QMutexLocker cacheLocker(&signatureCacheMutex());
            if (signatureCacheMap().size() >= kSignatureCacheEntryLimit)
            {
                signatureCacheMap().clear();
            }
            signatureCacheMap().insert(cacheKeyText, signatureState);
        }
        return signatureState;
    }

    // queryFailureCommandTextByServiceName reads failure-action command via ks::service.
    // Input: serviceNameText is the SCM short name from the UI cache.
    // Processing: the reusable layer owns QueryServiceConfig2W and string ownership.
    // Return: command text, or empty when missing/unreadable.
    QString queryFailureCommandTextByServiceName(const QString& serviceNameText)
    {
        ks::service::FailureSettings settings;
        if (!ks::service::QueryServiceFailureSettings(serviceNameText.toStdWString(), &settings))
        {
            return QString();
        }
        return QString::fromStdWString(settings.command).trimmed();
    }

    // queryServiceDllPathFromRegistry reads Parameters\ServiceDll.
    // Input: serviceNameText is the SCM short name.
    // Processing: this remains registry access, not SCM access, so it stays in UI helper scope.
    // Return: expanded native path or an empty string when absent.
    QString queryServiceDllPathFromRegistry(const QString& serviceNameText)
    {
        const QString registryPathText = QStringLiteral(
            "SYSTEM\\CurrentControlSet\\Services\\%1\\Parameters").arg(serviceNameText.trimmed());
        HKEY openedKey = nullptr;
        const LONG openResult = ::RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            reinterpret_cast<LPCWSTR>(registryPathText.utf16()),
            0,
            KEY_READ,
            &openedKey);
        if (openResult != ERROR_SUCCESS || openedKey == nullptr)
        {
            return QString();
        }

        DWORD valueType = 0;
        DWORD requiredBytes = 0;
        LONG queryResult = ::RegQueryValueExW(openedKey, L"ServiceDll", nullptr, &valueType, nullptr, &requiredBytes);
        if (queryResult != ERROR_SUCCESS || requiredBytes == 0 || (valueType != REG_EXPAND_SZ && valueType != REG_SZ))
        {
            ::RegCloseKey(openedKey);
            return QString();
        }

        std::vector<wchar_t> valueBuffer((requiredBytes / sizeof(wchar_t)) + 2, L'\0');
        queryResult = ::RegQueryValueExW(
            openedKey,
            L"ServiceDll",
            nullptr,
            &valueType,
            reinterpret_cast<LPBYTE>(valueBuffer.data()),
            &requiredBytes);
        ::RegCloseKey(openedKey);
        if (queryResult != ERROR_SUCCESS)
        {
            return QString();
        }

        QString rawPathText = QString::fromWCharArray(valueBuffer.data()).trimmed();
        if (rawPathText.isEmpty())
        {
            return QString();
        }

        wchar_t expandedPathBuffer[MAX_PATH * 4] = {};
        const DWORD expandedPathBufferCount =
            static_cast<DWORD>(sizeof(expandedPathBuffer) / sizeof(expandedPathBuffer[0]));
        const DWORD expandedLength = ::ExpandEnvironmentStringsW(
            reinterpret_cast<LPCWSTR>(rawPathText.utf16()),
            expandedPathBuffer,
            expandedPathBufferCount);
        if (expandedLength > 0 && expandedLength < expandedPathBufferCount)
        {
            rawPathText = QString::fromWCharArray(expandedPathBuffer).trimmed();
        }

        return QDir::toNativeSeparators(rawPathText);
    }

    // collectServiceEvidence 作用：在后台线程采集判定用的证据，写回服务记录。
    // - 程序文件：读取配置成功且路径非空时检查文件是否存在，存在则做签名校验（嵌入签名 + 系统签名目录）；
    // - ServiceDll：共享进程服务配置了 ServiceDll 却找不到文件时记下；
    // - 失败命令：只对 SCM 可见项查询（注册表独有项可能完全无法 OpenService），保存原文并判断是否可疑；
    // - 入参 entryOut：已填好来源标志、路径与配置字段的服务记录；先清空旧证据再采集，
    //   单条刷新与配置写入后的重新读取会对同一记录再次调用；
    // - 无返回值；调用方式：只在后台线程调用（签名校验与失败命令查询都有 I/O）。
    void collectServiceEvidence(ServiceDock::ServiceEntry* entryOut)
    {
        if (entryOut == nullptr)
        {
            return;
        }

        // 清空上一次的证据，避免沿用旧结论。
        entryOut->signatureState = ServiceSignatureState::NotChecked;
        entryOut->imageFileMissing = false;
        entryOut->serviceDllFileMissing = false;
        entryOut->failureCommandText.clear();
        entryOut->suspiciousFailureCommand = false;

        // 程序文件：读不到配置时路径为空，签名保持“未检查”，判定为无法检查。
        const QString imagePathText = entryOut->imagePathText.trimmed();
        if (entryOut->configReadOk && !imagePathText.isEmpty())
        {
            if (!QFileInfo::exists(imagePathText))
            {
                entryOut->imageFileMissing = true;
            }
            else
            {
                entryOut->signatureState = queryServiceImageSignature(imagePathText);
            }
        }

        // ServiceDll：只检查共享进程服务；没有配置 ServiceDll 的情况由风险标签“ServiceDll缺失”说明。
        const QString serviceDllPathText = entryOut->serviceDllPathText.trimmed();
        if ((entryOut->serviceTypeValue & SERVICE_WIN32_SHARE_PROCESS) != 0
            && !serviceDllPathText.isEmpty()
            && !QFileInfo::exists(serviceDllPathText))
        {
            entryOut->serviceDllFileMissing = true;
        }

        // 失败命令：保存原文供页内说明引用，按关键字判断是否运行脚本或命令行。
        if (entryOut->scmRecordPresent)
        {
            entryOut->failureCommandText = queryFailureCommandTextByServiceName(entryOut->serviceNameText);
            const QString failureCommandLowerText = entryOut->failureCommandText.toLower();
            entryOut->suspiciousFailureCommand =
                failureCommandLowerText.contains(QStringLiteral("powershell"))
                || failureCommandLowerText.contains(QStringLiteral("cmd.exe"))
                || failureCommandLowerText.contains(QStringLiteral("wscript"))
                || failureCommandLowerText.contains(QStringLiteral("cscript"))
                || failureCommandLowerText.contains(QStringLiteral("rundll32"));
        }
    }

    // evaluateRiskTagList 作用：按已采集的证据生成“风险”列标签，不做任何查询。
    // 入参：entry 已经过 collectServiceEvidence 采集证据，并包含路径、账户与配置字段。
    // 处理：来源差异、读取配置失败 / 文件不存在 / 签名结论、ServiceDll、账户、自动启动、描述与失败命令。
    // 返回：去重后的风险标签，供主列表“风险”列与详情页使用。
    QStringList evaluateRiskTagList(const ServiceDock::ServiceEntry& entry)
    {
        QStringList riskTagList;

        // 来源异常优先进入风险链路，确保主列表与审计页都能直接呈现交叉比对结论。
        if (entry.registryScanCompleted
            && !entry.scmRecordPresent
            && entry.registryKeyPresent)
        {
            riskTagList.push_back(QStringLiteral("被 SCM 隐藏的幽灵服务"));
        }
        else if (entry.registryScanCompleted
            && entry.scmRecordPresent
            && !entry.registryKeyPresent)
        {
            riskTagList.push_back(QStringLiteral("仅 SCM 存在的异常服务"));
        }

        // 程序文件：读不到配置时只写“读取服务配置失败”，不把空路径说成文件不存在或无签名。
        if (!entry.configReadOk)
        {
            riskTagList.push_back(QStringLiteral("读取服务配置失败"));
        }
        else if (entry.imagePathText.trimmed().isEmpty() || entry.imageFileMissing)
        {
            riskTagList.push_back(QStringLiteral("文件不存在"));
        }
        else if (entry.signatureState == ServiceSignatureState::Unsigned)
        {
            riskTagList.push_back(QStringLiteral("无签名"));
        }
        else if (entry.signatureState == ServiceSignatureState::Untrusted)
        {
            riskTagList.push_back(QStringLiteral("签名不可信"));
        }

        if ((entry.serviceTypeValue & SERVICE_WIN32_SHARE_PROCESS) != 0)
        {
            if (entry.serviceDllPathText.trimmed().isEmpty())
            {
                riskTagList.push_back(QStringLiteral("ServiceDll缺失"));
            }
            else if (entry.serviceDllFileMissing)
            {
                riskTagList.push_back(QStringLiteral("ServiceDll不存在"));
            }
        }

        const QString accountLowerText = entry.accountText.trimmed().toLower();
        if (!accountLowerText.isEmpty()
            && accountLowerText != QStringLiteral("localsystem")
            && accountLowerText != QStringLiteral("nt authority\\localsystem")
            && accountLowerText != QStringLiteral("nt authority\\localservice")
            && accountLowerText != QStringLiteral("localservice")
            && accountLowerText != QStringLiteral("nt authority\\networkservice")
            && accountLowerText != QStringLiteral("networkservice")
            && accountLowerText != QStringLiteral("n/a"))
        {
            riskTagList.push_back(QStringLiteral("异常账户"));
        }

        if (entry.startTypeValue == SERVICE_AUTO_START)
        {
            const QString imagePathLowerText = QDir::toNativeSeparators(entry.imagePathText).toLower();
            const bool underWindowsDirectory =
                imagePathLowerText.startsWith(QStringLiteral("c:\\windows\\"))
                || imagePathLowerText.startsWith(QStringLiteral("\\windows\\"));
            if (!underWindowsDirectory)
            {
                riskTagList.push_back(QStringLiteral("非微软自动启动"));
            }
        }

        if (entry.descriptionText.trimmed().isEmpty())
        {
            riskTagList.push_back(QStringLiteral("配置缺失"));
        }

        // 失败命令已在 collectServiceEvidence 中查询（只查 SCM 可见项）。
        if (entry.suspiciousFailureCommand)
        {
            riskTagList.push_back(QStringLiteral("可疑失败命令"));
        }

        riskTagList.removeDuplicates();
        return riskTagList;
    }

    // finalizeServiceSourceAndRisk 作用：统一生成来源文本、风险标签和列表摘要。
    // 入参：entryOut 已包含 SCM/注册表存在标志及基础配置。
    // 返回：无；函数原位更新用于 UI 的派生字段。
    void finalizeServiceSourceAndRisk(ServiceDock::ServiceEntry* entryOut)
    {
        if (entryOut == nullptr)
        {
            return;
        }

        if (!entryOut->registryScanCompleted)
        {
            entryOut->sourceStatusText = QStringLiteral("注册表扫描失败（未交叉验证）");
        }
        else if (entryOut->scmRecordPresent && entryOut->registryKeyPresent)
        {
            entryOut->sourceStatusText = QStringLiteral("SCM + 注册表");
        }
        else if (!entryOut->scmRecordPresent && entryOut->registryKeyPresent)
        {
            entryOut->sourceStatusText = QStringLiteral("仅注册表（被 SCM 隐藏的幽灵服务）");
        }
        else if (entryOut->scmRecordPresent && !entryOut->registryKeyPresent)
        {
            entryOut->sourceStatusText = QStringLiteral("仅 SCM（异常服务）");
        }
        else
        {
            entryOut->sourceStatusText = QStringLiteral("来源不可用");
        }

        // 先采集判定证据（签名、文件、失败命令），风险标签只按证据生成。
        collectServiceEvidence(entryOut);
        entryOut->riskTagList = evaluateRiskTagList(*entryOut);
        entryOut->riskSummaryText = entryOut->riskTagList.isEmpty()
            ? QStringLiteral("低")
            : entryOut->riskTagList.join(QStringLiteral(" | "));
        entryOut->hasRisk = !entryOut->riskTagList.isEmpty();
    }

    // buildServiceEntryFromRecord converts a Qt-free ks::service record into the UI cache row.
    // Input: serviceRecord is produced by ks::service enumeration/query.
    // Processing: this function only formats text and derives UI-only risk fields.
    // Return: true when a usable row is produced; strict mode fails if config is missing.
    bool buildServiceEntryFromRecord(
        const ks::service::ServiceRecord& serviceRecord,
        ServiceDock::ServiceEntry* entryOut,
        QString* errorTextOut,
        const bool strictConfig)
    {
        if (entryOut == nullptr || serviceRecord.serviceName.empty())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("服务记录参数无效");
            }
            return false;
        }

        ServiceDock::ServiceEntry entry;
        entry.serviceNameText = QString::fromStdWString(serviceRecord.serviceName).trimmed();
        entry.scmRecordPresent = true;
        entry.displayNameText = QString::fromStdWString(serviceRecord.displayName).trimmed();
        if (entry.displayNameText.isEmpty())
        {
            entry.displayNameText = entry.serviceNameText;
        }

        entry.currentState = serviceRecord.status.currentState;
        entry.stateText = serviceStateToText(entry.currentState);
        entry.controlsAccepted = serviceRecord.status.controlsAccepted;
        entry.processId = serviceRecord.status.processId;
        entry.serviceTypeValue = serviceRecord.status.serviceType;
        entry.serviceTypeText = serviceTypeToText(entry.serviceTypeValue);
        entry.accountText = QStringLiteral("N/A");
        entry.errorControlText = QStringLiteral("未知");
        entry.startTypeText = QStringLiteral("未知");

        if (!serviceRecord.hasConfig)
        {
            const QString errorText = QString::fromUtf8(serviceRecord.configErrorText.c_str());
            if (strictConfig)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = errorText.isEmpty() ? QStringLiteral("读取服务配置失败") : errorText;
                }
                return false;
            }

            entry.descriptionText = QStringLiteral("读取服务配置失败：%1")
                .arg(errorText.isEmpty() ? QStringLiteral("未知错误") : errorText);
            // 读不到配置：路径为空，签名不检查，判定为“无法检查”而不是“文件不存在”。
            entry.configReadOk = false;
            entry.serviceDllPathText = queryServiceDllPathFromRegistry(entry.serviceNameText);
            *entryOut = std::move(entry);
            return true;
        }

        entry.descriptionText = QString::fromStdWString(serviceRecord.description).trimmed();
        entry.commandLineText = QString::fromStdWString(serviceRecord.config.binaryPath).trimmed();
        entry.imagePathText = normalizeServiceImagePath(entry.commandLineText);
        entry.accountText = serviceRecord.config.accountName.empty()
            ? QStringLiteral("N/A")
            : QString::fromStdWString(serviceRecord.config.accountName).trimmed();
        entry.startTypeValue = serviceRecord.config.startType;
        entry.serviceTypeValue = serviceRecord.config.serviceType;
        entry.errorControlValue = serviceRecord.config.errorControl;
        entry.serviceTypeText = serviceTypeToText(entry.serviceTypeValue);
        entry.errorControlText = errorControlToText(entry.errorControlValue);
        entry.serviceDllPathText = queryServiceDllPathFromRegistry(entry.serviceNameText);
        entry.delayedAutoStart = (entry.startTypeValue == SERVICE_AUTO_START) && serviceRecord.config.delayedAutoStart;
        entry.startTypeText = startTypeToText(entry.startTypeValue, entry.delayedAutoStart);

        *entryOut = std::move(entry);
        return true;
    }

    // isRegistryOnlyServiceCandidate 作用：过滤性能提供程序键和未实例化的用户服务模板。
    // 入参：snapshot 为注册表独立扫描结果。
    // 返回：具有有效 Type，且应当出现在 SCM 全量枚举中的配置才返回 true。
    bool isRegistryOnlyServiceCandidate(
        const service_dock_detail::RegistryServiceSnapshot& snapshot)
    {
        if (!snapshot.keyReadable
            || !snapshot.hasServiceType
            || (snapshot.serviceTypeValue & SERVICE_TYPE_ALL) == 0)
        {
            return false;
        }

        const bool userServiceTemplate =
            (snapshot.serviceTypeValue & SERVICE_USER_SERVICE) != 0
            && (snapshot.serviceTypeValue & SERVICE_USERSERVICE_INSTANCE) == 0;
        return !userServiceTemplate;
    }

    // buildServiceEntryFromRegistrySnapshot 作用：构造 SCM 枚举中缺失的幽灵服务行。
    // 入参：snapshot 来自独立注册表扫描；entryOut 接收可直接渲染的数据。
    // 返回：配置满足服务候选规则并成功构造时返回 true。
    bool buildServiceEntryFromRegistrySnapshot(
        const service_dock_detail::RegistryServiceSnapshot& snapshot,
        ServiceDock::ServiceEntry* entryOut)
    {
        if (entryOut == nullptr || !isRegistryOnlyServiceCandidate(snapshot))
        {
            return false;
        }

        ServiceDock::ServiceEntry entry;
        entry.serviceNameText = snapshot.serviceNameText.trimmed();
        entry.displayNameText = snapshot.displayNameText.trimmed().isEmpty()
            ? entry.serviceNameText
            : snapshot.displayNameText.trimmed();
        entry.descriptionText = snapshot.descriptionText.trimmed();
        entry.commandLineText = snapshot.binaryPathText.trimmed();
        entry.imagePathText = normalizeServiceImagePath(entry.commandLineText);
        entry.accountText = snapshot.accountText.trimmed().isEmpty()
            ? QStringLiteral("N/A")
            : snapshot.accountText.trimmed();
        entry.currentState = 0;
        entry.stateText = QStringLiteral("SCM 不可见");
        entry.controlsAccepted = 0;
        entry.processId = 0;
        entry.startTypeValue = snapshot.hasStartType ? snapshot.startTypeValue : 0;
        entry.serviceTypeValue = snapshot.serviceTypeValue;
        entry.errorControlValue = snapshot.hasErrorControl ? snapshot.errorControlValue : 0;
        entry.delayedAutoStart = snapshot.delayedAutoStart
            && entry.startTypeValue == SERVICE_AUTO_START;
        entry.startTypeText = snapshot.hasStartType
            ? startTypeToText(entry.startTypeValue, entry.delayedAutoStart)
            : QStringLiteral("未知");
        entry.serviceTypeText = serviceTypeToText(entry.serviceTypeValue);
        entry.errorControlText = snapshot.hasErrorControl
            ? errorControlToText(entry.errorControlValue)
            : QStringLiteral("未知");
        entry.serviceDllPathText = normalizeServiceImagePath(snapshot.serviceDllPathText);
        entry.scmRecordPresent = false;
        entry.registryKeyPresent = true;
        entry.registryScanCompleted = true;
        finalizeServiceSourceAndRisk(&entry);

        *entryOut = std::move(entry);
        return true;
    }
}

void ServiceDock::enumerateServiceList(
    std::vector<ServiceEntry>* serviceListOut,
    QString* errorTextOut,
    const std::function<bool()>& shouldStop)
{
    if (serviceListOut == nullptr)
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("输出容器为空");
        }
        return;
    }

    serviceListOut->clear();
    if (errorTextOut != nullptr)
    {
        errorTextOut->clear();
    }

    if (shouldStop()) return;
    std::vector<ks::service::ServiceRecord> serviceRecordList;
    std::string errorText;
    if (!ks::service::EnumerateServiceRecords(
        SERVICE_TYPE_ALL,
        SERVICE_STATE_ALL,
        &serviceRecordList,
        &errorText))
    {
        if (errorTextOut != nullptr)
        {
            *errorTextOut = QStringLiteral("枚举服务失败：%1").arg(QString::fromUtf8(errorText.c_str()));
        }
        return;
    }

    if (shouldStop()) return;

    // 注册表作为独立来源一次性扫描；扫描失败时保留 SCM 列表，但不产生伪造的来源差异。
    std::vector<service_dock_detail::RegistryServiceSnapshot> registrySnapshotList;
    QString registryErrorText;
    const bool registryScanCompleted =
        service_dock_detail::enumerateRegistryServiceSnapshots(
            &registrySnapshotList,
            &registryErrorText, nullptr, shouldStop);

    if (shouldStop()) return;
    QHash<QString, int> registryIndexByLowerName;
    if (registryScanCompleted)
    {
        registryIndexByLowerName.reserve(static_cast<qsizetype>(registrySnapshotList.size()));
        for (int registryIndex = 0;
            registryIndex < static_cast<int>(registrySnapshotList.size());
            ++registryIndex)
        {
            if (shouldStop()) return;
            const QString lowerNameText = registrySnapshotList[
                static_cast<std::size_t>(registryIndex)].serviceNameText.toLower();
            if (!lowerNameText.isEmpty())
            {
                registryIndexByLowerName.insert(lowerNameText, registryIndex);
            }
        }
    }

    QHash<QString, bool> scmNameSet;
    scmNameSet.reserve(static_cast<qsizetype>(serviceRecordList.size()));
    serviceListOut->reserve(serviceRecordList.size() + registrySnapshotList.size());
    for (const ks::service::ServiceRecord& serviceRecord : serviceRecordList)
    {
        if (shouldStop()) return;
        ServiceEntry serviceEntry;
        QString buildErrorText;
        if (buildServiceEntryFromRecord(serviceRecord, &serviceEntry, &buildErrorText, false))
        {
            const QString lowerNameText = serviceEntry.serviceNameText.toLower();
            serviceEntry.registryScanCompleted = registryScanCompleted;
            serviceEntry.registryKeyPresent = registryScanCompleted
                && registryIndexByLowerName.contains(lowerNameText);
            finalizeServiceSourceAndRisk(&serviceEntry);
            scmNameSet.insert(lowerNameText, true);
            serviceListOut->push_back(std::move(serviceEntry));
        }
    }

    if (registryScanCompleted)
    {
        // 只把“有有效 Type 且不属于用户服务模板”的注册表独有项加入列表，
        // 避免把 .NET 性能提供程序键和 per-user 服务模板误报为 rootkit。
        for (const service_dock_detail::RegistryServiceSnapshot& registrySnapshot : registrySnapshotList)
        {
            if (shouldStop()) return;
            const QString lowerNameText = registrySnapshot.serviceNameText.toLower();
            if (lowerNameText.isEmpty() || scmNameSet.contains(lowerNameText))
            {
                continue;
            }

            ServiceEntry registryOnlyEntry;
            if (buildServiceEntryFromRegistrySnapshot(registrySnapshot, &registryOnlyEntry))
            {
                serviceListOut->push_back(std::move(registryOnlyEntry));
            }
        }
    }
    else if (errorTextOut != nullptr)
    {
        *errorTextOut = QStringLiteral("SCM 枚举成功，但注册表独立扫描失败：%1")
            .arg(registryErrorText);
    }
}

namespace service_dock_detail
{
    bool querySingleServiceSnapshot(
        const QString& serviceNameText,
        const bool sourceScmRecordPresent,
        const bool sourceRegistryScanCompleted,
        ServiceDock::ServiceEntry* entryOut,
        QString* errorTextOut,
        ks::service::ServiceRecord* scmRecordOut)
    {
        if (entryOut == nullptr || serviceNameText.trimmed().isEmpty())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("querySingleServiceByName 参数无效");
            }
            return false;
        }

        RegistryServiceSnapshot registrySnapshot;
        QString registryErrorText;
        DWORD registryErrorCode = ERROR_SUCCESS;
        const bool registryQuerySucceeded = queryRegistryServiceSnapshot(
            serviceNameText,
            &registrySnapshot,
            &registryErrorText,
            &registryErrorCode);

        ks::service::ServiceRecord serviceRecord;
        std::string scmErrorText;
        const bool scmQuerySucceeded = ks::service::QueryServiceRecord(
            serviceNameText.trimmed().toStdWString(),
            &serviceRecord,
            &scmErrorText);

        ServiceDock::ServiceEntry updatedEntry;
        if (scmQuerySucceeded)
        {
            if (!buildServiceEntryFromRecord(
                serviceRecord,
                &updatedEntry,
                errorTextOut,
                true))
            {
                return false;
            }
        }
        else if (!sourceScmRecordPresent
            && registryQuerySucceeded
            && buildServiceEntryFromRegistrySnapshot(registrySnapshot, &updatedEntry))
        {
            // SCM 枚举原本就不可见时允许继续使用注册表独立快照。
        }
        else
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = QStringLiteral("查询服务失败：%1")
                    .arg(QString::fromUtf8(scmErrorText.c_str()));
            }
            return false;
        }

        // 单条刷新保留全量 EnumServicesStatusEx 的来源结论；直接 OpenService 成功
        // 只能用于丰富配置，不能抹掉“枚举中不可见”这一检测证据。
        updatedEntry.scmRecordPresent = sourceScmRecordPresent;
        const bool registryAbsenceConfirmed =
            registryErrorCode == ERROR_FILE_NOT_FOUND
            || registryErrorCode == ERROR_PATH_NOT_FOUND;
        updatedEntry.registryScanCompleted = sourceRegistryScanCompleted
            && (registryQuerySucceeded || registryAbsenceConfirmed);
        updatedEntry.registryKeyPresent = registryQuerySucceeded;
        finalizeServiceSourceAndRisk(&updatedEntry);

        if (scmRecordOut) *scmRecordOut = scmQuerySucceeded ? std::move(serviceRecord) : ks::service::ServiceRecord{};
        *entryOut = std::move(updatedEntry);
        return true;
    }
}

bool ServiceDock::querySingleServiceByName(
    const QString& serviceNameText,
    ServiceEntry* entryOut,
    QString* errorTextOut) const
{
    bool sourceScmRecordPresent = true;
    bool sourceRegistryScanCompleted = true;
    const int existingIndex = findServiceIndexByName(serviceNameText);
    if (existingIndex >= 0 && existingIndex < static_cast<int>(m_serviceList.size()))
    {
        const ServiceEntry& existingEntry = m_serviceList[static_cast<std::size_t>(existingIndex)];
        sourceScmRecordPresent = existingEntry.scmRecordPresent;
        sourceRegistryScanCompleted = existingEntry.registryScanCompleted;
    }

    return service_dock_detail::querySingleServiceSnapshot(
        serviceNameText,
        sourceScmRecordPresent,
        sourceRegistryScanCompleted,
        entryOut,
        errorTextOut);
}
