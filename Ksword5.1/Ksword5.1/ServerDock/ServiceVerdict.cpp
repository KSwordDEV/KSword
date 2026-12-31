#include "ServiceVerdict.h"

// ============================================================
// ServiceVerdict.cpp
// 作用：服务判定的纯计算与说明文字。
// - 分类函数只读 ServiceEntry 上后台已采集的证据，不做 I/O，可以在界面线程直接调用；
// - 文字函数（判定名、悬停提示、页内说明）按当前语言生成，只能在界面线程调用；
// - 说明里提到的处置入口只写服务页右键菜单与右侧页签里真实存在的项，并用界面原文加引号：
//   “刷新当前服务”“删除服务”“转到进程详细信息”“打开服务注册表位置”
//   “在文件页定位 BinaryPath”“上传到沙箱”，以及右侧“恢复”页。
// ============================================================

#include "../Internationalization/LanguageManager.h"

#include <QStringList>

namespace ks::service_ui
{
    namespace
    {
        // registryLocationText 作用：返回服务在注册表中的位置文字。
        // 入参 entry：服务记录（取服务短名）；返回：HKLM\SYSTEM\CurrentControlSet\Services\<服务名>。
        QString registryLocationText(const ServiceDock::ServiceEntry& entry)
        {
            return QStringLiteral("HKLM\\SYSTEM\\CurrentControlSet\\Services\\%1").arg(entry.serviceNameText);
        }

        // hiddenEvidenceText 作用：生成“两种来源只有一方能看到”的证据说明（当前语言）。
        // - 仅注册表：说明 + 注册表位置 + 注册表里登记的 BinaryPath（有时才写）；
        // - 仅 SCM：一句说明；
        // - 入参 entry：服务记录；返回：不属于隐藏时返回空串。
        QString hiddenEvidenceText(const ServiceDock::ServiceEntry& entry)
        {
            if (ServiceIsRegistryOnly(entry))
            {
                // evidenceText：逐行拼接的证据；位置与 BinaryPath 都取自后台注册表快照。
                QString evidenceText = ks::i18n::sourceText(
                    QStringLiteral("注册表有这项服务定义，服务管理器的枚举里没有它"));
                evidenceText += QStringLiteral("\n")
                    + ks::i18n::sourceText(QStringLiteral("位置：%1")).arg(registryLocationText(entry));

                // commandLineText：注册表 ImagePath 原文；为空时不写这一行。
                const QString commandLineText = entry.commandLineText.trimmed();
                if (!commandLineText.isEmpty())
                {
                    evidenceText += QStringLiteral("\n")
                        + ks::i18n::sourceText(QStringLiteral("BinaryPath：%1")).arg(commandLineText);
                }
                return evidenceText;
            }
            if (ServiceIsScmOnly(entry))
            {
                return ks::i18n::sourceText(
                    QStringLiteral("服务管理器列出了它，注册表 Services 键下没有同名项"));
            }
            return QString();
        }

        // failureCommandEvidenceText 作用：生成失败命令证据（当前语言）。
        // 入参 entry：服务记录（取后台保存的失败命令原文）；返回：一行说明。
        QString failureCommandEvidenceText(const ServiceDock::ServiceEntry& entry)
        {
            return ks::i18n::sourceText(QStringLiteral("服务失败后会运行：%1"))
                .arg(entry.failureCommandText.trimmed());
        }

        // untrustedEvidenceText 作用：生成签名不可信证据（当前语言），文字与启动项页同一词条。
        // 入参 entry：服务记录（取程序路径）；返回：一行说明。
        QString untrustedEvidenceText(const ServiceDock::ServiceEntry& entry)
        {
            return ks::i18n::sourceText(QStringLiteral("文件有签名，但签名损坏、证书不受信任或已吊销：%1"))
                .arg(entry.imagePathText.trimmed());
        }

        // unverifiableEvidenceText 作用：说明为什么无法检查（当前语言）。
        // - 读取配置失败：引用后台写进描述的失败原因（“读取服务配置失败：…”）；
        // - 没有程序路径：签名没有检查；
        // - 其余（签名校验没有得到结论）：写出程序路径；
        // - 入参 entry：服务记录；返回：一行说明。
        QString unverifiableEvidenceText(const ServiceDock::ServiceEntry& entry)
        {
            if (!entry.configReadOk)
            {
                // descriptionText：读取配置失败时后台把失败原因写在描述里，按当前语言显示。
                const QString descriptionText = entry.descriptionText.trimmed();
                return descriptionText.isEmpty()
                    ? ks::i18n::sourceText(QStringLiteral("读取服务配置失败"))
                    : ks::i18n::displayText(descriptionText);
            }
            // imagePathText：程序路径；为空时签名根本没有检查。
            const QString imagePathText = entry.imagePathText.trimmed();
            if (imagePathText.isEmpty())
            {
                return ks::i18n::sourceText(QStringLiteral("没有程序路径，签名没有检查"));
            }
            return ks::i18n::sourceText(QStringLiteral("无法校验这个文件的签名：%1")).arg(imagePathText);
        }

        // missingFileEvidenceText 作用：列出找不到的程序文件与 ServiceDll（当前语言），每项一行。
        // 入参 entry：服务记录；返回：两项都不缺时返回空串。
        QString missingFileEvidenceText(const ServiceDock::ServiceEntry& entry)
        {
            // evidenceLines：缺失文件逐行说明，顺序为程序文件、ServiceDll。
            QStringList evidenceLines;
            if (entry.imageFileMissing)
            {
                evidenceLines << ks::i18n::sourceText(QStringLiteral("找不到程序文件：%1"))
                    .arg(entry.imagePathText.trimmed());
            }
            if (entry.serviceDllFileMissing)
            {
                evidenceLines << ks::i18n::sourceText(QStringLiteral("找不到 ServiceDll：%1"))
                    .arg(entry.serviceDllPathText.trimmed());
            }
            return evidenceLines.join(QStringLiteral("\n"));
        }

        // suspiciousAdvice 作用：可疑级类别的处置建议（当前语言），按最严重的类别给出。
        // 入参 kind：判定类别；返回：建议文字，非可疑级类别返回空串。
        QString suspiciousAdvice(const ServiceVerdictKind kind)
        {
            switch (kind)
            {
            case ServiceVerdictKind::HiddenRegistryOnly:
                return ks::i18n::sourceText(QStringLiteral(
                    "可能是卸载残留，也可能是有意躲开服务管理器的加载项。右键“打开服务注册表位置”核对；删除驱动类服务的键可能导致无法开机。"));
            case ServiceVerdictKind::HiddenScmOnly:
                return ks::i18n::sourceText(QStringLiteral(
                    "扫描期间刚被删除也会出现这种情况。右键“刷新当前服务”复核；仍不一致时用“打开服务注册表位置”查看。"));
            case ServiceVerdictKind::SuspiciousFailureCommand:
                return ks::i18n::sourceText(QStringLiteral(
                    "正常服务很少在失败时运行脚本或命令行。到右侧“恢复”页核对这条命令；不认识时可以在那里改掉。"));
            case ServiceVerdictKind::SignatureUntrusted:
                return ks::i18n::sourceText(QStringLiteral(
                    "核对文件来源和发布者；不认识时右键“VirusTotal”查询哈希，或“在文件页定位 BinaryPath”查看。"));
            default:
                return QString();
            }
        }
    }

    bool ServiceIsRegistryOnly(const ServiceDock::ServiceEntry& entry)
    {
        // 注册表扫描没有完整结束时不做来源比对，避免把扫描失败说成隐藏。
        return entry.registryScanCompleted
            && !entry.scmRecordPresent
            && entry.registryKeyPresent;
    }

    bool ServiceIsScmOnly(const ServiceDock::ServiceEntry& entry)
    {
        // 与“仅注册表”对称：只有完整扫描后才比较两种来源。
        return entry.registryScanCompleted
            && entry.scmRecordPresent
            && !entry.registryKeyPresent;
    }

    bool ServiceIsHidden(const ServiceDock::ServiceEntry& entry)
    {
        return ServiceIsRegistryOnly(entry) || ServiceIsScmOnly(entry);
    }

    bool ServiceHasUntrustedSignature(const ServiceDock::ServiceEntry& entry)
    {
        // 读取配置失败或文件不存在时签名没有检查，签名结论保持“未检查”；这里再判断一次，防止旧数据误入。
        return entry.configReadOk
            && !entry.imageFileMissing
            && entry.signatureState == ServiceDock::ServiceSignatureState::Untrusted;
    }

    bool ServiceIsUnsigned(const ServiceDock::ServiceEntry& entry)
    {
        // 规则同上：只有完成签名校验、确认没有签名的程序文件才计入“无签名”。
        return entry.configReadOk
            && !entry.imageFileMissing
            && entry.signatureState == ServiceDock::ServiceSignatureState::Unsigned;
    }

    bool ServiceHasMissingFile(const ServiceDock::ServiceEntry& entry)
    {
        return entry.imageFileMissing || entry.serviceDllFileMissing;
    }

    ServiceVerdictKind ClassifyServiceVerdict(const ServiceDock::ServiceEntry& entry)
    {
        // 1~2：两种来源只有一方能看到，最先判断（与启动项页“未登记服务”同级）。
        if (ServiceIsRegistryOnly(entry))
        {
            return ServiceVerdictKind::HiddenRegistryOnly;
        }
        if (ServiceIsScmOnly(entry))
        {
            return ServiceVerdictKind::HiddenScmOnly;
        }

        // 3~4：失败后运行脚本或命令行、签名校验失败。
        if (entry.suspiciousFailureCommand)
        {
            return ServiceVerdictKind::SuspiciousFailureCommand;
        }
        if (ServiceHasUntrustedSignature(entry))
        {
            return ServiceVerdictKind::SignatureUntrusted;
        }

        // 5：读不到配置、没有程序路径，或程序文件存在但签名没有得到结论。
        const bool imagePathEmpty = entry.imagePathText.trimmed().isEmpty();
        const bool signatureNotChecked = !entry.imageFileMissing
            && entry.signatureState == ServiceDock::ServiceSignatureState::NotChecked;
        if (!entry.configReadOk || imagePathEmpty || signatureNotChecked)
        {
            return ServiceVerdictKind::Unverifiable;
        }

        // 6~8：缺失文件、无签名只作提示；其余签名受信任。
        if (ServiceHasMissingFile(entry))
        {
            return ServiceVerdictKind::FileMissing;
        }
        if (ServiceIsUnsigned(entry))
        {
            return ServiceVerdictKind::Unsigned;
        }
        return ServiceVerdictKind::Trusted;
    }

    ks::ui::VerdictLevel ServiceVerdictLevel(const ServiceVerdictKind kind)
    {
        switch (kind)
        {
        case ServiceVerdictKind::HiddenRegistryOnly:
        case ServiceVerdictKind::HiddenScmOnly:
        case ServiceVerdictKind::SuspiciousFailureCommand:
        case ServiceVerdictKind::SignatureUntrusted:
            return ks::ui::VerdictLevel::Suspicious;
        case ServiceVerdictKind::FileMissing:
        case ServiceVerdictKind::Unsigned:
            return ks::ui::VerdictLevel::Notice;
        case ServiceVerdictKind::Unverifiable:
            return ks::ui::VerdictLevel::Unverifiable;
        case ServiceVerdictKind::Trusted:
        default:
            return ks::ui::VerdictLevel::Trusted;
        }
    }

    QString ServiceVerdictText(const ServiceVerdictKind kind)
    {
        switch (kind)
        {
        case ServiceVerdictKind::HiddenRegistryOnly:
        case ServiceVerdictKind::HiddenScmOnly:
            // 两种隐藏只在说明里区分，判定名都与启动项页一致。
            return ks::i18n::sourceText(QStringLiteral("疑似隐藏"));
        case ServiceVerdictKind::SuspiciousFailureCommand:
            return ks::i18n::sourceText(QStringLiteral("可疑失败命令"));
        case ServiceVerdictKind::SignatureUntrusted:
            return ks::i18n::sourceText(QStringLiteral("签名不可信"));
        case ServiceVerdictKind::Unverifiable:
            return ks::i18n::sourceText(QStringLiteral("无法检查"));
        case ServiceVerdictKind::FileMissing:
            return ks::i18n::sourceText(QStringLiteral("文件不存在"));
        case ServiceVerdictKind::Unsigned:
            return ks::i18n::sourceText(QStringLiteral("无签名"));
        case ServiceVerdictKind::Trusted:
        default:
            return ks::i18n::sourceText(QStringLiteral("可信"));
        }
    }

    QString ServiceVerdictReason(const ServiceVerdictKind kind, const ServiceDock::ServiceEntry& entry)
    {
        switch (kind)
        {
        case ServiceVerdictKind::HiddenRegistryOnly:
        case ServiceVerdictKind::HiddenScmOnly:
            return ks::i18n::sourceText(QStringLiteral("注册表与服务管理器只有一方能看到"));
        case ServiceVerdictKind::SuspiciousFailureCommand:
            return failureCommandEvidenceText(entry);
        case ServiceVerdictKind::SignatureUntrusted:
            return ks::i18n::sourceText(QStringLiteral("有签名但校验失败"));
        case ServiceVerdictKind::Unverifiable:
            return unverifiableEvidenceText(entry);
        case ServiceVerdictKind::FileMissing:
            return missingFileEvidenceText(entry);
        case ServiceVerdictKind::Unsigned:
            return ks::i18n::sourceText(QStringLiteral("映像没有签名"));
        case ServiceVerdictKind::Trusted:
        default:
            return ks::i18n::sourceText(QStringLiteral("签名受信任"));
        }
    }

    ServiceVerdictGuidance BuildServiceVerdictGuidance(
        const ServiceVerdictKind kind,
        const ServiceDock::ServiceEntry& entry)
    {
        // guidance：返回值；“原因”引用后台已采集的证据，“建议”只提真实存在的处置入口。
        ServiceVerdictGuidance guidance;
        // imagePathText：程序路径，签名类说明都引用它。
        const QString imagePathText = entry.imagePathText.trimmed();
        switch (kind)
        {
        case ServiceVerdictKind::HiddenRegistryOnly:
        case ServiceVerdictKind::HiddenScmOnly:
        case ServiceVerdictKind::SuspiciousFailureCommand:
        case ServiceVerdictKind::SignatureUntrusted:
        {
            // 可疑级证据逐行列出：一项服务可能同时隐藏、带可疑失败命令又签名不可信，
            // 这几项分别计入各自的筛选标签，说明要与标签对得上。
            QStringList evidenceLines;
            const QString hiddenText = hiddenEvidenceText(entry);
            if (!hiddenText.isEmpty())
            {
                evidenceLines << hiddenText;
            }
            if (entry.suspiciousFailureCommand)
            {
                evidenceLines << failureCommandEvidenceText(entry);
            }
            if (ServiceHasUntrustedSignature(entry))
            {
                evidenceLines << untrustedEvidenceText(entry);
            }
            guidance.why = evidenceLines.join(QStringLiteral("\n"));
            guidance.advice = suspiciousAdvice(kind);
            break;
        }
        case ServiceVerdictKind::Unverifiable:
            guidance.why = unverifiableEvidenceText(entry);
            // 没有程序路径时提权重试也拿不到路径，改为指向注册表位置。
            guidance.advice = (entry.configReadOk && imagePathText.isEmpty())
                ? ks::i18n::sourceText(QStringLiteral("右键“打开服务注册表位置”查看它的程序路径。"))
                : ks::i18n::sourceText(QStringLiteral("以管理员身份运行后点刷新重试。"));
            break;
        case ServiceVerdictKind::FileMissing:
            guidance.why = missingFileEvidenceText(entry);
            // 正在运行的服务找不到程序文件更值得追查；停止的服务多为卸载残留。
            guidance.advice = entry.currentState == SERVICE_RUNNING
                ? ks::i18n::sourceText(QStringLiteral(
                    "服务正在运行，程序文件却不在原位置，值得进一步检查。右键“转到进程详细信息”查看。"))
                : ks::i18n::sourceText(QStringLiteral("多为卸载后的残留。确认无用后可以右键“删除服务”。"));
            break;
        case ServiceVerdictKind::Unsigned:
            guidance.why = ks::i18n::sourceText(QStringLiteral("映像没有签名，也不在系统签名目录中：%1"))
                .arg(imagePathText);
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "很多小工具没有签名。认识这个程序就不用处理；不认识时右键“VirusTotal”查询哈希，或“在文件页定位 BinaryPath”查看。"));
            break;
        case ServiceVerdictKind::Trusted:
        default:
            break;
        }
        return guidance;
    }
}
