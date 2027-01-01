#include "StartupVerdict.h"

#include "../Internationalization/LanguageManager.h"

#include <string>

namespace ks::startup_ui
{
    namespace
    {
        // backendText 作用：把后端 UTF-8 文本转成界面文本；语言包里有同名源文案时按当前语言显示。
        QString backendText(const std::string& text)
        {
            return ks::i18n::displayText(QString::fromStdString(text).trimmed());
        }

        // withLocation 作用：在说明后面另起一行附上位置（注册表路径或文件路径），位置为空时原样返回。
        QString withLocation(const QString& text, const std::string& location)
        {
            const QString locationText = QString::fromStdString(location).trimmed();
            if (locationText.isEmpty())
            {
                return text;
            }
            return text + QStringLiteral("\n") + ks::i18n::sourceText(QStringLiteral("位置：%1")).arg(locationText);
        }

        // kDanglingTaskTreeLeafType：后端“Tree 叶子指向的任务定义缺失”的稳定子类型，残留说明据此改用后端证据。
        const char* const kDanglingTaskTreeLeafType = "Hidden-DanglingTaskTreeLeaf";

        // ClassifyHiddenEntry 作用：按后端稳定的 sourceTypeText 区分“隐藏”类启动项的具体手法并分级。
        // - 原生注册表可见而 Win32 枚举看不到、计划任务删 SD 且任务接口确认不列出：确认的隐藏手法；
        // - 计划任务有权读取却不被列出、删 SD 但接口没比对完：疑似隐藏；
        // - 计划任务存在但当前账户无权读取：权限受限，无法检查；
        // - 计划任务缓存缺 SD 但接口仍列出：注册表异常提示；
        // - 孤立或缺失的计划任务缓存定义：残留，不会被执行；
        // - 扫描器不可用/被截断、键拒绝访问：扫描状态，不是启动项本身的问题；
        // - 其余（COM/启动文件夹重定向、未登记服务、拒绝访问 ACE）：疑似隐藏。
        // 调用方式：ClassifyStartupEntry 对 Hidden 分类条目调用；纯计算，可在任何线程调用。
        // 传入：entry 为后端记录；传出：判定类别。
        // 说明：后端 ksword/startup/startup_hidden.cpp 的 HiddenFindingRiskLevel 按同一分组写 riskLevel
        //      （确认隐藏 Critical、疑似隐藏 Elevated、其余 Normal），详情窗“风险等级”据此显示；增删子类型时两处一起改。
        StartupVerdictKind ClassifyHiddenEntry(const ks::startup::StartupEntry& entry)
        {
            const std::string& sourceType = entry.sourceTypeText;
            // 确认隐藏：两种视图对不上且有直接证据。
            if (sourceType == "Hidden-MaskedRegistryValue"
                || sourceType == "Hidden-MaskedRegistryKey"
                || sourceType == "Hidden-GhostScheduledTask")
            {
                return StartupVerdictKind::Hidden;
            }
            // 计划任务的细分原因由后端写进 sourceTypeText，这里不再解析位置文字。
            if (sourceType == "Hidden-GhostScheduledTaskSuspect")
            {
                return StartupVerdictKind::HiddenSuspect;
            }
            if (sourceType == "Hidden-RestrictedScheduledTask")
            {
                return StartupVerdictKind::Restricted;
            }
            if (sourceType == "Hidden-ScheduledTaskSdAnomaly")
            {
                return StartupVerdictKind::Anomaly;
            }
            if (sourceType == "Hidden-OrphanTaskCacheEntry" || sourceType == kDanglingTaskTreeLeafType)
            {
                return StartupVerdictKind::Residue;
            }
            // 扫描能力缺失或覆盖不全的诊断行。
            if (sourceType == "Hidden-ScannerUnavailable"
                || sourceType == "Hidden-ScannerTruncated"
                || sourceType == "Hidden-AclBlockedKey")
            {
                return StartupVerdictKind::ScanStatus;
            }
            return StartupVerdictKind::HiddenSuspect;
        }
    }

    StartupVerdictKind ClassifyStartupEntry(const ks::startup::StartupEntry& entry)
    {
        // 按严重度从高到低判断，命中即返回：隐藏类 > 映像劫持 > 签名结论。
        if (entry.category == ks::startup::StartupCategory::Hidden)
        {
            return ClassifyHiddenEntry(entry);
        }
        if (entry.category == ks::startup::StartupCategory::ImageHijack
            && entry.riskLevel == ks::startup::StartupRiskLevel::Critical)
        {
            return StartupVerdictKind::ImageHijack;
        }
        // 签名结论读后端结构化字段 signatureState；没有签名的文件只算“无签名”提示，
        // 有签名但校验失败（损坏、证书不受信任）才算“签名不可信”。
        switch (entry.signatureState)
        {
        case ks::startup::StartupSignatureState::Untrusted:
            return StartupVerdictKind::Untrusted;
        case ks::startup::StartupSignatureState::Trusted:
            return StartupVerdictKind::Trusted;
        case ks::startup::StartupSignatureState::Unsigned:
            return StartupVerdictKind::Unsigned;
        case ks::startup::StartupSignatureState::NotChecked:
        default:
            return StartupVerdictKind::Unknown;
        }
    }

    bool StartupVerdictIsHidden(const StartupVerdictKind kind)
    {
        // 权限受限（Restricted）只是当前账户看不到，不算隐藏。
        return kind == StartupVerdictKind::Hidden || kind == StartupVerdictKind::HiddenSuspect;
    }

    ks::ui::VerdictLevel StartupVerdictLevel(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            return ks::ui::VerdictLevel::Danger;
        case StartupVerdictKind::HiddenSuspect:
        case StartupVerdictKind::ImageHijack:
        case StartupVerdictKind::Untrusted:
            return ks::ui::VerdictLevel::Suspicious;
        case StartupVerdictKind::Residue:
        case StartupVerdictKind::Unsigned:
        case StartupVerdictKind::Anomaly:
            return ks::ui::VerdictLevel::Notice;
        case StartupVerdictKind::Trusted:
            return ks::ui::VerdictLevel::Trusted;
        case StartupVerdictKind::Restricted:
        case StartupVerdictKind::ScanStatus:
        case StartupVerdictKind::Unknown:
        default:
            return ks::ui::VerdictLevel::Unverifiable;
        }
    }

    QString StartupVerdictText(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            // 判定名是名词：走共享的语境词条（英文 Hidden），不用按钮动词“隐藏”（Hide）的源串词条。
            return ks::ui::HiddenVerdictText();
        case StartupVerdictKind::HiddenSuspect:
            return ks::i18n::sourceText(QStringLiteral("疑似隐藏"));
        case StartupVerdictKind::Residue:
            return ks::i18n::sourceText(QStringLiteral("残留"));
        case StartupVerdictKind::ScanStatus:
        case StartupVerdictKind::Restricted:
            // 扫描状态行与无权读取的计划任务都显示“无法检查”，与页底摘要、首页启动项行的叫法一致；
            // 两者的具体原因由悬停提示（StartupVerdictReason）和页内说明区分。
            return ks::i18n::sourceText(QStringLiteral("无法检查"));
        case StartupVerdictKind::Anomaly:
            return ks::i18n::sourceText(QStringLiteral("注册表异常"));
        case StartupVerdictKind::ImageHijack:
            return ks::i18n::sourceText(QStringLiteral("映像劫持"));
        case StartupVerdictKind::Untrusted:
            return ks::i18n::sourceText(QStringLiteral("签名不可信"));
        case StartupVerdictKind::Unsigned:
            return ks::i18n::sourceText(QStringLiteral("无签名"));
        case StartupVerdictKind::Trusted:
            return ks::i18n::sourceText(QStringLiteral("可信"));
        case StartupVerdictKind::Unknown:
        default:
            return ks::i18n::sourceText(QStringLiteral("未知"));
        }
    }

    QString StartupVerdictReason(const StartupVerdictKind kind)
    {
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            return ks::i18n::sourceText(QStringLiteral("常规系统接口看不到这一项，但它仍会生效"));
        case StartupVerdictKind::HiddenSuspect:
            return ks::i18n::sourceText(QStringLiteral("部分系统视图看不到或被重定向"));
        case StartupVerdictKind::Residue:
            return ks::i18n::sourceText(QStringLiteral("计划任务缓存中的孤立定义，不会被执行"));
        case StartupVerdictKind::ScanStatus:
            return ks::i18n::sourceText(QStringLiteral("这一类位置没有检查完"));
        case StartupVerdictKind::Restricted:
            return ks::i18n::sourceText(QStringLiteral("当前账户无权读取这一项，无法检查"));
        case StartupVerdictKind::Anomaly:
            return ks::i18n::sourceText(QStringLiteral("注册表内容异常，系统仍能正常列出这一项"));
        case StartupVerdictKind::ImageHijack:
            return ks::i18n::sourceText(QStringLiteral("映像劫持类启动项"));
        case StartupVerdictKind::Untrusted:
            return ks::i18n::sourceText(QStringLiteral("有签名但校验失败"));
        case StartupVerdictKind::Unsigned:
            return ks::i18n::sourceText(QStringLiteral("映像没有签名"));
        case StartupVerdictKind::Trusted:
            return ks::i18n::sourceText(QStringLiteral("签名受信任"));
        case StartupVerdictKind::Unknown:
        default:
            return ks::i18n::sourceText(QStringLiteral("没有可检查的映像"));
        }
    }

    StartupVerdictGuidance BuildStartupVerdictGuidance(
        const StartupVerdictKind kind,
        const ks::startup::StartupEntry& entry)
    {
        // guidance：返回值；“为什么”优先引用后端证据原文，“建议”优先用后端给出的处置说明。
        // 建议里提到的操作只写本页右键菜单真实存在的项，并用菜单上的原文加引号：
        // “打开文件位置”“打开注册表位置”“VirusTotal”“禁用”。后端没有为隐藏项页的条目提供禁用和删除，
        // 这类条目需要清理时经“打开注册表位置”到注册表页处理。
        StartupVerdictGuidance guidance;
        const QString evidence = backendText(entry.detailText);
        const QString backendAdvice = backendText(entry.riskReasonText);
        const QString imagePath = QString::fromStdString(entry.imagePathText).trimmed();
        switch (kind)
        {
        case StartupVerdictKind::Hidden:
            guidance.why = withLocation(
                evidence.isEmpty() ? StartupVerdictReason(kind) : evidence, entry.locationText);
            guidance.advice = backendAdvice.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral(
                    "先确认不是安全软件或系统组件，误删会影响它们运行。右键“打开注册表位置”核对后再处理。"))
                : backendAdvice;
            break;
        case StartupVerdictKind::HiddenSuspect:
            guidance.why = withLocation(
                evidence.isEmpty() ? StartupVerdictReason(kind) : evidence, entry.locationText);
            guidance.advice = backendAdvice.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral(
                    "核对位置和指向的文件；不认识时右键“VirusTotal”查询哈希，或“打开注册表位置”查看。"))
                : backendAdvice;
            break;
        case StartupVerdictKind::Residue:
        {
            // 两种残留：孤立的任务定义沿用固定说明；Tree 叶子指向的定义缺失时引用后端证据。
            const bool danglingTreeLeaf = entry.sourceTypeText == kDanglingTaskTreeLeafType;
            const QString residueWhy = (danglingTreeLeaf && !evidence.isEmpty())
                ? evidence
                : ks::i18n::sourceText(QStringLiteral("计划任务缓存里有这项定义，但没有任何任务指向它。"));
            guidance.why = withLocation(residueWhy, entry.locationText);
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "多为系统升级或软件卸载后的遗留，不会被执行。需要清理时右键“打开注册表位置”，在注册表页处理。"));
            break;
        }
        case StartupVerdictKind::ScanStatus:
            guidance.why = evidence.isEmpty() ? StartupVerdictReason(kind) : evidence;
            guidance.advice = ks::i18n::sourceText(
                QStringLiteral("以管理员身份重新扫描；仍无法检查时，这一类位置的结果不完整。"));
            break;
        case StartupVerdictKind::Restricted:
            // 权限受限：说明当前账户读不到这个任务，建议以 SYSTEM 身份复查；不使用“隐藏”措辞。
            // 后端区分“拒绝读取”与“无法核对权限”两种原因，优先使用后端给出的处置说明。
            guidance.why = withLocation(
                evidence.isEmpty() ? StartupVerdictReason(kind) : evidence, entry.locationText);
            guidance.advice = backendAdvice.isEmpty()
                ? ks::i18n::sourceText(
                    QStringLiteral("当前账户无权读取这一项，无法确认它是否隐藏；以 SYSTEM 身份重新扫描可以确认。"))
                : backendAdvice;
            break;
        case StartupVerdictKind::Anomaly:
            // 注册表异常：系统仍能正常列出，只提示核对来源。
            guidance.why = withLocation(
                evidence.isEmpty() ? StartupVerdictReason(kind) : evidence, entry.locationText);
            guidance.advice = backendAdvice.isEmpty()
                ? ks::i18n::sourceText(QStringLiteral("系统仍会正常列出它；核对来源后再决定是否处理。"))
                : backendAdvice;
            break;
        case StartupVerdictKind::ImageHijack:
        {
            const QString command = QString::fromStdString(entry.commandText).trimmed();
            guidance.why = command.isEmpty()
                ? withLocation(StartupVerdictReason(kind), entry.locationText)
                : withLocation(ks::i18n::sourceText(QStringLiteral("启动该程序时会改为运行：%1")).arg(command),
                    entry.locationText);
            guidance.advice = ks::i18n::sourceText(
                QStringLiteral("除调试工具外很少需要这类设置。确认不是自己配置的调试器后可以禁用。"));
            break;
        }
        case StartupVerdictKind::Untrusted:
            guidance.why = ks::i18n::sourceText(QStringLiteral("文件有签名，但签名损坏、证书不受信任或已吊销：%1"))
                .arg(imagePath);
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "核对文件来源和发布者；不认识时先右键“VirusTotal”查询哈希，再决定是否“禁用”。"));
            break;
        case StartupVerdictKind::Unsigned:
            guidance.why = ks::i18n::sourceText(QStringLiteral("映像没有签名，也不在系统签名目录中：%1"))
                .arg(imagePath);
            // 建议只引用右键菜单里真实存在的两项：“VirusTotal”与“在文件页定位”。
            guidance.advice = ks::i18n::sourceText(QStringLiteral(
                "很多小工具没有签名。认识这个程序就不用处理；不认识时右键“VirusTotal”查询哈希，或“在文件页定位”查看。"));
            break;
        case StartupVerdictKind::Trusted:
        case StartupVerdictKind::Unknown:
        default:
            break;
        }
        return guidance;
    }
}
