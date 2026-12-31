#pragma once

// ============================================================
// ServiceVerdict.h
// 作用：服务列表的统一判定（可信 / 无签名 / 文件不存在 / 无法检查 / 签名不可信 /
//      可疑失败命令 / 疑似隐藏），供服务页的判定列、筛选标签、页内说明与页底摘要共用，口径一致。
// 说明：
// - 判定只读后台已采集的证据字段（SCM 与注册表交叉结果、签名三态、文件是否存在、失败命令），
//   不做任何查询，可以在界面线程直接调用；
// - “疑似隐藏”与启动项页“未登记服务”同一级别（可疑）；本页没有高危类别，
//   这些证据单凭本页读数都不足以下“高危”结论；
// - 异常账户、非微软自动启动、配置缺失、ServiceDll 缺失等弱标签不改变判定，
//   仍保留在“风险”列里，可以用搜索框查找。
// ============================================================

#include "ServiceDock.h"
#include "../UI/VerdictPresentation.h"

#include <QString>

namespace ks::service_ui
{
    // ServiceVerdictKind 作用：服务判定类别，按严重度从低到高排列；
    // ClassifyServiceVerdict 按相反顺序（从严重到轻）判断，命中即返回。
    enum class ServiceVerdictKind : int
    {
        Trusted = 0,              // Trusted：签名受信任，且没有下面任何一项证据。
        Unverifiable,             // Unverifiable：读取配置失败、没有程序路径，或签名没有完成校验。
        Unsigned,                 // Unsigned：程序文件没有签名，也不在系统签名目录中（提示）。
        FileMissing,              // FileMissing：程序文件或 ServiceDll 不存在（提示，多为卸载残留）。
        SignatureUntrusted,       // SignatureUntrusted：有签名但校验失败（损坏、证书不受信任或已吊销）。
        SuspiciousFailureCommand, // SuspiciousFailureCommand：服务失败后会运行脚本或命令行。
        HiddenScmOnly,            // HiddenScmOnly：服务管理器列出了它，注册表 Services 键下没有同名项。
        HiddenRegistryOnly        // HiddenRegistryOnly：注册表有这项服务定义，服务管理器的枚举里没有它。
    };

    // ServiceIsRegistryOnly 作用：注册表扫描完整结束、注册表有键而 SCM 枚举没有返回该服务时为 true。
    // 入参 entry：服务记录；返回：是否属于“仅注册表”。纯计算，任何线程都可调用。
    bool ServiceIsRegistryOnly(const ServiceDock::ServiceEntry& entry);

    // ServiceIsScmOnly 作用：注册表扫描完整结束、SCM 枚举返回了该服务而注册表没有同名键时为 true。
    // 入参 entry：服务记录；返回：是否属于“仅 SCM”。纯计算。
    bool ServiceIsScmOnly(const ServiceDock::ServiceEntry& entry);

    // ServiceIsHidden 作用：“隐藏”筛选与计数的规则（仅注册表或仅 SCM），与最终判定文字无关。
    // 入参 entry：服务记录；返回：两种来源只有一方能看到时为 true。纯计算。
    bool ServiceIsHidden(const ServiceDock::ServiceEntry& entry);

    // ServiceHasUntrustedSignature 作用：“签名不可信”筛选与计数的规则（按签名结论，不看最终判定）。
    // 入参 entry：服务记录；返回：程序文件存在、有签名但校验失败时为 true。纯计算。
    bool ServiceHasUntrustedSignature(const ServiceDock::ServiceEntry& entry);

    // ServiceIsUnsigned 作用：“无签名”筛选与计数的规则（按签名结论，不看最终判定）。
    // 入参 entry：服务记录；返回：程序文件存在、没有签名且不在系统签名目录中时为 true。纯计算。
    bool ServiceIsUnsigned(const ServiceDock::ServiceEntry& entry);

    // ServiceHasMissingFile 作用：程序文件或 ServiceDll 配置了路径却找不到文件时为 true（摘要“文件不存在”计数）。
    // 入参 entry：服务记录；返回：是否有缺失的文件。纯计算。
    bool ServiceHasMissingFile(const ServiceDock::ServiceEntry& entry);

    // ClassifyServiceVerdict 作用：按已采集的证据计算判定类别；纯计算，可在任何线程调用。
    // 优先级：仅注册表 > 仅 SCM > 可疑失败命令 > 签名不可信 > 无法检查 > 文件不存在 > 无签名 > 可信。
    // 入参 entry：服务记录；返回：判定类别。
    ServiceVerdictKind ClassifyServiceVerdict(const ServiceDock::ServiceEntry& entry);

    // ServiceVerdictLevel 作用：判定类别对应的统一判定等级（决定判定文字颜色与整行淡底色）。
    // 是否计入“需关注”统一用 ks::ui::IsAttentionVerdict(ServiceVerdictLevel(kind)) 判断，
    // 即疑似隐藏、可疑失败命令与签名不可信；本文件不另写一份规则。
    ks::ui::VerdictLevel ServiceVerdictLevel(ServiceVerdictKind kind);

    // ServiceVerdictText 作用：判定列短文字（当前语言），只能在界面线程调用。
    // 入参 kind：判定类别；返回：已翻译的判定名。
    QString ServiceVerdictText(ServiceVerdictKind kind);

    // ServiceVerdictReason 作用：判定列悬停提示（当前语言），一句话说明判定原因，只能在界面线程调用。
    // 入参 kind：判定类别；entry：服务记录（取路径、失败命令等证据）；返回：已翻译的提示，可能为空。
    QString ServiceVerdictReason(ServiceVerdictKind kind, const ServiceDock::ServiceEntry& entry);

    // ServiceVerdictGuidance：页内说明条的内容（当前语言）。
    struct ServiceVerdictGuidance
    {
        QString why;    // why：为什么被标出，引用后台已采集的证据（路径、注册表位置、失败命令）。
        QString advice; // advice：建议怎么处理；只提本页右键菜单与右侧页签里真实存在的项。
    };

    // BuildServiceVerdictGuidance 作用：按判定类别与服务记录生成页内说明；只能在界面线程调用。
    // - 同一行有多项可疑级证据时，why 逐行列出全部证据，advice 按最严重的类别给出；
    // - 入参 kind：ClassifyServiceVerdict 的结果；entry：服务记录；
    // - 返回：可信类别返回空说明，调用方据此隐藏说明条。
    ServiceVerdictGuidance BuildServiceVerdictGuidance(ServiceVerdictKind kind, const ServiceDock::ServiceEntry& entry);
}
