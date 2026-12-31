// ARK 判定表实现（规则与用户确定的等级见 ArkRiskVerdictRules.h）。
//
// 驱动 / CPU 完整性：每个风险位查表得到等级下限，行等级 = 下限与分数判定中更严重的一个；
// 回调行：回调列表页原有的四处修正原样搬到这里，列表页与风险中心共用。
//
// C++20、Qt-free、Win32-free，只用标准库。

#include "ArkRiskVerdictRules.h"

#include <iterator>

namespace Ksword::Evidence {

namespace {

// 简写：判定表只引用镜像常量，协议值的一致性由界面侧 static_assert 守住。
namespace Bits = ArkRiskBits;

// kDescriptorReadFailedBits：DESCRIPTOR_INVALID 与这些位同时出现时是读取失败，只按无法检查计。
constexpr std::uint32_t kDescriptorReadFailedBits = Bits::kDriverQueryFailed;

// kFloorRules：判定表本体。同一风险位先写按证据类区分的行，最后写默认行（证据类为 kArkEvidenceClassAny）。
// 表里没有的位（含未识别的残余位）由 ArkDriverIntegrityBitFloor 按提示处理。
constexpr ArkDriverIntegrityFloorRule kFloorRules[] = {
    // 检查没做成的位：不可用、查询失败。
    {Bits::kDriverUnavailable, kArkEvidenceClassAny, 0U, ArkRiskFloor::Unverifiable, "unavailable"},
    {Bits::kDriverQueryFailed, kArkEvidenceClassAny, 0U, ArkRiskFloor::Unverifiable, "query_failed"},
    {Bits::kDriverModuleUnresolved, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "module_unresolved"},

    // OWNER_MISMATCH：派遣类证据几乎每个驱动都会命中（未实现的 IRP 槽指向 ntoskrnl、KMDF 指向 Wdf01000），为提示。
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassMajorFunction, 0U, ArkRiskFloor::Notice, "owner_mismatch.major_function"},
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassFastIo, 0U, ArkRiskFloor::Notice, "owner_mismatch.fast_io"},
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassStartIo, 0U, ArkRiskFloor::Notice, "owner_mismatch.start_io"},

    // OWNER_MISMATCH：驱动对象 / KLDR 对齐 / 设备链根的结构不一致，正常机器少见，为可疑。
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassDriverObject, 0U, ArkRiskFloor::Suspicious, "owner_mismatch.driver_object"},
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassPsLoadedModules, 0U, ArkRiskFloor::Suspicious, "owner_mismatch.ps_loaded_modules"},
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassDriverSection, 0U, ArkRiskFloor::Suspicious, "owner_mismatch.driver_section"},
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassDeviceChain, 0U, ArkRiskFloor::Suspicious, "owner_mismatch.device_chain"},

    // OWNER_MISMATCH：中断对象行总与 HIDDEN_HOOK 同时置位，等级由 HIDDEN_HOOK 定为高危；其它或未知证据类为提示。
    {Bits::kDriverOwnerMismatch, Bits::kDriverClassInterruptObject, 0U, ArkRiskFloor::Notice, "owner_mismatch.interrupt_object"},
    {Bits::kDriverOwnerMismatch, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "owner_mismatch"},

    // 外跳、节 / 服务 / Unload 记录。
    {Bits::kDriverOutsideDriverImage, kArkEvidenceClassAny, 0U, ArkRiskFloor::Danger, "outside_driver_image"},
    {Bits::kDriverSectionMismatch, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "section_mismatch"},
    {Bits::kDriverServiceMissing, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "service_missing"},
    {Bits::kDriverEmptyUnload, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "empty_unload"},

    // 设备链：两个环多为无锁遍历的读取竞争，为提示；跨驱动挂接是 PnP 设备栈的正常形态，只显示文字。
    {Bits::kDriverDeviceLoop, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "device_loop"},
    {Bits::kDriverAttachedLoop, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "attached_loop"},
    {Bits::kDriverCrossDriverAttach, kArkEvidenceClassAny, 0U, ArkRiskFloor::None, "cross_driver_attach"},
    {Bits::kDriverNullPointer, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "null_pointer"},

    // CPU：IDT 外部 Owner 与四个保护位关闭，保持列表页原来的提示。
    {Bits::kDriverIdtNonCoreOwner, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "idt_non_core_owner"},
    {Bits::kDriverCpuWpDisabled, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "cpu_wp_disabled"},
    {Bits::kDriverCpuNxeDisabled, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "cpu_nxe_disabled"},
    {Bits::kDriverCpuSmepDisabled, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "cpu_smep_disabled"},
    {Bits::kDriverCpuSmapDisabled, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "cpu_smap_disabled"},

    // DESCRIPTOR_INVALID：IDT 为可疑、GDT 为提示（含越界读与偏严的检查），未知证据类按 IDT；同带 QUERY_FAILED 为读取失败。
    {Bits::kDriverDescriptorInvalid, Bits::kDriverClassIdtHandler, kDescriptorReadFailedBits, ArkRiskFloor::Suspicious, "descriptor_invalid.idt"},
    {Bits::kDriverDescriptorInvalid, Bits::kDriverClassGdtDescriptor, kDescriptorReadFailedBits, ArkRiskFloor::Notice, "descriptor_invalid.gdt"},
    {Bits::kDriverDescriptorInvalid, kArkEvidenceClassAny, kDescriptorReadFailedBits, ArkRiskFloor::Suspicious, "descriptor_invalid"},

    // DynData 缺失与截断：检查没做全。
    {Bits::kDriverDynDataUnavailable, kArkEvidenceClassAny, 0U, ArkRiskFloor::Unverifiable, "dyndata_unavailable"},
    {Bits::kDriverTruncated, kArkEvidenceClassAny, 0U, ArkRiskFloor::Unverifiable, "truncated"},

    // IDT 基线偏离 / 各核不一致 / 被搬迁与目标不在可执行节：可疑（虚拟化环境下基线偏差可能正常）。
    {Bits::kDriverIdtBaselineChanged, kArkEvidenceClassAny, 0U, ArkRiskFloor::Suspicious, "idt_baseline_changed"},
    {Bits::kDriverIdtTableDiverged, kArkEvidenceClassAny, 0U, ArkRiskFloor::Suspicious, "idt_table_diverged"},
    {Bits::kDriverIdtTableRelocated, kArkEvidenceClassAny, 0U, ArkRiskFloor::Suspicious, "idt_table_relocated"},
    {Bits::kDriverTargetNonExec, kArkEvidenceClassAny, 0U, ArkRiskFloor::Suspicious, "target_non_exec"},

    // 隐藏行为、方法指针出核心模块、入口跳板、布局未验证。
    {Bits::kDriverHiddenHook, kArkEvidenceClassAny, 0U, ArkRiskFloor::Danger, "hidden_hook"},
    {Bits::kDriverObjTypeProcNonCore, kArkEvidenceClassAny, 0U, ArkRiskFloor::Notice, "objtype_proc_non_core"},
    {Bits::kDriverProcDetour, kArkEvidenceClassAny, 0U, ArkRiskFloor::Danger, "proc_detour"},
    {Bits::kDriverLayoutUnverified, kArkEvidenceClassAny, 0U, ArkRiskFloor::Unverifiable, "layout_unverified"},
};

// MaxFloor：两个等级下限中更严重的一个。
// 调用：入参 left / right 为两个下限；返回数值较大的一个。
ArkRiskFloor MaxFloor(const ArkRiskFloor left, const ArkRiskFloor right) noexcept {
    return static_cast<int>(right) > static_cast<int>(left) ? right : left;
}

// MaxVerdict：两个判定中更严重的一个（ArkRiskVerdict 数值顺序即严重程度顺序）。
// 调用：入参 left / right 为两个判定；返回数值较大的一个。
ArkRiskVerdict MaxVerdict(const ArkRiskVerdict left, const ArkRiskVerdict right) noexcept {
    return static_cast<int>(right) > static_cast<int>(left) ? right : left;
}

// kCallbackModuleUnresolvedNotice：回调行“有地址却没有模块基址”时传给 ClassifyArkRiskVerdict 的提示位。
constexpr std::uint32_t kCallbackModuleUnresolvedNotice = 1U;

}  // namespace

ArkDriverIntegrityFloorTable ArkDriverIntegrityFloorRules() noexcept {
    // table：指向静态表的只读视图。
    ArkDriverIntegrityFloorTable table;
    table.rules = kFloorRules;
    table.count = std::size(kFloorRules);
    return table;
}

const ArkDriverIntegrityFloorRule* FindArkDriverIntegrityFloorRule(const std::uint32_t riskBit, const std::uint32_t evidenceClass) noexcept {
    // fallback：该位的默认规则（证据类为通配值），没有证据类完全相同的行时使用。
    const ArkDriverIntegrityFloorRule* fallback = nullptr;
    for (const ArkDriverIntegrityFloorRule& rule : kFloorRules) {
        if (rule.riskBit != riskBit) {
            continue;
        }
        // 证据类完全相同（调用方给了具体证据类）的行优先。
        if (evidenceClass != kArkEvidenceClassAny && rule.evidenceClass == evidenceClass) {
            return &rule;
        }
        if (rule.evidenceClass == kArkEvidenceClassAny && fallback == nullptr) {
            fallback = &rule;
        }
    }
    return fallback;
}

ArkRiskFloor ArkDriverIntegrityBitFloor(const std::uint32_t riskBit, const std::uint32_t riskFlags, const std::uint32_t evidenceClass) noexcept {
    // rule：该位在该证据类下的规则；表里没有的位（含未识别的残余位）按提示处理。
    const ArkDriverIntegrityFloorRule* rule = FindArkDriverIntegrityFloorRule(riskBit, evidenceClass);
    if (rule == nullptr) {
        return ArkRiskFloor::Notice;
    }
    // 例外：同一行同时带指定位（如 DESCRIPTOR_INVALID 与 QUERY_FAILED）时只是读取失败。
    if (rule->unverifiableWith != 0U && (riskFlags & rule->unverifiableWith) != 0U) {
        return ArkRiskFloor::Unverifiable;
    }
    return rule->floor;
}

ArkRiskFloor ArkDriverIntegrityRowFloor(const std::uint32_t riskFlags, const std::uint32_t evidenceClass) noexcept {
    // rowFloor：逐位取最高的下限；remaining：还没处理的位。
    ArkRiskFloor rowFloor = ArkRiskFloor::None;
    std::uint32_t remaining = riskFlags;
    while (remaining != 0U) {
        // lowestBit：remaining 里最低的一位（无符号取补码，不会溢出）。
        const std::uint32_t lowestBit = remaining & (~remaining + 1U);
        rowFloor = MaxFloor(rowFloor, ArkDriverIntegrityBitFloor(lowestBit, riskFlags, evidenceClass));
        remaining &= ~lowestBit;
    }
    return rowFloor;
}

ArkRiskVerdict ArkRiskVerdictFromFloor(const ArkRiskFloor floorLevel) noexcept {
    // 下限与判定一一对应；None 表示没有可报告的问题。
    switch (floorLevel) {
    case ArkRiskFloor::None:
        return ArkRiskVerdict::LowRisk;
    case ArkRiskFloor::Unverifiable:
        return ArkRiskVerdict::Unavailable;
    case ArkRiskFloor::Notice:
        return ArkRiskVerdict::Notice;
    case ArkRiskFloor::Suspicious:
        return ArkRiskVerdict::Suspicious;
    case ArkRiskFloor::Danger:
        return ArkRiskVerdict::Danger;
    }
    // 超出范围的值至少提示，不悄悄当成低风险。
    return ArkRiskVerdict::Notice;
}

ArkRiskVerdict ClassifyArkDriverIntegrityFlags(const std::uint32_t riskFlags, const std::uint32_t evidenceClass) noexcept {
    // 没有风险位就是低风险；否则直接由判定表下限决定。
    if (riskFlags == 0U) {
        return ArkRiskVerdict::LowRisk;
    }
    return ArkRiskVerdictFromFloor(ArkDriverIntegrityRowFloor(riskFlags, evidenceClass));
}

ArkRiskVerdict ClassifyArkDriverIntegrityRow(const std::uint32_t riskFlags, const std::uint32_t confidence, const std::uint32_t evidenceClass) noexcept {
    // floorVerdict：判定表下限给出的判定；riskFlags 为 0 时是低风险。
    const ArkRiskVerdict floorVerdict = ClassifyArkDriverIntegrityFlags(riskFlags, evidenceClass);
    if (riskFlags == 0U) {
        return floorVerdict;
    }

    // scoreVerdict：与风险中心同一套加法分数（驱动行没有状态行与提示位）。
    const ArkRiskVerdict scoreVerdict = ClassifyArkRiskVerdict(ArkDriverIntegrityRiskScore(riskFlags, confidence), false, 0U);

    // 分数只在达到可疑或高危时参与比较：低风险分数不能把“无法检查”或“提示”改写成低风险。
    if (ArkRiskVerdictNeedsAttention(scoreVerdict)) {
        return MaxVerdict(floorVerdict, scoreVerdict);
    }
    return floorVerdict;
}

ArkCallbackRowVerdict ClassifyArkCallbackRow(const ArkCallbackScoreInput& input) noexcept {
    // result：返回值；分数先算出来，排序与导出无论判定如何都要用。
    ArkCallbackRowVerdict result;
    result.score = ArkCallbackRiskScore(input);

    if (input.status == Bits::kCallbackStatusSuspicious) {
        // R0 只在回调所属模块与注册驱动不符时给出 SUSPICIOUS；分数不读状态，可能很低，至少按可疑。
        result.kind = ArkCallbackRowKind::OwnerMismatch;
        result.verdict = MaxVerdict(ClassifyArkRiskVerdict(result.score, false, 0U), ArkRiskVerdict::Suspicious);
    }
    else if (input.status == Bits::kCallbackStatusNotRegistered) {
        // 查询成功、该来源为空：没有可判定的回调，判低风险，不入列。
        result.kind = ArkCallbackRowKind::NotRegistered;
        result.verdict = ArkRiskVerdict::LowRisk;
        result.listInRiskCenter = false;
        return result;
    }
    else if (input.status != Bits::kCallbackStatusOk) {
        // 查询失败 / 当前不支持 / 截断 / 未知状态：检查没做成，不参与分数判定（分数会把查询失败算到高危）。
        result.kind = ArkCallbackRowKind::Unverifiable;
        result.verdict = ArkRiskVerdict::Unavailable;
    }
    else if (input.source == Bits::kCallbackSourcePrivatePatternScan && input.callbackAddress == 0U) {
        // 私有特征扫描的定位行只记录数组 / 全局变量地址，没有回调函数；分数会算成可疑，这里判提示。
        result.kind = ArkCallbackRowKind::Locator;
        result.verdict = ArkRiskVerdict::Notice;
    }
    else {
        // moduleUnresolved：有回调地址却没有匹配到已加载模块；带提示位，可信来源的这类行至少为提示。
        const bool moduleUnresolved = input.callbackAddress != 0U && input.moduleBase == 0U;
        result.verdict = ClassifyArkRiskVerdict(
            result.score, false, moduleUnresolved ? kCallbackModuleUnresolvedNotice : 0U);
        if (moduleUnresolved) {
            result.kind = ArkCallbackRowKind::ModuleUnresolved;
        }
        else if (ArkRiskVerdictNeedsAttention(result.verdict)) {
            result.kind = ArkCallbackRowKind::UnverifiedSource;
        }
        else {
            result.kind = ArkCallbackRowKind::Clean;
        }
    }

    // 入列：被标出的行（提示及以上，含 SUSPICIOUS）一定入列；其余行沿用原“分数达到过滤线”的条件。
    result.listInRiskCenter = ArkRiskVerdictIsFlagged(result.verdict) || result.score >= kArkCallbackMinimumScore;
    return result;
}

}  // namespace Ksword::Evidence
