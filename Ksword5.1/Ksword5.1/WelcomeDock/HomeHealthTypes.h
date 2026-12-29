#pragma once

// ============================================================
// HomeHealthTypes.h
// 作用：首页体检在后台线程与界面之间传递的纯值类型。
// 约束：
// - 这里只放数字、枚举和原始数据文本（进程名、路径等），不放任何界面文案；
//   后台线程不允许调用 LanguageManager，文案统一在界面线程按当前语言生成；
// - 结构体可以按值拷贝跨线程投递，不持有 QObject 指针。
// ============================================================

#include "../UI/VerdictPresentation.h"

#include <QDateTime>
#include <QString>
#include <QVector>

#include <array>
#include <cstdint>

namespace ks::home
{
    // HealthCategory 作用：首页体检的检查类别，顺序即卡片显示顺序。
    // 前五项不需要驱动（轻量、自动），后五项需要驱动（深度、手动）。
    enum class HealthCategory : int
    {
        ProcessSignature = 0,
        HiddenProcessFast,
        Startup,
        DriverSignature,
        SystemProtection,
        KernelCrossView,
        KernelHooks,
        KernelCallbacks,
        DriverIntegrity,
        KernelMemory,
        Count
    };

    // kHealthCategoryCount 作用：类别总数，用于定长数组。
    inline constexpr int kHealthCategoryCount = static_cast<int>(HealthCategory::Count);

    // IsDeepHealthCategory 作用：判断类别是否需要驱动（属于深度体检）。
    inline bool IsDeepHealthCategory(const HealthCategory category)
    {
        return static_cast<int>(category) >= static_cast<int>(HealthCategory::KernelCrossView);
    }

    // HealthState 作用：单个类别本次检查的状态。
    enum class HealthState : int
    {
        NotChecked = 0, // 还没检查。
        Running,        // 正在检查。
        Done,           // 检查完成，数据完整。
        Partial,        // 检查完成但不完整（超时、部分对象无法读取）。
        NeedsDriver,    // 需要驱动，当前未加载。
        Failed,         // 检查失败。
        Canceled,       // 用户取消。
        Unsupported     // 当前驱动版本不支持此项检查（能力限制，不算失败，也不算不完整）。
    };

    // HealthReason 作用：一条“需要关注”的原因代码，界面线程翻译成文字。
    enum class HealthReason : int
    {
        UnsignedProcessImage = 0, // 进程映像没有有效签名。
        HiddenFromProcessViews,   // 进程只在部分进程视图里出现。
        StartupHidden,            // 启动项只在一种系统视图里可见（隐藏项）。
        StartupImageHijack,       // 映像劫持类启动项。
        StartupUntrustedSignature,// 启动项签名不可信。
        DriverInvalidSignature,   // 已加载驱动签名无效。
        KernelRiskEntry,          // 内核深度检查发现的风险条目（原因文本取自来源）。
        StartupHiddenSuspect,     // 启动项疑似隐藏（任务 API 不返回、重定向、未登记服务等）。
        ProcessUntrustedSignature // 进程映像有签名但校验失败（损坏、证书不受信任、已吊销）。
    };

    // HealthNavigationTarget 作用：点“查看”时的去向。
    // - dockKey/pageId：页面目录登记的 Dock 键和页 id；
    // - filterId：目标页的筛选 id，目标页不支持时忽略；
    // - processId/processCreateTime100ns：进程对象的身份，非 0 时优先打开进程详情。
    struct HealthNavigationTarget
    {
        QString dockKey;
        QString pageId;
        QString filterId;
        std::uint32_t processId = 0;
        std::uint64_t processCreateTime100ns = 0;
        bool processCreateTimeKnown = false;
    };

    // HealthFinding 作用：一条需要关注的发现。
    struct HealthFinding
    {
        HealthCategory category = HealthCategory::ProcessSignature; // 所属类别。
        ks::ui::VerdictLevel level = ks::ui::VerdictLevel::Notice;  // 判定等级。
        HealthReason reason = HealthReason::UnsignedProcessImage;    // 原因代码。
        QString objectText;   // 对象：进程名(PID)、启动项名称、驱动名等原始文本。
        QString locationText; // 位置：映像路径、注册表位置等原始文本，可为空。
        QString sourceText;   // 来源原文：深度检查时为风险来源与标题，界面按原文显示。
        HealthNavigationTarget target; // 查看时的去向。
    };

    // HealthCategoryResult 作用：单个类别的检查结果，全部是数字与状态。
    struct HealthCategoryResult
    {
        HealthCategory category = HealthCategory::ProcessSignature;
        HealthState state = HealthState::NotChecked;
        int total = 0;        // 检查到的对象总数。
        int checked = 0;      // 实际完成检查的对象数（不完整时小于 total）。
        int attention = 0;    // 需要关注的数量（只含可疑与高危，计入首页结论）。
        int notice = 0;       // 提示数量（无签名进程、计划任务残留等），单独显示，不计入需要关注。
        int unverifiable = 0; // 无法检查的数量（权限受限、路径缺失）。
        // counters：类别专用计数，含义见各类别注释（如启动项：隐藏、映像劫持、签名不可信）。
        std::array<int, 4> counters{};
        // flags：类别专用状态位（如系统防护：测试签名、调试模式、内核调试器、安全启动关闭）。
        std::uint32_t flags = 0;
        bool timedOut = false;          // 是否因时间预算用尽而提前停止。
        std::uint32_t win32Error = 0;   // 失败时的原始错误码（放在文案末尾）。
    };

    // SystemProtectionFlags 作用：系统防护类别 flags 的位含义。
    enum SystemProtectionFlag : std::uint32_t
    {
        SystemProtectionTestSigning = 0x1,     // 测试签名已开启。
        SystemProtectionCiDebugMode = 0x2,     // 代码完整性调试模式已开启。
        SystemProtectionKernelDebugger = 0x4,  // 内核调试器已启用。
        SystemProtectionSecureBootOff = 0x8,   // 安全启动未开启。
        SystemProtectionHvciPolicy = 0x10,     // HVCI 策略已开启（只作信息，不算降级）。
        SystemProtectionCiQueryFailed = 0x100, // 代码完整性状态读取失败。
        SystemProtectionSecureBootUnknown = 0x200 // 安全启动状态读取失败。
    };

    // HealthCheckRequest 作用：一次体检请求（按值投递到后台线程）。
    struct HealthCheckRequest
    {
        bool runLight = true;   // 是否运行轻量检查（不需要驱动）。
        bool runDeep = false;   // 是否运行深度检查（需要驱动）。
        QString sessionBootId;  // 深度检查给风险条目打的会话身份，在界面线程预先取得。
    };

    // HealthCheckReport 作用：一次体检的完整结果。
    struct HealthCheckReport
    {
        bool ranLight = false;     // 本次是否运行了轻量检查。
        bool ranDeep = false;      // 本次是否运行了深度检查。
        bool driverAvailable = false; // 深度检查时驱动是否可用。
        bool elevated = false;     // 当前进程是否以管理员运行。
        bool canceled = false;     // 是否被用户取消。
        QDateTime finishedAt;      // 完成时间。
        qint64 elapsedMs = 0;      // 总耗时毫秒。
        std::array<HealthCategoryResult, kHealthCategoryCount> categories{}; // 按类别索引。
        QVector<HealthFinding> findings; // 需要关注的发现，按严重度排序。
    };

    // CategoryIndex 作用：类别转数组下标。
    inline int CategoryIndex(const HealthCategory category)
    {
        return static_cast<int>(category);
    }
}
