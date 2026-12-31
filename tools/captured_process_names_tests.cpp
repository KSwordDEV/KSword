#include "captured_process_names_tests.h"
#include "../shared/evidence/ApiMonitorClue.h"

#include <algorithm>
#include <cstdio>
#include <iterator>

namespace
{
    namespace evidence = Ksword::Evidence; // 直接调用生产冻结资料与同包创建资料读取接口。
    namespace monitor = ks::winapi_monitor; // 合成固定ABI包，不使用任何采集或控制接口。
    using Json = evidence::JsonValue; // 用生产JSON值构造内存夹具。
    constexpr std::uint32_t kParentPid = 4201; // 合成父进程编号，不对应现场目标。
    constexpr std::uint32_t kChildPid = 4202; // 同一次创建返回的合成子进程编号。
    constexpr std::uint64_t kParentCreation = 1000; // 父进程的冻结创建代次。
    constexpr std::uint64_t kChildCreation = 2000; // 子进程的冻结创建代次。

    // 输入判据与短标签，累计所有失败；无异常、文件写入或产品调用。
    struct Checks
    {
        unsigned count = 0; // 已执行的断言数量。
        unsigned failures = 0; // 未通过的断言数量，不让首错掩盖独立判据。

        void Check(bool passed, const char* label)
        {
            ++count;
            if (!passed)
            {
                ++failures;
                std::fprintf(stderr, "FAIL names-only %s\n", label);
            }
        }
    };

    // 输入合成强身份与已冻结路径，经正式写侧序列化产生单个映像对象。
    Json Image(std::uint32_t pid, std::uint64_t creation, const char* path)
    {
        evidence::CapturedProcessImage image; // 只在内存中建立的资料，不查询PID或磁盘。
        image.pid = pid;
        image.creationFileTime = creation;
        image.imagePath = path;
        image.name = "not-the-path-name.exe"; // 故意不可信；读侧必须从路径末段提名。
        return evidence::CapturedProcessImageDocument(image);
    }

    // 输入累计器，检查共享映像读取的强身份、路径与旧启动资料回退规则。
    void CheckRecordedNames(Checks& checks)
    {
        const auto image = Image(kParentPid, kParentCreation, R"(C:\frozen\parent.exe)"); // 已采父映像。
        const auto matched = evidence::ReadCapturedProcessImage(image, kParentPid, kParentCreation); // 同代读取。
        checks.Check(matched && matched->pid == kParentPid && matched->creationFileTime == kParentCreation &&
            matched->imagePath == R"(C:\frozen\parent.exe)" && matched->name == "parent.exe", "same strong instance");
        checks.Check(!evidence::ReadCapturedProcessImage(image, kChildPid, kParentCreation), "wrong pid");
        checks.Check(!evidence::ReadCapturedProcessImage(image, kParentPid, kChildCreation), "wrong creation");
        checks.Check(!evidence::ReadCapturedProcessImage(Json::makeNull(), kParentPid, kParentCreation), "null image");

        // 路径是原样冻结值；只截取最后一级，不解析命令行，也不访问路径。
        checks.Check(evidence::CapturedImageName(R"(C:\saved\one.exe)") == "one.exe", "backslash basename");
        checks.Check(evidence::CapturedImageName("saved/sub/two.exe") == "two.exe", "slash basename");
        checks.Check(evidence::CapturedImageName("three.exe") == "three.exe", "bare basename");
        checks.Check(evidence::CapturedImageName("saved/").empty(), "empty basename");

        // 同一冻结启动快照可兼容缺省或null；显式非null坏对象绝不能绕过强身份。
        const auto startup = [&](const Json* processImage) {
            evidence::JsonObject fields{{"pid", Json::makeUInt(kParentPid)},
                {"creationFileTime", Json::makeString(std::to_string(kParentCreation))},
                {"executable", Json::makeString(R"(C:\saved\startup.exe)")}}; // 同快照旧字段。
            if (processImage)
            {
                fields.emplace_back("processImage", *processImage);
            }
            return Json::makeObject(std::move(fields));
        }; // 输入可选映像对象地址，输出独立的旧式启动快照值。
        const auto nullImage = Json::makeNull(); // 新字段明确无资料时允许旧已冻结值回退。
        const auto fallback = evidence::ReadRecordedProcessImage(startup(&nullImage), kParentPid, kParentCreation); // null兼容结果。
        const auto legacy = evidence::ReadRecordedProcessImage(startup(nullptr), kParentPid, kParentCreation); // 缺字段旧档结果。
        checks.Check(fallback && fallback->name == "startup.exe", "null image falls back to frozen executable");
        checks.Check(legacy && legacy->name == "startup.exe", "absent image legacy executable");
        checks.Check(!evidence::ReadRecordedProcessImage(startup(&nullImage), kChildPid, kParentCreation),
            "fallback rejects wrong pid");
        checks.Check(!evidence::ReadRecordedProcessImage(startup(&nullImage), kParentPid, kChildCreation),
            "fallback rejects wrong creation");

        const auto wrongPid = Image(kChildPid, kParentCreation, "wrong-pid.exe"); // 非null但属于另一PID。
        const auto wrongCreation = Image(kParentPid, kChildCreation, "wrong-generation.exe"); // 同PID另一代。
        const auto malformed = Json::makeObject({}); // 非null缺字段，不能悄悄采用executable。
        checks.Check(!evidence::ReadRecordedProcessImage(startup(&wrongPid), kParentPid, kParentCreation),
            "nonnull wrong pid forbids fallback");
        checks.Check(!evidence::ReadRecordedProcessImage(startup(&wrongCreation), kParentPid, kParentCreation),
            "nonnull wrong creation forbids fallback");
        checks.Check(!evidence::ReadRecordedProcessImage(startup(&malformed), kParentPid, kParentCreation),
            "nonnull malformed image forbids fallback");
    }

    // 输入累计器，仅构造内存中的CreateProcessW成功返回包和APC1尾记，检查子身份隔离。
    void CheckCreatedNames(Checks& checks)
    {
        monitor::ApiMonitorEventPacket packet{}; // 同包的父身份与返回标记，绝不发往产品。
        packet.pid = kParentPid;
        packet.category = static_cast<std::uint32_t>(monitor::EventCategory::Process);
        packet.hookKind = static_cast<std::uint32_t>(monitor::HookKind::Strong);
        packet.snapshotIndex = monitor::kApiCallReturnValueMarker;
        packet.hookAddress = 1;
        constexpr wchar_t api[] = L"CreateProcessW"; // 正式读取器要求的精确导出名。
        constexpr wchar_t module[] = L"KernelBase.dll"; // 已有Win32创建模块族。
        std::copy_n(api, std::size(api), packet.apiName);
        std::copy_n(module, std::size(module), packet.moduleName);

        evidence::ApiProcessCreateFieldsV1 fields; // 同次返回观察，不用父身份填充目标字段。
        fields.flags = evidence::ApiProcessCreateActorIdentity | evidence::ApiProcessCreateTargetIdentity;
        fields.actorCreationFileTime = kParentCreation;
        fields.targetPid = kChildPid;
        fields.targetCreationFileTime = kChildCreation;
        evidence::StoreApiProcessCreateFields(packet, fields);
        checks.Check(evidence::ReadApiProcessCreateFields(packet).has_value(), "valid synthetic APC1 packet");

        const auto parent = Image(kParentPid, kParentCreation, "parent.exe"); // 调用方独立资料。
        const auto child = Image(kChildPid, kChildCreation, R"(C:\saved\child.exe)"); // 目标独立资料。
        const auto metadata = [&](const Json* target) {
            evidence::JsonObject value{{"processImage", parent}}; // 父资料始终保留，防止误借。
            if (target)
            {
                value.emplace_back("targetProcessImage", *target);
            }
            return Json::makeObject(std::move(value));
        }; // 输入可选目标映像地址，输出仅在内存使用的同包元数据。
        const auto target = evidence::ReadApiCreatedProcessImage(metadata(&child), packet); // 同尾记强实例读取。
        checks.Check(target && target->pid == kChildPid && target->creationFileTime == kChildCreation &&
            target->name == "child.exe", "target uses same-packet child identity");
        checks.Check(!evidence::ReadApiCreatedProcessImage(metadata(&parent), packet), "target cannot borrow parent image");
        checks.Check(!evidence::ReadApiCreatedProcessImage(metadata(nullptr), packet), "absent target cannot borrow parent");
        const auto nullTarget = Json::makeNull(); // 旧档或明确未知的目标映像。
        checks.Check(!evidence::ReadApiCreatedProcessImage(metadata(&nullTarget), packet), "null target cannot borrow parent");
        const auto wrongCreation = Image(kChildPid, kChildCreation + 1, "reused-pid.exe"); // 子PID被另一代复用。
        checks.Check(!evidence::ReadApiCreatedProcessImage(metadata(&wrongCreation), packet), "target rejects reused pid");

        // 即使元数据有正确子名称，没有同包目标身份也不能接受；旧无APC1包同样保持未知。
        fields.flags = evidence::ApiProcessCreateActorIdentity;
        fields.targetPid = 0;
        fields.targetCreationFileTime = 0;
        evidence::StoreApiProcessCreateFields(packet, fields);
        checks.Check(!evidence::ReadApiCreatedProcessImage(metadata(&child), packet), "target identity flag required");
        fields.magic = 0;
        evidence::StoreApiProcessCreateFields(packet, fields);
        checks.Check(!evidence::ReadApiCreatedProcessImage(metadata(&child), packet), "missing APC1 stays unknown");
    }
}

// 仅由--names-only提前分支调用；不进入旧ETW控制器套件，不打开目标或创建测试文件。
int VerifyCapturedProcessNamesOnly()
{
    Checks checks; // 本次名称纯值判据的唯一累计器。
    CheckRecordedNames(checks);
    CheckCreatedNames(checks);
    std::printf("NAMES_ONLY checks=%u failures=%u\n", checks.count, checks.failures);
    return checks.failures ? 1 : 0;
}
