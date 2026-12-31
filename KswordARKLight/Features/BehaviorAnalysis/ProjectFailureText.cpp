#include "ProjectFailureText.h"

// 项目失败文案映射的实现：只做字符串翻译，不读文件、不改项目。

namespace Ksword::Features::BehaviorAnalysis {
namespace {

// 把 ASCII 诊断串逐字节转成宽字符串（诊断只含 ASCII）。
// 调用：AsciiToWide("notFound/replayManifest")。
// 入参 text：ASCII 文本。返回：同内容宽字符串。
std::wstring AsciiToWide(std::string_view text)
{
    std::wstring result; // 逐字节拷贝的结果。
    result.reserve(text.size());
    for (const char ch : text) {
        result.push_back(static_cast<wchar_t>(static_cast<unsigned char>(ch)));
    }
    return result;
}

// 按 Win32 错误码给出更具体的原因；返回 false 表示没有专门的说法。
// 调用：DescribeSystemError(error, description)。
// 入参 error：Win32 错误码；description：命中时覆盖 summary/advice/canRetry。
// 返回：是否命中。
bool DescribeSystemError(std::uint32_t error, ProjectFailureDescription& description)
{
    // 常见的几个 Win32 码直接说人话，其余交给项目错误类别。
    switch (error) {
    case 2:   // ERROR_FILE_NOT_FOUND
    case 3:   // ERROR_PATH_NOT_FOUND
        description.summary = L"找不到项目文件";
        description.advice = L"确认文件夹仍然存在，或重新选择项目";
        description.canRetry = false;
        return true;
    case 5:   // ERROR_ACCESS_DENIED
        description.summary = L"没有权限访问项目文件夹";
        description.advice = L"检查文件夹权限，或把项目放到有写入权限的位置";
        description.canRetry = true;
        return true;
    case 32:  // ERROR_SHARING_VIOLATION
    case 33:  // ERROR_LOCK_VIOLATION
        description.summary = L"项目文件被其它程序占用";
        description.advice = L"关闭正在使用该项目的程序后重试";
        description.canRetry = true;
        return true;
    case 112: // ERROR_DISK_FULL
        description.summary = L"磁盘空间不足";
        description.advice = L"清理磁盘空间后重试";
        description.canRetry = true;
        return true;
    default:
        return false;
    }
}

} // namespace

ProjectFailureDescription DescribeProjectFailure(std::string_view diagnostic, std::uint32_t systemError, bool creating)
{
    ProjectFailureDescription description; // 返回给调用方的三段文案。
    if (diagnostic.empty()) {
        return description;
    }

    // 诊断串前半段是项目错误类别，后半段是失败步骤；类别决定用户文案。
    const auto slash = diagnostic.find('/');                       // 类别与步骤的分隔位置。
    const std::string_view category = diagnostic.substr(0, slash); // 项目错误类别名。

    // 先按项目错误类别给出默认说法。
    if (category == "invalidArgument") {
        description.summary = creating ? L"所选位置不能用来新建项目" : L"所选文件不是行为分析项目";
        description.advice = creating ? L"请选择本地磁盘上的一个文件夹" : L"请选择包含 project.ksaproj 的项目";
        description.canRetry = false;
    } else if (category == "notFound") {
        description.summary = L"找不到项目文件";
        description.advice = L"确认文件夹仍然存在，或重新选择项目";
        description.canRetry = false;
    } else if (category == "alreadyExists") {
        description.summary = L"该文件夹里已经有项目";
        description.advice = L"改用“打开项目”，或选择一个空文件夹";
        description.canRetry = false;
    } else if (category == "alreadyOpen" || category == "writerBusy") {
        description.summary = L"项目正被其它监控或程序写入";
        description.advice = L"等待其写入完成或关闭该程序后重试";
    } else if (category == "readOnly") {
        description.summary = L"项目文件夹是只读的";
        description.advice = L"检查文件夹权限后重试";
    } else if (category == "staleRevision") {
        description.summary = L"项目在读取过程中被修改";
        description.advice = L"重试即可读取最新内容";
    } else if (category == "unsupported") {
        description.summary = L"项目格式不受支持";
        description.advice = L"请用更新版本的 KSword 打开，或选择其它项目";
        description.canRetry = false;
    } else if (category == "recoveryRequired") {
        description.summary = L"项目上次写入没有完成";
        description.advice = L"重试；仍然失败时请选择其它项目";
    } else if (category == "unsafePath") {
        description.summary = L"项目位置不安全";
        description.advice = L"请把项目放在本地磁盘的普通文件夹中，不要使用链接或网络位置";
        description.canRetry = false;
    } else if (category == "corrupt") {
        description.summary = L"项目文件已损坏";
        description.advice = L"请选择其它项目，或从备份恢复该项目";
        description.canRetry = false;
    } else if (category == "limitExceeded") {
        description.summary = L"项目内容超出可读取的上限";
        description.advice = L"请选择其它项目";
        description.canRetry = false;
    } else if (category == "ioError") {
        description.summary = creating ? L"写入项目文件失败" : L"读取项目文件失败";
        description.advice = L"检查磁盘和文件是否被占用后重试";
    } else {
        description.summary = creating ? L"新建项目失败" : L"打开项目失败";
        description.advice = L"重试，或重新选择项目";
    }

    // Win32 码更具体时覆盖默认说法（例如 ioError + 32 = 被占用）。
    DescribeSystemError(systemError, description);

    // 原始码只放在技术信息里。
    description.technical = AsciiToWide(diagnostic);
    if (systemError != 0) {
        description.technical += L"，错误 " + std::to_wstring(systemError);
    }
    return description;
}

std::wstring FormatProjectFailure(const ProjectFailureDescription& description)
{
    // 空描述返回空串，调用方据此判断“没有失败”。
    if (description.summary.empty()) {
        return {};
    }
    std::wstring text = description.summary; // 一行结果：原因在前。
    if (!description.advice.empty()) {
        text += L"：" + description.advice;
    }
    if (!description.technical.empty()) {
        text += L"（" + description.technical + L"）";
    }
    return text;
}

} // namespace Ksword::Features::BehaviorAnalysis
