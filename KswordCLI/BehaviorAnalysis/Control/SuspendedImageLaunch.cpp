#include "SuspendedImageLaunch.h"
#include "../Project/ProjectStorage.h"
#include "../../../Ksword5.1/Ksword5.1/ksword/file/pe_analyzer.h"

#include <algorithm>
#include <cwchar>
#include <iterator>
#include <utility>
#include <vector>
#include <userenv.h>
#include <Wincrypt.h>

#pragma comment(lib, "Advapi32.lib")
#pragma comment(lib, "User32.lib")
#pragma comment(lib, "Userenv.lib")
#pragma comment(lib, "Crypt32.lib")

namespace ks::cli::behavior_analysis::control {
namespace {
namespace storage = Ksword::BehaviorAnalysis::ProjectStorage;
constexpr std::wstring_view kPowerShellInputVariable = L"KSWORD_BEHAVIOR_ANALYSIS_SCRIPT";

// 输入原生回执及启动故障，保留调试恢复责任和精确实例，不伪造clean成功。
NativeControlResult Failed(NativeControlResult state, const char* stage, DWORD error)
{
    state.stage = stage;
    state.win32Error = error;
    if (state.status != NativeControlStatus::RecoveryRequired)
    {
        state.status = NativeControlStatus::Rejected; // 原owner已有恢复失败时保留恢复状态。
    }
    state.ledgerResult = LedgerResult::InvalidEvidence;
    return state;
}

// 只接受本地绝对DOS EXE；不解释shell、URL、命令行或相对工作目录。
bool LocalExecutable(const std::wstring& path)
{
    return path.size() > 7 && path.size() < MAX_PATH &&
        ((path[0] >= L'A' && path[0] <= L'Z') || (path[0] >= L'a' && path[0] <= L'z')) &&
        path[1] == L':' && path[2] == L'\\' && path.find_last_of(L'\\') > 2 &&
        path.find(L'\0') == path.npos && path.find_first_of(L"\"\r\n:/", 2) == path.npos &&
        CompareStringOrdinal(path.data() + path.size() - 4, 4, L".exe", 4, TRUE) == CSTR_EQUAL;
}

// 与原RunAs相同，只在调用线程的临时副本启用已有权限；析构和显式结束均恢复此前线程身份。
class LaunchThreadContext final {
public:
    DWORD Prepare(HANDLE processToken)
    {
        HANDLE previous = nullptr; // 保存原模拟上下文，包括原本没有线程令牌的情况。
        if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY | TOKEN_IMPERSONATE, TRUE, &previous))
        {
            previous_ = storage::Handle(previous);
        }
        else if (const auto error = GetLastError(); error != ERROR_NO_TOKEN)
        {
            return error;
        }
        HANDLE local = nullptr; // 不对进程令牌或选定的普通目标令牌开启权限。
        if (!DuplicateTokenEx(processToken, TOKEN_QUERY | TOKEN_ADJUST_PRIVILEGES | TOKEN_IMPERSONATE,
            nullptr, SecurityImpersonation, TokenImpersonation, &local))
        {
            return GetLastError();
        }
        local_ = storage::Handle(local);
        for (const auto* name : {SE_IMPERSONATE_NAME, SE_ASSIGNPRIMARYTOKEN_NAME, SE_INCREASE_QUOTA_NAME})
        {
            TOKEN_PRIVILEGES privileges{}; // 每次只请求当前调用端原本拥有的一项权限。
            privileges.PrivilegeCount = 1;
            if (!LookupPrivilegeValueW(nullptr, name, &privileges.Privileges[0].Luid))
            {
                return GetLastError();
            }
            privileges.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
            SetLastError(ERROR_SUCCESS);
            if (!AdjustTokenPrivileges(local_.get(), FALSE, &privileges, 0, nullptr, nullptr))
            {
                return GetLastError();
            }
            const auto error = GetLastError(); // 未持有的权限不会被赋予；由实际创建API报告其权限要求。
            if (error != ERROR_SUCCESS && error != ERROR_NOT_ALL_ASSIGNED)
            {
                return error;
            }
        }
        if (!SetThreadToken(nullptr, local_.get()))
        {
            return GetLastError();
        }
        changed_ = true;
        return ERROR_SUCCESS;
    }

    // 无原令牌时SetThreadToken(null)撤销临时模拟；有原令牌时原样还原，不使用RevertToSelf丢失上下文。
    DWORD Restore() noexcept
    {
        if (!changed_) return ERROR_SUCCESS;
        if (!SetThreadToken(nullptr, previous_ ? previous_.get() : nullptr)) return GetLastError();
        changed_ = false;
        return ERROR_SUCCESS;
    }

    ~LaunchThreadContext() { Restore(); } // 异常路径同样归还上下文，不更改宿主进程令牌。

private:
    storage::Handle previous_; // 原线程令牌，仅用于恢复。
    storage::Handle local_; // 自有权限副本，生命周期覆盖两种创建API。
    bool changed_ = false; // 只在成功设置线程令牌后承担恢复责任。
};

// 查询变长令牌字段；返回原API错误，字段缓冲区由调用者持有至SID读取结束。
DWORD ReadLaunchTokenData(HANDLE token, TOKEN_INFORMATION_CLASS type, std::vector<BYTE>& data)
{
    DWORD length = 0; // Windows报告该字段所需字节，不截断SID或完整性标签。
    if (!GetTokenInformation(token, type, nullptr, 0, &length) && GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        return GetLastError();
    if (!length) return ERROR_INVALID_DATA;
    data.resize(length);
    return GetTokenInformation(token, type, data.data(), length, &length) ? ERROR_SUCCESS : GetLastError();
}

// 普通身份与原RunAs保持一致：非SYSTEM、未提升、完整性不高于Medium，且属于当前交互会话。
DWORD ValidateStandardLaunchToken(HANDLE token, DWORD session)
{
    TOKEN_ELEVATION elevation{}; // TokenIsElevated=false本身不足以证明普通交互身份。
    DWORD length = 0;
    if (!GetTokenInformation(token, TokenElevation, &elevation, sizeof(elevation), &length)) return GetLastError();
    if (elevation.TokenIsElevated) return ERROR_ELEVATION_REQUIRED;
    DWORD tokenSession = 0; // 不把其它登录会话的普通令牌带入本次创建。
    if (!GetTokenInformation(token, TokenSessionId, &tokenSession, sizeof(tokenSession), &length)) return GetLastError();
    if (tokenSession != session) return ERROR_NO_SUCH_LOGON_SESSION;

    std::vector<BYTE> user; // 排除SYSTEM及服务身份，不以它们未提升的状态冒充普通用户。
    if (const auto error = ReadLaunchTokenData(token, TokenUser, user)) return error;
    const auto sid = reinterpret_cast<const TOKEN_USER*>(user.data())->User.Sid;
    if (!IsValidSid(sid)) return ERROR_INVALID_SID;
    if (IsWellKnownSid(sid, WinLocalSystemSid) || IsWellKnownSid(sid, WinLocalServiceSid) ||
        IsWellKnownSid(sid, WinNetworkServiceSid)) return ERROR_ACCESS_DENIED;
    std::vector<BYTE> label; // 沿原RunAs读取真实强制完整性等级，不猜测管理员组状态。
    if (const auto error = ReadLaunchTokenData(token, TokenIntegrityLevel, label)) return error;
    const auto integrity = reinterpret_cast<const TOKEN_MANDATORY_LABEL*>(label.data())->Label.Sid;
    if (!IsValidSid(integrity) || !*GetSidSubAuthorityCount(integrity)) return ERROR_INVALID_SID;
    const auto rid = *GetSidSubAuthority(integrity, *GetSidSubAuthorityCount(integrity) - 1);
    return rid <= SECURITY_MANDATORY_MEDIUM_RID ? ERROR_SUCCESS : ERROR_ELEVATION_REQUIRED;
}

// Linked可能仅为SecurityIdentification模拟令牌；先核验来源能力，再复制真实可创建的普通主令牌。
DWORD DuplicateStandardLaunchToken(HANDLE source, DWORD session, storage::Handle& selected)
{
    TOKEN_TYPE type{}; // 主令牌无模拟等级；模拟来源必须达到SecurityImpersonation才可接受。
    DWORD length = 0;
    if (!GetTokenInformation(source, TokenType, &type, sizeof(type), &length)) return GetLastError();
    if (type == TokenImpersonation)
    {
        SECURITY_IMPERSONATION_LEVEL level{}; // 不能通过复制TokenPrimary掩盖原来源仅可标识的限制。
        if (!GetTokenInformation(source, TokenImpersonationLevel, &level, sizeof(level), &length)) return GetLastError();
        if (level < SecurityImpersonation) return ERROR_BAD_IMPERSONATION_LEVEL;
    }
    if (const auto error = ValidateStandardLaunchToken(source, session)) return error;
    HANDLE primary = nullptr; // 与既有RunAs使用相同访问权限，确保创建API及环境初始化可使用此主令牌。
    if (!DuplicateTokenEx(source, TOKEN_ALL_ACCESS, nullptr, SecurityImpersonation, TokenPrimary, &primary))
        return GetLastError();
    storage::Handle candidate(primary); // 核验成功前不替换选定目标令牌。
    if (!GetTokenInformation(candidate.get(), TokenType, &type, sizeof(type), &length)) return GetLastError();
    if (type != TokenPrimary) return ERROR_BAD_TOKEN_TYPE;
    if (const auto error = ValidateStandardLaunchToken(candidate.get(), session)) return error;
    selected = std::move(candidate);
    return ERROR_SUCCESS;
}

// 输入当前窗口站，输出实际Shell窗口的PID；私有桌面没有Shell时只读Default，不切换桌面或焦点。
DWORD AnalysisShellProcess(DWORD& pid)
{
    pid = 0;
    if (const auto shell = GetShellWindow(); shell && GetWindowThreadProcessId(shell, &pid) && pid)
    {
        return ERROR_SUCCESS;
    }
    struct Desktop
    {
        HDESK value = nullptr; // 仅用于只读枚举，不能交给CloseHandle包装。
        // 退出本次只读枚举时释放桌面引用，不改变调用线程绑定。
        ~Desktop()
        {
            if (value)
            {
                CloseDesktop(value);
            }
        }
    } desktop; // 本次Default桌面查询引用。
    desktop.value = OpenDesktopW(L"Default", 0, FALSE, DESKTOP_ENUMERATE | DESKTOP_READOBJECTS);
    if (!desktop.value)
    {
        return GetLastError();
    }
    struct ShellWindows
    {
        DWORD pid = 0; // 同一个Explorer的Progman和任务栏窗口只登记一次。
        bool ambiguous = false; // 多个不同实例声明Shell窗口时不凭枚举顺序选择令牌。
    } windows; // 原Shell候选PID及歧义结果。
    // 仅枚举Shell的固定窗口类；context输入本次聚合值，返回TRUE继续枚举。
    const auto collect = [](HWND window, LPARAM context) -> BOOL
    {
        auto& found = *reinterpret_cast<ShellWindows*>(context); // 只读Default的真实窗口类及所属进程。
        wchar_t name[64]{}; // Shell类名固定且短，不读取其它应用标题或内容。
        if (!GetClassNameW(window, name, static_cast<int>(std::size(name))) ||
            (wcscmp(name, L"Shell_TrayWnd") != 0 && wcscmp(name, L"Progman") != 0))
        {
            return TRUE;
        }
        DWORD owner = 0; // 后续仍须核验同会话、真实系统Explorer映像及存活对象。
        if (GetWindowThreadProcessId(window, &owner) && owner)
        {
            if (found.pid && found.pid != owner)
            {
                found.ambiguous = true;
            }
            else
            {
                found.pid = owner;
            }
        }
        return TRUE;
    };
    if (!EnumDesktopWindows(desktop.value, collect, reinterpret_cast<LPARAM>(&windows)))
    {
        return GetLastError();
    }
    if (windows.ambiguous)
    {
        return ERROR_INVALID_OWNER;
    }
    if (!windows.pid)
    {
        return ERROR_NO_SUCH_LOGON_SESSION;
    }
    pid = windows.pid;
    return ERROR_SUCCESS;
}

// 从调用线程实际窗口站/桌面生成子进程位置；保留私有桌面身份，不硬编码到用户输入桌面。
DWORD AnalysisLaunchDesktop(std::wstring& selected)
{
    // 输入窗口站或桌面句柄，输出系统报告的名称；失败返回原Win32错误。
    const auto name = [](HANDLE object, std::wstring& output) -> DWORD
    {
        DWORD bytes = 0; // Windows返回包含终止符的实际宽字符串长度。
        if (!GetUserObjectInformationW(object, UOI_NAME, nullptr, 0, &bytes) && GetLastError() != ERROR_INSUFFICIENT_BUFFER)
        {
            return GetLastError();
        }
        if (bytes < sizeof(wchar_t) || bytes % sizeof(wchar_t))
        {
            return ERROR_INVALID_DATA;
        }
        std::vector<wchar_t> value(bytes / sizeof(wchar_t), L'\0'); // 保存到当前同步创建结束。
        if (!GetUserObjectInformationW(object, UOI_NAME, value.data(), bytes, &bytes))
        {
            return GetLastError();
        }
        if (value.back() != L'\0' || !value.front())
        {
            return ERROR_INVALID_DATA;
        }
        output.assign(value.data());
        return ERROR_SUCCESS;
    };
    std::wstring station, desktop; // 同一调用线程当前已绑定的位置，不打开或激活其它桌面。
    if (const auto error = name(GetProcessWindowStation(), station))
    {
        return error;
    }
    if (const auto error = name(GetThreadDesktop(GetCurrentThreadId()), desktop))
    {
        return error;
    }
    selected = station + L"\\" + desktop;
    return ERROR_SUCCESS;
}

// 从实际Shell窗口取得同会话Windows Explorer；只读取令牌，不把它隐式设为目标父进程。
DWORD ShellStandardLaunchToken(DWORD session, storage::Handle& selected)
{
    DWORD pid = 0; // 私有桌面只读同窗口站Shell，再核验原进程对象，不按同名进程猜测。
    if (const auto error = AnalysisShellProcess(pid)) return error;
    const auto rawProcess = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, pid); // 失败为null，不能交给INVALID_HANDLE_VALUE包装判断。
    if (!rawProcess) return GetLastError();
    const storage::Handle process(rawProcess);
    DWORD shellSession = 0; // Shell身份与实际映像均沿仍存活的原进程句柄核对。
    wchar_t image[MAX_PATH]{};
    DWORD imageLength = MAX_PATH;
    if (!ProcessIdToSessionId(pid, &shellSession) ||
        !QueryFullProcessImageNameW(process.get(), 0, image, &imageLength)) return GetLastError();
    wchar_t windows[MAX_PATH]{}; // Explorer必须是当前系统目录下的真实Shell。
    const auto count = GetWindowsDirectoryW(windows, MAX_PATH);
    if (!count) return GetLastError();
    if (count >= MAX_PATH) return ERROR_INSUFFICIENT_BUFFER;
    const auto expected = std::wstring(windows, count) + L"\\explorer.exe";
    if (shellSession != session || WaitForSingleObject(process.get(), 0) != WAIT_TIMEOUT ||
        CompareStringOrdinal(image, static_cast<int>(imageLength), expected.data(), static_cast<int>(expected.size()), TRUE) != CSTR_EQUAL)
        return ERROR_INVALID_OWNER;
    HANDLE token = nullptr; // 普通Shell源只需查询和复制，权限变化仅发生在调用端临时副本上。
    if (!OpenProcessToken(process.get(), TOKEN_QUERY | TOKEN_DUPLICATE, &token)) return GetLastError();
    const storage::Handle source(token);
    return DuplicateStandardLaunchToken(source.get(), session, selected);
}

// 仅调整本次子进程的内部传输选择及脚本；保留用户环境、排序和双零结尾。
std::vector<wchar_t> AnalysisEnvironment(const wchar_t* inherited, const SuspendedImageLaunchOptions& options)
{
    std::vector<wchar_t> output;
    const auto input = std::wstring(kPowerShellInputVariable) + L"=" + options.powerShellInput;
    constexpr std::wstring_view cooperativeVariable = L"KSWORD_APIMON_COOPERATIVE_SESSION_V1";
    const auto append = [&output](std::wstring_view entry)
    {
        output.insert(output.end(), entry.begin(), entry.end());
        output.push_back(L'\0');
    };
    bool inserted = options.powerShellInput.empty(); // 非脚本起点不覆盖原有用户变量。
    for (const wchar_t* cursor = inherited; *cursor; )
    {
        const std::wstring_view entry(cursor);
        const auto separator = entry.find(L'=', entry.front() == L'=' ? 1 : 0); // 保留=C:等特殊项。
        const auto name = entry.substr(0, separator);
        if (!options.inheritCooperativeSession && CompareStringOrdinal(name.data(), static_cast<int>(name.size()),
            cooperativeVariable.data(), static_cast<int>(cooperativeVariable.size()), TRUE) == CSTR_EQUAL)
        {
            cursor += entry.size() + 1;
            continue; // 显式附加发布旧传输配置，不能让Agent转而等待合作启用。
        }
        const auto order = CompareStringOrdinal(name.data(), static_cast<int>(name.size()),
            kPowerShellInputVariable.data(), static_cast<int>(kPowerShellInputVariable.size()), TRUE);
        if (!inserted && order == CSTR_GREATER_THAN)
        {
            append(input);
            inserted = true;
        }
        if (options.powerShellInput.empty() || order != CSTR_EQUAL) append(entry);
        cursor += entry.size() + 1;
    }
    if (!inserted) append(input);
    output.push_back(L'\0');
    if (output.size() == 1) output.push_back(L'\0'); // 空环境也必须双零终止。
    return output;
}

// 原worker在固定映像后调用；返回创建结果，原句柄交给启动owner承担失败清退责任。
DWORD CreateAnalysisImage(const std::wstring& path, const std::wstring& directory,
    const SuspendedImageLaunchOptions& options, PROCESS_INFORMATION& created, SuspendedImageLaunchReceipt& receipt)
{
    if (options.arguments.find(L'\0') != std::wstring::npos || options.arguments.size() + path.size() + 4 >= 32767)
    {
        return ERROR_INVALID_PARAMETER;
    }
    storage::Handle parent; // 真实Explorer父进程，覆盖属性准备和CreateProcess调用的整个生命周期。
    HANDLE parentAttribute = nullptr; // 属性值内存必须保持到CreateProcess返回，不能只放在配置分支的局部变量中。
    storage::Handle currentToken; // 当前控制端主令牌，不从Explorer隐式继承提升状态。
    storage::Handle selectedToken; // 新起点页显式选择的普通/管理员主令牌。
    STARTUPINFOEXW startup{}; // 扩展属性只在用户勾选Explorer时开启。
    startup.StartupInfo.cb = sizeof(STARTUPINFOW);
    // 指定父进程继承的句柄来自该父进程，不能把CLI的管道数值冒充Explorer的句柄。
    if (options.standardHandles && options.explorerParent)
    {
        receipt.creationStep = "standard-handles-explorer-parent-unsupported";
        return ERROR_NOT_SUPPORTED;
    }
    struct Attributes
    {
        std::vector<std::byte> storage; // 系统要求的可变长度属性缓冲区。
        LPPROC_THREAD_ATTRIBUTE_LIST list = nullptr; // 仅成功初始化后交给析构清理。
        ~Attributes() { if (list) DeleteProcThreadAttributeList(list); }
    } attributes;
    HANDLE inherited[3]{}; // 属性值内存覆盖整个同步创建及同令牌备用调用。
    if (options.standardHandles)
    {
        receipt.creationStep = "prepare-standard-handles";
        const auto& handles = *options.standardHandles;
        inherited[0] = handles.input;
        inherited[1] = handles.output;
        inherited[2] = handles.error;
        for (const auto handle : inherited)
        {
            DWORD flags = 0;
            if (!handle || handle == INVALID_HANDLE_VALUE || !GetHandleInformation(handle, &flags))
                return ERROR_INVALID_HANDLE;
            if (!(flags & HANDLE_FLAG_INHERIT) || GetFileType(handle) != FILE_TYPE_PIPE)
                return ERROR_INVALID_PARAMETER;
        }
        SIZE_T bytes = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        if (!bytes) return GetLastError();
        attributes.storage.resize(bytes);
        auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.storage.data());
        if (!InitializeProcThreadAttributeList(list, 1, 0, &bytes)) return GetLastError();
        attributes.list = list;
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
            inherited, sizeof(inherited), nullptr, nullptr)) return GetLastError();
        startup.StartupInfo.cb = sizeof(startup);
        startup.StartupInfo.dwFlags |= STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = handles.input;
        startup.StartupInfo.hStdOutput = handles.output;
        startup.StartupInfo.hStdError = handles.error;
        startup.lpAttributeList = list;
    }
    if (options.explorerParent)
    {
        receipt.creationStep = "resolve-explorer-parent"; // 此阶段失败尚未尝试任何创建API。
        DWORD parentPid = 0; // 与普通令牌选择复用同一真实Shell入口，私有桌面不触发全局切换。
        if (const auto error = AnalysisShellProcess(parentPid)) return error;
        const auto handle = OpenProcess(PROCESS_CREATE_PROCESS | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE,
            FALSE, parentPid); // 原生父进程属性必须具备PROCESS_CREATE_PROCESS权限。
        if (!handle)
        {
            return GetLastError();
        }
        parent = storage::Handle(handle);
        DWORD ownSession = 0, parentSession = 0; // 限定当前交互会话，不选择其它登录用户的Shell。
        wchar_t parentPath[MAX_PATH]{}; // 确认Shell真是Windows的Explorer映像。
        DWORD parentPathLength = MAX_PATH;
        wchar_t windows[MAX_PATH]{}; // 当前系统目录是Explorer映像的唯一来源。
        const auto windowsLength = GetWindowsDirectoryW(windows, MAX_PATH);
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &ownSession) || !ProcessIdToSessionId(parentPid, &parentSession) ||
            !QueryFullProcessImageNameW(parent.get(), 0, parentPath, &parentPathLength))
        {
            return GetLastError();
        }
        const auto expected = std::wstring(windows, windowsLength < MAX_PATH ? windowsLength : 0) + L"\\explorer.exe";
        if (!windowsLength || windowsLength >= MAX_PATH || ownSession != parentSession ||
            CompareStringOrdinal(parentPath, static_cast<int>(parentPathLength), expected.data(), static_cast<int>(expected.size()), TRUE) != CSTR_EQUAL ||
            WaitForSingleObject(parent.get(), 0) != WAIT_TIMEOUT)
        {
            return ERROR_INVALID_OWNER;
        }
        FILETIME creation{}, exit{}, kernel{}, user{}; // 父进程强实例随原生创建请求保留。
        if (!GetProcessTimes(parent.get(), &creation, &exit, &kernel, &user))
        {
            return GetLastError();
        }
        receipt.requestedParentPid = parentPid;
        receipt.parentCreationFileTime = (static_cast<std::uint64_t>(creation.dwHighDateTime) << 32) | creation.dwLowDateTime;
        SIZE_T bytes = 0; // 由Windows返回属性列表实际字节数。
        InitializeProcThreadAttributeList(nullptr, 1, 0, &bytes);
        attributes.storage.resize(bytes);
        auto* list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attributes.storage.data()); // 缓冲区归当前作用域所有。
        if (!InitializeProcThreadAttributeList(list, 1, 0, &bytes))
        {
            return GetLastError();
        }
        attributes.list = list;
        parentAttribute = parent.get(); // 属性值传HANDLE本身，而非PID或PEB字段。
        if (!UpdateProcThreadAttribute(list, 0, PROC_THREAD_ATTRIBUTE_PARENT_PROCESS,
            &parentAttribute, sizeof(parentAttribute), nullptr, nullptr))
        {
            return GetLastError();
        }
        startup.StartupInfo.cb = sizeof(startup);
        startup.lpAttributeList = list;
    }

    // 所有启动都显式选择权限：未勾管理员时主动取得普通令牌，不保留旧宿主身份继承例外。
    LaunchThreadContext context; // 仅本次同步创建生效；所有正常返回均显式检查恢复结果。
    const auto result = [&]() -> DWORD
    {
        receipt.creationStep = "OpenProcessToken-current";
        HANDLE token = nullptr; // OpenProcessToken失败不构造有效存储句柄。
        if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY | TOKEN_DUPLICATE, &token))
        {
            return GetLastError();
        }
        currentToken = storage::Handle(token);
        TOKEN_ELEVATION elevation{}; // 只使用真实令牌提升结果，不以管理员组成员资格替代。
        DWORD bytes = 0;
        receipt.creationStep = "GetTokenInformation-current-elevation";
        if (!GetTokenInformation(currentToken.get(), TokenElevation, &elevation, sizeof(elevation), &bytes))
        {
            return GetLastError();
        }
        if (options.administrator && !elevation.TokenIsElevated)
        {
            return ERROR_ELEVATION_REQUIRED;
        }
        receipt.creationStep = "prepare-launch-thread-privileges";
        if (const auto error = context.Prepare(currentToken.get())) return error;
        DWORD session = 0; // 令牌来源必须属于调用者当前交互会话，不改TokenSessionId。
        receipt.creationStep = "query-launch-session";
        if (!ProcessIdToSessionId(GetCurrentProcessId(), &session)) return GetLastError();
        HANDLE selected = currentToken.get(); // 管理员明确选中才允许使用真实已提升宿主身份。
        receipt.tokenSource = "current-process";
        bool currentStandard = false; // 只有已核验的当前普通身份才能沿CreateProcessW创建。
        if (!options.administrator)
        {
            receipt.creationStep = "validate-current-standard-token";
            currentStandard = ValidateStandardLaunchToken(currentToken.get(), session) == ERROR_SUCCESS;
            if (currentStandard)
            {
                // 与原RunAs相同取得真正普通主令牌供环境初始化；CreateProcessW仍继承同一已核验进程身份。
                if (const auto error = DuplicateStandardLaunchToken(currentToken.get(), session, selectedToken)) return error;
            }
            else
            {
                receipt.creationStep = "select-standard-linked-primary";
                TOKEN_LINKED_TOKEN linked{}; // 仅标识级Linked不会被误当成可创建普通身份。
                if (GetTokenInformation(currentToken.get(), TokenLinkedToken, &linked, sizeof(linked), &bytes))
                {
                    const storage::Handle source(linked.LinkedToken);
                    receipt.linkedTokenError = DuplicateStandardLaunchToken(source.get(), session, selectedToken);
                    if (!*receipt.linkedTokenError) receipt.tokenSource = "linked-primary";
                }
                else
                {
                    receipt.linkedTokenError = GetLastError(); // 保留Linked不可用的原原因，再选择既有Shell普通身份来源。
                }
                if (!selectedToken)
                {
                    receipt.creationStep = "select-standard-shell-primary";
                    if (const auto error = ShellStandardLaunchToken(session, selectedToken)) return error;
                    receipt.tokenSource = "interactive-shell-primary";
                }
            }
            selected = selectedToken.get();
        }
        struct Environment
        {
            LPVOID value = nullptr; // Windows按选定用户生成Unicode环境，并保留调用者自定义变量；不重复加载profile。
            ~Environment() { if (value) DestroyEnvironmentBlock(value); }
        } environment;
        receipt.creationStep = "CreateEnvironmentBlock-selected";
        if (!CreateEnvironmentBlock(&environment.value, selected, TRUE)) return GetLastError();
        std::vector<wchar_t> launchEnvironment;
        LPVOID childEnvironment = environment.value;
        if (!options.powerShellInput.empty() || !options.inheritCooperativeSession)
        {
            launchEnvironment = AnalysisEnvironment(static_cast<const wchar_t*>(environment.value), options);
            childEnvironment = launchEnvironment.data();
        }
        std::wstring desktop; // 子进程保持调用者当前桌面，自动化与救援桌面均不外溢到Default。
        receipt.creationStep = "resolve-launch-desktop";
        if (const auto error = AnalysisLaunchDesktop(desktop)) return error;
        startup.StartupInfo.lpDesktop = desktop.data();
        auto command = L"\"" + path + L"\"" + (options.arguments.empty() ? L"" : L" " + options.arguments); // 仅解释已选映像参数。
        // 原生/GUI保持专属控制台；只有CLI明确提供的三个管道端进入白名单，不继承宿主其它句柄。
        const DWORD flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT |
            (options.standardHandles ? CREATE_NO_WINDOW : CREATE_NEW_CONSOLE) |
            (attributes.list ? EXTENDED_STARTUPINFO_PRESENT : 0);
        BOOL createdOk = FALSE; // 只有成功的创建API才转交目标句柄，错误立即冻结到原回执。
        DWORD creationError = ERROR_SUCCESS; // 后续JSON或清退不能覆盖原API的LastError。
        if ((currentStandard || options.administrator) && !options.explorerParent)
        {
            receipt.creationStep = "CreateProcessW";
            createdOk = CreateProcessW(path.c_str(), command.data(), nullptr, nullptr, options.standardHandles.has_value(),
                flags, childEnvironment, directory.c_str(), &startup.StartupInfo, &created);
            creationError = createdOk ? ERROR_SUCCESS : GetLastError();
        }
        else
        {
            receipt.creationStep = "CreateProcessAsUserW";
            createdOk = CreateProcessAsUserW(selected, path.c_str(), command.data(), nullptr, nullptr, options.standardHandles.has_value(),
                flags, childEnvironment, directory.c_str(), &startup.StartupInfo, &created);
            creationError = createdOk ? ERROR_SUCCESS : GetLastError();
            receipt.createAsUserError = creationError;
        }
        if (!createdOk && receipt.createAsUserError && !options.explorerParent)
        {
            // 与既有RunAs一致：原API明确失败后，同一已核验主令牌只走一次备用API。
            // 原575等创建错误独立保留；不切回宿主提升身份，也不重复一个已成功的创建。
            // WithToken的标准三句柄复制不使用AsUser的HANDLE_LIST扩展；不能静默丢弃Explorer父属性。
            command = L"\"" + path + L"\"" + (options.arguments.empty() ? L"" : L" " + options.arguments);
            created = {}; // 只在上一次API明确失败后准备同身份fallback，不重复已成功创建或切换身份。
            receipt.creationStep = "CreateProcessWithTokenW";
            // 沿原RunAs使用交互登录已加载的配置文件；不重复LoadUserProfile或额外要求配置文件特权。
            auto tokenStartup = startup.StartupInfo;
            tokenStartup.cb = sizeof(tokenStartup);
            const auto tokenFlags = flags & ~EXTENDED_STARTUPINFO_PRESENT;
            createdOk = CreateProcessWithTokenW(selected, 0, path.c_str(), command.data(),
                tokenFlags, childEnvironment, directory.c_str(), &tokenStartup, &created);
            creationError = createdOk ? ERROR_SUCCESS : GetLastError();
            receipt.createWithTokenError = creationError;
        }
        if (!createdOk)
        {
            return creationError; // 不回退为无真实父进程的创建路径。
        }
        return ERROR_SUCCESS;
    }();
    const auto restoreError = context.Restore(); // 不把线程身份恢复失败伪装成创建成功或覆盖两API原码。
    if (restoreError)
    {
        receipt.threadContextRestoreError = restoreError;
        if (!result)
        {
            receipt.creationStep = "restore-launch-thread-token";
            // 已有挂起对象必须交给原调用方接收并清退，不能以普通创建失败路径泄漏原句柄。
            if (created.hProcess) receipt.win32Error = restoreError;
            else return restoreError;
        }
    }
    return result;
}
} // namespace

DWORD PreparePowerShellLaunch(std::wstring_view script, std::wstring& executable,
    SuspendedImageLaunchOptions& options)
{
    if (script.empty() || script.size() > 10000 || script.find(L'\0') != script.npos)
    {
        return ERROR_INVALID_PARAMETER;
    }
    wchar_t system[MAX_PATH]{};
    const auto length = GetSystemDirectoryW(system, MAX_PATH);
    if (!length || length >= MAX_PATH) return ERROR_BAD_PATHNAME;
    // WithToken命令行最多1024字符；仅编码固定短启动器，脚本长度不再放大命令行。
    // 解析原文后先删除传输键，目标创建的后续子进程不会继续继承脚本正文。
    constexpr wchar_t bootstrap[] = L"& { $kswordScript=[scriptblock]::Create($env:KSWORD_BEHAVIOR_ANALYSIS_SCRIPT);"
        L"Remove-Item Env:KSWORD_BEHAVIOR_ANALYSIS_SCRIPT;& $kswordScript }";
    const auto* bytes = reinterpret_cast<const BYTE*>(bootstrap);
    const DWORD byteCount = sizeof(bootstrap) - sizeof(wchar_t);
    DWORD encodedCount = 0;
    if (!CryptBinaryToStringW(bytes, byteCount, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &encodedCount))
    {
        return GetLastError();
    }
    std::wstring encoded(encodedCount, L'\0');
    if (!CryptBinaryToStringW(bytes, byteCount, CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, encoded.data(), &encodedCount))
    {
        return GetLastError();
    }
    encoded.resize(std::char_traits<wchar_t>::length(encoded.c_str()));
    executable = std::wstring(system, length) + L"\\WindowsPowerShell\\v1.0\\powershell.exe";
    options.arguments = L"-NoLogo -NoProfile -EncodedCommand " + encoded;
    options.powerShellInput.assign(script);
    return ERROR_SUCCESS;
}

DWORD CreateAnalysisImageSuspended(const std::wstring& executablePath, const SuspendedImageLaunchOptions& options,
    PROCESS_INFORMATION& created, SuspendedImageLaunchReceipt& receipt)
{
    created = {};
    auto path = executablePath; // 与原Start同样标准化并固定文件身份，不解释命令行或URL。
    std::replace(path.begin(), path.end(), L'/', L'\\');
    if (!LocalExecutable(path)) return ERROR_BAD_PATHNAME;
    const auto separator = path.find_last_of(L'\\');
    storage::Directory directory;
    storage::Handle file;
    auto pinned = storage::OpenRoot(path.substr(0, separator), false, false, directory);
    if (pinned)
    {
        pinned = storage::OpenReadOnlyImage(directory, std::wstring_view(path).substr(separator + 1), file);
    }
    if (!pinned) return pinned.nativeError ? pinned.nativeError : ERROR_BAD_PATHNAME;
    path = directory.path.substr(4) + L"\\" + path.substr(separator + 1);
    const auto image = ks::file::AnalyzePeFileShared(path, false);
    if (!image || !image->success || !image->isPe64 || image->machine != IMAGE_FILE_MACHINE_AMD64 ||
        !image->entryPointRva || image->entryPointRva >= image->sizeOfImage ||
        (image->subsystem != IMAGE_SUBSYSTEM_WINDOWS_GUI && image->subsystem != IMAGE_SUBSYSTEM_WINDOWS_CUI))
        return ERROR_BAD_EXE_FORMAT;
    receipt.executable = path;
    receipt.entryRva = image->entryPointRva;
    const auto error = CreateAnalysisImage(path, directory.path.substr(4), options, created, receipt);
    if (error) return error;
    receipt.createdSuspended = true; // 从成功创建起，调用方必须接收句柄并承担所有失败清退。
    receipt.pid = created.dwProcessId;
    receipt.initialThreadId = created.dwThreadId;
    FILETIME creation{}, exited{}, kernel{}, user{};
    if (GetProcessTimes(created.hProcess, &creation, &exited, &kernel, &user))
        receipt.creationFileTime = (std::uint64_t(creation.dwHighDateTime) << 32) | creation.dwLowDateTime;
    else receipt.win32Error = GetLastError(); // 已创建后错误随receipt交给原worker，句柄仍必须接收并精确清退。
    HANDLE rawToken = nullptr;
    if (!OpenProcessToken(created.hProcess, TOKEN_QUERY, &rawToken)) receipt.win32Error = GetLastError();
    else
    {
        const storage::Handle token(rawToken);
        TOKEN_ELEVATION elevation{};
        DWORD bytes = 0;
        if (!GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &bytes))
            receipt.win32Error = GetLastError();
        else
        {
            receipt.administrator = elevation.TokenIsElevated != FALSE;
            if ((options.administrator && !receipt.administrator) ||
                (!options.administrator && receipt.administrator))
                receipt.win32Error = ERROR_ELEVATION_REQUIRED;
        }
    }
    return ERROR_SUCCESS;
}

struct SuspendedImageLaunch::Impl {
    storage::Handle process; // 创建返回的精确子进程对象，失败不通过PID重新打开。
    storage::Handle thread; // 只归还原始主线程的一次挂起，不Resume到零。
    SuspendedImageLaunchReceipt receipt; // 原worker发布的启动里程碑。
    bool aborting = false; // 首次失败后只执行退出确认，不重复开始启动。
    DWORD abortError = ERROR_SUCCESS; // 终止请求失败的原始错误。

    // 初始挂起未释放时撤销本次新建目标，返回后仍由Observe确认对象退出。
    void Cancel() noexcept
    {
        if (!process || receipt.initialSuspendReleased)
        {
            return;
        }
        aborting = true;
        if (WaitForSingleObject(process.get(), 0) != WAIT_OBJECT_0 &&
            !TerminateProcess(process.get(), ERROR_PROCESS_ABORTED))
        {
            abortError = GetLastError();
        }
    }
};

// 构造时仅分配本地责任对象，实际进程创建必须显式调用Start。
SuspendedImageLaunch::SuspendedImageLaunch() : impl_(std::make_unique<Impl>())
{
}

// 正常调用方先沿原Close确认clean；异常析构仍撤销尚未释放初始挂起的自有子进程。
SuspendedImageLaunch::~SuspendedImageLaunch()
{
    impl_->Cancel();
}

// 原worker只读回执，不查询进程或将Armed推断为API就绪。
const SuspendedImageLaunchReceipt& SuspendedImageLaunch::Receipt() const noexcept
{
    return impl_->receipt;
}

// 返回CreateProcess原始对象，避免交接失败时按PID重新打开错误实例。
HANDLE SuspendedImageLaunch::ProcessHandle() const noexcept
{
    return impl_->process ? impl_->process.get() : nullptr; // 空存储句柄为INVALID_HANDLE_VALUE，借用接口统一返回null。
}

// 原会话关闭时调用；已释放初始挂起的目标继续交由原owner脱离。
void SuspendedImageLaunch::CancelUnreleased() noexcept
{
    impl_->Cancel();
}

NativeControlResult SuspendedImageLaunch::Start(NativeDebugOwner& owner, NativeBreakpointRequest request,
    const std::wstring& requestedPath, const SuspendedImageLaunchOptions& options)
{
    auto& launch = *impl_; // 仅由原调用方worker访问，不依赖UI消息循环。
    auto& receipt = launch.receipt; // 保存本轮启动边界，不复用API采集的Ready字段。
    const auto reject = [&](const char* stage, DWORD error) {
        receipt.stage = stage; // 创建前失败同样发布实际阶段，不能仍显示idle。
        receipt.win32Error = error;
        return Failed({}, stage, error);
    };
    if (receipt.createdSuspended || request.target.pid || request.privateAddress || request.writeWatchBytes ||
        request.writeWatchPointerExport || request.executePointerExport || request.waitForModule)
    {
        return reject("image-launch-invalid-request", ERROR_INVALID_PARAMETER);
    }
    auto path = requestedPath; // 文件选择器路径先标准化，再固定父目录和文件对象。
    std::replace(path.begin(), path.end(), L'/', L'\\');
    if (!LocalExecutable(path))
    {
        return reject("image-launch-absolute-exe-required", ERROR_BAD_PATHNAME);
    }
    const auto separator = path.find_last_of(L'\\'); // 目录链和文件固定句柄覆盖解析及创建。
    storage::Directory directory; // 固定整个父目录链，拒绝解析期间的目录替换。
    storage::Handle executable; // 固定实际EXE，覆盖解析和创建期间的文件身份。
    auto pinned = storage::OpenRoot(path.substr(0, separator), false, false, directory);
    if (pinned)
    {
        pinned = storage::OpenReadOnlyImage(directory, std::wstring_view(path).substr(separator + 1), executable);
    }
    if (!pinned)
    {
        return reject("image-launch-pin-image", pinned.nativeError ? pinned.nativeError : ERROR_BAD_PATHNAME);
    }
    path = directory.path.substr(4) + L"\\" + path.substr(separator + 1);
    const auto image = ks::file::AnalyzePeFileShared(path, false); // 无合作标记要求，也不解析PDB。
    if (!image || !image->success || !image->isPe64 || image->machine != IMAGE_FILE_MACHINE_AMD64 ||
        (image->subsystem != IMAGE_SUBSYSTEM_WINDOWS_GUI && image->subsystem != IMAGE_SUBSYSTEM_WINDOWS_CUI))
    {
        return reject("image-launch-amd64-exe-required", ERROR_BAD_EXE_FORMAT);
    }
    if (!request.rva && request.exportName.empty())
    {
        request.rva = image->entryPointRva; // 默认真实PE AddressOfEntryPoint，ASLR基址由owner回读。
    }
    if (request.rva && (!*request.rva || *request.rva >= image->sizeOfImage))
    {
        return reject("image-launch-entry-rva-required", ERROR_INVALID_ADDRESS);
    }
    receipt.executable = path;
    receipt.entryRva = request.rva.value_or(0);
    PROCESS_INFORMATION created{}; // 失败前不发布任何目标身份。
    const auto workingDirectory = directory.path.substr(4); // CreateProcess使用同一固定目录的普通DOS路径。
    const auto createError = CreateAnalysisImage(path, workingDirectory, options, created, receipt); // 真正的父进程和令牌由创建调用设置。
    if (createError)
    {
        return reject("image-launch-create-suspended", createError);
    }
    launch.process = storage::Handle(created.hProcess);
    launch.thread = storage::Handle(created.hThread);
    receipt.createdSuspended = true;
    receipt.pid = created.dwProcessId;
    receipt.initialThreadId = created.dwThreadId;
    // 从此任何失败都保留启动恢复责任；先撤销子进程，再让原owner排空事件。
    const auto abort = [&](NativeControlResult state, const char* stage, DWORD error) {
        receipt.stage = stage;
        receipt.win32Error = error;
        launch.Cancel();
        return Observe(Failed(std::move(state), stage, error));
    };
    if (receipt.win32Error)
    {
        return abort({}, "image-launch-thread-context-restore", receipt.win32Error); // 创建后恢复故障仍由原owner撤销精确自有对象。
    }
    HANDLE childToken = nullptr; // 在主线程仍挂起时核验实际子进程提升状态。
    if (!OpenProcessToken(launch.process.get(), TOKEN_QUERY, &childToken))
    {
        return abort({}, "image-launch-query-child-token", GetLastError());
    }
    const storage::Handle token(childToken); // 查询句柄只在本次身份核验期间持有。
    TOKEN_ELEVATION elevation{};
    DWORD tokenBytes = 0;
    if (!GetTokenInformation(token.get(), TokenElevation, &elevation, sizeof(elevation), &tokenBytes))
    {
        return abort({}, "image-launch-query-child-elevation", GetLastError());
    }
    receipt.administrator = elevation.TokenIsElevated != FALSE;
    if ((options.administrator && !receipt.administrator) ||
        (!options.administrator && receipt.administrator))
    {
        return abort({}, "image-launch-child-elevation-mismatch", ERROR_ELEVATION_REQUIRED);
    }
    FILETIME start{}, exit{}, kernel{}, user{}; // 原创建句柄提供强实例时间。
    if (!GetProcessTimes(launch.process.get(), &start, &exit, &kernel, &user))
    {
        return abort({}, "image-launch-query-creation", GetLastError());
    }
    receipt.creationFileTime = (static_cast<std::uint64_t>(start.dwHighDateTime) << 32) | start.dwLowDateTime;
    wchar_t observedPath[MAX_PATH]{}; // 用创建句柄核对实际映像，避免只凭磁盘解析或PID认为已绑定。
    DWORD observedLength = MAX_PATH;
    if (!QueryFullProcessImageNameW(launch.process.get(), 0, observedPath, &observedLength))
    {
        return abort({}, "image-launch-query-child-image", GetLastError());
    }
    if (GetProcessId(launch.process.get()) != receipt.pid ||
        CompareStringOrdinal(observedPath, static_cast<int>(observedLength), path.data(), static_cast<int>(path.size()), TRUE) != CSTR_EQUAL)
    {
        return abort({}, "image-launch-child-identity-mismatch", ERROR_INVALID_DATA);
    }
    request.target.pid = receipt.pid;
    request.target.processCreationTime = receipt.creationFileTime;
    request.modulePath = path;
    request.explicitImageAttachment = true;
    request.initialThreadId = receipt.initialThreadId; // CREATE先登记原强线程并装一次性入口INT3，原入口命中后才安装DR0。
    request.createdProcessHandle = reinterpret_cast<std::uintptr_t>(launch.process.get()); // Explorer父进程仍用真实创建对象核验，不靠父PID猜创建者。
    auto state = owner.ArmBreakpoint(request);
    const auto deadline = GetTickCount64() + 5000; // 有限等待原调试线程；初始主线程始终保持挂起。
    while (state.status != NativeControlStatus::Rejected && state.status != NativeControlStatus::RecoveryRequired &&
        (!state.attached || !state.breakpoint || state.breakpoint->state == NativeBreakpointState::Installing) &&
        GetTickCount64() < deadline)
    {
        Sleep(10);
        state = owner.Query();
    }
    if (!state.attached || state.pid != receipt.pid || state.processCreationTime != receipt.creationFileTime ||
        !state.breakpoint || state.breakpoint->requestId != request.target.requestId || state.breakpoint->state != NativeBreakpointState::Armed ||
        !state.breakpoint->address || !state.breakpoint->enrolledThreads || state.win32Error ||
        state.status == NativeControlStatus::RecoveryRequired || state.status == NativeControlStatus::Rejected)
    {
        const auto error = state.win32Error ? state.win32Error : ERROR_TIMEOUT; // 移动原快照前冻结诊断。
        return abort(std::move(state), "image-launch-arm-before-resume-failed", error);
    }
    receipt.ownerAttachedBeforeResume = true;
    receipt.breakpointArmedBeforeResume = true;
    receipt.entryRva = state.breakpoint->rva;
    const auto previous = ResumeThread(launch.thread.get()); // 仅释放创建时取得的一次责任。
    if (previous == static_cast<DWORD>(-1) || previous != 1)
    {
        return abort(std::move(state), "image-launch-initial-suspend-conflict",
            previous == static_cast<DWORD>(-1) ? GetLastError() : ERROR_INVALID_STATE);
    }
    receipt.initialSuspendReleased = true;
    receipt.stage = "image-launch-entry-armed-initial-suspend-released";
    launch.thread.reset(); // 后续暂停/继续/步进只交给原NativeDebugOwner。
    return Observe(owner.Query());
}

NativeControlResult SuspendedImageLaunch::Observe(NativeControlResult state)
{
    auto& launch = *impl_; // 每次原worker查询都确认未完成启动的真实退出状态。
    if (!state.pid)
    {
        state.pid = launch.receipt.pid;
        state.processCreationTime = launch.receipt.creationFileTime;
    }
    if (!launch.aborting)
    {
        return state;
    }
    const auto exited = WaitForSingleObject(launch.process.get(), 0); // signaled才证明自有目标已退出。
    const auto waitError = exited == WAIT_FAILED ? GetLastError() : ERROR_SUCCESS; // 读取失败不能当作正常等待。
    state.stage = launch.receipt.stage;
    state.win32Error = launch.receipt.win32Error;
    if (exited != WAIT_OBJECT_0)
    {
        state.clean = false;
        state.status = launch.abortError || waitError ? NativeControlStatus::RecoveryRequired : NativeControlStatus::ClosePending;
        if (launch.abortError || waitError)
        {
            state.stage = "image-launch-abort-failed";
            state.win32Error = launch.abortError ? launch.abortError : waitError;
        }
    }
    else if (state.clean && !state.attached)
    {
        state.status = NativeControlStatus::Rejected;
    }
    return state;
}

} // namespace ks::cli::behavior_analysis::control
