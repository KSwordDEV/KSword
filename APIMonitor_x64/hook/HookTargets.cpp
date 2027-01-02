#include "pch.h"
#include "HookTargets.h"
#include <enclaveapi.h>
#include <processtopologyapi.h>
#include <memoryapi.h>
#include <realtimeapiset.h>
#include "HookEngine.h"
#include "ClipboardGuardHook.h"
#include "ClipboardGuardVTableHook.h"
#include "ClipboardGuardWin32u.h"
#include "../MonitorAgent.h"
#include "../core/MonitorPipe.h"
#include "../core/MonitorCoverage.h"
#include "../core/MonitorDiagnostics.h"
#include "../core/MonitorAsyncIo.h"
#include "ContextThunk.h"
#include "ExportCatalog.h"
#include "RawAbiSnapshot.h"
#include "HookCallStack.h"
#include "ApiInjectionObservation.h"
#include "ApiMemoryReadObservation.h"
#include "ApiContextReadObservation.h"
#include "ApiThreadSuspendObservation.h"
#include "ApiApcObservation.h"
#include "ApiContextObservation.h"
#include "ApiContextRestoreObservation.h"
#include "ApiThreadpoolObservation.h"
#include "ApiLegacyThreadpoolObservation.h"
#include "ApiVectoredHandlerObservation.h"
#include "ApiFiberObservation.h"
#include "ApiCallbackEntryDispatch.h"
#include "ApiThreadTargetObservation.h"
#include "../../shared/evidence/ApiWindowHookFields.h"
#include "ApiNativeProcessCreateObservation.h"
#include "ApiSectionMapObservation.h"
#include "ApiSectionMapReturnObservation.h"
#include "ApiMemoryLifecycleObservation.h"
#include "RegistryKeyPath.h"
#include "../../shared/evidence/ApiThreadResumeFields.h"
#include "../../shared/evidence/ApiProcessCreateFields.h"
#include "../../shared/ApiMonitorInjection.h"
#include "../../shared/ApiTransferHandoffProtocol.h"
#ifdef _M_IX86
#include "../../APIMonitor_x86/hook/EntryStubs.h"
#endif

#include <WinReg.h>
#include <atomic>
#include <map>
#include <utility>
#include <bcrypt.h>
#include <evntrace.h>
#include <evntprov.h>
#include <ncrypt.h>
#include <objbase.h>
#include <psapi.h>
#include <intrin.h>
#include <rpc.h>
#include <shellapi.h>
#include <tlhelp32.h>
#include <urlmon.h>
#include <wincrypt.h>
#include <windns.h>
#include <winhttp.h>
#include <winioctl.h>
#include <mswsock.h>
#include <wininet.h>
#include <winsvc.h>
#include <winternl.h>
#include <wintrust.h>

#ifndef NT_SUCCESS
#define NT_SUCCESS(Status) (((NTSTATUS)(Status)) >= 0)
#endif

#ifndef FSCTL_REQUEST_OPLOCK
#define FSCTL_REQUEST_OPLOCK CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 144, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif
#ifndef FSCTL_REQUEST_FILTER_OPLOCK
#define FSCTL_REQUEST_FILTER_OPLOCK CTL_CODE(FILE_DEVICE_FILE_SYSTEM, 23, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

typedef enum _KS_FILE_INFORMATION_CLASS
{
    KsFileBasicInformation = 4,
    KsFileRenameInformation = 10,
    KsFileDispositionInformation = 13,
    KsFilePositionInformation = 14,
    KsFileEndOfFileInformation = 20,
    KsFileDispositionInformationEx = 64,
    KsFileRenameInformationEx = 65
} KS_FILE_INFORMATION_CLASS;

typedef enum _KS_KEY_INFORMATION_CLASS
{
    KsKeyBasicInformation = 0,
    KsKeyNodeInformation = 1,
    KsKeyFullInformation = 2,
    KsKeyNameInformation = 3,
    KsKeyCachedInformation = 4,
    KsKeyFlagsInformation = 5,
    KsKeyVirtualizationInformation = 6,
    KsKeyHandleTagsInformation = 7,
    KsKeyTrustInformation = 8,
    KsKeyLayerInformation = 9
} KS_KEY_INFORMATION_CLASS;

typedef enum _KS_KEY_VALUE_INFORMATION_CLASS
{
    KsKeyValueBasicInformation = 0,
    KsKeyValueFullInformation = 1,
    KsKeyValuePartialInformation = 2,
    KsKeyValueFullInformationAlign64 = 3,
    KsKeyValuePartialInformationAlign64 = 4,
    KsKeyValueLayerInformation = 5
} KS_KEY_VALUE_INFORMATION_CLASS;

typedef struct _KS_CLIENT_ID
{
    HANDLE UniqueProcess;
    HANDLE UniqueThread;
} KS_CLIENT_ID, *PKS_CLIENT_ID;

struct KS_ALPC_PORT_ATTRIBUTES;
struct KS_PORT_MESSAGE;
struct KS_ALPC_MESSAGE_ATTRIBUTES;

namespace apimon
{
    namespace
    {
        using KsIoApcRoutine = VOID(NTAPI*)(PVOID, PIO_STATUS_BLOCK, ULONG);
        using HostEntPtr = hostent*;
        struct ExtensionContext;
#include "ApiMonitorDeclarations.inc"
#ifdef _M_IX86
#include "ApiMonitorStackAbi.inc"
#endif




        // 剪贴板相关的原函数指针类型定义已迁移到 hook/ClipboardGuardHook.h。




        // 剪贴板相关的 InlineHookRecord 已迁移到 hook/ClipboardGuardHook.cpp。

        std::mutex g_hookOperationMutex;
        bool g_coverageRemovalInProgress = false;

        const wchar_t* FsctlCodeToText(const ULONG fsControlCode)
        {
            switch (fsControlCode)
            {
            case FSCTL_REQUEST_OPLOCK:
                return L"FSCTL_REQUEST_OPLOCK";
            case FSCTL_REQUEST_BATCH_OPLOCK:
                return L"FSCTL_REQUEST_BATCH_OPLOCK";
            case FSCTL_REQUEST_FILTER_OPLOCK:
                return L"FSCTL_REQUEST_FILTER_OPLOCK";
            case FSCTL_OPLOCK_BREAK_ACKNOWLEDGE:
                return L"FSCTL_OPLOCK_BREAK_ACKNOWLEDGE";
            case FSCTL_OPBATCH_ACK_CLOSE_PENDING:
                return L"FSCTL_OPBATCH_ACK_CLOSE_PENDING";
            case FSCTL_OPLOCK_BREAK_NOTIFY:
                return L"FSCTL_OPLOCK_BREAK_NOTIFY";
            case FSCTL_REQUEST_OPLOCK_LEVEL_1:
                return L"FSCTL_REQUEST_OPLOCK_LEVEL_1";
            case FSCTL_REQUEST_OPLOCK_LEVEL_2:
                return L"FSCTL_REQUEST_OPLOCK_LEVEL_2";
            default:
                return L"UNKNOWN_FSCTL";
            }
        }

        // 剪贴板相关的原函数指针定义已迁移到 hook/ClipboardGuardHook.cpp。


        thread_local bool g_hookReentryGuard = false;

        class ScopedHookGuard
        {
        public:
            explicit ScopedHookGuard(const bool allowCallStack = true)
            {
                m_bypass = IsInlineHookInternalBypassActive() || g_hookReentryGuard;
                if (!m_bypass)
                {
                    g_hookReentryGuard = true;
                    if (allowCallStack && ActiveConfig().captureCallStack) CaptureHookCallStack();
                }
            }

            ~ScopedHookGuard()
            {
                if (!m_bypass)
                {
                    ClearHookCallStack();
                    g_hookReentryGuard = false;
                }
            }

            bool bypass() const
            {
                return m_bypass;
            }

        private:
            bool m_bypass = false;
        };

        using CoveragePacket = ks::winapi_monitor::ApiMonitorEventPacket;
        using CoverageState = ks::winapi_monitor::CoverageState;
        using HookKind = ks::winapi_monitor::HookKind;
        auto& g_rawCoverageObservations = *new std::unordered_map<std::wstring, CoveragePacket>;
        auto& g_removedCoverageRows = *new std::vector<CoveragePacket>;
        CoveragePacket MakeCoverageRow(const wchar_t* module, const wchar_t* api, HookKind kind,
            CoverageState state, const wchar_t* detail, const InlineHookRecord* record = nullptr);
        void CaptureRemovedRawCoverage();
        void CaptureRemovedFakeCoverage();
        void PublishConfiguredCoverage();

        struct HookBinding
        {
            const wchar_t* moduleName;                              // moduleName：导出所在模块名。
            const char* procName;                                   // procName：导出函数名。
            ks::winapi_monitor::EventCategory categoryValue;        // categoryValue：对应监控分类。
            InlineHookRecord* hookRecord;                           // hookRecord：该 API 对应的 Hook 状态记录。
            void* hookAddress;                                      // hookAddress：Hooked wrapper 函数地址。
            void** originalOut;                                     // originalOut：Trampoline 返回地址。
        };

        struct RawHookBinding
        {
            std::uint32_t apiId = 0;
            std::wstring moduleName;                                // moduleName：Raw Hook 目标模块名。
            std::string procName;                                   // procName：Raw Hook 目标导出名。
            std::wstring procNameWide;                              // procNameWide：事件上报使用的宽字符导出名。
            ks::winapi_monitor::EventCategory categoryValue = ks::winapi_monitor::EventCategory::Process; // categoryValue：按模块粗略归类。
            InlineHookRecord hookRecord{};                          // hookRecord：Raw Hook inline patch 状态。
            void* originalAddress = nullptr;                        // originalAddress：InstallInlineHook 生成的 trampoline。
            void* entryStubAddress = nullptr;                       // entryStubAddress：动态生成的通用入口 stub。
            std::wstring rawExclusionReason;                        // 当前真实配置/解析地址排除；不冒充安装或移除成功。
        };

        struct FakeSuccessRuntimeRule
        {
            std::optional<unsigned> x86StackBytes;
            std::uint32_t apiId = 0;
            std::wstring moduleName;                                // moduleName：事件上报使用的模块名。
            std::wstring installModuleName;                         // installModuleName：传给 GetModuleHandleW 的模块名，默认补齐 .dll。
            std::wstring apiName;                                   // apiName：事件上报使用的 API 名。
            std::string apiNameAnsi;                                // apiNameAnsi：传给 GetProcAddress 的 ANSI 导出名。
            std::wstring matchKey;                                  // matchKey：规范化 module!api 精确匹配键。
            ks::winapi_monitor::EventCategory categoryValue = ks::winapi_monitor::EventCategory::Process; // categoryValue：事件分类。
            FakeSuccessReturnType returnType = FakeSuccessReturnType::Scalar; // returnType：返回值模板。
            FakeSuccessLastErrorKind lastErrorKind = FakeSuccessLastErrorKind::None; // lastErrorKind：错误码写入方式。
            std::uint64_t returnValue = 0;                          // returnValue：写入 RAX 的返回值。
            std::uint32_t lastErrorValue = 0;                       // lastErrorValue：Win32/WSA 错误码。
            InlineHookRecord hookRecord{};                          // hookRecord：Fake 专用 inline patch 状态。
            void* originalAddress = nullptr;                        // originalAddress：安装时仍生成 trampoline，但 fake 路径不会跳入。
            void* entryStubAddress = nullptr;                       // entryStubAddress：动态生成的 fake return stub。
        };

        // RawBindings：
        // - 输入：无；
        // - 处理：返回进程内唯一 Raw Hook 动态绑定集合，集合本身故意泄漏到进程结束；
        // - 返回：可手动 clear 的 vector 引用。
        // - 原因：目标进程退出阶段仍可能有被 hook API 被 CRT/loader 调用，自动析构会让入口 stub 指向已释放上下文。
        std::vector<std::unique_ptr<RawHookBinding>>& RawBindings()
        {
            static auto* const bindingList = new std::vector<std::unique_ptr<RawHookBinding>>();
            return *bindingList;
        }

        // RawHookKeys：
        // - 输入：无；
        // - 处理：返回 Raw module!export 去重集合，集合本身故意泄漏到进程结束；
        // - 返回：可手动 clear 的 unordered_set 引用。
        std::unordered_set<std::wstring>& RawHookKeys()
        {
            static auto* const keySet = new std::unordered_set<std::wstring>();
            return *keySet;
        }

        // FakeSuccessRules：
        // - 输入：无；
        // - 处理：返回 Fake Success 规则集合，集合本身不参与 C++ 静态析构；
        // - 返回：可手动 clear 的 vector 引用。
        // - 原因：fake entry stub 持有 FakeSuccessRuntimeRule*，进程退出未显式 Stop 时不能让自动析构提前释放该上下文。
        std::vector<std::unique_ptr<FakeSuccessRuntimeRule>>& FakeSuccessRules()
        {
            static auto* const ruleList = new std::vector<std::unique_ptr<FakeSuccessRuntimeRule>>();
            return *ruleList;
        }

        // FakeSuccessRuleMap：
        // - 输入：无；
        // - 处理：返回 module!api 到 Fake 规则的快速索引，映射本身不参与 C++ 静态析构；
        // - 返回：可手动 clear 的 unordered_map 引用。
        std::unordered_map<std::wstring, FakeSuccessRuntimeRule*>& FakeSuccessRuleMap()
        {
            static auto* const ruleMap = new std::unordered_map<std::wstring, FakeSuccessRuntimeRule*>();
            return *ruleMap;
        }

        std::wstring ProcNameToWide(const char* procNamePointer)
        {
            if (procNamePointer == nullptr)
            {
                return std::wstring();
            }

            std::wstring wideText;
            while (*procNamePointer != '\0')
            {
                wideText.push_back(static_cast<wchar_t>(*procNamePointer));
                ++procNamePointer;
            }
            return wideText;
        }

        void AppendHookFailureText(
            std::wstring* detailTextOut,
            const HookBinding& bindingValue,
            const InlineHookInstallResult installResult,
            const std::wstring& errorText)
        {
            if (detailTextOut == nullptr)
            {
                return;
            }

            if (!detailTextOut->empty())
            {
                detailTextOut->append(L" | ");
            }

            detailTextOut->append(bindingValue.moduleName != nullptr ? bindingValue.moduleName : L"<module>");
            detailTextOut->append(L"!");
            detailTextOut->append(ProcNameToWide(bindingValue.procName));
            detailTextOut->append(
                installResult == InlineHookInstallResult::RetryableFailure
                ? L": retryable failure - "
                : L": disabled - ");
            detailTextOut->append(errorText.empty() ? L"unknown reason" : errorText);
        }

        std::wstring SafeWideText(const wchar_t* textPointer)
        {
            return textPointer != nullptr ? std::wstring(textPointer) : std::wstring();
        }

        // AnsiToWide 作用：
        // - 输入：textPointer 为可空 ANSI/系统代码页字符串；
        // - 处理：用 CP_ACP 转成宽字符串，失败时退化为逐字节扩展；
        // - 返回：用于 UI 展示的宽字符串，不抛出异常。
        std::wstring AnsiToWide(const char* const textPointer)
        {
            if (textPointer == nullptr)
            {
                return std::wstring();
            }

            const int requiredChars = ::MultiByteToWideChar(CP_ACP, 0, textPointer, -1, nullptr, 0);
            if (requiredChars > 0)
            {
                std::wstring wideText(static_cast<std::size_t>(requiredChars), L'\0');
                const int convertedChars = ::MultiByteToWideChar(
                    CP_ACP,
                    0,
                    textPointer,
                    -1,
                    wideText.data(),
                    requiredChars);
                if (convertedChars > 0 && !wideText.empty())
                {
                    wideText.resize(static_cast<std::size_t>(convertedChars - 1));
                    return wideText;
                }
            }

            std::wstring fallbackText;
            for (const unsigned char* scanPointer = reinterpret_cast<const unsigned char*>(textPointer);
                *scanPointer != '\0';
                ++scanPointer)
            {
                fallbackText.push_back(static_cast<wchar_t>(*scanPointer));
            }
            return fallbackText;
        }

        std::wstring ToLowerWide(std::wstring textValue)
        {
            std::transform(
                textValue.begin(),
                textValue.end(),
                textValue.begin(),
                [](const wchar_t ch) { return static_cast<wchar_t>(::towlower(ch)); });
            return textValue;
        }

        std::string ToLowerAnsi(std::string textValue)
        {
            std::transform(
                textValue.begin(),
                textValue.end(),
                textValue.begin(),
                [](const unsigned char ch) { return static_cast<char>(::tolower(ch)); });
            return textValue;
        }

        // MakeRawHookKey 作用：
        // - 输入：模块名和导出名；
        // - 处理：统一大小写并拼接成 module!api 键；
        // - 返回：Raw 绑定去重和强类型覆盖判断使用的稳定 key。
        std::wstring MakeRawHookKey(const std::wstring& moduleName, const std::string& procName)
        {
            return ToLowerWide(moduleName) + L"!" + ToLowerWide(AnsiToWide(procName.c_str()));
        }

        std::wstring NormalizeModuleNameForMatch(std::wstring moduleName)
        {
            moduleName = ToLowerWide(moduleName);
            if (moduleName.size() > 4 && moduleName.substr(moduleName.size() - 4) == L".dll")
            {
                moduleName.resize(moduleName.size() - 4);
            }
            return moduleName;
        }

        std::wstring MakeFakeSuccessKey(const std::wstring& moduleName, const std::wstring& apiName)
        {
            return NormalizeModuleNameForMatch(moduleName) + L"!" + ToLowerWide(apiName);
        }

        std::wstring MakeFakeSuccessKey(const std::wstring& moduleName, const std::string& apiName)
        {
            return MakeFakeSuccessKey(moduleName, AnsiToWide(apiName.c_str()));
        }

        // UnicodeStringToWide 作用：
        // - 输入：unicodePointer 为可空 UNICODE_STRING；
        // - 处理：按 Length 字节数复制 Buffer，不要求源字符串 NUL 结尾；
        // - 返回：用于 Nt* 事件详情的宽字符串。
        std::wstring UnicodeStringToWide(const UNICODE_STRING* const unicodePointer)
        {
            if (unicodePointer == nullptr
                || unicodePointer->Buffer == nullptr
                || unicodePointer->Length == 0)
            {
                return std::wstring();
            }

            return std::wstring(
                unicodePointer->Buffer,
                unicodePointer->Buffer + (unicodePointer->Length / sizeof(wchar_t)));
        }

        std::wstring HexValue(const std::uint64_t value)
        {
            wchar_t textBuffer[32] = {};
            ::swprintf_s(textBuffer, L"0x%llX", static_cast<unsigned long long>(value));
            return std::wstring(textBuffer);
        }

        std::wstring HandleText(const HANDLE handleValue)
        {
            return HexValue(reinterpret_cast<std::uint64_t>(handleValue));
        }

        // Read only the bounded visible prefix, avoiding no-access/guard pages and tagged pointers.
        template <typename Char, std::size_t kCount>
        void AppendCapturedText(wchar_t(&targetBuffer)[kCount], const Char* textPointer, std::size_t maxInputChars)
        {
            if (!textPointer || kCount == 0) return;
            std::size_t write = 0;
            while (write < kCount && targetBuffer[write]) ++write;
            if (write == kCount) { targetBuffer[kCount - 1] = 0; return; }
            bool unreadable = false;
            std::uintptr_t readableEnd = 0;
            __try {
                for (std::size_t input = 0; input < maxInputChars && write + 1 < kCount; ++input) {
                    const auto address = reinterpret_cast<std::uintptr_t>(textPointer) + input * sizeof(Char);
                    if (address < reinterpret_cast<std::uintptr_t>(textPointer) || address > UINTPTR_MAX - sizeof(Char))
                    { unreadable = true; break; }
                    if (address >= readableEnd || readableEnd - address < sizeof(Char)) {
                        MEMORY_BASIC_INFORMATION info{};
                        if (!::VirtualQuery(reinterpret_cast<void*>(address), &info, sizeof(info)) || info.State != MEM_COMMIT
                            || (info.Protect & (PAGE_NOACCESS | PAGE_GUARD))) { unreadable = true; break; }
                        readableEnd = reinterpret_cast<std::uintptr_t>(info.BaseAddress) + info.RegionSize;
                        if (readableEnd <= address || readableEnd - address < sizeof(Char)) { unreadable = true; break; }
                    }
                    const Char value = *reinterpret_cast<const Char*>(address);
                    if (!value) break;
                    if constexpr (sizeof(Char) == 1) targetBuffer[write++] = static_cast<unsigned char>(value);
                    else targetBuffer[write++] = value;
                }
            } __except (EXCEPTION_EXECUTE_HANDLER) { unreadable = true; }
            if (unreadable) {
                constexpr wchar_t marker[] = L"<unreadable>";
                for (std::size_t i = 0; marker[i] && write + 1 < kCount; ++i) targetBuffer[write++] = marker[i];
            }
            targetBuffer[write] = 0;
        }

        // AppendWideText 作用：
        // - 输入：targetBuffer 为栈上定长缓冲，textPointer 为可空宽字符串；
        // - 处理：从当前 NUL 结尾处追加最多 maxInputChars 个字符，溢出时安全截断；
        // - 返回：无返回值，调用者直接使用 targetBuffer。
        template <std::size_t kCount>
        void AppendWideText(
            wchar_t(&targetBuffer)[kCount],
            const wchar_t* textPointer,
            const std::size_t maxInputChars = static_cast<std::size_t>(-1))
        {
            AppendCapturedText(targetBuffer, textPointer, maxInputChars);
        }

        // AppendAnsiText 作用：
        // - 输入：targetBuffer 为宽字符详情缓冲，textPointer 为可空窄字符串；
        // - 处理：逐字节扩展为 wchar_t 并安全截断，避免 Hook 热路径调用堆分配转换；
        // - 返回：无返回值，目标缓冲保存尽力追加后的 NUL 结尾文本。
        template <std::size_t kCount>
        void AppendAnsiText(
            wchar_t(&targetBuffer)[kCount],
            const char* const textPointer,
            const std::size_t maxInputChars = static_cast<std::size_t>(-1))
        {
            AppendCapturedText(targetBuffer, textPointer, maxInputChars);
        }

        // AppendUnsignedText 前置声明：
        // - 输入：固定宽字符详情缓冲和无符号整数；
        // - 处理：真实实现位于下方，供前面的模板 helper 在实例化时可见；
        // - 返回：无返回值，声明本身不改变运行逻辑。
        template <std::size_t kCount>
        void AppendUnsignedText(wchar_t(&targetBuffer)[kCount], const unsigned long long value);

        // AppendHexText 前置声明：
        // - 输入：固定宽字符详情缓冲和十六进制值；
        // - 处理：解决模板两阶段查找中 AppendObjectNameText 先引用后定义的问题；
        // - 返回：无返回值，真实格式化逻辑仍由下方实现完成。
        template <std::size_t kCount>
        void AppendHexText(wchar_t(&targetBuffer)[kCount], const std::uint64_t value);

        // AppendUnicodeStringText 作用：
        // - 输入：unicodePointer 为可空 UNICODE_STRING；
        // - 处理：按 Length 限定追加，不依赖 Buffer 以 NUL 结尾；
        // - 返回：无返回值，适合 NtCreateFile/NtOpenKey 等 Nt* 详情拼接。
        template <std::size_t kCount>
        void AppendUnicodeStringText(
            wchar_t(&targetBuffer)[kCount],
            const UNICODE_STRING* const unicodePointer)
        {
            if (!unicodePointer) return;
            UNICODE_STRING value{};
            if (!ReadExportMemory(unicodePointer, &value, sizeof(value)) || (value.Length & 1) || value.Length > value.MaximumLength)
            { AppendWideText(targetBuffer, L"<unreadable>"); return; }
            AppendWideText(targetBuffer, value.Buffer, value.Length / sizeof(wchar_t));
        }

        // AppendObjectNameText 作用：
        // - 输入：objectAttributesPointer 为 Nt* OBJECT_ATTRIBUTES；
        // - 处理：追加 ObjectName 文本或句柄根提示，避免解引用其它复杂内核对象状态；
        // - 返回：无返回值，目标缓冲包含 path=<name> 或 rootHandle=<handle>。
        template <std::size_t kCount>
        void AppendObjectNameText(
            wchar_t(&targetBuffer)[kCount],
            const OBJECT_ATTRIBUTES* const objectAttributesPointer)
        {
            if (objectAttributesPointer == nullptr)
            {
                AppendWideText(targetBuffer, L"<null>");
                return;
            }

            if (objectAttributesPointer->RootDirectory != nullptr)
            {
                AppendWideText(targetBuffer, L"root=");
                AppendHexText(targetBuffer, reinterpret_cast<std::uint64_t>(objectAttributesPointer->RootDirectory));
                AppendWideText(targetBuffer, L"\\");
            }
            AppendUnicodeStringText(targetBuffer, objectAttributesPointer->ObjectName);
        }

        // AppendUnsignedText 作用：
        // - 输入：value 为要追加的无符号整数；
        // - 处理：先格式化到小栈缓冲，再追加到目标缓冲；
        // - 返回：无返回值，失败时保持已有文本并追加空串。
        template <std::size_t kCount>
        void AppendUnsignedText(wchar_t(&targetBuffer)[kCount], const unsigned long long value)
        {
            wchar_t numberBuffer[32] = {};
            (void)::swprintf_s(numberBuffer, L"%llu", value);
            AppendWideText(targetBuffer, numberBuffer);
        }

        // AppendHexText 作用：
        // - 输入：value 为要追加的指针/掩码值；
        // - 处理：格式化为 0x 前缀十六进制字符串；
        // - 返回：无返回值，目标缓冲空间不足时安全截断。
        template <std::size_t kCount>
        void AppendHexText(wchar_t(&targetBuffer)[kCount], const std::uint64_t value)
        {
            wchar_t numberBuffer[32] = {};
            (void)::swprintf_s(numberBuffer, L"0x%llX", static_cast<unsigned long long>(value));
            AppendWideText(targetBuffer, numberBuffer);
        }

        // AppendGuidText 作用：
        // - 输入：value 为 COM 类或接口标识；
        // - 处理：格式化为 {XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}，不调用 ole32；
        // - 返回：无返回值，目标缓冲空间不足时安全截断。
        template <std::size_t kCount>
        void AppendGuidText(wchar_t(&targetBuffer)[kCount], const GUID& value)
        {
            wchar_t text[48] = {};
            (void)::swprintf_s(text, L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", value.Data1, value.Data2, value.Data3,
                value.Data4[0], value.Data4[1], value.Data4[2], value.Data4[3], value.Data4[4], value.Data4[5], value.Data4[6], value.Data4[7]);
            AppendWideText(targetBuffer, text);
        }

        // AppendPrivilegeText 作用：
        // - 输入：state 为 AdjustTokenPrivileges 的新状态，可空；
        // - 处理：追加要启用的特权编号（LUID 低位，与 winnt.h 的 SE_*_PRIVILEGE 一致），用逗号分隔，最多 8 个；
        // - 返回：无返回值；禁用或移除特权的条目不写。
        template <std::size_t kCount>
        void AppendPrivilegeText(wchar_t(&targetBuffer)[kCount], const TOKEN_PRIVILEGES* const state)
        {
            DWORD written = 0; // 已写出的特权数。
            for (DWORD index = 0; state != nullptr && index < state->PrivilegeCount && index < 64 && written < 8; ++index)
            {
                const LUID_AND_ATTRIBUTES& item = state->Privileges[index]; // 当前条目。
                if ((item.Attributes & SE_PRIVILEGE_ENABLED) == 0 || item.Luid.HighPart != 0) { continue; }
                if (written++ != 0) { AppendWideText(targetBuffer, L","); }
                AppendUnsignedText(targetBuffer, item.Luid.LowPart);
            }
        }

        // AppendHttpRequestText 作用：
        // - 输入：request 为刚发送的请求句柄；winHttp 为 true 时属于 WinHTTP，否则属于 WinINet；
        //   argumentChars 为后面要追加的入口参数预留的字符数；
        // - 处理：向所属组件读取请求方法与完整网址，追加“ method=… cut=0|1 url=… end=1”；放不下时网址只写前一部分并标 cut=1；
        // - 返回：无返回值；读不到时什么都不追加，读侧按没有网址处理。
        template <std::size_t kCount>
        void AppendHttpRequestText(wchar_t(&targetBuffer)[kCount], const HINTERNET request, const bool winHttp, const std::size_t argumentChars)
        {
            wchar_t url[2084] = {};  // 网址，长度上限与 WinINet 一致。
            wchar_t method[16] = {}; // 请求方法。
            DWORD urlBytes = sizeof(url) - sizeof(wchar_t);          // 两套接口都按字节计长度。
            DWORD methodBytes = sizeof(method) - sizeof(wchar_t);
            const HMODULE module = ::GetModuleHandleW(winHttp ? L"winhttp.dll" : L"wininet.dll"); // 目标刚用过，一定已经装载。
            if (module == nullptr) { return; }
            bool known = false; // 方法与网址是否都读到。
            if (winHttp)
            {
                const auto option = reinterpret_cast<decltype(&::WinHttpQueryOption)>(::GetProcAddress(module, "WinHttpQueryOption"));
                const auto headers = reinterpret_cast<decltype(&::WinHttpQueryHeaders)>(::GetProcAddress(module, "WinHttpQueryHeaders"));
                known = option != nullptr && headers != nullptr && option(request, WINHTTP_OPTION_URL, url, &urlBytes) != FALSE &&
                    headers(request, WINHTTP_QUERY_REQUEST_METHOD | WINHTTP_QUERY_FLAG_REQUEST_HEADERS, nullptr, method, &methodBytes, nullptr) != FALSE;
            }
            else
            {
                const auto option = reinterpret_cast<decltype(&::InternetQueryOptionW)>(::GetProcAddress(module, "InternetQueryOptionW"));
                const auto headers = reinterpret_cast<decltype(&::HttpQueryInfoW)>(::GetProcAddress(module, "HttpQueryInfoW"));
                known = option != nullptr && headers != nullptr && option(request, INTERNET_OPTION_URL, url, &urlBytes) != FALSE &&
                    headers(request, HTTP_QUERY_REQUEST_METHOD | HTTP_QUERY_FLAG_REQUEST_HEADERS, method, &methodBytes, nullptr) != FALSE;
            }
            const std::size_t used = ::wcslen(targetBuffer) + ::wcslen(method) + std::size(L" method= cut=0 url= end=1") + argumentChars; // 网址以外占用的字符数。
            if (!known || url[0] == L'\0' || used + 16 > kCount) { return; }
            const bool cut = ::wcslen(url) > kCount - used; // 放不下完整网址。
            if (cut) { url[kCount - used] = L'\0'; }
            AppendWideText(targetBuffer, L" method=");
            AppendWideText(targetBuffer, method);
            AppendWideText(targetBuffer, cut ? L" cut=1 url=" : L" cut=0 url=");
            AppendWideText(targetBuffer, url);
            AppendWideText(targetBuffer, L" end=1");
        }

        // AppendSocketTypeText 作用：
        // - 输入：socketValue 为刚执行过 connect 的套接字；
        // - 处理：追加“ type=”与套接字类型（1 流式，2 数据报）；查询失败写 0；
        // - 返回：无返回值；套接字错误码由外层包装器恢复。
        template <std::size_t kCount>
        void AppendSocketTypeText(wchar_t(&targetBuffer)[kCount], const SOCKET socketValue)
        {
            int type = 0;             // 套接字类型。
            int size = sizeof(type);  // 输出长度。
            if (::getsockopt(socketValue, SOL_SOCKET, SO_TYPE, reinterpret_cast<char*>(&type), &size) != 0 || type < 0) { type = 0; }
            AppendWideText(targetBuffer, L" type=");
            AppendUnsignedText(targetBuffer, static_cast<unsigned long long>(type));
        }

        // AppendRegistryRootText 作用：
        // - 输入：rootKey 为注册表根键或普通 HKEY 句柄；
        // - 处理：常见根键输出 HKxx，普通句柄输出十六进制；
        // - 返回：无返回值，追加到调用者提供的详情缓冲。
        template <std::size_t kCount>
        void AppendRegistryRootText(wchar_t(&targetBuffer)[kCount], const HKEY rootKey)
        {
            if (rootKey == HKEY_CLASSES_ROOT) { AppendWideText(targetBuffer, L"HKCR"); return; }
            if (rootKey == HKEY_CURRENT_USER) { AppendWideText(targetBuffer, L"HKCU"); return; }
            if (rootKey == HKEY_LOCAL_MACHINE) { AppendWideText(targetBuffer, L"HKLM"); return; }
            if (rootKey == HKEY_USERS) { AppendWideText(targetBuffer, L"HKU"); return; }
            if (rootKey == HKEY_CURRENT_CONFIG) { AppendWideText(targetBuffer, L"HKCC"); return; }
            // 普通句柄现场还原成键路径；还原不了时才输出句柄值。
            wchar_t path[kRegistryKeyPathChars] = {};
            if (QueryRegistryKeyPath(rootKey, path) != 0) { AppendWideText(targetBuffer, path); return; }
            AppendHexText(targetBuffer, reinterpret_cast<std::uint64_t>(rootKey));
        }

        // AppendRegistryDataText 作用：
        // - 输入：值类型、数据指针、字节数和最多追加的字符数；
        // - 处理：字符串类型取原文，DWORD/QWORD 取十六进制，其它类型取前若干字节的十六进制；控制字符换成空格；
        // - 返回：true 表示数据完整写入，false 表示超出上限只写了前一部分或数据不可读。
        template <std::size_t kCount>
        bool AppendRegistryDataText(
            wchar_t(&targetBuffer)[kCount],
            const DWORD typeValue,
            const void* const dataPointer,
            const DWORD dataSize,
            const bool wideText,
            const std::size_t maxChars)
        {
            unsigned char bytes[256] = {}; // 数据前缀副本。
            const std::size_t count = (std::min)(static_cast<std::size_t>(dataSize), sizeof(bytes)); // 读取的字节数。
            if (count != 0 && !ReadExportMemory(dataPointer, bytes, count)) { return false; }
            wchar_t text[140] = {}; // 本次追加的文本。
            std::size_t length = 0; // 已写字符数。
            const std::size_t limit = (std::min)(maxChars, std::size(text) - 1); // 本次最多写的字符数。
            bool complete = count == dataSize; // 是否写完整。
            if (typeValue == REG_SZ || typeValue == REG_EXPAND_SZ || typeValue == REG_MULTI_SZ)
            {
                const std::size_t step = wideText ? sizeof(wchar_t) : 1; // 每个字符的字节数。
                for (std::size_t offset = 0; offset + step <= count; offset += step)
                {
                    const wchar_t value = wideText ? static_cast<wchar_t>(bytes[offset] | (bytes[offset + 1] << 8)) : bytes[offset]; // 当前字符。
                    const bool tail = offset + step * (typeValue == REG_MULTI_SZ ? 2 : 1) >= dataSize; // 结尾的 NUL 不输出。
                    if (value == 0 && (typeValue != REG_MULTI_SZ || tail)) { break; }
                    if (length == limit) { complete = false; break; }
                    text[length++] = value < 0x20 ? L' ' : value; // 多字符串的分隔 NUL 与控制字符换成空格。
                }
            }
            else if ((typeValue == REG_DWORD && dataSize == 4) || (typeValue == REG_QWORD && dataSize == 8))
            {
                unsigned long long value = 0; // 小端数值。
                for (std::size_t index = count; index-- > 0;) { value = (value << 8) | bytes[index]; }
                length = static_cast<std::size_t>((std::max)(0, ::swprintf_s(text, L"0x%llX", value)));
                if (length > limit) { return false; }
            }
            else
            {
                for (std::size_t index = 0; index < count; ++index)
                {
                    if (length + 2 > limit) { complete = false; break; }
                    constexpr wchar_t digits[] = L"0123456789ABCDEF"; // 十六进制数字。
                    text[length++] = digits[bytes[index] >> 4];
                    text[length++] = digits[bytes[index] & 15];
                }
            }
            AppendWideText(targetBuffer, text, length);
            return complete;
        }

        // AppendRegistryWriteTail 作用：
        // - 输入：键句柄与可选的写入数据；withData 为 false 时只写键路径（删除值、写入失败）；
        // - 处理：追加 " path=<键路径> cut=<0/1> data=<数据> end=1"；end=1 是完整标记，放不下时整段不写；
        // - 返回：无返回值，读侧按有没有完整标记决定是否采用。
        template <std::size_t kCount>
        void AppendRegistryWriteTail(
            wchar_t(&detailBuffer)[kCount],
            const HKEY keyHandle,
            const bool withData,
            const DWORD typeValue = REG_NONE,
            const void* const dataPointer = nullptr,
            const DWORD dataSize = 0,
            const bool wideText = true)
        {
            wchar_t path[kRegistryKeyPathChars] = {}; // 键路径。
            const std::size_t pathLength = QueryRegistryKeyPath(keyHandle, path);
            const std::size_t used = ::wcslen(detailBuffer); // 已用字符数。
            constexpr std::size_t fixedChars = 32; // " path="、" cut=0 data="、" end=1" 与结尾 NUL 的总长，留有余量。
            if (pathLength == 0 || used + pathLength + fixedChars >= kCount) { return; }
            AppendWideText(detailBuffer, L" path=");
            AppendWideText(detailBuffer, path);
            if (withData)
            {
                wchar_t data[160] = {}; // 先写到独立缓冲，才能把是否完整放在数据之前。
                const bool complete = AppendRegistryDataText(data, typeValue, dataPointer, dataSize, wideText,
                    (std::min)(kCount - used - pathLength - fixedChars, std::size_t{139}));
                AppendWideText(detailBuffer, complete ? L" cut=0 data=" : L" cut=1 data=");
                AppendWideText(detailBuffer, data);
            }
            AppendWideText(detailBuffer, L" end=1");
        }

        // BuildRegOpenDetail 作用：
        // - 输入：注册表打开 API 的关键参数；
        // - 处理：在固定栈缓冲中拼接 key/sam 详情，不触发堆分配；
        // - 返回：无返回值，detailBuffer 保存可直接发送的 NUL 结尾文本。
        template <std::size_t kCount>
        void BuildRegOpenDetail(
            wchar_t(&detailBuffer)[kCount],
            const HKEY rootKey,
            const wchar_t* const subKeyPointer,
            const REGSAM samDesired)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"key=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L"\\");
            AppendWideText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" sam=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(samDesired));
        }

        // BuildRegOpenDetailA 作用：
        // - 输入：ANSI 注册表打开 API 的根键、子键和访问掩码；
        // - 处理：根键用 HKxx/句柄表示，子键逐字节扩展为宽字符；
        // - 返回：无返回值，detailBuffer 保存可直接发送的详情文本。
        template <std::size_t kCount>
        void BuildRegOpenDetailA(
            wchar_t(&detailBuffer)[kCount],
            const HKEY rootKey,
            const char* const subKeyPointer,
            const REGSAM samDesired)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"key=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L"\\");
            AppendAnsiText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" sam=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(samDesired));
        }

        // BuildRegCreateDetail 作用：
        // - 输入：注册表创建 API 的关键参数与 disposition；
        // - 处理：只记录稳定小字段，避免在注册表锁上下文中做复杂解析；
        // - 返回：无返回值，detailBuffer 保存固定长度详情。
        template <std::size_t kCount>
        void BuildRegCreateDetail(
            wchar_t(&detailBuffer)[kCount],
            const HKEY rootKey,
            const wchar_t* const subKeyPointer,
            const DWORD optionsValue,
            const DWORD dispositionValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"key=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L"\\");
            AppendWideText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" options=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(optionsValue));
            AppendWideText(detailBuffer, L" disposition=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dispositionValue));
        }

        // BuildRegCreateDetailA 作用：
        // - 输入：ANSI 注册表创建 API 的关键参数；
        // - 处理：保持与 W 版相同字段，避免 UI 侧需要额外解析；
        // - 返回：无返回值，detailBuffer 保存固定长度摘要。
        template <std::size_t kCount>
        void BuildRegCreateDetailA(
            wchar_t(&detailBuffer)[kCount],
            const HKEY rootKey,
            const char* const subKeyPointer,
            const DWORD optionsValue,
            const DWORD dispositionValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"key=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L"\\");
            AppendAnsiText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" options=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(optionsValue));
            AppendWideText(detailBuffer, L" disposition=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dispositionValue));
        }

        // BuildRegSetValueDetail 作用：
        // - 输入：注册表写值 API 的句柄、值名、类型和数据长度；
        // - 处理：不读取 dataPointer 内容，避免触发页错误或复制敏感大数据；
        // - 返回：无返回值，detailBuffer 保存可发送的摘要文本。
        template <std::size_t kCount>
        void BuildRegSetValueDetail(
            wchar_t(&detailBuffer)[kCount],
            const HKEY keyHandle,
            const wchar_t* const valueNamePointer,
            const DWORD typeValue,
            const DWORD dataSize)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" value=");
            AppendWideText(detailBuffer, valueNamePointer);
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(typeValue));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dataSize));
        }

        // BuildRegSetValueDetailA 作用：
        // - 输入：ANSI 注册表写值 API 的句柄、值名、类型和长度；
        // - 处理：只记录值名和元数据，不复制 dataPointer；
        // - 返回：无返回值，detailBuffer 保存可发送的摘要。
        template <std::size_t kCount>
        void BuildRegSetValueDetailA(
            wchar_t(&detailBuffer)[kCount],
            const HKEY keyHandle,
            const char* const valueNamePointer,
            const DWORD typeValue,
            const DWORD dataSize)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" value=");
            AppendAnsiText(detailBuffer, valueNamePointer);
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(typeValue));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dataSize));
        }

        // BuildRegValueDetail 作用：
        // - 输入：注册表值操作常见参数；
        // - 处理：拼接 hkey/value/type/size 摘要，适用于查询、删除和枚举值；
        // - 返回：无返回值，detailBuffer 保存 NUL 结尾详情。
        template <std::size_t kCount>
        void BuildRegValueDetail(
            wchar_t(&detailBuffer)[kCount],
            const wchar_t* const prefixText,
            const HKEY keyHandle,
            const wchar_t* const valueNamePointer,
            const DWORD typeValue,
            const DWORD dataSize)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, prefixText != nullptr ? prefixText : L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" value=");
            AppendWideText(detailBuffer, valueNamePointer);
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(typeValue));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dataSize));
        }

        // BuildRegValueDetailA 作用：
        // - 输入：ANSI 注册表值操作参数；
        // - 处理：拼接 hkey/value/type/size 摘要，值名按窄字符扩展；
        // - 返回：无返回值，detailBuffer 保存 NUL 结尾文本。
        template <std::size_t kCount>
        void BuildRegValueDetailA(
            wchar_t(&detailBuffer)[kCount],
            const wchar_t* const prefixText,
            const HKEY keyHandle,
            const char* const valueNamePointer,
            const DWORD typeValue,
            const DWORD dataSize)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, prefixText != nullptr ? prefixText : L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" value=");
            AppendAnsiText(detailBuffer, valueNamePointer);
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(typeValue));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dataSize));
        }

        // BuildRegGetValueDetail 作用：
        // - 输入：RegGetValueW 的 hkey/subkey/value/flags/type/size；
        // - 处理：拼接查询来源和输出摘要，不读取返回数据内容；
        // - 返回：无返回值，detailBuffer 保存 NUL 结尾文本。
        template <std::size_t kCount>
        void BuildRegGetValueDetail(
            wchar_t(&detailBuffer)[kCount],
            const HKEY keyHandle,
            const wchar_t* const subKeyPointer,
            const wchar_t* const valueNamePointer,
            const DWORD flagsValue,
            const DWORD typeValue,
            const DWORD dataSize)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" subkey=");
            AppendWideText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" value=");
            AppendWideText(detailBuffer, valueNamePointer);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(flagsValue));
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(typeValue));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dataSize));
        }

        // BuildRegGetValueDetailA 作用：
        // - 输入：RegGetValueA 的 hkey/subkey/value/flags/type/size；
        // - 处理：字段与 W 版保持一致，字符串按 ANSI 扩展；
        // - 返回：无返回值，detailBuffer 保存 NUL 结尾文本。
        template <std::size_t kCount>
        void BuildRegGetValueDetailA(
            wchar_t(&detailBuffer)[kCount],
            const HKEY keyHandle,
            const char* const subKeyPointer,
            const char* const valueNamePointer,
            const DWORD flagsValue,
            const DWORD typeValue,
            const DWORD dataSize)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" subkey=");
            AppendAnsiText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" value=");
            AppendAnsiText(detailBuffer, valueNamePointer);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(flagsValue));
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(typeValue));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(dataSize));
        }

        // BuildRegSubKeyDetail 作用：
        // - 输入：注册表子键操作的根键、子键名和访问掩码；
        // - 处理：输出 key=<root>\<subkey> view=<sam> 的短文本；
        // - 返回：无返回值，目标缓冲空间不足时自动截断。
        template <std::size_t kCount>
        void BuildRegSubKeyDetail(
            wchar_t(&detailBuffer)[kCount],
            const HKEY rootKey,
            const wchar_t* const subKeyPointer,
            const REGSAM viewValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"key=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L"\\");
            AppendWideText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" view=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(viewValue));
        }

        // BuildRegSubKeyDetailA 作用：
        // - 输入：ANSI 子键操作的根键、子键和视图掩码；
        // - 处理：输出 key=<root>\<subkey> view=<sam>；
        // - 返回：无返回值，目标缓冲空间不足时安全截断。
        template <std::size_t kCount>
        void BuildRegSubKeyDetailA(
            wchar_t(&detailBuffer)[kCount],
            const HKEY rootKey,
            const char* const subKeyPointer,
            const REGSAM viewValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"key=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L"\\");
            AppendAnsiText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" view=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(viewValue));
        }

        // BuildRegEnumKeyDetail 作用：
        // - 输入：枚举子键结果中的索引、名称和名称长度；
        // - 处理：输出 hkey/index/name/nameLen 摘要；
        // - 返回：无返回值，失败时名称可能为空但仍保留索引。
        template <std::size_t kCount>
        void BuildRegEnumKeyDetail(
            wchar_t(&detailBuffer)[kCount],
            const HKEY keyHandle,
            const DWORD indexValue,
            const wchar_t* const namePointer,
            const DWORD nameLength)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" index=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(indexValue));
            AppendWideText(detailBuffer, L" name=");
            AppendWideText(detailBuffer, namePointer, nameLength);
            AppendWideText(detailBuffer, L" nameLen=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(nameLength));
        }

        // BuildRegEnumKeyDetailA 作用：
        // - 输入：RegEnumKeyExA 的句柄、索引、名称和名称长度；
        // - 处理：保留枚举索引和返回名称，名称按 ANSI 字节扩展；
        // - 返回：无返回值，detailBuffer 保存枚举摘要。
        template <std::size_t kCount>
        void BuildRegEnumKeyDetailA(
            wchar_t(&detailBuffer)[kCount],
            const HKEY keyHandle,
            const DWORD indexValue,
            const char* const namePointer,
            const DWORD nameLength)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" index=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(indexValue));
            AppendWideText(detailBuffer, L" name=");
            AppendAnsiText(detailBuffer, namePointer, nameLength);
            AppendWideText(detailBuffer, L" nameLen=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(nameLength));
        }

        // BuildFilePathDetailW 作用：
        // - 输入：pathPointer 为可空宽路径，其它字段为文件 API 元数据；
        // - 处理：生成 path/access/share/disposition/flags 统一摘要；
        // - 返回：无返回值，detailBuffer 保存文件事件详情。
        template <std::size_t kCount>
        void BuildFilePathDetailW(
            wchar_t(&detailBuffer)[kCount],
            const wchar_t* const pathPointer,
            const DWORD desiredAccess,
            const DWORD shareMode,
            const DWORD creationDisposition,
            const DWORD flagsAndAttributes,
            const HANDLE resultHandle)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"path=");
            AppendWideText(detailBuffer, pathPointer);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" share=");
            AppendHexText(detailBuffer, shareMode);
            AppendWideText(detailBuffer, L" disposition=");
            AppendUnsignedText(detailBuffer, creationDisposition);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsAndAttributes);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(resultHandle));
        }

        // BuildFilePathDetailA 作用：
        // - 输入：pathPointer 为可空 ANSI 路径，其它字段为文件 API 元数据；
        // - 处理：与 W 版字段保持一致，路径按 ANSI 字节扩展；
        // - 返回：无返回值，detailBuffer 保存文件事件详情。
        template <std::size_t kCount>
        void BuildFilePathDetailA(
            wchar_t(&detailBuffer)[kCount],
            const char* const pathPointer,
            const DWORD desiredAccess,
            const DWORD shareMode,
            const DWORD creationDisposition,
            const DWORD flagsAndAttributes,
            const HANDLE resultHandle)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"path=");
            AppendAnsiText(detailBuffer, pathPointer);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" share=");
            AppendHexText(detailBuffer, shareMode);
            AppendWideText(detailBuffer, L" disposition=");
            AppendUnsignedText(detailBuffer, creationDisposition);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsAndAttributes);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(resultHandle));
        }

        // BuildTwoPathDetailW 作用：
        // - 输入：sourcePointer/targetPointer 为移动、复制等双路径 API 的路径；
        // - 处理：输出 src/dst/flags 的短摘要；
        // - 返回：无返回值，detailBuffer 保存可发送文本。
        template <std::size_t kCount>
        void BuildTwoPathDetailW(
            wchar_t(&detailBuffer)[kCount],
            const wchar_t* const sourcePointer,
            const wchar_t* const targetPointer,
            const DWORD flagsValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"src=");
            AppendWideText(detailBuffer, sourcePointer);
            AppendWideText(detailBuffer, L" dst=");
            AppendWideText(detailBuffer, targetPointer);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
        }

        // BuildTwoPathDetailA 作用：
        // - 输入：sourcePointer/targetPointer 为 ANSI 双路径 API 的路径；
        // - 处理：输出 src/dst/flags，路径按窄字符扩展；
        // - 返回：无返回值，detailBuffer 保存可发送文本。
        template <std::size_t kCount>
        void BuildTwoPathDetailA(
            wchar_t(&detailBuffer)[kCount],
            const char* const sourcePointer,
            const char* const targetPointer,
            const DWORD flagsValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"src=");
            AppendAnsiText(detailBuffer, sourcePointer);
            AppendWideText(detailBuffer, L" dst=");
            AppendAnsiText(detailBuffer, targetPointer);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
        }

        // BuildSinglePathDetailW 作用：
        // - 输入：pathPointer 为可空宽路径，flagsValue 为可选参数；
        // - 处理：输出 path/flags 摘要；
        // - 返回：无返回值，detailBuffer 保存 NUL 结尾文本。
        template <std::size_t kCount>
        void BuildSinglePathDetailW(
            wchar_t(&detailBuffer)[kCount],
            const wchar_t* const pathPointer,
            const DWORD flagsValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"path=");
            AppendWideText(detailBuffer, pathPointer);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
        }

        // BuildSinglePathDetailA 作用：
        // - 输入：pathPointer 为可空 ANSI 路径，flagsValue 为可选参数；
        // - 处理：输出 path/flags 摘要，路径按窄字符扩展；
        // - 返回：无返回值，detailBuffer 保存 NUL 结尾文本。
        template <std::size_t kCount>
        void BuildSinglePathDetailA(
            wchar_t(&detailBuffer)[kCount],
            const char* const pathPointer,
            const DWORD flagsValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"path=");
            AppendAnsiText(detailBuffer, pathPointer);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
        }

        // BuildHandleTransferDetail 作用：
        // - 输入：handleValue、请求字节数、实际字节数和可选偏移；
        // - 处理：为 NtReadFile/NtWriteFile 生成统一详情；
        // - 返回：无返回值，detailBuffer 保存 NUL 结尾文本。
        template <std::size_t kCount>
        void BuildHandleTransferDetail(
            wchar_t(&detailBuffer)[kCount],
            const HANDLE handleValue,
            const unsigned long requestLength,
            const unsigned long long actualLength,
            const LARGE_INTEGER* const byteOffsetPointer, const bool actualKnown = true)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(handleValue));
            AppendWideText(detailBuffer, L" request=");
            AppendUnsignedText(detailBuffer, requestLength);
            AppendWideText(detailBuffer, L" transferred=");
            if (actualKnown) AppendUnsignedText(detailBuffer, actualLength);
            else AppendWideText(detailBuffer, L"unknown");
            if (byteOffsetPointer != nullptr)
            {
                AppendWideText(detailBuffer, L" offset=");
                AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(
                    byteOffsetPointer->QuadPart < 0 ? 0 : byteOffsetPointer->QuadPart));
            }
        }

        // 详情扩展v1：只从本次成功同步写入的原句柄查询，放不下时不发布半条路径。
        template <std::size_t kCount>
        void AppendCompletedWritePath(wchar_t(&detail)[kCount], HANDLE file)
        {
            if (::GetFileType(file) != FILE_TYPE_DISK) return;
            wchar_t path[kCount]{};
            const DWORD length = ::GetFinalPathNameByHandleW(file, path, static_cast<DWORD>(kCount), FILE_NAME_NORMALIZED | VOLUME_NAME_DOS);
            if (!length || length >= kCount) return;
            wchar_t countText[24]{};
            AppendUnsignedText(countText, length);
            wchar_t suffix[kCount]{};
            AppendWideText(suffix, L" pathChars=");
            AppendUnsignedText(suffix, length);
            AppendWideText(suffix, L" path=");
            AppendWideText(suffix, path);
            AppendWideText(suffix, L" end=1");
            if (wcslen(suffix) != 11 + wcslen(countText) + 6 + length + 6 ||
                wcslen(detail) + wcslen(suffix) >= kCount - 1) return;
            FILE_ID_INFO identity{};
            wchar_t idText[96]{};
            if (::GetFileInformationByHandleEx(file, FileIdInfo, &identity, sizeof(identity))) {
                AppendWideText(idText, L" volume=");
                AppendHexText(idText, identity.VolumeSerialNumber);
                AppendWideText(idText, L" fileId=");
                constexpr wchar_t digits[] = L"0123456789abcdef";
                for (const auto byte : identity.FileId.Identifier) {
                    const wchar_t pair[]{digits[byte >> 4], digits[byte & 15], L'\0'};
                    AppendWideText(idText, pair);
                }
                if (wcslen(detail) + wcslen(idText) + wcslen(suffix) < kCount - 1) AppendWideText(detail, idText);
            }
            AppendWideText(detail, suffix);
        }

        // BuildNtObjectPathDetail 作用：
        // - 输入：Nt* OBJECT_ATTRIBUTES 与若干掩码字段；
        // - 处理：输出 path/access/share/options/disposition；
        // - 返回：无返回值，detailBuffer 保存底层对象路径摘要。
        template <std::size_t kCount>
        void BuildNtObjectPathDetail(
            wchar_t(&detailBuffer)[kCount],
            const OBJECT_ATTRIBUTES* const objectAttributesPointer,
            const ACCESS_MASK desiredAccess,
            const ULONG shareAccess,
            const ULONG createDisposition,
            const ULONG createOptions)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"path=");
            AppendObjectNameText(detailBuffer, objectAttributesPointer);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" share=");
            AppendHexText(detailBuffer, shareAccess);
            AppendWideText(detailBuffer, L" disposition=");
            AppendUnsignedText(detailBuffer, createDisposition);
            AppendWideText(detailBuffer, L" options=");
            AppendHexText(detailBuffer, createOptions);
        }

        // BuildNtKeyValueDetail 作用：
        // - 输入：keyHandle、valueNamePointer、type/size；
        // - 处理：不读取 value 数据，仅记录名称与元数据；
        // - 返回：无返回值，detailBuffer 保存 Nt 注册表值操作摘要。
        template <std::size_t kCount>
        void BuildNtKeyValueDetail(
            wchar_t(&detailBuffer)[kCount],
            const HANDLE keyHandle,
            const UNICODE_STRING* const valueNamePointer,
            const ULONG typeValue,
            const ULONG dataSize)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" value=");
            AppendUnicodeStringText(detailBuffer, valueNamePointer);
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, typeValue);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, dataSize);
        }

        // BuildProcessHandleDetail 作用：
        // - 输入：进程句柄、访问掩码、PID 和返回句柄；
        // - 处理：统一输出 process/access/pid/handle 字段；
        // - 返回：无返回值，detailBuffer 保存进程事件摘要。
        template <std::size_t kCount>
        void BuildProcessHandleDetail(
            wchar_t(&detailBuffer)[kCount],
            const HANDLE processHandle,
            const ACCESS_MASK accessMask,
            const std::uint64_t processId,
            const HANDLE resultHandle)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"process=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(processHandle));
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, accessMask);
            AppendWideText(detailBuffer, L" pid=");
            AppendUnsignedText(detailBuffer, processId);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(resultHandle));
        }

        // BuildRemoteMemoryDetail 作用：
        // - 输入：目标进程句柄、地址、长度、保护或分配标志；
        // - 处理：为跨进程内存 API 生成稳定字段；
        // - 返回：无返回值，detailBuffer 保存内存操作摘要。
        template <std::size_t kCount>
        void BuildRemoteMemoryDetail(
            wchar_t(&detailBuffer)[kCount],
            const HANDLE processHandle,
            const void* const baseAddress,
            const std::uint64_t sizeValue,
            const ULONG firstFlags,
            const ULONG secondFlags)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"process=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(processHandle));
            AppendWideText(detailBuffer, L" base=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(baseAddress));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, sizeValue);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, firstFlags);
            AppendWideText(detailBuffer, L" protect=");
            AppendHexText(detailBuffer, secondFlags);
        }

        // SumWsaBufferLength 作用：
        // - 输入：Winsock WSABUF 数组和元素数量；
        // - 处理：累加 len 字段并防止空指针访问；
        // - 返回：总请求字节数，超过 uint64 时自然截断到 uint64 范围。
        std::uint64_t SumWsaBufferLength(const WSABUF* bufferPointer, DWORD bufferCount)
        {
            std::uint64_t totalLength = 0;
            __try { for (DWORD i = 0; bufferPointer && i < (std::min)(bufferCount, 1024UL); ++i) totalLength += bufferPointer[i].len; }
            __except (EXCEPTION_EXECUTE_HANDLER) { return 0; }
            return totalLength;
        }

        // AppendSocketAddress 作用：
        // - 输入：sockaddr 与长度；
        // - 处理：尽量用 GetNameInfoW 转成 host:port，失败时输出 <unknown>；
        // - 返回：无返回值，直接追加到 detailBuffer。
        template <std::size_t kCount>
        void AppendSocketAddress(wchar_t(&detailBuffer)[kCount], const sockaddr* const addressPointer, const int addressLength)
        {
            if (addressPointer == nullptr || addressLength <= 0)
            {
                AppendWideText(detailBuffer, L"<null>");
                return;
            }

            wchar_t hostBuffer[NI_MAXHOST] = {};
            wchar_t serviceBuffer[NI_MAXSERV] = {};
            sockaddr_storage address{};
            if (addressLength > sizeof(address)) { AppendWideText(detailBuffer, L"<unknown>"); return; }
            __try { std::memcpy(&address, addressPointer, addressLength); }
            __except (EXCEPTION_EXECUTE_HANDLER) { AppendWideText(detailBuffer, L"<unreadable>"); return; }
            const int resultValue = ::GetNameInfoW(
                reinterpret_cast<const sockaddr*>(&address),
                addressLength,
                hostBuffer,
                NI_MAXHOST,
                serviceBuffer,
                NI_MAXSERV,
                NI_NUMERICHOST | NI_NUMERICSERV);
            if (resultValue != 0)
            {
                AppendWideText(detailBuffer, L"<unknown>");
                return;
            }

            AppendWideText(detailBuffer, hostBuffer);
            AppendWideText(detailBuffer, L":");
            AppendWideText(detailBuffer, serviceBuffer);
        }

        // ResolvedAddressText 作用：把域名解析得到的地址拼成逗号分隔的短文本，相同地址只写一次。
        struct ResolvedAddressText
        {
            wchar_t text[160] = {}; // 已写出的地址；放不下时停止，不写半个地址。

            // add：追加一个地址。family 为 AF_INET 或 AF_INET6；address 为网络字节序地址。
            void add(const int family, const void* const address)
            {
                wchar_t one[INET6_ADDRSTRLEN] = {};
                if (::InetNtopW(family, address, one, std::size(one)) == nullptr) { return; }
                const std::size_t length = ::wcslen(one); // 地址长度。
                for (const wchar_t* found = ::wcsstr(text, one); found != nullptr; found = ::wcsstr(found + 1, one))
                {
                    // 前后都是分隔处才是同一个地址，11.2.3.4 里包含的 1.2.3.4 不算。
                    if ((found == text || found[-1] == L',') && (found[length] == L'\0' || found[length] == L',')) { return; }
                }
                if (::wcslen(text) + ::wcslen(one) + 2 > std::size(text)) { return; }
                if (text[0] != L'\0') { AppendWideText(text, L","); }
                AppendWideText(text, one);
            }
        };

        // ReadResolvedAddresses 作用：
        // - 输入：first 为 GetAddrInfo 系列返回的链表（宽窄两种结构布局相同，成员名一致）；
        // - 处理：在 SEH 保护下读取最多 16 个节点的 IPv4、IPv6 地址；
        // - 返回：无返回值，结果写入 output，链表不可读时保留已读到的部分。
        template <typename AddressInfo>
        void ReadResolvedAddresses(ResolvedAddressText& output, const AddressInfo* first)
        {
            __try
            {
                for (int index = 0; first != nullptr && index < 16; ++index, first = first->ai_next)
                {
                    if (first->ai_addr == nullptr) { continue; }
                    if (first->ai_family == AF_INET) { output.add(AF_INET, &reinterpret_cast<const sockaddr_in*>(first->ai_addr)->sin_addr); }
                    if (first->ai_family == AF_INET6) { output.add(AF_INET6, &reinterpret_cast<const sockaddr_in6*>(first->ai_addr)->sin6_addr); }
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }

        // ReadDnsAddresses 作用：同上，来源为 DnsQuery 返回的记录链表，只取 A 与 AAAA 记录。
        template <typename DnsRecord>
        void ReadDnsAddresses(ResolvedAddressText& output, const DnsRecord* first)
        {
            __try
            {
                for (int index = 0; first != nullptr && index < 32; ++index, first = first->pNext)
                {
                    if (first->wType == DNS_TYPE_A) { output.add(AF_INET, &first->Data.A.IpAddress); }
                    if (first->wType == DNS_TYPE_AAAA) { output.add(AF_INET6, &first->Data.AAAA.Ip6Address); }
                }
            }
            __except (EXCEPTION_EXECUTE_HANDLER) {}
        }

        // AppendResolvedAddressTail 作用：
        // - 输入：addresses 为读到的地址文本；
        // - 处理：追加 “ addresses=… end=1”。剩余空间不够时整段不写，保证前面的域名仍能完整解码；
        // - 返回：无返回值。
        template <std::size_t kCount>
        void AppendResolvedAddressTail(wchar_t(&detailBuffer)[kCount], const ResolvedAddressText& addresses)
        {
            constexpr std::size_t kReserved = 110; // 生成包装器还要追加四个入口参数。
            if (addresses.text[0] == L'\0' || ::wcslen(detailBuffer) + ::wcslen(addresses.text) + kReserved > kCount) { return; }
            AppendWideText(detailBuffer, L" addresses=");
            AppendWideText(detailBuffer, addresses.text);
            AppendWideText(detailBuffer, L" end=1");
        }

        // BuildSocketDetail 作用：
        // - 输入：socket、请求长度、实际传输长度、flags 和可选地址；
        // - 处理：生成网络事件摘要，不读取网络缓冲内容；
        // - 返回：无返回值，detailBuffer 保存可发送文本。
        template <std::size_t kCount>
        void BuildSocketDetail(
            wchar_t(&detailBuffer)[kCount],
            const wchar_t* const verbText,
            const SOCKET socketValue,
            const std::uint64_t requestLength,
            const long long transferLength,
            const DWORD flagsValue,
            const sockaddr* const addressPointer = nullptr,
            const int addressLength = 0,
            const bool transferKnown = true, const bool flagsKnown = true)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"socket=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(socketValue));
            if (verbText != nullptr && verbText[0] != L'\0')
            {
                AppendWideText(detailBuffer, L" ");
                AppendWideText(detailBuffer, verbText);
            }
            AppendWideText(detailBuffer, L" request=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(requestLength));
            AppendWideText(detailBuffer, L" transferred=");
            if (transferKnown) AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(transferLength < 0 ? 0 : transferLength));
            else AppendWideText(detailBuffer, L"unknown");
            AppendWideText(detailBuffer, L" flags=");
            if (flagsKnown) AppendHexText(detailBuffer, static_cast<std::uint64_t>(flagsValue));
            else AppendWideText(detailBuffer, L"unknown");
            if (addressPointer != nullptr)
            {
                AppendWideText(detailBuffer, L" remote=");
                AppendSocketAddress(detailBuffer, addressPointer, addressLength);
                if (verbText != nullptr && ::wcscmp(verbText, L"connect") == 0) { AppendSocketTypeText(detailBuffer, socketValue); } // 数据报套接字的 connect 不联网。
                AppendWideText(detailBuffer, L" end=1"); // 完整标记：读侧据此确认地址没有被截断。
            }
        }

        bool CategoryEnabled(const ks::winapi_monitor::EventCategory categoryValue)
        {
            const MonitorConfig& configValue = ActiveConfig();
            switch (categoryValue)
            {
            case ks::winapi_monitor::EventCategory::File:
                return configValue.enableFile;
            case ks::winapi_monitor::EventCategory::Registry:
                return configValue.enableRegistry;
            case ks::winapi_monitor::EventCategory::Network:
                return configValue.enableNetwork;
            case ks::winapi_monitor::EventCategory::Process:
                return configValue.enableProcess;
            case ks::winapi_monitor::EventCategory::Memory:
                return configValue.enableMemory;
            case ks::winapi_monitor::EventCategory::Thread:
                return configValue.enableThread;
            case ks::winapi_monitor::EventCategory::Service:
                return configValue.enableService;
            case ks::winapi_monitor::EventCategory::Security:
                return configValue.enableSecurity;
            case ks::winapi_monitor::EventCategory::Crypto:
                return configValue.enableCrypto;
            case ks::winapi_monitor::EventCategory::Com:
                return configValue.enableCom;
            case ks::winapi_monitor::EventCategory::Window:
                return configValue.enableWindow;
            case ks::winapi_monitor::EventCategory::Gui:
                return configValue.enableGui;
            case ks::winapi_monitor::EventCategory::Loader:
                // Loader hook 还承担“后加载模块补装”职责：
                // - enableLoader 控制是否上报 LoadLibrary 事件；
                // - 注册表/网络/Shell32 进程启动模块可能晚于 Agent 注入加载，因此启用这些分类时也要安装加载器 hook。
                return configValue.enableLoader || configValue.enableRegistry || configValue.enableNetwork || configValue.enableProcess
                    || configValue.enableMemory || configValue.enableThread || configValue.enableService
                    || configValue.enableSecurity || configValue.enableCrypto || configValue.enableCom || configValue.enableWindow || configValue.enableGui
                    || configValue.autoInjectChild || configValue.enableClipboard || configValue.enableRawFallback || configValue.fakeSuccessEnabled;
            case ks::winapi_monitor::EventCategory::Clipboard:
                // 剪贴板 hook 默认关闭：必须显式 enableClipboard，
                // 不能像其它分类一样落到下面的 default true，否则普通 API 监控会话
                // 会在用户没打开"剪贴板保护"时也悄悄装上剪贴板 hook。
                return configValue.enableClipboard;
            default:
                break;
            }
            return true;
        }

        std::wstring TrimDetail(const std::wstring& detailText)
        {
            const std::size_t detailLimit = std::min<std::size_t>(
                ActiveConfig().detailLimitChars,
                ks::winapi_monitor::kMaxDetailChars - 1);
            return detailText.size() > detailLimit ? detailText.substr(0, detailLimit) : detailText;
        }

        std::wstring FormatRegistryRoot(const HKEY rootKey)
        {
            if (rootKey == HKEY_CLASSES_ROOT) { return L"HKCR"; }
            if (rootKey == HKEY_CURRENT_USER) { return L"HKCU"; }
            if (rootKey == HKEY_LOCAL_MACHINE) { return L"HKLM"; }
            if (rootKey == HKEY_USERS) { return L"HKU"; }
            if (rootKey == HKEY_CURRENT_CONFIG) { return L"HKCC"; }
            return HandleText(rootKey);
        }

        std::wstring FormatSocketAddress(const sockaddr* addressPointer, const int addressLength)
        {
            if (addressPointer == nullptr || addressLength <= 0)
            {
                return L"<null>";
            }

            wchar_t hostBuffer[NI_MAXHOST] = {};
            wchar_t serviceBuffer[NI_MAXSERV] = {};
            const int resultValue = ::GetNameInfoW(
                addressPointer,
                addressLength,
                hostBuffer,
                NI_MAXHOST,
                serviceBuffer,
                NI_MAXSERV,
                NI_NUMERICHOST | NI_NUMERICSERV);
            if (resultValue != 0)
            {
                return L"<unknown>";
            }
            return std::wstring(hostBuffer) + L":" + serviceBuffer;
        }

        // SendRawEventWithStatus 作用：
        // - 输入：category/module/api/status/detail 为已格式化事件；
        // - 处理：把 NTSTATUS/HRESULT/DWORD 统一截断为协议 resultCode；
        // - 返回：SendMonitorEventRaw 的返回值。
        bool SendRawEventWithStatus(
            const ks::winapi_monitor::EventCategory categoryValue,
            const wchar_t* const moduleName,
            const wchar_t* const apiName,
            const long statusValue,
            const wchar_t* const detailText,
            const ks::winapi_monitor::EventResultKind resultKind = ks::winapi_monitor::EventResultKind::StatusCode,
            const std::uint32_t apiId = 0)
        {
            if (categoryValue == ks::winapi_monitor::EventCategory::File && !ActiveConfig().enableFile) return false;
            return SendMonitorEventRaw(
                categoryValue,
                moduleName,
                apiName,
                static_cast<std::int32_t>(statusValue),
                detailText, resultKind, ks::winapi_monitor::EventKind::ApiCall, 0, apiId);
        }

        struct ApiCallClock
        {
            LARGE_INTEGER start{};
            bool valid = false;
        };

        struct ApiCallDuration
        {
            std::uint64_t ticks100ns = 0;
            bool valid = false;
        };

        // Timing calls must not change the LastError seen by the original API
        // or by its caller. A failed or backwards clock is explicitly absent.
        ApiCallClock BeginApiCallClock()
        {
            const DWORD lastError = ReadHookLastError();
            // 前后观察现在分开持guard；计时自身仍不能进入配置的Raw时钟Hook。
            ScopedInlineHookInternalBypass bypass;
            ApiCallClock clock;
            clock.valid = ::QueryPerformanceCounter(&clock.start) != FALSE;
            WriteHookLastError(lastError);
            return clock;
        }

        ApiCallDuration EndApiCallClock(const ApiCallClock& clock)
        {
            const DWORD lastError = ReadHookLastError();
            ScopedInlineHookInternalBypass bypass;
            LARGE_INTEGER end{}, frequency{};
            const bool valid = clock.valid && ::QueryPerformanceCounter(&end)
                && ::QueryPerformanceFrequency(&frequency)
                && frequency.QuadPart > 0 && end.QuadPart >= clock.start.QuadPart;
            ApiCallDuration result;
            if (valid)
            {
                const double ticks = static_cast<double>(end.QuadPart - clock.start.QuadPart)
                    * 10000000.0 / static_cast<double>(frequency.QuadPart);
                if (ticks >= 0.0 && ticks < 18446744073709551616.0)
                {
                    result.ticks100ns = static_cast<std::uint64_t>(ticks);
                    result.valid = true;
                }
            }
            WriteHookLastError(lastError);
            return result;
        }

        template<typename T>
        std::uint64_t ApiReturnBits(const T value)
        {
            static_assert(std::is_trivially_copyable_v<T> && sizeof(T) <= sizeof(std::uint64_t));
            std::uint64_t bits = 0;
            std::memcpy(&bits, &value, sizeof(value));
            return bits;
        }

        // 只保存无析构责任的原快照/计时值；原调用可以通过恢复上下文直接离开此栈帧。
        static_assert(std::is_trivially_copyable_v<ks::winapi_monitor::CallStackSnapshot> &&
            std::is_trivially_destructible_v<ks::winapi_monitor::CallStackSnapshot>);
        struct CallbackObservationFrame
        {
            ks::winapi_monitor::CallStackSnapshot stack{};
            ApiCallClock clock{};
            bool observe = false;
        };
        static_assert(std::is_trivially_copyable_v<CallbackObservationFrame> &&
            std::is_trivially_destructible_v<CallbackObservationFrame>);

        // before/after仅在各自guard内执行；call无自有guard/栈TLS/拥有型C++对象跨越。
        // 不接管未知外层：入口旁路时仍只调用原函数，返回后也不碰其TLS快照。
        template<class Before, class Call, class After>
        auto ObserveCallbackBoundary(Before before, Call call, After after) -> decltype(call())
        {
            static_assert(std::is_trivially_destructible_v<Before> &&
                std::is_trivially_destructible_v<Call> && std::is_trivially_destructible_v<After>);
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            CallbackObservationFrame frame{};
            {
                ScopedHookGuard guard;
                frame.observe = !guard.bypass();
                if (frame.observe) { frame.stack = g_currentHookStack; before(); }
            }
            frame.clock = frame.observe ? BeginApiCallClock() : ApiCallClock{};
            WriteHookWsaError(entryWsa); WriteHookLastError(entryError);
            if constexpr (std::is_void_v<decltype(call())>)
            {
                call();
                const DWORD error = ReadHookLastError();
                const int wsa = ReadHookWsaError();
                const auto duration = frame.observe ? EndApiCallClock(frame.clock) : ApiCallDuration{};
                if (frame.observe) {
                    ScopedHookGuard guard(false);
                    if (!guard.bypass()) { g_currentHookStack = frame.stack; after(duration, error, wsa); }
                }
                WriteHookWsaError(wsa); WriteHookLastError(error);
            }
            else
            {
                static_assert(std::is_trivially_copyable_v<decltype(call())> &&
                    std::is_trivially_destructible_v<decltype(call())>);
                const auto result = call();
                const DWORD error = ReadHookLastError();
                const int wsa = ReadHookWsaError();
                const auto duration = frame.observe ? EndApiCallClock(frame.clock) : ApiCallDuration{};
                if (frame.observe) {
                    ScopedHookGuard guard(false);
                    if (!guard.bypass()) { g_currentHookStack = frame.stack; after(result, duration, error, wsa); }
                }
                WriteHookWsaError(wsa); WriteHookLastError(error);
                return result;
            }
        }

        // SendRawEventWithMetrics：经原分类门禁发送一个业务包，不创建第二条结构化队列。
        // categoryValue/moduleName/apiName 标识事件；statusValue/detailText 为原状态及摘要。
        // hasReturn/returnBits 和 duration 保存原返回与耗时；apiId/operationId 保留既有身份。
        // resultKind 指明状态语义；各类可选字段仅由对应 Hook 传入，其余路径保持空指针。
        bool SendRawEventWithMetrics(const ks::winapi_monitor::EventCategory categoryValue,
            const wchar_t* moduleName, const wchar_t* apiName, const long statusValue,
            const wchar_t* detailText, const bool hasReturn, const std::uint64_t returnBits,
            const ApiCallDuration& duration, const std::uint32_t apiId = 0, const std::uint64_t operationId = 0,
            const ks::winapi_monitor::EventResultKind resultKind = ks::winapi_monitor::EventResultKind::StatusCode,
            const Ksword::Evidence::ApiInjectionFieldsV1* injectionFields = nullptr,
            const Ksword::Evidence::ApiApcFieldsV1* apcFields = nullptr,
            const Ksword::Evidence::ApiContextFieldsV1* contextFields = nullptr,
            const Ksword::Evidence::ApiSectionMapFieldsV1* sectionMapFields = nullptr,
            const Ksword::Evidence::ApiMemoryLifecycleFieldsV1* memoryFields = nullptr,
            const Ksword::Evidence::ApiThreadResumeFieldsV1* resumeFields = nullptr, // 恢复请求只追加尾参，旧 Hook 调用位置不变。
            const Ksword::Evidence::ApiProcessCreateFieldsV1* processFields = nullptr,
            const Ksword::Evidence::ApiWindowHookFieldsV1* windowHookFields = nullptr,
            const Ksword::Evidence::ApiMemoryReadFieldsV1* memoryReadFields = nullptr,
            const Ksword::Evidence::ApiContextReadFieldsV1* contextReadFields = nullptr,
            const Ksword::Evidence::ApiThreadSuspendFieldsV1* suspendFields = nullptr)
        {
            const bool windowHookResponsibility = windowHookFields &&
                (windowHookFields->flags & Ksword::Evidence::WindowHookWaitingAccepted);
            if ((!windowHookResponsibility && !CategoryEnabled(categoryValue))
                || (categoryValue == ks::winapi_monitor::EventCategory::Loader && !ActiveConfig().enableLoader)) {
                if (resumeFields) RecordResumeProducerStage(apiName && wcscmp(apiName, L"NtResumeThread") == 0,
                    Ksword::Evidence::ApiResumeProducerStage::CategoryDisabled);
                return false;
            }
            return SendMonitorEventRawWithMetrics(categoryValue, moduleName, apiName,
                static_cast<std::int32_t>(statusValue), detailText,
                hasReturn, returnBits, duration.valid, duration.ticks100ns, apiId,
                resultKind, operationId, injectionFields, apcFields, contextFields, sectionMapFields, memoryFields, resumeFields, processFields,
                nullptr, windowHookFields, memoryReadFields, contextReadFields, suspendFields);
        }

        bool SendFileEventWithReturn(const wchar_t* apiName, const long status,
            const wchar_t* detail, const HANDLE returnHandle, const ApiCallDuration& duration)
        {
            if (!ActiveConfig().enableFile) return false;
            return SendMonitorEventRawWithMetrics(ks::winapi_monitor::EventCategory::File,
                L"KernelBase", apiName, static_cast<std::int32_t>(status), detail,
                true, ApiReturnBits(returnHandle), duration.valid, duration.ticks100ns);
        }

        ks::winapi_monitor::EventCategory InferRawHookCategory(const std::wstring& moduleName, const std::string& procName);
        void EmitRawStubByte(unsigned char* codePointer, std::size_t& offsetValue, unsigned char byteValue);
        void EmitRawStubU64(unsigned char* codePointer, std::size_t& offsetValue, std::uint64_t value);

        std::string WideToAnsiExportName(const std::wstring& textValue)
        {
            // WideToAnsiExportName 作用：
            // - 输入：UI/INI 中保存的 API 导出名宽字符串；
            // - 处理：按系统代码页转成 GetProcAddress 需要的窄字符串，失败时仅保留 ASCII；
            // - 返回：可传给 GetProcAddress 的导出名，无法转换时返回空串。
            if (textValue.empty())
            {
                return std::string();
            }

            const int requiredBytes = ::WideCharToMultiByte(
                CP_ACP,
                0,
                textValue.c_str(),
                -1,
                nullptr,
                0,
                nullptr,
                nullptr);
            if (requiredBytes > 0)
            {
                std::string ansiText(static_cast<std::size_t>(requiredBytes), '\0');
                const int convertedBytes = ::WideCharToMultiByte(
                    CP_ACP,
                    0,
                    textValue.c_str(),
                    -1,
                    ansiText.data(),
                    requiredBytes,
                    nullptr,
                    nullptr);
                if (convertedBytes > 0 && !ansiText.empty())
                {
                    ansiText.resize(static_cast<std::size_t>(convertedBytes - 1));
                    return ansiText;
                }
            }

            std::string fallbackText;
            for (const wchar_t ch : textValue)
            {
                if (ch == L'\0')
                {
                    break;
                }
                if (ch < 0x20 || ch > 0x7E)
                {
                    return std::string();
                }
                fallbackText.push_back(static_cast<char>(ch));
            }
            return fallbackText;
        }

        std::wstring BuildInstallModuleName(const std::wstring& moduleName)
        {
            // BuildInstallModuleName 作用：
            // - 输入：用户配置的模块名，可以含 .dll，也可以只写 KernelBase 这样的短名；
            // - 处理：安装 Hook 时保留已有扩展名，无扩展名时补齐 .dll；
            // - 返回：GetModuleHandleW 可直接尝试匹配的模块名。
            std::wstring installName = moduleName;
            if (installName.find(L'.') == std::wstring::npos)
            {
                installName.append(L".dll");
            }
            return installName;
        }

        FakeSuccessRuntimeRule* FindFakeSuccessRule(const std::wstring& moduleName, const std::string& procName)
        {
            const MonitorConfig& configValue = ActiveConfig();
            auto& ruleMap = FakeSuccessRuleMap();
            if (!configValue.fakeSuccessEnabled || ruleMap.empty())
            {
                return nullptr;
            }

            const auto iterator = ruleMap.find(MakeFakeSuccessKey(moduleName, procName));
            return iterator != ruleMap.end() ? iterator->second : nullptr;
        }

        template <std::size_t kCount>
        void AppendFakeSuccessDetail(wchar_t(&detailBuffer)[kCount], const FakeSuccessRuntimeRule& ruleValue)
        {
            AppendWideText(detailBuffer, L"FakeSuccess=1 original=skipped returnType=");
            switch (ruleValue.returnType)
            {
            case FakeSuccessReturnType::Bool: AppendWideText(detailBuffer, L"BOOL"); break;
            case FakeSuccessReturnType::Handle: AppendWideText(detailBuffer, L"HANDLE/PVOID"); break;
            case FakeSuccessReturnType::Dword: AppendWideText(detailBuffer, L"DWORD/UINT/int"); break;
            case FakeSuccessReturnType::NtStatus: AppendWideText(detailBuffer, L"NTSTATUS"); break;
            case FakeSuccessReturnType::HResult: AppendWideText(detailBuffer, L"HRESULT"); break;
            case FakeSuccessReturnType::LStatus: AppendWideText(detailBuffer, L"LSTATUS"); break;
            case FakeSuccessReturnType::SocketInt: AppendWideText(detailBuffer, L"SOCKET/int(WSA)"); break;
            default: AppendWideText(detailBuffer, L"Scalar"); break;
            }
            AppendWideText(detailBuffer, L" return=");
            AppendHexText(detailBuffer, ruleValue.returnValue);
            if (ruleValue.lastErrorKind != FakeSuccessLastErrorKind::None)
            {
                AppendWideText(detailBuffer, ruleValue.lastErrorKind == FakeSuccessLastErrorKind::Wsa ? L" WSAError=" : L" LastError=");
                AppendUnsignedText(detailBuffer, ruleValue.lastErrorValue);
            }
        }

        std::int32_t FakeSuccessResultCode(const FakeSuccessRuntimeRule& ruleValue)
        {
            if (ruleValue.lastErrorKind != FakeSuccessLastErrorKind::None && ruleValue.lastErrorValue != 0)
            {
                return static_cast<std::int32_t>(ruleValue.lastErrorValue);
            }
            if (ruleValue.returnType == FakeSuccessReturnType::Bool)
            {
                return ruleValue.returnValue != 0 ? 0 : static_cast<std::int32_t>(ruleValue.returnValue & 0xFFFFFFFFULL);
            }
            if (ruleValue.returnType == FakeSuccessReturnType::Handle)
            {
                return (ruleValue.returnValue != 0 && static_cast<std::uintptr_t>(ruleValue.returnValue) != UINTPTR_MAX)
                    ? 0
                    : static_cast<std::int32_t>(ruleValue.returnValue & 0xFFFFFFFFULL);
            }
            if (ruleValue.returnType == FakeSuccessReturnType::SocketInt)
            {
                return static_cast<std::uint32_t>(ruleValue.returnValue & 0xFFFFFFFFULL) != 0xFFFFFFFFU
                    ? 0
                    : static_cast<std::int32_t>(ruleValue.returnValue & 0xFFFFFFFFULL);
            }
            return static_cast<std::int32_t>(ruleValue.returnValue & 0xFFFFFFFFULL);
        }

        std::uint64_t FakeSuccessEnter(FakeSuccessRuntimeRule* const ruleValue)
        {
            if (ruleValue == nullptr)
            {
                return 0;
            }

            const DWORD previousLastError = ReadHookLastError();
            ScopedHookGuard guardValue(false);
            if (!guardValue.bypass())
            {
                wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
                AppendFakeSuccessDetail(detailBuffer, *ruleValue);
                SendRawEventWithStatus(
                    ruleValue->categoryValue,
                    ruleValue->moduleName.c_str(),
                    ruleValue->apiName.c_str(),
                    FakeSuccessResultCode(*ruleValue),
                    detailBuffer, ks::winapi_monitor::EventResultKind::StatusCode, ruleValue->apiId);
            }

            if (ruleValue->lastErrorKind == FakeSuccessLastErrorKind::Win32)
            {
                WriteHookLastError(ruleValue->lastErrorValue);
            }
            else if (ruleValue->lastErrorKind == FakeSuccessLastErrorKind::Wsa)
            {
                WriteHookLastError(previousLastError);
                WriteHookWsaError(static_cast<int>(ruleValue->lastErrorValue));
            }
            else
            {
                WriteHookLastError(previousLastError);
            }

            return ruleValue->returnValue;
        }

        // BuildFakeSuccessRuleIndex 作用：
        // - 输入：ActiveConfig 中由 UI 写入的 Fake Success 规则；
        // - 处理：规范化 module!api 匹配键，补齐安装模块名，转换 ANSI 导出名，并按“首条规则优先”建立索引；
        // - 返回：无返回值，FakeSuccessRules/FakeSuccessRuleMap 保存本会话可安装的运行时规则。
        void BuildFakeSuccessRuleIndex()
        {
            auto& ruleList = FakeSuccessRules();
            auto& ruleMap = FakeSuccessRuleMap();
            ruleList.clear();
            ruleMap.clear();

            const MonitorConfig& configValue = ActiveConfig();
            if (!configValue.fakeSuccessEnabled)
            {
                return;
            }

            for (const FakeSuccessRule& sourceRule : configValue.fakeSuccessRules)
            {
                const std::wstring matchKey = MakeFakeSuccessKey(sourceRule.moduleName, sourceRule.apiName);
                if (matchKey.empty() || ruleMap.find(matchKey) != ruleMap.end())
                {
                    continue;
                }

                std::string ansiApiName = WideToAnsiExportName(sourceRule.apiName);
                if (ansiApiName.empty())
                {
                    continue;
                }

                auto runtimeRule = std::make_unique<FakeSuccessRuntimeRule>();
                runtimeRule->moduleName = sourceRule.moduleName;
                runtimeRule->installModuleName = BuildInstallModuleName(sourceRule.moduleName);
                runtimeRule->apiName = sourceRule.apiName;
                runtimeRule->apiNameAnsi = std::move(ansiApiName);
                runtimeRule->matchKey = matchKey;
                runtimeRule->apiId = RuntimeApiId(runtimeRule->installModuleName.c_str(), runtimeRule->apiName.c_str());
                runtimeRule->categoryValue = InferRawHookCategory(runtimeRule->installModuleName, runtimeRule->apiNameAnsi);
                runtimeRule->returnType = sourceRule.returnType;
                runtimeRule->returnValue = sourceRule.returnValue;
                runtimeRule->x86StackBytes = sourceRule.x86StackBytes;
                runtimeRule->lastErrorKind = sourceRule.lastErrorKind;
                runtimeRule->lastErrorValue = sourceRule.lastErrorValue;

                FakeSuccessRuntimeRule* const rulePointer = runtimeRule.get();
                ruleMap.emplace(rulePointer->matchKey, rulePointer);
                ruleList.push_back(std::move(runtimeRule));
            }
        }

        // BuildFakeSuccessEntryStub 作用：
        // - 输入：ruleValue 指向一条 Fake Success 运行时规则；
        // - 处理：生成 x64 小型 detour stub，调用 FakeSuccessEnter(rule) 上报事件并取得 RAX 返回值；
        // - 返回：可执行内存地址，作为 InstallInlineHook 的 detourAddress，失败返回 nullptr。
        void* BuildFakeSuccessEntryStub(FakeSuccessRuntimeRule* const ruleValue)
        {
#ifdef _M_IX86
            if (!ruleValue) return nullptr;
            for (const auto& abi : kApiStackAbi) {
                if (NormalizeModuleNameForMatch(ruleValue->installModuleName) == NormalizeModuleNameForMatch(abi.module)
                    && _wcsicmp(ruleValue->apiName.c_str(), abi.name) == 0)
                {
                    if (ruleValue->x86StackBytes && *ruleValue->x86StackBytes != abi.stackBytes) {
                        ruleValue->hookRecord.lastFailure = L"explicit x86 cleanup conflicts with the known API ABI"; return nullptr;
                    }
                    return BuildX86FakeStub(ruleValue, reinterpret_cast<void*>(&FakeSuccessEnter), abi.stackBytes);
                }
            }
            if (ruleValue->x86StackBytes)
                return BuildX86FakeStub(ruleValue, reinterpret_cast<void*>(&FakeSuccessEnter), *ruleValue->x86StackBytes);
            ruleValue->hookRecord.lastFailure = L"x86 Fake requires a known ABI or explicit stack byte count";
            return nullptr;
#else
            if (ruleValue == nullptr)
            {
                return nullptr;
            }

            constexpr std::size_t kFakeStubBytes = 64;
            unsigned char* const codePointer = static_cast<unsigned char*>(::VirtualAlloc(
                nullptr,
                kFakeStubBytes,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE));
            if (codePointer == nullptr)
            {
                return nullptr;
            }

            std::size_t offsetValue = 0;
            const auto emit = [codePointer, &offsetValue](const unsigned char byteValue) {
                EmitRawStubByte(codePointer, offsetValue, byteValue);
            };

            emit(0x48); emit(0x83); emit(0xEC); emit(0x28); // sub rsp, 0x28：对齐栈并提供 32 字节 shadow space。
            emit(0x48); emit(0xB9);                         // mov rcx, ruleValue：Windows x64 第一个参数。
            EmitRawStubU64(codePointer, offsetValue, reinterpret_cast<std::uint64_t>(ruleValue));
            emit(0x48); emit(0xB8);                         // mov rax, FakeSuccessEnter。
            EmitRawStubU64(codePointer, offsetValue, reinterpret_cast<std::uint64_t>(&FakeSuccessEnter));
            emit(0xFF); emit(0xD0);                         // call rax：返回值留在 RAX。
            emit(0x48); emit(0x83); emit(0xC4); emit(0x28); // add rsp, 0x28：恢复调用者栈。
            emit(0xC3);                                     // ret：直接返回到原 API 调用者，原函数完全不执行。

            ::FlushInstructionCache(::GetCurrentProcess(), codePointer, offsetValue);
            return codePointer;
#endif
        }

        void FreeFakeSuccessEntryStub(void* const stubAddress)
        {
            // FreeFakeSuccessEntryStub 作用：
            // - 输入：BuildFakeSuccessEntryStub 返回的可执行内存；
            // - 处理：释放动态 stub，调用方必须先卸载 inline hook；
            // - 返回：无返回值。
            if (stubAddress != nullptr)
            {
                detail::ReleaseCodePage(stubAddress);
            }
        }

        void AppendFakeSuccessFailureText(
            std::wstring* const detailTextOut,
            const FakeSuccessRuntimeRule& ruleValue,
            const InlineHookInstallResult installResult,
            const std::wstring& errorText)
        {
            // AppendFakeSuccessFailureText 作用：
            // - 输入：安装失败的规则、失败类型和 HookEngine 诊断文本；
            // - 处理：追加到 InstallConfiguredHooks 的聚合错误里，便于 UI 内部事件显示；
            // - 返回：无返回值，detailTextOut 为空时静默跳过。
            if (detailTextOut == nullptr)
            {
                return;
            }
            if (!detailTextOut->empty())
            {
                detailTextOut->append(L" | ");
            }

            detailTextOut->append(ruleValue.moduleName);
            detailTextOut->append(L"!");
            detailTextOut->append(ruleValue.apiName);
            detailTextOut->append(
                installResult == InlineHookInstallResult::RetryableFailure
                ? L": fake retryable failure - "
                : L": fake disabled - ");
            detailTextOut->append(errorText.empty() ? L"unknown reason" : errorText);
        }

        bool TryInstallFakeSuccessRule(
            FakeSuccessRuntimeRule& ruleValue,
            const std::optional<ks::winapi_monitor::EventCategory> categoryOverride,
            std::wstring* const detailTextOut)
        {
            // TryInstallFakeSuccessRule 作用：
            // - 输入：运行时规则，可选分类覆盖用于强类型绑定命中时保持分类更准确；
            // - 处理：为规则生成 fake-return stub，并把目标导出 inline patch 到该 stub；
            // - 返回：当前规则已安装或本次安装成功返回 true，失败返回 false。
            if (categoryOverride.has_value())
            {
                ruleValue.categoryValue = categoryOverride.value();
            }
            if (ruleValue.hookRecord.installed || ruleValue.hookRecord.permanentlyDisabled)
            {
                return ruleValue.hookRecord.installed;
            }
            if (ruleValue.entryStubAddress == nullptr)
            {
                ruleValue.entryStubAddress = BuildFakeSuccessEntryStub(&ruleValue);
                if (ruleValue.entryStubAddress == nullptr)
                {
                    ruleValue.hookRecord.permanentlyDisabled = true;
                    AppendFakeSuccessFailureText(
                        detailTextOut,
                        ruleValue,
                        InlineHookInstallResult::PermanentFailure,
                        ruleValue.hookRecord.lastFailure.empty() ? L"VirtualAlloc for fake-return stub failed." : ruleValue.hookRecord.lastFailure);
                    return false;
                }
            }

            std::wstring errorText;
            const InlineHookInstallResult installResult = InstallInlineHook(
                ruleValue.installModuleName.c_str(),
                ruleValue.apiNameAnsi.c_str(),
                ruleValue.entryStubAddress,
                &ruleValue.hookRecord,
                &ruleValue.originalAddress,
                &errorText);
            if (installResult == InlineHookInstallResult::Installed)
            {
                return true;
            }
            if (installResult == InlineHookInstallResult::PermanentFailure)
            {
                ruleValue.hookRecord.permanentlyDisabled = true;
            }
            AppendFakeSuccessFailureText(detailTextOut, ruleValue, installResult, errorText);
            return false;
        }

        // RawHookEnter 作用：
        // - 输入：bindingValue 为动态 stub 传入的 Raw Hook 元数据；
        // - 处理：在不解析参数语义的前提下上报 module/api/target/trampoline，并用全局 reentry guard 避免日志链路递归；
        // - 返回：无返回值，动态 stub 随后恢复寄存器并跳入 trampoline 继续执行原函数。
        void RawHookEnter(RawHookBinding* const bindingValue, const std::uintptr_t* const savedFrame)
        {
            if (bindingValue == nullptr)
            {
                return;
            }

            ScopedHookGuard guardValue(false);
            if (guardValue.bypass())
            {
                return;
            }

            const DWORD savedError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"Raw ABI fallback target=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(bindingValue->hookRecord.targetAddress));
            AppendWideText(detailBuffer, L" trampoline=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(bindingValue->originalAddress));
            const auto arguments = CaptureRawAbi(savedFrame);
            if (arguments.returnAddress != 0)
            {
                AppendWideText(detailBuffer, L" caller=");
                AppendHexText(detailBuffer, arguments.returnAddress);
            }
#ifdef _M_IX86
            AppendWideText(detailBuffer, L" strongTyped=0 params=raw abi=x86 ECX=");
            AppendHexText(detailBuffer, arguments.registers[0]);
            AppendWideText(detailBuffer, L" EDX=");
            AppendHexText(detailBuffer, arguments.registers[1]);
#else
            AppendWideText(detailBuffer, L" strongTyped=0 params=raw abi=x64 RCX=");
            AppendHexText(detailBuffer, arguments.registers[0]);
            AppendWideText(detailBuffer, L" RDX=");
            AppendHexText(detailBuffer, arguments.registers[1]);
            AppendWideText(detailBuffer, L" R8=");
            AppendHexText(detailBuffer, arguments.registers[2]);
            AppendWideText(detailBuffer, L" R9=");
            AppendHexText(detailBuffer, arguments.registers[3]);
#endif
            AppendWideText(detailBuffer, L" stackSlots=[");
            for (unsigned i = 0; i < arguments.stackCount; ++i)
            {
                if (i) AppendWideText(detailBuffer, L",");
                AppendHexText(detailBuffer, arguments.stack[i]);
            }
            AppendWideText(detailBuffer, L"]");
            SendRawEventWithStatus(
                bindingValue->categoryValue,
                bindingValue->moduleName.c_str(),
                bindingValue->procNameWide.c_str(),
                0,
                detailBuffer, ks::winapi_monitor::EventResultKind::EntryOnly, bindingValue->apiId);
            WriteHookLastError(savedError);
        }

        // EmitRawStubByte/EmitRawStubU32/EmitRawStubU64 作用：
        // - 输入：动态代码缓冲和待写入数值；
        // - 处理：顺序写入 x64 Raw Hook stub 指令字节；
        // - 返回：无返回值，offsetValue 推进到下一条指令位置。
        void EmitRawStubByte(unsigned char* const codePointer, std::size_t& offsetValue, const unsigned char byteValue)
        {
            codePointer[offsetValue++] = byteValue;
        }

        void EmitRawStubU32(unsigned char* const codePointer, std::size_t& offsetValue, const std::uint32_t value)
        {
            std::memcpy(codePointer + offsetValue, &value, sizeof(value));
            offsetValue += sizeof(value);
        }

        void EmitRawStubU64(unsigned char* const codePointer, std::size_t& offsetValue, const std::uint64_t value)
        {
            std::memcpy(codePointer + offsetValue, &value, sizeof(value));
            offsetValue += sizeof(value);
        }

        void EmitRawStubMovdquStore(unsigned char* const codePointer, std::size_t& offsetValue, const unsigned char xmmIndex, const unsigned char stackOffset)
        {
            EmitRawStubByte(codePointer, offsetValue, 0xF3);
            EmitRawStubByte(codePointer, offsetValue, 0x0F);
            EmitRawStubByte(codePointer, offsetValue, 0x7F);
            EmitRawStubByte(codePointer, offsetValue, static_cast<unsigned char>(0x44U + (xmmIndex * 0x08U)));
            EmitRawStubByte(codePointer, offsetValue, 0x24);
            EmitRawStubByte(codePointer, offsetValue, stackOffset);
        }

        void EmitRawStubMovdquLoad(unsigned char* const codePointer, std::size_t& offsetValue, const unsigned char xmmIndex, const unsigned char stackOffset)
        {
            EmitRawStubByte(codePointer, offsetValue, 0xF3);
            EmitRawStubByte(codePointer, offsetValue, 0x0F);
            EmitRawStubByte(codePointer, offsetValue, 0x6F);
            EmitRawStubByte(codePointer, offsetValue, static_cast<unsigned char>(0x44U + (xmmIndex * 0x08U)));
            EmitRawStubByte(codePointer, offsetValue, 0x24);
            EmitRawStubByte(codePointer, offsetValue, stackOffset);
        }

        // BuildRawEntryStub 作用：
        // - 输入：bindingValue 指向 Raw Hook 元数据，stub 通过该指针读取 trampoline；
        // - 处理：生成 x64 通用入口桩，保存整数参数寄存器和 XMM0-XMM5，调用 RawHookEnter 后跳转到 trampoline；
        // - 返回：可作为 InstallInlineHook hookAddress 的可执行内存地址，失败返回 nullptr。
        void* BuildRawEntryStub(RawHookBinding* const bindingValue)
        {
#ifdef _M_IX86
            return bindingValue ? BuildX86RawStub(bindingValue, reinterpret_cast<void*>(&RawHookEnter), &bindingValue->originalAddress) : nullptr;
#else
            if (bindingValue == nullptr)
            {
                return nullptr;
            }

            constexpr std::size_t kRawStubBytes = 256;
            unsigned char* const codePointer = static_cast<unsigned char*>(::VirtualAlloc(
                nullptr,
                kRawStubBytes,
                MEM_COMMIT | MEM_RESERVE,
                PAGE_EXECUTE_READWRITE));
            if (codePointer == nullptr)
            {
                return nullptr;
            }

            std::size_t offsetValue = 0;
            const auto emit = [codePointer, &offsetValue](const unsigned char byteValue) {
                EmitRawStubByte(codePointer, offsetValue, byteValue);
            };

            emit(0x50);                         // push rax
            emit(0x51);                         // push rcx
            emit(0x52);                         // push rdx
            emit(0x41); emit(0x50);             // push r8
            emit(0x41); emit(0x51);             // push r9
            emit(0x41); emit(0x52);             // push r10
            emit(0x41); emit(0x53);             // push r11
            emit(0x48); emit(0x81); emit(0xEC); // sub rsp, 0xA0
            EmitRawStubU32(codePointer, offsetValue, 0x000000A0U);

            EmitRawStubMovdquStore(codePointer, offsetValue, 0, 0x20);
            EmitRawStubMovdquStore(codePointer, offsetValue, 1, 0x30);
            EmitRawStubMovdquStore(codePointer, offsetValue, 2, 0x40);
            EmitRawStubMovdquStore(codePointer, offsetValue, 3, 0x50);
            EmitRawStubMovdquStore(codePointer, offsetValue, 4, 0x60);
            EmitRawStubMovdquStore(codePointer, offsetValue, 5, 0x70);

            emit(0x48); emit(0xB9);             // mov rcx, bindingValue
            EmitRawStubU64(codePointer, offsetValue, reinterpret_cast<std::uint64_t>(bindingValue));
            emit(0x48); emit(0x8D); emit(0x94); emit(0x24); // lea rdx, [rsp+0xA0]: saved entry frame
            EmitRawStubU32(codePointer, offsetValue, 0x000000A0U);
            emit(0x48); emit(0xB8);             // mov rax, RawHookEnter
            EmitRawStubU64(codePointer, offsetValue, reinterpret_cast<std::uint64_t>(&RawHookEnter));
            emit(0xFF); emit(0xD0);             // call rax

            EmitRawStubMovdquLoad(codePointer, offsetValue, 0, 0x20);
            EmitRawStubMovdquLoad(codePointer, offsetValue, 1, 0x30);
            EmitRawStubMovdquLoad(codePointer, offsetValue, 2, 0x40);
            EmitRawStubMovdquLoad(codePointer, offsetValue, 3, 0x50);
            EmitRawStubMovdquLoad(codePointer, offsetValue, 4, 0x60);
            EmitRawStubMovdquLoad(codePointer, offsetValue, 5, 0x70);

            emit(0x48); emit(0x81); emit(0xC4); // add rsp, 0xA0
            EmitRawStubU32(codePointer, offsetValue, 0x000000A0U);
            emit(0x41); emit(0x5B);             // pop r11
            emit(0x41); emit(0x5A);             // pop r10
            emit(0x41); emit(0x59);             // pop r9
            emit(0x41); emit(0x58);             // pop r8
            emit(0x5A);                         // pop rdx
            emit(0x59);                         // pop rcx
            emit(0x58);                         // pop rax
            emit(0x49); emit(0xBB);             // mov r11, &bindingValue->originalAddress
            EmitRawStubU64(codePointer, offsetValue, reinterpret_cast<std::uint64_t>(&bindingValue->originalAddress));
            emit(0x4D); emit(0x8B); emit(0x1B); // mov r11, [r11]
            emit(0x41); emit(0xFF); emit(0xE3); // jmp r11

            ::FlushInstructionCache(::GetCurrentProcess(), codePointer, offsetValue);
            return codePointer;
#endif
        }

        void FreeRawEntryStub(void* const stubAddress)
        {
            if (stubAddress != nullptr)
            {
                detail::ReleaseCodePage(stubAddress);
            }
        }

        bool NetworkCompletionObserver(const HookBinding& binding)
        {
            if (!ActiveConfig().enableNetwork) return false;
            const char* name = binding.procName;
            return strcmp(name, "CloseHandle") == 0 || strcmp(name, "CreateIoCompletionPort") == 0
                || strcmp(name, "GetOverlappedResult") == 0 || strcmp(name, "GetOverlappedResultEx") == 0
                || strcmp(name, "GetQueuedCompletionStatus") == 0 || strcmp(name, "GetQueuedCompletionStatusEx") == 0
                || strcmp(name, "SetFileCompletionNotificationModes") == 0
                || strcmp(name, "CancelIo") == 0 || strcmp(name, "CancelIoEx") == 0;
        }

        bool TryInstallBinding(HookBinding& bindingValue, std::wstring* detailTextOut)
        {
            FakeSuccessRuntimeRule* const fakeRule = FindFakeSuccessRule(bindingValue.moduleName, bindingValue.procName);
            if (fakeRule != nullptr)
            {
                return TryInstallFakeSuccessRule(*fakeRule, bindingValue.categoryValue, detailTextOut);
            }

            const bool childCreation = ActiveConfig().autoInjectChild &&
                (std::strcmp(bindingValue.procName, "CreateProcessA") == 0
                 || std::strcmp(bindingValue.procName, "CreateProcessW") == 0
                 || std::strcmp(bindingValue.procName, "CreateProcessAsUserA") == 0
                 || std::strcmp(bindingValue.procName, "CreateProcessAsUserW") == 0
                 || std::strcmp(bindingValue.procName, "CreateProcessWithTokenW") == 0
                 || std::strcmp(bindingValue.procName, "CreateProcessWithLogonW") == 0);
            if ((!CategoryEnabled(bindingValue.categoryValue) && !childCreation && !NetworkCompletionObserver(bindingValue))
                || bindingValue.hookRecord->installed
                || bindingValue.hookRecord->permanentlyDisabled)
            {
                return bindingValue.hookRecord->installed;
            }

            std::wstring errorText;
            // kernel32 的真实 CreateRemoteThread 会调用 KernelBase!CreateRemoteThreadEx，
            // 绕过 KernelBase 的同名入口，因此该 API 必须观察 kernel32 公共入口。
            // 定义和 API 身份保持不变；coverage 仍记录真实安装地址。
            // installModule：本次安装实际选择的模块，不重写 binding 的原模块身份。
            const wchar_t* installModule = std::strcmp(bindingValue.procName, "CreateRemoteThread") == 0
                ? L"kernel32.dll" : bindingValue.moduleName;
            const InlineHookInstallResult installResult = InstallInlineHook(
                installModule,
                bindingValue.procName,
                bindingValue.hookAddress,
                bindingValue.hookRecord,
                bindingValue.originalOut,
                &errorText);
            if (installResult == InlineHookInstallResult::Installed)
            {
                return true;
            }
            if (installResult == InlineHookInstallResult::PermanentFailure)
            {
                bindingValue.hookRecord->permanentlyDisabled = true;
            }
            AppendHookFailureText(detailTextOut, bindingValue, installResult, errorText);
            return false;
        }

        // SendLoaderEventIfEnabled 作用：
        // - 输入：LoadLibrary API 名、路径、结果和错误码；
        // - 处理：仅在 UI 勾选加载器分类时上报，避免“补装所需加载器 hook”强制制造事件噪声；
        // - 返回：无返回值，保留调用者负责恢复 LastError。
        void SendLoaderEventIfEnabled(
            const wchar_t* const apiName,
            const std::wstring& fileNameText,
            const HMODULE moduleHandle,
            const DWORD lastError,
            const std::wstring& extraText,
            const ApiCallDuration& duration)
        {
            if (!ActiveConfig().enableLoader)
            {
                return;
            }

            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Loader,
                L"Kernel32",
                apiName,
                moduleHandle != nullptr ? 0 : static_cast<std::int32_t>(lastError),
                TrimDetail(L"path=" + fileNameText + extraText).c_str(), true, ApiReturnBits(moduleHandle), duration);
        }

        // JoinIniList 作用：
        // - 输入：MonitorConfig 中已拆分的 Raw 模块/黑名单列表；
        // - 处理：按 INI 单行格式重新用分号拼接，供自动注入子进程继承父进程 Raw 配置；
        // - 返回：可直接写入 config_<pid>.ini 的列表文本。
        std::wstring JoinIniList(const std::vector<std::wstring>& itemList)
        {
            std::wstring joinedText;
            for (const std::wstring& itemText : itemList)
            {
                if (itemText.empty())
                {
                    continue;
                }
                if (!joinedText.empty())
                {
                    joinedText.append(L";");
                }
                joinedText.append(itemText);
            }
            return joinedText;
        }

        // WriteChildMonitorConfig 作用：
        // - 输入：childPidValue 为新子进程 PID，configValue 为父进程当前监控配置；
        // - 处理：生成子进程专属 INI，沿用当前分类开关、DLL 路径和自动注入策略；
        // - 返回：成功写入返回 true，失败返回 false 并填充 errorTextOut。
        bool WriteChildMonitorConfig(
            const DWORD childPidValue,
            const MonitorConfig& configValue,
            std::wstring* const errorTextOut)
        {
            if (errorTextOut != nullptr)
            {
                errorTextOut->clear();
            }
            if (childPidValue == 0 || configValue.agentDllPath.empty())
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = L"child pid or agent dll path is empty.";
                }
                return false;
            }

            std::wstring sessionError;
            if (!ks::winapi_monitor::addSessionDirectoryReader(childPidValue, &sessionError))
            {
                if (errorTextOut != nullptr) *errorTextOut = sessionError;
                return false;
            }

            const std::wstring childConfigPath = ks::winapi_monitor::buildConfigPathForPid(childPidValue);
            const std::wstring childStopPath = ks::winapi_monitor::buildStopFlagPathForPid(childPidValue);
            const std::wstring temporaryPath = childConfigPath + L".tmp_" + std::to_wstring(::GetCurrentThreadId());

            HANDLE fileHandle = ::CreateFileW(
                temporaryPath.c_str(),
                GENERIC_WRITE,
                FILE_SHARE_READ,
                nullptr,
                CREATE_ALWAYS,
                FILE_ATTRIBUTE_NORMAL,
                nullptr);
            if (fileHandle == INVALID_HANDLE_VALUE)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = L"CreateFileW child config failed. error=" + std::to_wstring(ReadHookLastError());
                }
                return false;
            }

            const std::wstring configText =
                L"[monitor]\r\n"
                L"pipe_name=" + ks::winapi_monitor::buildPipeNameForPid(childPidValue) + L"\r\n"
                L"stop_flag_path=" + childStopPath + L"\r\n"
                L"root_stop_flag_path=" + (configValue.rootStopFlagPath.empty() ? configValue.stopFlagPath : configValue.rootStopFlagPath) + L"\r\n"
                L"pause_event_name=" + configValue.pauseEventName + L"\r\n"
                L"session_id=" + configValue.sessionId + L"_" + std::to_wstring(childPidValue) + L"_" + std::to_wstring(::GetTickCount64()) + L"\r\n"
                L"controller_sid=" + configValue.controllerSid + L"\r\n"
                L"agent_dll_path=" + configValue.agentDllPath + L"\r\n"
                L"injection_broker_pipe=" + configValue.injectionEndpoint.pipeName + L"\r\n"
                L"injection_broker_token=" + configValue.injectionEndpoint.token + L"\r\n"
                L"injection_broker_pid=" + std::to_wstring(configValue.injectionEndpoint.hostPid) + L"\r\n"
                L"injection_broker_creation=" + std::to_wstring(configValue.injectionEndpoint.hostCreation) + L"\r\n"
                L"enable_file=" + std::to_wstring(configValue.enableFile ? 1 : 0) + L"\r\n"
                L"enable_registry=" + std::to_wstring(configValue.enableRegistry ? 1 : 0) + L"\r\n"
                L"enable_network=" + std::to_wstring(configValue.enableNetwork ? 1 : 0) + L"\r\n"
                L"enable_process=" + std::to_wstring(configValue.enableProcess ? 1 : 0) + L"\r\n"
                L"enable_memory=" + std::to_wstring(configValue.enableMemory ? 1 : 0) + L"\r\n"
                L"enable_thread=" + std::to_wstring(configValue.enableThread ? 1 : 0) + L"\r\n"
                L"enable_service=" + std::to_wstring(configValue.enableService ? 1 : 0) + L"\r\n"
                L"enable_security=" + std::to_wstring(configValue.enableSecurity ? 1 : 0) + L"\r\n"
                L"enable_crypto=" + std::to_wstring(configValue.enableCrypto ? 1 : 0) + L"\r\n"
                L"enable_com=" + std::to_wstring(configValue.enableCom ? 1 : 0) + L"\r\n"
                L"enable_window=" + std::to_wstring(configValue.enableWindow ? 1 : 0) + L"\r\n"
                L"enable_gui=" + std::to_wstring(configValue.enableGui ? 1 : 0) + L"\r\n"
                L"enable_loader=" + std::to_wstring(configValue.enableLoader ? 1 : 0) + L"\r\n"
                L"enable_clipboard=" + std::to_wstring(configValue.enableClipboard ? 1 : 0) + L"\r\n"
                L"clipboard_read_action=" + std::to_wstring(static_cast<unsigned>(configValue.clipboardReadAction)) + L"\r\n"
                L"clipboard_write_action=" + std::to_wstring(static_cast<unsigned>(configValue.clipboardWriteAction)) + L"\r\n"
                L"clipboard_enum_action=" + std::to_wstring(static_cast<unsigned>(configValue.clipboardEnumAction)) + L"\r\n"
                L"auto_inject_child=" + std::to_wstring(configValue.autoInjectChild ? 1 : 0) + L"\r\n"
                L"capture_call_stack=" + std::to_wstring(configValue.captureCallStack ? 1 : 0) + L"\r\n"
                L"enable_raw_fallback=" + std::to_wstring(configValue.enableRawFallback ? 1 : 0) + L"\r\n"
                L"raw_use_default_denylist=" + std::to_wstring(configValue.rawUseDefaultDenyList ? 1 : 0) + L"\r\n"
                L"raw_modules=" + JoinIniList(configValue.rawModuleList) + L"\r\n"
                L"raw_denylist=" + JoinIniList(configValue.rawDenyList) + L"\r\n"
                L"fake_success_enabled=" + std::to_wstring(configValue.fakeSuccessEnabled ? 1 : 0) + L"\r\n"
                L"fake_success_raw_fallback=" + std::to_wstring(configValue.fakeSuccessRawFallback ? 1 : 0) + L"\r\n"
                L"fake_success_rules=" + configValue.fakeSuccessRulesText + L"\r\n"
                L"detail_limit=" + std::to_wstring(configValue.detailLimitChars) + L"\r\n";

            const wchar_t unicodeBom = static_cast<wchar_t>(0xFEFF);
            DWORD bomBytesWritten = 0;
            const BOOL bomWriteOk = ::WriteFile(
                fileHandle,
                &unicodeBom,
                sizeof(unicodeBom),
                &bomBytesWritten,
                nullptr);

            DWORD bytesWritten = 0;
            const BOOL writeOk = ::WriteFile(
                fileHandle,
                configText.data(),
                static_cast<DWORD>(configText.size() * sizeof(wchar_t)),
                &bytesWritten,
                nullptr);
            const DWORD writeError = ReadHookLastError();
            ::CloseHandle(fileHandle);

            if (bomWriteOk == FALSE
                || bomBytesWritten != sizeof(unicodeBom)
                || writeOk == FALSE
                || bytesWritten != configText.size() * sizeof(wchar_t))
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = L"WriteFile child config failed. error=" + std::to_wstring(writeError);
                }
                (void)::DeleteFileW(temporaryPath.c_str());
                return false;
            }
            if (!::MoveFileExW(temporaryPath.c_str(), childConfigPath.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH))
            {
                if (errorTextOut) *errorTextOut = L"Atomic child config commit failed. error=" + std::to_wstring(ReadHookLastError());
                (void)::DeleteFileW(temporaryPath.c_str());
                return false;
            }
            if (!ks::winapi_monitor::grantSessionFileRead(childConfigPath, childPidValue, errorTextOut))
            {
                return false;
            }
            if (::GetFileAttributesW(childStopPath.c_str()) != INVALID_FILE_ATTRIBUTES && !::DeleteFileW(childStopPath.c_str()))
            {
                if (errorTextOut) *errorTextOut = L"Could not remove child stop flag. error=" + std::to_wstring(ReadHookLastError());
                return false;
            }
            return true;
        }

        // InjectAgentIntoChildProcess 作用：
        // - 输入：childPidValue 为子进程 PID，dllPath 为匹配子进程位数的 Agent 路径；
        // - 处理：请求主程序会话注入服务，保持目标位数与进程身份校验；
        // - 返回：注入成功返回 true，失败返回 false 并填充 errorTextOut。
        bool InjectAgentIntoChildProcess(
            const DWORD childPidValue,
            const HANDLE childProcess,
            const MonitorConfig& config,
            std::wstring* const errorTextOut)
        {
            return ks::winapi_monitor::requestChildInjection(config.injectionEndpoint, childPidValue,
                ks::winapi_monitor::processCreationIdentity(childProcess), errorTextOut);
        }

        // 输入原API输出指针，SEH复制到纯值；无效指针不产生子进程准入请求。
        bool CopyCreatedProcess(const PROCESS_INFORMATION* source, PROCESS_INFORMATION& destination) noexcept
        {
            __try
            {
                if (!source) return false;
                destination = *source;
                return true;
            }
            __except (EXCEPTION_EXECUTE_HANDLER)
            {
                return false;
            }
        }

        bool CopyNativeCreatedProcess(const HANDLE* process, const HANDLE* thread, PROCESS_INFORMATION& out) noexcept
        {
            __try
            {
                if (!process || !thread) return false;
                out.hProcess = *process;
                out.hThread = *thread;
                return true;
            }
            __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
        }

        // 恢复责任先读原线程输出；进程身份或结构其它字段不可读时仍归还本方挂起。
        HANDLE CopyCreatedThread(const PROCESS_INFORMATION* information, const HANDLE* nativeThread) noexcept
        {
            __try { return information ? information->hThread : nativeThread ? *nativeThread : nullptr; }
            __except (EXCEPTION_EXECUTE_HANDLER) { return nullptr; }
        }

        // 普通Win32创建在原调用时取得一次启动挂起；原调用方已要求挂起时不取得、不归还其计数。
        // 原CREATE事件中的入口设防ACK后才放行装载器。入口前TLS不在Agent业务覆盖承诺内。
        class CreatedProcessStartupHold final
        {
        public:
            explicit CreatedProcessStartupHold(DWORD flags, bool supported = true) noexcept : originalFlags_(flags)
            {
                const auto& config = ActiveConfig();
                added_ = supported && !(flags & (CREATE_SUSPENDED | DEBUG_PROCESS | DEBUG_ONLY_THIS_PROCESS)) &&
                    config.enableProcess && !config.transferHandoff.pipeName.empty() && CurrentThreadTracked() &&
                    !StopRequested() && !IsStopFlagPresent(config);
            }
            CreatedProcessStartupHold(const CreatedProcessStartupHold&) = delete;
            CreatedProcessStartupHold& operator=(const CreatedProcessStartupHold&) = delete;
            ~CreatedProcessStartupHold() noexcept
            {
                const DWORD saved = ReadHookLastError();
                const int savedWsa = ReadHookWsaError();
                ScopedInlineHookInternalBypass bypass;
                if (thread_)
                {
                    // 即使认证、设防、分配或发送失败，也归还本方唯一计数；不循环Resume到零。
                    const auto previous = g_resumeThreadOriginal ? g_resumeThreadOriginal(thread_) : ::ResumeThread(thread_);
                    const DWORD error = previous == static_cast<DWORD>(-1) ? ReadHookLastError() :
                        previous ? ERROR_SUCCESS : ERROR_INVALID_STATE;
                    try {
                        SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent",
                            error ? L"ChildStartupResumeFailed" : L"ChildStartupSuspendReleased", error,
                            L"childPid=" + std::to_wstring(child_.dwProcessId) +
                            L" childTid=" + std::to_wstring(child_.dwThreadId) +
                            L" previousSuspendCount=" + std::to_wstring(previous));
                    } catch (...) {}
                    if (owned_) ::CloseHandle(thread_);
                }
                WriteHookWsaError(savedWsa);
                WriteHookLastError(saved);
            }
            DWORD flags() const noexcept { return originalFlags_ | (added_ ? CREATE_SUSPENDED : 0); }
            bool requested() const noexcept { return added_; }
            void Complete(BOOL result, const PROCESS_INFORMATION* information) noexcept
            {
                ScopedInlineHookInternalBypass bypass;
                if (result) RememberThread(CopyCreatedThread(information, nullptr));
                copied_ = result && CopyCreatedProcess(information, child_);
            }
            void CompleteNative(NTSTATUS status, const HANDLE* process, const HANDLE* thread) noexcept
            {
                ScopedInlineHookInternalBypass bypass;
                if (status < 0) return;
                RememberThread(CopyCreatedThread(nullptr, thread));
                PROCESS_INFORMATION child{};
                if (!CopyNativeCreatedProcess(process, thread, child)) return;
                // 挂起责任只依赖原成功返回线程；身份查询失败仍必须让析构归还本方计数。
                child.dwProcessId = ::GetProcessId(child.hProcess);
                child.dwThreadId = ::GetThreadId(child.hThread);
                Complete(TRUE, &child);
            }
            const PROCESS_INFORMATION* information() const noexcept { return copied_ ? &child_ : nullptr; }
            bool added() const noexcept { return added_ && thread_; }
        private:
            void RememberThread(HANDLE returned) noexcept
            {
                if (!added_ || thread_ || !returned) return;
                thread_ = returned; // 复制失败仍借原返回句柄，不重开PID/TID或循环归还。
                HANDLE duplicate = nullptr;
                if (::DuplicateHandle(::GetCurrentProcess(), thread_, ::GetCurrentProcess(), &duplicate,
                    0, FALSE, DUPLICATE_SAME_ACCESS)) { thread_ = duplicate; owned_ = true; }
            }
            DWORD originalFlags_ = 0;
            bool added_ = false, copied_ = false, owned_ = false;
            PROCESS_INFORMATION child_{};
            HANDLE thread_ = nullptr;
        };

        // 输入原创建结果、原返回结构与flags，输出同包身份；查询只使用原句柄，不按PID重开对象。
        Ksword::Evidence::ApiProcessCreateFieldsV1 ObserveCreatedProcess(BOOL result,
            const PROCESS_INFORMATION* information, DWORD creationFlags)
        {
            using namespace Ksword::Evidence;
            ApiProcessCreateFieldsV1 fields; // 缺失身份保持零，不把创建成功当作Agent就绪。
            fields.creationFlags = creationFlags;
            fields.actorCreationFileTime = ks::winapi_monitor::transferProcessCreation(GetCurrentProcess());
            if (fields.actorCreationFileTime) fields.flags |= ApiProcessCreateActorIdentity;
            PROCESS_INFORMATION child{}; // 冻结原API输出，防止后续接续改变解释对象。
            if (!result || !CopyCreatedProcess(information, child)) return fields;
            fields.inputProcessHandle = reinterpret_cast<std::uintptr_t>(child.hProcess);
            fields.inputThreadHandle = reinterpret_cast<std::uintptr_t>(child.hThread);
            if (!child.hProcess || !child.dwProcessId || GetProcessId(child.hProcess) != child.dwProcessId) return fields;

            const auto creation = ks::winapi_monitor::transferProcessCreation(child.hProcess); // 原子进程对象的创建代次。
            if (!creation) return fields;
            fields.targetPid = child.dwProcessId;
            fields.targetCreationFileTime = creation;
            fields.flags |= ApiProcessCreateTargetIdentity;
            FILETIME threadCreation{}, exit{}, kernel{}, user{}; // 原初始线程时间，不查询当前同号线程。
            if (child.hThread && child.dwThreadId && GetThreadId(child.hThread) == child.dwThreadId &&
                GetProcessIdOfThread(child.hThread) == child.dwProcessId &&
                GetThreadTimes(child.hThread, &threadCreation, &exit, &kernel, &user))
            {
                const auto threadTime = (static_cast<std::uint64_t>(threadCreation.dwHighDateTime) << 32) |
                    threadCreation.dwLowDateTime; // 无损合并原FILETIME。
                if (threadTime)
                {
                    fields.targetTid = child.dwThreadId;
                    fields.targetThreadCreationFileTime = threadTime;
                    fields.flags |= ApiProcessCreateThreadIdentity;
                }
            }
            return fields;
        }

        // 输入创建成功的原句柄，沿本次采样唯一worker接续；输出内部诊断，不更改CreateProcess结果。
        std::uint64_t NextCreatedProcessOperation()
        {
            static std::atomic<std::uint64_t> next{1}; // 原创建包与接续请求共用操作号。
            return next.fetch_add(1, std::memory_order_relaxed);
        }

        void FollowCreatedProcess(const PROCESS_INFORMATION* processInfoPointer, std::uint64_t operationId,
            const Ksword::Evidence::ApiProcessCreateFieldsV1* observed)
        {
            if (!CurrentThreadTracked()) return;
            ks::winapi_monitor::TransferHandoffRequest request{}; // 复用同一认证协议，创建后请求没有执行地址。
            request.kind = static_cast<DWORD>(ks::winapi_monitor::TransferHandoffKind::ProcessCreate);
            if (observed)
            {
                // 原调用包和请求消费同一冻结身份；发送包后不再重读可被调用方其它线程改写的输出结构。
                if (!(observed->flags & Ksword::Evidence::ApiProcessCreateTargetIdentity)) return;
                request.targetPid = observed->targetPid;
                request.targetCreation = observed->targetCreationFileTime;
                request.targetTid = observed->targetTid; // v6沿用原APC1初始线程，缺身份的原字段仍为0。
                request.targetThreadCreation = observed->targetThreadCreationFileTime;
                request.creationFlags = observed->creationFlags; // 原创建调用的显式值，不用当前暂停状态反推。
                request.creationFlagsKnown = 1; // 仅原observed存在才声明已知，包括显式flags=0。
                if (observed->flags & Ksword::Evidence::ApiProcessCreateMonitorSuspended)
                    request.reservedV6 = ks::winapi_monitor::kProcessCreateMonitorSuspend;
            }
            else
            {
                PROCESS_INFORMATION child{}; // 其它既有创建入口尚无APC1，仍核对其原返回句柄。
                if (!CopyCreatedProcess(processInfoPointer, child) || !child.hProcess || child.dwProcessId <= 4 ||
                    GetProcessId(child.hProcess) != child.dwProcessId) return;
                request.targetPid = child.dwProcessId;
                request.targetCreation = ks::winapi_monitor::transferProcessCreation(child.hProcess);
                // 旧入口没有原创建flags；只从PROCESS_INFORMATION原线程句柄核对强对象，不重开TID。
                if (child.hThread && child.dwThreadId && GetThreadId(child.hThread) == child.dwThreadId &&
                    GetProcessIdOfThread(child.hThread) == child.dwProcessId)
                {
                    const auto threadCreation = ks::winapi_monitor::transferThreadCreation(child.hThread); // 原线程代次。
                    if (threadCreation)
                    {
                        request.targetTid = child.dwThreadId;
                        request.targetThreadCreation = threadCreation;
                    }
                }
                // creationFlags/creationFlagsKnown沿零初始化保持未知，不猜CREATE_SUSPENDED。
            }
            request.operationId = operationId ? operationId : NextCreatedProcessOperation();
            if (request.targetPid <= 4 || !request.targetCreation || !request.operationId) return;

            ks::winapi_monitor::TransferHandoffResponse response{}; // 冷态ACK只等入口设防；析构归还产品挂起，调用方原挂起保持不变。
            const bool queued = ks::winapi_monitor::requestTransferHandoff(ActiveConfig().transferHandoff, request, response);
            const DWORD error = queued ? ERROR_SUCCESS : ReadHookLastError(); // 保存原交接错误供归档，外层恢复API的LastError。
            SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent",
                queued ? L"AutoFollowChildQueued" : L"AutoFollowChildFailed", error,
                TrimDetail(L"childPid=" + std::to_wstring(request.targetPid) +
                    L" childCreation=" + std::to_wstring(request.targetCreation) +
                    L" operationId=" + std::to_wstring(request.operationId) + L" phase=after-process-create"));
        }

        // AutoInjectChildIfRequested 作用：
        // - 输入：CreateProcessW 结果和 PROCESS_INFORMATION；
        // - 处理：配置启用时为子进程写配置并注入当前 Agent；
        // - 返回：无返回值，成功/失败均以内部事件上报。
        void AutoInjectChildIfRequested(
            const BOOL createResult,
            const PROCESS_INFORMATION* const processInfoPointer,
            std::uint64_t operationId = 0,
            const Ksword::Evidence::ApiProcessCreateFieldsV1* observed = nullptr)
        {
            const MonitorConfig& configValue = ActiveConfig();
            // 行为分析由外部worker持有子Agent和清退责任；不走独立旧注入会话。
            if (createResult != FALSE && !configValue.transferHandoff.pipeName.empty())
            {
                if (!StopRequested() && !IsStopFlagPresent(configValue)) FollowCreatedProcess(processInfoPointer, operationId, observed);
                return;
            }
            if (createResult == FALSE
                || StopRequested() || IsStopFlagPresent(configValue)
                || !configValue.autoInjectChild
                || processInfoPointer == nullptr
                || processInfoPointer->dwProcessId == 0
                || configValue.agentDllPath.empty())
            {
                return;
            }

            std::wstring errorText;
            ks::winapi_monitor::SessionLease childLease;
            DWORD leaseError = 0;
            bool successValue = childLease.acquire(processInfoPointer->dwProcessId, &leaseError);
            if (!successValue) errorText = L"Child Agent session is already owned or unavailable. error=" + std::to_wstring(leaseError);
            MonitorConfig childConfig = configValue;
            if (successValue) successValue = ks::winapi_monitor::resolveAgentPath(
                processInfoPointer->dwProcessId, configValue.agentDllPath, &childConfig.agentDllPath, &errorText);
            if (successValue) successValue = WriteChildMonitorConfig(processInfoPointer->dwProcessId, childConfig, &errorText);
            if (successValue)
            {
                successValue = InjectAgentIntoChildProcess(processInfoPointer->dwProcessId, processInfoPointer->hProcess, childConfig, &errorText);
            }

            // The UI takes over the lease after receiving this notification.
            childLease.reset();
            SendMonitorEvent(
                ks::winapi_monitor::EventCategory::Internal,
                L"Agent",
                successValue ? L"AutoInjectChild" : L"AutoInjectChildFailed",
                successValue ? 0 : 1,
                TrimDetail(
                    L"childPid=" + std::to_wstring(processInfoPointer->dwProcessId)
                    + (successValue ? L" injected" : (L" error=" + errorText))));
        }

        // AutoInjectChildFromCreateProcessAIfRequested 作用：
        // - 输入：CreateProcessA 的返回值和 PROCESS_INFORMATION；
        // - 处理：复用 W 版子进程配置写入与注入逻辑；
        // - 返回：无返回值，成功/失败均由内部事件反映。
        void AutoInjectChildFromCreateProcessAIfRequested(
            const BOOL createResult,
            const PROCESS_INFORMATION* const processInfoPointer,
            std::uint64_t operationId = 0,
            const Ksword::Evidence::ApiProcessCreateFieldsV1* observed = nullptr)
        {
            AutoInjectChildIfRequested(createResult, processInfoPointer, operationId, observed);
        }

        // Every hooked Win32 process-creation API uses the same original-create record,
        // optional startup hold, and same-operation handoff. The event duration remains
        // the original API duration; handoff/Ready time is never folded into it.
        void CompleteTrackedProcessCreate(BOOL result, const PROCESS_INFORMATION* processInformation,
            CreatedProcessStartupHold& startup, DWORD originalFlags, const ApiCallDuration& duration,
            DWORD lastError, const wchar_t* moduleName, const wchar_t* apiName, std::wstring detail)
        {
            startup.Complete(result, processInformation);
            auto fields = ObserveCreatedProcess(result, startup.information(), originalFlags);
            if (startup.added() && (fields.flags & Ksword::Evidence::ApiProcessCreateThreadIdentity))
                fields.flags |= Ksword::Evidence::ApiProcessCreateMonitorSuspended;
            const auto operationId = NextCreatedProcessOperation();
            detail = TrimDetail(std::move(detail) + L" childPid=" + std::to_wstring(fields.targetPid));
            if (ActiveConfig().enableProcess) {
                SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, moduleName, apiName,
                    result != FALSE ? 0 : static_cast<std::int32_t>(lastError), detail.c_str(), true,
                    ApiReturnBits(result), duration, 0, operationId,
                    ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, nullptr, nullptr,
                    nullptr, nullptr, &fields);
            }
            if (result && startup.requested() && (!startup.added() ||
                !(fields.flags & Ksword::Evidence::ApiProcessCreateThreadIdentity))) {
                SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent",
                    L"ChildStartupSuspendIdentityUnavailable", ERROR_INVALID_HANDLE,
                    L"operationId=" + std::to_wstring(operationId) +
                    L" childPid=" + std::to_wstring(fields.targetPid) +
                    L" childTid=" + std::to_wstring(fields.targetTid) +
                    L" suspendHandleCaptured=" + std::to_wstring(startup.added() ? 1 : 0) +
                    L" threadIdentity=" + std::to_wstring(
                        (fields.flags & Ksword::Evidence::ApiProcessCreateThreadIdentity) ? 1 : 0));
            }
            AutoInjectChildIfRequested(result, startup.information(), operationId, &fields);
        }


        void RetryPendingHooksFromHook();

        // HookedLdrLoadDll 作用：
        // - 输入：ntdll LdrLoadDll 的原始参数；
        // - 处理：先调用原函数，再在成功加载模块后补装延迟 Hook；
        // - 返回：保持原始 NTSTATUS，不改写加载器语义。
        NTSTATUS NTAPI HookedLdrLoadDll(PWSTR searchPathPointer, PULONG dllCharacteristicsPointer, PUNICODE_STRING dllNamePointer, PHANDLE moduleHandlePointer)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_ldrLoadDllOriginal(searchPathPointer, dllCharacteristicsPointer, dllNamePointer, moduleHandlePointer);
            }, [&](NTSTATUS statusValue, const ApiCallDuration& duration, DWORD, int) {
            if (NT_SUCCESS(statusValue))
            {
                RetryPendingHooksFromHook();
            }
            if (ActiveConfig().enableLoader)
            {
                wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
                AppendWideText(detailBuffer, L"path=");
                AppendUnicodeStringText(detailBuffer, dllNamePointer);
                AppendWideText(detailBuffer, L" search=");
                if (searchPathPointer && reinterpret_cast<std::uintptr_t>(searchPathPointer) <= 0xFFFF)
                {
                    AppendWideText(detailBuffer, L"tagged:");
                    AppendHexText(detailBuffer, reinterpret_cast<std::uintptr_t>(searchPathPointer));
                }
                else AppendWideText(detailBuffer, searchPathPointer);
                AppendWideText(detailBuffer, L" flags=");
                ULONG flags = 0;
                if (dllCharacteristicsPointer) (void)ReadExportMemory(dllCharacteristicsPointer, &flags, sizeof(flags));
                AppendHexText(detailBuffer, flags);
                AppendWideText(detailBuffer, L" handle=");
                HANDLE module = nullptr;
                if (NT_SUCCESS(statusValue) && moduleHandlePointer) (void)ReadExportMemory(moduleHandlePointer, &module, sizeof(module));
                AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(module));
                SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Loader, L"ntdll", L"LdrLoadDll", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            }
            });
        }

        HMODULE WINAPI HookedLoadLibraryA(const LPCSTR fileNamePointer)
        {
            wchar_t fileNameText[ks::winapi_monitor::kMaxDetailChars]{};
            return ObserveCallbackBoundary([&] {
                const auto text = AnsiToWide(fileNamePointer);
                wcsncpy_s(fileNameText, text.c_str(), _TRUNCATE);
            }, [&] { return g_loadLibraryAOriginal(fileNamePointer); },
            [&](HMODULE moduleHandle, const ApiCallDuration& duration, DWORD lastError, int) {
            if (moduleHandle != nullptr)
            {
                RetryPendingHooksFromHook();
            }
            SendLoaderEventIfEnabled(L"LoadLibraryA", fileNameText, moduleHandle, lastError, std::wstring(), duration);
            });
        }

        HMODULE WINAPI HookedLoadLibraryW(const LPCWSTR fileNamePointer)
        {
            wchar_t fileNameText[ks::winapi_monitor::kMaxDetailChars]{};
            return ObserveCallbackBoundary([&] {
                const auto text = SafeWideText(fileNamePointer);
                wcsncpy_s(fileNameText, text.c_str(), _TRUNCATE);
            }, [&] { return g_loadLibraryWOriginal(fileNamePointer); },
            [&](HMODULE moduleHandle, const ApiCallDuration& duration, DWORD lastError, int) {
            if (moduleHandle != nullptr)
            {
                RetryPendingHooksFromHook();
            }
            SendLoaderEventIfEnabled(L"LoadLibraryW", fileNameText, moduleHandle, lastError, std::wstring(), duration);
            });
        }

        HMODULE WINAPI HookedLoadLibraryExA(const LPCSTR fileNamePointer, HANDLE fileHandle, DWORD flagsValue)
        {
            wchar_t fileNameText[ks::winapi_monitor::kMaxDetailChars]{};
            return ObserveCallbackBoundary([&] {
                const auto text = AnsiToWide(fileNamePointer);
                wcsncpy_s(fileNameText, text.c_str(), _TRUNCATE);
            }, [&] { return g_loadLibraryExAOriginal(fileNamePointer, fileHandle, flagsValue); },
            [&](HMODULE moduleHandle, const ApiCallDuration& duration, DWORD lastError, int) {
            if (moduleHandle != nullptr)
            {
                RetryPendingHooksFromHook();
            }
            SendLoaderEventIfEnabled(L"LoadLibraryExA", fileNameText, moduleHandle, lastError, L" flags=" + HexValue(flagsValue), duration);
            });
        }

        HMODULE WINAPI HookedLoadLibraryExW(const LPCWSTR fileNamePointer, HANDLE fileHandle, DWORD flagsValue)
        {
            wchar_t fileNameText[ks::winapi_monitor::kMaxDetailChars]{};
            return ObserveCallbackBoundary([&] {
                const auto text = SafeWideText(fileNamePointer);
                wcsncpy_s(fileNameText, text.c_str(), _TRUNCATE);
            }, [&] { return g_loadLibraryExWOriginal(fileNamePointer, fileHandle, flagsValue); },
            [&](HMODULE moduleHandle, const ApiCallDuration& duration, DWORD lastError, int) {
            if (moduleHandle != nullptr)
            {
                RetryPendingHooksFromHook();
            }
            SendLoaderEventIfEnabled(L"LoadLibraryExW", fileNameText, moduleHandle, lastError, L" flags=" + HexValue(flagsValue), duration);
            });
        }

        HANDLE WINAPI HookedCreateFileA(LPCSTR fileNamePointer, DWORD desiredAccess, DWORD shareMode, LPSECURITY_ATTRIBUTES securityAttributes, DWORD creationDisposition, DWORD flagsAndAttributes, HANDLE templateFile)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_createFileAOriginal(fileNamePointer, desiredAccess, shareMode, securityAttributes, creationDisposition, flagsAndAttributes, templateFile);
            }

            const auto callClock = BeginApiCallClock();
            HANDLE resultHandle = g_createFileAOriginal(fileNamePointer, desiredAccess, shareMode, securityAttributes, creationDisposition, flagsAndAttributes, templateFile);
            const DWORD lastError = ReadHookLastError();
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildFilePathDetailA(detailBuffer, fileNamePointer, desiredAccess, shareMode, creationDisposition, flagsAndAttributes, resultHandle);
            SendFileEventWithReturn(L"CreateFileA", resultHandle != INVALID_HANDLE_VALUE ? 0 : lastError, detailBuffer, resultHandle, duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }

        HANDLE WINAPI HookedCreateFileW(LPCWSTR fileNamePointer, DWORD desiredAccess, DWORD shareMode, LPSECURITY_ATTRIBUTES securityAttributes, DWORD creationDisposition, DWORD flagsAndAttributes, HANDLE templateFile)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_createFileWOriginal(fileNamePointer, desiredAccess, shareMode, securityAttributes, creationDisposition, flagsAndAttributes, templateFile);
            }

            const auto callClock = BeginApiCallClock();
            HANDLE resultHandle = g_createFileWOriginal(fileNamePointer, desiredAccess, shareMode, securityAttributes, creationDisposition, flagsAndAttributes, templateFile);
            const DWORD lastError = ReadHookLastError();
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildFilePathDetailW(detailBuffer, fileNamePointer, desiredAccess, shareMode, creationDisposition, flagsAndAttributes, resultHandle);
            SendFileEventWithReturn(L"CreateFileW", resultHandle != INVALID_HANDLE_VALUE ? 0 : lastError, detailBuffer, resultHandle, duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }

        HANDLE WINAPI HookedCreateFile2(LPCWSTR fileNamePointer, DWORD desiredAccess, DWORD shareMode, DWORD creationDisposition, LPCREATEFILE2_EXTENDED_PARAMETERS createExParamsPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_createFile2Original(fileNamePointer, desiredAccess, shareMode, creationDisposition, createExParamsPointer);
            }

            const auto callClock = BeginApiCallClock();
            HANDLE resultHandle = g_createFile2Original(fileNamePointer, desiredAccess, shareMode, creationDisposition, createExParamsPointer);
            const DWORD lastError = ReadHookLastError();
            const auto duration = EndApiCallClock(callClock);
            const DWORD flagsValue = createExParamsPointer != nullptr ? createExParamsPointer->dwFileFlags : 0;
            const DWORD attributesValue = createExParamsPointer != nullptr ? createExParamsPointer->dwFileAttributes : 0;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildFilePathDetailW(detailBuffer, fileNamePointer, desiredAccess, shareMode, creationDisposition, flagsValue | attributesValue, resultHandle);
            SendFileEventWithReturn(L"CreateFile2", resultHandle != INVALID_HANDLE_VALUE ? 0 : lastError, detailBuffer, resultHandle, duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }

        #include "AsyncIoHandlers.inc"
        #include "WinsockExtensionHandlers.inc"

        BOOL WINAPI HookedReadFile(HANDLE fileHandle, LPVOID bufferPointer, DWORD bytesToRead, LPDWORD bytesReadPointer, LPOVERLAPPED overlappedPointer)
        {
            if (IsMonitorPipeHandle(fileHandle))
            {
                return g_readFileOriginal(fileHandle, bufferPointer, bytesToRead, bytesReadPointer, overlappedPointer);
            }
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_readFileOriginal(fileHandle, bufferPointer, bytesToRead, bytesReadPointer, overlappedPointer);
            }

            const DWORD incomingError = ReadHookLastError();
            auto operation = BeginIo(reinterpret_cast<std::uintptr_t>(fileHandle), overlappedPointer,
                L"KernelBase", L"ReadFile", ks::winapi_monitor::EventCategory::File, bytesToRead);
            WriteHookLastError(incomingError);
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_readFileOriginal(fileHandle, bufferPointer, bytesToRead, bytesReadPointer, overlappedPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            DWORD transferred = 0;
            const bool transferredKnown = resultValue != FALSE && !overlappedPointer && TrySafeIoValue(bytesReadPointer, &transferred);
            FinishIo(operation, resultValue || lastError == ERROR_IO_PENDING,
                !resultValue && lastError == ERROR_IO_PENDING, resultValue ? 0 : lastError, transferred, transferredKnown);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildHandleTransferDetail(detailBuffer, fileHandle, bytesToRead, transferred, nullptr, transferredKnown);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"ReadFile", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedWriteFile(HANDLE fileHandle, LPCVOID bufferPointer, DWORD bytesToWrite, LPDWORD bytesWrittenPointer, LPOVERLAPPED overlappedPointer)
        {
            if (IsMonitorPipeHandle(fileHandle))
            {
                return g_writeFileOriginal(fileHandle, bufferPointer, bytesToWrite, bytesWrittenPointer, overlappedPointer);
            }
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_writeFileOriginal(fileHandle, bufferPointer, bytesToWrite, bytesWrittenPointer, overlappedPointer);
            }

            const DWORD incomingError = ReadHookLastError();
            auto operation = BeginIo(reinterpret_cast<std::uintptr_t>(fileHandle), overlappedPointer,
                L"KernelBase", L"WriteFile", ks::winapi_monitor::EventCategory::File, bytesToWrite);
            WriteHookLastError(incomingError);
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_writeFileOriginal(fileHandle, bufferPointer, bytesToWrite, bytesWrittenPointer, overlappedPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            DWORD transferred = 0;
            const bool transferredKnown = resultValue != FALSE && !overlappedPointer && TrySafeIoValue(bytesWrittenPointer, &transferred);
            FinishIo(operation, resultValue || lastError == ERROR_IO_PENDING,
                !resultValue && lastError == ERROR_IO_PENDING, resultValue ? 0 : lastError, transferred, transferredKnown);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildHandleTransferDetail(detailBuffer, fileHandle, bytesToWrite, transferred, nullptr, transferredKnown);
            if (transferredKnown && transferred) AppendCompletedWritePath(detailBuffer, fileHandle);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"WriteFile", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        // HookedDeviceIoControl 作用：
        // - 输入：设备句柄、IOCTL 控制码、输入/输出缓冲与重叠结构；
        // - 处理：调用原始 DeviceIoControl 后记录控制码和传输规模，覆盖驱动通信/设备控制行为；
        // - 返回：保持原始 BOOL 结果，并恢复调用者可见的 LastError。
        BOOL WINAPI HookedDeviceIoControl(
            HANDLE deviceHandle,
            DWORD ioControlCode,
            LPVOID inBufferPointer,
            DWORD inBufferSize,
            LPVOID outBufferPointer,
            DWORD outBufferSize,
            LPDWORD bytesReturnedPointer,
            LPOVERLAPPED overlappedPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_deviceIoControlOriginal(deviceHandle, ioControlCode, inBufferPointer, inBufferSize, outBufferPointer, outBufferSize, bytesReturnedPointer, overlappedPointer);
            }

            const DWORD incomingError = ReadHookLastError();
            auto operation = BeginIo(reinterpret_cast<std::uintptr_t>(deviceHandle), overlappedPointer,
                L"KernelBase", L"DeviceIoControl", ks::winapi_monitor::EventCategory::File, outBufferSize);
            WriteHookLastError(incomingError);
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_deviceIoControlOriginal(deviceHandle, ioControlCode, inBufferPointer, inBufferSize, outBufferPointer, outBufferSize, bytesReturnedPointer, overlappedPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            DWORD transferred = 0;
            const bool transferredKnown = resultValue != FALSE && !overlappedPointer && TrySafeIoValue(bytesReturnedPointer, &transferred);
            FinishIo(operation, resultValue || lastError == ERROR_IO_PENDING,
                !resultValue && lastError == ERROR_IO_PENDING, resultValue ? 0 : lastError, transferred, transferredKnown);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(deviceHandle));
            AppendWideText(detailBuffer, L" code=");
            AppendHexText(detailBuffer, ioControlCode);
            AppendWideText(detailBuffer, L" in=");
            AppendUnsignedText(detailBuffer, inBufferSize);
            AppendWideText(detailBuffer, L" out=");
            AppendUnsignedText(detailBuffer, outBufferSize);
            AppendWideText(detailBuffer, L" returned=");
            if (transferredKnown) AppendUnsignedText(detailBuffer, transferred);
            else AppendWideText(detailBuffer, L"unknown");
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"DeviceIoControl", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }







        BOOL WINAPI HookedMoveFileExW(LPCWSTR existingFileNamePointer, LPCWSTR newFileNamePointer, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_moveFileExWOriginal(existingFileNamePointer, newFileNamePointer, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_moveFileExWOriginal(existingFileNamePointer, newFileNamePointer, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailW(detailBuffer, existingFileNamePointer, newFileNamePointer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"MoveFileExW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        // HookedMoveFileWithProgressW：Kernel32 的 MoveFileW 与 MoveFileWithProgressA/W 都经过这里，
        // .NET 的 File.Move 也走 MoveFileW，不会经过 MoveFileExW。摘要与 MoveFileExW 相同，供读侧共用一套解码。
        BOOL WINAPI HookedMoveFileWithProgressW(LPCWSTR existingFileNamePointer, LPCWSTR newFileNamePointer, LPPROGRESS_ROUTINE progressRoutinePointer, LPVOID dataPointer, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_moveFileWithProgressWOriginal(existingFileNamePointer, newFileNamePointer, progressRoutinePointer, dataPointer, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_moveFileWithProgressWOriginal(existingFileNamePointer, newFileNamePointer, progressRoutinePointer, dataPointer, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailW(detailBuffer, existingFileNamePointer, newFileNamePointer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"MoveFileWithProgressW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedMoveFileExA(LPCSTR existingFileNamePointer, LPCSTR newFileNamePointer, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_moveFileExAOriginal(existingFileNamePointer, newFileNamePointer, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_moveFileExAOriginal(existingFileNamePointer, newFileNamePointer, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailA(detailBuffer, existingFileNamePointer, newFileNamePointer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"MoveFileExA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedCopyFileW(LPCWSTR existingFileNamePointer, LPCWSTR newFileNamePointer, BOOL failIfExists)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_copyFileWOriginal(existingFileNamePointer, newFileNamePointer, failIfExists); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_copyFileWOriginal(existingFileNamePointer, newFileNamePointer, failIfExists);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailW(detailBuffer, existingFileNamePointer, newFileNamePointer, failIfExists ? 1 : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CopyFileW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedCopyFileA(LPCSTR existingFileNamePointer, LPCSTR newFileNamePointer, BOOL failIfExists)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_copyFileAOriginal(existingFileNamePointer, newFileNamePointer, failIfExists); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_copyFileAOriginal(existingFileNamePointer, newFileNamePointer, failIfExists);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailA(detailBuffer, existingFileNamePointer, newFileNamePointer, failIfExists ? 1 : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CopyFileA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedCopyFileExW(LPCWSTR existingFileNamePointer, LPCWSTR newFileNamePointer, LPPROGRESS_ROUTINE progressRoutinePointer, LPVOID dataPointer, LPBOOL cancelPointer, DWORD flagsValue)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_copyFileExWOriginal(existingFileNamePointer, newFileNamePointer, progressRoutinePointer, dataPointer, cancelPointer, flagsValue);
            }, [&](BOOL resultValue, const ApiCallDuration& duration, DWORD lastError, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailW(detailBuffer, existingFileNamePointer, newFileNamePointer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CopyFileExW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        BOOL WINAPI HookedCopyFileExA(LPCSTR existingFileNamePointer, LPCSTR newFileNamePointer, LPPROGRESS_ROUTINE progressRoutinePointer, LPVOID dataPointer, LPBOOL cancelPointer, DWORD flagsValue)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_copyFileExAOriginal(existingFileNamePointer, newFileNamePointer, progressRoutinePointer, dataPointer, cancelPointer, flagsValue);
            }, [&](BOOL resultValue, const ApiCallDuration& duration, DWORD lastError, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailA(detailBuffer, existingFileNamePointer, newFileNamePointer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CopyFileExA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        DWORD WINAPI HookedGetFileAttributesW(LPCWSTR fileNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getFileAttributesWOriginal(fileNamePointer); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getFileAttributesWOriginal(fileNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailW(detailBuffer, fileNamePointer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"GetFileAttributesW", resultValue != INVALID_FILE_ATTRIBUTES ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        DWORD WINAPI HookedGetFileAttributesA(LPCSTR fileNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getFileAttributesAOriginal(fileNamePointer); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getFileAttributesAOriginal(fileNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailA(detailBuffer, fileNamePointer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"GetFileAttributesA", resultValue != INVALID_FILE_ATTRIBUTES ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedGetFileAttributesExW(LPCWSTR fileNamePointer, GET_FILEEX_INFO_LEVELS infoLevelValue, LPVOID fileInformationPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getFileAttributesExWOriginal(fileNamePointer, infoLevelValue, fileInformationPointer); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_getFileAttributesExWOriginal(fileNamePointer, infoLevelValue, fileInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailW(detailBuffer, fileNamePointer, static_cast<DWORD>(infoLevelValue));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"GetFileAttributesExW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedGetFileAttributesExA(LPCSTR fileNamePointer, GET_FILEEX_INFO_LEVELS infoLevelValue, LPVOID fileInformationPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getFileAttributesExAOriginal(fileNamePointer, infoLevelValue, fileInformationPointer); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_getFileAttributesExAOriginal(fileNamePointer, infoLevelValue, fileInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailA(detailBuffer, fileNamePointer, static_cast<DWORD>(infoLevelValue));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"GetFileAttributesExA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedSetFileAttributesW(LPCWSTR fileNamePointer, DWORD fileAttributes)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_setFileAttributesWOriginal(fileNamePointer, fileAttributes); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_setFileAttributesWOriginal(fileNamePointer, fileAttributes);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailW(detailBuffer, fileNamePointer, fileAttributes);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"SetFileAttributesW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedSetFileAttributesA(LPCSTR fileNamePointer, DWORD fileAttributes)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_setFileAttributesAOriginal(fileNamePointer, fileAttributes); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_setFileAttributesAOriginal(fileNamePointer, fileAttributes);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailA(detailBuffer, fileNamePointer, fileAttributes);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"SetFileAttributesA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        HANDLE WINAPI HookedFindFirstFileExW(LPCWSTR fileNamePointer, FINDEX_INFO_LEVELS infoLevelValue, LPVOID findFileDataPointer, FINDEX_SEARCH_OPS searchOpValue, LPVOID searchFilterPointer, DWORD additionalFlags)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_findFirstFileExWOriginal(fileNamePointer, infoLevelValue, findFileDataPointer, searchOpValue, searchFilterPointer, additionalFlags); }
            const auto callClock = BeginApiCallClock();
            HANDLE resultHandle = g_findFirstFileExWOriginal(fileNamePointer, infoLevelValue, findFileDataPointer, searchOpValue, searchFilterPointer, additionalFlags);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailW(detailBuffer, fileNamePointer, additionalFlags);
            AppendWideText(detailBuffer, L" info=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(infoLevelValue));
            AppendWideText(detailBuffer, L" search=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(searchOpValue));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"FindFirstFileExW", resultHandle != INVALID_HANDLE_VALUE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultHandle), duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }

        HANDLE WINAPI HookedFindFirstFileExA(LPCSTR fileNamePointer, FINDEX_INFO_LEVELS infoLevelValue, LPVOID findFileDataPointer, FINDEX_SEARCH_OPS searchOpValue, LPVOID searchFilterPointer, DWORD additionalFlags)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_findFirstFileExAOriginal(fileNamePointer, infoLevelValue, findFileDataPointer, searchOpValue, searchFilterPointer, additionalFlags); }
            const auto callClock = BeginApiCallClock();
            HANDLE resultHandle = g_findFirstFileExAOriginal(fileNamePointer, infoLevelValue, findFileDataPointer, searchOpValue, searchFilterPointer, additionalFlags);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailA(detailBuffer, fileNamePointer, additionalFlags);
            AppendWideText(detailBuffer, L" info=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(infoLevelValue));
            AppendWideText(detailBuffer, L" search=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(searchOpValue));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"FindFirstFileExA", resultHandle != INVALID_HANDLE_VALUE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultHandle), duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }

        BOOL WINAPI HookedCreateDirectoryW(LPCWSTR pathNamePointer, LPSECURITY_ATTRIBUTES securityAttributesPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_createDirectoryWOriginal(pathNamePointer, securityAttributesPointer); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_createDirectoryWOriginal(pathNamePointer, securityAttributesPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailW(detailBuffer, pathNamePointer, 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CreateDirectoryW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedCreateDirectoryA(LPCSTR pathNamePointer, LPSECURITY_ATTRIBUTES securityAttributesPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_createDirectoryAOriginal(pathNamePointer, securityAttributesPointer); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_createDirectoryAOriginal(pathNamePointer, securityAttributesPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSinglePathDetailA(detailBuffer, pathNamePointer, 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CreateDirectoryA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedSetFileInformationByHandle(HANDLE fileHandle, FILE_INFO_BY_HANDLE_CLASS fileInformationClass, LPVOID fileInformationPointer, DWORD bufferSize)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_setFileInformationByHandleOriginal(fileHandle, fileInformationClass, fileInformationPointer, bufferSize); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_setFileInformationByHandleOriginal(fileHandle, fileInformationClass, fileInformationPointer, bufferSize);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(fileInformationClass));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, bufferSize);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"SetFileInformationByHandle", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedCreateProcessA(LPCSTR applicationNamePointer, LPSTR commandLinePointer, LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes, BOOL inheritHandles, DWORD creationFlags, LPVOID environmentPointer, LPCSTR currentDirectoryPointer, LPSTARTUPINFOA startupInfoPointer, LPPROCESS_INFORMATION processInfoPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_createProcessAOriginal(applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, creationFlags, environmentPointer, currentDirectoryPointer, startupInfoPointer, processInfoPointer);
            }

            const std::wstring appNameText = AnsiToWide(applicationNamePointer);
            const std::wstring commandLineText = AnsiToWide(commandLinePointer);
            const std::wstring currentDirectoryText = AnsiToWide(currentDirectoryPointer);
            CreatedProcessStartupHold startup(creationFlags);
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_createProcessAOriginal(applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, startup.flags(), environmentPointer, currentDirectoryPointer, startupInfoPointer, processInfoPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            CompleteTrackedProcessCreate(resultValue, processInfoPointer, startup, creationFlags, duration,
                lastError, L"KernelBase", L"CreateProcessA",
                L"app=" + appNameText + L" cmd=" + commandLineText + L" cwd=" + currentDirectoryText +
                    L" flags=" + HexValue(creationFlags) + L" inherit=" + std::to_wstring(inheritHandles != FALSE));
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedCreateProcessW(LPCWSTR applicationNamePointer, LPWSTR commandLinePointer, LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes, BOOL inheritHandles, DWORD creationFlags, LPVOID environmentPointer, LPCWSTR currentDirectoryPointer, LPSTARTUPINFOW startupInfoPointer, LPPROCESS_INFORMATION processInfoPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_createProcessWOriginal(applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, creationFlags, environmentPointer, currentDirectoryPointer, startupInfoPointer, processInfoPointer);
            }

            const std::wstring appNameText = SafeWideText(applicationNamePointer);
            const std::wstring commandLineText = commandLinePointer != nullptr ? std::wstring(commandLinePointer) : std::wstring();
            const std::wstring currentDirectoryText = SafeWideText(currentDirectoryPointer);
            CreatedProcessStartupHold startup(creationFlags);
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_createProcessWOriginal(applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, startup.flags(), environmentPointer, currentDirectoryPointer, startupInfoPointer, processInfoPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            CompleteTrackedProcessCreate(resultValue, processInfoPointer, startup, creationFlags, duration,
                lastError, L"KernelBase", L"CreateProcessW",
                L"app=" + appNameText + L" cmd=" + commandLineText + L" cwd=" + currentDirectoryText +
                    L" flags=" + HexValue(creationFlags) + L" inherit=" + std::to_wstring(inheritHandles != FALSE));
            WriteHookLastError(lastError);
            return resultValue;
        }

        HANDLE WINAPI HookedOpenProcess(DWORD desiredAccess, BOOL inheritHandle, DWORD processId)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_openProcessOriginal(desiredAccess, inheritHandle, processId); }
            const auto callClock = BeginApiCallClock();
            HANDLE resultHandle = g_openProcessOriginal(desiredAccess, inheritHandle, processId);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildProcessHandleDetail(detailBuffer, nullptr, desiredAccess, processId, resultHandle);
            AppendWideText(detailBuffer, L" inherit=");
            AppendUnsignedText(detailBuffer, inheritHandle != FALSE ? 1 : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"OpenProcess", resultHandle != nullptr ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultHandle), duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }

        BOOL WINAPI HookedTerminateProcess(HANDLE processHandle, UINT exitCode)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_terminateProcessOriginal(processHandle, exitCode); }
            const auto callClock = BeginApiCallClock();
            const BOOL resultValue = g_terminateProcessOriginal(processHandle, exitCode);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"process=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(processHandle));
            AppendWideText(detailBuffer, L" exit=");
            AppendUnsignedText(detailBuffer, exitCode);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"TerminateProcess", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        // 本地创建与远程调度共用调用前交接；定义在后，避免为一个入口另建同步协议。
        void PrepareTransferExecution(std::uint64_t pid, std::uint64_t creation,
            std::uint64_t address, ks::winapi_monitor::TransferHandoffKind kind,
            std::uint64_t* armedThrough = nullptr, std::uint64_t* operationIdOut = nullptr,
            HANDLE originalThread = nullptr, std::uint64_t requestOperationId = 0,
            std::uint64_t requestedUtc = 0); // ContextRestore复用AACR1原请求号和原入口UTC。

        HANDLE WINAPI HookedCreateThread(LPSECURITY_ATTRIBUTES threadAttributesPointer, SIZE_T stackSize, LPTHREAD_START_ROUTINE startAddress, LPVOID parameterPointer, DWORD creationFlags, LPDWORD threadIdPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_createThreadOriginal(threadAttributesPointer, stackSize, startAddress, parameterPointer, creationFlags, threadIdPointer); }
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::ThreadCreate,
                GetCurrentProcess(), reinterpret_cast<std::uintptr_t>(startAddress), 0);
            std::uint64_t handoffOperationId = 0; // 与返回包共用同一操作号，后端才能绑定真实返回线程身份。
            // 已接管来源在本进程另起线程时也交接精确入口，映像只请求复用后端既有owner。
            // 私有代码仍沿原范围路线，映像执行资格由同一交接器及原owner核验。
            const DWORD beforeHandoff = ReadHookLastError(); // 身份查询及交接不改变原CreateThread入参错误状态。
            if (!ActiveConfig().transferHandoff.pipeName.empty())
            {
                PrepareTransferExecution(GetCurrentProcessId(),
                    ks::winapi_monitor::transferProcessCreation(GetCurrentProcess()),
                    reinterpret_cast<std::uintptr_t>(startAddress), ks::winapi_monitor::TransferHandoffKind::ThreadCreate,
                    nullptr, &handoffOperationId);
            }
            WriteHookLastError(beforeHandoff);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            HANDLE resultHandle = g_createThreadOriginal(threadAttributesPointer, stackSize, startAddress, parameterPointer, creationFlags, threadIdPointer);
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            observation.CompleteThread(resultHandle != nullptr, resultHandle);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"start=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(startAddress));
            AppendWideText(detailBuffer, L" param=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(parameterPointer));
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, creationFlags);
            AppendWideText(detailBuffer, L" tid=");
            AppendUnsignedText(detailBuffer, observation.fields().targetTid);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(resultHandle));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"CreateThread",
                resultHandle != nullptr ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultHandle), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &observation.fields());
            WriteHookLastError(lastError);
            return resultHandle;
        }

        // 输入真实查询错误和目标范围；独立报告交接缺口，不改写原内存API成功或伪造operationId。
        void ReportExecutableMappingIssue(DWORD error, std::uint64_t address, SIZE_T bytes)
        {
            const DWORD savedError = ReadHookLastError(); // 诊断发包后恢复调用方原错误状态。
            if ((ActiveConfig().transferHandoff.pipeName.empty() &&
                ActiveConfig().imageProtectionHandoff.pipeName.empty()) || !CurrentThreadTracked())
            {
                WriteHookLastError(savedError);
                return;
            }
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{}; // 只含技术范围和错误，不把失败发布为已武装。
            swprintf_s(detail, L"nonimage-execution-unavailable address=0x%llx bytes=%llu error=%lu",
                address, static_cast<unsigned long long>(bytes), error);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"BehaviorAnalysis", L"TransferHandoff",
                error, detail, true, 0, ApiCallDuration{});
            WriteHookLastError(savedError);
        }

        // AACR1请求与原handoff共用操作号空间，耗尽后保持0，不跨协议复用编号。
        std::uint64_t NextTransferOperationId()
        {
            static std::atomic<std::uint64_t> nextOperationId{1};
            auto operationId = nextOperationId.load(std::memory_order_relaxed);
            for (;;)
            {
                if (!operationId) return 0;
                const auto next = operationId + 1;
                if (nextOperationId.compare_exchange_weak(operationId, next,
                    std::memory_order_relaxed, std::memory_order_relaxed)) return operationId;
            }
        }

        // 回调模块共用原handoff编号。函数表只借用常驻函数，不捕获会话或短命对象。
        std::uint64_t NextCallbackOperationId() noexcept { return NextTransferOperationId(); }

        bool CallbackSessionEnabled() noexcept
        {
            return !StopRequested() && !EventsPaused() && ActiveConfig().enableThread &&
                CurrentMonitorSessionIdentity() != 0 && !ActiveConfig().transferHandoff.pipeName.empty();
        }
        bool CallbackRegistrationEnabled() noexcept
        {
            return !g_hookReentryGuard && !IsInlineHookInternalBypassActive() &&
                CallbackSessionEnabled() && CurrentThreadTracked();
        }
        bool ThreadpoolObservationEnabled(ApiThreadpoolPhase phase) noexcept
        {
            // Emit的OnEntry在内部bypass中执行；这里仅在模块进入观察前判定。
            if (g_hookReentryGuard || !CallbackSessionEnabled()) return false;
            return phase == ApiThreadpoolPhase::CallbackPreEntry || CurrentThreadTracked();
        }
        void RunCallbackObservation(void (*work)(void*) noexcept, void* data) noexcept
        {
            const DWORD error = ReadHookLastError();
            const int wsa = ReadHookWsaError();
            {
                ScopedHookGuard guard(false);
                if (!guard.bypass() && CallbackSessionEnabled() && work) work(data);
            }
            WriteHookWsaError(wsa); WriteHookLastError(error);
        }
        bool CallbackSessionsMatch(std::uint64_t registration, std::uint64_t current) noexcept
        {
            return registration && registration == current && registration == CurrentMonitorSessionIdentity() &&
                CallbackSessionEnabled();
        }
        void ReportCallbackObservationUnknown(const wchar_t* reason,
            const ApiCallbackTransferObservation& source, const wchar_t* api = nullptr) noexcept
        {
            const DWORD error = ReadHookLastError();
            const int wsa = ReadHookWsaError();
            static thread_local bool reporting = false;
            if (!reporting) {
                reporting = true;
                try {
                    const ScopedInlineHookInternalBypass bypass;
                    wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
                    _snwprintf_s(detail, _TRUNCATE,
                        L"%s operation=%llu pid=%lu processCreation=%llu tid=%lu threadCreation=%llu callback=0x%llX api=%s",
                        reason, source.operationId, source.currentPid, source.currentProcessCreation,
                        source.currentTid, source.currentThreadCreation, source.callbackAddress, api ? api : L"Unknown");
                    // Internal沿原队列且不受尚未发布的业务scope门禁；只报观察Unknown，
                    // 不解释成原API或callback执行失败。诊断本身拒绝/抛异常均不再递归或重试。
                    (void)SendMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal, L"Agent", L"CallbackObservationUnknown",
                        0, detail, ks::winapi_monitor::EventResultKind::StatusUnknown,
                        ks::winapi_monitor::EventKind::ApiCall, source.operationId);
                } catch (...) {}
                reporting = false;
            }
            WriteHookWsaError(wsa); WriteHookLastError(error);
        }
        void DispatchObservedCallbackEntry(const ApiCallbackRegistrationIdentity& registration,
            const ApiCallbackTransferObservation& entry) noexcept
        {
            const DWORD error = ReadHookLastError();
            const int wsa = ReadHookWsaError();
            // 仅在各observer的原会话/覆盖筛选通过后尝试一次；不重发AACB1或handoff。
            if (!DispatchApiCallbackEntry(registration, entry))
                ReportCallbackObservationUnknown(L"callback-entry-admission-unknown", entry);
            WriteHookWsaError(wsa); WriteHookLastError(error);
        }
        void OnThreadpoolEntry(const ApiThreadpoolEvent& event) noexcept
        {
            // 不另建ScopedHookGuard：现代模块Emit已持内部bypass，不能因此丢首次池线程。
            if (event.phase != ApiThreadpoolPhase::CallbackPreEntry || !event.objectIdentity ||
                !CallbackSessionsMatch(event.sessionIdentity, event.currentSessionIdentity)) return;
            ApiCallbackRegistrationIdentity registration{};
            using Mechanism = Ksword::Evidence::ApiCallbackEntryMechanism;
            switch (event.kind) {
            case ApiThreadpoolKind::Work: registration.mechanism = Mechanism::ThreadpoolWork; break;
            case ApiThreadpoolKind::Simple: registration.mechanism = Mechanism::ThreadpoolSimple; break;
            case ApiThreadpoolKind::Timer: registration.mechanism = Mechanism::ThreadpoolTimer; break;
            case ApiThreadpoolKind::Wait: registration.mechanism = Mechanism::ThreadpoolWait; break;
            case ApiThreadpoolKind::Io: registration.mechanism = Mechanism::ThreadpoolIo; break;
            default: return;
            }
            registration.source = event.creator;
            registration.instanceId = event.objectIdentity;
            registration.sessionIdentity = event.sessionIdentity;
            DispatchObservedCallbackEntry(registration, event.actor);
        }
        bool StrongCallbackSource(const ApiCallbackTransferObservation& source) noexcept
        {
            return source.currentPid && source.currentProcessCreation && source.currentTid &&
                source.currentThreadCreation >= source.currentProcessCreation && source.operationId &&
                source.requestedUtc >= source.currentThreadCreation;
        }
        void OnThreadpoolLifecycle(const ApiThreadpoolEvent& event) noexcept
        {
            // CallbackPreEntry由统一Dispatch独立发AACB1，不借注册API名或目录ID发送进入事实。
            if (!event.api || event.phase == ApiThreadpoolPhase::CallbackPreEntry ||
                wcscmp(event.api, L"ThreadpoolCallbackEntry") == 0 || !CallbackSessionEnabled() || !CurrentThreadTracked()) return;
            const DWORD error = ReadHookLastError();
            const int wsa = ReadHookWsaError();
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            _snwprintf_s(detail, _TRUNCATE,
                L"phase=%u identity=%s lastError=%lu gap=%s instance=%llu session=%llu currentSession=%llu object=0x%llX callback=0x%llX "
                L"registration=%llu/%llu actor=%llu pending=%llu/%u cancelled=%llu/%u",
                unsigned(event.phase), StrongCallbackSource(event.creator) && StrongCallbackSource(event.actor) ? L"strong" : L"Unknown",
                event.lastError, event.gap ? event.gap : L"none", event.objectIdentity, event.sessionIdentity, event.currentSessionIdentity,
                static_cast<unsigned long long>(event.object), static_cast<unsigned long long>(event.callback),
                event.creator.operationId, event.creator.requestedUtc, event.actor.operationId,
                event.pendingWork, event.pendingWorkKnown ? 1u : 0u, event.cancelledWork,
                event.cancelledWorkKnown ? 1u : 0u);
            const bool entry = event.phase == ApiThreadpoolPhase::RegisterRequest ||
                event.phase == ApiThreadpoolPhase::ScheduleRequest || event.phase == ApiThreadpoolPhase::WaitRequest ||
                event.phase == ApiThreadpoolPhase::CancelRequest || event.phase == ApiThreadpoolPhase::CloseRequest;
            try {
                if (!SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"Kernel32", event.api,
                    0, detail, event.hasReturn, event.returnBits, {}, 0, event.actor.operationId,
                    entry ? ks::winapi_monitor::EventResultKind::EntryOnly : ks::winapi_monitor::EventResultKind::StatusUnknown))
                    ReportCallbackObservationUnknown(L"callback-lifecycle-send-unknown", event.actor, event.api);
            } catch (...) {
                ReportCallbackObservationUnknown(L"callback-lifecycle-send-exception-unknown", event.actor, event.api);
            }
            WriteHookWsaError(wsa); WriteHookLastError(error);
        }
        bool LegacyThreadpoolObservationEnabled(ApiLegacyThreadpoolPhase phase) noexcept
        {
            if (g_hookReentryGuard || !CallbackSessionEnabled()) return false;
            return phase == ApiLegacyThreadpoolPhase::CallbackPreEntry || CurrentThreadTracked();
        }
        void OnLegacyThreadpoolEntry(const ApiLegacyThreadpoolEvent& event) noexcept
        {
            if (event.phase != ApiLegacyThreadpoolPhase::CallbackPreEntry || !event.objectIdentity ||
                !CallbackSessionsMatch(event.sessionIdentity, event.currentSessionIdentity)) return;
            ApiCallbackRegistrationIdentity registration{};
            using Mechanism = Ksword::Evidence::ApiCallbackEntryMechanism;
            switch (event.kind) {
            case ApiLegacyThreadpoolKind::WorkItem: registration.mechanism = Mechanism::LegacyWork; break;
            case ApiLegacyThreadpoolKind::RegisteredWait: registration.mechanism = Mechanism::LegacyWait; break;
            case ApiLegacyThreadpoolKind::Timer: registration.mechanism = Mechanism::LegacyTimer; break;
            default: return;
            }
            registration.source = event.creator;
            registration.instanceId = event.objectIdentity;
            registration.sessionIdentity = event.sessionIdentity;
            DispatchObservedCallbackEntry(registration, event.actor);
        }
        void OnLegacyThreadpoolLifecycle(const ApiLegacyThreadpoolEvent& event) noexcept
        {
            if (!event.api || event.phase == ApiLegacyThreadpoolPhase::CallbackPreEntry ||
                wcscmp(event.api, L"LegacyThreadpoolCallbackEntry") == 0 || !CallbackSessionEnabled() || !CurrentThreadTracked()) return;
            const DWORD error = ReadHookLastError();
            const int wsa = ReadHookWsaError();
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            _snwprintf_s(detail, _TRUNCATE,
                L"phase=%u identity=%s lastError=%lu gap=%s instance=%llu session=%llu currentSession=%llu object=0x%llX queue=0x%llX "
                L"registration=%llu/%llu actor=%llu generation=%u drained=%u/%u outcome=%u mode=%u",
                unsigned(event.phase), StrongCallbackSource(event.creator) && StrongCallbackSource(event.actor) ? L"strong" : L"Unknown",
                event.lastError, event.gap ? event.gap : L"none", event.objectIdentity, event.sessionIdentity, event.currentSessionIdentity,
                static_cast<unsigned long long>(event.object), static_cast<unsigned long long>(event.queue),
                event.creator.operationId, event.creator.requestedUtc, event.actor.operationId,
                event.objectGenerationKnown ? 1u : 0u, event.callbacksDrainedKnown ? 1u : 0u,
                event.callbacksDrained ? 1u : 0u, unsigned(event.cancelOutcome), unsigned(event.completionMode));
            const bool entry = event.phase == ApiLegacyThreadpoolPhase::RegisterRequest ||
                event.phase == ApiLegacyThreadpoolPhase::ScheduleRequest || event.phase == ApiLegacyThreadpoolPhase::CancelRequest;
            try {
                if (!SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"Kernel32", event.api,
                    0, detail, event.hasReturn, event.returnBits, {}, 0, event.actor.operationId,
                    entry ? ks::winapi_monitor::EventResultKind::EntryOnly : ks::winapi_monitor::EventResultKind::StatusUnknown))
                    ReportCallbackObservationUnknown(L"callback-lifecycle-send-unknown", event.actor, event.api);
            } catch (...) {
                ReportCallbackObservationUnknown(L"callback-lifecycle-send-exception-unknown", event.actor, event.api);
            }
            WriteHookWsaError(wsa); WriteHookLastError(error);
        }
        void SendVectoredLifecycle(const ApiVectoredHandlerEvent& event) noexcept
        {
            const auto* api = event.kind == ApiVectoredHandlerKind::Exception
                ? (event.stage == ApiVectoredHandlerStage::RemoveReturned ? L"RemoveVectoredExceptionHandler" : L"AddVectoredExceptionHandler")
                : (event.stage == ApiVectoredHandlerStage::RemoveReturned ? L"RemoveVectoredContinueHandler" : L"AddVectoredContinueHandler");
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            _snwprintf_s(detail, _TRUNCATE,
                L"stage=%u coverage=%u identity=%s lastError=%lu instance=%llu registrationOperation=%llu registrationUtc=%llu "
                L"registrationSession=%llu currentSession=%llu gap=%u handler=0x%llX cookie=0x%llX "
                L"first=%lu registering=%lu/%llu/%lu/%llu current=%lu/%llu/%lu/%llu",
                unsigned(event.stage), unsigned(event.coverage),
                StrongCallbackSource(event.registrationSource) && StrongCallbackSource(event.source) ? L"strong" : L"Unknown",
                event.lastError, event.instanceId, event.registrationOperationId,
                event.registrationUtc, event.registrationSession, event.currentSession, event.sessionGap ? 1u : 0u,
                ApiReturnBits(event.originalHandler), ApiReturnBits(event.registration), event.first,
                event.registrationSource.currentPid, event.registrationSource.currentProcessCreation,
                event.registrationSource.currentTid, event.registrationSource.currentThreadCreation,
                event.source.currentPid, event.source.currentProcessCreation, event.source.currentTid,
                event.source.currentThreadCreation);
            const bool removal = event.stage == ApiVectoredHandlerStage::RemoveReturned;
            try {
                (void)SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"Kernel32", api,
                    0, detail, true, removal ? event.removeResult : ApiReturnBits(event.registration), {}, 0,
                    event.source.operationId, ks::winapi_monitor::EventResultKind::StatusUnknown);
            } catch (...) {}
        }
        void OnVectoredEntry(const ApiVectoredHandlerEvent& event) noexcept
        {
            if (event.stage != ApiVectoredHandlerStage::DispatchPreEntry || event.sessionGap ||
                event.coverage != ApiVectoredHandlerCoverage::WrappedRegistration || !event.instanceId ||
                event.sourceSession != event.registrationSession ||
                !CallbackSessionsMatch(event.registrationSession, event.currentSession)) return;
            ApiCallbackRegistrationIdentity registration{};
            registration.mechanism = event.kind == ApiVectoredHandlerKind::Exception
                ? Ksword::Evidence::ApiCallbackEntryMechanism::VectoredException
                : Ksword::Evidence::ApiCallbackEntryMechanism::VectoredContinue;
            registration.source = event.registrationSource;
            registration.instanceId = event.instanceId;
            registration.sessionIdentity = event.registrationSession;
            DispatchObservedCallbackEntry(registration, event.source);
        }
        const wchar_t* FiberOperationName(ApiFiberOperation operation) noexcept
        {
            switch (operation) {
            case ApiFiberOperation::ConvertThread: return L"ConvertThreadToFiber";
            case ApiFiberOperation::ConvertThreadEx: return L"ConvertThreadToFiberEx";
            case ApiFiberOperation::Create: return L"CreateFiber";
            case ApiFiberOperation::CreateEx: return L"CreateFiberEx";
            case ApiFiberOperation::Switch: return L"SwitchToFiber";
            case ApiFiberOperation::Delete: return L"DeleteFiber";
            case ApiFiberOperation::ConvertToThread: return L"ConvertFiberToThread";
            default: return nullptr; // FirstEntry只走独立AACB1，不能冒充系统导出。
            }
        }
        void SendFiberLifecycle(const ApiFiberEvent& event) noexcept
        {
            const auto* api = FiberOperationName(event.operation);
            if (!api) return;
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            _snwprintf_s(detail, _TRUNCATE,
                L"stage=%u coverage=%u identity=%s lastError=%lu instance=%llu registrationOperation=%llu registrationUtc=%llu "
                L"registrationSession=%llu currentSession=%llu gap=%u fiber=0x%llX sourceFiber=0x%llX "
                L"initialStart=0x%llX parameter=0x%llX commit=%llu reserve=%llu flags=%lu "
                L"retired=%u resumeIp=Unknown",
                unsigned(event.stage), unsigned(event.coverage),
                StrongCallbackSource(event.registrationSource) && StrongCallbackSource(event.source) ? L"strong" : L"Unknown",
                event.lastError, event.instanceId, event.creationOperationId,
                event.creationUtc, event.registrationSession, event.currentSession, event.sessionGap ? 1u : 0u,
                ApiReturnBits(event.fiber), ApiReturnBits(event.sourceFiber), ApiReturnBits(event.initialStart),
                ApiReturnBits(event.parameter), static_cast<unsigned long long>(event.stackCommit),
                static_cast<unsigned long long>(event.stackReserve), event.flags, event.retired ? 1u : 0u);
            const bool entry = event.stage == ApiFiberStage::CallRequested;
            const bool pointerResult = event.operation == ApiFiberOperation::Create || event.operation == ApiFiberOperation::CreateEx ||
                event.operation == ApiFiberOperation::ConvertThread || event.operation == ApiFiberOperation::ConvertThreadEx;
            try {
                (void)SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"Kernel32", api,
                    0, detail, !entry && event.resultKnown, pointerResult ? ApiReturnBits(event.fiber) : (event.result ? 1u : 0u),
                    {}, 0, event.source.operationId, entry ? ks::winapi_monitor::EventResultKind::EntryOnly :
                        ks::winapi_monitor::EventResultKind::StatusUnknown);
            } catch (...) {}
        }
        void OnFiberEntry(const ApiFiberEvent& event) noexcept
        {
            if (event.stage != ApiFiberStage::CallbackPreEntry || event.operation != ApiFiberOperation::FirstEntry ||
                event.sessionGap || event.coverage != ApiFiberCoverage::WrappedStartRoutine || !event.instanceId ||
                event.sourceSession != event.registrationSession ||
                !CallbackSessionsMatch(event.registrationSession, event.currentSession)) return;
            ApiCallbackRegistrationIdentity registration{};
            registration.mechanism = Ksword::Evidence::ApiCallbackEntryMechanism::FiberFirstEntry;
            registration.source = event.registrationSource;
            registration.instanceId = event.instanceId;
            registration.sessionIdentity = event.registrationSession;
            DispatchObservedCallbackEntry(registration, event.source);
        }

        std::atomic<bool> g_threadpoolObservationReady{false}; // 进程寿命；重试/新session不重置配置。
        std::atomic<bool> g_threadpoolTimerExReady{false}, g_threadpoolWaitExReady{false};
        std::atomic<bool> g_legacyThreadpoolObservationReady{false};
        void SendCallbackCoverageGap(const wchar_t* api) noexcept
        {
            const DWORD error = ReadHookLastError();
            {
                ScopedHookGuard guard(false);
                if (!guard.bypass() && CallbackSessionEnabled() && CurrentThreadTracked()) {
                    try {
                        (void)SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"Kernel32", api,
                            0, L"coverage=Unknown gap=callback-observer-not-initialized original=passthrough",
                            false, 0, {}, 0, 0, ks::winapi_monitor::EventResultKind::EntryOnly);
                    } catch (...) {}
                }
            }
            WriteHookLastError(error);
        }
        template<class Original, class Observed, class... Args>
        auto InvokeThreadpoolHook(const wchar_t* api, Original original, Observed observed,
            bool optionalReady, Args... args) -> decltype(original(args...))
        {
            const DWORD error = ReadHookLastError();
            const bool ready = g_threadpoolObservationReady.load(std::memory_order_acquire);
            const bool bypass = g_hookReentryGuard || IsInlineHookInternalBypassActive();
            if (!bypass && (!ready || !optionalReady)) SendCallbackCoverageGap(api);
            WriteHookLastError(error);
            // 无guard/锁/拥有型句柄跨原调用，等待/关闭可同步进入用户callback。
            if (!bypass && ready && optionalReady) return observed(args...);
            return original(args...);
        }

        PTP_WORK WINAPI HookedCreateThreadpoolWork(PTP_WORK_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
        { return InvokeThreadpoolHook(L"CreateThreadpoolWork", g_createThreadpoolWorkOriginal, &ObservedCreateThreadpoolWork, true, callback, context, environment); }
        VOID WINAPI HookedSubmitThreadpoolWork(PTP_WORK work)
        { return InvokeThreadpoolHook(L"SubmitThreadpoolWork", g_submitThreadpoolWorkOriginal, &ObservedSubmitThreadpoolWork, true, work); }
        VOID WINAPI HookedWaitForThreadpoolWorkCallbacks(PTP_WORK work, BOOL cancel)
        { return InvokeThreadpoolHook(L"WaitForThreadpoolWorkCallbacks", g_waitForThreadpoolWorkCallbacksOriginal, &ObservedWaitForThreadpoolWorkCallbacks, true, work, cancel); }
        VOID WINAPI HookedCloseThreadpoolWork(PTP_WORK work)
        { return InvokeThreadpoolHook(L"CloseThreadpoolWork", g_closeThreadpoolWorkOriginal, &ObservedCloseThreadpoolWork, true, work); }
        BOOL WINAPI HookedTrySubmitThreadpoolCallback(PTP_SIMPLE_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
        { return InvokeThreadpoolHook(L"TrySubmitThreadpoolCallback", g_trySubmitThreadpoolCallbackOriginal, &ObservedTrySubmitThreadpoolCallback, true, callback, context, environment); }
        PTP_TIMER WINAPI HookedCreateThreadpoolTimer(PTP_TIMER_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
        { return InvokeThreadpoolHook(L"CreateThreadpoolTimer", g_createThreadpoolTimerOriginal, &ObservedCreateThreadpoolTimer, true, callback, context, environment); }
        VOID WINAPI HookedSetThreadpoolTimer(PTP_TIMER timer, PFILETIME due, DWORD period, DWORD window)
        { return InvokeThreadpoolHook(L"SetThreadpoolTimer", g_setThreadpoolTimerOriginal, &ObservedSetThreadpoolTimer, true, timer, due, period, window); }
        BOOL WINAPI HookedSetThreadpoolTimerEx(PTP_TIMER timer, PFILETIME due, DWORD period, DWORD window)
        { return InvokeThreadpoolHook(L"SetThreadpoolTimerEx", g_setThreadpoolTimerExOriginal, &ObservedSetThreadpoolTimerEx, g_threadpoolTimerExReady, timer, due, period, window); }
        VOID WINAPI HookedWaitForThreadpoolTimerCallbacks(PTP_TIMER timer, BOOL cancel)
        { return InvokeThreadpoolHook(L"WaitForThreadpoolTimerCallbacks", g_waitForThreadpoolTimerCallbacksOriginal, &ObservedWaitForThreadpoolTimerCallbacks, true, timer, cancel); }
        VOID WINAPI HookedCloseThreadpoolTimer(PTP_TIMER timer)
        { return InvokeThreadpoolHook(L"CloseThreadpoolTimer", g_closeThreadpoolTimerOriginal, &ObservedCloseThreadpoolTimer, true, timer); }
        PTP_WAIT WINAPI HookedCreateThreadpoolWait(PTP_WAIT_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
        { return InvokeThreadpoolHook(L"CreateThreadpoolWait", g_createThreadpoolWaitOriginal, &ObservedCreateThreadpoolWait, true, callback, context, environment); }
        VOID WINAPI HookedSetThreadpoolWait(PTP_WAIT wait, HANDLE object, PFILETIME timeout)
        { return InvokeThreadpoolHook(L"SetThreadpoolWait", g_setThreadpoolWaitOriginal, &ObservedSetThreadpoolWait, true, wait, object, timeout); }
        BOOL WINAPI HookedSetThreadpoolWaitEx(PTP_WAIT wait, HANDLE object, PFILETIME timeout, PVOID reserved)
        { return InvokeThreadpoolHook(L"SetThreadpoolWaitEx", g_setThreadpoolWaitExOriginal, &ObservedSetThreadpoolWaitEx, g_threadpoolWaitExReady, wait, object, timeout, reserved); }
        VOID WINAPI HookedWaitForThreadpoolWaitCallbacks(PTP_WAIT wait, BOOL cancel)
        { return InvokeThreadpoolHook(L"WaitForThreadpoolWaitCallbacks", g_waitForThreadpoolWaitCallbacksOriginal, &ObservedWaitForThreadpoolWaitCallbacks, true, wait, cancel); }
        VOID WINAPI HookedCloseThreadpoolWait(PTP_WAIT wait)
        { return InvokeThreadpoolHook(L"CloseThreadpoolWait", g_closeThreadpoolWaitOriginal, &ObservedCloseThreadpoolWait, true, wait); }
        PTP_IO WINAPI HookedCreateThreadpoolIo(HANDLE file, PTP_WIN32_IO_CALLBACK callback, PVOID context, PTP_CALLBACK_ENVIRON environment)
        { return InvokeThreadpoolHook(L"CreateThreadpoolIo", g_createThreadpoolIoOriginal, &ObservedCreateThreadpoolIo, true, file, callback, context, environment); }
        VOID WINAPI HookedStartThreadpoolIo(PTP_IO io)
        { return InvokeThreadpoolHook(L"StartThreadpoolIo", g_startThreadpoolIoOriginal, &ObservedStartThreadpoolIo, true, io); }
        VOID WINAPI HookedCancelThreadpoolIo(PTP_IO io)
        { return InvokeThreadpoolHook(L"CancelThreadpoolIo", g_cancelThreadpoolIoOriginal, &ObservedCancelThreadpoolIo, true, io); }
        VOID WINAPI HookedWaitForThreadpoolIoCallbacks(PTP_IO io, BOOL cancel)
        { return InvokeThreadpoolHook(L"WaitForThreadpoolIoCallbacks", g_waitForThreadpoolIoCallbacksOriginal, &ObservedWaitForThreadpoolIoCallbacks, true, io, cancel); }
        VOID WINAPI HookedCloseThreadpoolIo(PTP_IO io)
        { return InvokeThreadpoolHook(L"CloseThreadpoolIo", g_closeThreadpoolIoOriginal, &ObservedCloseThreadpoolIo, true, io); }
        PTP_CLEANUP_GROUP WINAPI HookedCreateThreadpoolCleanupGroup()
        { return InvokeThreadpoolHook(L"CreateThreadpoolCleanupGroup", g_createThreadpoolCleanupGroupOriginal, &ObservedCreateThreadpoolCleanupGroup, true); }
        VOID WINAPI HookedCloseThreadpoolCleanupGroupMembers(PTP_CLEANUP_GROUP group, BOOL cancel, PVOID context)
        { return InvokeThreadpoolHook(L"CloseThreadpoolCleanupGroupMembers", g_closeThreadpoolCleanupGroupMembersOriginal, &ObservedCloseThreadpoolCleanupGroupMembers, true, group, cancel, context); }
        VOID WINAPI HookedCloseThreadpoolCleanupGroup(PTP_CLEANUP_GROUP group)
        { return InvokeThreadpoolHook(L"CloseThreadpoolCleanupGroup", g_closeThreadpoolCleanupGroupOriginal, &ObservedCloseThreadpoolCleanupGroup, true, group); }

        template<class Original, class Observed, class... Args>
        auto InvokeLegacyThreadpoolHook(const wchar_t* api, Original original, Observed observed,
            Args... args) -> decltype(original(args...))
        {
            const DWORD error = ReadHookLastError();
            const bool ready = g_legacyThreadpoolObservationReady.load(std::memory_order_acquire);
            const bool bypass = g_hookReentryGuard || IsInlineHookInternalBypassActive();
            if (!bypass && !ready) SendCallbackCoverageGap(api);
            WriteHookLastError(error);
            if (!bypass && ready) return observed(args...);
            return original(args...);
        }
        BOOL WINAPI HookedQueueUserWorkItem(LPTHREAD_START_ROUTINE callback, PVOID context, ULONG flags)
        { return InvokeLegacyThreadpoolHook(L"QueueUserWorkItem", g_queueUserWorkItemOriginal, &ObservedQueueUserWorkItem, callback, context, flags); }
        BOOL WINAPI HookedRegisterWaitForSingleObject(PHANDLE output, HANDLE object, WAITORTIMERCALLBACK callback, PVOID context, ULONG timeout, ULONG flags)
        { return InvokeLegacyThreadpoolHook(L"RegisterWaitForSingleObject", g_registerWaitForSingleObjectOriginal, &ObservedRegisterWaitForSingleObject, output, object, callback, context, timeout, flags); }
        BOOL WINAPI HookedUnregisterWait(HANDLE wait)
        { return InvokeLegacyThreadpoolHook(L"UnregisterWait", g_unregisterWaitOriginal, &ObservedUnregisterWait, wait); }
        BOOL WINAPI HookedUnregisterWaitEx(HANDLE wait, HANDLE completion)
        { return InvokeLegacyThreadpoolHook(L"UnregisterWaitEx", g_unregisterWaitExOriginal, &ObservedUnregisterWaitEx, wait, completion); }
        HANDLE WINAPI HookedCreateTimerQueue()
        { return InvokeLegacyThreadpoolHook(L"CreateTimerQueue", g_createTimerQueueOriginal, &ObservedCreateTimerQueue); }
        BOOL WINAPI HookedCreateTimerQueueTimer(PHANDLE output, HANDLE queue, WAITORTIMERCALLBACK callback, PVOID context, DWORD due, DWORD period, ULONG flags)
        { return InvokeLegacyThreadpoolHook(L"CreateTimerQueueTimer", g_createTimerQueueTimerOriginal, &ObservedCreateTimerQueueTimer, output, queue, callback, context, due, period, flags); }
        BOOL WINAPI HookedChangeTimerQueueTimer(HANDLE queue, HANDLE timer, ULONG due, ULONG period)
        { return InvokeLegacyThreadpoolHook(L"ChangeTimerQueueTimer", g_changeTimerQueueTimerOriginal, &ObservedChangeTimerQueueTimer, queue, timer, due, period); }
        BOOL WINAPI HookedDeleteTimerQueueTimer(HANDLE queue, HANDLE timer, HANDLE completion)
        { return InvokeLegacyThreadpoolHook(L"DeleteTimerQueueTimer", g_deleteTimerQueueTimerOriginal, &ObservedDeleteTimerQueueTimer, queue, timer, completion); }
        BOOL WINAPI HookedDeleteTimerQueue(HANDLE queue)
        { return InvokeLegacyThreadpoolHook(L"DeleteTimerQueue", g_deleteTimerQueueOriginal, &ObservedDeleteTimerQueue, queue); }
        BOOL WINAPI HookedDeleteTimerQueueEx(HANDLE queue, HANDLE completion)
        { return InvokeLegacyThreadpoolHook(L"DeleteTimerQueueEx", g_deleteTimerQueueExOriginal, &ObservedDeleteTimerQueueEx, queue, completion); }

        ApiVectoredHandlerFunctions VectoredFunctions() noexcept
        {
            ApiVectoredHandlerFunctions functions{};
            functions.addException = g_addVectoredExceptionHandlerOriginal;
            functions.addContinue = g_addVectoredContinueHandlerOriginal;
            functions.removeException = g_removeVectoredExceptionHandlerOriginal;
            functions.removeContinue = g_removeVectoredContinueHandlerOriginal;
            functions.nextOperationId = &NextCallbackOperationId;
            functions.runObservation = &RunCallbackObservation;
            functions.onRegistration = functions.onRemoval = &SendVectoredLifecycle;
            functions.onDispatch = &OnVectoredEntry;
            functions.onPreEntry = nullptr;
            return functions;
        }
        PVOID WINAPI HookedAddVectoredExceptionHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
        {
            const DWORD error = ReadHookLastError();
            const bool observe = CallbackRegistrationEnabled();
            const auto functions = VectoredFunctions();
            WriteHookLastError(error);
            return observe ? ObserveApiAddVectoredExceptionHandler(functions, first, handler)
                : g_addVectoredExceptionHandlerOriginal(first, handler);
        }
        PVOID WINAPI HookedAddVectoredContinueHandler(ULONG first, PVECTORED_EXCEPTION_HANDLER handler)
        {
            const DWORD error = ReadHookLastError();
            const bool observe = CallbackRegistrationEnabled();
            const auto functions = VectoredFunctions();
            WriteHookLastError(error);
            return observe ? ObserveApiAddVectoredContinueHandler(functions, first, handler)
                : g_addVectoredContinueHandlerOriginal(first, handler);
        }
        ULONG WINAPI HookedRemoveVectoredExceptionHandler(PVOID registration)
        {
            if (g_hookReentryGuard || IsInlineHookInternalBypassActive()) return g_removeVectoredExceptionHandlerOriginal(registration);
            return ObserveApiRemoveVectoredExceptionHandler(VectoredFunctions(), registration);
        }
        ULONG WINAPI HookedRemoveVectoredContinueHandler(PVOID registration)
        {
            if (g_hookReentryGuard || IsInlineHookInternalBypassActive()) return g_removeVectoredContinueHandlerOriginal(registration);
            return ObserveApiRemoveVectoredContinueHandler(VectoredFunctions(), registration);
        }
        ApiFiberFunctions FiberFunctions() noexcept
        {
            ApiFiberFunctions functions{};
            functions.convertThread = g_convertThreadToFiberOriginal;
            functions.convertThreadEx = g_convertThreadToFiberExOriginal;
            functions.create = g_createFiberOriginal;
            functions.createEx = g_createFiberExOriginal;
            functions.switchTo = g_switchToFiberOriginal;
            functions.deleteFiber = g_deleteFiberOriginal;
            functions.convertToThread = g_convertFiberToThreadOriginal;
            functions.nextOperationId = &NextCallbackOperationId;
            functions.runObservation = &RunCallbackObservation;
            functions.onLifecycle = &SendFiberLifecycle;
            functions.onFirstEntry = &OnFiberEntry;
            functions.onPreEntry = nullptr;
            return functions;
        }
        LPVOID WINAPI HookedConvertThreadToFiber(LPVOID parameter)
        {
            const DWORD error = ReadHookLastError(); const bool observe = CallbackRegistrationEnabled();
            const auto functions = FiberFunctions(); WriteHookLastError(error);
            return observe ? ObserveApiConvertThreadToFiber(functions, parameter) : g_convertThreadToFiberOriginal(parameter);
        }
        LPVOID WINAPI HookedConvertThreadToFiberEx(LPVOID parameter, DWORD flags)
        {
            const DWORD error = ReadHookLastError(); const bool observe = CallbackRegistrationEnabled();
            const auto functions = FiberFunctions(); WriteHookLastError(error);
            return observe ? ObserveApiConvertThreadToFiberEx(functions, parameter, flags) : g_convertThreadToFiberExOriginal(parameter, flags);
        }
        LPVOID WINAPI HookedCreateFiber(SIZE_T size, LPFIBER_START_ROUTINE start, LPVOID parameter)
        {
            const DWORD error = ReadHookLastError(); const bool observe = CallbackRegistrationEnabled();
            const auto functions = FiberFunctions(); WriteHookLastError(error);
            return observe ? ObserveApiCreateFiber(functions, size, start, parameter) : g_createFiberOriginal(size, start, parameter);
        }
        LPVOID WINAPI HookedCreateFiberEx(SIZE_T commit, SIZE_T reserve, DWORD flags, LPFIBER_START_ROUTINE start, LPVOID parameter)
        {
            const DWORD error = ReadHookLastError(); const bool observe = CallbackRegistrationEnabled();
            const auto functions = FiberFunctions(); WriteHookLastError(error);
            return observe ? ObserveApiCreateFiberEx(functions, commit, reserve, flags, start, parameter)
                : g_createFiberExOriginal(commit, reserve, flags, start, parameter);
        }
        VOID WINAPI HookedSwitchToFiber(LPVOID fiber)
        {
            if (g_hookReentryGuard || IsInlineHookInternalBypassActive()) { g_switchToFiberOriginal(fiber); return; }
            ObserveApiSwitchToFiber(FiberFunctions(), fiber);
        }
        VOID WINAPI HookedDeleteFiber(LPVOID fiber)
        {
            if (g_hookReentryGuard || IsInlineHookInternalBypassActive()) { g_deleteFiberOriginal(fiber); return; }
            ObserveApiDeleteFiber(FiberFunctions(), fiber);
        }
        BOOL WINAPI HookedConvertFiberToThread()
        {
            if (g_hookReentryGuard || IsInlineHookInternalBypassActive()) return g_convertFiberToThreadOriginal();
            return ObserveApiConvertFiberToThread(FiberFunctions());
        }

        void PrepareCallbackHookObservers(std::wstring* detail) noexcept
        {
            if (!g_legacyThreadpoolObservationReady.load(std::memory_order_acquire)) {
                ApiLegacyThreadpoolOriginals originals{};
                originals.QueueWork = g_queueUserWorkItemOriginal;
                originals.RegisterWait = g_registerWaitForSingleObjectOriginal;
                originals.Unregister = g_unregisterWaitOriginal;
                originals.UnregisterEx = g_unregisterWaitExOriginal;
                originals.CreateQueue = g_createTimerQueueOriginal;
                originals.CreateTimer = g_createTimerQueueTimerOriginal;
                originals.ChangeTimer = g_changeTimerQueueTimerOriginal;
                originals.DeleteTimer = g_deleteTimerQueueTimerOriginal;
                originals.DeleteQueue = g_deleteTimerQueueOriginal;
                originals.DeleteQueueEx = g_deleteTimerQueueExOriginal;
                ApiLegacyThreadpoolObservers observers{};
                observers.Enabled = &LegacyThreadpoolObservationEnabled;
                observers.NextOperationId = &NextCallbackOperationId;
                observers.OnEntry = &OnLegacyThreadpoolEntry;
                observers.OnRegister = observers.OnSchedule = observers.OnLifecycle = observers.OnGap = &OnLegacyThreadpoolLifecycle;
                if (InitializeApiLegacyThreadpoolObservation(originals, observers))
                    g_legacyThreadpoolObservationReady.store(true, std::memory_order_release);
                else if (detail && ActiveConfig().enableThread) {
                    try { detail->append(L" | Legacy threadpool observation Unknown: incomplete originals or initialization unavailable; installed wrappers pass through"); }
                    catch (...) {}
                }
            }
            if (g_threadpoolObservationReady.load(std::memory_order_acquire)) return;
            ApiThreadpoolOriginals originals{};
            originals.CreateWork = g_createThreadpoolWorkOriginal;
            originals.SubmitWork = g_submitThreadpoolWorkOriginal;
            originals.WaitWork = g_waitForThreadpoolWorkCallbacksOriginal;
            originals.CloseWork = g_closeThreadpoolWorkOriginal;
            originals.TrySubmit = g_trySubmitThreadpoolCallbackOriginal;
            originals.CreateTimer = g_createThreadpoolTimerOriginal;
            originals.SetTimer = g_setThreadpoolTimerOriginal;
            originals.WaitTimer = g_waitForThreadpoolTimerCallbacksOriginal;
            originals.CloseTimer = g_closeThreadpoolTimerOriginal;
            originals.SetTimerEx = g_setThreadpoolTimerExOriginal;
            originals.CreateWait = g_createThreadpoolWaitOriginal;
            originals.SetWait = g_setThreadpoolWaitOriginal;
            originals.WaitWait = g_waitForThreadpoolWaitCallbacksOriginal;
            originals.CloseWait = g_closeThreadpoolWaitOriginal;
            originals.SetWaitEx = g_setThreadpoolWaitExOriginal;
            originals.CreateIo = g_createThreadpoolIoOriginal;
            originals.StartIo = g_startThreadpoolIoOriginal;
            originals.CancelIo = g_cancelThreadpoolIoOriginal;
            originals.WaitIo = g_waitForThreadpoolIoCallbacksOriginal;
            originals.CloseIo = g_closeThreadpoolIoOriginal;
            originals.CreateGroup = g_createThreadpoolCleanupGroupOriginal;
            originals.CloseGroupMembers = g_closeThreadpoolCleanupGroupMembersOriginal;
            originals.CloseGroup = g_closeThreadpoolCleanupGroupOriginal;
            ApiThreadpoolObservers observers{};
            observers.Enabled = &ThreadpoolObservationEnabled;
            observers.NextOperationId = &NextCallbackOperationId;
            observers.OnEntry = &OnThreadpoolEntry;
            observers.OnRegister = observers.OnSchedule = observers.OnLifecycle = observers.OnGap = &OnThreadpoolLifecycle;
            if (InitializeApiThreadpoolObservation(originals, observers)) {
                g_threadpoolTimerExReady = originals.SetTimerEx != nullptr;
                g_threadpoolWaitExReady = originals.SetWaitEx != nullptr;
                g_threadpoolObservationReady.store(true, std::memory_order_release);
            } else if (detail && ActiveConfig().enableThread) {
                try { detail->append(L" | Threadpool observation Unknown: incomplete originals or initialization unavailable; installed wrappers pass through"); }
                catch (...) {}
            }
        }

        // 调用者的ScopedHookGuard覆盖身份查询和同步交接；ContextRestore在原API前退净guard。
        // 输入强实例、请求入口与入口种类；Resume/ContextRestore可传原线程句柄，仅查询强身份。
        // 可选输出ACK实际覆盖的半开终点及操作号，失败仍通过独立原包报告，原API由外层原样调用。
        void PrepareTransferExecution(std::uint64_t pid, std::uint64_t creation,
            std::uint64_t address, ks::winapi_monitor::TransferHandoffKind kind,
            std::uint64_t* armedThrough, std::uint64_t* operationIdOut, HANDLE originalThread,
            std::uint64_t requestOperationId, std::uint64_t requestedUtc)
        {
            if (armedThrough) *armedThrough = 0; // 未取得有效ACK时不授予范围推进依据。
            if (operationIdOut) *operationIdOut = 0; // 无真实交接请求时不伪造原包关联键。
            if (kind == ks::winapi_monitor::TransferHandoffKind::ContextRestore &&
                (!requestOperationId || !originalThread || pid != GetCurrentProcessId())) return;
            const auto& endpoint = ActiveConfig().transferHandoff;
            if (endpoint.pipeName.empty() || !pid || pid > MAXDWORD || !creation || !address || !CurrentThreadTracked()) return;
            const DWORD savedError = ReadHookLastError();
            if (pid == GetCurrentProcessId())
            {
                // 自身映像仅接精确调度入口，范围种类不能把写入起点冒充执行地址。
                // 自有NX可能已经去掉X位；是否为原owner页由外部准入核验，新页仍须本来可执行。
                MEMORY_BASIC_INFORMATION memory{}; // 本地查询仅筛选，不取得页保护或线程暂停责任。
                const auto queried = VirtualQuery(reinterpret_cast<const void*>(static_cast<std::uintptr_t>(address)),
                    &memory, sizeof(memory)); // 不读取调用者指针，不解码或执行目标代码。
                const bool exactEntry = kind == ks::winapi_monitor::TransferHandoffKind::ThreadCreate ||
                    kind == ks::winapi_monitor::TransferHandoffKind::Apc ||
                    kind == ks::winapi_monitor::TransferHandoffKind::Context ||
                    kind == ks::winapi_monitor::TransferHandoffKind::ThreadResume ||
                    kind == ks::winapi_monitor::TransferHandoffKind::ContextRestore; // 恢复仍只设防输入请求IP。
                const bool imageEntry = exactEntry && memory.Type == MEM_IMAGE;
                if (queried != sizeof(memory) || memory.State != MEM_COMMIT ||
                    (memory.Type != MEM_PRIVATE && memory.Type != MEM_MAPPED && !imageEntry) ||
                    (memory.Protect & PAGE_GUARD))
                {
                    WriteHookLastError(savedError);
                    return;
                }
                // mapped普通X/RX/RWX及原owner的NX交给主机复核；COW不按普通RW语义接管。
                if (memory.Type == MEM_MAPPED && (memory.Protect & 0xff) == PAGE_EXECUTE_WRITECOPY)
                {
                    ReportExecutableMappingIssue(ERROR_NOT_SUPPORTED, address, memory.RegionSize);
                    WriteHookLastError(savedError);
                    return;
                }
            }
            ks::winapi_monitor::TransferHandoffRequest request{};
            request.kind = static_cast<DWORD>(kind);
            request.targetPid = static_cast<DWORD>(pid);
            request.targetCreation = creation;
            request.address = address;
            request.requestedUtc = requestedUtc; // 交给共享客户端保留；旧入口0仍由原客户端取时。
            // 已有线程调度都保留原句柄的双强身份；APC/Context不能退成进程范围请求。
            // ThreadCreate的线程尚未存在，仍只在原成功返回后绑定真实新线程。
            if ((kind == ks::winapi_monitor::TransferHandoffKind::ThreadResume ||
                kind == ks::winapi_monitor::TransferHandoffKind::ContextRestore ||
                kind == ks::winapi_monitor::TransferHandoffKind::Apc ||
                kind == ks::winapi_monitor::TransferHandoffKind::Context) && originalThread)
            {
                const DWORD targetTid = GetThreadId(originalThread); // 原恢复句柄所指的真实线程编号。
                const auto targetThreadCreation = ks::winapi_monitor::transferThreadCreation(originalThread); // 同一原对象代次。
                if (targetTid && targetThreadCreation && GetProcessIdOfThread(originalThread) == request.targetPid)
                {
                    request.targetTid = targetTid;
                    request.targetThreadCreation = targetThreadCreation;
                }
            }
            if (kind == ks::winapi_monitor::TransferHandoffKind::ContextRestore &&
                (!request.targetTid || !request.targetThreadCreation || request.targetTid != GetCurrentThreadId()))
            {
                WriteHookLastError(savedError);
                return;
            }
            // 非ProcessCreate的creationFlags/creationFlagsKnown及reservedV6始终沿零初始化。
            request.operationId = requestOperationId ? requestOperationId : NextTransferOperationId();
            if (!request.operationId) { WriteHookLastError(savedError); return; }
            if (operationIdOut) *operationIdOut = request.operationId; // 原API结果包复用这一真实请求号。
            ks::winapi_monitor::TransferHandoffResponse response{};
            const bool armed = ks::winapi_monitor::requestTransferHandoff(endpoint, request, response);
            const DWORD error = armed ? ERROR_SUCCESS : ReadHookLastError();
            if (armedThrough && armed && response.rangeBytes && response.rangeBase <= address &&
                response.rangeBytes <= UINT64_MAX - response.rangeBase && address - response.rangeBase < response.rangeBytes)
            {
                *armedThrough = response.rangeBase + response.rangeBytes; // 沿owner真实ACK，不使用交接前的合并RegionSize。
            }
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            swprintf_s(detail, L"handoff-v2 operation=%llu kind=%lu targetPid=%lu creation=%llu address=0x%llx armed=%u rangeBase=0x%llx rangeBytes=%llu error=%lu",
                request.operationId, request.kind, request.targetPid, creation, address, armed ? 1u : 0u,
                response.rangeBase, response.rangeBytes, error);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"BehaviorAnalysis", L"TransferHandoff",
                error, detail, true, armed ? 1 : 0, ApiCallDuration{}, 0, request.operationId); // 原包结构化编号与准入回执一致。
            WriteHookLastError(savedError);
        }

        #include "ApiWindowHookHandlers.inc"

        // HookedCreateRemoteThread：processHandle/startAddress 为原目标和请求入口；其余原参数原样转发。
        // 仅采集真实返回线程身份，不解引用 threadIdPointer，也不证明该线程实际执行。
        HANDLE WINAPI HookedCreateRemoteThread(HANDLE processHandle, LPSECURITY_ATTRIBUTES threadAttributesPointer, SIZE_T stackSize, LPTHREAD_START_ROUTINE startAddress, LPVOID parameterPointer, DWORD creationFlags, LPDWORD threadIdPointer)
        {
            ScopedHookGuard guardValue; // 禁止观察查询及嵌套原 API 重复发业务包。
            if (guardValue.bypass()) {
                return g_createRemoteThreadOriginal(processHandle, threadAttributesPointer, stackSize, startAddress, parameterPointer, creationFlags, threadIdPointer);
            }
            // observation：冻结进程身份和原请求入口，调用后采集返回线程身份。
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::ThreadCreate,
                processHandle, reinterpret_cast<std::uintptr_t>(startAddress), 0);
            std::uint64_t handoffOperationId = 0;
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                observation.fields().startAddress, ks::winapi_monitor::TransferHandoffKind::ThreadCreate,
                nullptr, &handoffOperationId);
            const auto callClock = BeginApiCallClock(); // 原调用耗时计时起点。
            observation.MarkEntry();
            HANDLE resultHandle = g_createRemoteThreadOriginal(processHandle, threadAttributesPointer, stackSize, startAddress, parameterPointer, creationFlags, threadIdPointer); // 原返回句柄。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用的耗时结果。
            const DWORD lastError = ReadHookLastError(); // 观察完成后恢复的原调用错误状态。
            observation.CompleteThread(resultHandle != nullptr, resultHandle);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"CreateRemoteThread",
                resultHandle != nullptr ? 0 : lastError, L"", true, ApiReturnBits(resultHandle), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &observation.fields());
            WriteHookLastError(lastError);
            return resultHandle;
        }

        // CreateRemoteThreadEx直接调用也必须先交接；输入原API参数，输出原句柄和LastError。
        // 不读取调用者的输出指针，成功后从返回线程句柄取得真实线程身份。
        HANDLE WINAPI HookedCreateRemoteThreadEx(HANDLE processHandle, LPSECURITY_ATTRIBUTES threadAttributes,
            SIZE_T stackSize, LPTHREAD_START_ROUTINE startAddress, LPVOID parameterPointer, DWORD creationFlags,
            LPPROC_THREAD_ATTRIBUTE_LIST attributeListPointer, LPDWORD threadIdPointer)
        {
            ScopedHookGuard guardValue; // 同名入口与内部NtCreateThreadEx只记录最外层调用。
            if (guardValue.bypass())
            {
                return g_createRemoteThreadExOriginal(processHandle, threadAttributes, stackSize, startAddress,
                    parameterPointer, creationFlags, attributeListPointer, threadIdPointer);
            }
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::ThreadCreate,
                processHandle, reinterpret_cast<std::uintptr_t>(startAddress), 0); // 固定调用双方实例与请求入口。
            std::uint64_t handoffOperationId = 0;
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                observation.fields().startAddress, ks::winapi_monitor::TransferHandoffKind::ThreadCreate,
                nullptr, &handoffOperationId);
            const auto callClock = BeginApiCallClock(); // 只计原API执行，不把布防等待并入其耗时。
            observation.MarkEntry();
            HANDLE resultHandle = g_createRemoteThreadExOriginal(processHandle, threadAttributes, stackSize,
                startAddress, parameterPointer, creationFlags, attributeListPointer, threadIdPointer); // 原始返回句柄。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原API耗时。
            const DWORD lastError = ReadHookLastError(); // 观察查询不改变调用者随后读取的错误码。
            observation.CompleteThread(resultHandle != nullptr, resultHandle);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"CreateRemoteThreadEx",
                resultHandle != nullptr ? 0 : lastError, L"", true, ApiReturnBits(resultHandle), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &observation.fields());
            WriteHookLastError(lastError);
            return resultHandle;
        }

        // 输入原目标句柄及实际范围，按实时回读的MEM_PRIVATE或MEM_MAPPED执行页交接，不改写真实类型。
        // 写前请求与写后实际前缀、分配/改保护共用扫描；不接管当前Hook/助手自身所在进程。
        void PrepareRemoteNonImageExecutableRange(HANDLE processHandle, const void* address, SIZE_T bytes,
            ks::winapi_monitor::TransferHandoffKind kind = ks::winapi_monitor::TransferHandoffKind::ExecutableRegion)
        {
            const DWORD savedError = ReadHookLastError(); // 观察查询及交接不得改变原内存API的LastError。
            if (ActiveConfig().transferHandoff.pipeName.empty() || !address || !bytes)
            {
                return;
            }
            const DWORD pid = GetProcessId(processHandle); // 从原调用的真实句柄取得目标，不接受裸PID替换。
            if (pid)
            {
                auto cursor = reinterpret_cast<std::uintptr_t>(address); // 尚未检查的真实返回范围起点。
                const auto creation = ks::winapi_monitor::transferProcessCreation(processHandle); // 全范围共用同一对象身份。
                if (bytes > UINTPTR_MAX - cursor)
                {
                    WriteHookLastError(savedError);
                    return;
                }
                const auto end = cursor + bytes; // 原操作实际范围的半开终点，不扫描整个目标地址空间。
                while (creation && cursor < end)
                {
                    MEMORY_BASIC_INFORMATION memory{}; // 每段保护可能不同，不能只凭首地址跳过后面的执行区域。
                    if (VirtualQueryEx(processHandle, reinterpret_cast<const void*>(cursor), &memory, sizeof(memory)) != sizeof(memory))
                    {
                        const DWORD queryError = ReadHookLastError(); // 真实查询失败不能静默代表范围已覆盖。
                        ReportExecutableMappingIssue(queryError ? queryError : ERROR_INVALID_DATA, cursor, end - cursor);
                        break;
                    }
                    const auto base = reinterpret_cast<std::uintptr_t>(memory.BaseAddress); // 当前区域的系统回读基址。
                    if (!memory.RegionSize || memory.RegionSize > UINTPTR_MAX - base || base + memory.RegionSize <= cursor)
                    {
                        ReportExecutableMappingIssue(ERROR_INVALID_DATA, cursor, end - cursor);
                        break;
                    }
                    auto next = base + memory.RegionSize; // 未发生交接时按本次查询区域单调推进。
                    if (memory.State == MEM_COMMIT && (memory.Type == MEM_PRIVATE || memory.Type == MEM_MAPPED) && !(memory.Protect & PAGE_GUARD) &&
                        (memory.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)))
                    {
                        // mapped COW或附加保护修饰位不在本批语义内；单列错误，不把跳过冒充执行区已覆盖。
                        if (memory.Type == MEM_MAPPED && memory.Protect != PAGE_EXECUTE &&
                            memory.Protect != PAGE_EXECUTE_READ && memory.Protect != PAGE_EXECUTE_READWRITE)
                        {
                            ReportExecutableMappingIssue(ERROR_NOT_SUPPORTED, cursor,
                                static_cast<SIZE_T>((std::min)(next, end) - cursor));
                            cursor = next;
                            continue;
                        }
                        std::uint64_t armedThrough = 0; // 同一系统区域可能只有前半段已被原owner登记。
                        PrepareTransferExecution(pid, creation, cursor, kind, &armedThrough);
                        if (armedThrough > cursor && armedThrough < next)
                        {
                            next = static_cast<std::uintptr_t>(armedThrough); // 继续检查未覆盖尾部，不跨过新出现的相邻X页。
                        }
                    }
                    cursor = next; // 下一次查询采用交接后的真实拆区，直到原内存操作范围完整检查完毕。
                }
            }
            WriteHookLastError(savedError);
        }

        // 分配/改保护入口先用原请求快速排除非执行操作；实际状态仍交共享扫描重新核验。
        void PrepareRemoteExecutableRegion(HANDLE processHandle, const void* address, SIZE_T bytes, DWORD protection)
        {
            if (protection & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))
            {
                PrepareRemoteNonImageExecutableRange(processHandle, address, bytes);
            }
        }

        // 输入同次节映射观察和原目标句柄；仅对身份稳定、成功读回的真实输出范围同步交接。
        void PrepareObservedMappedExecution(HANDLE processHandle, const Ksword::Evidence::ApiSectionMapFieldsV1& fields)
        {
            if (ActiveConfig().transferHandoff.pipeName.empty() || !CurrentThreadTracked())
            {
                return;
            }
            constexpr auto required = Ksword::Evidence::ApiSectionMapTargetIdentity |
                Ksword::Evidence::ApiSectionMapTargetStable | Ksword::Evidence::ApiSectionMapMappedBase |
                Ksword::Evidence::ApiSectionMapMappedBytes; // 请求值不能代替成功输出或身份复核。
            if ((fields.flags & required) != required || !fields.mappedBase || !fields.mappedBytes ||
                fields.mappedBase > UINTPTR_MAX || fields.mappedBytes > UINTPTR_MAX ||
                fields.mappedBytes > UINTPTR_MAX - fields.mappedBase)
            {
                if (!ActiveConfig().transferHandoff.pipeName.empty())
                {
                    ReportExecutableMappingIssue(ERROR_INVALID_DATA, fields.mappedBase, 0);
                }
                return;
            }
            // 扫描前再核对原句柄强身份，避免观察后的句柄槽替换被当作同一目标。
            if (GetProcessId(processHandle) != fields.targetPid ||
                ks::winapi_monitor::transferProcessCreation(processHandle) != fields.targetCreationFileTime)
            {
                ReportExecutableMappingIssue(ERROR_INVALID_HANDLE, fields.mappedBase, static_cast<SIZE_T>(fields.mappedBytes));
                return;
            }
            // 地址不携带类型推测，主机必须再次查询真实type，不将mapped改称private。
            PrepareRemoteNonImageExecutableRange(processHandle,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(fields.mappedBase)),
                static_cast<SIZE_T>(fields.mappedBytes));
        }

        // Freeze actual MEM_IMAGE spans before the original protect call. The begin
        // ACK registers an explicit coverage interval; only the real return closes it.
        class ObservedImageProtectionCall final
        {
        public:
            ObservedImageProtectionCall(HANDLE process, const Ksword::Evidence::ApiMemoryLifecycleFieldsV1& fields,
                std::uint64_t operation) : operation_(operation), creation_(fields.targetCreationFileTime),
                pid_(static_cast<DWORD>(fields.targetPid)), protection_(static_cast<DWORD>(fields.newProtection))
            {
                namespace e = Ksword::Evidence;
                constexpr auto required = e::ApiMemoryTargetIdentity | e::ApiMemoryRequestedBase | e::ApiMemoryRequestedBytes;
                const DWORD saved = ReadHookLastError();
                const auto& config = ActiveConfig();
                const auto& endpoint = config.imageProtectionHandoff.pipeName.empty() ? config.transferHandoff : config.imageProtectionHandoff;
                if (endpoint.pipeName.empty() || !CurrentThreadTracked() || !operation || (fields.flags & required) != required ||
                    !fields.requestedBase || !fields.requestedBytes || fields.requestedBase > UINTPTR_MAX ||
                    fields.requestedBytes > UINTPTR_MAX - fields.requestedBase) { WriteHookLastError(saved); return; }
                if (GetProcessId(process) != pid_ || ks::winapi_monitor::transferProcessCreation(process) != creation_) {
                    // 上面已确认 requestedBytes 不超过 UINTPTR_MAX，x86 下转换为 SIZE_T 不会截断。
                    ReportExecutableMappingIssue(ERROR_INVALID_HANDLE, fields.requestedBase, static_cast<SIZE_T>(fields.requestedBytes));
                    WriteHookLastError(saved); return;
                }
                if (!config.imageProtectionSelfOwnerEnabled && pid_ == GetCurrentProcessId()) {
                    WriteHookLastError(saved); return; // 原强身份确为自身且冻结owner无写页责任；原保护API及返回包仍照常。
                }
                SYSTEM_INFO system{};
                GetSystemInfo(&system);
                const auto page = static_cast<std::uint64_t>(system.dwPageSize);
                if (!page || fields.requestedBase + fields.requestedBytes > UINTPTR_MAX - (page - 1)) {
                    WriteHookLastError(saved); return;
                }
                const auto begin = fields.requestedBase / page * page;
                const auto limit = (fields.requestedBase + fields.requestedBytes + page - 1) / page * page;
                base_ = begin; bytes_ = limit - begin;
                // 只在控制器冻结为主映像且原句柄确为自身时提前筛选。未知/远程/显式模块范围仍交原owner。
                const auto mainImage = config.imageProtectionSelfMainOnly && pid_ == GetCurrentProcessId()
                    ? GetModuleHandleW(nullptr) : nullptr;
                try {
                    std::uint64_t previousAllocation = 0;
                    for (auto cursor = begin; cursor < limit;) {
                        MEMORY_BASIC_INFORMATION memory{};
                        if (VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(cursor)),
                            &memory, sizeof(memory)) != sizeof(memory)) { spans_.clear(); break; }
                        const auto base = reinterpret_cast<std::uintptr_t>(memory.BaseAddress);
                        if (base > cursor || !memory.RegionSize || memory.RegionSize > UINTPTR_MAX - base || base + memory.RegionSize <= cursor) {
                            spans_.clear(); break;
                        }
                        const auto end = (std::min)(limit, static_cast<std::uint64_t>(base + memory.RegionSize));
                        const auto allocation = reinterpret_cast<std::uintptr_t>(memory.AllocationBase);
                        if (memory.State == MEM_COMMIT && memory.Type == MEM_IMAGE &&
                            (!mainImage || memory.AllocationBase == mainImage)) {
                            if (!spans_.empty() && previousAllocation == allocation && spans_.back().base + spans_.back().bytes == cursor)
                                spans_.back().bytes += end - cursor;
                            else spans_.push_back({cursor, end - cursor});
                            previousAllocation = allocation;
                        } else previousAllocation = 0;
                        cursor = end;
                    }
                } catch (...) { spans_.clear(); }
                // All allocation occurs before acquiring a begin registration.
                for (auto& span : spans_) (void)Send(span, 1);
                WriteHookLastError(saved);
            }

            void Complete(bool succeeded, const Ksword::Evidence::ApiMemoryLifecycleFieldsV1& fields)
            {
                const DWORD saved = ReadHookLastError();
                for (auto& span : spans_) {
                    if (!span.terminalRequired) continue; // 仅原认证ACK明确未登记时省去terminal，不缓存范围或下一次保护调用。
                    // A lost begin ACK can leave a real registration. Always try its
                    // exact terminal phase; an unregistered operation stays rejected.
                    if (!succeeded) { (void)Send(span, 2); continue; }
                    constexpr auto required = Ksword::Evidence::ApiMemoryTargetStable | Ksword::Evidence::ApiMemoryOutputBase |
                        Ksword::Evidence::ApiMemoryOutputBytes;
                    if ((fields.flags & required) != required || fields.targetPid != pid_ || fields.targetCreationFileTime != creation_ ||
                        fields.outputBase != base_ || fields.outputBytes != bytes_ ||
                        span.base < fields.outputBase || span.base - fields.outputBase > fields.outputBytes ||
                        span.bytes > fields.outputBytes - (span.base - fields.outputBase)) {
                        // span 来自页对齐后的本进程地址范围，长度不超过 UINTPTR_MAX，x86 下转换为 SIZE_T 不会截断。
                        ReportExecutableMappingIssue(ERROR_INVALID_DATA, span.base, static_cast<SIZE_T>(span.bytes)); continue;
                    }
                    (void)Send(span, 0);
                }
                WriteHookLastError(saved);
            }
        private:
            struct Span { std::uint64_t base, bytes; bool terminalRequired = true; };
            bool Send(Span& span, DWORD phase)
            {
                namespace m = ks::winapi_monitor;
                const auto& config = ActiveConfig();
                const auto& endpoint = config.imageProtectionHandoff.pipeName.empty() ? config.transferHandoff : config.imageProtectionHandoff;
                m::TransferHandoffRequest request;
                request.kind = static_cast<DWORD>(m::TransferHandoffKind::ImageProtection);
                request.targetPid = pid_; request.targetCreation = creation_;
                request.address = span.base; request.operationId = operation_;
                m::ImageProtectionHandoffFields protection{span.bytes, protection_, phase};
                m::TransferHandoffResponse response;
                const bool accepted = m::requestTransferHandoff(endpoint, request, response, nullptr, &protection,
                    phase == 1 ? &span.terminalRequired : nullptr);
                const DWORD error = accepted ? ERROR_SUCCESS : ReadHookLastError();
                wchar_t detail[m::kMaxDetailChars]{};
                swprintf_s(detail, L"image-protection-handoff-v2 operation=%llu targetPid=%lu creation=%llu address=0x%llx bytes=%llu protection=%lu phase=%lu accepted=%u error=%lu terminalRequired=%u",
                    operation_, pid_, creation_, span.base, span.bytes, protection_, phase, accepted ? 1u : 0u, error,
                    span.terminalRequired ? 1u : 0u);
                SendRawEventWithMetrics(m::EventCategory::Memory, L"BehaviorAnalysis", L"TransferHandoff",
                    error, detail, true, accepted ? 1 : 0, ApiCallDuration{}, 0, operation_);
                return accepted;
            }
            std::uint64_t operation_, creation_;
            std::uint64_t base_ = 0, bytes_ = 0;
            DWORD pid_, protection_;
            std::vector<Span> spans_;
        };

        // Win32没有输出长度参数；输入原返回指针及请求长度，查询同一分配的实际视图区间。
        // 零长度沿同一AllocationBase查到视图末尾；非零长度按系统页对齐，并逐区确认未越过映射。
        void PrepareWin32MappedExecution(ApiSectionMapObservation& observation, HANDLE processHandle,
            PVOID mappedBase, SIZE_T requestedBytes)
        {
            if (!mappedBase || ActiveConfig().transferHandoff.pipeName.empty() || !CurrentThreadTracked())
            {
                return;
            }
            const DWORD savedError = ReadHookLastError(); // 查询和同步交接不得覆盖原MapView返回错误。
            const auto begin = reinterpret_cast<std::uintptr_t>(mappedBase); // 只采用本次成功返回地址。
            SYSTEM_INFO system{}; // 实际系统页大小，用于成功请求的视图末页对齐。
            GetSystemInfo(&system);
            SIZE_T actualBytes = 0; // 仅全部区间查询成功后交给观察器作为输出事实。
            std::uintptr_t limit = UINTPTR_MAX; // 零长度由分配边界结束，不用人为大小上限。
            DWORD queryError = ERROR_SUCCESS; // 查询失败独立报告，不改变MapView原成功结果。
            if (!system.dwPageSize || requestedBytes > UINTPTR_MAX - begin ||
                (requestedBytes && begin + requestedBytes > UINTPTR_MAX - (system.dwPageSize - 1)))
            {
                queryError = ERROR_ARITHMETIC_OVERFLOW;
            }
            else if (requestedBytes)
            {
                limit = ((begin + requestedBytes + system.dwPageSize - 1) / system.dwPageSize) * system.dwPageSize;
            }
            PVOID allocationBase = nullptr; // 首区真实分配身份，后续不能跨到相邻映射。
            auto cursor = begin; // 按系统区间单调推进，只查询本次返回视图。
            while (!queryError && cursor < limit)
            {
                MEMORY_BASIC_INFORMATION memory{}; // 每区当前分配边界；不凭文件大小或请求保护猜测。
                if (VirtualQueryEx(processHandle, reinterpret_cast<const void*>(cursor), &memory, sizeof(memory)) != sizeof(memory))
                {
                    queryError = ReadHookLastError();
                    if (!queryError)
                    {
                        queryError = ERROR_INVALID_DATA;
                    }
                    break;
                }
                if (cursor != begin && memory.AllocationBase != allocationBase)
                {
                    if (requestedBytes) queryError = ERROR_INVALID_ADDRESS;
                    break;
                }
                const auto regionBase = reinterpret_cast<std::uintptr_t>(memory.BaseAddress); // 原系统区域首地址。
                if (!memory.AllocationBase || (memory.Type != MEM_MAPPED && memory.Type != MEM_IMAGE) ||
                    (cursor == begin && reinterpret_cast<std::uintptr_t>(memory.AllocationBase) != begin) ||
                    !memory.RegionSize || regionBase > cursor || memory.RegionSize > UINTPTR_MAX - regionBase ||
                    regionBase + memory.RegionSize <= cursor)
                {
                    queryError = ERROR_INVALID_ADDRESS;
                    break;
                }
                allocationBase = memory.AllocationBase;
                // 上方已核对指针容量；显式统一uintptr_t，兼容Win32的SIZE_T与uintptr_t不同基础类型。
                const auto regionEnd = regionBase + static_cast<std::uintptr_t>(memory.RegionSize);
                cursor = (std::min)(limit, regionEnd);
                actualBytes = cursor - begin;
            }
            // Complete只复核同一借用句柄；失败查询不置长度有效位，不能按已查前缀发布完整交接。
            observation.Complete(true, &mappedBase, queryError ? nullptr : &actualBytes);
            if (queryError)
            {
                ReportExecutableMappingIssue(queryError, begin, actualBytes);
            }
            else
            {
                PrepareObservedMappedExecution(processHandle, observation.fields());
            }
            WriteHookLastError(savedError);
        }

        // 写前只准备强目标的观察；不读取源缓冲区，不构造完成长度或执行证据。
        std::uint64_t PrepareWriteObservation(const Ksword::Evidence::ApiInjectionFieldsV1& fields)
        {
            const DWORD savedError = ReadHookLastError();
            const auto& endpoint = ActiveConfig().transferHandoff;
            if (endpoint.pipeName.empty() || !(fields.flags & Ksword::Evidence::ApiInjectionTargetIdentity) ||
                !fields.requestedBytes || !fields.address || !fields.targetCreationFileTime ||
                fields.targetPid <= 4 || fields.targetPid > MAXDWORD || fields.targetPid == GetCurrentProcessId() ||
                fields.targetPid == endpoint.hostPid) return 0;
            ks::winapi_monitor::TransferHandoffRequest request{};
            request.kind = static_cast<DWORD>(ks::winapi_monitor::TransferHandoffKind::WriteObservationPrepare);
            request.targetPid = static_cast<DWORD>(fields.targetPid);
            request.targetCreation = fields.targetCreationFileTime;
            request.operationId = NextTransferOperationId();
            if (!request.operationId) return 0;
            ks::winapi_monitor::TransferHandoffResponse response{};
            const bool ready = ks::winapi_monitor::requestTransferHandoff(endpoint, request, response);
            const DWORD error = ready ? ERROR_SUCCESS : ReadHookLastError();
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            swprintf_s(detail, L"write-observation-preparation operation=%llu kind=%lu targetPid=%lu creation=%llu ready=%u error=%lu",
                request.operationId, request.kind, request.targetPid, request.targetCreation, ready ? 1u : 0u, error);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"BehaviorAnalysis", L"TransferHandoff",
                error, detail, true, ready ? 1 : 0, ApiCallDuration{}, 0, request.operationId);
            WriteHookLastError(savedError);
            return request.operationId; // 失败也沿原操作号保存；原内存API返回值及实际长度独立记录。
        }

        // 已有X页必须在原写入发生前交接，否则目标已有线程可在写后ACK前执行新字节。
        // 这里只给请求涉及的现存private/mapped普通X区域设防，不宣称写入成功；实际完成仍由原AAIP1保存。
        void PrepareExecutableWrite(HANDLE processHandle, const Ksword::Evidence::ApiInjectionFieldsV1& fields)
        {
            constexpr auto required = Ksword::Evidence::ApiInjectionTargetIdentity;
            if ((fields.flags & required) != required || !fields.requestedBytes ||
                static_cast<std::uint64_t>(static_cast<std::uintptr_t>(fields.address)) != fields.address ||
                static_cast<std::uint64_t>(static_cast<SIZE_T>(fields.requestedBytes)) != fields.requestedBytes)
            {
                return;
            }
            PrepareRemoteNonImageExecutableRange(processHandle,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(fields.address)),
                static_cast<SIZE_T>(fields.requestedBytes), ks::winapi_monitor::TransferHandoffKind::ExecutableWritePrepare);
        }

        // 成功写入既有执行页也须自动接管，不能要求随后一定出现改保护或新线程API。
        // 输入安全回读的AAIP1实际长度和强身份；缺长度时保持原证据未知，不用请求长度补造。
        void PrepareWrittenExecutableRegion(HANDLE processHandle, const Ksword::Evidence::ApiInjectionFieldsV1& fields)
        {
            constexpr auto required = Ksword::Evidence::ApiInjectionTargetIdentity |
                Ksword::Evidence::ApiInjectionTargetStable | Ksword::Evidence::ApiInjectionCompletedLength;
            if ((fields.flags & required) != required || !fields.completedBytes ||
                fields.completedBytes > fields.requestedBytes ||
                static_cast<std::uint64_t>(static_cast<std::uintptr_t>(fields.address)) != fields.address ||
                static_cast<std::uint64_t>(static_cast<SIZE_T>(fields.completedBytes)) != fields.completedBytes)
            {
                return;
            }
            PrepareRemoteNonImageExecutableRange(processHandle,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(fields.address)),
                static_cast<SIZE_T>(fields.completedBytes)); // 只扫描实际写入前缀，不扩大到未完成尾部。
        }

        // 直接Nt内存入口成功后调用；输入已安全读回的AAIM1值，只交接强身份稳定且输出完整的实际范围。
        void PrepareObservedExecutableRegion(HANDLE processHandle, const Ksword::Evidence::ApiMemoryLifecycleFieldsV1& fields)
        {
            constexpr auto required = Ksword::Evidence::ApiMemoryTargetIdentity |
                Ksword::Evidence::ApiMemoryTargetStable | Ksword::Evidence::ApiMemoryOutputBase |
                Ksword::Evidence::ApiMemoryOutputBytes; // 缺输出时不能用调用前请求补造实际设防范围。
            if ((fields.flags & required) != required || fields.status < 0 ||
                static_cast<std::uint64_t>(static_cast<std::uintptr_t>(fields.outputBase)) != fields.outputBase ||
                static_cast<std::uint64_t>(static_cast<SIZE_T>(fields.outputBytes)) != fields.outputBytes)
            {
                return;
            }
            PrepareRemoteExecutableRegion(processHandle,
                reinterpret_cast<const void*>(static_cast<std::uintptr_t>(fields.outputBase)),
                static_cast<SIZE_T>(fields.outputBytes), static_cast<DWORD>(fields.newProtection));
        }

        // 本地分配独立观察最外层调用；内层NT入口被guard跳过，必须在原返回前完成执行区交接。
        // 输入和返回仍为VirtualAlloc原语义，当前进程伪句柄只用于真实身份查询，不表示远程分配。
        LPVOID WINAPI HookedVirtualAlloc(LPVOID baseAddress, SIZE_T sizeValue, DWORD allocationType, DWORD protectValue)
        {
            const DWORD entryError = ReadHookLastError(); // 额外观察前冻结原调用应接收的错误状态。
            ScopedHookGuard guardValue; // 原调用内部和观察查询均不重复发包。
            if (guardValue.bypass())
            {
                WriteHookLastError(entryError);
                return g_virtualAllocOriginal(baseAddress, sizeValue, allocationType, protectValue);
            }
            const HANDLE processHandle = ::GetCurrentProcess(); // 真实本地对象，不另开进程句柄。
            const auto callClock = BeginApiCallClock(); // 只计原API，不计返回后的同步交接。
            WriteHookLastError(entryError);
            LPVOID resultPointer = g_virtualAllocOriginal(baseAddress, sizeValue, allocationType, protectValue); // 原API仅调用一次。
            const DWORD lastError = ReadHookLastError(); // 先冻结原返回错误，再进行计时和采集。
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRemoteMemoryDetail(detailBuffer, processHandle, resultPointer != nullptr ? resultPointer : baseAddress,
                static_cast<std::uint64_t>(sizeValue), allocationType, protectValue); // 复用Ex版请求/返回摘要，不伪造NT输出范围。
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"VirtualAlloc",
                resultPointer != nullptr ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultPointer), duration);
            if (resultPointer != nullptr)
            {
                PrepareRemoteExecutableRegion(processHandle, resultPointer, sizeValue, protectValue); // 真实本地强身份及原内存类型/X回读沿共享扫描。
            }
            WriteHookLastError(lastError);
            return resultPointer;
        }

        // 本地改保护与Ex版共用成功后执行区扫描；既有写API仍使用共享WritePrepare屏障。
        // 不在本调用前撤X干扰旧保护输出，不从范围起点推导执行入口。
        BOOL WINAPI HookedVirtualProtect(LPVOID baseAddress, SIZE_T sizeValue, DWORD newProtect, PDWORD oldProtectPointer)
        {
            const DWORD entryError = ReadHookLastError(); // 保护器和交接前保存原API入口错误。
            ScopedHookGuard guardValue; // 内层NT入口旁路后由本Hook保留唯一业务事实。
            if (guardValue.bypass())
            {
                WriteHookLastError(entryError);
                return g_virtualProtectOriginal(baseAddress, sizeValue, newProtect, oldProtectPointer);
            }
            const HANDLE processHandle = ::GetCurrentProcess(); // 当前进程身份由共享扫描从真实句柄回读。
            ApiMemoryLifecycleObservation lifecycle(processHandle, baseAddress, sizeValue, newProtect);
            const auto operationId = NextTransferOperationId();
            ObservedImageProtectionCall protectionCall(processHandle, lifecycle.fields(), operationId);
            const auto callClock = BeginApiCallClock(); // 同步交接等待不计入原调用耗时。
            WriteHookLastError(entryError);
            lifecycle.MarkEntry();
            const BOOL resultValue = g_virtualProtectOriginal(baseAddress, sizeValue, newProtect, oldProtectPointer); // 全部原参数仅转发一次。
            lifecycle.MarkReturn();
            const DWORD lastError = ReadHookLastError(); // 失败的输出参数不读取。
            const auto duration = EndApiCallClock(callClock);
            DWORD oldProtect = 0; // 只有成功且安全读回才代表旧保护，零值本身不代表已采。
            const bool oldProtectKnown = resultValue != FALSE && TrySafeIoValue(oldProtectPointer, &oldProtect);
            SYSTEM_INFO pageInfo{};
            GetSystemInfo(&pageInfo); // VirtualProtect的成功影响范围按系统页精确舍入，不用固定4KiB。
            lifecycle.CompleteWin32Protect(resultValue != FALSE, lastError, oldProtect, oldProtectKnown,
                pageInfo.dwPageSize);
            protectionCall.Complete(resultValue != FALSE, lifecycle.fields());
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRemoteMemoryDetail(detailBuffer, processHandle, baseAddress, static_cast<std::uint64_t>(sizeValue),
                oldProtect, newProtect);
            AppendWideText(detailBuffer, L" oldProtectKnown=");
            AppendUnsignedText(detailBuffer, oldProtectKnown ? 1 : 0); // 未采旧值与已知零保护分开。
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"VirtualProtect",
                resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration,
                0, operationId, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, &lifecycle.fields());
            if (resultValue != FALSE)
            {
                PrepareRemoteExecutableRegion(processHandle, baseAddress, sizeValue, newProtect); // 成功后重新核验，先前NX被原API替换时也重新设防。
            }
            WriteHookLastError(lastError);
            return resultValue;
        }

        LPVOID WINAPI HookedVirtualAllocEx(HANDLE processHandle, LPVOID addressPointer, SIZE_T sizeValue, DWORD allocationType, DWORD protectValue)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_virtualAllocExOriginal(processHandle, addressPointer, sizeValue, allocationType, protectValue);
            }
            ApiMemoryLifecycleObservation observation(Ksword::Evidence::ApiMemoryOperation::AllocateWin32,
                processHandle, addressPointer, sizeValue, allocationType, protectValue);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const LPVOID resultPointer = g_virtualAllocExOriginal(processHandle, addressPointer, sizeValue, allocationType, protectValue);
            const DWORD lastError = ReadHookLastError();
            const int lastWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.CompleteWin32Allocation(resultPointer, lastError);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"VirtualAllocEx",
                resultPointer != nullptr ? 0 : lastError, L"", true, ApiReturnBits(resultPointer), duration,
                0, NextTransferOperationId(), ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, &observation.fields());
            if (resultPointer != nullptr)
            {
                PrepareRemoteExecutableRegion(processHandle, resultPointer, sizeValue, protectValue); // 成功分配才交接，返回指针和原时钟不变。
            }
            WriteHookWsaError(lastWsa);
            WriteHookLastError(lastError);
            return resultPointer;
        }

        BOOL WINAPI HookedVirtualFreeEx(HANDLE processHandle, LPVOID addressPointer, SIZE_T sizeValue, DWORD freeType)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_virtualFreeExOriginal(processHandle, addressPointer, sizeValue, freeType);
            }
            ApiMemoryLifecycleObservation observation(Ksword::Evidence::ApiMemoryOperation::FreeWin32,
                processHandle, addressPointer, sizeValue, freeType, 0);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const BOOL resultValue = g_virtualFreeExOriginal(processHandle, addressPointer, sizeValue, freeType);
            const DWORD lastError = ReadHookLastError();
            const int lastWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.CompleteWin32Free(resultValue, lastError);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"VirtualFreeEx",
                resultValue != FALSE ? 0 : lastError, L"", true, ApiReturnBits(resultValue), duration,
                0, NextTransferOperationId(), ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(lastWsa);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedVirtualProtectEx(HANDLE processHandle, LPVOID addressPointer, SIZE_T sizeValue, DWORD newProtect, PDWORD oldProtectPointer)
        {
            const DWORD entryError = ReadHookLastError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { WriteHookLastError(entryError); return g_virtualProtectExOriginal(processHandle, addressPointer, sizeValue, newProtect, oldProtectPointer); }
            ApiMemoryLifecycleObservation lifecycle(processHandle, addressPointer, sizeValue, newProtect);
            const auto operationId = NextTransferOperationId();
            ObservedImageProtectionCall protectionCall(processHandle, lifecycle.fields(), operationId);
            const auto callClock = BeginApiCallClock();
            WriteHookLastError(entryError);
            lifecycle.MarkEntry();
            const BOOL resultValue = g_virtualProtectExOriginal(processHandle, addressPointer, sizeValue, newProtect, oldProtectPointer);
            lifecycle.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            DWORD oldProtect = 0;
            // 复用已有页属性/完整区间预检，成功后的旧保护读取不消费已有guard。
            const bool oldProtectKnown = resultValue != FALSE && oldProtectPointer &&
                ReadExportMemory(oldProtectPointer, &oldProtect, sizeof(oldProtect));
            SYSTEM_INFO pageInfo{};
            GetSystemInfo(&pageInfo);
            lifecycle.CompleteWin32Protect(resultValue != FALSE, lastError, oldProtect, oldProtectKnown,
                pageInfo.dwPageSize);
            protectionCall.Complete(resultValue != FALSE, lifecycle.fields());
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRemoteMemoryDetail(detailBuffer, processHandle, addressPointer, static_cast<std::uint64_t>(sizeValue),
                oldProtectKnown ? oldProtect : 0, newProtect);
            AppendWideText(detailBuffer, L" oldProtectKnown=");
            AppendUnsignedText(detailBuffer, oldProtectKnown ? 1 : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"VirtualProtectEx",
                resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration,
                0, operationId, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, &lifecycle.fields());
            if (resultValue != FALSE)
            {
                PrepareRemoteExecutableRegion(processHandle, addressPointer, sizeValue, newProtect); // 成功改保护后重新核对新执行范围。
            }
            WriteHookLastError(lastError);
            return resultValue;
        }

        // HookedWriteProcessMemory：原样转发 processHandle/baseAddress/bufferPointer/sizeValue/bytesWrittenPointer。
        // 成功后才安全读实际写入长度，不以请求长度冒充实际写入范围。
        BOOL WINAPI HookedWriteProcessMemory(HANDLE processHandle, LPVOID baseAddress, LPCVOID bufferPointer, SIZE_T sizeValue, SIZE_T* bytesWrittenPointer)
        {
            ScopedHookGuard guardValue; // 采集查询与嵌套原 API 的重入保护。
            if (guardValue.bypass()) {
                return g_writeProcessMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesWrittenPointer);
            }
            // observation：本次写入的原目标、请求范围和前后代次。
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::MemoryWrite,
                processHandle, reinterpret_cast<std::uintptr_t>(baseAddress), sizeValue);
            const auto writeOperationId = PrepareWriteObservation(observation.fields());
            PrepareExecutableWrite(processHandle, observation.fields()); // 先让既有X私有页NX就绪，再执行原写入。
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            const BOOL resultValue = g_writeProcessMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesWrittenPointer); // 原 BOOL 返回。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 原调用 LastError，观察后恢复。
            observation.CompleteWrite(resultValue != FALSE, bytesWrittenPointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"WriteProcessMemory",
                resultValue != FALSE ? 0 : lastError, L"", true, ApiReturnBits(resultValue), duration,
                0, writeOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &observation.fields());
            if (resultValue != FALSE)
            {
                PrepareWrittenExecutableRegion(processHandle, observation.fields()); // 原返回前发现既有X私有页中的新写入。
            }
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOL WINAPI HookedReadProcessMemory(HANDLE processHandle, LPCVOID baseAddress, LPVOID bufferPointer, SIZE_T sizeValue, SIZE_T* bytesReadPointer)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_readProcessMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesReadPointer);
            }
            ApiMemoryReadObservation observation(processHandle, reinterpret_cast<std::uintptr_t>(baseAddress),
                reinterpret_cast<std::uintptr_t>(bufferPointer), sizeValue);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const BOOL resultValue = g_readProcessMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesReadPointer);
            const DWORD returnedError = ReadHookLastError();
            const int returnedWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.Complete(resultValue != FALSE, bytesReadPointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"ReadProcessMemory",
                resultValue != FALSE ? 0 : returnedError, L"", true, ApiReturnBits(resultValue), duration,
                0, 0, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return resultValue;
        }

        // HookedOpenThread 作用：
        // - 输入：线程访问掩码、继承标志和线程 ID；
        // - 处理：记录线程句柄打开，补齐后续 Suspend/Resume/Context/APC 链路上游；
        // - 返回：保持 OpenThread 原始 HANDLE，并恢复 LastError。
        HANDLE WINAPI HookedOpenThread(DWORD desiredAccess, BOOL inheritHandle, DWORD threadId)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_openThreadOriginal(desiredAccess, inheritHandle, threadId); }
            const auto callClock = BeginApiCallClock();
            HANDLE resultHandle = g_openThreadOriginal(desiredAccess, inheritHandle, threadId);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"tid=");
            AppendUnsignedText(detailBuffer, threadId);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" inherit=");
            AppendUnsignedText(detailBuffer, inheritHandle != FALSE ? 1 : 0);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(resultHandle));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"OpenThread", resultHandle != nullptr ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultHandle), duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }

        // HookedSuspendThread 作用：
        // - 输入：目标线程句柄；
        // - 处理：只观察原挂起结果、旧计数和强目标身份，不授予交接或执行资格；
        // - 返回：保持原 DWORD 返回和入口/返回错误域。
        DWORD WINAPI HookedSuspendThread(HANDLE threadHandle)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_suspendThreadOriginal(threadHandle);
            }
            ApiThreadSuspendObservation observation(threadHandle);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const DWORD resultValue = g_suspendThreadOriginal(threadHandle);
            const DWORD returnedError = ReadHookLastError();
            const int returnedWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.CompleteWin32(resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread,
                L"KernelBase", L"SuspendThread", resultValue != MAXDWORD ? 0 : returnedError,
                L"", true, ApiReturnBits(resultValue), duration,
                0, 0, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                nullptr, nullptr, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return resultValue;
        }

        // 输入原线程身份采集结果和恢复字段引用；输出仅合并身份/时点，不重新查询或改写已观察 IP。
        // 稳定位显式转换，不能把通用采集器的位值直接当作 AATR1 位值。
        void CopyThreadResumeIdentity(const ApiThreadTargetFields& identity,
            Ksword::Evidence::ApiThreadResumeFieldsV1& fields)
        {
            using namespace Ksword::Evidence;
            if (identity.flags & ThreadTargetActor)
            {
                fields.flags |= ApiThreadResumeActorIdentity;
            }
            if (identity.flags & ThreadTargetProcess)
            {
                fields.flags |= ApiThreadResumeTargetIdentity;
            }
            if (identity.flags & ThreadTargetThread)
            {
                fields.flags |= ApiThreadResumeThreadIdentity;
            }
            if (identity.flags & ThreadTargetStable)
            {
                fields.flags |= ApiThreadResumeTargetStable;
            }
            // 原句柄的真实身份和原调用 QPC 共用一份采集结果，零值不自动获得有效位。
            fields.actorCreationFileTime = identity.actorCreationFileTime;
            fields.targetPid = identity.targetPid;
            fields.targetCreationFileTime = identity.targetCreationFileTime;
            fields.targetTid = identity.targetTid;
            fields.targetThreadCreationFileTime = identity.targetThreadCreationFileTime;
            fields.enterQpc = identity.enterQpc;
            fields.returnQpc = identity.returnQpc;
            fields.inputThreadHandle = identity.inputThreadHandle;
        }

        // 输入原恢复句柄、已冻结身份及恢复字段；输出恢复前可读IP，复用原精确执行交接。
        // 不增加暂停或线程句柄权限；未配置交接也采集 IP，读取结果不是“已经暂停/已经执行”的证明。
        void PrepareResumedPrivateExecution(HANDLE threadHandle, const ApiThreadTargetObservation& identity,
            Ksword::Evidence::ApiThreadResumeFieldsV1& resumeFields, std::uint64_t& handoffOperationId)
        {
            using namespace Ksword::Evidence;
            handoffOperationId = 0; // 未实际提交交接时，原返回包不伪造关联编号。
            resumeFields.contextArchitecture = sizeof(void*) * 8; // 仅表示所取 CONTEXT 的 ABI，不表示目标架构。
            struct QueryScope {
                DWORD savedError = ReadHookLastError();
                HANDLE process = nullptr; // 只读架构查询句柄，持续绑定同一进程对象。
                ~QueryScope() { if (process) ::CloseHandle(process); WriteHookLastError(savedError); }
            } queryScope;
            const auto unavailable = [&](ApiThreadResumeContextStatus status, DWORD error = 0) {
                resumeFields.contextStatus = status;
                resumeFields.contextError = error; // 观察错误不写入原调用的返回槽。
            };
            const auto& originalIdentity = identity.fields();
            constexpr auto required = ThreadTargetProcess | ThreadTargetThread;
            if ((originalIdentity.flags & required) != required) {
                unavailable(ApiThreadResumeContextStatus::IdentityUnavailable);
                return;
            }
            // GetThreadContext对当前执行线程返回的上下文不可靠；不发布这一特殊句柄的假IP。
            if (originalIdentity.targetTid == GetCurrentThreadId())
            {
                unavailable(ApiThreadResumeContextStatus::CurrentThread);
                return;
            }
            queryScope.process = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE,
                static_cast<DWORD>(originalIdentity.targetPid)); // 不申请上下文写入/暂停权限，不调整权限或重开线程。
            if (!queryScope.process) {
                unavailable(ApiThreadResumeContextStatus::ProcessOpenFailed, ReadHookLastError());
                return;
            }
            const auto creation = [](const FILETIME& time) {
                return (static_cast<std::uint64_t>(time.dwHighDateTime) << 32) | time.dwLowDateTime;
            };
            const auto sameProcess = [&] {
                FILETIME created{}, exited{}, kernel{}, user{};
                if (!::GetProcessTimes(queryScope.process, &created, &exited, &kernel, &user)) {
                    unavailable(ApiThreadResumeContextStatus::ProcessIdentityQueryFailed, ReadHookLastError());
                    return false;
                }
                if (creation(created) != originalIdentity.targetCreationFileTime) {
                    unavailable(ApiThreadResumeContextStatus::IdentityChanged);
                    return false;
                }
                return true;
            };
            const auto sameThread = [&] {
                const auto tid = ::GetThreadId(threadHandle); // 始终使用调用方原授权句柄。
                if (!tid) {
                    unavailable(ApiThreadResumeContextStatus::ThreadIdentityQueryFailed, ReadHookLastError());
                    return false;
                }
                const auto pid = ::GetProcessIdOfThread(threadHandle);
                if (!pid) {
                    unavailable(ApiThreadResumeContextStatus::ThreadIdentityQueryFailed, ReadHookLastError());
                    return false;
                }
                FILETIME created{}, exited{}, kernel{}, user{};
                if (!::GetThreadTimes(threadHandle, &created, &exited, &kernel, &user)) {
                    unavailable(ApiThreadResumeContextStatus::ThreadIdentityQueryFailed, ReadHookLastError());
                    return false;
                }
                if (pid != originalIdentity.targetPid || tid != originalIdentity.targetTid ||
                    creation(created) != originalIdentity.targetThreadCreationFileTime) {
                    unavailable(ApiThreadResumeContextStatus::IdentityChanged);
                    return false;
                }
                return true;
            };
            if (!sameProcess() || !sameThread()) return;
            USHORT targetMachine = IMAGE_FILE_MACHINE_UNKNOWN;
            if (!ks::winapi_monitor::queryProcessMachine(queryScope.process, &targetMachine, nullptr)) {
                const auto error = ReadHookLastError();
                resumeFields.targetMachine = targetMachine; // 不支持的实际 machine 也按原值保留。
                unavailable(ApiThreadResumeContextStatus::ArchitectureQueryFailed, error);
                return;
            }
            resumeFields.targetMachine = targetMachine;
            if (targetMachine != ks::winapi_monitor::currentMachine()) {
                unavailable(ApiThreadResumeContextStatus::ArchitectureMismatch);
                return; // 不将 WOW64 的 native RIP 解释成 32 位 EIP，也不发布该 RIP 的执行资格。
            }
            if (!g_getThreadContextOriginal) {
                unavailable(ApiThreadResumeContextStatus::ContextApiUnavailable, ERROR_PROC_NOT_FOUND);
                return;
            }
            CONTEXT context{}; // 当前 ABI 的控制寄存器，仅使用原句柄现有上下文读取权限。
            context.ContextFlags = CONTEXT_CONTROL;
            if (!g_getThreadContextOriginal(threadHandle, &context))
            {
                unavailable(ApiThreadResumeContextStatus::ContextReadFailed, ReadHookLastError());
                return;
            }
            if (!sameThread() || !sameProcess()) return; // IP 仅在读取前后均匹配原强实例时发布。
#if defined(_M_X64)
            resumeFields.observedIp = context.Rip; // x64 恢复前观察 IP，不读取目标栈或猜测入口。
#else
            resumeFields.observedIp = context.Eip; // x86 仅解释本 ABI 的 IP，不猜测另一套 WOW64 上下文。
#endif
            resumeFields.flags |= ApiThreadResumeControlIp | ApiThreadResumeContextTargetMatched;
            resumeFields.contextStatus = ApiThreadResumeContextStatus::Captured;
            if (!ActiveConfig().transferHandoff.pipeName.empty() &&
                (originalIdentity.flags & required) == required)
            {
                // 本地挂起线程也可从映像精确IP恢复，沿原交接复用已有owner，不从范围猜入口。
                auto handoffIdentity = identity; // 值副本只用于前置稳定性复核，不能污染原调用后才设置的稳定位。
                handoffIdentity.Complete(); // 保留原交接前的身份复核，不重查控制寄存器。
                const auto& fields = handoffIdentity.fields(); // 此时点可用于准入的真实身份。
                if ((fields.flags & ThreadTargetStable) && resumeFields.observedIp)
                {
                    const HANDLE process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE,
                        static_cast<DWORD>(fields.targetPid)); // 只为内存类型和原进程代次回读，不取得控制权。
                    MEMORY_BASIC_INFORMATION memory{}; // 映像可能已由原owner撤X，实际执行资格仍由准入端确认。
                    if (process && ks::winapi_monitor::transferProcessCreation(process) == fields.targetCreationFileTime &&
                        VirtualQueryEx(process, reinterpret_cast<const void*>(static_cast<std::uintptr_t>(resumeFields.observedIp)),
                            &memory, sizeof(memory)) == sizeof(memory) &&
                        memory.State == MEM_COMMIT && (memory.Type == MEM_PRIVATE || memory.Type == MEM_MAPPED || memory.Type == MEM_IMAGE) &&
                        !(memory.Protect & PAGE_GUARD) &&
                        ((memory.Protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY)) ||
                            memory.Type == MEM_IMAGE || memory.Type == MEM_MAPPED))
                    {
                        PrepareTransferExecution(fields.targetPid, fields.targetCreationFileTime, resumeFields.observedIp,
                            ks::winapi_monitor::TransferHandoffKind::ThreadResume, nullptr, &handoffOperationId, threadHandle);
                    }
                    if (process)
                    {
                        CloseHandle(process); // 查询句柄仅活在本次调用内；NX/恢复责任始终属于外部owner。
                    }
                }
            }
        }

        // HookedResumeThread 作用：
        // - 输入：目标线程句柄；
        // - 处理：共用恢复前身份/IP观察与私有执行接管，归档 AATR1 原请求及成功返回的挂起计数；
        // - 返回：保持 ResumeThread 返回值，并恢复 LastError。
        void RecordResumeHookEntry(bool native) noexcept
        {
            using Stage = Ksword::Evidence::ApiResumeProducerStage;
            RecordResumeProducerStage(native, Stage::Entered);
            const auto reason = CurrentInlineHookBypassReason();
            if (reason == InlineHookBypassReason::StorageUnavailable)
                RecordResumeProducerStage(native, Stage::StorageUnavailable);
            else if (reason == InlineHookBypassReason::Internal)
                RecordResumeProducerStage(native, Stage::InternalBypass);
            else if (g_hookReentryGuard) RecordResumeProducerStage(native, Stage::Reentrant);
            // TLS不可用时从不读取g_hookReentryGuard；入口观察不宣称原OS调用已发生。
        }

        DWORD WINAPI HookedResumeThread(HANDLE threadHandle)
        {
            const DWORD entryError = ReadHookLastError(); // 在保护器和额外观察前保存原 API 应接收的错误状态。
            const int entryWsa = ReadHookWsaError();
            RecordResumeHookEntry(false);
            ScopedHookGuard guardValue; // 避免身份查询、接管及原调用内部的嵌套 Hook 重复归档。
            if (guardValue.bypass())
            {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_resumeThreadOriginal(threadHandle);
            }
            RecordResumeProducerStage(false, Ksword::Evidence::ApiResumeProducerStage::Observed);
            ApiThreadTargetObservation identity(threadHandle); // 唯一的调用前进程/线程身份采集对象。
            Ksword::Evidence::ApiThreadResumeFieldsV1 resumeFields{}; // 恢复前观察和恢复后有效输出，不表示实际执行。
            std::uint64_t handoffOperationId = 0; // 同一次恢复交接和原返回共用现有包尾操作号。
            PrepareResumedPrivateExecution(threadHandle, identity, resumeFields, handoffOperationId); // 同一可读 IP 供 AATR1 与原交接使用。
            const auto callClock = BeginApiCallClock(); // 交接等待不计入原 API 耗时。
            identity.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const DWORD resultValue = g_resumeThreadOriginal(threadHandle); // 原始 DWORD，失败值不转换成零计数。
            const DWORD lastError = ReadHookLastError(); // 立即冻结原返回错误，后续查询和发包后恢复。
            const int lastWsa = ReadHookWsaError();
            identity.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 仅保存原调用时间，不计入返回后身份复核。
            identity.Complete(); // 只有原调用前后目标身份一致才给 AATR1 稳定位。
            CopyThreadResumeIdentity(identity.fields(), resumeFields);
            if (resultValue != static_cast<DWORD>(-1))
            {
                resumeFields.previousSuspendCount = resultValue;
                resumeFields.flags |= Ksword::Evidence::ApiThreadResumePreviousSuspendCount;
            }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"ResumeThread",
                resultValue != static_cast<DWORD>(-1) ? 0 : lastError, L"", true, ApiReturnBits(resultValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, &resumeFields);
            WriteHookWsaError(lastWsa);
            WriteHookLastError(lastError);
            return resultValue;
        }

        // HookedQueueUserAPC 作用：
        // - 输入：APC 函数地址、线程句柄和参数；
        // - 处理：记录原请求和线程代次；接受入队不等于投递或执行；
        // - 返回：保持 QueueUserAPC 的 DWORD 结果并恢复 LastError。
        DWORD WINAPI HookedQueueUserAPC(PAPCFUNC apcRoutinePointer, HANDLE threadHandle, ULONG_PTR dataValue)
        {
            ScopedHookGuard guardValue; // 保护身份查询及原调用内部的嵌套 Hook。
            if (guardValue.bypass()) {
                return g_queueUserAPCOriginal(apcRoutinePointer, threadHandle, dataValue);
            }
            // observation：冻结 threadHandle 身份、apcRoutinePointer 和 dataValue 原请求。
            ApiApcObservation observation(threadHandle, reinterpret_cast<std::uintptr_t>(apcRoutinePointer), dataValue);
            std::uint64_t handoffOperationId = 0; // 请求和原入队返回沿用同一操作号，不按地址猜配对。
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                reinterpret_cast<std::uintptr_t>(apcRoutinePointer), ks::winapi_monitor::TransferHandoffKind::Apc,
                nullptr, &handoffOperationId, threadHandle);
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            const DWORD resultValue = g_queueUserAPCOriginal(apcRoutinePointer, threadHandle, dataValue); // 原 DWORD 返回。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 原调用错误状态，复核及发包后恢复。
            observation.Complete();
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"QueueUserAPC",
                resultValue != 0 ? 0 : lastError, L"", true, ApiReturnBits(resultValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, &observation.fields());
            WriteHookLastError(lastError);
            return resultValue;
        }

        // QueueUserAPC2 的特殊 APC 也可能立即投递，必须在原调用前同步交接。
        // 保留 SDK 签名和全部原参数；AAAP1 仅记录入队请求及真实目标代次，不证明执行。
        BOOL WINAPI HookedQueueUserAPC2(PAPCFUNC callback, HANDLE thread, ULONG_PTR data, QUEUE_USER_APC_FLAGS flags)
        {
            ScopedHookGuard guardValue; // 覆盖身份查询、交接及内部 Nt APC Hook，避免重复观察。
            if (guardValue.bypass()) {
                return g_queueUserAPC2Original(callback, thread, data, flags);
            }
            ApiApcObservation observation(thread, reinterpret_cast<std::uintptr_t>(callback), data,
                0, 0, 0, static_cast<std::uint32_t>(flags)); // 原调度flags沿AAAP1保留，包括显式零。
            std::uint64_t handoffOperationId = 0; // 特殊APC也只关联本次真实交接和原返回。
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                reinterpret_cast<std::uintptr_t>(callback), ks::winapi_monitor::TransferHandoffKind::Apc,
                nullptr, &handoffOperationId, thread);
            const auto callClock = BeginApiCallClock(); // 交接等待不计入原 API 耗时。
            observation.MarkEntry();
            const BOOL resultValue = g_queueUserAPC2Original(callback, thread, data, flags);
            const DWORD lastError = ReadHookLastError(); // 先冻结原调用错误，观察及发包后恢复。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.Complete();
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"QueueUserAPC2",
                resultValue != FALSE ? 0 : lastError, L"", true, ApiReturnBits(resultValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, &observation.fields());
            WriteHookLastError(lastError);
            return resultValue;
        }

        // HookedGetThreadContext 作用：
        // - 输入：线程句柄和 CONTEXT 输出缓冲；
        // - 处理：安全记录请求/成功输出flags和强目标，不授予目的执行；
        // - 返回：保持原始BOOL、LastError和WSA错误。
        BOOL WINAPI HookedGetThreadContext(HANDLE threadHandle, LPCONTEXT contextPointer)
        {
            const DWORD entryError = ReadHookLastError(); // guard和观察查询前的Win32错误。
            const int entryWsa = ReadHookWsaError(); // 原调用即将接收的WSA错误。
            ScopedHookGuard guardValue; // 身份查询和原函数内部Hook共用原重入保护。
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_getThreadContextOriginal(threadHandle, contextPointer);
            }
            ApiContextReadObservation observation(threadHandle, contextPointer); // 只借用原句柄和缓冲。
            const auto callClock = BeginApiCallClock(); // 原调用耗时起点，身份采集不计入。
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const BOOL resultValue = g_getThreadContextOriginal(threadHandle, contextPointer); // 原调用恰一次。
            const DWORD returnedError = ReadHookLastError(); // 任何计时和输出读取前冻结原错误。
            const int returnedWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原返回后的计时结果。
            observation.Complete(resultValue != FALSE); // 失败不读取输出缓冲中的旧flags。
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread,
                L"KernelBase", L"GetThreadContext", resultValue != FALSE ? 0 : returnedError,
                L"", true, ApiReturnBits(resultValue), duration,
                0, 0, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                nullptr, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return resultValue;
        }

        // HookedSetThreadContext 作用：
        // - 输入：线程句柄和 CONTEXT 输入缓冲；
        // - 处理：安全采集请求上下文与目标代次，不证明请求 IP 已执行；
        // - 返回：保持原始 BOOL 结果，并恢复 LastError。
        BOOL WINAPI HookedSetThreadContext(HANDLE threadHandle, const CONTEXT* contextPointer)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue; // 保护额外身份查询及嵌套原 API。
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa); WriteHookLastError(entryError);
                return g_setThreadContextOriginal(threadHandle, contextPointer);
            }
            ApiContextObservation observation(threadHandle, contextPointer); // 原目标及安全读取的请求快照。
            std::uint64_t handoffOperationId = 0; // 无CONTROL交接时保持零，不把普通上下文写入补成执行请求。
            if (Ksword::Evidence::ApiContextHasMatchedControlRequest(observation.fields()) &&
                observation.fields().contextArchitecture == 64)
            {
                PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                    observation.fields().requestedIp, ks::winapi_monitor::TransferHandoffKind::Context,
                    nullptr, &handoffOperationId, threadHandle);
            }
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            WriteHookWsaError(entryWsa); WriteHookLastError(entryError);
            const BOOL resultValue = g_setThreadContextOriginal(threadHandle, contextPointer); // 原 BOOL 返回。
            const DWORD lastError = ReadHookLastError(); // 任何观察/计时前保留原调用错误域。
            const int lastWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            observation.Complete();
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"SetThreadContext",
                resultValue != FALSE ? 0 : lastError, L"", true, ApiReturnBits(resultValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(lastWsa); WriteHookLastError(lastError);
            return resultValue;
        }

#if defined(_M_X64)
        // 专用WOW64请求来源：保留x64 caller/原BOOL/错误，只有返回后的目的观察，不准备执行交接。
        BOOL WINAPI HookedWow64SetThreadContext(HANDLE threadHandle, const WOW64_CONTEXT* contextPointer)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa); WriteHookLastError(entryError);
                return g_wow64SetThreadContextOriginal(threadHandle, contextPointer);
            }
            ApiContextObservation observation(threadHandle, contextPointer);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            WriteHookWsaError(entryWsa); WriteHookLastError(entryError);
            const BOOL resultValue = g_wow64SetThreadContextOriginal(threadHandle, contextPointer);
            const DWORD lastError = ReadHookLastError();
            const int lastWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.Complete();
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"Kernel32", L"Wow64SetThreadContext",
                resultValue != FALSE ? 0 : lastError, L"", true, ApiReturnBits(resultValue), duration,
                0, 0, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(lastWsa); WriteHookLastError(lastError);
            return resultValue;
        }
#endif

        UINT WINAPI HookedWinExec(LPCSTR commandLinePointer, UINT showCommand)
        {
            // WinExec本身不返回进程句柄；原调用中的真实创建仍须进入既有强身份/启动接续链。
            return ObserveCallbackBoundary([] {}, [&] { return g_winExecOriginal(commandLinePointer, showCommand); },
            [&](UINT resultValue, const ApiCallDuration& duration, DWORD, int) {
                wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
                AppendWideText(detailBuffer, L"cmd=");
                AppendAnsiText(detailBuffer, commandLinePointer);
                AppendWideText(detailBuffer, L" show=");
                AppendUnsignedText(detailBuffer, showCommand);
                SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Kernel32", L"WinExec", resultValue > 31 ? 0 : resultValue, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        BOOL WINAPI HookedShellExecuteExW(SHELLEXECUTEINFOW* executeInfoPointer)
        {
            return ObserveCallbackBoundary([] {}, [&] { return g_shellExecuteExWOriginal(executeInfoPointer); },
            [&](BOOL resultValue, const ApiCallDuration& duration, DWORD lastError, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"file=");
            AppendWideText(detailBuffer, executeInfoPointer != nullptr ? executeInfoPointer->lpFile : nullptr);
            AppendWideText(detailBuffer, L" verb=");
            AppendWideText(detailBuffer, executeInfoPointer != nullptr ? executeInfoPointer->lpVerb : nullptr);
            AppendWideText(detailBuffer, L" params=");
            AppendWideText(detailBuffer, executeInfoPointer != nullptr ? executeInfoPointer->lpParameters : nullptr);
            AppendWideText(detailBuffer, L" process=");
            AppendHexText(detailBuffer, executeInfoPointer != nullptr ? reinterpret_cast<std::uint64_t>(executeInfoPointer->hProcess) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Shell32", L"ShellExecuteExW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        BOOL WINAPI HookedShellExecuteExA(SHELLEXECUTEINFOA* executeInfoPointer)
        {
            return ObserveCallbackBoundary([] {}, [&] { return g_shellExecuteExAOriginal(executeInfoPointer); },
            [&](BOOL resultValue, const ApiCallDuration& duration, DWORD lastError, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"file=");
            AppendAnsiText(detailBuffer, executeInfoPointer != nullptr ? executeInfoPointer->lpFile : nullptr);
            AppendWideText(detailBuffer, L" verb=");
            AppendAnsiText(detailBuffer, executeInfoPointer != nullptr ? executeInfoPointer->lpVerb : nullptr);
            AppendWideText(detailBuffer, L" params=");
            AppendAnsiText(detailBuffer, executeInfoPointer != nullptr ? executeInfoPointer->lpParameters : nullptr);
            AppendWideText(detailBuffer, L" process=");
            AppendHexText(detailBuffer, executeInfoPointer != nullptr ? reinterpret_cast<std::uint64_t>(executeInfoPointer->hProcess) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Shell32", L"ShellExecuteExA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }


#define APIMON_REG_SEND(ApiName, StatusValue, DetailBuffer, Duration) \
        SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"Advapi32", ApiName, static_cast<std::int32_t>(StatusValue), DetailBuffer, true, ApiReturnBits(StatusValue), Duration)

        LSTATUS WINAPI HookedRegOpenKeyW(HKEY rootKey, LPCWSTR subKeyPointer, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regOpenKeyWOriginal(rootKey, subKeyPointer, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regOpenKeyWOriginal(rootKey, subKeyPointer, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegOpenDetail(detailBuffer, rootKey, subKeyPointer, 0);
            APIMON_REG_SEND(L"RegOpenKeyW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegOpenKeyA(HKEY rootKey, LPCSTR subKeyPointer, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regOpenKeyAOriginal(rootKey, subKeyPointer, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regOpenKeyAOriginal(rootKey, subKeyPointer, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegOpenDetailA(detailBuffer, rootKey, subKeyPointer, 0);
            APIMON_REG_SEND(L"RegOpenKeyA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegOpenKeyExW(HKEY rootKey, LPCWSTR subKeyPointer, DWORD optionsValue, REGSAM samDesired, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regOpenKeyExWOriginal(rootKey, subKeyPointer, optionsValue, samDesired, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regOpenKeyExWOriginal(rootKey, subKeyPointer, optionsValue, samDesired, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegOpenDetail(detailBuffer, rootKey, subKeyPointer, samDesired);
            APIMON_REG_SEND(L"RegOpenKeyExW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegOpenKeyExA(HKEY rootKey, LPCSTR subKeyPointer, DWORD optionsValue, REGSAM samDesired, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regOpenKeyExAOriginal(rootKey, subKeyPointer, optionsValue, samDesired, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regOpenKeyExAOriginal(rootKey, subKeyPointer, optionsValue, samDesired, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegOpenDetailA(detailBuffer, rootKey, subKeyPointer, samDesired);
            APIMON_REG_SEND(L"RegOpenKeyExA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegCreateKeyW(HKEY rootKey, LPCWSTR subKeyPointer, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regCreateKeyWOriginal(rootKey, subKeyPointer, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regCreateKeyWOriginal(rootKey, subKeyPointer, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegCreateDetail(detailBuffer, rootKey, subKeyPointer, 0, 0);
            APIMON_REG_SEND(L"RegCreateKeyW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegCreateKeyA(HKEY rootKey, LPCSTR subKeyPointer, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regCreateKeyAOriginal(rootKey, subKeyPointer, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regCreateKeyAOriginal(rootKey, subKeyPointer, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegCreateDetailA(detailBuffer, rootKey, subKeyPointer, 0, 0);
            APIMON_REG_SEND(L"RegCreateKeyA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegCreateKeyExW(HKEY rootKey, LPCWSTR subKeyPointer, DWORD reservedValue, LPWSTR classPointer, DWORD optionsValue, REGSAM samDesired, const LPSECURITY_ATTRIBUTES securityAttributes, PHKEY resultKeyPointer, LPDWORD dispositionPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regCreateKeyExWOriginal(rootKey, subKeyPointer, reservedValue, classPointer, optionsValue, samDesired, securityAttributes, resultKeyPointer, dispositionPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regCreateKeyExWOriginal(rootKey, subKeyPointer, reservedValue, classPointer, optionsValue, samDesired, securityAttributes, resultKeyPointer, dispositionPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegCreateDetail(detailBuffer, rootKey, subKeyPointer, optionsValue, dispositionPointer != nullptr ? *dispositionPointer : 0);
            APIMON_REG_SEND(L"RegCreateKeyExW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegCreateKeyExA(HKEY rootKey, LPCSTR subKeyPointer, DWORD reservedValue, LPSTR classPointer, DWORD optionsValue, REGSAM samDesired, const LPSECURITY_ATTRIBUTES securityAttributes, PHKEY resultKeyPointer, LPDWORD dispositionPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regCreateKeyExAOriginal(rootKey, subKeyPointer, reservedValue, classPointer, optionsValue, samDesired, securityAttributes, resultKeyPointer, dispositionPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regCreateKeyExAOriginal(rootKey, subKeyPointer, reservedValue, classPointer, optionsValue, samDesired, securityAttributes, resultKeyPointer, dispositionPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegCreateDetailA(detailBuffer, rootKey, subKeyPointer, optionsValue, dispositionPointer != nullptr ? *dispositionPointer : 0);
            APIMON_REG_SEND(L"RegCreateKeyExA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegQueryValueExW(HKEY keyHandle, LPCWSTR valueNamePointer, LPDWORD reservedPointer, LPDWORD typePointer, LPBYTE dataPointer, LPDWORD dataSizePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regQueryValueExWOriginal(keyHandle, valueNamePointer, reservedPointer, typePointer, dataPointer, dataSizePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regQueryValueExWOriginal(keyHandle, valueNamePointer, reservedPointer, typePointer, dataPointer, dataSizePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetail(detailBuffer, L"hkey=", keyHandle, valueNamePointer, typePointer != nullptr ? *typePointer : 0, dataSizePointer != nullptr ? *dataSizePointer : 0);
            APIMON_REG_SEND(L"RegQueryValueExW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegQueryValueExA(HKEY keyHandle, LPCSTR valueNamePointer, LPDWORD reservedPointer, LPDWORD typePointer, LPBYTE dataPointer, LPDWORD dataSizePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regQueryValueExAOriginal(keyHandle, valueNamePointer, reservedPointer, typePointer, dataPointer, dataSizePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regQueryValueExAOriginal(keyHandle, valueNamePointer, reservedPointer, typePointer, dataPointer, dataSizePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetailA(detailBuffer, L"hkey=", keyHandle, valueNamePointer, typePointer != nullptr ? *typePointer : 0, dataSizePointer != nullptr ? *dataSizePointer : 0);
            APIMON_REG_SEND(L"RegQueryValueExA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegGetValueW(HKEY keyHandle, LPCWSTR subKeyPointer, LPCWSTR valueNamePointer, DWORD flagsValue, LPDWORD typePointer, PVOID dataPointer, LPDWORD dataSizePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regGetValueWOriginal(keyHandle, subKeyPointer, valueNamePointer, flagsValue, typePointer, dataPointer, dataSizePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regGetValueWOriginal(keyHandle, subKeyPointer, valueNamePointer, flagsValue, typePointer, dataPointer, dataSizePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegGetValueDetail(detailBuffer, keyHandle, subKeyPointer, valueNamePointer, flagsValue, typePointer != nullptr ? *typePointer : 0, dataSizePointer != nullptr ? *dataSizePointer : 0);
            APIMON_REG_SEND(L"RegGetValueW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegGetValueA(HKEY keyHandle, LPCSTR subKeyPointer, LPCSTR valueNamePointer, DWORD flagsValue, LPDWORD typePointer, PVOID dataPointer, LPDWORD dataSizePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regGetValueAOriginal(keyHandle, subKeyPointer, valueNamePointer, flagsValue, typePointer, dataPointer, dataSizePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regGetValueAOriginal(keyHandle, subKeyPointer, valueNamePointer, flagsValue, typePointer, dataPointer, dataSizePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegGetValueDetailA(detailBuffer, keyHandle, subKeyPointer, valueNamePointer, flagsValue, typePointer != nullptr ? *typePointer : 0, dataSizePointer != nullptr ? *dataSizePointer : 0);
            APIMON_REG_SEND(L"RegGetValueA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegSetValueExW(HKEY keyHandle, LPCWSTR valueNamePointer, DWORD reservedValue, DWORD typeValue, const BYTE* dataPointer, DWORD dataSize)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regSetValueExWOriginal(keyHandle, valueNamePointer, reservedValue, typeValue, dataPointer, dataSize); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regSetValueExWOriginal(keyHandle, valueNamePointer, reservedValue, typeValue, dataPointer, dataSize);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSetValueDetail(detailBuffer, keyHandle, valueNamePointer, typeValue, dataSize);
            AppendRegistryWriteTail(detailBuffer, keyHandle, statusValue == ERROR_SUCCESS, typeValue, dataPointer, dataSize, true);
            APIMON_REG_SEND(L"RegSetValueExW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegSetValueExA(HKEY keyHandle, LPCSTR valueNamePointer, DWORD reservedValue, DWORD typeValue, const BYTE* dataPointer, DWORD dataSize)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regSetValueExAOriginal(keyHandle, valueNamePointer, reservedValue, typeValue, dataPointer, dataSize); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regSetValueExAOriginal(keyHandle, valueNamePointer, reservedValue, typeValue, dataPointer, dataSize);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSetValueDetailA(detailBuffer, keyHandle, valueNamePointer, typeValue, dataSize);
            AppendRegistryWriteTail(detailBuffer, keyHandle, statusValue == ERROR_SUCCESS, typeValue, dataPointer, dataSize, false);
            APIMON_REG_SEND(L"RegSetValueExA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegSetKeyValueW(HKEY keyHandle, LPCWSTR subKeyPointer, LPCWSTR valueNamePointer, DWORD typeValue, const void* dataPointer, DWORD dataSize)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regSetKeyValueWOriginal(keyHandle, subKeyPointer, valueNamePointer, typeValue, dataPointer, dataSize); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regSetKeyValueWOriginal(keyHandle, subKeyPointer, valueNamePointer, typeValue, dataPointer, dataSize);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegGetValueDetail(detailBuffer, keyHandle, subKeyPointer, valueNamePointer, 0, typeValue, dataSize);
            AppendRegistryWriteTail(detailBuffer, keyHandle, statusValue == ERROR_SUCCESS, typeValue, dataPointer, dataSize, true);
            APIMON_REG_SEND(L"RegSetKeyValueW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegSetKeyValueA(HKEY keyHandle, LPCSTR subKeyPointer, LPCSTR valueNamePointer, DWORD typeValue, const void* dataPointer, DWORD dataSize)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regSetKeyValueAOriginal(keyHandle, subKeyPointer, valueNamePointer, typeValue, dataPointer, dataSize); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regSetKeyValueAOriginal(keyHandle, subKeyPointer, valueNamePointer, typeValue, dataPointer, dataSize);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegGetValueDetailA(detailBuffer, keyHandle, subKeyPointer, valueNamePointer, 0, typeValue, dataSize);
            AppendRegistryWriteTail(detailBuffer, keyHandle, statusValue == ERROR_SUCCESS, typeValue, dataPointer, dataSize, false);
            APIMON_REG_SEND(L"RegSetKeyValueA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteValueW(HKEY keyHandle, LPCWSTR valueNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteValueWOriginal(keyHandle, valueNamePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteValueWOriginal(keyHandle, valueNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetail(detailBuffer, L"hkey=", keyHandle, valueNamePointer, 0, 0);
            AppendRegistryWriteTail(detailBuffer, keyHandle, false);
            APIMON_REG_SEND(L"RegDeleteValueW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteValueA(HKEY keyHandle, LPCSTR valueNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteValueAOriginal(keyHandle, valueNamePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteValueAOriginal(keyHandle, valueNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetailA(detailBuffer, L"hkey=", keyHandle, valueNamePointer, 0, 0);
            AppendRegistryWriteTail(detailBuffer, keyHandle, false);
            APIMON_REG_SEND(L"RegDeleteValueA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteKeyW(HKEY rootKey, LPCWSTR subKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteKeyWOriginal(rootKey, subKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteKeyWOriginal(rootKey, subKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetail(detailBuffer, rootKey, subKeyPointer, 0);
            APIMON_REG_SEND(L"RegDeleteKeyW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteKeyA(HKEY rootKey, LPCSTR subKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteKeyAOriginal(rootKey, subKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteKeyAOriginal(rootKey, subKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetailA(detailBuffer, rootKey, subKeyPointer, 0);
            APIMON_REG_SEND(L"RegDeleteKeyA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteKeyExW(HKEY rootKey, LPCWSTR subKeyPointer, REGSAM samDesired, DWORD reservedValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteKeyExWOriginal(rootKey, subKeyPointer, samDesired, reservedValue); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteKeyExWOriginal(rootKey, subKeyPointer, samDesired, reservedValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetail(detailBuffer, rootKey, subKeyPointer, samDesired);
            APIMON_REG_SEND(L"RegDeleteKeyExW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteKeyExA(HKEY rootKey, LPCSTR subKeyPointer, REGSAM samDesired, DWORD reservedValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteKeyExAOriginal(rootKey, subKeyPointer, samDesired, reservedValue); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteKeyExAOriginal(rootKey, subKeyPointer, samDesired, reservedValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetailA(detailBuffer, rootKey, subKeyPointer, samDesired);
            APIMON_REG_SEND(L"RegDeleteKeyExA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteTreeW(HKEY rootKey, LPCWSTR subKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteTreeWOriginal(rootKey, subKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteTreeWOriginal(rootKey, subKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetail(detailBuffer, rootKey, subKeyPointer, 0);
            APIMON_REG_SEND(L"RegDeleteTreeW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegDeleteTreeA(HKEY rootKey, LPCSTR subKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteTreeAOriginal(rootKey, subKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteTreeAOriginal(rootKey, subKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetailA(detailBuffer, rootKey, subKeyPointer, 0);
            APIMON_REG_SEND(L"RegDeleteTreeA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegCopyTreeW(HKEY rootKey, LPCWSTR subKeyPointer, HKEY destKey)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regCopyTreeWOriginal(rootKey, subKeyPointer, destKey); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regCopyTreeWOriginal(rootKey, subKeyPointer, destKey);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetail(detailBuffer, rootKey, subKeyPointer, 0);
            AppendWideText(detailBuffer, L" dest=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(destKey));
            APIMON_REG_SEND(L"RegCopyTreeW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegCopyTreeA(HKEY rootKey, LPCSTR subKeyPointer, HKEY destKey)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regCopyTreeAOriginal(rootKey, subKeyPointer, destKey); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regCopyTreeAOriginal(rootKey, subKeyPointer, destKey);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetailA(detailBuffer, rootKey, subKeyPointer, 0);
            AppendWideText(detailBuffer, L" dest=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(destKey));
            APIMON_REG_SEND(L"RegCopyTreeA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegLoadKeyW(HKEY rootKey, LPCWSTR subKeyPointer, LPCWSTR fileNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regLoadKeyWOriginal(rootKey, subKeyPointer, fileNamePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regLoadKeyWOriginal(rootKey, subKeyPointer, fileNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetail(detailBuffer, rootKey, subKeyPointer, 0);
            AppendWideText(detailBuffer, L" file=");
            AppendWideText(detailBuffer, fileNamePointer);
            APIMON_REG_SEND(L"RegLoadKeyW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegLoadKeyA(HKEY rootKey, LPCSTR subKeyPointer, LPCSTR fileNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regLoadKeyAOriginal(rootKey, subKeyPointer, fileNamePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regLoadKeyAOriginal(rootKey, subKeyPointer, fileNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegSubKeyDetailA(detailBuffer, rootKey, subKeyPointer, 0);
            AppendWideText(detailBuffer, L" file=");
            AppendAnsiText(detailBuffer, fileNamePointer);
            APIMON_REG_SEND(L"RegLoadKeyA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegSaveKeyW(HKEY keyHandle, LPCWSTR fileNamePointer, const LPSECURITY_ATTRIBUTES securityAttributesPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regSaveKeyWOriginal(keyHandle, fileNamePointer, securityAttributesPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regSaveKeyWOriginal(keyHandle, fileNamePointer, securityAttributesPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" file=");
            AppendWideText(detailBuffer, fileNamePointer);
            APIMON_REG_SEND(L"RegSaveKeyW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegSaveKeyA(HKEY keyHandle, LPCSTR fileNamePointer, const LPSECURITY_ATTRIBUTES securityAttributesPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regSaveKeyAOriginal(keyHandle, fileNamePointer, securityAttributesPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regSaveKeyAOriginal(keyHandle, fileNamePointer, securityAttributesPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" file=");
            AppendAnsiText(detailBuffer, fileNamePointer);
            APIMON_REG_SEND(L"RegSaveKeyA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegRenameKey(HKEY keyHandle, LPCWSTR subKeyPointer, LPCWSTR newNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regRenameKeyOriginal(keyHandle, subKeyPointer, newNamePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regRenameKeyOriginal(keyHandle, subKeyPointer, newNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" subkey=");
            AppendWideText(detailBuffer, subKeyPointer);
            AppendWideText(detailBuffer, L" new=");
            AppendWideText(detailBuffer, newNamePointer);
            APIMON_REG_SEND(L"RegRenameKey", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegEnumKeyExW(HKEY keyHandle, DWORD indexValue, LPWSTR namePointer, LPDWORD nameLengthPointer, LPDWORD reservedPointer, LPWSTR classPointer, LPDWORD classLengthPointer, PFILETIME lastWriteTimePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regEnumKeyExWOriginal(keyHandle, indexValue, namePointer, nameLengthPointer, reservedPointer, classPointer, classLengthPointer, lastWriteTimePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regEnumKeyExWOriginal(keyHandle, indexValue, namePointer, nameLengthPointer, reservedPointer, classPointer, classLengthPointer, lastWriteTimePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegEnumKeyDetail(detailBuffer, keyHandle, indexValue, statusValue == ERROR_SUCCESS ? namePointer : nullptr, statusValue == ERROR_SUCCESS && nameLengthPointer != nullptr ? *nameLengthPointer : 0);
            APIMON_REG_SEND(L"RegEnumKeyExW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegEnumKeyExA(HKEY keyHandle, DWORD indexValue, LPSTR namePointer, LPDWORD nameLengthPointer, LPDWORD reservedPointer, LPSTR classPointer, LPDWORD classLengthPointer, PFILETIME lastWriteTimePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regEnumKeyExAOriginal(keyHandle, indexValue, namePointer, nameLengthPointer, reservedPointer, classPointer, classLengthPointer, lastWriteTimePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regEnumKeyExAOriginal(keyHandle, indexValue, namePointer, nameLengthPointer, reservedPointer, classPointer, classLengthPointer, lastWriteTimePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegEnumKeyDetailA(detailBuffer, keyHandle, indexValue, statusValue == ERROR_SUCCESS ? namePointer : nullptr, statusValue == ERROR_SUCCESS && nameLengthPointer != nullptr ? *nameLengthPointer : 0);
            APIMON_REG_SEND(L"RegEnumKeyExA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegEnumValueW(HKEY keyHandle, DWORD indexValue, LPWSTR valueNamePointer, LPDWORD valueNameLengthPointer, LPDWORD reservedPointer, LPDWORD typePointer, LPBYTE dataPointer, LPDWORD dataSizePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regEnumValueWOriginal(keyHandle, indexValue, valueNamePointer, valueNameLengthPointer, reservedPointer, typePointer, dataPointer, dataSizePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regEnumValueWOriginal(keyHandle, indexValue, valueNamePointer, valueNameLengthPointer, reservedPointer, typePointer, dataPointer, dataSizePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetail(detailBuffer, L"hkey=", keyHandle, statusValue == ERROR_SUCCESS ? valueNamePointer : nullptr, typePointer != nullptr ? *typePointer : 0, dataSizePointer != nullptr ? *dataSizePointer : 0);
            AppendWideText(detailBuffer, L" index=");
            AppendUnsignedText(detailBuffer, indexValue);
            APIMON_REG_SEND(L"RegEnumValueW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegEnumValueA(HKEY keyHandle, DWORD indexValue, LPSTR valueNamePointer, LPDWORD valueNameLengthPointer, LPDWORD reservedPointer, LPDWORD typePointer, LPBYTE dataPointer, LPDWORD dataSizePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regEnumValueAOriginal(keyHandle, indexValue, valueNamePointer, valueNameLengthPointer, reservedPointer, typePointer, dataPointer, dataSizePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regEnumValueAOriginal(keyHandle, indexValue, valueNamePointer, valueNameLengthPointer, reservedPointer, typePointer, dataPointer, dataSizePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetailA(detailBuffer, L"hkey=", keyHandle, statusValue == ERROR_SUCCESS ? valueNamePointer : nullptr, typePointer != nullptr ? *typePointer : 0, dataSizePointer != nullptr ? *dataSizePointer : 0);
            AppendWideText(detailBuffer, L" index=");
            AppendUnsignedText(detailBuffer, indexValue);
            APIMON_REG_SEND(L"RegEnumValueA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        LSTATUS WINAPI HookedRegCloseKey(HKEY keyHandle)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regCloseKeyOriginal(keyHandle); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regCloseKeyOriginal(keyHandle);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            APIMON_REG_SEND(L"RegCloseKey", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedRegQueryInfoKeyW 作用：
        // - 输入：注册表键句柄和统计信息输出缓冲；
        // - 处理：记录子键/值数量查询，补齐枚举类注册表 API 覆盖；
        // - 返回：保持 RegQueryInfoKeyW 的 LSTATUS，并恢复 LastError。
        LSTATUS WINAPI HookedRegQueryInfoKeyW(
            HKEY keyHandle,
            LPWSTR classPointer,
            LPDWORD classLengthPointer,
            LPDWORD reservedPointer,
            LPDWORD subKeyCountPointer,
            LPDWORD maxSubKeyLengthPointer,
            LPDWORD maxClassLengthPointer,
            LPDWORD valueCountPointer,
            LPDWORD maxValueNameLengthPointer,
            LPDWORD maxValueLengthPointer,
            LPDWORD securityDescriptorLengthPointer,
            PFILETIME lastWriteTimePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_regQueryInfoKeyWOriginal(keyHandle, classPointer, classLengthPointer, reservedPointer, subKeyCountPointer, maxSubKeyLengthPointer, maxClassLengthPointer, valueCountPointer, maxValueNameLengthPointer, maxValueLengthPointer, securityDescriptorLengthPointer, lastWriteTimePointer);
            }

            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regQueryInfoKeyWOriginal(keyHandle, classPointer, classLengthPointer, reservedPointer, subKeyCountPointer, maxSubKeyLengthPointer, maxClassLengthPointer, valueCountPointer, maxValueNameLengthPointer, maxValueLengthPointer, securityDescriptorLengthPointer, lastWriteTimePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" subKeys=");
            AppendUnsignedText(detailBuffer, subKeyCountPointer != nullptr ? *subKeyCountPointer : 0);
            AppendWideText(detailBuffer, L" values=");
            AppendUnsignedText(detailBuffer, valueCountPointer != nullptr ? *valueCountPointer : 0);
            APIMON_REG_SEND(L"RegQueryInfoKeyW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedRegQueryInfoKeyA 作用：
        // - 输入：ANSI 版本 RegQueryInfoKey 参数；
        // - 处理：记录键统计信息查询结果；
        // - 返回：保持原始 LSTATUS，并恢复 LastError。
        LSTATUS WINAPI HookedRegQueryInfoKeyA(
            HKEY keyHandle,
            LPSTR classPointer,
            LPDWORD classLengthPointer,
            LPDWORD reservedPointer,
            LPDWORD subKeyCountPointer,
            LPDWORD maxSubKeyLengthPointer,
            LPDWORD maxClassLengthPointer,
            LPDWORD valueCountPointer,
            LPDWORD maxValueNameLengthPointer,
            LPDWORD maxValueLengthPointer,
            LPDWORD securityDescriptorLengthPointer,
            PFILETIME lastWriteTimePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_regQueryInfoKeyAOriginal(keyHandle, classPointer, classLengthPointer, reservedPointer, subKeyCountPointer, maxSubKeyLengthPointer, maxClassLengthPointer, valueCountPointer, maxValueNameLengthPointer, maxValueLengthPointer, securityDescriptorLengthPointer, lastWriteTimePointer);
            }

            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regQueryInfoKeyAOriginal(keyHandle, classPointer, classLengthPointer, reservedPointer, subKeyCountPointer, maxSubKeyLengthPointer, maxClassLengthPointer, valueCountPointer, maxValueNameLengthPointer, maxValueLengthPointer, securityDescriptorLengthPointer, lastWriteTimePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" subKeys=");
            AppendUnsignedText(detailBuffer, subKeyCountPointer != nullptr ? *subKeyCountPointer : 0);
            AppendWideText(detailBuffer, L" values=");
            AppendUnsignedText(detailBuffer, valueCountPointer != nullptr ? *valueCountPointer : 0);
            APIMON_REG_SEND(L"RegQueryInfoKeyA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedRegFlushKey 作用：
        // - 输入：注册表键句柄；
        // - 处理：记录强制落盘操作，该行为常用于持久化确认；
        // - 返回：保持 RegFlushKey 的 LSTATUS，并恢复 LastError。
        LSTATUS WINAPI HookedRegFlushKey(HKEY keyHandle)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regFlushKeyOriginal(keyHandle); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regFlushKeyOriginal(keyHandle);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            APIMON_REG_SEND(L"RegFlushKey", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedRegDeleteKeyValueW 作用：
        // - 输入：键句柄、可选子键和值名；
        // - 处理：记录组合删除值 API，补齐 RegDeleteValue/RegDeleteTree 之间的空白；
        // - 返回：保持原始 LSTATUS，并恢复 LastError。
        LSTATUS WINAPI HookedRegDeleteKeyValueW(HKEY keyHandle, LPCWSTR subKeyPointer, LPCWSTR valueNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteKeyValueWOriginal(keyHandle, subKeyPointer, valueNamePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteKeyValueWOriginal(keyHandle, subKeyPointer, valueNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetail(detailBuffer, L"hkey=", keyHandle, valueNamePointer, 0, 0);
            AppendWideText(detailBuffer, L" sub=");
            AppendWideText(detailBuffer, subKeyPointer);
            APIMON_REG_SEND(L"RegDeleteKeyValueW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedRegDeleteKeyValueA 作用：
        // - 输入：ANSI 版本键句柄、可选子键和值名；
        // - 处理：记录组合删除值 API；
        // - 返回：保持原始 LSTATUS，并恢复 LastError。
        LSTATUS WINAPI HookedRegDeleteKeyValueA(HKEY keyHandle, LPCSTR subKeyPointer, LPCSTR valueNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regDeleteKeyValueAOriginal(keyHandle, subKeyPointer, valueNamePointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regDeleteKeyValueAOriginal(keyHandle, subKeyPointer, valueNamePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildRegValueDetailA(detailBuffer, L"hkey=", keyHandle, valueNamePointer, 0, 0);
            AppendWideText(detailBuffer, L" sub=");
            AppendAnsiText(detailBuffer, subKeyPointer);
            APIMON_REG_SEND(L"RegDeleteKeyValueA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedRegConnectRegistryW 作用：
        // - 输入：远程机器名、根键和结果句柄指针；
        // - 处理：记录远程注册表连接行为；
        // - 返回：保持原始 LSTATUS，并恢复 LastError。
        LSTATUS WINAPI HookedRegConnectRegistryW(LPCWSTR machineNamePointer, HKEY rootKey, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regConnectRegistryWOriginal(machineNamePointer, rootKey, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regConnectRegistryWOriginal(machineNamePointer, rootKey, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"machine=");
            AppendWideText(detailBuffer, machineNamePointer);
            AppendWideText(detailBuffer, L" root=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L" result=");
            AppendHexText(detailBuffer, resultKeyPointer != nullptr ? reinterpret_cast<std::uint64_t>(*resultKeyPointer) : 0);
            APIMON_REG_SEND(L"RegConnectRegistryW", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedRegConnectRegistryA 作用：
        // - 输入：ANSI 版本远程机器名、根键和结果句柄指针；
        // - 处理：记录远程注册表连接行为；
        // - 返回：保持原始 LSTATUS，并恢复 LastError。
        LSTATUS WINAPI HookedRegConnectRegistryA(LPCSTR machineNamePointer, HKEY rootKey, PHKEY resultKeyPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_regConnectRegistryAOriginal(machineNamePointer, rootKey, resultKeyPointer); }
            const auto callClock = BeginApiCallClock();
            const LSTATUS statusValue = g_regConnectRegistryAOriginal(machineNamePointer, rootKey, resultKeyPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"machine=");
            AppendAnsiText(detailBuffer, machineNamePointer);
            AppendWideText(detailBuffer, L" root=");
            AppendRegistryRootText(detailBuffer, rootKey);
            AppendWideText(detailBuffer, L" result=");
            AppendHexText(detailBuffer, resultKeyPointer != nullptr ? reinterpret_cast<std::uint64_t>(*resultKeyPointer) : 0);
            APIMON_REG_SEND(L"RegConnectRegistryA", statusValue, detailBuffer, duration);
            WriteHookLastError(lastError);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtCreateFile(PHANDLE fileHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, PIO_STATUS_BLOCK ioStatusBlockPointer, PLARGE_INTEGER allocationSizePointer, ULONG fileAttributes, ULONG shareAccess, ULONG createDisposition, ULONG createOptions, PVOID eaBufferPointer, ULONG eaLength)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntCreateFileOriginal(fileHandlePointer, desiredAccess, objectAttributesPointer, ioStatusBlockPointer, allocationSizePointer, fileAttributes, shareAccess, createDisposition, createOptions, eaBufferPointer, eaLength); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntCreateFileOriginal(fileHandlePointer, desiredAccess, objectAttributesPointer, ioStatusBlockPointer, allocationSizePointer, fileAttributes, shareAccess, createDisposition, createOptions, eaBufferPointer, eaLength);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, desiredAccess, shareAccess, createDisposition, createOptions);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, fileHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*fileHandlePointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtCreateFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtOpenFile(PHANDLE fileHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, PIO_STATUS_BLOCK ioStatusBlockPointer, ULONG shareAccess, ULONG openOptions)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntOpenFileOriginal(fileHandlePointer, desiredAccess, objectAttributesPointer, ioStatusBlockPointer, shareAccess, openOptions); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntOpenFileOriginal(fileHandlePointer, desiredAccess, objectAttributesPointer, ioStatusBlockPointer, shareAccess, openOptions);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, desiredAccess, shareAccess, 0, openOptions);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, fileHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*fileHandlePointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtOpenFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtReadFile(HANDLE fileHandle, HANDLE eventHandle, KsIoApcRoutine apcRoutinePointer, PVOID apcContextPointer, PIO_STATUS_BLOCK ioStatusBlockPointer, PVOID bufferPointer, ULONG lengthValue, PLARGE_INTEGER byteOffsetPointer, PULONG keyPointer)
        {
            if (IsMonitorPipeHandle(fileHandle))
            {
                return g_ntReadFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, bufferPointer, lengthValue, byteOffsetPointer, keyPointer);
            }
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntReadFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, bufferPointer, lengthValue, byteOffsetPointer, keyPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntReadFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, bufferPointer, lengthValue, byteOffsetPointer, keyPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildHandleTransferDetail(detailBuffer, fileHandle, lengthValue, ioStatusBlockPointer != nullptr ? static_cast<unsigned long long>(ioStatusBlockPointer->Information) : 0, byteOffsetPointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtReadFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtWriteFile(HANDLE fileHandle, HANDLE eventHandle, KsIoApcRoutine apcRoutinePointer, PVOID apcContextPointer, PIO_STATUS_BLOCK ioStatusBlockPointer, PVOID bufferPointer, ULONG lengthValue, PLARGE_INTEGER byteOffsetPointer, PULONG keyPointer)
        {
            if (IsMonitorPipeHandle(fileHandle))
            {
                return g_ntWriteFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, bufferPointer, lengthValue, byteOffsetPointer, keyPointer);
            }
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntWriteFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, bufferPointer, lengthValue, byteOffsetPointer, keyPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntWriteFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, bufferPointer, lengthValue, byteOffsetPointer, keyPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildHandleTransferDetail(detailBuffer, fileHandle, lengthValue, ioStatusBlockPointer != nullptr ? static_cast<unsigned long long>(ioStatusBlockPointer->Information) : 0, byteOffsetPointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtWriteFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtSetInformationFile(HANDLE fileHandle, PIO_STATUS_BLOCK ioStatusBlockPointer, PVOID fileInformationPointer, ULONG lengthValue, KS_FILE_INFORMATION_CLASS fileInformationClass)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntSetInformationFileOriginal(fileHandle, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntSetInformationFileOriginal(fileHandle, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(fileInformationClass));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, lengthValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtSetInformationFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtQueryInformationFile(HANDLE fileHandle, PIO_STATUS_BLOCK ioStatusBlockPointer, PVOID fileInformationPointer, ULONG lengthValue, KS_FILE_INFORMATION_CLASS fileInformationClass)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueryInformationFileOriginal(fileHandle, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryInformationFileOriginal(fileHandle, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(fileInformationClass));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, lengthValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtQueryInformationFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtDeleteFile(POBJECT_ATTRIBUTES objectAttributesPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntDeleteFileOriginal(objectAttributesPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntDeleteFileOriginal(objectAttributesPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, 0, 0, 0, 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtDeleteFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtQueryAttributesFile(POBJECT_ATTRIBUTES objectAttributesPointer, PVOID fileInformationPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueryAttributesFileOriginal(objectAttributesPointer, fileInformationPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryAttributesFileOriginal(objectAttributesPointer, fileInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, 0, 0, 0, 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtQueryAttributesFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtQueryFullAttributesFile(POBJECT_ATTRIBUTES objectAttributesPointer, PVOID fileInformationPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueryFullAttributesFileOriginal(objectAttributesPointer, fileInformationPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryFullAttributesFileOriginal(objectAttributesPointer, fileInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, 0, 0, 0, 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtQueryFullAttributesFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtDeviceIoControlFile 作用：
        // - 输入：文件/设备句柄、事件/APC、IO_STATUS_BLOCK、控制码和缓冲区长度；
        // - 处理：记录直接 ntdll 设备控制调用，覆盖绕过 KernelBase DeviceIoControl 的路径；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtDeviceIoControlFile(
            HANDLE fileHandle,
            HANDLE eventHandle,
            KsIoApcRoutine apcRoutinePointer,
            PVOID apcContextPointer,
            PIO_STATUS_BLOCK ioStatusBlockPointer,
            ULONG ioControlCode,
            PVOID inputBufferPointer,
            ULONG inputBufferLength,
            PVOID outputBufferPointer,
            ULONG outputBufferLength)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_ntDeviceIoControlFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, ioControlCode, inputBufferPointer, inputBufferLength, outputBufferPointer, outputBufferLength);
            }

            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntDeviceIoControlFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, ioControlCode, inputBufferPointer, inputBufferLength, outputBufferPointer, outputBufferLength);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" code=");
            AppendHexText(detailBuffer, ioControlCode);
            AppendWideText(detailBuffer, L" in=");
            AppendUnsignedText(detailBuffer, inputBufferLength);
            AppendWideText(detailBuffer, L" out=");
            AppendUnsignedText(detailBuffer, outputBufferLength);
            AppendWideText(detailBuffer, L" info=");
            AppendUnsignedText(detailBuffer, ioStatusBlockPointer != nullptr ? static_cast<unsigned long long>(ioStatusBlockPointer->Information) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtDeviceIoControlFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtFsControlFile 作用：
        // - 输入：文件句柄、控制码和缓冲区长度；
        // - 处理：记录文件系统控制调用，例如重解析点、卷控制和管道控制；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtFsControlFile(
            HANDLE fileHandle,
            HANDLE eventHandle,
            KsIoApcRoutine apcRoutinePointer,
            PVOID apcContextPointer,
            PIO_STATUS_BLOCK ioStatusBlockPointer,
            ULONG fsControlCode,
            PVOID inputBufferPointer,
            ULONG inputBufferLength,
            PVOID outputBufferPointer,
            ULONG outputBufferLength)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_ntFsControlFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, fsControlCode, inputBufferPointer, inputBufferLength, outputBufferPointer, outputBufferLength);
            }

            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntFsControlFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, fsControlCode, inputBufferPointer, inputBufferLength, outputBufferPointer, outputBufferLength);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"fsctlName=");
            AppendWideText(detailBuffer, FsctlCodeToText(fsControlCode));
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" code=");
            AppendHexText(detailBuffer, fsControlCode);
            AppendWideText(detailBuffer, L" status=");
            AppendHexText(detailBuffer, static_cast<std::uint32_t>(statusValue));
            AppendWideText(detailBuffer, L" in=");
            AppendUnsignedText(detailBuffer, inputBufferLength);
            AppendWideText(detailBuffer, L" out=");
            AppendUnsignedText(detailBuffer, outputBufferLength);
            AppendWideText(detailBuffer, L" info=");
            AppendUnsignedText(detailBuffer, ioStatusBlockPointer != nullptr ? static_cast<unsigned long long>(ioStatusBlockPointer->Information) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtFsControlFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtQueryDirectoryFile 作用：
        // - 输入：目录句柄、查询缓冲、信息类、可选文件名和重启标志；
        // - 处理：记录直接目录枚举调用，补齐 FindFirstFileEx 以下的 Nt 层枚举；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtQueryDirectoryFile(
            HANDLE fileHandle,
            HANDLE eventHandle,
            KsIoApcRoutine apcRoutinePointer,
            PVOID apcContextPointer,
            PIO_STATUS_BLOCK ioStatusBlockPointer,
            PVOID fileInformationPointer,
            ULONG lengthValue,
            KS_FILE_INFORMATION_CLASS fileInformationClass,
            BOOLEAN returnSingleEntry,
            PUNICODE_STRING fileNamePointer,
            BOOLEAN restartScan)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_ntQueryDirectoryFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass, returnSingleEntry, fileNamePointer, restartScan);
            }

            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryDirectoryFileOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass, returnSingleEntry, fileNamePointer, restartScan);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" pattern=");
            AppendUnicodeStringText(detailBuffer, fileNamePointer);
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(fileInformationClass));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, lengthValue);
            AppendWideText(detailBuffer, L" single=");
            AppendUnsignedText(detailBuffer, returnSingleEntry ? 1 : 0);
            AppendWideText(detailBuffer, L" restart=");
            AppendUnsignedText(detailBuffer, restartScan ? 1 : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtQueryDirectoryFile", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtQueryDirectoryFileEx 作用：
        // - 输入：扩展目录查询参数，包括 QueryFlags 和可选文件名；
        // - 处理：记录现代 NtQueryDirectoryFileEx 枚举路径；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtQueryDirectoryFileEx(
            HANDLE fileHandle,
            HANDLE eventHandle,
            KsIoApcRoutine apcRoutinePointer,
            PVOID apcContextPointer,
            PIO_STATUS_BLOCK ioStatusBlockPointer,
            PVOID fileInformationPointer,
            ULONG lengthValue,
            KS_FILE_INFORMATION_CLASS fileInformationClass,
            ULONG queryFlags,
            PUNICODE_STRING fileNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_ntQueryDirectoryFileExOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass, queryFlags, fileNamePointer);
            }

            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryDirectoryFileExOriginal(fileHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, fileInformationPointer, lengthValue, fileInformationClass, queryFlags, fileNamePointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" pattern=");
            AppendUnicodeStringText(detailBuffer, fileNamePointer);
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(fileInformationClass));
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, queryFlags);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, lengthValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"ntdll", L"NtQueryDirectoryFileEx", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtCreateKey(PHANDLE keyHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, ULONG titleIndex, PUNICODE_STRING classPointer, ULONG createOptions, PULONG dispositionPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntCreateKeyOriginal(keyHandlePointer, desiredAccess, objectAttributesPointer, titleIndex, classPointer, createOptions, dispositionPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntCreateKeyOriginal(keyHandlePointer, desiredAccess, objectAttributesPointer, titleIndex, classPointer, createOptions, dispositionPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, desiredAccess, 0, dispositionPointer != nullptr ? *dispositionPointer : 0, createOptions);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, keyHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*keyHandlePointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtCreateKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtOpenKey(PHANDLE keyHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntOpenKeyOriginal(keyHandlePointer, desiredAccess, objectAttributesPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntOpenKeyOriginal(keyHandlePointer, desiredAccess, objectAttributesPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, desiredAccess, 0, 0, 0);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, keyHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*keyHandlePointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtOpenKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtOpenKeyEx(PHANDLE keyHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, ULONG openOptions)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntOpenKeyExOriginal(keyHandlePointer, desiredAccess, objectAttributesPointer, openOptions); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntOpenKeyExOriginal(keyHandlePointer, desiredAccess, objectAttributesPointer, openOptions);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtObjectPathDetail(detailBuffer, objectAttributesPointer, desiredAccess, 0, 0, openOptions);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, keyHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*keyHandlePointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtOpenKeyEx", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtSetValueKey(HANDLE keyHandle, PUNICODE_STRING valueNamePointer, ULONG titleIndex, ULONG typeValue, PVOID dataPointer, ULONG dataSize)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntSetValueKeyOriginal(keyHandle, valueNamePointer, titleIndex, typeValue, dataPointer, dataSize); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntSetValueKeyOriginal(keyHandle, valueNamePointer, titleIndex, typeValue, dataPointer, dataSize);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtKeyValueDetail(detailBuffer, keyHandle, valueNamePointer, typeValue, dataSize);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtSetValueKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtQueryValueKey(HANDLE keyHandle, PUNICODE_STRING valueNamePointer, KS_KEY_VALUE_INFORMATION_CLASS keyValueInformationClass, PVOID keyValueInformationPointer, ULONG lengthValue, PULONG resultLengthPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueryValueKeyOriginal(keyHandle, valueNamePointer, keyValueInformationClass, keyValueInformationPointer, lengthValue, resultLengthPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryValueKeyOriginal(keyHandle, valueNamePointer, keyValueInformationClass, keyValueInformationPointer, lengthValue, resultLengthPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtKeyValueDetail(detailBuffer, keyHandle, valueNamePointer, static_cast<ULONG>(keyValueInformationClass), resultLengthPointer != nullptr ? *resultLengthPointer : lengthValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtQueryValueKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtEnumerateKey(HANDLE keyHandle, ULONG indexValue, KS_KEY_INFORMATION_CLASS keyInformationClass, PVOID keyInformationPointer, ULONG lengthValue, PULONG resultLengthPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntEnumerateKeyOriginal(keyHandle, indexValue, keyInformationClass, keyInformationPointer, lengthValue, resultLengthPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntEnumerateKeyOriginal(keyHandle, indexValue, keyInformationClass, keyInformationPointer, lengthValue, resultLengthPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" index=");
            AppendUnsignedText(detailBuffer, indexValue);
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(keyInformationClass));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, resultLengthPointer != nullptr ? *resultLengthPointer : lengthValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtEnumerateKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtEnumerateValueKey(HANDLE keyHandle, ULONG indexValue, KS_KEY_VALUE_INFORMATION_CLASS keyValueInformationClass, PVOID keyValueInformationPointer, ULONG lengthValue, PULONG resultLengthPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntEnumerateValueKeyOriginal(keyHandle, indexValue, keyValueInformationClass, keyValueInformationPointer, lengthValue, resultLengthPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntEnumerateValueKeyOriginal(keyHandle, indexValue, keyValueInformationClass, keyValueInformationPointer, lengthValue, resultLengthPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" index=");
            AppendUnsignedText(detailBuffer, indexValue);
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(keyValueInformationClass));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, resultLengthPointer != nullptr ? *resultLengthPointer : lengthValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtEnumerateValueKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtDeleteKey(HANDLE keyHandle)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntDeleteKeyOriginal(keyHandle); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntDeleteKeyOriginal(keyHandle);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtDeleteKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtDeleteValueKey(HANDLE keyHandle, PUNICODE_STRING valueNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntDeleteValueKeyOriginal(keyHandle, valueNamePointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntDeleteValueKeyOriginal(keyHandle, valueNamePointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildNtKeyValueDetail(detailBuffer, keyHandle, valueNamePointer, 0, 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtDeleteValueKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtFlushKey(HANDLE keyHandle)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntFlushKeyOriginal(keyHandle); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntFlushKeyOriginal(keyHandle);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtFlushKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtRenameKey(HANDLE keyHandle, PUNICODE_STRING newNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntRenameKeyOriginal(keyHandle, newNamePointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntRenameKeyOriginal(keyHandle, newNamePointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" new=");
            AppendUnicodeStringText(detailBuffer, newNamePointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtRenameKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtLoadKey(POBJECT_ATTRIBUTES targetKeyPointer, POBJECT_ATTRIBUTES sourceFilePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntLoadKeyOriginal(targetKeyPointer, sourceFilePointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntLoadKeyOriginal(targetKeyPointer, sourceFilePointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"target=");
            AppendObjectNameText(detailBuffer, targetKeyPointer);
            AppendWideText(detailBuffer, L" source=");
            AppendObjectNameText(detailBuffer, sourceFilePointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtLoadKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtSaveKey(HANDLE keyHandle, HANDLE fileHandle)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntSaveKeyOriginal(keyHandle, fileHandle); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntSaveKeyOriginal(keyHandle, fileHandle);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" file=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtSaveKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtQueryKey 作用：
        // - 输入：键句柄、信息类和输出缓冲长度；
        // - 处理：记录直接 Nt 层键元数据查询；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtQueryKey(HANDLE keyHandle, KS_KEY_INFORMATION_CLASS keyInformationClass, PVOID keyInformationPointer, ULONG lengthValue, PULONG resultLengthPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueryKeyOriginal(keyHandle, keyInformationClass, keyInformationPointer, lengthValue, resultLengthPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryKeyOriginal(keyHandle, keyInformationClass, keyInformationPointer, lengthValue, resultLengthPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(keyInformationClass));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, resultLengthPointer != nullptr ? *resultLengthPointer : lengthValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtQueryKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtQueryMultipleValueKey 作用：
        // - 输入：键句柄、值条目数组、条目数量和值缓冲长度；
        // - 处理：记录批量查询多个注册表值的 Nt 层路径；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtQueryMultipleValueKey(HANDLE keyHandle, PVOID valueEntriesPointer, ULONG entryCount, PVOID valueBufferPointer, PULONG bufferLengthPointer, PULONG requiredBufferLengthPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueryMultipleValueKeyOriginal(keyHandle, valueEntriesPointer, entryCount, valueBufferPointer, bufferLengthPointer, requiredBufferLengthPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryMultipleValueKeyOriginal(keyHandle, valueEntriesPointer, entryCount, valueBufferPointer, bufferLengthPointer, requiredBufferLengthPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" entries=");
            AppendUnsignedText(detailBuffer, entryCount);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, bufferLengthPointer != nullptr ? *bufferLengthPointer : 0);
            AppendWideText(detailBuffer, L" required=");
            AppendUnsignedText(detailBuffer, requiredBufferLengthPointer != nullptr ? *requiredBufferLengthPointer : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtQueryMultipleValueKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtNotifyChangeKey 作用：
        // - 输入：键句柄、事件/APC、过滤掩码、是否递归和缓冲信息；
        // - 处理：记录注册表变更通知订阅，覆盖监视型行为；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtNotifyChangeKey(HANDLE keyHandle, HANDLE eventHandle, KsIoApcRoutine apcRoutinePointer, PVOID apcContextPointer, PIO_STATUS_BLOCK ioStatusBlockPointer, ULONG completionFilter, BOOLEAN watchTree, PVOID bufferPointer, ULONG bufferSize, BOOLEAN asynchronous)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntNotifyChangeKeyOriginal(keyHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, completionFilter, watchTree, bufferPointer, bufferSize, asynchronous); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntNotifyChangeKeyOriginal(keyHandle, eventHandle, apcRoutinePointer, apcContextPointer, ioStatusBlockPointer, completionFilter, watchTree, bufferPointer, bufferSize, asynchronous);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" filter=");
            AppendHexText(detailBuffer, completionFilter);
            AppendWideText(detailBuffer, L" tree=");
            AppendUnsignedText(detailBuffer, watchTree ? 1 : 0);
            AppendWideText(detailBuffer, L" async=");
            AppendUnsignedText(detailBuffer, asynchronous ? 1 : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtNotifyChangeKey", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtLoadKey2 作用：
        // - 输入：目标键对象、源 hive 文件对象和加载标志；
        // - 处理：记录带 flags 的 hive 加载路径；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtLoadKey2(POBJECT_ATTRIBUTES targetKeyPointer, POBJECT_ATTRIBUTES sourceFilePointer, ULONG flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntLoadKey2Original(targetKeyPointer, sourceFilePointer, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntLoadKey2Original(targetKeyPointer, sourceFilePointer, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"target=");
            AppendObjectNameText(detailBuffer, targetKeyPointer);
            AppendWideText(detailBuffer, L" source=");
            AppendObjectNameText(detailBuffer, sourceFilePointer);
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtLoadKey2", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtSaveKeyEx 作用：
        // - 输入：键句柄、文件句柄和保存格式标志；
        // - 处理：记录扩展 hive 保存路径；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtSaveKeyEx(HANDLE keyHandle, HANDLE fileHandle, ULONG formatValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntSaveKeyExOriginal(keyHandle, fileHandle, formatValue); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntSaveKeyExOriginal(keyHandle, fileHandle, formatValue);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"hkey=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(keyHandle));
            AppendWideText(detailBuffer, L" file=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" format=");
            AppendHexText(detailBuffer, formatValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtSaveKeyEx", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtLoadDriver 作用：
        // - 输入：注册表服务项路径 UNICODE_STRING；
        // - 处理：记录原生驱动加载请求，归入注册表/持久化相关监控；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtLoadDriver(PUNICODE_STRING serviceNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntLoadDriverOriginal(serviceNamePointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntLoadDriverOriginal(serviceNamePointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"service=");
            AppendUnicodeStringText(detailBuffer, serviceNamePointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtLoadDriver", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtUnloadDriver 作用：
        // - 输入：注册表服务项路径 UNICODE_STRING；
        // - 处理：记录原生驱动卸载请求；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtUnloadDriver(PUNICODE_STRING serviceNamePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntUnloadDriverOriginal(serviceNamePointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntUnloadDriverOriginal(serviceNamePointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"service=");
            AppendUnicodeStringText(detailBuffer, serviceNamePointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Registry, L"ntdll", L"NtUnloadDriver", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtOpenProcess(PHANDLE processHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, PKS_CLIENT_ID clientIdPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntOpenProcessOriginal(processHandlePointer, desiredAccess, objectAttributesPointer, clientIdPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntOpenProcessOriginal(processHandlePointer, desiredAccess, objectAttributesPointer, clientIdPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildProcessHandleDetail(detailBuffer, nullptr, desiredAccess, clientIdPointer != nullptr ? reinterpret_cast<std::uint64_t>(clientIdPointer->UniqueProcess) : 0, processHandlePointer != nullptr ? *processHandlePointer : nullptr);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"ntdll", L"NtOpenProcess", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtOpenThread(PHANDLE threadHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, PKS_CLIENT_ID clientIdPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntOpenThreadOriginal(threadHandlePointer, desiredAccess, objectAttributesPointer, clientIdPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntOpenThreadOriginal(threadHandlePointer, desiredAccess, objectAttributesPointer, clientIdPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"pid=");
            AppendHexText(detailBuffer, clientIdPointer != nullptr ? reinterpret_cast<std::uint64_t>(clientIdPointer->UniqueProcess) : 0);
            AppendWideText(detailBuffer, L" tid=");
            AppendHexText(detailBuffer, clientIdPointer != nullptr ? reinterpret_cast<std::uint64_t>(clientIdPointer->UniqueThread) : 0);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" handle=");
            AppendHexText(detailBuffer, threadHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*threadHandlePointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtOpenThread", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtTerminateProcess(HANDLE processHandle, NTSTATUS exitStatus)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntTerminateProcessOriginal(processHandle, exitStatus); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntTerminateProcessOriginal(processHandle, exitStatus);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"process=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(processHandle));
            AppendWideText(detailBuffer, L" exit=");
            AppendHexText(detailBuffer, static_cast<std::uint32_t>(exitStatus));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"ntdll", L"NtTerminateProcess", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // 输入同次已入原队列的ANPC1强字段，输出既有kind7入队诊断；不查输出指针或授予scope。
        // 本重载只适用于NT创建wrapper，Win32重载和原44回调/AACR1调用链保持原样。
        void FollowCreatedProcess(const Ksword::Evidence::ApiNativeProcessCreateFieldsV1& fields)
        {
            const auto& config = ActiveConfig(); // 复用当前采样唯一认证端点。
            ks::winapi_monitor::TransferHandoffRequest request{}; // 同operationId/UTC及强身份的纯值请求。
            if (StopRequested() || IsStopFlagPresent(config) || !CurrentThreadTracked() ||
                config.transferHandoff.pipeName.empty() || !TryBuildApiNativeProcessCreateHandoff(fields, request))
            {
                return;
            }
            ks::winapi_monitor::TransferHandoffResponse response{}; // ACK仅表示原服务端入队，Ready仍由原worker证明。
            const bool queued = ks::winapi_monitor::requestTransferHandoff(config.transferHandoff, request, response);
            const DWORD error = queued ? ERROR_SUCCESS : ReadHookLastError(); // 只记录内部接续结果，外层恢复原API错误。
            SendMonitorEvent(ks::winapi_monitor::EventCategory::Internal, L"Agent",
                queued ? L"AutoFollowChildQueued" : L"AutoFollowChildFailed", error,
                TrimDetail(L"childPid=" + std::to_wstring(fields.targetPid) +
                    L" childCreation=" + std::to_wstring(fields.targetCreationFileTime) +
                    L" operationId=" + std::to_wstring(fields.operationId) + L" phase=after-native-process-create"));
        }

        // 输入按原NT ABI转发一次；输出只由观察模块在成功后安全复制，返回原NTSTATUS及错误状态。
        NTSTATUS NTAPI HookedNtCreateUserProcess(PHANDLE processHandlePointer, PHANDLE threadHandlePointer,
            ACCESS_MASK processDesiredAccess, ACCESS_MASK threadDesiredAccess,
            POBJECT_ATTRIBUTES processObjectAttributesPointer, POBJECT_ATTRIBUTES threadObjectAttributesPointer,
            ULONG processFlags, ULONG threadFlags, PVOID processParametersPointer,
            PVOID createInfoPointer, PVOID attributeListPointer)
        {
            const DWORD entryError = ReadHookLastError(); // 原函数应接收的入口错误。
            const int entryWsa = ReadHookWsaError(); // 独立冻结WSA错误。
            std::optional<ApiNativeProcessCreateObservation> observation; // 无资源析构，不跨原调用持guard。
            std::optional<CreatedProcessStartupHold> startup; // 仅本wrapper实际增加的初始挂起；原NT挂起请求不消费。
            ks::winapi_monitor::CallStackSnapshot stack{}; // 调用前栈沿原队列保存。
            {
                ScopedHookGuard guardValue; // 只包围调用前观察，旁路时不触碰其它外层栈。
                if (!guardValue.bypass())
                {
                    startup.emplace((threadFlags & Ksword::Evidence::kNtInitialThreadCreateSuspended) ? CREATE_SUSPENDED : 0,
                        processHandlePointer && threadHandlePointer && (threadDesiredAccess & THREAD_SUSPEND_RESUME));
                    ApiNativeProcessCreateInput input{}; // 原输入、编号和UTC同次冻结。
                    input.processOutput = processHandlePointer;
                    input.threadOutput = threadHandlePointer;
                    input.attributeList = attributeListPointer;
                    input.processFlags = processFlags;
                    input.threadFlags = threadFlags;
                    input.monitorSuspended = startup->requested();
                    input.processDesiredAccess = processDesiredAccess;
                    input.threadDesiredAccess = threadDesiredAccess;
                    input.operationId = NextCreatedProcessOperation();
                    FILETIME requested{}; // 请求时刻与发送时刻分别保存。
                    ::GetSystemTimePreciseAsFileTime(&requested);
                    input.requestedUtc = (std::uint64_t(requested.dwHighDateTime) << 32) | requested.dwLowDateTime;
                    input.entryLastError = entryError;
                    input.entryWsaError = entryWsa;
                    observation.emplace(input);
                    stack = g_currentHookStack;
                }
            }
            // guard已退出；计时及纯值MarkEntry之后恢复入口错误，再且仅调用原trampoline一次。
            const auto callClock = observation ? BeginApiCallClock() : ApiCallClock{}; // 原调用前QPC。
            if (observation)
            {
                observation->MarkEntry(static_cast<std::uint64_t>(callClock.start.QuadPart), callClock.valid);
            }
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntCreateUserProcessOriginal(processHandlePointer, threadHandlePointer,
                processDesiredAccess, threadDesiredAccess, processObjectAttributesPointer, threadObjectAttributesPointer,
                processFlags, threadFlags | (startup && startup->requested() ?
                    Ksword::Evidence::kNtInitialThreadCreateSuspended : 0),
                processParametersPointer, createInfoPointer, attributeListPointer);
            const DWORD returnedError = ReadHookLastError(); // 必须先于任何观察查询冻结原返回错误。
            const int returnedWsa = ReadHookWsaError(); // 不以NTSTATUS替代WSA错误。
            const auto returnClock = observation ? BeginApiCallClock() : ApiCallClock{}; // 身份查询前的返回QPC。
            if (startup) startup->CompleteNative(statusValue, processHandlePointer, threadHandlePointer);
            if (observation)
            {
                ApiNativeProcessCreateReturn returned{}; // 原NT返回与观察查询结果独立。
                returned.ntStatus = statusValue;
                returned.returnQpc = static_cast<std::uint64_t>(returnClock.start.QuadPart);
                returned.returnQpcKnown = returnClock.valid;
                returned.lastError = returnedError;
                returned.wsaError = returnedWsa;
                observation->Complete(returned);
                ScopedHookGuard guardValue(false); // 仅包围返回后存包和既有认证交接。
                if (!guardValue.bypass() && CategoryEnabled(ks::winapi_monitor::EventCategory::Process))
                {
                    g_currentHookStack = stack;
                    const auto& fields = observation->fields(); // 存包和kind7消费同一不可变观察。
                    ApiCallDuration duration{}; // 仅用两个已冻结QPC，不计身份查询时间。
                    LARGE_INTEGER frequency{}; // 原计时频率，失败则耗时未知。
                    if (callClock.valid && returnClock.valid && ::QueryPerformanceFrequency(&frequency) &&
                        frequency.QuadPart > 0 && returnClock.start.QuadPart >= callClock.start.QuadPart)
                    {
                        const double ticks = static_cast<double>(returnClock.start.QuadPart - callClock.start.QuadPart) *
                            10000000.0 / static_cast<double>(frequency.QuadPart); // 转换到100ns。
                        if (ticks >= 0.0 && ticks < 18446744073709551616.0)
                        {
                            duration.ticks100ns = static_cast<std::uint64_t>(ticks);
                            duration.valid = true;
                        }
                    }
                    const bool stored = SendMonitorEventRawWithMetrics(ks::winapi_monitor::EventCategory::Process,
                        L"ntdll", L"NtCreateUserProcess", statusValue, L"ANPC1 NtCreateUserProcess", true,
                        ApiReturnBits(statusValue), duration.valid, duration.ticks100ns, 0,
                        ks::winapi_monitor::EventResultKind::StatusCode, fields.operationId,
                        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &fields); // 原队列先保存ANPC1。
                    if (stored)
                    {
                        FollowCreatedProcess(fields); // 先入原队列，再进原kind7异步链；不提前声明Ready。
                    }
                }
            }
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // legacy Process 的第五参数为原 BOOLEAN；八参数原样调用，不借用 Ex 的 Flags／InJob。
        NTSTATUS NTAPI HookedNtCreateProcess(PHANDLE processHandlePointer, ACCESS_MASK desiredAccess,
            POBJECT_ATTRIBUTES objectAttributesPointer, HANDLE parentProcessHandle, BOOLEAN inheritObjectTable,
            HANDLE sectionHandle, HANDLE debugPortHandle, HANDLE exceptionPortHandle)
        {
            const DWORD entryError = ReadHookLastError(); // 任何观察之前冻结原入口错误。
            const int entryWsa = ReadHookWsaError(); // WSA 错误独立保存。
            std::optional<ApiNativeProcessCreateObservation> observation; // 不拥有原返回句柄。
            ks::winapi_monitor::CallStackSnapshot stack{}; // 同次原调用栈。
            {
                ScopedHookGuard guardValue; // 仅保护调用前身份观察，不跨原创建调用。
                if (!guardValue.bypass())
                {
                    ApiNativeProcessCreateInput input{}; // 只填写本 API 实有的输入参数。
                    input.operation = Ksword::Evidence::ApiNativeProcessCreateOperation::NtCreateProcess;
                    input.processOutput = processHandlePointer;
                    input.parentProcess = parentProcessHandle;
                    input.inheritObjectTable = inheritObjectTable; // 保存原字节，不转为 bool 或 Flags。
                    input.processDesiredAccess = desiredAccess;
                    input.operationId = NextCreatedProcessOperation();
                    FILETIME requested{}; // 原请求 UTC，输出观察不补造请求时刻。
                    ::GetSystemTimePreciseAsFileTime(&requested);
                    input.requestedUtc = (std::uint64_t(requested.dwHighDateTime) << 32) | requested.dwLowDateTime;
                    input.entryLastError = entryError;
                    input.entryWsaError = entryWsa;
                    observation.emplace(input);
                    stack = g_currentHookStack;
                }
            }
            const auto callClock = observation ? BeginApiCallClock() : ApiCallClock{}; // guard 退出后的原调用前 QPC。
            if (observation)
            {
                observation->MarkEntry(static_cast<std::uint64_t>(callClock.start.QuadPart), callClock.valid);
            }
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntCreateProcessOriginal(processHandlePointer, desiredAccess,
                objectAttributesPointer, parentProcessHandle, inheritObjectTable, sectionHandle,
                debugPortHandle, exceptionPortHandle); // 包括旁路路径，均只调用本 API 原函数一次。
            const DWORD returnedError = ReadHookLastError(); // 先冻结原返回错误，再执行查询。
            const int returnedWsa = ReadHookWsaError(); // 不按 NTSTATUS 重写。
            const auto returnClock = observation ? BeginApiCallClock() : ApiCallClock{}; // 输出读取前 QPC。
            if (observation)
            {
                ApiNativeProcessCreateReturn returned{}; // 原返回与观察结果分别保存。
                returned.ntStatus = statusValue;
                returned.returnQpc = static_cast<std::uint64_t>(returnClock.start.QuadPart);
                returned.returnQpcKnown = returnClock.valid;
                returned.lastError = returnedError;
                returned.wsaError = returnedWsa;
                observation->Complete(returned);
                ScopedHookGuard guardValue(false); // 仅覆盖返回后存包和既有 kind7 请求。
                if (!guardValue.bypass() && CategoryEnabled(ks::winapi_monitor::EventCategory::Process))
                {
                    g_currentHookStack = stack;
                    const auto& fields = observation->fields(); // 原返回进程强身份；无初始线程。
                    ApiCallDuration duration{}; // 只计算原调用两端，不含输出查询。
                    LARGE_INTEGER frequency{}; // 查询失败则保留耗时未知。
                    if (callClock.valid && returnClock.valid && ::QueryPerformanceFrequency(&frequency) &&
                        frequency.QuadPart > 0 && returnClock.start.QuadPart >= callClock.start.QuadPart)
                    {
                        const double ticks = static_cast<double>(returnClock.start.QuadPart - callClock.start.QuadPart) *
                            10000000.0 / static_cast<double>(frequency.QuadPart);
                        if (ticks >= 0.0 && ticks < 18446744073709551616.0)
                        {
                            duration.ticks100ns = static_cast<std::uint64_t>(ticks);
                            duration.valid = true;
                        }
                    }
                    const bool stored = SendMonitorEventRawWithMetrics(ks::winapi_monitor::EventCategory::Process,
                        L"ntdll", L"NtCreateProcess", statusValue, L"ANPC1 NtCreateProcess", true,
                        ApiReturnBits(statusValue), duration.valid, duration.ticks100ns, 0,
                        ks::winapi_monitor::EventResultKind::StatusCode, fields.operationId,
                        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &fields);
                    if (stored)
                    {
                        FollowCreatedProcess(fields); // 先入原队列；不授 Cold、Ready 或执行资格。
                    }
                }
            }
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // 输入ProcessEx原参数，输出原NTSTATUS；没有初始线程，不借用UserProcess或Win32标志域。
        NTSTATUS NTAPI HookedNtCreateProcessEx(PHANDLE processHandlePointer, ACCESS_MASK desiredAccess,
            POBJECT_ATTRIBUTES objectAttributesPointer, HANDLE parentProcessHandle, ULONG flagsValue,
            HANDLE sectionHandle, HANDLE debugPortHandle, HANDLE exceptionPortHandle, BOOLEAN inJob)
        {
            const DWORD entryError = ReadHookLastError(); // 原入口LastError。
            const int entryWsa = ReadHookWsaError(); // 原入口WSA错误。
            std::optional<ApiNativeProcessCreateObservation> observation; // 无自有句柄和持久guard。
            ks::winapi_monitor::CallStackSnapshot stack{}; // 同次调用前栈。
            {
                ScopedHookGuard guardValue; // 调用前观察结束即退出。
                if (!guardValue.bypass())
                {
                    ApiNativeProcessCreateInput input{}; // 只填写本API真实存在的进程输入。
                    input.operation = Ksword::Evidence::ApiNativeProcessCreateOperation::NtCreateProcessEx;
                    input.processOutput = processHandlePointer;
                    input.parentProcess = parentProcessHandle;
                    input.processFlags = flagsValue;
                    input.processDesiredAccess = desiredAccess;
                    input.operationId = NextCreatedProcessOperation();
                    FILETIME requested{}; // 原请求UTC，不借后续发送时刻补造。
                    ::GetSystemTimePreciseAsFileTime(&requested);
                    input.requestedUtc = (std::uint64_t(requested.dwHighDateTime) << 32) | requested.dwLowDateTime;
                    input.entryLastError = entryError;
                    input.entryWsaError = entryWsa;
                    observation.emplace(input);
                    stack = g_currentHookStack;
                }
            }
            const auto callClock = observation ? BeginApiCallClock() : ApiCallClock{}; // guard退出后的入口QPC。
            if (observation)
            {
                observation->MarkEntry(static_cast<std::uint64_t>(callClock.start.QuadPart), callClock.valid);
            }
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntCreateProcessExOriginal(processHandlePointer, desiredAccess,
                objectAttributesPointer, parentProcessHandle, flagsValue, sectionHandle, debugPortHandle,
                exceptionPortHandle, inJob); // 任何路径均只调用一次原函数。
            const DWORD returnedError = ReadHookLastError(); // 原返回错误先冻结。
            const int returnedWsa = ReadHookWsaError(); // 与NTSTATUS分别保存。
            const auto returnClock = observation ? BeginApiCallClock() : ApiCallClock{}; // 输出查询前QPC。
            if (observation)
            {
                ApiNativeProcessCreateReturn returned{}; // 原NTSTATUS成功零值保持原语义。
                returned.ntStatus = statusValue;
                returned.returnQpc = static_cast<std::uint64_t>(returnClock.start.QuadPart);
                returned.returnQpcKnown = returnClock.valid;
                returned.lastError = returnedError;
                returned.wsaError = returnedWsa;
                observation->Complete(returned);
                ScopedHookGuard guardValue(false); // 返回后短guard，不跨原调用。
                if (!guardValue.bypass() && CategoryEnabled(ks::winapi_monitor::EventCategory::Process))
                {
                    g_currentHookStack = stack;
                    const auto& fields = observation->fields(); // 无线程的独立ANPC1纯值。
                    ApiCallDuration duration{}; // 原调用耗时，不含输出观察。
                    LARGE_INTEGER frequency{}; // QPC频率查询失败则不声明耗时。
                    if (callClock.valid && returnClock.valid && ::QueryPerformanceFrequency(&frequency) &&
                        frequency.QuadPart > 0 && returnClock.start.QuadPart >= callClock.start.QuadPart)
                    {
                        const double ticks = static_cast<double>(returnClock.start.QuadPart - callClock.start.QuadPart) *
                            10000000.0 / static_cast<double>(frequency.QuadPart); // 100ns单位。
                        if (ticks >= 0.0 && ticks < 18446744073709551616.0)
                        {
                            duration.ticks100ns = static_cast<std::uint64_t>(ticks);
                            duration.valid = true;
                        }
                    }
                    const bool stored = SendMonitorEventRawWithMetrics(ks::winapi_monitor::EventCategory::Process,
                        L"ntdll", L"NtCreateProcessEx", statusValue, L"ANPC1 NtCreateProcessEx", true,
                        ApiReturnBits(statusValue), duration.valid, duration.ticks100ns, 0,
                        ks::winapi_monitor::EventResultKind::StatusCode, fields.operationId,
                        nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &fields); // 先成功进入原队列。
                    if (stored)
                    {
                        FollowCreatedProcess(fields); // ProcessEx普通kind7，没有初始线程或Cold语义。
                    }
                }
            }
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // 旧 NtCreateThread 使用八参数 ABI；CONTEXT/INITIAL_TEB 是原输入，不是 start routine。
        // 仅本架构 CONTROL 的请求初始 IP 进入既有 ThreadCreate 交接；不改写或另建目标栈。
        NTSTATUS NTAPI HookedNtCreateThread(PHANDLE threadHandlePointer, ACCESS_MASK desiredAccess,
            POBJECT_ATTRIBUTES objectAttributesPointer, HANDLE processHandle, PKS_CLIENT_ID clientIdPointer,
            PCONTEXT contextPointer, PVOID initialTebPointer, BOOLEAN createSuspended)
        {
            const DWORD entryError = ReadHookLastError(); // 任何观察及 guard 之前的原入口状态。
            const int entryWsa = ReadHookWsaError(); // WSA 状态独立保存，不借用 Win32 错误。
            ScopedHookGuard guardValue; // 嵌套内部调用只保留外层；不把 Ex/RTL 原包算成本入口。
            if (guardValue.bypass())
            {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_ntCreateThreadOriginal(threadHandlePointer, desiredAccess, objectAttributesPointer,
                    processHandle, clientIdPointer, contextPointer, initialTebPointer, createSuspended);
            }
            const auto requestedIp = ReadLegacyThreadInitialIp(contextPointer); // 安全读取请求，不把指针地址当入口。
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::ThreadCreate,
                processHandle, requestedIp, 0); // 原进程句柄提供强目标，未知 IP 不阻止返回身份观察。
            std::uint64_t handoffOperationId = 0; // 只有真实交接请求才获得同操作关联号。
            if (requestedIp)
            {
                PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                    requestedIp, ks::winapi_monitor::TransferHandoffKind::ThreadCreate,
                    nullptr, &handoffOperationId); // 复用原 owner 准入、保存和继续路径。
            }
            const auto callClock = BeginApiCallClock(); // 计时不包括前面的交接准备。
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntCreateThreadOriginal(threadHandlePointer, desiredAccess,
                objectAttributesPointer, processHandle, clientIdPointer, contextPointer,
                initialTebPointer, createSuspended); // 原八参和 BOOLEAN 字节不变，只调用原入口一次。
            const DWORD returnedError = ReadHookLastError(); // 先保存原返回，之后才查询计时与输出身份。
            const int returnedWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            HANDLE returnedThread = nullptr; // 只读本次 NT 成功且可读的原输出句柄。
            KS_CLIENT_ID clientId{}; // 原 CLIENT_ID 的两个 HANDLE 只作本次独立核对。
            const bool succeeded = NT_SUCCESS(statusValue);
            const bool handleKnown = succeeded && TrySafeIoValue(threadHandlePointer, &returnedThread);
            const bool clientIdKnown = succeeded && clientIdPointer && TrySafeIoValue(clientIdPointer, &clientId);
            observation.CompleteThread(handleKnown, returnedThread); // 失败绝不查询陈旧输出。
            auto fields = observation.fields(); // 降级只影响本次 AAIP1，不修改任何原参数或输出。
            if (!requestedIp) fields.flags &= ~static_cast<std::uint64_t>(Ksword::Evidence::ApiInjectionStartAddress);
            if (clientIdPointer && (!clientIdKnown ||
                reinterpret_cast<std::uintptr_t>(clientId.UniqueProcess) != fields.targetPid ||
                reinterpret_cast<std::uintptr_t>(clientId.UniqueThread) != fields.targetTid))
            {
                fields.flags &= ~static_cast<std::uint64_t>(Ksword::Evidence::ApiInjectionThreadIdentity);
                fields.targetTid = 0;
                fields.targetThreadCreationFileTime = 0; // 矛盾/不可读 CLIENT_ID 不补造返回线程身份。
            }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtCreateThread",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &fields);
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // RtlCreateUserThread输入按系统ABI原样转发：ZeroBits为ULONG，两个栈大小为按值SIZE_T。
        // 输出仅在NT成功后安全读取；返回句柄提供强线程身份，CLIENT_ID只作同次输出核对。
        NTSTATUS NTAPI HookedRtlCreateUserThread(HANDLE processHandle, PSECURITY_DESCRIPTOR securityDescriptorPointer,
            BOOLEAN createSuspended, ULONG zeroBits, SIZE_T maximumStackSize, SIZE_T committedStackSize,
            PVOID startRoutinePointer, PVOID argumentPointer, PHANDLE threadHandlePointer, PKS_CLIENT_ID clientIdPointer)
        {
            const DWORD entryError = ReadHookLastError(); // 观察及guard之前保存原API应接收的错误状态。
            ScopedHookGuard guardValue; // 包含内部Nt创建入口，最外层只产生本次RTL原包。
            if (guardValue.bypass())
            {
                WriteHookLastError(entryError);
                return g_rtlCreateUserThreadOriginal(processHandle, securityDescriptorPointer, createSuspended,
                    zeroBits, maximumStackSize, committedStackSize, startRoutinePointer, argumentPointer,
                    threadHandlePointer, clientIdPointer);
            }
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::ThreadCreate,
                processHandle, reinterpret_cast<std::uintptr_t>(startRoutinePointer), 0); // 原目标强实例和请求入口。
            std::uint64_t handoffOperationId = 0; // 调用前交接与同次原返回共用现有操作号。
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                observation.fields().startAddress, ks::winapi_monitor::TransferHandoffKind::ThreadCreate,
                nullptr, &handoffOperationId); // 沿原返回前屏障，不自行授权、Published或Continue。
            const auto callClock = BeginApiCallClock(); // 原API耗时不包含交接等待。
            observation.MarkEntry();
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_rtlCreateUserThreadOriginal(processHandle, securityDescriptorPointer,
                createSuspended, zeroBits, maximumStackSize, committedStackSize, startRoutinePointer,
                argumentPointer, threadHandlePointer, clientIdPointer); // 原API仅调用一次，不替换可选输出指针。
            const DWORD lastError = ReadHookLastError(); // 原返回错误先冻结，输出查询完成后恢复。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            HANDLE returnedThread = nullptr; // 只接受本次成功且可安全读取的原返回句柄。
            KS_CLIENT_ID clientId{}; // 与本架构CLIENT_ID布局相同的两个HANDLE，保留真实输出位模式。
            const bool succeeded = NT_SUCCESS(statusValue);
            const bool handleKnown = succeeded && TrySafeIoValue(threadHandlePointer, &returnedThread);
            const bool clientIdKnown = succeeded && clientIdPointer && TrySafeIoValue(clientIdPointer, &clientId);
            observation.CompleteThread(handleKnown, returnedThread); // 失败或未采句柄不查询陈旧输出。
            auto fields = observation.fields(); // 仅本调用副本允许降级，保留前后身份和原请求不变。
            if (clientIdPointer && (!clientIdKnown ||
                reinterpret_cast<std::uintptr_t>(clientId.UniqueProcess) != fields.targetPid ||
                reinterpret_cast<std::uintptr_t>(clientId.UniqueThread) != fields.targetTid))
            {
                fields.flags &= ~static_cast<std::uint64_t>(Ksword::Evidence::ApiInjectionThreadIdentity);
                fields.targetTid = 0;
                fields.targetThreadCreationFileTime = 0; // 可选输出矛盾或不可读，不补造强线程身份。
            }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"RtlCreateUserThread",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &fields);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedNtCreateThreadEx：保留全部原参数/返回；processHandle/startRoutinePointer 为原请求目标。
        // threadHandlePointer 仅在 NT_SUCCESS 后安全读取，返回线程身份不证明执行。
        NTSTATUS NTAPI HookedNtCreateThreadEx(PHANDLE threadHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, HANDLE processHandle, PVOID startRoutinePointer, PVOID argumentPointer, ULONG createFlags, SIZE_T zeroBits, SIZE_T stackSize, SIZE_T maximumStackSize, PVOID attributeListPointer)
        {
            ScopedHookGuard guardValue; // 防止采集查询及嵌套调用重复进入。
            if (guardValue.bypass()) {
                return g_ntCreateThreadExOriginal(threadHandlePointer, desiredAccess, objectAttributesPointer, processHandle, startRoutinePointer, argumentPointer, createFlags, zeroBits, stackSize, maximumStackSize, attributeListPointer);
            }
            // observation：原目标身份、请求入口与成功返回线程身份。
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::ThreadCreate,
                processHandle, reinterpret_cast<std::uintptr_t>(startRoutinePointer), 0);
            std::uint64_t handoffOperationId = 0;
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                observation.fields().startAddress, ks::winapi_monitor::TransferHandoffKind::ThreadCreate,
                nullptr, &handoffOperationId);
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntCreateThreadExOriginal(threadHandlePointer, desiredAccess, objectAttributesPointer, processHandle, startRoutinePointer, argumentPointer, createFlags, zeroBits, stackSize, maximumStackSize, attributeListPointer); // 原 NTSTATUS。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 保留原调用实际留下的 LastError。
            observation.CompleteThreadOutput(NT_SUCCESS(statusValue), threadHandlePointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtCreateThreadEx",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &observation.fields());
            WriteHookLastError(lastError);
            return statusValue;
        }

        // Allocate：原输入先冻结，原调用仅执行一次，成功后分别安全读取真实base/size。
        NTSTATUS NTAPI HookedNtAllocateVirtualMemory(HANDLE processHandle, PVOID* baseAddressPointer, ULONG_PTR zeroBits, PSIZE_T regionSizePointer, ULONG allocationType, ULONG protectValue)
        {
            ScopedHookGuard guardValue; // 避免观察查询递归。
            if (guardValue.bypass()) {
                return g_ntAllocateVirtualMemoryOriginal(processHandle, baseAddressPointer, zeroBits, regionSizePointer, allocationType, protectValue);
            }
            ApiMemoryLifecycleObservation observation(Ksword::Evidence::ApiMemoryOperation::Allocate,
                processHandle, baseAddressPointer, regionSizePointer, allocationType, protectValue); // 原输入和强实例。
            const auto callClock = BeginApiCallClock(); // 原调用计时。
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntAllocateVirtualMemoryOriginal(processHandle, baseAddressPointer, zeroBits, regionSizePointer, allocationType, protectValue); // 原返回。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 恢复调用方LastError。
            observation.Complete(statusValue, baseAddressPointer, regionSizePointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtAllocateVirtualMemory",
                statusValue, L"", true, ApiReturnBits(statusValue), duration, 0, NextTransferOperationId(),
                ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, nullptr, nullptr, &observation.fields());
            if (NT_SUCCESS(statusValue))
            {
                PrepareObservedExecutableRegion(processHandle, observation.fields()); // 原系统调用成功后、返回前同步发现执行区域。
            }
            WriteHookLastError(lastError);
            return statusValue;
        }

        // Free：输入/成功输出分别冻结；实际返回零长度仍未知，不由请求size=0推算全区。
        NTSTATUS NTAPI HookedNtFreeVirtualMemory(HANDLE processHandle, PVOID* baseAddressPointer, PSIZE_T regionSizePointer, ULONG freeType)
        {
            ScopedHookGuard guardValue; // 避免观察查询递归。
            if (guardValue.bypass()) {
                return g_ntFreeVirtualMemoryOriginal(processHandle, baseAddressPointer, regionSizePointer, freeType);
            }
            ApiMemoryLifecycleObservation observation(Ksword::Evidence::ApiMemoryOperation::Free,
                processHandle, baseAddressPointer, regionSizePointer, freeType, 0); // 冻结调用前释放请求。
            const auto callClock = BeginApiCallClock(); // 原调用计时。
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntFreeVirtualMemoryOriginal(processHandle, baseAddressPointer, regionSizePointer, freeType); // 原返回。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 恢复调用方LastError。
            observation.Complete(statusValue, baseAddressPointer, regionSizePointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtFreeVirtualMemory",
                statusValue, L"", true, ApiReturnBits(statusValue), duration, 0, NextTransferOperationId(),
                ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, nullptr, nullptr, &observation.fields());
            WriteHookLastError(lastError);
            return statusValue;
        }

        // Protect：冻结输入和newProtect，成功后独立读取系统调整范围与oldProtection。
        NTSTATUS NTAPI HookedNtProtectVirtualMemory(HANDLE processHandle, PVOID* baseAddressPointer, PSIZE_T regionSizePointer, ULONG newProtect, PULONG oldProtectPointer)
        {
            const DWORD entryError = ReadHookLastError();
            ScopedHookGuard guardValue; // 避免观察查询递归。
            if (guardValue.bypass()) {
                WriteHookLastError(entryError);
                return g_ntProtectVirtualMemoryOriginal(processHandle, baseAddressPointer, regionSizePointer, newProtect, oldProtectPointer);
            }
            ApiMemoryLifecycleObservation observation(Ksword::Evidence::ApiMemoryOperation::Protect,
                processHandle, baseAddressPointer, regionSizePointer, 0, newProtect); // 原请求范围及保护。
            const auto operationId = NextTransferOperationId();
            ObservedImageProtectionCall protectionCall(processHandle, observation.fields(), operationId);
            const auto callClock = BeginApiCallClock(); // 原调用计时。
            WriteHookLastError(entryError);
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntProtectVirtualMemoryOriginal(processHandle, baseAddressPointer, regionSizePointer, newProtect, oldProtectPointer); // 原返回。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 恢复调用方LastError。
            observation.Complete(statusValue, baseAddressPointer, regionSizePointer, oldProtectPointer);
            protectionCall.Complete(NT_SUCCESS(statusValue), observation.fields());
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtProtectVirtualMemory",
                statusValue, L"", true, ApiReturnBits(statusValue), duration, 0, operationId,
                ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, nullptr, nullptr, &observation.fields());
            if (NT_SUCCESS(statusValue))
            {
                PrepareObservedExecutableRegion(processHandle, observation.fields()); // 复用安全回读，不解引用base/size输出指针。
            }
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedNtWriteVirtualMemory：保留全部原参数；仅成功后安全读取 bytesWrittenPointer。
        // processHandle/baseAddress/sizeValue 只定义请求，实际范围仍须原输出证据。
        NTSTATUS NTAPI HookedNtWriteVirtualMemory(HANDLE processHandle, PVOID baseAddress, PVOID bufferPointer, SIZE_T sizeValue, PSIZE_T bytesWrittenPointer)
        {
            ScopedHookGuard guardValue; // 保护观察查询及嵌套原调用。
            if (guardValue.bypass()) {
                return g_ntWriteVirtualMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesWrittenPointer);
            }
            // observation：本次写入的目标身份、请求和实际完成长度。
            ApiInjectionObservation observation(Ksword::Evidence::ApiInjectionOperation::MemoryWrite,
                processHandle, reinterpret_cast<std::uintptr_t>(baseAddress), sizeValue);
            const auto writeOperationId = PrepareWriteObservation(observation.fields());
            PrepareExecutableWrite(processHandle, observation.fields()); // 直接NT写入也经过调用前的同一屏障。
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntWriteVirtualMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesWrittenPointer); // 原 NTSTATUS。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 原调用实际留下的错误状态。
            observation.CompleteWrite(NT_SUCCESS(statusValue), bytesWrittenPointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtWriteVirtualMemory",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, writeOperationId, ks::winapi_monitor::EventResultKind::StatusCode, &observation.fields());
            if (NT_SUCCESS(statusValue))
            {
                PrepareWrittenExecutableRegion(processHandle, observation.fields()); // 直接NT入口复用同一实际范围交接。
            }
            WriteHookLastError(lastError);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtReadVirtualMemory(HANDLE processHandle, PVOID baseAddress, PVOID bufferPointer, SIZE_T sizeValue, PSIZE_T bytesReadPointer)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_ntReadVirtualMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesReadPointer);
            }
            ApiMemoryReadObservation observation(processHandle, reinterpret_cast<std::uintptr_t>(baseAddress),
                reinterpret_cast<std::uintptr_t>(bufferPointer), sizeValue);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntReadVirtualMemoryOriginal(processHandle, baseAddress, bufferPointer, sizeValue, bytesReadPointer);
            const DWORD returnedError = ReadHookLastError();
            const int returnedWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.Complete(NT_SUCCESS(statusValue), bytesReadPointer);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtReadVirtualMemory",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, 0, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // wrapper传入原调用前后冻结的QPC，返回带有效位的100ns耗时；不包含身份查询、输出读取或handoff。
        ApiCallDuration SectionMapReturnDuration(const ApiCallClock& enter, const ApiCallClock& returned)
        {
            ApiCallDuration duration{}; // 只有两个原时点和频率都有效时才发布耗时，零耗时仍可有效。
            if (!enter.valid || !returned.valid || enter.start.QuadPart < 0 ||
                returned.start.QuadPart < enter.start.QuadPart) {
                return duration;
            }
            ScopedInlineHookInternalBypass bypass; // 频率查询不递归进入业务Hook。
            LARGE_INTEGER frequency{}; // 系统真实QPC频率，不采用固定采样周期估计。
            if (::QueryPerformanceFrequency(&frequency) && frequency.QuadPart > 0) {
                const double ticks = static_cast<double>(returned.start.QuadPart - enter.start.QuadPart) *
                    10000000.0 / static_cast<double>(frequency.QuadPart); // 换算为100ns单位的原调用耗时。
                if (ticks >= 0.0 && ticks < 18446744073709551616.0) {
                    duration.ticks100ns = static_cast<std::uint64_t>(ticks);
                    duration.valid = true;
                }
            }
            return duration;
        }

        // 原成功AASM2已入原队列后才等待；ACK只确认同操作严格归档、原目的观察及发送范围，不授执行。
        void ConfirmMappedProcessObservation(const ApiSectionMapReturnObservation& observation)
        {
            const auto& fields = observation.fields();
            constexpr auto required = Ksword::Evidence::ApiSectionMapReturnActorIdentity |
                Ksword::Evidence::ApiSectionMapReturnTargetIdentity | Ksword::Evidence::ApiSectionMapReturnTargetStable;
            const auto& endpoint = ActiveConfig().transferHandoff;
            if (endpoint.pipeName.empty() || (fields.flags & required) != required ||
                !fields.returnValid || fields.ntStatus < 0 || !observation.operationId() ||
                fields.targetPid <= 4 || fields.targetPid > MAXDWORD || fields.targetPid == GetCurrentProcessId() ||
                !fields.targetCreationFileTime || !CurrentThreadTracked()) return;
            ks::winapi_monitor::TransferHandoffRequest request{};
            request.kind = static_cast<DWORD>(ks::winapi_monitor::TransferHandoffKind::SectionObservation);
            request.targetPid = static_cast<DWORD>(fields.targetPid);
            request.targetCreation = fields.targetCreationFileTime;
            request.operationId = observation.operationId();
            ks::winapi_monitor::TransferHandoffResponse response{};
            const bool ready = ks::winapi_monitor::requestTransferHandoff(endpoint, request, response);
            const DWORD error = ready ? ERROR_SUCCESS : ReadHookLastError();
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            swprintf_s(detail, L"section-observation operation=%llu kind=%lu targetPid=%lu creation=%llu ready=%u error=%lu",
                request.operationId, request.kind, request.targetPid, request.targetCreation, ready ? 1u : 0u, error);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"BehaviorAnalysis", L"TransferHandoff",
                error, detail, true, ready ? 1 : 0, ApiCallDuration{}, 0, request.operationId);
        }

        // 原Hook入口接收普通版十参数并原样调用original一次，返回原NTSTATUS；成功后分别读取三个真实输出槽。
        // section/process为原输入柄，base/offset/size为原调用槽，其余ABI参数只透传，不重建输出或对象身份。
        NTSTATUS NTAPI HookedNtMapViewOfSection(HANDLE sectionHandle, HANDLE processHandle,
            PVOID* baseAddressPointer, ULONG_PTR zeroBits, SIZE_T commitSize, PLARGE_INTEGER sectionOffsetPointer,
            PSIZE_T viewSizePointer, DWORD inheritDisposition, ULONG allocationType, ULONG protectValue)
        {
            const DWORD entryError = ReadHookLastError(); // 在任何新增guard/查询之前冻结入口Win32错误。
            const int entryWsa = ReadHookWsaError(); // 独立冻结入口WSA错误，不拿它代替NTSTATUS。
            NTSTATUS statusValue{}; // 唯一原调用的NT返回值。
            DWORD lastError = entryError; // 唯一原调用返回后立即冻结的Win32错误。
            int wsaError = entryWsa; // 唯一原调用返回后立即冻结的WSA错误。
            {
                ScopedHookGuard guardValue; // 先结束递归guard，再在最外层恢复原调用错误状态。
                if (guardValue.bypass()) {
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntMapViewOfSectionOriginal(sectionHandle, processHandle, baseAddressPointer,
                        zeroBits, commitSize, sectionOffsetPointer, viewSizePointer, inheritDisposition, allocationType, protectValue);
                    lastError = ReadHookLastError();
                    wsaError = ReadHookWsaError();
                } else {
                    ApiSectionMapReturnInput input{}; // 只借用本次原调用参数槽，操作号来自既有共享空间。
                    input.section = sectionHandle;
                    input.process = processHandle;
                    input.base = baseAddressPointer;
                    input.offset = sectionOffsetPointer;
                    input.size = viewSizePointer;
                    input.protection = protectValue;
                    input.operationId = NextTransferOperationId();
                    input.entryLastError = entryError;
                    input.entryWsaError = entryWsa;
                    ApiSectionMapReturnObservation observation(input); // 调用前请求与独立目标身份的本次快照。
                    auto reference = CaptureMonitorSectionReference(sectionHandle, input.operationId); // 同operation、原trampoline前pin；失败仍调用原API。
                    const auto enter = BeginApiCallClock(); // 原调用进入QPC及查询有效位，合法零值不丢失。
                    observation.MarkEntry(static_cast<std::uint64_t>(enter.start.QuadPart), enter.valid && enter.start.QuadPart >= 0);
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntMapViewOfSectionOriginal(sectionHandle, processHandle, baseAddressPointer,
                        zeroBits, commitSize, sectionOffsetPointer, viewSizePointer, inheritDisposition, allocationType, protectValue);
                    lastError = ReadHookLastError();
                    wsaError = ReadHookWsaError();
                    const auto returned = BeginApiCallClock(); // 原返回QPC先于输出读取及目标复核。
                    observation.Complete({static_cast<std::int32_t>(statusValue),
                        static_cast<std::uint64_t>(returned.start.QuadPart), returned.valid && returned.start.QuadPart >= 0,
                        lastError, wsaError});
                    const auto duration = SectionMapReturnDuration(enter, returned); // 不将后续观察耗时算进原调用。
                    if (SendMonitorSectionMapReturn(observation, duration.valid, duration.ticks100ns, &reference))
                        ConfirmMappedProcessObservation(observation);
                    if (NT_SUCCESS(statusValue)) {
                        const auto common = Ksword::Evidence::ProjectApiSectionMapReturnCommon(observation.fields());
                        PrepareObservedMappedExecution(processHandle, common); // 只传公共真实范围，不授pin或别名身份。
                    }
                }
            }
            WriteHookWsaError(wsaError);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // 原Hook入口接收Ex九参数并原样调用自身original一次，返回原NTSTATUS；扩展参数数组/数量仅透传。
        // section/process和三个原输出槽含义同普通版，不复用普通版函数指针或十参数布局。
        NTSTATUS NTAPI HookedNtMapViewOfSectionEx(HANDLE sectionHandle, HANDLE processHandle,
            PVOID* baseAddressPointer, PLARGE_INTEGER sectionOffsetPointer, PSIZE_T viewSizePointer,
            ULONG allocationType, ULONG protectValue, MEM_EXTENDED_PARAMETER* extendedParameters, ULONG extendedParameterCount)
        {
            const DWORD entryError = ReadHookLastError(); // 入口Win32错误，先于任何观察工作冻结。
            const int entryWsa = ReadHookWsaError(); // 入口WSA错误，与Win32错误分别保存。
            NTSTATUS statusValue{}; // 唯一Ex原调用的精确返回。
            DWORD lastError = entryError; // Ex原返回的Win32错误，最后在guard外恢复。
            int wsaError = entryWsa; // Ex原返回的WSA错误，不能被观察或sender覆盖。
            {
                ScopedHookGuard guardValue; // 本次递归控制，不改变传入的扩展参数或原输出缓冲。
                if (guardValue.bypass()) {
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntMapViewOfSectionExOriginal(sectionHandle, processHandle, baseAddressPointer,
                        sectionOffsetPointer, viewSizePointer, allocationType, protectValue, extendedParameters, extendedParameterCount);
                    lastError = ReadHookLastError();
                    wsaError = ReadHookWsaError();
                } else {
                    ApiSectionMapReturnInput input{}; // 显式标记Ex，仍只借用本次三个原槽。
                    input.operation = Ksword::Evidence::ApiSectionMapReturnOperation::NtMapViewOfSectionEx;
                    input.section = sectionHandle;
                    input.process = processHandle;
                    input.base = baseAddressPointer;
                    input.offset = sectionOffsetPointer;
                    input.size = viewSizePointer;
                    input.protection = protectValue;
                    input.operationId = NextTransferOperationId();
                    input.entryLastError = entryError;
                    input.entryWsaError = entryWsa;
                    ApiSectionMapReturnObservation observation(input); // Ex调用前的独立请求与身份快照。
                    auto reference = CaptureMonitorSectionReference(sectionHandle, input.operationId); // Ex复用同会话账本，不改九参数ABI。
                    const auto enter = BeginApiCallClock(); // 原Ex调用进入QPC，不包含之前的身份查询。
                    observation.MarkEntry(static_cast<std::uint64_t>(enter.start.QuadPart), enter.valid && enter.start.QuadPart >= 0);
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntMapViewOfSectionExOriginal(sectionHandle, processHandle, baseAddressPointer,
                        sectionOffsetPointer, viewSizePointer, allocationType, protectValue, extendedParameters, extendedParameterCount);
                    lastError = ReadHookLastError();
                    wsaError = ReadHookWsaError();
                    const auto returned = BeginApiCallClock(); // 返回后先冻结时点，再读取输出和复核身份。
                    observation.Complete({static_cast<std::int32_t>(statusValue),
                        static_cast<std::uint64_t>(returned.start.QuadPart), returned.valid && returned.start.QuadPart >= 0,
                        lastError, wsaError});
                    const auto duration = SectionMapReturnDuration(enter, returned); // 原调用耗时，不计后续handoff。
                    if (SendMonitorSectionMapReturn(observation, duration.valid, duration.ticks100ns, &reference))
                        ConfirmMappedProcessObservation(observation);
                    if (NT_SUCCESS(statusValue)) {
                        const auto common = Ksword::Evidence::ProjectApiSectionMapReturnCommon(observation.fields()); // 只兼容真实范围，不授对象资格。
                        PrepareObservedMappedExecution(processHandle, common);
                    }
                }
            }
            WriteHookWsaError(wsaError);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // 输入原processHandle及直接视图内地址；输出原NTSTATUS，只记录请求，不枚举或猜测解除范围。
        NTSTATUS NTAPI HookedNtUnmapViewOfSection(HANDLE processHandle, PVOID baseAddress)
        {
            ScopedHookGuard guardValue; // 额外身份查询不递归采集，原API仍只调用一次。
            if (guardValue.bypass())
            {
                return g_ntUnmapViewOfSectionOriginal(processHandle, baseAddress);
            }
            const PVOID requestedBase = baseAddress; // 直接参数的原值；观察器读本地槽，不读取目标视图内容。
            ApiMemoryLifecycleObservation observation(Ksword::Evidence::ApiMemoryOperation::Unmap,
                processHandle, &requestedBase, nullptr, 0, 0); // API没有size，不置RequestedBytes有效位。
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntUnmapViewOfSectionOriginal(processHandle, baseAddress); // 保留原返回。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 身份回读不计入原API耗时。
            const DWORD lastError = ReadHookLastError(); // 额外观察完成后恢复原LastError。
            observation.Complete(statusValue, nullptr, nullptr);
            // 与Map共用来源会话计数器；零编号不能参与严格失效关联，旧档不由读侧补号。
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtUnmapViewOfSection",
                statusValue, L"", true, ApiReturnBits(statusValue), duration, 0, NextTransferOperationId(),
                ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, nullptr, nullptr, &observation.fields());
            WriteHookLastError(lastError);
            return statusValue;
        }

        // Ex三参数独立original；只观察本次请求/返回，不查询范围、不读写目标view或执行迁移。
        NTSTATUS NTAPI HookedNtUnmapViewOfSectionEx(HANDLE processHandle, PVOID baseAddress, ULONG flags)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            NTSTATUS statusValue{};
            DWORD lastError = entryError;
            int wsaError = entryWsa;
            {
                ScopedHookGuard guardValue;
                if (guardValue.bypass()) {
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntUnmapViewOfSectionExOriginal(processHandle, baseAddress, flags);
                    lastError = ReadHookLastError();
                    wsaError = ReadHookWsaError();
                } else {
                    const PVOID requestedBase = baseAddress; // 只读取栈内直接参数槽，无长度或输出槽。
                    ApiMemoryLifecycleObservation observation(Ksword::Evidence::ApiMemoryOperation::UnmapEx,
                        processHandle, &requestedBase, nullptr, flags, 0);
                    const auto operationId = NextTransferOperationId(); // 与Map相同来源会话编号空间。
                    const auto callClock = BeginApiCallClock();
                    observation.MarkEntry();
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntUnmapViewOfSectionExOriginal(processHandle, baseAddress, flags);
                    lastError = ReadHookLastError(); // 先冻结原返回错误状态，再进行任何额外观察。
                    wsaError = ReadHookWsaError();
                    observation.MarkReturn();
                    const auto duration = EndApiCallClock(callClock);
                    observation.Complete(statusValue, nullptr, nullptr);
                    SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtUnmapViewOfSectionEx",
                        statusValue, L"", true, ApiReturnBits(statusValue), duration, 0, operationId,
                        ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, nullptr, nullptr, &observation.fields());
                }
            }
            WriteHookWsaError(wsaError);
            WriteHookLastError(lastError);
            return statusValue; // 原调用仅一次；保留失败，不模拟不支持系统上的API或回退普通Unmap。
        }

        NTSTATUS NTAPI HookedNtDuplicateObject(HANDLE sourceProcessHandle, HANDLE sourceHandle, HANDLE targetProcessHandle, PHANDLE targetHandlePointer, ACCESS_MASK desiredAccess, ULONG handleAttributes, ULONG optionsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntDuplicateObjectOriginal(sourceProcessHandle, sourceHandle, targetProcessHandle, targetHandlePointer, desiredAccess, handleAttributes, optionsValue); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntDuplicateObjectOriginal(sourceProcessHandle, sourceHandle, targetProcessHandle, targetHandlePointer, desiredAccess, handleAttributes, optionsValue);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"sourceProcess=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(sourceProcessHandle));
            AppendWideText(detailBuffer, L" sourceHandle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(sourceHandle));
            AppendWideText(detailBuffer, L" targetProcess=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(targetProcessHandle));
            AppendWideText(detailBuffer, L" targetHandle=");
            AppendHexText(detailBuffer, targetHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*targetHandlePointer) : 0);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" options=");
            AppendHexText(detailBuffer, optionsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"ntdll", L"NtDuplicateObject", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // FALSE 是有效的“无调试器”查询结果，不能作为 API 失败上报。
        BOOL WINAPI HookedIsDebuggerPresent()
        {
            const DWORD entryLastError = ReadHookLastError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookLastError(entryLastError);
                return g_isDebuggerPresentOriginal();
            }
            if (ActiveConfig().captureCallStack) CaptureApiCallerObservation(_AddressOfReturnAddress());
            const auto callClock = BeginApiCallClock();
            WriteHookLastError(entryLastError);
            const BOOL resultValue = g_isDebuggerPresentOriginal();
            const DWORD lastError = ReadHookLastError();
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"debuggerPresent=");
            AppendUnsignedText(detailBuffer, resultValue != FALSE ? 1u : 0u);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"IsDebuggerPresent",
                0, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        // 原调用成功且 PBOOL 安全读回后才发布 debuggerPresent，与 NT 调试查询的有效位语义一致。
        BOOL WINAPI HookedCheckRemoteDebuggerPresent(HANDLE processHandle, PBOOL debuggerPresentPointer)
        {
            const DWORD entryLastError = ReadHookLastError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookLastError(entryLastError);
                return g_checkRemoteDebuggerPresentOriginal(processHandle, debuggerPresentPointer);
            }
            if (ActiveConfig().captureCallStack) CaptureApiCallerObservation(_AddressOfReturnAddress());
            const auto callClock = BeginApiCallClock();
            WriteHookLastError(entryLastError);
            const BOOL resultValue = g_checkRemoteDebuggerPresentOriginal(processHandle, debuggerPresentPointer);
            const DWORD lastError = ReadHookLastError();
            const auto duration = EndApiCallClock(callClock);
            BOOL debuggerPresent = FALSE;
            const bool outputValid = resultValue != FALSE && TrySafeIoValue(debuggerPresentPointer, &debuggerPresent);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"process=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(processHandle));
            AppendWideText(detailBuffer, L" outputValid=");
            AppendUnsignedText(detailBuffer, outputValid ? 1u : 0u);
            if (outputValid) {
                AppendWideText(detailBuffer, L" debuggerPresent=");
                AppendUnsignedText(detailBuffer, debuggerPresent != FALSE ? 1u : 0u);
            }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"CheckRemoteDebuggerPresent",
                resultValue != FALSE ? 0 : static_cast<std::int32_t>(lastError), detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        // HookedNtQueryInformationProcess 作用：
        // - 输入：进程句柄、信息类和输出缓冲长度；
        // - 处理：记录直接进程信息查询，覆盖 PEB/调试/保护级别等原生查询路径；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtQueryInformationProcess(HANDLE processHandle, ULONG processInformationClass, PVOID processInformationPointer, ULONG processInformationLength, PULONG returnLengthPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueryInformationProcessOriginal(processHandle, processInformationClass, processInformationPointer, processInformationLength, returnLengthPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntQueryInformationProcessOriginal(processHandle, processInformationClass, processInformationPointer, processInformationLength, returnLengthPointer);
            const auto duration = EndApiCallClock(callClock);
            std::uint64_t debugOutputValue = 0; // 三种调试查询的成功标量；有效位关闭时不发布此占位零值。
            bool debugOutputValid = false; // 仅原查询成功且长度、地址和安全读回均有效时置位。
            unsigned debugOutputBits = processInformationClass == 31 ? 32u : static_cast<unsigned>(sizeof(ULONG_PTR) * 8); // 输出类型的位宽。
            ULONG returnLength = 0; // 安全读回的可选结果长度；不可读时回退到调用输入容量。
            const bool returnLengthValid = returnLengthPointer && TrySafeIoValue(returnLengthPointer, &returnLength); // 不直接解引用调用方指针。
            if (statusValue >= 0 && processInformationClass == 31 && processInformationLength >= sizeof(ULONG)) {
                ULONG outputFlags = 0; // ProcessDebugFlags 的 ULONG 输出副本。
                debugOutputValid = TrySafeIoValue(static_cast<const ULONG*>(processInformationPointer), &outputFlags);
                if (debugOutputValid) {
                    debugOutputValue = outputFlags;
                }
            } else if (statusValue >= 0 && (processInformationClass == 7 || processInformationClass == 30) &&
                processInformationLength >= sizeof(ULONG_PTR)) {
                ULONG_PTR outputPointer = 0; // DebugPort 和 DebugObjectHandle 均为目标位数的指针宽度标量。
                debugOutputValid = TrySafeIoValue(static_cast<const ULONG_PTR*>(processInformationPointer), &outputPointer);
                if (debugOutputValid) {
                    debugOutputValue = static_cast<std::uint64_t>(outputPointer);
                }
            }
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"process=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(processHandle));
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, processInformationClass);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, returnLengthValid ? returnLength : processInformationLength);
            if (processInformationClass == 7 || processInformationClass == 30 || processInformationClass == 31) {
                AppendWideText(detailBuffer, L" outputValid=");
                AppendUnsignedText(detailBuffer, debugOutputValid ? 1u : 0u);
                AppendWideText(detailBuffer, L" outputBits=");
                AppendUnsignedText(detailBuffer, debugOutputBits);
                if (debugOutputValid) {
                    AppendWideText(detailBuffer, L" output=");
                    AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(debugOutputValue));
                }
            }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"ntdll", L"NtQueryInformationProcess", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtSetInformationProcess 作用：
        // - 输入：进程句柄、信息类和输入缓冲长度；
        // - 处理：记录直接进程属性修改，例如保护/调试/优先级相关设置；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtSetInformationProcess(HANDLE processHandle, ULONG processInformationClass, PVOID processInformationPointer, ULONG processInformationLength)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntSetInformationProcessOriginal(processHandle, processInformationClass, processInformationPointer, processInformationLength); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntSetInformationProcessOriginal(processHandle, processInformationClass, processInformationPointer, processInformationLength);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"process=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(processHandle));
            AppendWideText(detailBuffer, L" class=");
            AppendUnsignedText(detailBuffer, processInformationClass);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, processInformationLength);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"ntdll", L"NtSetInformationProcess", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtQueryVirtualMemory 作用：
        // - 输入：进程句柄、基址、信息类和输出缓冲长度；
        // - 处理：记录输入容量；仅原成功后安全读取可选返回长度，未知时不补零；
        // - 返回：保持原始NTSTATUS和Win32/WSA错误，不读取查询正文或补造目标身份。
        NTSTATUS NTAPI HookedNtQueryVirtualMemory(HANDLE processHandle, PVOID baseAddress, ULONG memoryInformationClass, PVOID memoryInformationPointer, SIZE_T memoryInformationLength, PSIZE_T returnLengthPointer)
        {
            const DWORD entryError = ReadHookLastError(); // 在guard及计时之前冻结调用方Win32错误。
            const int entryWsa = ReadHookWsaError(); // WSA与NT返回独立保留。
            NTSTATUS statusValue{}; // 唯一原调用的实际返回。
            DWORD returnedError = entryError; // 原返回后立即保存的Win32错误。
            int returnedWsa = entryWsa; // 原返回后立即保存的WSA错误。
            {
                ScopedHookGuard guardValue; // 保持原重入控制，退出guard后才恢复原调用错误。
                if (guardValue.bypass()) {
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntQueryVirtualMemoryOriginal(processHandle, baseAddress, memoryInformationClass,
                        memoryInformationPointer, memoryInformationLength, returnLengthPointer);
                    returnedError = ReadHookLastError();
                    returnedWsa = ReadHookWsaError();
                } else {
                    const auto callClock = BeginApiCallClock(); // 仅包围唯一原调用的原计时器。
                    WriteHookWsaError(entryWsa);
                    WriteHookLastError(entryError);
                    statusValue = g_ntQueryVirtualMemoryOriginal(processHandle, baseAddress, memoryInformationClass,
                        memoryInformationPointer, memoryInformationLength, returnLengthPointer);
                    returnedError = ReadHookLastError();
                    returnedWsa = ReadHookWsaError();
                    const auto duration = EndApiCallClock(callClock); // 输出读取和发包不计入原调用耗时。
                    SIZE_T returnedLength = 0; // 只在known时发布的真实输出，不以输入容量代替。
                    const bool returnedLengthKnown = NT_SUCCESS(statusValue) && returnLengthPointer &&
                        ReadExportMemory(returnLengthPointer, &returnedLength, sizeof(returnedLength)); // 复用已有guard/保护/区间及SEH读取。
                    wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars]{}; // 复用原摘要槽，不新增协议或队列。
                    BuildRemoteMemoryDetail(detailBuffer, processHandle, baseAddress,
                        static_cast<std::uint64_t>(memoryInformationLength), memoryInformationClass, 0);
                    AppendWideText(detailBuffer, L" returnLengthKnown=");
                    AppendUnsignedText(detailBuffer, returnedLengthKnown ? 1u : 0u);
                    if (returnedLengthKnown) {
                        AppendWideText(detailBuffer, L" returnLength=");
                        AppendUnsignedText(detailBuffer, static_cast<std::uint64_t>(returnedLength));
                    }
                    SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtQueryVirtualMemory",
                        statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
                }
            }
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // HookedNtCreateSection 作用：
        // - 输入：Section 结果句柄、访问掩码、对象属性、最大大小、保护、属性和文件句柄；
        // - 处理：记录 Section 创建，覆盖 section-map 注入链路的前置步骤；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtCreateSection(PHANDLE sectionHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer, PLARGE_INTEGER maximumSizePointer, ULONG sectionPageProtection, ULONG allocationAttributes, HANDLE fileHandle)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntCreateSectionOriginal(sectionHandlePointer, desiredAccess, objectAttributesPointer, maximumSizePointer, sectionPageProtection, allocationAttributes, fileHandle); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntCreateSectionOriginal(sectionHandlePointer, desiredAccess, objectAttributesPointer, maximumSizePointer, sectionPageProtection, allocationAttributes, fileHandle);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"section=");
            AppendHexText(detailBuffer, sectionHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*sectionHandlePointer) : 0);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" protect=");
            AppendHexText(detailBuffer, sectionPageProtection);
            AppendWideText(detailBuffer, L" attrs=");
            AppendHexText(detailBuffer, allocationAttributes);
            AppendWideText(detailBuffer, L" file=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtCreateSection", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtOpenSection 作用：
        // - 输入：Section 结果句柄、访问掩码和对象属性；
        // - 处理：记录打开已存在 Section 对象；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtOpenSection(PHANDLE sectionHandlePointer, ACCESS_MASK desiredAccess, POBJECT_ATTRIBUTES objectAttributesPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntOpenSectionOriginal(sectionHandlePointer, desiredAccess, objectAttributesPointer); }
            const auto callClock = BeginApiCallClock();
            const NTSTATUS statusValue = g_ntOpenSectionOriginal(sectionHandlePointer, desiredAccess, objectAttributesPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"object=");
            AppendObjectNameText(detailBuffer, objectAttributesPointer);
            AppendWideText(detailBuffer, L" access=");
            AppendHexText(detailBuffer, desiredAccess);
            AppendWideText(detailBuffer, L" section=");
            AppendHexText(detailBuffer, sectionHandlePointer != nullptr ? reinterpret_cast<std::uint64_t>(*sectionHandlePointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"ntdll", L"NtOpenSection", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedNtQueueApcThread 作用：
        // - 输入：线程句柄、APC 例程和三个参数；
        // - 处理：记录原生 APC 入队请求及线程代次；接受不等于投递或执行；
        // - 返回：保持原始 NTSTATUS 和调用后 LastError。
        NTSTATUS NTAPI HookedNtQueueApcThread(HANDLE threadHandle, PVOID apcRoutinePointer, PVOID argument1Pointer, PVOID argument2Pointer, PVOID argument3Pointer)
        {
            ScopedHookGuard guardValue; // 保护身份查询及原 API 的嵌套调用。
            if (guardValue.bypass()) {
                return g_ntQueueApcThreadOriginal(threadHandle, apcRoutinePointer, argument1Pointer, argument2Pointer, argument3Pointer);
            }
            // observation：保存原 threadHandle、例程和三个参数位模式，不解引用参数。
            ApiApcObservation observation(threadHandle, reinterpret_cast<std::uintptr_t>(apcRoutinePointer),
                reinterpret_cast<std::uintptr_t>(argument1Pointer), reinterpret_cast<std::uintptr_t>(argument2Pointer),
                reinterpret_cast<std::uintptr_t>(argument3Pointer));
            std::uint64_t handoffOperationId = 0; // 原生APC交接号保留到同次返回包。
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                reinterpret_cast<std::uintptr_t>(apcRoutinePointer), ks::winapi_monitor::TransferHandoffKind::Apc,
                nullptr, &handoffOperationId, threadHandle);
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntQueueApcThreadOriginal(threadHandle, apcRoutinePointer, argument1Pointer, argument2Pointer, argument3Pointer); // 原 NTSTATUS。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            const DWORD lastError = ReadHookLastError(); // 原调用错误状态，复核和发包后恢复。
            observation.Complete();
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtQueueApcThread",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, &observation.fields());
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedNtQueueApcThreadEx 作用：
        // - 输入：线程句柄、Reserve 句柄、APC 例程和三个参数；
        // - 处理：记录扩展 APC 排队路径并附带结构化目标身份；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtQueueApcThreadEx(HANDLE threadHandle, HANDLE reserveHandle, PVOID apcRoutinePointer, PVOID argument1Pointer, PVOID argument2Pointer, PVOID argument3Pointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_ntQueueApcThreadExOriginal(threadHandle, reserveHandle, apcRoutinePointer, argument1Pointer, argument2Pointer, argument3Pointer); }
            // 扩展APC也先用原线程句柄查询强实例；Reserve和三个参数仍原样传递。
            ApiApcObservation observation(threadHandle, reinterpret_cast<std::uintptr_t>(apcRoutinePointer),
                reinterpret_cast<std::uintptr_t>(argument1Pointer), reinterpret_cast<std::uintptr_t>(argument2Pointer),
                reinterpret_cast<std::uintptr_t>(argument3Pointer),
                reinterpret_cast<std::uintptr_t>(reserveHandle)); // 本轮冻结目标身份，不读取参数正文。
            std::uint64_t handoffOperationId = 0; // Reserve不参与替代身份，仍以同操作号关联返回。
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                reinterpret_cast<std::uintptr_t>(apcRoutinePointer), ks::winapi_monitor::TransferHandoffKind::Apc,
                nullptr, &handoffOperationId, threadHandle);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntQueueApcThreadExOriginal(threadHandle, reserveHandle, apcRoutinePointer, argument1Pointer, argument2Pointer, argument3Pointer);
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError(); // 身份观察和发包后恢复原调用错误值。
            observation.Complete();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"thread=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(threadHandle));
            AppendWideText(detailBuffer, L" reserve=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(reserveHandle));
            AppendWideText(detailBuffer, L" apc=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(apcRoutinePointer));
            AppendWideText(detailBuffer, L" arg1=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(argument1Pointer));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtQueueApcThreadEx", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, &observation.fields());
            WriteHookLastError(lastError);
            return statusValue;
        }

        NTSTATUS NTAPI HookedNtQueueApcThreadEx2(HANDLE threadHandle, HANDLE reserveHandle, ULONG apcFlags,
            PVOID apcRoutinePointer, PVOID argument1Pointer, PVOID argument2Pointer, PVOID argument3Pointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                return g_ntQueueApcThreadEx2Original(threadHandle, reserveHandle, apcFlags,
                    apcRoutinePointer, argument1Pointer, argument2Pointer, argument3Pointer);
            }
            // Ex2可直接请求特殊APC，不经过Win32包装器；所有原参数在调用前冻结，原样转发。
            ApiApcObservation observation(threadHandle, reinterpret_cast<std::uintptr_t>(apcRoutinePointer),
                reinterpret_cast<std::uintptr_t>(argument1Pointer), reinterpret_cast<std::uintptr_t>(argument2Pointer),
                reinterpret_cast<std::uintptr_t>(argument3Pointer),
                reinterpret_cast<std::uintptr_t>(reserveHandle), apcFlags);
            std::uint64_t handoffOperationId = 0; // Ex2沿原通用尾记关联，不增加协议字段。
            PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                reinterpret_cast<std::uintptr_t>(apcRoutinePointer), ks::winapi_monitor::TransferHandoffKind::Apc,
                nullptr, &handoffOperationId, threadHandle);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            const NTSTATUS statusValue = g_ntQueueApcThreadEx2Original(threadHandle, reserveHandle, apcFlags,
                apcRoutinePointer, argument1Pointer, argument2Pointer, argument3Pointer);
            const DWORD lastError = ReadHookLastError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.Complete();
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtQueueApcThreadEx2",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, &observation.fields());
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedNtSuspendThread 作用：
        // - 输入：线程句柄和可选旧挂起计数输出；
        // - 处理：原成功后安全读取旧计数；空、不可读和失败各自保留未知；
        // - 返回：保持原始 NTSTATUS 和错误域，不挂起或恢复额外线程。
        NTSTATUS NTAPI HookedNtSuspendThread(HANDLE threadHandle, PULONG previousSuspendCountPointer)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_ntSuspendThreadOriginal(threadHandle, previousSuspendCountPointer);
            }
            ApiThreadSuspendObservation observation(threadHandle, previousSuspendCountPointer);
            const auto callClock = BeginApiCallClock();
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntSuspendThreadOriginal(threadHandle, previousSuspendCountPointer);
            const DWORD returnedError = ReadHookLastError();
            const int returnedWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock);
            observation.CompleteNative(statusValue >= 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread,
                L"ntdll", L"NtSuspendThread", statusValue,
                L"", true, ApiReturnBits(statusValue), duration,
                0, 0, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                nullptr, nullptr, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // HookedNtResumeThread 作用：
        // - 输入：线程句柄和可选旧挂起计数输出；
        // - 处理：共用恢复前身份/IP观察及原交接，成功且安全读取输出才声明旧挂起计数；
        // - 返回：保持原始 NTSTATUS 和 LastError，不改变原句柄权限或暂停计数。
        NTSTATUS NTAPI HookedNtResumeThread(HANDLE threadHandle, PULONG previousSuspendCountPointer)
        {
            const DWORD entryError = ReadHookLastError(); // 原 NT 调用应接收的入口错误状态，观察查询不能改写。
            const int entryWsa = ReadHookWsaError();
            RecordResumeHookEntry(true);
            ScopedHookGuard guardValue; // 保护额外查询和原调用内部的嵌套 Hook。
            if (guardValue.bypass())
            {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_ntResumeThreadOriginal(threadHandle, previousSuspendCountPointer);
            }
            RecordResumeProducerStage(true, Ksword::Evidence::ApiResumeProducerStage::Observed);
            ApiThreadTargetObservation identity(threadHandle); // 同一身份对象供前置交接和返回后复核。
            Ksword::Evidence::ApiThreadResumeFieldsV1 resumeFields{}; // 原恢复请求及独立有效位。
            std::uint64_t handoffOperationId = 0; // 与恢复前IP交接共用原包尾操作号。
            PrepareResumedPrivateExecution(threadHandle, identity, resumeFields, handoffOperationId); // 未配置自动交接也保留可读 IP。
            const auto callClock = BeginApiCallClock(); // 原 NT 调用计时起点，不含前置交接等待。
            identity.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntResumeThreadOriginal(threadHandle, previousSuspendCountPointer); // 原 NTSTATUS。
            const DWORD lastError = ReadHookLastError(); // 紧接原调用保存返回错误，最后原样恢复。
            const int lastWsa = ReadHookWsaError();
            identity.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原 NT 调用耗时。
            // 可选输出只在原调用成功且安全读回时解释；失败指针不能让记录器追加一次访问异常。
            ULONG previousSuspendCount = 0; // 成功读回的原旧挂起计数，不是当前暂停状态。
            const bool previousKnown = NT_SUCCESS(statusValue) &&
                TrySafeIoValue(previousSuspendCountPointer, &previousSuspendCount); // 不为nullptr或不可读输出补零。
            identity.Complete(); // 原调用后重新核对进程与线程代次，前置副本的稳定位不回流。
            CopyThreadResumeIdentity(identity.fields(), resumeFields);
            if (previousKnown)
            {
                resumeFields.previousSuspendCount = previousSuspendCount;
                resumeFields.flags |= Ksword::Evidence::ApiThreadResumePreviousSuspendCount;
            }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtResumeThread",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, &resumeFields);
            WriteHookWsaError(lastWsa);
            WriteHookLastError(lastError);
            return statusValue;
        }

        // HookedNtGetContextThread 作用：
        // - 输入：线程句柄和 CONTEXT 输出缓冲；
        // - 处理：记录 Nt 层上下文读取；
        // - 返回：保持原始 NTSTATUS。
        NTSTATUS NTAPI HookedNtGetContextThread(HANDLE threadHandle, PCONTEXT contextPointer)
        {
            const DWORD entryError = ReadHookLastError(); // 额外观察前的调用方Win32错误。
            const int entryWsa = ReadHookWsaError(); // 额外观察前的调用方WSA错误。
            ScopedHookGuard guardValue; // 原有Hook重入与内部查询保护。
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa);
                WriteHookLastError(entryError);
                return g_ntGetContextThreadOriginal(threadHandle, contextPointer);
            }
            ApiContextReadObservation observation(threadHandle, contextPointer); // 当前ABI的原输入请求。
            const auto callClock = BeginApiCallClock(); // 原trampoline独立耗时。
            observation.MarkEntry();
            WriteHookWsaError(entryWsa);
            WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntGetContextThreadOriginal(threadHandle, contextPointer); // 原调用恰一次。
            const DWORD returnedError = ReadHookLastError(); // 先保存原调用全部错误域。
            const int returnedWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原返回后的计时结果。
            observation.Complete(statusValue >= 0); // NT失败不解引用旧输出，包括非空坏指针。
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread,
                L"ntdll", L"NtGetContextThread", statusValue,
                L"", true, ApiReturnBits(statusValue), duration,
                0, 0, ks::winapi_monitor::EventResultKind::StatusCode,
                nullptr, nullptr, nullptr, nullptr, nullptr, nullptr,
                nullptr, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(returnedWsa);
            WriteHookLastError(returnedError);
            return statusValue;
        }

        // HookedNtSetContextThread 作用：
        // - 输入：线程句柄和 CONTEXT 输入缓冲；
        // - 处理：安全采集 Nt 层请求上下文及目标代次，不证明请求 IP 执行；
        // - 返回：保持原始 NTSTATUS 和调用后 LastError。
        NTSTATUS NTAPI HookedNtSetContextThread(HANDLE threadHandle, PCONTEXT contextPointer)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsa = ReadHookWsaError();
            ScopedHookGuard guardValue; // 保护观察查询及原调用内部 Hook。
            if (guardValue.bypass()) {
                WriteHookWsaError(entryWsa); WriteHookLastError(entryError);
                return g_ntSetContextThreadOriginal(threadHandle, contextPointer);
            }
            ApiContextObservation observation(threadHandle, contextPointer); // 原身份与安全读取的请求快照。
            std::uint64_t handoffOperationId = 0; // 仅真实CONTROL交接生成关联号。
            if (Ksword::Evidence::ApiContextHasMatchedControlRequest(observation.fields()) &&
                observation.fields().contextArchitecture == 64)
            {
                PrepareTransferExecution(observation.fields().targetPid, observation.fields().targetCreationFileTime,
                    observation.fields().requestedIp, ks::winapi_monitor::TransferHandoffKind::Context,
                    nullptr, &handoffOperationId, threadHandle);
            }
            const auto callClock = BeginApiCallClock(); // 原调用计时起点。
            observation.MarkEntry();
            WriteHookWsaError(entryWsa); WriteHookLastError(entryError);
            const NTSTATUS statusValue = g_ntSetContextThreadOriginal(threadHandle, contextPointer); // 原 NTSTATUS。
            const DWORD lastError = ReadHookLastError();
            const int lastWsa = ReadHookWsaError();
            observation.MarkReturn();
            const auto duration = EndApiCallClock(callClock); // 原调用耗时。
            observation.Complete();
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"ntdll", L"NtSetContextThread",
                statusValue, L"", true, ApiReturnBits(statusValue), duration,
                0, handoffOperationId, ks::winapi_monitor::EventResultKind::StatusCode, nullptr, nullptr, &observation.fields());
            WriteHookWsaError(lastWsa); WriteHookLastError(lastError);
            return statusValue;
        }

        // 两个恢复入口生产独立AACR1请求，仅对强身份CONTROL请求IP提交ContextRestore设防。
        // 必须在guard前保存原入口错误和请求时点；原函数在全部自有资源析构后仅调用一次。
        NTSTATUS NTAPI HookedNtContinue(PCONTEXT contextPointer, BOOLEAN testAlert)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsaError = ReadHookWsaError();
            FILETIME requestedTime{};
            // 与线程创建、接收核验和AACR1发送使用相同精度，避免新线程入口落在粗粒度时钟旧刻度。
            ::GetSystemTimePreciseAsFileTime(&requestedTime);
            LARGE_INTEGER requestedQpc{};
            const bool qpcValid = ::QueryPerformanceCounter(&requestedQpc) && requestedQpc.QuadPart > 0;
            {
                ScopedHookGuard guardValue;
                if (!guardValue.bypass() && CategoryEnabled(ks::winapi_monitor::EventCategory::Thread) &&
                    !StopRequested() && !EventsPaused() && CurrentThreadTracked())
                {
                    ApiContextRestoreRequestInput input{};
                    input.operation = Ksword::Evidence::ApiContextRestoreOperation::NtContinue;
                    input.context = contextPointer;
                    input.operationId = NextTransferOperationId();
                    input.entryLastError = entryError;
                    input.requestedUtc = (static_cast<std::uint64_t>(requestedTime.dwHighDateTime) << 32) |
                        requestedTime.dwLowDateTime;
                    input.enterQpc = qpcValid ? static_cast<std::uint64_t>(requestedQpc.QuadPart) : 0;
                    const ApiContextRestoreObservation observation(input);
                    const auto& fields = observation.fields();
                    if (observation.hasStrongCurrentIdentity() && input.operationId &&
                        (fields.flags & Ksword::Evidence::ApiContextRestoreControlRegisters) && CurrentThreadTracked())
                    {
                        PrepareTransferExecution(fields.currentPid, fields.currentProcessCreationFileTime,
                            fields.requestedIp, ks::winapi_monitor::TransferHandoffKind::ContextRestore,
                            nullptr, nullptr, GetCurrentThread(), fields.operationId, fields.requestedUtc);
                    }
                    (void)SendMonitorContextRestoreRequest(observation);
                }
            }
            WriteHookWsaError(entryWsaError);
            WriteHookLastError(entryError);
            // NtContinue失败可返回原NTSTATUS；已发请求仍Unknown，不生成返回或耗时包。
            return g_ntContinueOriginal(contextPointer, testAlert);
        }

        VOID NTAPI HookedRtlRestoreContext(PCONTEXT contextPointer, PEXCEPTION_RECORD exceptionRecord)
        {
            const DWORD entryError = ReadHookLastError();
            const int entryWsaError = ReadHookWsaError();
            FILETIME requestedTime{};
            ::GetSystemTimePreciseAsFileTime(&requestedTime);
            LARGE_INTEGER requestedQpc{};
            const bool qpcValid = ::QueryPerformanceCounter(&requestedQpc) && requestedQpc.QuadPart > 0;
            {
                ScopedHookGuard guardValue;
                if (!guardValue.bypass() && CategoryEnabled(ks::winapi_monitor::EventCategory::Thread) &&
                    !StopRequested() && !EventsPaused() && CurrentThreadTracked())
                {
                    ApiContextRestoreRequestInput input{};
                    input.operation = Ksword::Evidence::ApiContextRestoreOperation::RtlRestoreContext;
                    input.context = contextPointer;
                    input.operationId = NextTransferOperationId();
                    input.entryLastError = entryError;
                    input.requestedUtc = (static_cast<std::uint64_t>(requestedTime.dwHighDateTime) << 32) |
                        requestedTime.dwLowDateTime;
                    input.enterQpc = qpcValid ? static_cast<std::uint64_t>(requestedQpc.QuadPart) : 0;
                    const ApiContextRestoreObservation observation(input);
                    const auto& fields = observation.fields();
                    if (observation.hasStrongCurrentIdentity() && input.operationId &&
                        (fields.flags & Ksword::Evidence::ApiContextRestoreControlRegisters) && CurrentThreadTracked())
                    {
                        PrepareTransferExecution(fields.currentPid, fields.currentProcessCreationFileTime,
                            fields.requestedIp, ks::winapi_monitor::TransferHandoffKind::ContextRestore,
                            nullptr, nullptr, GetCurrentThread(), fields.operationId, fields.requestedUtc);
                    }
                    (void)SendMonitorContextRestoreRequest(observation);
                }
            }
            WriteHookWsaError(entryWsaError);
            WriteHookLastError(entryError);
            // ExceptionRecord原样交给原函数；输入IP不能冒充longjmp/unwind之后的最终取指。
            g_rtlRestoreContextOriginal(contextPointer, exceptionRecord);
        }

        // HookedSocket 作用：
        // - 输入：协议族、socket 类型和协议号；
        // - 处理：记录基础 socket 创建，补齐 connect/send 前的网络对象创建行为；
        // - 返回：保持原始 SOCKET，并在失败时恢复 WSA 错误码。
        SOCKET WSAAPI HookedSocket(int addressFamily, int socketType, int protocolValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_socketOriginal(addressFamily, socketType, protocolValue); }
            const auto callClock = BeginApiCallClock();
            const SOCKET resultSocket = g_socketOriginal(addressFamily, socketType, protocolValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD savedWin32 = ReadHookLastError();
            const int savedWsa = ReadHookWsaError();
            const int errorValue = resultSocket != INVALID_SOCKET ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"af=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(addressFamily));
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(socketType));
            AppendWideText(detailBuffer, L" proto=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(protocolValue));
            AppendWideText(detailBuffer, L" socket=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(resultSocket));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Ws2_32", L"socket", errorValue, detailBuffer, true, ApiReturnBits(resultSocket), duration);
            WriteHookWsaError(savedWsa); WriteHookLastError(savedWin32);
            return resultSocket;
        }

        // HookedWSASocketW 作用：
        // - 输入：协议族、类型、协议、协议信息、组和标志；
        // - 处理：记录扩展 socket 创建，包含 overlapped/flag 信息；
        // - 返回：保持原始 SOCKET，并在失败时恢复 WSA 错误码。
        SOCKET WSAAPI HookedWSASocketW(int addressFamily, int socketType, int protocolValue, LPWSAPROTOCOL_INFOW protocolInfoPointer, GROUP groupValue, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_wsaSocketWOriginal(addressFamily, socketType, protocolValue, protocolInfoPointer, groupValue, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const SOCKET resultSocket = g_wsaSocketWOriginal(addressFamily, socketType, protocolValue, protocolInfoPointer, groupValue, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD savedWin32 = ReadHookLastError();
            const int savedWsa = ReadHookWsaError();
            const int errorValue = resultSocket != INVALID_SOCKET ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"af=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(addressFamily));
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(socketType));
            AppendWideText(detailBuffer, L" proto=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(protocolValue));
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
            AppendWideText(detailBuffer, L" socket=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(resultSocket));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Ws2_32", L"WSASocketW", errorValue, detailBuffer, true, ApiReturnBits(resultSocket), duration);
            WriteHookWsaError(savedWsa); WriteHookLastError(savedWin32);
            return resultSocket;
        }

        // HookedWSASocketA 作用：
        // - 输入：ANSI 版本 WSASocket 参数；
        // - 处理：记录扩展 socket 创建；
        // - 返回：保持原始 SOCKET，并在失败时恢复 WSA 错误码。
        SOCKET WSAAPI HookedWSASocketA(int addressFamily, int socketType, int protocolValue, LPWSAPROTOCOL_INFOA protocolInfoPointer, GROUP groupValue, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_wsaSocketAOriginal(addressFamily, socketType, protocolValue, protocolInfoPointer, groupValue, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const SOCKET resultSocket = g_wsaSocketAOriginal(addressFamily, socketType, protocolValue, protocolInfoPointer, groupValue, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD savedWin32 = ReadHookLastError();
            const int savedWsa = ReadHookWsaError();
            const int errorValue = resultSocket != INVALID_SOCKET ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"af=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(addressFamily));
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(socketType));
            AppendWideText(detailBuffer, L" proto=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(protocolValue));
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
            AppendWideText(detailBuffer, L" socket=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(resultSocket));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Ws2_32", L"WSASocketA", errorValue, detailBuffer, true, ApiReturnBits(resultSocket), duration);
            WriteHookWsaError(savedWsa); WriteHookLastError(savedWin32);
            return resultSocket;
        }

        // HookedCloseSocket 作用：
        // - 输入：socket 句柄；
        // - 处理：记录网络句柄关闭；
        // - 返回：保持 closesocket 的 int 结果，并在失败时恢复 WSA 错误码。
        int WSAAPI HookedCloseSocket(SOCKET socketValue)
        {
            // SO_LINGER可使关闭进入阻塞Winsock等待，APC不能跨越本Hook的拥有型guard。
            return ObserveCallbackBoundary([] {}, [&] { return g_closeSocketOriginal(socketValue); },
            [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            if (resultValue == 0) RetireIoResource(socketValue);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"socket=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(socketValue));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Ws2_32", L"closesocket", errorValue, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        // HookedShutdown 作用：
        // - 输入：socket 句柄和关闭方向；
        // - 处理：记录主动半关闭/全关闭操作；
        // - 返回：保持 shutdown 的 int 结果，并在失败时恢复 WSA 错误码。
        int WSAAPI HookedShutdown(SOCKET socketValue, int howValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_shutdownOriginal(socketValue, howValue); }
            const auto callClock = BeginApiCallClock();
            const int resultValue = g_shutdownOriginal(socketValue, howValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD savedWin32 = ReadHookLastError();
            const int savedWsa = ReadHookWsaError();
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"socket=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(socketValue));
            AppendWideText(detailBuffer, L" how=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(howValue));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Ws2_32", L"shutdown", errorValue, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookWsaError(savedWsa); WriteHookLastError(savedWin32);
            return resultValue;
        }

        int WSAAPI HookedConnect(SOCKET socketValue, const sockaddr* namePointer, int nameLength)
        {
            return ObserveCallbackBoundary([] {}, [&] { return g_connectOriginal(socketValue, namePointer, nameLength); },
            [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"connect", socketValue, 0, 0, 0, namePointer, nameLength);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"connect",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedWSAConnect(SOCKET socketValue, const sockaddr* namePointer, int nameLength, LPWSABUF callerDataPointer, LPWSABUF calleeDataPointer, LPQOS socketQosPointer, LPQOS groupQosPointer)
        {
            (void)callerDataPointer;
            (void)calleeDataPointer;
            (void)socketQosPointer;
            (void)groupQosPointer;
            return ObserveCallbackBoundary([] {}, [&] {
                return g_wsaConnectOriginal(socketValue, namePointer, nameLength, callerDataPointer, calleeDataPointer, socketQosPointer, groupQosPointer);
            }, [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"connect", socketValue, 0, 0, 0, namePointer, nameLength);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"WSAConnect",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedSend(SOCKET socketValue, const char* bufferPointer, int bufferLength, int flagsValue)
        {
            (void)bufferPointer;
            return ObserveCallbackBoundary([] {}, [&] { return g_sendOriginal(socketValue, bufferPointer, bufferLength, flagsValue); },
            [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultValue >= 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"send", socketValue, static_cast<std::uint64_t>(bufferLength < 0 ? 0 : bufferLength), resultValue, static_cast<DWORD>(flagsValue));
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"send",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedWSASend(SOCKET socketValue, LPWSABUF buffersPointer, DWORD bufferCount, LPDWORD bytesSentPointer, DWORD flagsValue, LPWSAOVERLAPPED overlappedPointer, LPWSAOVERLAPPED_COMPLETION_ROUTINE completionRoutinePointer)
        {
            std::uint64_t requestLength = 0;
            IoSubmissionReference submission{};
            LPWSAOVERLAPPED_COMPLETION_ROUTINE replacement = nullptr;
            return ObserveCallbackBoundary([&] {
            requestLength = SumWsaBufferLength(buffersPointer, bufferCount);
            auto operation = BeginIo(socketValue, overlappedPointer, L"Ws2_32", L"WSASend",
                ks::winapi_monitor::EventCategory::Network, requestLength, completionRoutinePointer != nullptr);
            replacement = reinterpret_cast<LPWSAOVERLAPPED_COMPLETION_ROUTINE>(PrepareIoCallback(operation, nullptr, completionRoutinePointer));
            if (completionRoutinePointer && !replacement) operation.reset();
            submission = IoSubmissionKey(operation);
            }, [&] {
                return g_wsaSendOriginal(socketValue, buffersPointer, bufferCount, bytesSentPointer, flagsValue, overlappedPointer, replacement ? replacement : completionRoutinePointer);
            }, [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const auto operation = FindIoSubmission(submission);
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            DWORD sentValue = 0;
            const bool sentKnown = resultValue == 0 && !overlappedPointer && TrySafeIoValue(bytesSentPointer, &sentValue);
            FinishIo(operation, resultValue == 0 || errorValue == WSA_IO_PENDING,
                resultValue != 0 && errorValue == WSA_IO_PENDING, errorValue, sentValue, sentKnown);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"send", socketValue, requestLength, sentValue, flagsValue, nullptr, 0, sentKnown, true);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"WSASend",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedSendTo(SOCKET socketValue, const char* bufferPointer, int bufferLength, int flagsValue, const sockaddr* toPointer, int toLength)
        {
            (void)bufferPointer;
            return ObserveCallbackBoundary([] {}, [&] {
                return g_sendToOriginal(socketValue, bufferPointer, bufferLength, flagsValue, toPointer, toLength);
            }, [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultValue >= 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"sendto", socketValue, static_cast<std::uint64_t>(bufferLength < 0 ? 0 : bufferLength), resultValue, static_cast<DWORD>(flagsValue), toPointer, toLength);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"sendto",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedRecv(SOCKET socketValue, char* bufferPointer, int bufferLength, int flagsValue)
        {
            (void)bufferPointer;
            return ObserveCallbackBoundary([] {}, [&] { return g_recvOriginal(socketValue, bufferPointer, bufferLength, flagsValue); },
            [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultValue >= 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"recv", socketValue, static_cast<std::uint64_t>(bufferLength < 0 ? 0 : bufferLength), resultValue, static_cast<DWORD>(flagsValue));
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"recv",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedWSARecv(SOCKET socketValue, LPWSABUF buffersPointer, DWORD bufferCount, LPDWORD bytesReceivedPointer, LPDWORD flagsPointer, LPWSAOVERLAPPED overlappedPointer, LPWSAOVERLAPPED_COMPLETION_ROUTINE completionRoutinePointer)
        {
            std::uint64_t requestLength = 0;
            IoSubmissionReference submission{};
            LPWSAOVERLAPPED_COMPLETION_ROUTINE replacement = nullptr;
            return ObserveCallbackBoundary([&] {
            requestLength = SumWsaBufferLength(buffersPointer, bufferCount);
            auto operation = BeginIo(socketValue, overlappedPointer, L"Ws2_32", L"WSARecv",
                ks::winapi_monitor::EventCategory::Network, requestLength, completionRoutinePointer != nullptr);
            replacement = reinterpret_cast<LPWSAOVERLAPPED_COMPLETION_ROUTINE>(PrepareIoCallback(operation, nullptr, completionRoutinePointer));
            if (completionRoutinePointer && !replacement) operation.reset();
            submission = IoSubmissionKey(operation);
            }, [&] {
                return g_wsaRecvOriginal(socketValue, buffersPointer, bufferCount, bytesReceivedPointer, flagsPointer, overlappedPointer, replacement ? replacement : completionRoutinePointer);
            }, [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const auto operation = FindIoSubmission(submission);
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            DWORD receivedValue = 0, flagsValue = 0;
            const bool receivedKnown = resultValue == 0 && !overlappedPointer && TrySafeIoValue(bytesReceivedPointer, &receivedValue);
            const bool flagsKnown = resultValue == 0 && !overlappedPointer && TrySafeIoValue(flagsPointer, &flagsValue);
            FinishIo(operation, resultValue == 0 || errorValue == WSA_IO_PENDING,
                resultValue != 0 && errorValue == WSA_IO_PENDING, errorValue, receivedValue, receivedKnown);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"recv", socketValue, requestLength, receivedValue, flagsValue, nullptr, 0, receivedKnown, flagsKnown);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"WSARecv",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedRecvFrom(SOCKET socketValue, char* bufferPointer, int bufferLength, int flagsValue, sockaddr* fromPointer, int* fromLengthPointer)
        {
            (void)bufferPointer;
            return ObserveCallbackBoundary([] {}, [&] {
                return g_recvFromOriginal(socketValue, bufferPointer, bufferLength, flagsValue, fromPointer, fromLengthPointer);
            }, [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultValue >= 0 ? 0 : savedWsa;
            const int fromLength = fromLengthPointer != nullptr ? *fromLengthPointer : 0;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"recvfrom", socketValue, static_cast<std::uint64_t>(bufferLength < 0 ? 0 : bufferLength), resultValue, static_cast<DWORD>(flagsValue), fromPointer, fromLength);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"recvfrom",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        int WSAAPI HookedBind(SOCKET socketValue, const sockaddr* namePointer, int nameLength)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_bindOriginal(socketValue, namePointer, nameLength);
            }

            const auto callClock = BeginApiCallClock();
            const int resultValue = g_bindOriginal(socketValue, namePointer, nameLength);
            const auto duration = EndApiCallClock(callClock);
            const DWORD savedWin32 = ReadHookLastError();
            const int savedWsa = ReadHookWsaError();
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"bind", socketValue, 0, 0, 0, namePointer, nameLength);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"bind",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookWsaError(savedWsa); WriteHookLastError(savedWin32);
            return resultValue;
        }

        int WSAAPI HookedListen(SOCKET socketValue, int backlogValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass())
            {
                return g_listenOriginal(socketValue, backlogValue);
            }

            const auto callClock = BeginApiCallClock();
            const int resultValue = g_listenOriginal(socketValue, backlogValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD savedWin32 = ReadHookLastError();
            const int savedWsa = ReadHookWsaError();
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, L"socket=");
            AppendHexText(detailBuffer, static_cast<std::uint64_t>(socketValue));
            AppendWideText(detailBuffer, L" backlog=");
            AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(backlogValue < 0 ? 0 : backlogValue));
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"listen",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookWsaError(savedWsa); WriteHookLastError(savedWin32);
            return resultValue;
        }

        SOCKET WSAAPI HookedAccept(SOCKET socketValue, sockaddr* addressPointer, int* addressLengthPointer)
        {
            return ObserveCallbackBoundary([] {}, [&] { return g_acceptOriginal(socketValue, addressPointer, addressLengthPointer); },
            [&](SOCKET resultSocket, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const int errorValue = resultSocket != INVALID_SOCKET ? 0 : savedWsa;
            const int addressLength = addressLengthPointer != nullptr ? *addressLengthPointer : 0;
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"accept", socketValue, 0, static_cast<long long>(resultSocket == INVALID_SOCKET ? 0 : resultSocket), 0, addressPointer, addressLength);
            SendRawEventWithMetrics(
                ks::winapi_monitor::EventCategory::Network,
                L"Ws2_32",
                L"accept",
                errorValue,
                detailBuffer, true, ApiReturnBits(resultSocket), duration);
            });
        }


        // AppendProcNameText 作用：
        // - 输入：namePointer 为 GetProcAddress 形式的函数名，可能是 MAKEINTRESOURCEA 风格序号；
        // - 处理：优先输出 name=文本，序号输入输出 ordinal=<id>，避免把低地址序号当字符串解引用；
        // - 返回：无返回值，目标缓冲追加安全可显示的过程名摘要。
        template <std::size_t kCount>
        void AppendProcNameText(wchar_t(&detailBuffer)[kCount], const char* const namePointer)
        {
            if (namePointer == nullptr)
            {
                AppendWideText(detailBuffer, L"name=<null>");
                return;
            }
            if (HIWORD(reinterpret_cast<ULONG_PTR>(namePointer)) == 0)
            {
                AppendWideText(detailBuffer, L"ordinal=");
                AppendUnsignedText(detailBuffer, static_cast<unsigned long long>(LOWORD(reinterpret_cast<ULONG_PTR>(namePointer))));
                return;
            }
            AppendWideText(detailBuffer, L"name=");
            AppendAnsiText(detailBuffer, namePointer);
        }

        // AppendAnsiStringText 作用：
        // - 输入：ansiPointer 为 ntdll ANSI_STRING，可为空；
        // - 处理：按 Length 复制窄字符，避免依赖 Buffer 以 NUL 结束；
        // - 返回：无返回值，目标缓冲追加可截断的过程名文本。
        template <std::size_t kCount>
        void AppendAnsiStringText(wchar_t(&detailBuffer)[kCount], const ANSI_STRING* const ansiPointer)
        {
            if (ansiPointer == nullptr || ansiPointer->Buffer == nullptr || ansiPointer->Length == 0)
            {
                return;
            }
            AppendAnsiText(detailBuffer, ansiPointer->Buffer, ansiPointer->Length);
        }

        // BuildSimpleHandleDetail 作用：
        // - 输入：fieldName 为字段名，handleValue 为待记录句柄；
        // - 处理：生成 field=<hex> 统一详情，复用在 CloseHandle/NtClose/ServiceHandle 等生命周期 API；
        // - 返回：无返回值，detailBuffer 保存固定长度摘要。
        template <std::size_t kCount, typename HandleType>
        void BuildSimpleHandleDetail(wchar_t(&detailBuffer)[kCount], const wchar_t* const fieldName, const HandleType handleValue)
        {
            detailBuffer[0] = L'\0';
            AppendWideText(detailBuffer, fieldName != nullptr ? fieldName : L"handle");
            AppendWideText(detailBuffer, L"=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(handleValue));
        }

        // EmitWin32BoolEvent 作用：
        // - 输入：分类、模块、API、BOOL 结果、LastError 和详情；
        // - 处理：把 BOOL 成功归一为 resultCode=0，失败用 LastError，并恢复调用者线程 LastError；
        // - 返回：无返回值，原函数返回值由 Hooked wrapper 自行返回。
        void EmitWin32BoolEvent(
            const ks::winapi_monitor::EventCategory categoryValue,
            const wchar_t* const moduleName,
            const wchar_t* const apiName,
            const BOOL resultValue,
            const DWORD lastError,
            const wchar_t* const detailText)
        {
            SendRawEventWithStatus(categoryValue, moduleName, apiName, resultValue != FALSE ? 0 : lastError, detailText);
            WriteHookLastError(lastError);
        }











        // HookedCloseHandle 作用：
        // - 输入：任意 Win32 HANDLE；
        // - 处理：记录句柄关闭，补齐对象生命周期尾部，便于和 Open/Create/Duplicate 类事件串联；
        // - 返回：保持 CloseHandle 原始 BOOL 结果，并恢复 LastError。


        // HookedDuplicateHandle 作用：
        // - 输入：源/目标进程、源句柄、目标输出句柄、访问掩码和选项；
        // - 处理：记录跨进程句柄复制，覆盖提权、注入和句柄窃取常见前置动作；
        // - 返回：保持 DuplicateHandle 原始 BOOL 结果，并恢复 LastError。


        // HookedCreateFileMappingW 作用：
        // - 输入：文件句柄、保护属性、大小和映射名；
        // - 处理：记录 section/file mapping 创建，补齐 MapViewOfFile 与 NtCreateSection 之间的 Win32 层；
        // - 返回：保持 CreateFileMappingW 原始 HANDLE，并恢复 LastError。


        // HookedCreateFileMappingA 作用：
        // - 输入：ANSI 映射名版本 CreateFileMapping；
        // - 处理：记录文件映射创建参数，映射名按窄字符扩展；
        // - 返回：保持原始 HANDLE，并恢复 LastError。


        // HookedOpenFileMappingW/A 作用：记录命名 mapping 打开；返回原始 HANDLE。



        // HookedMapViewOfFile/Ex 作用：记录映射视图落点和大小；返回原始基址指针。



        // HookedUnmapViewOfFile/FlushViewOfFile 作用：记录映射视图生命周期和回写动作；返回原始 BOOL。





        // HookedFreeLibrary/GetProcAddress/LdrGetProcedureAddress 作用：
        // - 输入：加载器卸载、导出解析和 ntdll 层过程解析参数；
        // - 处理：记录动态解析链路，弥补只看目标 API 调用但看不到“解析意图”的缺口；
        // - 返回：保持原始返回值和 LastError/NTSTATUS。


        FARPROC WINAPI HookedGetProcAddress(HMODULE moduleHandle, LPCSTR procNamePointer)
        {
            // 转发导出解析可能加载尚未加载的DLL，同样不能跨其DLL/TLS回调持guard。
            return ObserveCallbackBoundary([] {}, [&] { return g_getProcAddressOriginal(moduleHandle, procNamePointer); },
            [&](FARPROC resultPointer, const ApiCallDuration& duration, DWORD lastError, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"module=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(moduleHandle));
            AppendWideText(detailBuffer, L" ");
            AppendProcNameText(detailBuffer, procNamePointer);
            AppendWideText(detailBuffer, L" address=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(resultPointer));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Loader, L"Kernel32", L"GetProcAddress", resultPointer != nullptr ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultPointer), duration);
            });
        }

        NTSTATUS NTAPI HookedLdrGetProcedureAddress(HMODULE moduleHandle, PANSI_STRING procNamePointer, WORD ordinalValue, PVOID* functionPointer)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_ldrGetProcedureAddressOriginal(moduleHandle, procNamePointer, ordinalValue, functionPointer);
            }, [&](NTSTATUS statusValue, const ApiCallDuration& duration, DWORD, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"module=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(moduleHandle));
            AppendWideText(detailBuffer, L" name=");
            AppendAnsiStringText(detailBuffer, procNamePointer);
            AppendWideText(detailBuffer, L" ordinal=");
            AppendUnsignedText(detailBuffer, ordinalValue);
            AppendWideText(detailBuffer, L" address=");
            AppendHexText(detailBuffer, functionPointer != nullptr ? reinterpret_cast<std::uint64_t>(*functionPointer) : 0);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Loader, L"ntdll", L"LdrGetProcedureAddress", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            });
        }

        // HookedReg*Transacted/Restore/Unload/Notify 作用：补齐 advapi32 注册表变体；返回原始 LSTATUS。
















        // HookedNtClose/native registry variants 作用：补齐 ntdll 句柄关闭和高级注册表 native API；返回原始 NTSTATUS。










        // HookedToken* 作用：
        // - 输入：Token 打开、复制、提权和带 Token 创建进程的关键参数；
        // - 处理：补齐权限提升、令牌窃取和用户上下文切换行为的 Win32 层观测；
        // - 返回：保持原始 BOOL 结果，并恢复 LastError。





        BOOL WINAPI HookedCreateProcessAsUserW(HANDLE tokenHandle, LPCWSTR applicationNamePointer, LPWSTR commandLinePointer, LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes, BOOL inheritHandles, DWORD creationFlags, LPVOID environmentPointer, LPCWSTR currentDirectoryPointer, LPSTARTUPINFOW startupInfoPointer, LPPROCESS_INFORMATION processInformationPointer)
        {
            ScopedHookGuard guard;
            if (guard.bypass()) return g_createProcessAsUserWOriginal(tokenHandle, applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, creationFlags, environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            CreatedProcessStartupHold startup(creationFlags);
            const auto callClock = BeginApiCallClock();
            const BOOL result = g_createProcessAsUserWOriginal(tokenHandle, applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, startup.flags(), environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            CompleteTrackedProcessCreate(result, processInformationPointer, startup, creationFlags, duration,
                lastError, L"Advapi32", L"CreateProcessAsUserW",
                L"token=" + HexValue(reinterpret_cast<std::uint64_t>(tokenHandle)) + L" app=" + SafeWideText(applicationNamePointer) +
                    L" cmd=" + SafeWideText(commandLinePointer) + L" flags=" + HexValue(creationFlags));
            WriteHookLastError(lastError);
            return result;
        }
        BOOL WINAPI HookedCreateProcessAsUserA(HANDLE tokenHandle, LPCSTR applicationNamePointer, LPSTR commandLinePointer, LPSECURITY_ATTRIBUTES processAttributes, LPSECURITY_ATTRIBUTES threadAttributes, BOOL inheritHandles, DWORD creationFlags, LPVOID environmentPointer, LPCSTR currentDirectoryPointer, LPSTARTUPINFOA startupInfoPointer, LPPROCESS_INFORMATION processInformationPointer)
        {
            ScopedHookGuard guard;
            if (guard.bypass()) return g_createProcessAsUserAOriginal(tokenHandle, applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, creationFlags, environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            CreatedProcessStartupHold startup(creationFlags);
            const auto callClock = BeginApiCallClock();
            const BOOL result = g_createProcessAsUserAOriginal(tokenHandle, applicationNamePointer, commandLinePointer, processAttributes, threadAttributes, inheritHandles, startup.flags(), environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            CompleteTrackedProcessCreate(result, processInformationPointer, startup, creationFlags, duration,
                lastError, L"Advapi32", L"CreateProcessAsUserA",
                L"token=" + HexValue(reinterpret_cast<std::uint64_t>(tokenHandle)) + L" app=" + AnsiToWide(applicationNamePointer) +
                    L" cmd=" + AnsiToWide(commandLinePointer) + L" flags=" + HexValue(creationFlags));
            WriteHookLastError(lastError);
            return result;
        }
        BOOL WINAPI HookedCreateProcessWithTokenW(HANDLE tokenHandle, DWORD logonFlags, LPCWSTR applicationNamePointer, LPWSTR commandLinePointer, DWORD creationFlags, LPVOID environmentPointer, LPCWSTR currentDirectoryPointer, LPSTARTUPINFOW startupInfoPointer, LPPROCESS_INFORMATION processInformationPointer)
        {
            ScopedHookGuard guard;
            if (guard.bypass()) return g_createProcessWithTokenWOriginal(tokenHandle, logonFlags, applicationNamePointer, commandLinePointer, creationFlags, environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            CreatedProcessStartupHold startup(creationFlags);
            const auto callClock = BeginApiCallClock();
            const BOOL result = g_createProcessWithTokenWOriginal(tokenHandle, logonFlags, applicationNamePointer, commandLinePointer, startup.flags(), environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            CompleteTrackedProcessCreate(result, processInformationPointer, startup, creationFlags, duration,
                lastError, L"Advapi32", L"CreateProcessWithTokenW",
                L"token=" + HexValue(reinterpret_cast<std::uint64_t>(tokenHandle)) + L" logonFlags=" + HexValue(logonFlags) +
                    L" app=" + SafeWideText(applicationNamePointer) + L" cmd=" + SafeWideText(commandLinePointer) +
                    L" flags=" + HexValue(creationFlags));
            WriteHookLastError(lastError);
            return result;
        }



        // HookedService* 作用：
        // - 输入：SCM/Service 打开、创建、配置、启动、控制、删除和关闭参数；
        // - 处理：补齐服务安装与驱动服务控制路径的 Advapi32 层观测；
        // - 返回：保持原始 SC_HANDLE/BOOL 结果，并恢复 LastError。















        // HookedWs2Extended 作用：
        // - 输入：扩展 Winsock 控制、面向地址的 WSASendTo/WSARecvFrom、名称解析参数；
        // - 处理：补齐基础 send/recv/connect 之外的高频网络路径；
        // - 返回：保持原始 Winsock 返回值，并恢复 WSA 错误码。






        // HookedDnsQueryW/A 作用：记录 DNSAPI 显式解析请求；返回原始 DNS_STATUS。
        DNS_STATUS WINAPI HookedDnsQueryW(PCWSTR namePointer, WORD typeValue, DWORD optionsValue, PVOID extraPointer, PDNS_RECORDW* queryResultsPointer, PVOID* reservedPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_dnsQueryWOriginal(namePointer, typeValue, optionsValue, extraPointer, queryResultsPointer, reservedPointer); }
            const auto callClock = BeginApiCallClock();
            const DNS_STATUS statusValue = g_dnsQueryWOriginal(namePointer, typeValue, optionsValue, extraPointer, queryResultsPointer, reservedPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"name=");
            AppendWideText(detailBuffer, namePointer);
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, typeValue);
            AppendWideText(detailBuffer, L" options=");
            AppendHexText(detailBuffer, optionsValue);
            ResolvedAddressText addresses; // 解析结果里的地址。
            if (statusValue == ERROR_SUCCESS && queryResultsPointer != nullptr) { ReadDnsAddresses(addresses, *queryResultsPointer); }
            AppendResolvedAddressTail(detailBuffer, addresses);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Dnsapi", L"DnsQuery_W", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        DNS_STATUS WINAPI HookedDnsQueryA(PCSTR namePointer, WORD typeValue, DWORD optionsValue, PVOID extraPointer, PDNS_RECORDA* queryResultsPointer, PVOID* reservedPointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_dnsQueryAOriginal(namePointer, typeValue, optionsValue, extraPointer, queryResultsPointer, reservedPointer); }
            const auto callClock = BeginApiCallClock();
            const DNS_STATUS statusValue = g_dnsQueryAOriginal(namePointer, typeValue, optionsValue, extraPointer, queryResultsPointer, reservedPointer);
            const auto duration = EndApiCallClock(callClock);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"name=");
            AppendAnsiText(detailBuffer, namePointer);
            AppendWideText(detailBuffer, L" type=");
            AppendUnsignedText(detailBuffer, typeValue);
            AppendWideText(detailBuffer, L" options=");
            AppendHexText(detailBuffer, optionsValue);
            ResolvedAddressText addresses; // 解析结果里的地址。
            if (statusValue == ERROR_SUCCESS && queryResultsPointer != nullptr) { ReadDnsAddresses(addresses, *queryResultsPointer); }
            AppendResolvedAddressTail(detailBuffer, addresses);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Dnsapi", L"DnsQuery_A", statusValue, detailBuffer, true, ApiReturnBits(statusValue), duration);
            return statusValue;
        }

        // HookedWinHttp/WinInet 作用：
        // - 输入：HTTP session/connect/request/read/write/close 参数；
        // - 处理：补齐只 hook Winsock 时看不到 URL/host/verb 的高层网络语义；
        // - 返回：保持原始 HINTERNET/BOOL，并恢复 LastError。





















        // HookedCrypto/COM 作用：
        // - 输入：CryptoAPI/CNG/COM 关键对象创建、加解密、随机数和类工厂参数；
        // - 处理：补齐安全敏感库调用面，详情只记录算法/长度/句柄，不复制明文或密钥内容；
        // - 返回：保持原始 BOOL/NTSTATUS/HRESULT 结果。






















        // HookedLocalMemory 作用：
        // - 输入：当前进程 VirtualAlloc/Free/Protect 参数；
        // - 处理：补齐非 Ex 本地内存分配、释放和权限修改，覆盖自解密/动态代码生成常见路径；
        // - 返回：保持原始返回值并恢复 LastError。




        // HookedToolhelpAndModule 作用：
        // - 输入：Toolhelp 快照和模块枚举/模块路径查询参数；
        // - 处理：补齐模块枚举和加载器探测链路；
        // - 返回：保持原始 HANDLE/BOOL/DWORD 语义。
        HANDLE WINAPI HookedCreateToolhelp32Snapshot(DWORD flagsValue, DWORD processId)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_createToolhelp32SnapshotOriginal(flagsValue, processId); }
            const auto callClock = BeginApiCallClock();
            const HANDLE resultHandle = g_createToolhelp32SnapshotOriginal(flagsValue, processId);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"flags=");
            AppendHexText(detailBuffer, flagsValue);
            AppendWideText(detailBuffer, L" pid=");
            AppendUnsignedText(detailBuffer, processId);
            AppendWideText(detailBuffer, L" snapshot=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(resultHandle));
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Kernel32", L"CreateToolhelp32Snapshot", resultHandle != INVALID_HANDLE_VALUE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultHandle), duration);
            WriteHookLastError(lastError);
            return resultHandle;
        }









        DWORD WINAPI HookedGetModuleFileNameW(HMODULE moduleHandle, LPWSTR fileNamePointer, DWORD sizeValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getModuleFileNameWOriginal(moduleHandle, fileNamePointer, sizeValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getModuleFileNameWOriginal(moduleHandle, fileNamePointer, sizeValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"module=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(moduleHandle));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, sizeValue);
            AppendWideText(detailBuffer, L" path=");
            AppendWideText(detailBuffer, resultValue != 0 ? fileNamePointer : nullptr, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Loader, L"Kernel32", L"GetModuleFileNameW", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        DWORD WINAPI HookedGetModuleFileNameA(HMODULE moduleHandle, LPSTR fileNamePointer, DWORD sizeValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getModuleFileNameAOriginal(moduleHandle, fileNamePointer, sizeValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getModuleFileNameAOriginal(moduleHandle, fileNamePointer, sizeValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"module=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(moduleHandle));
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, sizeValue);
            AppendWideText(detailBuffer, L" path=");
            if (resultValue != 0) { AppendAnsiText(detailBuffer, fileNamePointer, resultValue); }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Loader, L"Kernel32", L"GetModuleFileNameA", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        // HookedFileExtras 作用：记录硬链接、文件替换、EOF 设置和文件锁操作；返回原始 BOOL。








        // HookedShellExecuteW/A 作用：
        // - 输入：ShellExecute 目标、参数、目录和显示方式；
        // - 处理：补齐 ShellExecuteEx 之外的老式 Shell 启动入口；
        // - 返回：保持原始 HINSTANCE 语义，<=32 视作失败并恢复 LastError。
        HINSTANCE WINAPI HookedShellExecuteW(HWND windowHandle, LPCWSTR operationPointer, LPCWSTR filePointer, LPCWSTR parametersPointer, LPCWSTR directoryPointer, INT showCommand)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_shellExecuteWOriginal(windowHandle, operationPointer, filePointer, parametersPointer, directoryPointer, showCommand);
            }, [&](HINSTANCE resultValue, const ApiCallDuration& duration, DWORD lastError, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"op=");
            AppendWideText(detailBuffer, operationPointer);
            AppendWideText(detailBuffer, L" file=");
            AppendWideText(detailBuffer, filePointer);
            AppendWideText(detailBuffer, L" params=");
            AppendWideText(detailBuffer, parametersPointer);
            AppendWideText(detailBuffer, L" cwd=");
            AppendWideText(detailBuffer, directoryPointer);
            AppendWideText(detailBuffer, L" end=1");
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Shell32", L"ShellExecuteW", reinterpret_cast<INT_PTR>(resultValue) > 32 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        HINSTANCE WINAPI HookedShellExecuteA(HWND windowHandle, LPCSTR operationPointer, LPCSTR filePointer, LPCSTR parametersPointer, LPCSTR directoryPointer, INT showCommand)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_shellExecuteAOriginal(windowHandle, operationPointer, filePointer, parametersPointer, directoryPointer, showCommand);
            }, [&](HINSTANCE resultValue, const ApiCallDuration& duration, DWORD lastError, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"op=");
            AppendAnsiText(detailBuffer, operationPointer);
            AppendWideText(detailBuffer, L" file=");
            AppendAnsiText(detailBuffer, filePointer);
            AppendWideText(detailBuffer, L" params=");
            AppendAnsiText(detailBuffer, parametersPointer);
            AppendWideText(detailBuffer, L" cwd=");
            AppendAnsiText(detailBuffer, directoryPointer);
            AppendWideText(detailBuffer, L" end=1");
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Shell32", L"ShellExecuteA", reinterpret_cast<INT_PTR>(resultValue) > 32 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        BOOL WINAPI HookedCreateProcessWithLogonW(LPCWSTR userNamePointer, LPCWSTR domainPointer, LPCWSTR passwordPointer, DWORD logonFlags, LPCWSTR applicationNamePointer, LPWSTR commandLinePointer, DWORD creationFlags, LPVOID environmentPointer, LPCWSTR currentDirectoryPointer, LPSTARTUPINFOW startupInfoPointer, LPPROCESS_INFORMATION processInformationPointer)
        {
            ScopedHookGuard guard;
            if (guard.bypass()) return g_createProcessWithLogonWOriginal(userNamePointer, domainPointer, passwordPointer, logonFlags, applicationNamePointer, commandLinePointer, creationFlags, environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            CreatedProcessStartupHold startup(creationFlags);
            const auto callClock = BeginApiCallClock();
            const BOOL result = g_createProcessWithLogonWOriginal(userNamePointer, domainPointer, passwordPointer, logonFlags, applicationNamePointer, commandLinePointer, startup.flags(), environmentPointer, currentDirectoryPointer, startupInfoPointer, processInformationPointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            CompleteTrackedProcessCreate(result, processInformationPointer, startup, creationFlags, duration,
                lastError, L"Advapi32", L"CreateProcessWithLogonW",
                L"user=" + SafeWideText(domainPointer) + L"\\" + SafeWideText(userNamePointer) +
                    L" logonFlags=" + HexValue(logonFlags) + L" app=" + SafeWideText(applicationNamePointer) +
                    L" cmd=" + SafeWideText(commandLinePointer) + L" flags=" + HexValue(creationFlags));
            WriteHookLastError(lastError);
            return result;
        }

        // HookedServiceQuery 作用：记录服务二级配置、状态和枚举，补齐服务创建/启动之外的 SCM 侦察面；返回原始 BOOL。








        // HookedHttpQueryExtras 作用：记录 WinHTTP/WinINet 查询、选项设置和 URL 直连入口；返回原始结果。











        HRESULT WINAPI HookedURLDownloadToFileW(LPUNKNOWN callerPointer, LPCWSTR urlPointer, LPCWSTR fileNamePointer, DWORD reservedValue, LPBINDSTATUSCALLBACK callbackPointer)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_urlDownloadToFileWOriginal(callerPointer, urlPointer, fileNamePointer, reservedValue, callbackPointer);
            }, [&](HRESULT resultValue, const ApiCallDuration& duration, DWORD, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"url=");
            AppendWideText(detailBuffer, urlPointer);
            AppendWideText(detailBuffer, L" file=");
            AppendWideText(detailBuffer, fileNamePointer);
            AppendWideText(detailBuffer, L" end=1");
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Urlmon", L"URLDownloadToFileW", resultValue, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        HRESULT WINAPI HookedURLDownloadToFileA(LPUNKNOWN callerPointer, LPCSTR urlPointer, LPCSTR fileNamePointer, DWORD reservedValue, LPBINDSTATUSCALLBACK callbackPointer)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_urlDownloadToFileAOriginal(callerPointer, urlPointer, fileNamePointer, reservedValue, callbackPointer);
            }, [&](HRESULT resultValue, const ApiCallDuration& duration, DWORD, int) {
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"url=");
            AppendAnsiText(detailBuffer, urlPointer);
            AppendWideText(detailBuffer, L" file=");
            AppendAnsiText(detailBuffer, fileNamePointer);
            AppendWideText(detailBuffer, L" end=1");
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network, L"Urlmon", L"URLDownloadToFileA", resultValue, detailBuffer, true, ApiReturnBits(resultValue), duration);
            });
        }

        // HookedCryptoLifecycle 作用：记录密钥导入/导出/销毁以及 CNG 密钥创建导入销毁；不记录密钥内容。










        void WINAPI HookedCoUninitialize()
        {
            ObserveCallbackBoundary([] {}, [&] { g_coUninitializeOriginal(); },
            [&](const ApiCallDuration& duration, DWORD, int) {
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Com, L"Ole32", L"CoUninitialize", 0, L"", false, 0, duration);
            });
        }

        // HookedThirdBatchProcess 作用：
        // - 输入：注入扩展、同步对象、环境变量、DLL 搜索路径和 User32 hook 参数；
        // - 处理：继续沿用“先调用原函数，再记录结果并恢复错误码”的 APIMonitor 旧模式；
        // - 返回：保持各 WinAPI 原始返回语义。


        BOOLEAN WINAPI HookedCreateSymbolicLinkW(LPCWSTR linkPointer, LPCWSTR targetPointer, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_createSymbolicLinkWOriginal(linkPointer, targetPointer, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const BOOLEAN resultValue = g_createSymbolicLinkWOriginal(linkPointer, targetPointer, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailW(detailBuffer, linkPointer, targetPointer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CreateSymbolicLinkW", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        BOOLEAN WINAPI HookedCreateSymbolicLinkA(LPCSTR linkPointer, LPCSTR targetPointer, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_createSymbolicLinkAOriginal(linkPointer, targetPointer, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const BOOLEAN resultValue = g_createSymbolicLinkAOriginal(linkPointer, targetPointer, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildTwoPathDetailA(detailBuffer, linkPointer, targetPointer, flagsValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"CreateSymbolicLinkA", resultValue != FALSE ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        DWORD WINAPI HookedGetFinalPathNameByHandleW(HANDLE fileHandle, LPWSTR filePathPointer, DWORD filePathSize, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getFinalPathNameByHandleWOriginal(fileHandle, filePathPointer, filePathSize, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getFinalPathNameByHandleWOriginal(fileHandle, filePathPointer, filePathSize, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"file=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
            AppendWideText(detailBuffer, L" path=");
            if (resultValue != 0 && resultValue < filePathSize) { AppendWideText(detailBuffer, filePathPointer, resultValue); }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"GetFinalPathNameByHandleW", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        DWORD WINAPI HookedGetFinalPathNameByHandleA(HANDLE fileHandle, LPSTR filePathPointer, DWORD filePathSize, DWORD flagsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getFinalPathNameByHandleAOriginal(fileHandle, filePathPointer, filePathSize, flagsValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getFinalPathNameByHandleAOriginal(fileHandle, filePathPointer, filePathSize, flagsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"file=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(fileHandle));
            AppendWideText(detailBuffer, L" flags=");
            AppendHexText(detailBuffer, flagsValue);
            AppendWideText(detailBuffer, L" path=");
            if (resultValue != 0 && resultValue < filePathSize) { AppendAnsiText(detailBuffer, filePathPointer, resultValue); }
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"GetFinalPathNameByHandleA", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }






















        DWORD WINAPI HookedWaitForSingleObject(HANDLE handleValue, DWORD millisecondsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_waitForSingleObjectOriginal(handleValue, millisecondsValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_waitForSingleObjectOriginal(handleValue, millisecondsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"handle=");
            AppendHexText(detailBuffer, reinterpret_cast<std::uint64_t>(handleValue));
            AppendWideText(detailBuffer, L" timeout=");
            AppendUnsignedText(detailBuffer, millisecondsValue);
            AppendWideText(detailBuffer, L" result=");
            AppendHexText(detailBuffer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"WaitForSingleObject", resultValue != WAIT_FAILED ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        DWORD WINAPI HookedWaitForMultipleObjects(DWORD countValue, const HANDLE* handlesPointer, BOOL waitAll, DWORD millisecondsValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_waitForMultipleObjectsOriginal(countValue, handlesPointer, waitAll, millisecondsValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_waitForMultipleObjectsOriginal(countValue, handlesPointer, waitAll, millisecondsValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"count=");
            AppendUnsignedText(detailBuffer, countValue);
            AppendWideText(detailBuffer, L" waitAll=");
            AppendUnsignedText(detailBuffer, waitAll != FALSE ? 1ULL : 0ULL);
            AppendWideText(detailBuffer, L" timeout=");
            AppendUnsignedText(detailBuffer, millisecondsValue);
            AppendWideText(detailBuffer, L" result=");
            AppendHexText(detailBuffer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Thread, L"KernelBase", L"WaitForMultipleObjects", resultValue != WAIT_FAILED ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }





        DWORD WINAPI HookedGetEnvironmentVariableW(LPCWSTR namePointer, LPWSTR bufferPointer, DWORD sizeValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getEnvironmentVariableWOriginal(namePointer, bufferPointer, sizeValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getEnvironmentVariableWOriginal(namePointer, bufferPointer, sizeValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"name=");
            AppendWideText(detailBuffer, namePointer);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, sizeValue);
            AppendWideText(detailBuffer, L" resultLen=");
            AppendUnsignedText(detailBuffer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"GetEnvironmentVariableW", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        DWORD WINAPI HookedGetEnvironmentVariableA(LPCSTR namePointer, LPSTR bufferPointer, DWORD sizeValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_getEnvironmentVariableAOriginal(namePointer, bufferPointer, sizeValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_getEnvironmentVariableAOriginal(namePointer, bufferPointer, sizeValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"name=");
            AppendAnsiText(detailBuffer, namePointer);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, sizeValue);
            AppendWideText(detailBuffer, L" resultLen=");
            AppendUnsignedText(detailBuffer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"GetEnvironmentVariableA", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }



        DWORD WINAPI HookedExpandEnvironmentStringsW(LPCWSTR sourcePointer, LPWSTR destinationPointer, DWORD sizeValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_expandEnvironmentStringsWOriginal(sourcePointer, destinationPointer, sizeValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_expandEnvironmentStringsWOriginal(sourcePointer, destinationPointer, sizeValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"src=");
            AppendWideText(detailBuffer, sourcePointer);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, sizeValue);
            AppendWideText(detailBuffer, L" resultLen=");
            AppendUnsignedText(detailBuffer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"ExpandEnvironmentStringsW", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }

        DWORD WINAPI HookedExpandEnvironmentStringsA(LPCSTR sourcePointer, LPSTR destinationPointer, DWORD sizeValue)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_expandEnvironmentStringsAOriginal(sourcePointer, destinationPointer, sizeValue); }
            const auto callClock = BeginApiCallClock();
            const DWORD resultValue = g_expandEnvironmentStringsAOriginal(sourcePointer, destinationPointer, sizeValue);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"src=");
            AppendAnsiText(detailBuffer, sourcePointer);
            AppendWideText(detailBuffer, L" size=");
            AppendUnsignedText(detailBuffer, sizeValue);
            AppendWideText(detailBuffer, L" resultLen=");
            AppendUnsignedText(detailBuffer, resultValue);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"KernelBase", L"ExpandEnvironmentStringsA", resultValue != 0 ? 0 : lastError, detailBuffer, true, ApiReturnBits(resultValue), duration);
            WriteHookLastError(lastError);
            return resultValue;
        }












        // HookedFourthBatchDiscovery 作用：
        // - 输入：PSAPI 进程/模块枚举、User32 窗口发现、GDI 屏幕采集和剪贴板参数；
        // - 处理：记录侦察、桌面交互和截屏/剪贴板访问行为，不复制敏感缓冲区内容；
        // - 返回：保持原始 WinAPI 返回值，并恢复 LastError。






















        // 剪贴板 8 个 Win32 平导出 hook（含本段原有的 5 个）与 2 个 OLE 平导出 hook
        // 的函数体、原函数指针、InlineHookRecord 全部迁移到 hook/ClipboardGuardHook.cpp——
        // 那五个需要在调用前先判定策略、按需短路原函数，不再适合复用
        // APIMON_SIMPLE_BOOL_HOOK/APIMON_SIMPLE_HANDLE_HOOK 这两个"无条件调用原函数
        // 再上报"的宏。g_bindings[] 里对应条目见下方 Clipboard 分类。

        // HookedFourthBatchTelemetry 作用：
        // - 输入：ETW session/provider/trace 句柄与控制参数；
        // - 处理：记录用户态事件跟踪启停、provider 注册和事件写入入口；
        // - 返回：保持 ETW 原始 ULONG 状态码，ERROR_SUCCESS 为成功。






        TRACEHANDLE WINAPI HookedOpenTraceW(PEVENT_TRACE_LOGFILEW logFilePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_openTraceWOriginal(logFilePointer); }
            const auto callClock = BeginApiCallClock();
            const TRACEHANDLE traceHandle = g_openTraceWOriginal(logFilePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"logfile=");
            AppendWideText(detailBuffer, logFilePointer != nullptr ? logFilePointer->LogFileName : nullptr);
            AppendWideText(detailBuffer, L" logger=");
            AppendWideText(detailBuffer, logFilePointer != nullptr ? logFilePointer->LoggerName : nullptr);
            AppendWideText(detailBuffer, L" trace=");
            AppendHexText(detailBuffer, traceHandle);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Advapi32", L"OpenTraceW", traceHandle != INVALID_PROCESSTRACE_HANDLE ? 0 : lastError, detailBuffer, true, ApiReturnBits(traceHandle), duration);
            WriteHookLastError(lastError);
            return traceHandle;
        }

        TRACEHANDLE WINAPI HookedOpenTraceA(PEVENT_TRACE_LOGFILEA logFilePointer)
        {
            ScopedHookGuard guardValue;
            if (guardValue.bypass()) { return g_openTraceAOriginal(logFilePointer); }
            const auto callClock = BeginApiCallClock();
            const TRACEHANDLE traceHandle = g_openTraceAOriginal(logFilePointer);
            const auto duration = EndApiCallClock(callClock);
            const DWORD lastError = ReadHookLastError();
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            AppendWideText(detailBuffer, L"logfile=");
            AppendAnsiText(detailBuffer, logFilePointer != nullptr ? logFilePointer->LogFileName : nullptr);
            AppendWideText(detailBuffer, L" logger=");
            AppendAnsiText(detailBuffer, logFilePointer != nullptr ? logFilePointer->LoggerName : nullptr);
            AppendWideText(detailBuffer, L" trace=");
            AppendHexText(detailBuffer, traceHandle);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Process, L"Advapi32", L"OpenTraceA", traceHandle != INVALID_PROCESSTRACE_HANDLE ? 0 : lastError, detailBuffer, true, ApiReturnBits(traceHandle), duration);
            WriteHookLastError(lastError);
            return traceHandle;
        }







        // HookedFourthBatchTrustCrypto 作用：记录签名/证书/DPAPI 和 CNG Key Storage 入口；不记录密钥或明文内容。






















        // HookedFourthBatchRpcNative 作用：
        // - 输入：RPC endpoint/binding 枚举参数和 ntdll token/object/sync/query 参数；
        // - 处理：补齐 RPC 发现面与 native 层对象/令牌/同步调用面；
        // - 返回：保持 RPC_STATUS 或 NTSTATUS 原始语义。
























        // HookedFifthBatchSecurity 作用：
        // - 输入：登录、令牌、凭据、LSA 和 EventLog 参数；
        // - 处理：补齐账号认证、凭据访问、本机安全策略枚举和日志读写行为面，不记录密码/凭据内容；
        // - 返回：保持 Win32 BOOL/HANDLE 或 NTSTATUS 原始语义。




































        // HookedFifthBatchInventory 作用：
        // - 输入：NetAPI、IP Helper、WTS、Job Object 和 SSPI/Secur32 参数；
        // - 处理：补齐域/共享/会话枚举、网络连接表枚举、终端会话枚举、进程 Job 控制和认证上下文行为；
        // - 返回：保持各 API 原始状态码、BOOL、HANDLE 或 void 语义。













































        // HookedSixthBatchEnumerationPathsNetwork 作用：
        // - 输入：Toolhelp 枚举、进程镜像查询、路径解析/临时文件、管道/邮槽、Winsock 扩展和 HTTP 查询参数；
        // - 处理：补齐进程/线程/堆侦察、路径落点、IPC 创建、socket 配置和 HTTP 元数据访问面；
        // - 返回：保持各 API 原始返回值，必要时恢复 LastError/WSAError。





























































        // HookedSixthBatchNativeObjectSync 作用：
        // - 输入：ntdll 对象目录、符号链接和 semaphore 原生对象参数；
        // - 处理：补齐 Win32 同步/路径枚举背后的 Object Manager 层访问与命名对象解析行为；
        // - 返回：保持各 API 原始 NTSTATUS，并将对象名、访问掩码、计数和输出句柄写入事件详情。









        // HookBinding g_bindings：
        // - 输入：静态白名单中的模块/导出名/分类和 Hooked wrapper 元数据；
        // - 处理：InstallConfiguredHooks 遍历该表安装 inline hook，LoadLibrary/LdrLoadDll 后会重试延迟模块；
        // - 返回：本表本身无返回值，是所有已支持 API 覆盖面的权威来源。
        #include "ApiCaptureFormatters.inc"
        #include "ApiWindowCaptureFormatters.inc"
        #include "ApiMemoryThreadCaptureFormatters.inc"
        #include "ApiServiceSecurityCaptureFormatters.inc"
        #include "ApiWindowExtraCaptureFormatters.inc"
        #include "ApiMemoryThreadExtraCaptureFormatters.inc"
        #include "ApiServiceSecurityExtraCaptureFormatters.inc"
        #include "ApiGuiObjectCaptureFormatters.inc"
        #include "ApiGuiDrawingCaptureFormatters.inc"
        // MapViewOfFile原签名；输入节句柄/访问/偏移/长度，输出原返回指针和LastError，内层NtMap由guard旁路。
        LPVOID WINAPI HookedMapViewOfFile(HANDLE mappingHandle, DWORD desiredAccess, DWORD offsetHigh,
            DWORD offsetLow, SIZE_T bytesToMap)
        {
            const DWORD entryError = ReadHookLastError(); // 原调用接收的错误状态。
            ScopedHookGuard guardValue; // 全次包装只保留最外层原调用及一次交接。
            if (guardValue.bypass())
            {
                WriteHookLastError(entryError);
                return g_mapViewOfFileOriginal(mappingHandle, desiredAccess, offsetHigh, offsetLow, bytesToMap);
            }
            PVOID requestedBase = nullptr; // 本API没有基址请求，保留明确零值。
            LARGE_INTEGER offset{}; // 合并高低偏移的原始64位位模式。
            offset.QuadPart = static_cast<LONGLONG>((static_cast<std::uint64_t>(offsetHigh) << 32) | offsetLow);
            const HANDLE process = GetCurrentProcess(); // 原映射属于当前进程，不接受外部PID替换。
            ApiSectionMapObservation observation(mappingHandle, process, &requestedBase, &bytesToMap, &offset, 0);
            const auto clock = BeginApiCallClock(); // 只计原API，不包含返回后的交接等待。
            observation.MarkEntry();
            WriteHookLastError(entryError);
            LPVOID result = g_mapViewOfFileOriginal(mappingHandle, desiredAccess, offsetHigh, offsetLow, bytesToMap); // 原调用仅一次。
            const DWORD savedError = ReadHookLastError(); // 在计时、格式化、查询前冻结原错误。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(clock); // 原调用耗时。
            PrepareWin32MappedExecution(observation, process, result, bytesToMap);
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{}; // 保留原访问参数摘要。
            CaptureMapViewOfFile(detail, mappingHandle, desiredAccess, offsetHigh, offsetLow, bytesToMap, result);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"MapViewOfFile",
                result ? 0 : savedError, detail, true, ApiReturnBits(result), duration);
            WriteHookLastError(savedError);
            return result;
        }

        // MapViewOfFileEx保留指定基址和全部原参数；成功后按真实返回视图交接，不把请求hint当成输出。
        LPVOID WINAPI HookedMapViewOfFileEx(HANDLE mappingHandle, DWORD desiredAccess, DWORD offsetHigh,
            DWORD offsetLow, SIZE_T bytesToMap, LPVOID baseAddress)
        {
            const DWORD entryError = ReadHookLastError(); // 原入口错误状态，观察之后恢复。
            ScopedHookGuard guardValue; // 阻止内部MapView/NtMap重复观察。
            if (guardValue.bypass())
            {
                WriteHookLastError(entryError);
                return g_mapViewOfFileExOriginal(mappingHandle, desiredAccess, offsetHigh, offsetLow, bytesToMap, baseAddress);
            }
            LARGE_INTEGER offset{}; // 原节偏移位模式，不读取节对象内容。
            offset.QuadPart = static_cast<LONGLONG>((static_cast<std::uint64_t>(offsetHigh) << 32) | offsetLow);
            const HANDLE process = GetCurrentProcess(); // 本API固定当前进程。
            ApiSectionMapObservation observation(mappingHandle, process, &baseAddress, &bytesToMap, &offset, 0);
            const auto clock = BeginApiCallClock(); // 同步交接不计入原调用耗时。
            observation.MarkEntry();
            WriteHookLastError(entryError);
            LPVOID result = g_mapViewOfFileExOriginal(mappingHandle, desiredAccess, offsetHigh, offsetLow, bytesToMap, baseAddress); // 原参数仅转发一次。
            const DWORD savedError = ReadHookLastError(); // 原返回错误不能被后续查询覆盖。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(clock); // 原调用时间区间。
            PrepareWin32MappedExecution(observation, process, result, bytesToMap);
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{}; // 保留原访问/hint及返回基址摘要。
            CaptureMapViewOfFileEx(detail, mappingHandle, desiredAccess, offsetHigh, offsetLow, bytesToMap, baseAddress, result);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"MapViewOfFileEx",
                result ? 0 : savedError, detail, true, ApiReturnBits(result), duration);
            WriteHookLastError(savedError);
            return result;
        }

        // MapViewOfFile3输入原目标句柄及扩展参数；process为空表示当前进程，原调用仍接收原值。
        PVOID WINAPI HookedMapViewOfFile3(HANDLE mapping, HANDLE process, PVOID base, ULONG64 offset,
            SIZE_T size, ULONG allocation, ULONG protection, MEM_EXTENDED_PARAMETER* parameters, ULONG count)
        {
            const DWORD entryError = ReadHookLastError(); // 观察前保存原错误。
            ScopedHookGuard guardValue; // 不让内层NtMap重复发包或交接。
            if (guardValue.bypass())
            {
                WriteHookLastError(entryError);
                return g_mapViewOfFile3Original(mapping, process, base, offset, size, allocation, protection, parameters, count);
            }
            const HANDLE target = process ? process : GetCurrentProcess(); // 只为原API规定的空句柄语义归一化观察目标。
            LARGE_INTEGER sectionOffset{}; // 原节偏移位模式。
            sectionOffset.QuadPart = static_cast<LONGLONG>(offset);
            ApiSectionMapObservation observation(mapping, target, &base, &size, &sectionOffset, protection);
            const auto clock = BeginApiCallClock(); // 原调用计时，不包含保护交接。
            observation.MarkEntry();
            WriteHookLastError(entryError);
            PVOID result = g_mapViewOfFile3Original(mapping, process, base, offset, size, allocation, protection, parameters, count); // 全部原参数仅调用一次。
            const DWORD savedError = ReadHookLastError(); // 先保存原错误再查询成功视图。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(clock); // 原调用耗时。
            PrepareWin32MappedExecution(observation, target, result, size);
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{}; // 原参数摘要不解引用扩展参数数组。
            CaptureMapViewOfFile3(detail, mapping, process, base, offset, size, allocation, protection, parameters, count, result);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"MapViewOfFile3",
                result ? 0 : savedError, detail, true, ApiReturnBits(result), duration);
            WriteHookLastError(savedError);
            return result;
        }

        // MapViewOfFileFromApp保留ULONG访问及ULONG64偏移签名；当前进程成功视图沿相同强身份扫描。
        PVOID WINAPI HookedMapViewOfFileFromApp(HANDLE mapping, ULONG access, ULONG64 offset, SIZE_T size)
        {
            const DWORD entryError = ReadHookLastError(); // 原API入口错误。
            ScopedHookGuard guardValue; // 当前外层独占本次业务观察。
            if (guardValue.bypass())
            {
                WriteHookLastError(entryError);
                return g_mapViewOfFileFromAppOriginal(mapping, access, offset, size);
            }
            const HANDLE process = GetCurrentProcess(); // 原API固定当前进程映射。
            PVOID base = nullptr; // 无显式基址参数，记录原请求零值。
            LARGE_INTEGER sectionOffset{}; // 节偏移完整位模式。
            sectionOffset.QuadPart = static_cast<LONGLONG>(offset);
            ApiSectionMapObservation observation(mapping, process, &base, &size, &sectionOffset, 0);
            const auto clock = BeginApiCallClock(); // 原调用计时。
            observation.MarkEntry();
            WriteHookLastError(entryError);
            PVOID result = g_mapViewOfFileFromAppOriginal(mapping, access, offset, size); // 原调用仅一次。
            const DWORD savedError = ReadHookLastError(); // 返回错误在后续观察前冻结。
            observation.MarkReturn();
            const auto duration = EndApiCallClock(clock); // 同步交接不占用API耗时。
            PrepareWin32MappedExecution(observation, process, result, size);
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{}; // 原访问、偏移及长度摘要。
            CaptureMapViewOfFileFromApp(detail, mapping, access, offset, size, result);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Memory, L"KernelBase", L"MapViewOfFileFromApp",
                result ? 0 : savedError, detail, true, ApiReturnBits(result), duration);
            WriteHookLastError(savedError);
            return result;
        }

#include "ApiMonitorWrappers.inc"
#include "ApiMonitorBindings.inc"

        bool StartsWithWide(const std::wstring& textValue, const std::wstring& prefixValue)
        {
            return textValue.size() >= prefixValue.size()
                && std::equal(prefixValue.begin(), prefixValue.end(), textValue.begin());
        }

        bool IsStrongTypedExport(const std::wstring& moduleName, const std::string& procName)
        {
            // Binding identities never change. Normalize the 641 definitions
            // once, instead of rebuilding all their keys for every Raw export.
            // Keep the immutable index through DLL teardown like the bindings.
            static const auto* const keys = [] {
                auto index = std::make_unique<std::unordered_set<std::wstring>>();
                index->reserve(std::size(g_bindings));
                for (const auto& binding : g_bindings)
                    if (binding.moduleName && binding.procName)
                        index->insert(MakeRawHookKey(binding.moduleName, binding.procName));
                return index.release();
            }();
            return keys->count(MakeRawHookKey(moduleName, procName)) != 0;
        }

        bool IsUnsafeRawFallbackModule(const std::wstring& moduleName)
        {
            // IsUnsafeRawFallbackModule 作用：
            // - 输入：Raw Fallback 配置中的模块名；
            // - 处理：识别不适合通用 ABI 兜底 hook 的底层模块；
            // - 返回：true 表示 Raw 枚举应跳过该模块，强类型 hook 和精确 Fake Success 不受影响。
            // - 原因：ntdll 导出包含 syscall、loader、运行时和内部调度面；即使排除 Nt/Rtl/Ldr 前缀，
            //   剩余导出仍可能在 CRT/loader/异常处理路径被高频调用，通用 Raw trampoline 风险过高。
            return NormalizeModuleNameForMatch(moduleName) == L"ntdll";
        }

        // 输入已转换并小写化的导出名及原规则；返回精确或尾随*前缀匹配，不分配字符串。
        bool MatchesRawDenyPattern(const std::wstring& lowerProcName, const std::wstring& patternText)
        {
            if (lowerProcName.empty() || patternText.empty())
            {
                return false;
            }

            const bool prefix = patternText.back() == L'*'; // 仅尾部一个*沿用原前缀语义。
            const auto length = patternText.size() - (prefix ? 1 : 0); // 不把*单独解释为全匹配。
            if (!length || lowerProcName.size() < length || (!prefix && lowerProcName.size() != length))
            {
                return false;
            }
            // 名称已在调用者转换一次；规则直接比较小写字符，不逐规则复制名称和正文。
            return std::equal(patternText.begin(), patternText.begin() + length, lowerProcName.begin(),
                [](wchar_t pattern, wchar_t name) {
                    return static_cast<wchar_t>(::towlower(pattern)) == name;
                });
        }

        std::vector<std::wstring> SplitRawDenyPatternText(const wchar_t* const patternText)
        {
            // SplitRawDenyPatternText 作用：
            // - 输入：共享协议中的内置 Raw 黑名单文本；
            // - 处理：按分号、逗号或换行拆分，并去掉每项首尾空白；
            // - 返回：可供 MatchesRawDenyPattern 逐项匹配的规则列表。
            std::vector<std::wstring> patternList;
            if (patternText == nullptr || patternText[0] == L'\0')
            {
                return patternList;
            }

            std::wstring currentPattern;
            const auto flushPattern = [&patternList, &currentPattern]() {
                const auto firstIt = std::find_if_not(
                    currentPattern.begin(),
                    currentPattern.end(),
                    [](const wchar_t ch) { return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n'; });
                const auto lastIt = std::find_if_not(
                    currentPattern.rbegin(),
                    currentPattern.rend(),
                    [](const wchar_t ch) { return ch == L' ' || ch == L'\t' || ch == L'\r' || ch == L'\n'; }).base();
                if (firstIt < lastIt)
                {
                    patternList.emplace_back(firstIt, lastIt);
                }
                currentPattern.clear();
            };

            for (const wchar_t ch : std::wstring(patternText))
            {
                if (ch == L';' || ch == L',' || ch == L'\r' || ch == L'\n')
                {
                    flushPattern();
                    continue;
                }
                currentPattern.push_back(ch);
            }
            flushPattern();
            return patternList;
        }

        const std::vector<std::wstring>& DefaultRawDenyPatterns()
        {
            // DefaultRawDenyPatterns 作用：
            // - 输入：无；
            // - 处理：懒加载共享默认黑名单，避免每次枚举导出都重复拆分字符串；
            // - 返回：进程内只读规则列表，调用方不得修改。
            static const std::vector<std::wstring> defaultPatternList =
                SplitRawDenyPatternText(ks::winapi_monitor::kDefaultRawHookDenyList);
            return defaultPatternList;
        }

        bool IsRawDeniedByConfig(const std::string& procName)
        {
            const MonitorConfig& configValue = ActiveConfig();
            // 同一个导出只经过一次CP_ACP转换，用户规则及默认规则共用原名称值。
            // 不跨导出、安装批次或会话缓存策略，关闭默认规则后仍即时使用用户列表。
            const auto lowerProcName = ToLowerWide(AnsiToWide(procName.c_str()));
            if (configValue.rawUseDefaultDenyList)
            {
                for (const std::wstring& patternText : DefaultRawDenyPatterns())
                {
                    if (MatchesRawDenyPattern(lowerProcName, patternText))
                    {
                        return true;
                    }
                }
            }

            // 用户额外黑名单始终生效：
            // - 默认黑名单可以被用户关闭；
            // - 下方自定义规则仍然用于兜底 Raw Hook，便于临时压制某个目标进程的噪声 API。
            for (const std::wstring& patternText : configValue.rawDenyList)
            {
                if (MatchesRawDenyPattern(lowerProcName, patternText))
                {
                    return true;
                }
            }
            return false;
        }

        struct RawProviderReference
        {
            HMODULE module = nullptr;
            explicit RawProviderReference(const void* address)
            {
                // Ordinary loader reference, not PIN: policy inspection alone
                // must not change the provider's eventual FreeLibrary lifetime.
                HMODULE borrowed = nullptr;
                if (::GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
                    reinterpret_cast<LPCWSTR>(address), &borrowed)) module = borrowed;
            }
            ~RawProviderReference() { if (module) (void)::FreeLibrary(module); }
            RawProviderReference(RawProviderReference&& other) noexcept
                : module(std::exchange(other.module, nullptr)) {}
            RawProviderReference(const RawProviderReference&) = delete;
            RawProviderReference& operator=(const RawProviderReference&) = delete;
        };

        // This index belongs to one installation/retry pass. Never cache a bare
        // target across module discovery or sessions. Add all exclusions before
        // looking up aliases, so export/module enumeration order cannot admit one.
        struct RawExcludedTargets
        {
            struct Origin { std::uintptr_t module; std::string api; };
            std::map<std::uintptr_t, Origin> targets;
            std::map<HMODULE, RawProviderReference> providerReferences;
            // 同一安装批次已由配置目录PIN的模块只枚举一次；发现阶段复用名称，
            // 不跨批次保留导出或解析地址，策略关闭时仍由原发现入口正常枚举。
            std::map<HMODULE, std::vector<std::string>> configuredExports;

            HMODULE HoldProvider(void* target)
            {
                MEMORY_BASIC_INFORMATION memory{};
                if (!target || !::VirtualQuery(target, &memory, sizeof(memory)) || memory.Type != MEM_IMAGE)
                    return nullptr;
                const auto existing = providerReferences.find(static_cast<HMODULE>(memory.AllocationBase));
                // 已有普通loader引用使该映像在整个批次内有效；同模块其它导出无需
                // 再执行GetModuleHandleEx/FreeLibrary。未持有时仍沿原API核验并取得引用。
                if (existing != providerReferences.end()) return existing->first;
                RawProviderReference reference(target);
                const auto module = reference.module;
                if (module) providerReferences.try_emplace(module, std::move(reference));
                return module;
            }

            void Add(std::uintptr_t target, std::uintptr_t module, const std::string& api)
            {
                if (!target || !IsRawDeniedByConfig(api)) return;
                const auto found = targets.find(target);
                if (found == targets.end()) targets.emplace(target, Origin{module, api});
                else if (module < found->second.module || (module == found->second.module && api < found->second.api))
                    found->second = Origin{module, api}; // stable reason even if aliases enumerate in reverse order
            }

            std::wstring Reason(std::uintptr_t target) const
            {
                const auto found = targets.find(target);
                if (found == targets.end()) return {};
                wchar_t coordinates[112]{};
                swprintf_s(coordinates, L"Raw alias resolves to excluded export; target=%p module=%p api=",
                    reinterpret_cast<void*>(target), reinterpret_cast<void*>(found->second.module));
                return coordinates + AnsiToWide(found->second.api.c_str());
            }
        };

        bool ExportNameLooksHookable(const std::string& procName)
        {
            if (procName.empty())
            {
                return false;
            }
            if (procName[0] == '?' || procName[0] == '_')
            {
                return false;
            }
            for (const unsigned char ch : procName)
            {
                if (ch < 0x20 || ch >= 0x7F)
                {
                    return false;
                }
            }
            return true;
        }

        ks::winapi_monitor::EventCategory InferRawHookCategory(const std::wstring& moduleName, const std::string& procName)
        {
            const std::wstring moduleLower = ToLowerWide(moduleName);
            const std::string procLower = ToLowerAnsi(procName);
            // Graphics has an explicit opt-in category. Resolve known graphics
            // providers before the legacy name guesses (e.g. GetFontFileData
            // must not become a file API, nor SetBkColor a process API).
            std::wstring provider = moduleLower;
            const auto separator = provider.find_last_of(L"\\/");
            if (separator != std::wstring::npos) provider.erase(0, separator + 1);
            if (provider.find(L'.') == std::wstring::npos) provider += L".dll";
            static const std::unordered_set<std::wstring> graphicsProviders{
                L"gdi32.dll", L"gdi32full.dll", L"gdiplus.dll", L"msimg32.dll", L"opengl32.dll",
                L"dwmapi.dll", L"d2d1.dll", L"dwrite.dll", L"dxgi.dll", L"d3d9.dll", L"d3d10.dll",
                L"d3d10_1.dll", L"d3d11.dll", L"d3d12.dll", L"uxtheme.dll", L"usp10.dll"};
            static const std::unordered_set<std::string> userDrawingExports{
                "beginpaint", "endpaint", "getdc", "getdcex", "getwindowdc", "releasedc", "windowfromdc",
                "getsyscolor", "getsyscolorbrush", "drawtexta", "drawtextw", "drawtextexa", "drawtextexw",
                "fillrect", "framerect", "invertrect", "drawedge", "drawframecontrol", "drawstatea", "drawstatew",
                "drawicon", "drawiconex", "drawanimatedrects", "paintdesktop", "getupdaterect", "getupdatergn",
                "excludeupdatergn", "invalidaterect", "validaterect", "invalidatergn", "validatergn",
                "redrawwindow", "updatewindow", "printwindow"};
            if (graphicsProviders.count(provider)
                || (provider == L"user32.dll" && userDrawingExports.count(procLower))
                || (provider == L"win32u.dll" && procLower.rfind("ntgdi", 0) == 0))
                return ks::winapi_monitor::EventCategory::Gui;
            if (moduleLower == L"ws2_32.dll" || moduleLower == L"wininet.dll" || moduleLower == L"winhttp.dll"
                || moduleLower == L"iphlpapi.dll" || moduleLower == L"dnsapi.dll" || moduleLower == L"netapi32.dll"
                || moduleLower == L"urlmon.dll" || moduleLower == L"wldap32.dll")
            {
                return ks::winapi_monitor::EventCategory::Network;
            }
            if (procLower.rfind("reg", 0) == 0 || procLower.find("key") != std::string::npos)
            {
                return ks::winapi_monitor::EventCategory::Registry;
            }
            if (procLower.find("file") != std::string::npos || procLower.find("directory") != std::string::npos
                || procLower.find("path") != std::string::npos || procLower.find("pipe") != std::string::npos)
            {
                return ks::winapi_monitor::EventCategory::File;
            }
            if (procLower.find("library") != std::string::npos || procLower.find("module") != std::string::npos
                || procLower.rfind("ldr", 0) == 0)
            {
                return ks::winapi_monitor::EventCategory::Loader;
            }
            return ks::winapi_monitor::EventCategory::Process;
        }



        // 安装取消谓词由原安装/补装作用域调用，无输入；返回本次会话是否应停止。
        // 内存停止请求立即生效；磁盘标记每线程最多每50ms检查一次，避免每个绑定的
        // 安装检查都生成文件ETW事件。外部标记检查仍比原worker的250ms轮询更及时。
        bool HookSessionStopping()
        {
            if (StopRequested())
            {
                return true;
            }

            constexpr ULONGLONG probeIntervalMs = 50; // 同一安装线程的磁盘查询最小间隔。
            thread_local ULONGLONG lastProbeAt = 0; // 仅缓存上次查询时刻，不缓存跨会话停止结论。
            const auto now = ::GetTickCount64(); // 单调时钟只决定查询频率，不参与事件时间。
            if (lastProbeAt != 0 && now - lastProbeAt < probeIntervalMs)
            {
                return false;
            }
            lastProbeAt = now;
            if (IsStopFlagPresent(ActiveConfig()))
            {
                RequestStop();
                return true;
            }
            return false;
        }

        RawExcludedTargets CollectRawExcludedTargets()
        {
            RawExcludedTargets excluded;
            if (!ActiveConfig().rawUseDefaultDenyList && ActiveConfig().rawDenyList.empty()) return excluded;
            std::unordered_set<HMODULE> scanned;
            std::unordered_set<HMODULE> providers;
            const auto native = ::GetModuleHandleW(L"ntdll.dll");
            for (const auto& moduleName : ActiveConfig().rawModuleList)
            {
                if (HookInstallationCancelled()) return excluded;
                const auto module = ::GetModuleHandleW(moduleName.c_str());
                if (!module || module == native || !scanned.insert(module).second) continue;
                auto& exports = excluded.configuredExports[module];
                // Configured Raw modules retain their existing PIN contract.
                if (!EnumerateNamedExports(module, &exports)) {
                    excluded.configuredExports.erase(module);
                    continue;
                }
                for (const auto& api : exports)
                {
                    if (HookInstallationCancelled()) return excluded;
                    auto* target = ResolveInlineHookTarget(reinterpret_cast<void*>(::GetProcAddress(module, api.c_str())));
                    if (!target) continue; // the installer uses the same resolver and retains its real failure
                    const auto provider = excluded.HoldProvider(target);
                    if (!provider) continue;
                    excluded.Add(reinterpret_cast<std::uintptr_t>(target), reinterpret_cast<std::uintptr_t>(module), api);
                    if (provider != native) providers.insert(provider);
                }
            }
            // Only inspect providers of the configured exports, not arbitrary
            // process modules. This also finds GetLastError when raw_modules
            // contains ws2_32 alone and its import jump resolves into KernelBase.
            for (const auto provider : providers)
            {
                if (HookInstallationCancelled()) return excluded;
                if (!scanned.insert(provider).second) continue;
                std::vector<std::string> exports;
                // The index's ordinary references span this read, discovery and
                // all binding attempts; destroying it releases only those loans.
                if (!EnumerateNamedExportsBorrowed(provider, &exports)) continue;
                for (const auto& api : exports)
                {
                    if (HookInstallationCancelled()) return excluded;
                    if (!IsRawDeniedByConfig(api)) continue;
                    auto* target = ResolveInlineHookTarget(reinterpret_cast<void*>(::GetProcAddress(provider, api.c_str())));
                    if (target && excluded.HoldProvider(target))
                        excluded.Add(reinterpret_cast<std::uintptr_t>(target), reinterpret_cast<std::uintptr_t>(provider), api);
                }
            }
            return excluded;
        }

        bool TryInstallRawHookBinding(RawHookBinding& bindingValue, const RawExcludedTargets& excluded)
        {
            const auto module = ::GetModuleHandleW(bindingValue.moduleName.c_str());
            const auto target = bindingValue.hookRecord.installed ? bindingValue.hookRecord.targetAddress
                : module ? ResolveInlineHookTarget(reinterpret_cast<void*>(::GetProcAddress(module, bindingValue.procName.c_str()))) : nullptr;
            bindingValue.rawExclusionReason = excluded.Reason(reinterpret_cast<std::uintptr_t>(target));
            if (IsRawDeniedByConfig(bindingValue.procName) && bindingValue.rawExclusionReason.empty())
                bindingValue.rawExclusionReason = L"export excluded by Raw configuration";
            if (!bindingValue.rawExclusionReason.empty())
            {
                if (bindingValue.hookRecord.installed && !UninstallInlineHook(&bindingValue.hookRecord))
                {
                    // Keep Installed and the actual restore error until a retry
                    // really removes it. Never publish a false RuleExcluded ACK.
                    bindingValue.hookRecord.lastFailure = bindingValue.rawExclusionReason + L"; removal pending: " + bindingValue.hookRecord.lastFailure;
                    return true;
                }
                return false;
            }
            if (!CategoryEnabled(bindingValue.categoryValue)) return bindingValue.hookRecord.installed;
            if (bindingValue.hookRecord.installed || bindingValue.hookRecord.permanentlyDisabled)
            {
                return bindingValue.hookRecord.installed;
            }
            if (bindingValue.entryStubAddress == nullptr)
            {
                bindingValue.entryStubAddress = BuildRawEntryStub(&bindingValue);
                if (bindingValue.entryStubAddress == nullptr)
                {
                    bindingValue.hookRecord.permanentlyDisabled = true;
                    return false;
                }
            }

            std::wstring ignoredErrorText;
            const InlineHookInstallResult installResult = InstallInlineHook(
                bindingValue.moduleName.c_str(),
                bindingValue.procName.c_str(),
                bindingValue.entryStubAddress,
                &bindingValue.hookRecord,
                &bindingValue.originalAddress,
                &ignoredErrorText);
            if (installResult == InlineHookInstallResult::Installed)
            {
                return true;
            }
            if (installResult == InlineHookInstallResult::PermanentFailure)
            {
                bindingValue.hookRecord.permanentlyDisabled = true;
            }
            return false;
        }

        bool InstallFakeSuccessHooks(std::wstring* const detailTextOut)
        {
            // InstallFakeSuccessHooks 作用：
            // - 输入：已由 BuildFakeSuccessRuleIndex 准备好的 Fake Success 规则集合；
            // - 处理：仅在 fake_success_raw_fallback=1 时补装未被强类型表覆盖的精确 module!api 规则；
            // - 返回：至少一条 Fake Success 规则已安装/安装成功时返回 true。
            const MonitorConfig& configValue = ActiveConfig();
            auto& ruleList = FakeSuccessRules();
            if (!configValue.fakeSuccessEnabled || !configValue.fakeSuccessRawFallback || ruleList.empty())
            {
                return false;
            }

            bool installedAny = false;
            for (std::unique_ptr<FakeSuccessRuntimeRule>& rulePointer : ruleList)
            {
                if(HookInstallationCancelled())break;
                if (rulePointer == nullptr)
                {
                    continue;
                }
                installedAny = TryInstallFakeSuccessRule(*rulePointer, std::nullopt, detailTextOut) || installedAny;
            }
            return installedAny;
        }

        bool UninstallFakeSuccessHooks()
        {
            auto& entries = FakeSuccessRules();
            bool removed = true;
            for (auto& entry : entries)
                if (entry) removed = UninstallInlineHook(&entry->hookRecord) && removed;
            if (!removed) return false;
            CaptureRemovedFakeCoverage();
            // Intentionally retain contexts and entry stubs for in-flight calls until process exit.
            for (auto& entry : entries) (void)entry.release();
            entries.clear();
            FakeSuccessRuleMap().clear();
            return true;
        }

        // 仅记录已PIN配置模块的目录是否枚举完整；不保存解析目标或策略借用引用。
        // 活配置在原会话内不可变，新会话／暂停卸钩成功时显式清空。
        struct RawDiscoveryProgress
        {
            using Modules = std::vector<std::pair<std::wstring, HMODULE>>;
            Modules modules;
            bool complete = false;

            bool Reusable(const Modules& loaded) const
            {
                if (!complete || modules != loaded) return false;
                for (const auto& entry : RawBindings())
                    if (entry && !entry->hookRecord.installed && !entry->hookRecord.permanentlyDisabled &&
                        entry->rawExclusionReason.empty() && CategoryEnabled(entry->categoryValue)) return false;
                return true;
            }
        };

        RawDiscoveryProgress& RawDiscoveryState()
        {
            static auto* const state = new RawDiscoveryProgress;
            return *state;
        }

        bool DiscoverRawHookBindingsForLoadedModules(const RawExcludedTargets& excluded)
        {
            const MonitorConfig& configValue = ActiveConfig();
            if (!configValue.enableRawFallback)
            {
                for (const auto& module : configValue.rawModuleList)
                    g_rawCoverageObservations[MakeRawHookKey(module, "*")] = MakeCoverageRow(module.c_str(), L"*", HookKind::Raw,
                        CoverageState::CategoryDisabled, L"Raw monitoring disabled");
                return true;
            }

            bool complete = true;
            constexpr std::size_t kMaxRawExportsPerModule = 768;
            std::vector<std::string> exportNameList;
            for (const std::wstring& moduleName : configValue.rawModuleList)
            {
                if (moduleName.empty())
                {
                    continue;
                }
                const auto moduleKey = MakeRawHookKey(moduleName, "*");
                if (IsUnsafeRawFallbackModule(moduleName))
                {
                    g_rawCoverageObservations[moduleKey] = MakeCoverageRow(moduleName.c_str(), L"*", HookKind::Raw,
                        CoverageState::RuleExcluded, L"module excluded by Raw safety policy");
                    continue;
                }

                HMODULE moduleHandle = ::GetModuleHandleW(moduleName.c_str());
                if (moduleHandle == nullptr)
                {
                    g_rawCoverageObservations[moduleKey] = MakeCoverageRow(moduleName.c_str(), L"*", HookKind::Raw,
                        CoverageState::WaitingModule, L"Raw module not loaded");
                    continue;
                }
                g_rawCoverageObservations.erase(moduleKey);
                const auto catalog = excluded.configuredExports.find(moduleHandle);
                const auto* exportNames = catalog != excluded.configuredExports.end() ? &catalog->second : &exportNameList;
                if (catalog == excluded.configuredExports.end() && !EnumerateNamedExports(moduleHandle, &exportNameList))
                {
                    complete = false; // 读取失败仍需在下轮按同一真实模块重试。
                    continue;
                }

                std::size_t acceptedCount = 0;
                for (const std::string& exportName : *exportNames)
                {
                    const auto observationKey = MakeRawHookKey(moduleName, exportName);
                    const auto observationApi = AnsiToWide(exportName.c_str());
                    if (!ExportNameLooksHookable(exportName)
                        || IsStrongTypedExport(moduleName, exportName)
                        || (configValue.fakeSuccessRawFallback && FindFakeSuccessRule(moduleName, exportName) != nullptr)
                        || IsRawDeniedByConfig(exportName))
                    {
                        g_rawCoverageObservations[observationKey] = MakeCoverageRow(moduleName.c_str(), observationApi.c_str(),
                            HookKind::Raw, CoverageState::RuleExcluded,
                            IsStrongTypedExport(moduleName, exportName) ? L"Strong definition owns this export; see its actual installation state" : L"export excluded by Raw/Fake rules");
                        continue;
                    }
                    const auto rawCategory = InferRawHookCategory(moduleName, exportName);
                    if (!CategoryEnabled(rawCategory))
                    {
                        g_rawCoverageObservations[observationKey] = MakeCoverageRow(moduleName.c_str(), observationApi.c_str(),
                            HookKind::Raw, CoverageState::CategoryDisabled, L"Raw category disabled");
                        continue;
                    }
                    if (IsNativeRuntimeHookTarget(reinterpret_cast<void*>(::GetProcAddress(moduleHandle, exportName.c_str()))))
                    {
                        g_rawCoverageObservations[observationKey] = MakeCoverageRow(moduleName.c_str(), observationApi.c_str(),
                            HookKind::Raw, CoverageState::RuleExcluded, L"Raw target resolves into excluded native runtime (ntdll)");
                        continue;
                    }
                    const auto aliasReason = excluded.Reason(reinterpret_cast<std::uintptr_t>(ResolveInlineHookTarget(
                        reinterpret_cast<void*>(::GetProcAddress(moduleHandle, exportName.c_str())))));
                    if (!aliasReason.empty())
                    {
                        g_rawCoverageObservations[observationKey] = MakeCoverageRow(moduleName.c_str(), observationApi.c_str(),
                            HookKind::Raw, CoverageState::RuleExcluded, aliasReason.c_str());
                        continue;
                    }
                    if (acceptedCount >= kMaxRawExportsPerModule)
                    {
                        complete = false;
                        g_rawCoverageObservations[observationKey] = MakeCoverageRow(moduleName.c_str(), observationApi.c_str(),
                            HookKind::Raw, CoverageState::RetryableFailure, L"waiting for next installation batch");
                        continue;
                    }

                    const std::wstring rawKey = MakeRawHookKey(moduleName, exportName);
                    auto& rawKeySet = RawHookKeys();
                    auto& rawBindingList = RawBindings();
                    if (rawKeySet.find(rawKey) != rawKeySet.end())
                    {
                        continue;
                    }

                    auto bindingPointer = std::make_unique<RawHookBinding>();
                    bindingPointer->moduleName = moduleName;
                    bindingPointer->procName = exportName;
                    bindingPointer->procNameWide = AnsiToWide(exportName.c_str());
                    bindingPointer->categoryValue = rawCategory;
                    bindingPointer->apiId = RuntimeApiId(moduleName.c_str(), bindingPointer->procNameWide.c_str());
                    rawKeySet.insert(rawKey);
                    rawBindingList.push_back(std::move(bindingPointer));
                    ++acceptedCount;
                }
            }
            return complete;
        }

        // 输入为本轮安装耗时的可选接收器；单位毫秒，只作启动诊断，不授予覆盖资格。
        struct RawInstallationTiming
        {
            ULONGLONG exclusionsMs = 0; // 原始导出及别名排除索引耗时。
            ULONGLONG discoveryMs = 0; // 已加载模块的实际导出发现耗时。
            ULONGLONG installationMs = 0; // 原始绑定与跳板准备耗时。
        };

        // 安装和补装共用此入口；timing为空时维持原调用，返回是否存在已安装绑定。
        bool InstallRawFallbackHooks(RawInstallationTiming* timing = nullptr)
        {
            const MonitorConfig& configValue = ActiveConfig();
            if (!configValue.enableRawFallback)
            {
                DiscoverRawHookBindingsForLoadedModules(RawExcludedTargets{});
                return false;
            }

            RawDiscoveryProgress::Modules loadedModules;
            loadedModules.reserve(configValue.rawModuleList.size());
            for (const auto& name : configValue.rawModuleList)
                loadedModules.emplace_back(name, ::GetModuleHandleW(name.c_str()));
            auto& progress = RawDiscoveryState();
            // 初装始终执行；补装仅在目录完整、已PIN模块不变且无可重试绑定时跳过。
            // 新模块、批量导出上限、失败安装以及commit回滚都会恢复原完整扫描。
            if (timing == nullptr && progress.Reusable(loadedModules))
                return std::any_of(RawBindings().begin(), RawBindings().end(), [](const auto& entry) {
                    return entry && entry->hookRecord.installed;
                });
            progress.complete = false;
            const auto exclusionsStarted = ::GetTickCount64(); // 本次索引开始的单调时钟。
            const auto excluded = CollectRawExcludedTargets();
            const auto discoveryStarted = ::GetTickCount64(); // 同时作为上一阶段的结束时点。
            if (timing != nullptr)
            {
                timing->exclusionsMs = discoveryStarted - exclusionsStarted;
            }
            if (HookInstallationCancelled()) return false; // incomplete index must never admit an alias
            const auto discoveryComplete = DiscoverRawHookBindingsForLoadedModules(excluded);

            const auto installationStarted = ::GetTickCount64(); // 发现结束后才计绑定安装。
            if (timing != nullptr)
            {
                timing->discoveryMs = installationStarted - discoveryStarted;
            }

            bool installedAny = false;
            APIMON_DIAG_MARK("raw-begin",RawBindings().size(),0);
#if KSWORD_APIMON_DIAGNOSTICS
            std::size_t diagnosticIndex = 0;
#endif
            for (std::unique_ptr<RawHookBinding>& bindingPointer : RawBindings())
            {
                if(HookInstallationCancelled())break;
                if (bindingPointer == nullptr)
                {
                    continue;
                }
                installedAny = TryInstallRawHookBinding(*bindingPointer, excluded) || installedAny;
#if KSWORD_APIMON_DIAGNOSTICS
                if ((++diagnosticIndex % 256) == 0)
                    APIMON_DIAG_MARK("raw-progress",diagnosticIndex,IsStopFlagPresent(ActiveConfig()) ? 1 : 0);
#endif
            }
            APIMON_DIAG_MARK("raw-end",RawBindings().size(),0);
            if (timing != nullptr)
            {
                timing->installationMs = ::GetTickCount64() - installationStarted;
            }
            if (!HookInstallationCancelled()) {
                progress.modules = std::move(loadedModules);
                progress.complete = discoveryComplete;
            }
            return installedAny;
        }

        bool UninstallRawFallbackHooks()
        {
            auto& entries = RawBindings();
            bool removed = true;
            for (auto& entry : entries)
                if (entry) removed = UninstallInlineHook(&entry->hookRecord) && removed;
            if (!removed) return false;
            CaptureRemovedRawCoverage();
            // Intentionally retain contexts and entry stubs for in-flight calls until process exit.
            for (auto& entry : entries) (void)entry.release();
            entries.clear();
            RawHookKeys().clear();
            RawDiscoveryState() = {}; // 新会话及恢复监控必须重新发现，不能沿用旧安装目录。
            return true;
        }

#include "ApiCoverageReporting.inc"

        void AnnotateCallbackHookCoverage()
        {
            // Installed仅指入口补丁；完整观察初始化失败不得据此声称注册/entry可用。
            static const char* const modern[] = {
                "CreateThreadpoolWork", "SubmitThreadpoolWork", "WaitForThreadpoolWorkCallbacks", "CloseThreadpoolWork",
                "TrySubmitThreadpoolCallback", "CreateThreadpoolTimer", "SetThreadpoolTimer", "SetThreadpoolTimerEx",
                "WaitForThreadpoolTimerCallbacks", "CloseThreadpoolTimer", "CreateThreadpoolWait", "SetThreadpoolWait",
                "SetThreadpoolWaitEx", "WaitForThreadpoolWaitCallbacks", "CloseThreadpoolWait", "CreateThreadpoolIo",
                "StartThreadpoolIo", "CancelThreadpoolIo", "WaitForThreadpoolIoCallbacks", "CloseThreadpoolIo",
                "CreateThreadpoolCleanupGroup", "CloseThreadpoolCleanupGroupMembers", "CloseThreadpoolCleanupGroup"};
            static const char* const legacy[] = {
                "QueueUserWorkItem", "RegisterWaitForSingleObject", "UnregisterWait", "UnregisterWaitEx",
                "CreateTimerQueue", "CreateTimerQueueTimer", "ChangeTimerQueueTimer", "DeleteTimerQueueTimer",
                "DeleteTimerQueue", "DeleteTimerQueueEx"};
            constexpr wchar_t marker[] = L"callback observation Unknown; entry hook only, original passthrough";
            for (auto& binding : g_bindings) {
                if (!binding.hookRecord->installed) continue;
                const auto matches = [&](const auto& names) {
                    return std::any_of(std::begin(names), std::end(names), [&](const char* name) {
                        return std::strcmp(binding.procName, name) == 0;
                    });
                };
                bool gap = false, owned = false;
                if (matches(modern)) {
                    owned = true;
                    gap = !g_threadpoolObservationReady.load(std::memory_order_acquire) ||
                        (std::strcmp(binding.procName, "SetThreadpoolTimerEx") == 0 && !g_threadpoolTimerExReady.load()) ||
                        (std::strcmp(binding.procName, "SetThreadpoolWaitEx") == 0 && !g_threadpoolWaitExReady.load());
                } else if (matches(legacy)) {
                    owned = true;
                    gap = !g_legacyThreadpoolObservationReady.load(std::memory_order_acquire);
                }
                if (!owned) continue;
                if (gap && binding.hookRecord->lastFailure.empty()) binding.hookRecord->lastFailure = marker;
                else if (!gap && binding.hookRecord->lastFailure == marker) binding.hookRecord->lastFailure.clear();
            }
        }

        // RetryPendingHooksUnlocked 作用：
        // - 输入：detailTextOut 可选，用于接收本轮仍无法安装的 Hook 诊断；
        // - 处理：在调用者已经持有 g_hookOperationMutex 时补装尚未安装的可重试 Hook；
        // - 返回：无返回值，调用方可用诊断文本判断本轮是否仍有待重试失败。
        void RetryPendingHooksUnlocked(std::wstring* detailTextOut)
        {
            ScopedHookInstallCancellation cancellation(&HookSessionStopping);
            if(HookInstallationCancelled())return;
            InlineHookInstallBatch batch;
            if (detailTextOut != nullptr)
            {
                detailTextOut->clear();
            }
            for (HookBinding& bindingValue : g_bindings)
            {
                if(HookInstallationCancelled())break;
                (void)TryInstallBinding(bindingValue, detailTextOut);
            }
            (void)InstallFakeSuccessHooks(detailTextOut);
            (void)InstallRawFallbackHooks();
            RetryExtensionHooks();
            PrepareCallbackHookObservers(detailTextOut); // 所有trampoline已准备，入口仍在batch中待启用。
            (void)batch.commit();
            AnnotateCallbackHookCoverage();
            PublishConfiguredCoverage();
        }

        // RetryPendingHooksFromHook 作用：
        // - 输入：无；
        // - Processing: after the LoadLibrary/LdrLoadDll hooked wrapper returns, try to acquire the hook lock.
        // - 返回：无返回值，锁正忙时跳过本轮补装。
        void RetryPendingHooksFromHook()
        {
            const std::unique_lock<std::mutex> lock(g_hookOperationMutex,std::try_to_lock);
            if (lock.owns_lock())
            {
                ScopedInlineHookInternalBypass hookOperationBypassScope;
                try {RetryPendingHooksUnlocked(nullptr);}
                catch (...) {
                    RequestStop();
                    try {SendMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal,L"Agent",L"AgentFailure",
                        ERROR_UNHANDLED_EXCEPTION,L"Hook retry exception; monitoring stop requested.");}catch(...) {}
                }
            }
        }

    }

    bool InstallConfiguredHooks(std::wstring* errorTextOut)
    {
        const std::lock_guard<std::mutex> lock(g_hookOperationMutex);
        ScopedInlineHookInternalBypass hookOperationBypassScope;
        ScopedHookInstallCancellation cancellation(&HookSessionStopping);
        InlineHookInstallBatch batch;
        if (errorTextOut != nullptr)
        {
            errorTextOut->clear();
        }

        bool hasEnabledCategory = false;
        bool installedAny = false;
        std::wstring failureText;
        const auto typedStarted = ::GetTickCount64(); // 原强类型绑定准备的起始时点。
        RawInstallationTiming rawTiming; // 本次安装的原始绑定三个阶段，不跨会话累计。
        g_coverageRemovalInProgress = false;
        g_removedCoverageRows.clear();
        g_rawCoverageObservations.clear();
        BuildFakeSuccessRuleIndex();
        for (HookBinding& bindingValue : g_bindings)
        {
            if(HookInstallationCancelled())break;
            hasEnabledCategory = CategoryEnabled(bindingValue.categoryValue) || hasEnabledCategory;
            installedAny = TryInstallBinding(bindingValue, &failureText) || installedAny;
        }
        hasEnabledCategory = ActiveConfig().enableRawFallback
            || (ActiveConfig().fakeSuccessEnabled && !FakeSuccessRules().empty())
            || hasEnabledCategory;
        if(!HookInstallationCancelled())installedAny = InstallFakeSuccessHooks(&failureText) || installedAny;
        const auto typedFinished = ::GetTickCount64(); // Fake准备结束，随后进入原始绑定。
        if(!HookInstallationCancelled())installedAny = InstallRawFallbackHooks(&rawTiming) || installedAny;
        const auto rawFinished = ::GetTickCount64(); // 原始绑定结束，剩余为剪贴板与回调准备。
        // tier2：win32u 层剪贴板深度防御。只有 enableClipboard 打开、且策略里
        // 至少一个方向是 BLOCK 时才会真正装上任何东西，函数内部自行判定，
        // 这里无条件调用即可（与上面两行同一惯例）。
        if (ActiveConfig().enableClipboard && !HookInstallationCancelled())
        {
            SyncClipboardWin32uHooks();
        }
        PrepareCallbackHookObservers(&failureText);
        const auto commitStarted = ::GetTickCount64(); // 回调准备完成，测量原批次提交。
        const bool committed=batch.commit();
        const auto commitFinished = ::GetTickCount64(); // 提交返回不替代实际覆盖检查。
        AnnotateCallbackHookCoverage();
        installedAny=HasActiveInlineHookEntries();
        if(!committed)failureText+=L" | batch entry changed, cancelled or thread context unsafe; retry required";
        PublishConfiguredCoverage();
        const auto coverageFinished = ::GetTickCount64(); // 覆盖发布结束，不含管道送达时间。
        wchar_t timingDetail[256]{}; // 原Agent诊断包的有界正文，不创建新传输通道。
        swprintf_s(timingDetail,
            L"unit=ms typed=%llu rawExclusions=%llu rawDiscovery=%llu rawInstall=%llu observers=%llu commit=%llu coverage=%llu total=%llu",
            typedFinished - typedStarted, rawTiming.exclusionsMs, rawTiming.discoveryMs,
            rawTiming.installationMs, commitStarted - rawFinished, commitFinished - commitStarted,
            coverageFinished - commitFinished, coverageFinished - typedStarted);
        // 此时没有补丁冻结区；诊断沿已认证原包流归档，Ready仍由安装和完整快照决定。
        SendMonitorEventRaw(ks::winapi_monitor::EventCategory::Internal, L"Agent",
            L"HookInstallTiming", 0, timingDetail);
        if(HookInstallationCancelled())return false;
        if (!hasEnabledCategory)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = L"No hook category is enabled in current config.";
            }
            return false;
        }
        if (!installedAny && errorTextOut != nullptr)
        {
            *errorTextOut = failureText.empty()
                ? std::wstring(L"No hook installed successfully.")
                : failureText;
            return false;
        }
        if (installedAny && errorTextOut != nullptr)
        {
            *errorTextOut = failureText;
        }
        return installedAny;
    }

    bool UninstallConfiguredHooks(std::wstring* failure)
    {
        const std::lock_guard<std::mutex> lock(g_hookOperationMutex);
        ScopedInlineHookInternalBypass hookOperationBypassScope;
        g_coverageRemovalInProgress = true;
        if(!RestoreAllInlineHookEntries(failure))return false;
        bool removed = true;
        for (HookBinding& binding : g_bindings)
            removed = UninstallInlineHook(binding.hookRecord) && removed;
        removed = UninstallExtensionHooks() && removed;
        removed = UninstallRawFallbackHooks() && removed;
        removed = UninstallFakeSuccessHooks() && removed;
        removed = UninstallAllClipboardWin32uHooks() && removed;
        if (removed) UninstallAllClipboardDataObjectVTableHooks();
        if (!removed && failure && failure->empty()) *failure=L"configured hook reference removal still pending";
        PublishConfiguredCoverage();
        return removed;
    }
    void RetryPendingHooks(std::wstring* detailTextOut)
    {
        const std::lock_guard<std::mutex> lock(g_hookOperationMutex);
        ScopedInlineHookInternalBypass hookOperationBypassScope;
        RetryPendingHooksUnlocked(detailTextOut);
    }
}

