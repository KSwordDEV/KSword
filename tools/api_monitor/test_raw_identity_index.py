"""Raw identity/policy equivalence and local Windows provider loans; no Agent/target load."""
from pathlib import Path
import argparse
import json
import shutil
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
mode = parser.add_mutually_exclusive_group()
mode.add_argument('--build-only', action='store_true')
mode.add_argument('--run-only', action='store_true')
options = parser.parse_args()

root = Path(__file__).resolve().parents[2]
source = (root / "APIMonitor_x64/hook/HookTargets.cpp").read_text(encoding="utf-8-sig")
helpers = source[source.index("        std::wstring AnsiToWide("):source.index("        std::wstring NormalizeModuleNameForMatch(")]
lookup = source[source.index("        bool IsStrongTypedExport("):source.index("        bool IsUnsafeRawFallbackModule(")]
starts = source[source.index("        bool StartsWithWide("):source.index("        bool IsStrongTypedExport(")]
policy = source[source.index("        bool MatchesRawDenyPattern("):source.index("        bool ExportNameLooksHookable(")]
policy = policy.replace("HMODULE borrowed = nullptr;", "++providerAcquires; HMODULE borrowed = nullptr;")
reporting = (root / 'APIMonitor_x64/hook/ApiCoverageReporting.inc').read_text(encoding='utf-8-sig')
raw_coverage = reporting[reporting.index('        CoverageState StateForRawHook('):reporting.index('        void CaptureRemovedRawCoverage(')]
raw_progress = source[source.index('        struct RawDiscoveryProgress'):source.index('        RawDiscoveryProgress& RawDiscoveryState()')]
helpers = helpers.replace("return ToLowerWide(moduleName)", "++keyBuilds; return ToLowerWide(moduleName)")
# 记录真实名称转换调用，验证默认百条规则也只转换一次当前导出。
helpers = helpers.replace("const int requiredChars =", "++nameConversions; const int requiredChars =")
apis = json.loads((root / "APIMonitor_x64/api_monitor_definitions.json").read_bytes())["apis"]
bindings = ",\n".join('{L"' + api["module"] + '","' + api["export"] + '"}' for api in apis)
code = r'''
#define NOMINMAX
#include <Windows.h>
#include <algorithm>
#include <cwctype>
#include <cwchar>
#include <iterator>
#include <memory>
#include <map>
#include <string>
#include <unordered_set>
#include <vector>
#include <utility>
#include <cstdio>
#include "shared/WinApiMonitorProtocol.h"
static unsigned keyBuilds=0;
static unsigned nameConversions=0; // 夹具中实际ANSI转宽字符次数，不以耗时阈值判断。
static unsigned providerAcquires=0;
HELPERS
struct HookBinding {const wchar_t* moduleName; const char* procName;};
static HookBinding g_bindings[]={BINDINGS,{nullptr,nullptr}};
LOOKUP
struct MonitorConfig {bool rawUseDefaultDenyList=true, enableRawFallback=true; std::vector<std::wstring> rawDenyList;};
static MonitorConfig configuration;
const MonitorConfig& ActiveConfig(){return configuration;}
STARTS
POLICY
using CoverageState=ks::winapi_monitor::CoverageState;
struct InlineHookRecord {bool installed=false; std::wstring lastFailure;bool permanentlyDisabled=false;};
struct RawHookBinding {InlineHookRecord hookRecord; std::wstring rawExclusionReason,moduleName;std::string procName;int categoryValue=0;};
std::vector<std::unique_ptr<RawHookBinding>>& RawBindings(){static std::vector<std::unique_ptr<RawHookBinding>> bindings;return bindings;}
bool CategoryEnabled(int category){return category==0;}
RAW_PROGRESS
CoverageState StateForHook(const InlineHookRecord& record,const wchar_t*,const char*,bool){
 return record.installed?CoverageState::Installed:CoverageState::RetryableFailure;
}
RAW_COVERAGE
#define CHECK(x) do{if(!(x)){printf("FAIL %d %s\n",__LINE__,#x);return 1;}}while(0)
int main(){
 CHECK(IsStrongTypedExport(L"KernelBase.dll","WriteFile"));
 const auto initial=keyBuilds;CHECK(initial==std::size(g_bindings));
 for(const auto& binding:g_bindings)if(binding.moduleName){
  auto module=std::wstring(binding.moduleName);auto api=std::string(binding.procName);
  CHECK(IsStrongTypedExport(module,api));
  std::transform(module.begin(),module.end(),module.begin(),::towupper);
  std::transform(api.begin(),api.end(),api.begin(),[](unsigned char c){return static_cast<char>(::toupper(c));});
  CHECK(IsStrongTypedExport(module,api));
 }
 CHECK(keyBuilds-initial==2*(std::size(g_bindings)-1));
 CHECK(!IsStrongTypedExport(L"other.dll","WriteFile"));
 CHECK(!IsStrongTypedExport(L"KernelBase","WriteFile")); // keep existing suffix semantics
 CHECK(!IsStrongTypedExport(L"KernelBase.dll","UnknownRawExport"));
 RawExcludedTargets defaults;
 defaults.Add(0x1000,0x100,"GetLastError");
 defaults.Add(0x2000,0x200,"AllowedDifferentTarget");
 defaults.Add(0,0x100,"GetLastError");
 CHECK(!defaults.Reason(0x1000).empty()); // e.g. WSA alias resolved to the excluded target
 CHECK(defaults.Reason(0x2000).empty());CHECK(defaults.Reason(0).empty());
 CHECK(defaults.Reason(0x1000).find(L"api=GetLastError")!=std::wstring::npos);
 RawExcludedTargets reversed;
 reversed.Add(0x1000,0x200,"SetLastError");reversed.Add(0x1000,0x100,"GetLastError");
 defaults.Add(0x1000,0x200,"SetLastError");
 CHECK(defaults.Reason(0x1000)==reversed.Reason(0x1000)); // full pass before querying aliases
 configuration.rawUseDefaultDenyList=false;
 RawExcludedTargets disabled;disabled.Add(0x1000,0x100,"GetLastError");
 CHECK(disabled.Reason(0x1000).empty()); // no stale address from the prior session/pass
 configuration.rawDenyList={L"FixtureDenied"};
 RawExcludedTargets exact;
 exact.Add(0x3000,0x300,"fixturedenied");exact.Add(0x4000,0x300,"FixtureDeniedExtra");
 CHECK(!exact.Reason(0x3000).empty());CHECK(exact.Reason(0x4000).empty());
 configuration.rawDenyList={L"FixtureHidden*"};
 RawExcludedTargets prefix;
 prefix.Add(0x5000,0x300,"FIXTUREHIDDENOne");prefix.Add(0x6000,0x300,"OtherFixtureHidden");
 CHECK(!prefix.Reason(0x5000).empty());CHECK(prefix.Reason(0x6000).empty());
 configuration.rawUseDefaultDenyList=true;
 RawExcludedTargets combined;combined.Add(0x7000,0x400,"GetLastError");combined.Add(0x8000,0x400,"FixtureHiddenTwo");
 CHECK(!combined.Reason(0x7000).empty());CHECK(!combined.Reason(0x8000).empty());
 RawHookBinding binding;binding.rawExclusionReason=combined.Reason(0x7000);
 binding.hookRecord.installed=true;binding.hookRecord.lastFailure=L"actual restore failed";
 CHECK(StateForRawHook(binding)==CoverageState::Installed);
 CHECK(std::wstring(RawCoverageDetail(binding))==L"actual restore failed");
 binding.hookRecord.installed=false;
 CHECK(StateForRawHook(binding)==CoverageState::RuleExcluded);
  CHECK(std::wstring(RawCoverageDetail(binding))==binding.rawExclusionReason);
  binding.rawExclusionReason.clear();CHECK(StateForRawHook(binding)==CoverageState::RetryableFailure);
  // 用原算法作独立语义对照，覆盖真实定义名称、空值、大小写及特殊*规则。
  const auto originalMatch = [](const std::string& name, const std::wstring& pattern) {
      if (name.empty() || pattern.empty()) return false;
      const auto lowerName = ToLowerWide(AnsiToWide(name.c_str()));
      auto lowerPattern = ToLowerWide(pattern);
      if (lowerPattern.back() == L'*') {
          lowerPattern.pop_back();
          return !lowerPattern.empty() && StartsWithWide(lowerName, lowerPattern);
      }
      return lowerName == lowerPattern;
  };
  auto patterns = DefaultRawDenyPatterns(); // 原内置规则加上用户边界规则。
  patterns.insert(patterns.end(), {L"", L"*", L"**", L"Get*Error", L"Get**", L"fixturedenied", L"FIXTUREHIDDEN*"});
  std::vector<std::string> names = {"", "GetLastError", "GETLASTERROR", "Get*Error", "Get*tail", "FixtureHiddenOne"};
  for (const auto& definition : g_bindings) {
      if (definition.procName) names.emplace_back(definition.procName);
  }
  for (const auto& name : names) {
      const auto lowerName = ToLowerWide(AnsiToWide(name.c_str()));
      for (const auto& pattern : patterns) {
          CHECK(MatchesRawDenyPattern(lowerName, pattern) == originalMatch(name, pattern));
      }
  }
  configuration.rawDenyList = {L"FixtureExtra*"};
  const auto conversionsBefore = nameConversions; // 名称未命中，必须走完默认和用户规则。
  CHECK(!IsRawDeniedByConfig("AllowedDifferentTarget"));
  CHECK(nameConversions - conversionsBefore == 1);
  // 对本进程已加载系统映像持有本轮普通引用，真实覆盖不同导出及重复别名。
  {
      RawExcludedTargets providers;
      const auto kernel = ::GetModuleHandleW(L"KernelBase.dll");
      CHECK(kernel);
      auto* first = reinterpret_cast<void*>(::GetProcAddress(kernel, "CreateFileW"));
      auto* second = reinterpret_cast<void*>(::GetProcAddress(kernel, "WriteFile"));
      CHECK(first && second);
      const auto beforeLoans = providerAcquires;
      CHECK(providers.HoldProvider(first) == kernel);
      CHECK(providers.HoldProvider(second) == kernel);
      CHECK(providers.HoldProvider(first) == kernel);
      CHECK(providers.providerReferences.size() == 1 && providerAcquires - beforeLoans == 1);
      CHECK(!providers.HoldProvider(nullptr));
      auto* privatePage = ::VirtualAlloc(nullptr, 4096, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
      CHECK(privatePage);
      const auto privateProvider = providers.HoldProvider(privatePage);
      CHECK(::VirtualFree(privatePage, 0, MEM_RELEASE));
      CHECK(!privateProvider && providers.providerReferences.size() == 1);
  }
  const auto nextLoan = providerAcquires;
  {
      RawExcludedTargets nextPass;
      CHECK(nextPass.HoldProvider(reinterpret_cast<void*>(::GetProcAddress(::GetModuleHandleW(L"KernelBase.dll"), "WriteFile"))));
      CHECK(providerAcquires == nextLoan + 1); // 新批次重新核验，不复用旧地址或旧引用。
  }
  puts("PROVIDER_LOANS sameImage=1 freshPass=1 invalidTargetsRejected=1");
  RawDiscoveryProgress progress;
  const RawDiscoveryProgress::Modules moduleSet{{L"KernelBase.dll", ::GetModuleHandleW(L"KernelBase.dll")}, {L"pending.dll", nullptr}};
  progress.modules = moduleSet;
  CHECK(!progress.Reusable(moduleSet)); // 首次、未完成批及读取失败不能跳过。
  progress.complete = true;
  CHECK(progress.Reusable(moduleSet));
  auto changed = moduleSet;
  changed.back().second = reinterpret_cast<HMODULE>(1);
  CHECK(!progress.Reusable(changed)); // 等待模块到达，即使没有旧绑定也必须发现。
  auto pending = std::make_unique<RawHookBinding>();
  auto* pendingValue = pending.get();RawBindings().push_back(std::move(pending));
  CHECK(!progress.Reusable(moduleSet)); // 原可重试安装不能跳过。
  pendingValue->hookRecord.installed = true;CHECK(progress.Reusable(moduleSet));
  pendingValue->hookRecord.installed = false;CHECK(!progress.Reusable(moduleSet)); // commit回滚恢复重试。
  pendingValue->hookRecord.permanentlyDisabled = true;CHECK(progress.Reusable(moduleSet));
  pendingValue->hookRecord.permanentlyDisabled = false;
  pendingValue->rawExclusionReason = L"alias excluded";CHECK(progress.Reusable(moduleSet));
  pendingValue->rawExclusionReason.clear();pendingValue->categoryValue = 1;CHECK(progress.Reusable(moduleSet));
  progress = {};CHECK(!progress.Reusable(moduleSet)); // 完成卸钩后不得跨会话复用。
  RawBindings().clear();
  puts("RAW_RETRY completeOnly=1 moduleArrival=1 pendingInstall=1 rollback=1 sessionReset=1");
  printf("RAW_MATCH_EQUIVALENCE names=%zu patterns=%zu conversionsPerLookup=1\n", names.size(), patterns.size());
  puts("PASS: Strong identities; Raw same/different resolved targets, order, fresh session/module addresses, default/user exact/prefix policy and honest removal coverage");
}
'''.replace("HELPERS", helpers).replace("BINDINGS", bindings).replace("LOOKUP", lookup).replace("STARTS", starts).replace("POLICY", policy).replace("RAW_COVERAGE", raw_coverage).replace("RAW_PROGRESS", raw_progress)
folder = root / 'APIMonitor_x64/x64/Release/RawIdentityValidation'
executable = root / 'Ksword5.1/x64/Release/BehaviorAnalysisRawIdentityValidation.exe'
if not options.run_only:
    compiler = shutil.which('cl')
    if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
        raise RuntimeError('HostX64/x64 MSVC developer environment is required')
    folder.mkdir(parents=True, exist_ok=True)
    executable.parent.mkdir(parents=True, exist_ok=True)
    cpp = folder / "fixture.cpp"
    cpp.write_text(code, encoding="utf-8")
    print(f'IntDir={folder.resolve()} OutDir={executable.parent.resolve()} HostX64={compiler}', flush=True)
    # 无窗口编译器显式接管双流，保留真实编译错误；正常及失败都输出到当前证据宿主。
    compiled = subprocess.run([compiler, "/nologo", "/EHsc", "/std:c++20", "/utf-8", "/I" + str(root), str(cpp),
                    "/Fe:" + str(executable), "/Fo:" + str(folder / "fixture.obj"),
                    "/Fd:" + str(folder / "fixture.pdb")], cwd=folder, capture_output=True, text=True,
                    creationflags=subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    print(compiled.stdout, end='', flush=True)
    print(compiled.stderr, end='', flush=True)
    compiled.check_returncode()
if not options.build_only:
    # 运行结果同样显式回传双流，外层Job可保留失败行与语义对照数量。
    checked = subprocess.run([str(executable)], timeout=15, capture_output=True, text=True,
                    creationflags=subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    print(checked.stdout, end='', flush=True)
    print(checked.stderr, end='', flush=True)
    checked.check_returncode()
