"""Exercise generated entry snapshots without injecting into any process."""
import argparse
import json
from pathlib import Path
import subprocess
import os
import shutil

import generate_definitions

parser = argparse.ArgumentParser(description=__doc__)
mode = parser.add_mutually_exclusive_group(required=True)
mode.add_argument('--build-only', action='store_true')
mode.add_argument('--run-only', action='store_true')
parser.add_argument('--architecture', required=True, choices=('x64', 'x86'))
options = parser.parse_args()

root = Path(__file__).resolve().parents[2]
catalog = json.loads((root / 'APIMonitor_x64/api_monitor_definitions.json').read_bytes())
apis = [a for a in catalog['apis'] if a['export'] in {
    'DeleteFileA', 'DeleteFileW', 'RemoveDirectoryA', 'RemoveDirectoryW'}]
assert len(apis) == 4
for api in catalog['apis']:
    if api['wrapper']['kind'] != 'generated':
        continue
    generated = generate_definitions.wrapper(api)
    assert 'ReadHookLastError()' in generated and 'ReadHookWsaError()' in generated, api['export']
    assert 'WriteHookLastError(' in generated and 'WriteHookWsaError(' in generated, api['export']
    assert all(name not in generated for name in ('::GetLastError(', '::SetLastError(',
                                                  '::WSAGetLastError(', '::WSASetLastError(')), api['export']
prefix = r'''
#define WIN32_LEAN_AND_MEAN
#include <WinSock2.h>
#include <Windows.h>
#include <cstdint>
#include <cwchar>
#include <cstdio>
#include <cstring>
#include <intrin.h>
unsigned observedWsaReads=0, applicationWsaReads=0;
bool boundaryCovered=false;
int ObservedWsaGetLastError();
#define WSAGetLastError ObservedWsaGetLastError
#include "APIMonitor_x64/hook/HookEngine.h"
#include "APIMonitor_x64/hook/HookCallStack.h"
extern "C" unsigned long _tls_index;
// ENGINE_BYPASS
namespace apimon {
struct FixtureConfig { bool captureCallStack=false; };
const FixtureConfig& ActiveConfig() { static FixtureConfig config; return config; }
namespace {
// HOOK_GUARD
}
}
using namespace apimon;
#undef WSAGetLastError
int ObservedWsaGetLastError() {
    if (!IsInlineHookInternalBypassActive() && !g_hookReentryGuard) ++observedWsaReads;
    return ::WSAGetLastError();
}
#define WSAGetLastError ObservedWsaGetLastError
void ApplicationCallback() {
    boundaryCovered=boundaryCovered || IsInlineHookInternalBypassActive() || g_hookReentryGuard;
    (void)WSAGetLastError(); ++applicationWsaReads;
}
template <size_t N> void AppendWideText(wchar_t (&dest)[N], const wchar_t* value, size_t max = (size_t)-1) {
    SetLastError(999); size_t pos = wcslen(dest); if (!value) return;
    for (size_t i=0; i<max && value[i] && pos+1<N; ++i) dest[pos++]=value[i]; dest[pos]=0;
}
template <size_t N> void AppendAnsiText(wchar_t (&dest)[N], const char* value, size_t max = (size_t)-1) {
    SetLastError(999); size_t pos = wcslen(dest); if (!value) return;
    for (size_t i=0; i<max && value[i] && pos+1<N; ++i) dest[pos++]=(unsigned char)value[i]; dest[pos]=0;
}
template <size_t N> void AppendHexText(wchar_t (&dest)[N], std::uint64_t value) {
    wchar_t buffer[32]{}; swprintf_s(buffer, L"0x%llX", value); AppendWideText(dest, buffer);
}
template <typename T> std::uint64_t ApiReturnBits(T value) {
    static_assert(sizeof(value) <= sizeof(std::uint64_t)); std::uint64_t bits{}; memcpy(&bits, &value, sizeof(value)); return bits;
}
// Timing is not measured by this fixture; retain the production duration shape/signatures.
struct ApiCallClock{};
struct ApiCallDuration { std::uint64_t ticks100ns=0; bool valid=false; };
ApiCallClock BeginApiCallClock(){return {};}
ApiCallDuration EndApiCallClock(const ApiCallClock&){return {};}
wchar_t captured[320]{}; DWORD entrySeen=0;
void SendRawEventWithMetrics(ks::winapi_monitor::EventCategory,const wchar_t*,const wchar_t*,long,const wchar_t* value,bool,std::uint64_t,const ApiCallDuration&) {
    wcscpy_s(captured, value); SetLastError(333);
}
'''
engine = (root / 'APIMonitor_x64/hook/HookEngine.h').read_text(encoding='utf-8-sig')
engine_source = (root / 'APIMonitor_x64/hook/HookEngine.cpp').read_text(encoding='utf-8-sig')
storage = engine_source[engine_source.index('        bool HookThreadStorageAvailable()'):engine_source.index('        using ScopedOtherThreadsSuspender')]
bypass = engine_source[engine_source.index('    InlineHookBypassReason CurrentInlineHookBypassReason()'):engine_source.index('    struct InlineHookInstallBatch::State')]
prefix = prefix.replace('// ENGINE_BYPASS', 'namespace apimon { namespace {\nthread_local std::uint32_t g_inlineHookInternalBypassDepth=0;\n' + storage + '}\n' + bypass + '}\n')
targets = (root / 'APIMonitor_x64/hook/HookTargets.cpp').read_text(encoding='utf-8-sig')
guard = targets[targets.index('        thread_local bool g_hookReentryGuard'):targets.index('        using CoveragePacket')]
prefix = prefix.replace('// HOOK_GUARD', guard)
calls = 'int main(){\n'
for api in apis:
    name = api['export']
    wide = name.endswith('W')
    literal = 'L"before"' if wide else '"before"'
    char_type = 'wchar_t' if wide else 'char'
    changed = "L'X'" if wide else "'X'"
    sig = generate_definitions.signature(api)
    prefix += f'''BOOL WINAPI Mock{name}({sig}) {{ boundaryCovered=boundaryCovered || IsInlineHookInternalBypassActive() || g_hookReentryGuard; ApplicationCallback(); entrySeen=GetLastError(); const_cast<{char_type}*>(pathPointer)[0]={changed}; SetLastError(222); return TRUE; }}
auto {api['binding']['original']}=&Mock{name};
void {api['wrapper']['capture_handler']}(wchar_t (&buffer)[320], {sig}, BOOL resultValue) {{ AppendWideText(buffer,L"post"); }}
'''
    prefix += generate_definitions.wrapper(api)
    calls += f'''{{ {char_type} path[]={literal}; captured[0]=0; SetLastError(111); if (!{api['binding']['hook']}(path)) return 1;
if (entrySeen!=111 || GetLastError()!=222 || !wcsstr(captured,L"input_before.path=before") || !wcsstr(captured,L"arg1=0x")) return 2; }}
'''
# Exercise the generator's output-pointer handling using the real SDK signature/binding.
# This fixture-local descriptor does not exercise or change the production special wrapper.
api = dict(next(a for a in catalog['apis'] if a['export'] == 'VirtualProtect'))
api['wrapper'] = {'kind': 'generated', 'capture_handler': 'CaptureVirtualProtect', 'policy': 'bool'}
prefix += r'''int outputMode=0;
BOOL WINAPI MockVirtualProtect(LPVOID baseAddress, SIZE_T sizeValue, DWORD newProtect, PDWORD oldProtectPointer) {
entrySeen=GetLastError(); if (outputMode==0) *oldProtectPointer=0x20; SetLastError(222); return outputMode!=1; }
auto g_virtualProtectOriginal=&MockVirtualProtect;
void CaptureVirtualProtect(wchar_t (&buffer)[320], LPVOID baseAddress, SIZE_T sizeValue, DWORD newProtect, PDWORD oldProtectPointer, BOOL resultValue) {
if (outputMode==3) { for (int i=0;i<319;++i) buffer[i]=L'X'; buffer[319]=0; } else AppendWideText(buffer,L"post"); }
'''
prefix += generate_definitions.wrapper(api)
calls += r'''{ DWORD prior=0; captured[0]=0; SetLastError(111);
if (!HookedVirtualProtect(nullptr, 0x1000, 0x40, &prior)) return 3;
if (entrySeen!=111 || GetLastError()!=222 || prior!=0x20 || !wcsstr(captured,L"arg2=0x1000") || !wcsstr(captured,L"arg3=0x40") || !wcsstr(captured,L"out_after.oldProtectPointer=0x20")) return 4;
outputMode=1; prior=0x44; SetLastError(111); if (HookedVirtualProtect(nullptr,0x1000,0x40,&prior)) return 5;
if (prior!=0x44 || !wcsstr(captured,L"out_after.oldProtectPointer=<unavailable>") || GetLastError()!=222) return 6;
outputMode=2; SetLastError(111); if (!HookedVirtualProtect(nullptr,0x1000,0x40,nullptr)) return 7;
if (!wcsstr(captured,L"out_after.oldProtectPointer=<unavailable>") || GetLastError()!=222) return 8;
SetLastError(111); if (!HookedVirtualProtect(nullptr,0x1000,0x40,reinterpret_cast<PDWORD>(1))) return 9;
if (!wcsstr(captured,L"out_after.oldProtectPointer=<unreadable>") || GetLastError()!=222) return 10;
outputMode=3; if (!HookedVirtualProtect(nullptr,0x1000,0x40,&prior)) return 11;
if (!wcsstr(captured,L"<possibly-truncated>")) return 12; }
'''
calls += r'''if (boundaryCovered || IsInlineHookInternalBypassActive() || g_hookReentryGuard || applicationWsaReads!=4 || observedWsaReads!=applicationWsaReads) return 20;
SetLastError(707); if (ReadHookLastError()!=707 || ReadHookWsaError()!=707 || GetLastError()!=707) return 21;
WriteHookWsaError(808); if (GetLastError()!=808) return 22;
WriteHookLastError(909); if (ReadHookWsaError()!=909) return 23;
if (observedWsaReads!=applicationWsaReads || IsInlineHookInternalBypassActive() || g_hookReentryGuard) return 24;
(void)WSAGetLastError(); if (observedWsaReads!=applicationWsaReads+1) return 25;
'''
source = prefix + calls + 'puts("PASS: generated input/return errors; internal error reads bypassed; original API/user callback WSA reads observable"); return 0;}\n'
host = os.environ.get('VSCMD_ARG_HOST_ARCH', '').lower()
architecture = options.architecture
work = root / 'tools/api_monitor/obj/Release/GeneratedInputCapture' / architecture
executable = root / 'Ksword5.1/x64/Release' / f'BehaviorAnalysisGeneratedInputCapture-{architecture}.exe'
if options.build_only:
    if host != 'x64' or os.environ.get('VSCMD_ARG_TGT_ARCH', '').lower() != architecture:
        raise RuntimeError('Run in the HostX64 VS environment with the selected target architecture')
    compiler = shutil.which('cl')
    if not compiler or Path(compiler).parent.name.lower() != architecture or not any(
            part.name.lower() == 'hostx64' for part in Path(compiler).parents):
        raise RuntimeError(f'The selected compiler is not HostX64/{architecture}: {compiler}')
    work.mkdir(parents=True, exist_ok=True)
    print(f'HostX64 compiler={compiler}\nIntDir={work}\nOutDir={executable.parent}', flush=True)
    (work / 'fixture.cpp').write_text(source, encoding='utf-8')
    subprocess.run([compiler, '/nologo', '/EHsc', '/std:c++20', '/utf-8', '/I' + str(root), '/I' + str(root / 'APIMonitor_x64'),
                    str(work / 'fixture.cpp'), '/Fe:' + str(executable), '/Fo:' + str(work / 'fixture.obj'),
                    '/Fd:' + str(work / 'fixture.pdb'), '/link', 'Ws2_32.lib', '/PDB:' + str(executable.with_suffix('.pdb'))],
                   check=True, cwd=work, creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS)
else:
    if not executable.is_file():
        raise RuntimeError(f'Build the fixed Release fixture first: {executable}')
    subprocess.run([str(executable)], check=True, timeout=20, cwd=root,
                   creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS)
