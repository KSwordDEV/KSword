"""Production guards must bypass safely before TLS initialization and after TLS teardown."""
from pathlib import Path
import argparse
import shutil
import subprocess

root = Path(__file__).resolve().parents[2]
targets = (root / "APIMonitor_x64/hook/HookTargets.cpp").read_text(encoding="utf-8-sig")
guard = targets[targets.index("        thread_local bool g_hookReentryGuard"):targets.index("        using CoveragePacket")]
source = r'''
#include <cstdio>
#include "ENGINE"
namespace apimon {
// The lifetime fixture does not capture stacks; retain the production guard
// body while supplying its unrelated call-stack collaborators explicitly.
struct FixtureConfig { bool captureCallStack = false; };
const FixtureConfig& ActiveConfig() { static FixtureConfig config; return config; }
void CaptureHookCallStack() {}
void ClearHookCallStack() {}
namespace { GUARD }
}
using namespace apimon;
bool MissingTlsProbe() {
 ScopedInlineHookInternalBypass internal;
 ScopedHookGuard guard;
 return guard.bypass() && IsInlineHookInternalBypassActive();
}
void SetSlots(void** slots) {
#ifdef _M_IX86
 __writefsdword(0x2C, reinterpret_cast<unsigned long>(slots));
#else
 __writegsqword(0x58, reinterpret_cast<unsigned long long>(slots));
#endif
}
int main() {
 if(IsInlineHookInternalBypassActive()) return 1;
 { ScopedHookGuard first;ScopedHookGuard second;if(first.bypass()||!second.bypass()) return 2; }
 if(g_hookReentryGuard) return 3;
#ifdef _M_IX86
 auto** slots=reinterpret_cast<void**>(__readfsdword(0x2C));
#else
 auto** slots=reinterpret_cast<void**>(__readgsqword(0x58));
#endif
 if(!slots||!slots[_tls_index])return 4;
 auto* storage=slots[_tls_index];
 slots[_tls_index]=nullptr;const bool missingBlock=MissingTlsProbe();slots[_tls_index]=storage;
 SetSlots(nullptr);const bool missingVector=MissingTlsProbe();SetSlots(slots);
 if(!missingBlock||!missingVector||IsInlineHookInternalBypassActive()||g_hookReentryGuard)return 5;
 { ScopedInlineHookInternalBypass internal;if(!IsInlineHookInternalBypassActive())return 6; }
 auto gdi=LoadLibraryW(L"gdi32.dll");auto nativeAlias=gdi?GetProcAddress(gdi,"EngAcquireSemaphore"):nullptr;
 if(!nativeAlias||!IsNativeRuntimeHookTarget(reinterpret_cast<void*>(nativeAlias)))return 7;
 if(IsNativeRuntimeHookTarget(reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"kernel32.dll"),"GetComputerNameW"))))return 8;
 BeginInlineHookProcessDetach();
 if(CurrentInlineHookBypassReason()!=InlineHookBypassReason::Internal)return 9;
 { ScopedInlineHookInternalBypass internal;ScopedHookGuard guard;
   if(!guard.bypass()||g_hookReentryGuard||g_inlineHookInternalBypassDepth)return 10; }
 slots[_tls_index]=nullptr;const bool detachingWithoutTls=MissingTlsProbe();slots[_tls_index]=storage;
 if(!detachingWithoutTls||!IsInlineHookInternalBypassActive())return 11;
 puts("PASS: missing TLS vector/block, nested guards, native-runtime Raw alias and process-detach bypass");return 0;
}
'''.replace("ENGINE", (root / "APIMonitor_x64/hook/HookEngine.cpp").as_posix()).replace("GUARD", guard)
parser = argparse.ArgumentParser(description=__doc__)
mode = parser.add_mutually_exclusive_group()
mode.add_argument('--build-only', action='store_true')
mode.add_argument('--run-only', action='store_true')
args = parser.parse_args()
folder = root / 'tools/api_monitor/obj/x64/Release/hook_thread_tls'
exe = root / 'Ksword5.1/x64/Release/HookThreadTlsValidation.exe'
flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS
if not args.run_only:
    compiler = shutil.which('cl')
    if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
        raise SystemExit('An existing HostX64/x64 developer environment is required.')
    folder.mkdir(parents=True, exist_ok=True)
    cpp = folder / "fixture.cpp"
    cpp.write_text(source, encoding="utf-8")
    print(f'IntDir={folder}\nOutDir={exe.parent}\nHostX64={compiler}', flush=True)
    compiled = subprocess.run([compiler, '/nologo', '/EHsc', '/std:c++20', '/utf-8', '/Z7', '/I'+str(root/'APIMonitor_x64'),
                    str(cpp), '/Fe:'+str(exe), '/Fo:'+str(folder/'fixture.obj'),
                    '/Fd:'+str(folder/'compiler.pdb'), '/link', '/INCREMENTAL:NO',
                    '/PDB:'+str(exe.with_suffix('.pdb'))], cwd=folder, stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT, creationflags=flags)
    (folder / 'compile.log').write_bytes(compiled.stdout)
    print(compiled.stdout.decode(errors='replace'), flush=True)
    compiled.check_returncode()
if not args.build_only:
    subprocess.run([str(exe)], check=True, timeout=30, creationflags=flags)
