"""Production worker boundary contains allocation failures and never fakes cleanup success."""
from pathlib import Path
import subprocess
import argparse
import shutil

root = Path(__file__).resolve().parents[2]
agent = (root / "APIMonitor_x64/MonitorAgent.cpp").read_text(encoding="utf-8-sig")
boundary = agent[agent.index("        DWORD WINAPI MonitorWorkerBody(LPVOID parameterValue);"):agent.index("        DWORD WINAPI MonitorWorkerBody(LPVOID parameterValue)\n")]
source = r'''
#include "PROTOCOL"
#include <new>
#include <stdexcept>
#include <cstdio>
#include <atomic>
namespace apimon {
static unsigned mode=0,attempts=0,events=0,removedEvents=0,drains=0,stops=0;
static bool requested=false;
enum class CooperativeState {Enabled,Rejected};
static std::atomic<CooperativeState> g_cooperativeState{CooperativeState::Enabled};
static std::atomic_bool g_processDetachRequested{false};
static DWORD startupFailure=0;
void CompleteCooperativeStartup(DWORD failure){startupFailure=failure;}
static constexpr DWORD kSessionActivePollMs=1;
struct ScopedInlineHookInternalBypass {};
void RequestStop(){requested=true;}
bool SendMonitorEventRaw(ks::winapi_monitor::EventCategory,const wchar_t*,const wchar_t*,DWORD,const wchar_t*){++events;return true;}
bool UninstallConfiguredHooks(){++attempts;return mode!=3&&attempts>1;}
void SendHooksRemovedEvent(const wchar_t*){++removedEvents;}
bool DrainMonitorPipeServer(DWORD timeout,const std::atomic_bool* detach){
 if(timeout!=INFINITE||detach!=&g_processDetachRequested)throw std::runtime_error("wrong drain policy");
 ++drains;return true;
}
void StopMonitorPipeServer(){++stops;}
BOUNDARY
DWORD WINAPI MonitorWorkerBody(LPVOID){if(!mode)return 17;if(mode==2)throw std::runtime_error("fixture");throw std::bad_alloc();}
}
#define CHECK(x) do{if(!(x)){printf("FAIL %d %s\n",__LINE__,#x);return 1;}}while(0)
int main(){using namespace apimon;
 CHECK(MonitorWorkerThread(nullptr)==17&&!requested&&!events);
 for(mode=1;mode<=3;++mode){attempts=events=removedEvents=drains=stops=0;requested=false;
  g_cooperativeState=CooperativeState::Enabled;startupFailure=0;
  const auto result=MonitorWorkerThread(nullptr);
  CHECK(result==(mode==2?ERROR_UNHANDLED_EXCEPTION:ERROR_NOT_ENOUGH_MEMORY));
  CHECK(requested&&events==1&&drains==1&&stops==1);
  CHECK(startupFailure==result&&g_cooperativeState==CooperativeState::Rejected);
  CHECK(mode==3?(attempts==3&&removedEvents==0):(attempts==2&&removedEvents==1));
 }
 puts("PASS: allocation/unknown worker exceptions contained; safe restoration retried; failed cleanup never acknowledged");
}
'''.replace("PROTOCOL", (root / "shared/WinApiMonitorProtocol.h").as_posix()).replace("BOUNDARY", boundary)
def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compile-only",action="store_true")
    args=parser.parse_args()
    compiler=Path(shutil.which("cl") or "").resolve()
    if not compiler.is_file() or tuple(p.lower() for p in compiler.parts[-3:])!=("hostx64","x64","cl.exe"):
        raise SystemExit("An existing HostX64/x64 developer environment is required.")
    folder=root/"tools/api_monitor/x64/Release/worker_failure"
    output=root/"Ksword5.1/x64/Release"
    folder.mkdir(parents=True,exist_ok=True)
    cpp = folder / "fixture.cpp"
    exe = output / "ApiMonitorWorkerFailureValidation.exe"
    cpp.write_text(source, encoding="utf-8")
    print(f"IntDir={folder}\nOutDir={output}\nHostX64={compiler}",flush=True)
    subprocess.run([str(compiler), "/nologo", "/EHsc", "/std:c++20", "/utf-8", str(cpp),
                    "/Fe:" + str(exe), "/Fo:" + str(folder / "fixture.obj"),
                    "/Fd:" + str(folder / "compiler.pdb"), "/link", "/INCREMENTAL:NO",
                    "/PDB:"+str(output/"ApiMonitorWorkerFailureValidation.pdb")],
                   cwd=folder,check=True,creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    if not args.compile_only:
        subprocess.run([str(exe)], check=True, timeout=10)


if __name__=="__main__":
    main()
