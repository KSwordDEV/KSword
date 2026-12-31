"""Exercise production drain against an owned native pipe with a stalled reader.

No Agent is loaded and no hooks, target processes or executable payloads run.
"""
from pathlib import Path
import argparse
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
pipe = (ROOT / "APIMonitor_x64/core/MonitorPipe.cpp").read_text(encoding="utf-8-sig")
begin = pipe.index("    bool DrainMonitorPipeServer(")
drain = pipe[begin:pipe.index("    void StopMonitorPipeServer()", begin)]
source = r'''
#define NOMINMAX
#include "QUEUE"
#include <algorithm>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <thread>
#include <string>
#include <vector>
namespace apimon {
ScopedInlineHookInternalBypass::ScopedInlineHookInternalBypass(){m_entered=false;}
ScopedInlineHookInternalBypass::~ScopedInlineHookInternalBypass(){}
}
using apimon::PendingMonitorPackets;
static HANDLE g_queueWakeEvent=nullptr;
static std::atomic_uintptr_t g_pipeHandleValue{0};
static SRWLOCK g_queueLock=SRWLOCK_INIT;
static PendingMonitorPackets g_pendingPackets;
static std::atomic_uint32_t g_eventFlushesActive{0};
static std::atomic_uint64_t g_lastCoverageRevision{0};
struct Snapshot{std::uint64_t revision=7;};
static const Snapshot snapshot;
static const Snapshot* LatestCoverageSnapshot(){return &snapshot;}
#define APIMON_DIAG_MARK(...) ((void)0)
DRAIN
struct Handle{
 HANDLE value=nullptr;
 explicit Handle(HANDLE h=nullptr):value(h){}
 ~Handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
 bool valid()const{return value&&value!=INVALID_HANDLE_VALUE;}
};
int main(){
 const auto name=L"\\\\.\\pipe\\KSwordDrainValidation_"+std::to_wstring(GetCurrentProcessId());
 Handle server(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED,
     PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,1000,1000,0,nullptr));
 Handle client(CreateFileW(name.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr));
 Handle io(CreateEventW(nullptr,TRUE,FALSE,nullptr)),pending(CreateEventW(nullptr,TRUE,FALSE,nullptr));
 Handle drained(CreateEventW(nullptr,TRUE,FALSE,nullptr)),wake(CreateEventW(nullptr,FALSE,FALSE,nullptr));
 if(!server.valid()||!client.valid()||!io.valid()||!pending.valid()||!drained.valid()||!wake.valid())return 10;
 g_queueWakeEvent=wake.value;g_pipeHandleValue=reinterpret_cast<uintptr_t>(server.value);
 std::atomic_bool detach{false};
 constexpr unsigned count=16;
 using Packet=PendingMonitorPackets::Packet;
 std::vector<Packet> expected(count),written(count),received(count);
 for(unsigned i=0;i<count;++i){
  expected[i].pid=GetCurrentProcessId();expected[i].apiId=i+1;
  if(!g_pendingPackets.TryPush(expected[i],false))return 11;
 }
 // A queued packet is still a responsibility even with no active native write.
 g_lastCoverageRevision=snapshot.revision;
 if(DrainMonitorPipeServer(0,&detach)||g_pendingPackets.Empty())return 12;
 g_lastCoverageRevision=0;
 std::atomic_bool writeSucceeded{false},drainSucceeded{false};
 std::atomic<DWORD> nativeWriteResult{ERROR_SUCCESS};
 std::thread writer([&]{
  g_eventFlushesActive=1;
  AcquireSRWLockExclusive(&g_queueLock);
  unsigned popped=0;while(popped<count&&g_pendingPackets.TryPop(written[popped]))++popped;
  ReleaseSRWLockExclusive(&g_queueLock);
  OVERLAPPED operation{};operation.hEvent=io.value;DWORD bytes=0;
  const DWORD expectedBytes=static_cast<DWORD>(written.size()*sizeof(Packet));
  const BOOL started=WriteFile(server.value,written.data(),expectedBytes,nullptr,&operation);
  const DWORD error=started?ERROR_SUCCESS:GetLastError();nativeWriteResult=error;
  SetEvent(pending.value);
  const bool complete=(started||error==ERROR_IO_PENDING)&&
      GetOverlappedResult(server.value,&operation,&bytes,TRUE)&&bytes==expectedBytes&&popped==count;
  writeSucceeded=complete;
  if(complete)g_lastCoverageRevision=snapshot.revision;
  g_eventFlushesActive=0;
 });
 int failure=0;
 if(WaitForSingleObject(pending.value,5000)!=WAIT_OBJECT_0||nativeWriteResult!=ERROR_IO_PENDING)failure=13;
 // A finite probe must leave the real pending write and queue ownership intact.
 if(!failure&&(DrainMonitorPipeServer(25,&detach)||writeSucceeded))failure=14;
 std::thread waiter([&]{drainSucceeded=DrainMonitorPipeServer(INFINITE,&detach);SetEvent(drained.value);});
 // Exceed the worker's old 2000ms cutoff while its actual pipe write is pending.
 const DWORD early=WaitForSingleObject(drained.value,2200);
 if(!failure&&early!=WAIT_TIMEOUT)failure=15;
 if(!failure){
  auto* buffer=reinterpret_cast<unsigned char*>(received.data());
  const auto total=received.size()*sizeof(Packet);std::size_t offset=0;
  while(offset<total){
   DWORD bytes=0;const DWORD wanted=static_cast<DWORD>((std::min)(std::size_t{1373},total-offset));
   if(!ReadFile(client.value,buffer+offset,wanted,&bytes,nullptr)||!bytes){failure=16;break;}
   offset+=bytes;
  }
 }
 if(failure){detach=true;CancelIoEx(server.value,nullptr);}
 writer.join();
 if(WaitForSingleObject(drained.value,5000)!=WAIT_OBJECT_0){failure=17;detach=true;}
 waiter.join();
 if(!failure&&(!writeSucceeded||!drainSucceeded||std::memcmp(expected.data(),received.data(),count*sizeof(Packet))))failure=18;
 if(failure){std::printf("FAIL native slow-reader case=%d error=%lu\n",failure,nativeWriteResult.load());return failure;}
 std::puts("PASS slow-reader: actual pending native write retained beyond 2000ms; all bytes match before drain completes");
 if(!DrainMonitorPipeServer(0,&detach))return 19;
 // Detach must release the worker even if the final coverage revision is unsent.
 g_lastCoverageRevision=0;ResetEvent(drained.value);drainSucceeded=true;
 std::thread cancelled([&]{drainSucceeded=DrainMonitorPipeServer(INFINITE,&detach);SetEvent(drained.value);});
 if(WaitForSingleObject(drained.value,25)!=WAIT_TIMEOUT){detach=true;cancelled.join();return 20;}
 detach=true;const DWORD detached=WaitForSingleObject(drained.value,5000);cancelled.join();
 if(detached!=WAIT_OBJECT_0||drainSucceeded||g_lastCoverageRevision!=0)return 21;
 std::puts("PASS detach: exits without inventing final coverage completion");
 detach=false;
 // Closing the owned server models the sender's published original-pipe failure.
 g_pipeHandleValue=0;
 if(DrainMonitorPipeServer(INFINITE,&detach))return 22;
 std::puts("PASS pipe unavailable: incomplete drain is reported as failure");
 g_queueWakeEvent=nullptr;
 return 0;
}
'''.replace("QUEUE", (ROOT / "APIMonitor_x64/core/PendingMonitorPackets.h").as_posix()).replace("DRAIN", drain)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compile-only", action="store_true")
    args = parser.parse_args()
    compiler = Path(shutil.which("cl") or "").resolve()
    if not compiler.is_file() or tuple(p.lower() for p in compiler.parts[-3:]) != ("hostx64", "x64", "cl.exe"):
        raise SystemExit("An existing HostX64/x64 developer environment is required.")
    folder = ROOT / "tools/api_monitor/x64/Release/pipe_shutdown_drain"
    output = ROOT / "Ksword5.1/x64/Release"
    folder.mkdir(parents=True, exist_ok=True)
    cpp = folder / "fixture.cpp"
    exe = output / "ApiMonitorPipeShutdownDrainValidation.exe"
    cpp.write_text(source, encoding="utf-8")
    print(f"IntDir={folder}\nOutDir={output}\nHostX64={compiler}", flush=True)
    subprocess.run([str(compiler), "/nologo", "/EHsc", "/std:c++20", "/utf-8",
                    "/I" + str(ROOT / "APIMonitor_x64"), str(cpp),
                    "/Fe:" + str(exe), "/Fo:" + str(folder / "fixture.obj"),
                    "/Fd:" + str(folder / "compiler.pdb"), "/link", "/INCREMENTAL:NO",
                    "/PDB:" + str(output / "ApiMonitorPipeShutdownDrainValidation.pdb")],
                   cwd=folder, check=True, creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    if not args.compile_only:
        subprocess.run([str(exe)], check=True, timeout=20)


if __name__ == "__main__":
    main()
