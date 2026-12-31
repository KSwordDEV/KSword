"""Exercise production allocation failure, control reserve and loss notification over a real pipe."""
from pathlib import Path
import argparse
import shutil
import subprocess
import sys
import generate_definitions
root=Path(__file__).resolve().parents[2]
agent=(root/'APIMonitor_x64/MonitorAgent.cpp').read_text(encoding='utf-8-sig')
scope_state=agent[agent.index('        std::atomic<std::shared_ptr<const ks::winapi_monitor::MonitorThreadScope>> g_threadScope'):agent.index('        bool OpenThreadScopeMapping(')]
tracked=agent[agent.index('    bool CurrentThreadTracked()'):agent.index('    void RequestStop()')]
code=r'''
#include <thread>
#include <cstdio>
#include "PCH_PATH"
static bool queueAllocationFails=false;
static thread_local unsigned bypassDepth=0;
static unsigned allocationOutsideBypass=0;
static LPVOID WINAPI QueueHeapAlloc(HANDLE heap,DWORD flags,SIZE_T bytes){
 if(!bypassDepth)++allocationOutsideBypass;
 if(queueAllocationFails)return nullptr;
 return ::HeapAlloc(heap,flags,bytes);
}
#define HeapAlloc QueueHeapAlloc
#include "SOURCE_PATH"
#undef HeapAlloc
#include "COVERAGE_PATH"
#include "RECEIVER_PATH"
namespace apimon {
 const MonitorConfig& ActiveConfig(){static MonitorConfig value;return value;}
 bool StopRequested(){return false;}
 bool testPaused=false;
 bool EventsPaused(){return testPaused;}
 bool IsStopFlagPresent(const MonitorConfig&){return false;}
 ScopedInlineHookInternalBypass::ScopedInlineHookInternalBypass(){++bypassDepth;m_entered=true;}
 ScopedInlineHookInternalBypass::~ScopedInlineHookInternalBypass(){if(m_entered)--bypassDepth;}
 namespace { SCOPE_STATE }
 TRACKED
}
int main(){
 using namespace apimon;using namespace ks::winapi_monitor;
 MonitorConfig config;config.sessionId=L"loss-session";BeginCoverageSession(config);
 SetLastError(123);if(!CurrentThreadTracked()||GetLastError()!=123)return 30;
 auto excluded=std::make_shared<MonitorThreadScope>();excluded->wholeProcess=false;
 g_threadScope.store(excluded);
 if(CurrentThreadTracked()||SendMonitorEventRaw(EventCategory::File,L"test",L"scope-rejected",0,L"")||
    !g_pendingPackets.Empty()||g_droppedPacketCount.load()!=0)return 31;
 g_threadScope.store(nullptr); // the real default no-scope path is used below
 queueAllocationFails=true; // fail only queue growth, not host memory or pipe I/O
 for(size_t i=0;i<PendingMonitorPackets::InitialCapacity-PendingMonitorPackets::ControlReserve;++i)
  if(!SendMonitorEventRaw(EventCategory::File,L"test",L"event",0,L""))return 1;
 for(int i=0;i<73;++i)if(SendMonitorEventRaw(EventCategory::File,L"test",L"event",0,L""))return 2;
 for(size_t i=0;i<PendingMonitorPackets::ControlReserve;++i)
  if(!SendMonitorEventRaw(EventCategory::Internal,L"Agent",L"HooksInstalled",0,L""))return 3;
 if(SendMonitorEventRaw(EventCategory::Internal,L"Agent",L"excess",0,L""))return 4;
 if(g_droppedPacketCount.load()!=74)return 5;
 FlushPendingMonitorEvents(10);
 if(g_droppedPacketCount.load()!=84)return 6;
 auto name=buildPipeNameForPid(GetCurrentProcessId())+L"_loss_test";
 HANDLE server=CreateNamedPipeW(name.c_str(),PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED,PIPE_TYPE_BYTE|PIPE_WAIT,1,65536,65536,0,nullptr);
 HANDLE client=CreateFileW(name.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr);
 if(server==INVALID_HANDLE_VALUE||client==INVALID_HANDLE_VALUE)return 7;
 g_pipeHandle=server;g_senderStopEvent=CreateEventW(nullptr,TRUE,FALSE,nullptr);
 std::vector<ApiMonitorEventPacket> rows(3);
 for(size_t i=0;i<rows.size();++i){rows[i].apiId=static_cast<unsigned>(i+1);rows[i].coverageState=static_cast<unsigned>(CoverageState::Installed);}
 PublishCoverageSnapshot(rows);
 const auto snapshot=LatestCoverageSnapshot();if(!snapshot||snapshot->revision!=1)return 20;
 PublishCoverageSnapshot(rows);if(LatestCoverageSnapshot()->revision!=1)return 21;
 // Publishing a snapshot bypasses queue allocation, but actual sending yields
 // to the pending business FIFO. Do not erase unconsumed packets for this check.
 const auto queued=g_pendingPackets.Size();
 if(FlushCoverageSnapshot(64)!=0||g_pendingPackets.Size()!=queued)return 22;
 if(FlushPendingMonitorEvents(2)!=2)return 8;
 ApiMonitorEventPacket notice{};DWORD read=0;
 if(!ReadFile(client,&notice,sizeof(notice),&read,nullptr)||read!=sizeof(notice))return 9;
 if(wcscmp(notice.apiName,L"EventsDropped")||wcscmp(notice.detailText,L"84"))return 10;
 for(int i=0;i<2;++i)if(!ReadFile(client,&notice,sizeof(notice),&read,nullptr)||read!=sizeof(notice))return 11;
 while(!g_pendingPackets.Empty()){
  const auto count=static_cast<std::uint32_t>((std::min)(std::size_t{32},g_pendingPackets.Size()));
  if(FlushPendingMonitorEvents(count)!=count)return 25;
  for(std::uint32_t i=0;i<count;++i)if(!ReadFile(client,&notice,sizeof(notice),&read,nullptr)||read!=sizeof(notice))return 26;
 }
 if(g_droppedPacketCount.load()!=84)return 27;
 if(FlushCoverageSnapshot(64)!=5)return 28;
 CoverageSnapshotReceiver receiver(GetCurrentProcessId(),sessionIdentity(config.sessionId));ApiMonitorEventPacket frame{};
 for(int i=0;i<5;++i){DWORD got=0;if(!ReadFile(client,&frame,sizeof(frame),&got,nullptr)||got!=sizeof(frame))return 23;receiver.consume(frame);}
 if(receiver.stale()||receiver.items().size()!=3)return 24;
 StopMonitorPipeServer();CloseHandle(client);CloseHandle(g_senderStopEvent);g_senderStopEvent=nullptr;
 if(g_droppedPacketCount.load()!=0||!g_pendingPackets.Empty())return 12;
 testPaused=true;
 if(SendMonitorEventRaw(EventCategory::File,L"test",L"paused",0,L""))return 15;
 if(!SendMonitorEventRaw(EventCategory::Internal,L"Agent",L"paused-control",0,L""))return 16;
 if(g_pendingPackets.Size()!=1)return 17;
 g_pendingPackets.Clear();testPaused=false;
 if(!SendMonitorEventRaw(EventCategory::Unknown,L"Raw",L"entry",0,L"",EventResultKind::EntryOnly))return 13;
 if(!g_pendingPackets.Front()||g_pendingPackets.Front()->resultKind!=static_cast<uint32_t>(EventResultKind::EntryOnly))return 14;
 if(allocationOutsideBypass||bypassDepth)return 29;
 printf("PASS: independent full coverage/stable revisions/business priority, controlled OOM, internal reserve, unsent84 accounting, loss notice, pause, reset and EntryOnly\n");
}
'''.replace("PCH_PATH",(root/"APIMonitor_x64/pch.h").as_posix()).replace("SOURCE_PATH",(root/"APIMonitor_x64/core/MonitorPipe.cpp").as_posix()).replace("COVERAGE_PATH",(root/"APIMonitor_x64/core/MonitorCoverage.cpp").as_posix()).replace("RECEIVER_PATH",(root/"shared/ApiMonitorCoverage.h").as_posix()).replace('SCOPE_STATE',scope_state).replace('TRACKED',tracked)


def main():
 parser=argparse.ArgumentParser(description=__doc__)
 mode=parser.add_mutually_exclusive_group()
 mode.add_argument('--build-only',action='store_true')
 mode.add_argument('--run-only',action='store_true')
 args=parser.parse_args()
 folder=root/'tools/api_monitor/obj/x64/Release/event_loss'
 output=root/'Ksword5.1/x64/Release'
 executable=output/'ApiMonitorEventLossValidation.exe'
 flags=subprocess.CREATE_NO_WINDOW|subprocess.BELOW_NORMAL_PRIORITY_CLASS
 if not args.run_only:
  compiler=shutil.which('cl')
  if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
   raise SystemExit('An existing HostX64/x64 developer environment is required.')
  folder.mkdir(parents=True,exist_ok=True);output.mkdir(parents=True,exist_ok=True)
  generated=folder/'generated';generated.mkdir(exist_ok=True)
  cpp=folder/'fixture.cpp';cpp.write_text(code,encoding='utf-8')
  generate_definitions.generate(root/'APIMonitor_x64/api_monitor_definitions.json',generated)
  dependencies=[root/'APIMonitor_x64/hook'/name for name in (
   'ApiSectionReferencePin.cpp','ApiSectionMapReturnObservation.cpp',
   'ApiContextRestoreObservation.cpp','ApiCallbackTransferObservation.cpp','ApiThreadTargetObservation.cpp')]
  dependencies.append(root/'shared/usermode/backend/Common.cpp')
  print(f'IntDir={folder}\nOutDir={output}\nHostX64={compiler}',flush=True)
  compiled=subprocess.run([compiler,'/nologo','/EHsc','/std:c++20','/utf-8','/MT','/I'+str(root/'APIMonitor_x64'),
                  '/I'+str(generated),str(cpp),*[str(path) for path in dependencies],
                  '/Fe:'+str(executable),'/Fo:'+str(folder)+'\\','/Fd:'+str(folder/'compiler.pdb'),
                  '/link','/INCREMENTAL:NO','Advapi32.lib','Ws2_32.lib'],cwd=folder,
                  stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='mbcs',errors='backslashreplace',
                  creationflags=flags)
  print(compiled.stdout,end='',flush=True)
  print(compiled.stderr,end='',file=sys.stderr,flush=True)
  print(f'COMPILER_EXIT={compiled.returncode}',flush=True)
  if compiled.returncode:
   raise SystemExit(compiled.returncode)
 if not args.build_only:
  subprocess.run([str(executable)],check=True,timeout=30,creationflags=flags)


if __name__=='__main__':
 main()
