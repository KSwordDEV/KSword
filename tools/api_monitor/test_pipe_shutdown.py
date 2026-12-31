"""Exercise production pipe close and reusable write events over real local pipes."""
from pathlib import Path
import argparse
import shutil
import subprocess

root=Path(__file__).resolve().parents[2]
pipe=(root/"APIMonitor_x64/core/MonitorPipe.cpp").read_text(encoding="utf-8-sig")
begin=pipe.index("        void ClosePipeLocked(")
end=pipe.index("        // WritePendingPacketLocked",begin)
close=pipe[begin:end]
begin=pipe.index("        struct PendingPipeWrite")
end=pipe.index("        // 单包调用保持",begin)
write=pipe[begin:end]
begin=pipe.index("    static std::uint32_t WritePendingPacketBatchLocked(")
end=pipe.index("    // Hook传入",begin)
batch=pipe[begin:end]
source=r'''
#define NOMINMAX
#include <Windows.h>
#include <algorithm>
#include <atomic>
#include <iterator>
#include <thread>
#include <cstdio>
#include <cstring>
#include <vector>
#include "COVERAGE"
#include "RESUME"
#include "DIAGNOSTICS"
static std::atomic_uintptr_t g_pipeHandleValue{0};
static HANDLE g_pipeHandle=INVALID_HANDLE_VALUE;
static std::atomic_bool g_senderStopFlag{false};
static HANDLE g_senderStopEvent=nullptr;
static HANDLE pendingObserved=nullptr;
static std::atomic_uint cancelRequests{0},settledAfterCancel{0};
static unsigned writeCalls=0;
static DWORD fragmentBytes=0;
static HANDLE* disconnectAfterCompletion=nullptr;
static std::vector<unsigned char> actualReadPrefix;
static BOOL ObservedWriteFile(HANDLE h,LPCVOID buffer,DWORD bytes,LPDWORD written,LPOVERLAPPED operation){
 ++writeCalls;
 if(fragmentBytes)bytes=(std::min)(bytes,fragmentBytes); // Controlled native fragments; no fabricated return values.
 const BOOL result=::WriteFile(h,buffer,bytes,written,operation);const DWORD error=::GetLastError();
 if(!result&&error==ERROR_IO_PENDING&&pendingObserved)::SetEvent(pendingObserved);
 ::SetLastError(error);return result;
}
static BOOL ObservedCancelIoEx(HANDLE h,LPOVERLAPPED operation){
 ++cancelRequests;return ::CancelIoEx(h,operation);
}
static BOOL ObservedGetOverlappedResult(HANDLE h,LPOVERLAPPED operation,LPDWORD bytes,BOOL wait){
 const BOOL result=::GetOverlappedResult(h,operation,bytes,wait);const DWORD error=::GetLastError();
 if(cancelRequests&&(result||error!=ERROR_IO_INCOMPLETE))++settledAfterCancel;
 if(result&&*bytes&&disconnectAfterCompletion){
  actualReadPrefix.resize(*bytes);DWORD read=0;
  if(!ReadFile(*disconnectAfterCompletion,actualReadPrefix.data(),*bytes,&read,nullptr))actualReadPrefix.clear();
  else actualReadPrefix.resize(read);
  CloseHandle(*disconnectAfterCompletion);*disconnectAfterCompletion=nullptr;disconnectAfterCompletion=nullptr;
 }
 ::SetLastError(error);return result;
}
#define WriteFile ObservedWriteFile
#define CancelIoEx ObservedCancelIoEx
#define GetOverlappedResult ObservedGetOverlappedResult
WRITE
#undef WriteFile
#undef CancelIoEx
#undef GetOverlappedResult
CLOSE
using namespace ks::winapi_monitor;
using ResumeStage=Ksword::Evidence::ApiResumeProducerStage;
constexpr std::uint32_t kMaxFlushBatchCount=256;
static std::atomic_uint64_t g_writtenTicket{0};
struct Confirmation{unsigned api,writeCall;};
static std::vector<Confirmation> confirmations;
static void RecordResumeWriteStage(const ApiMonitorEventPacket& packet,ResumeStage){confirmations.push_back({packet.apiId,writeCalls});}
// This wire fixture uses only ordinary/internal packets. It does not validate migration source predicates.
static bool StrongDestinationReturn(const ApiMonitorEventPacket&){return false;}
BATCH
int run(bool discard){
 const auto name=L"\\\\.\\pipe\\KswordCloseTest_"+std::to_wstring(GetCurrentProcessId())+(discard?L"_discard":L"_keep");
 HANDLE server=CreateNamedPipeW(name.c_str(),PIPE_ACCESS_OUTBOUND,PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,65536,65536,0,nullptr);
 HANDLE written=CreateEventW(nullptr,TRUE,FALSE,nullptr),peeked=CreateEventW(nullptr,TRUE,FALSE,nullptr),closed=CreateEventW(nullptr,TRUE,FALSE,nullptr);
 std::atomic_bool writeOk{true};
 std::thread writer([&]{
  ConnectNamedPipe(server,nullptr);ApiMonitorEventPacket p{};p.pid=42;p.sessionIdentity=123;
  DWORD count=0;auto send=[&]{if(!WriteFile(server,&p,sizeof(p),&count,nullptr)||count!=sizeof(p))writeOk=false;};
  wcscpy_s(p.apiName,L"HooksRemoved");p.snapshotRevision=7;send();
  p.eventKind=static_cast<unsigned>(EventKind::CoverageBegin);p.snapshotCount=5;p.snapshotRevision=7;send();
  p.eventKind=static_cast<unsigned>(EventKind::CoverageItem);for(unsigned i=0;i<5;++i){p.snapshotIndex=i;send();}
  p.eventKind=static_cast<unsigned>(EventKind::CoverageEnd);p.snapshotIndex=5;send();
  SetEvent(written);WaitForSingleObject(peeked,10000);g_pipeHandle=server;g_pipeHandleValue=reinterpret_cast<uintptr_t>(server);
  ClosePipeLocked(discard);SetEvent(closed);
 });
 HANDLE client=CreateFileW(name.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr);ApiMonitorEventPacket p{};DWORD count=0;
 const bool removed=ReadFile(client,&p,sizeof(p),&count,nullptr)&&count==sizeof(p)&&wcscmp(p.apiName,L"HooksRemoved")==0;
 WaitForSingleObject(written,10000);DWORD available=0;const bool peekOk=PeekNamedPipe(client,nullptr,0,nullptr,&available,nullptr)!=FALSE;
 SetEvent(peeked);WaitForSingleObject(closed,10000);CoverageSnapshotReceiver receiver(42,123);unsigned packets=0;DWORD error=0;
 while(ReadFile(client,&p,sizeof(p),&count,nullptr)&&count){if(count!=sizeof(p)){error=ERROR_INVALID_DATA;break;}receiver.consume(p);++packets;}
 if(!error)error=GetLastError();CloseHandle(client);writer.join();CloseHandle(written);CloseHandle(peeked);CloseHandle(closed);
 printf("discard=%d peekBytes=%lu packets=%u complete=%d eofError=%lu\n",discard?1:0,available,packets,receiver.stale()?0:1,error);
 return !writeOk||!removed||!peekOk||available!=7000||(discard?(packets!=0||!receiver.stale()):(packets!=7||receiver.stale()||receiver.revision()!=7));
}
struct OwnedHandle{
 HANDLE value=nullptr;
 explicit OwnedHandle(HANDLE h=nullptr):value(h){}
 ~OwnedHandle(){reset();}
 void reset(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);value=nullptr;}
 bool valid()const{return value&&value!=INVALID_HANDLE_VALUE;}
 OwnedHandle(const OwnedHandle&)=delete;
 OwnedHandle& operator=(const OwnedHandle&)=delete;
};
int writeCase(int mode){
 // mode 0: reuse one initially-signalled event for distinct complete frames.
 // mode 1/2: observe a real pending kernel write, then request stop/break the pipe.
 const auto name=L"\\\\.\\pipe\\KswordWriteEventTest_"+std::to_wstring(GetCurrentProcessId())+L"_"+std::to_wstring(mode);
 OwnedHandle server(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED,
  PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,1000,1000,0,nullptr));
 OwnedHandle client(CreateFileW(name.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr));
 OwnedHandle event(CreateEventW(nullptr,TRUE,TRUE,nullptr)),stop(CreateEventW(nullptr,TRUE,FALSE,nullptr));
 OwnedHandle pending(CreateEventW(nullptr,TRUE,FALSE,nullptr));
 if(!server.valid()||!client.valid()||!event.valid()||!stop.valid()||!pending.valid())return 30;
 g_pipeHandle=server.value;g_senderStopFlag=false;g_senderStopEvent=stop.value;pendingObserved=pending.value;
 cancelRequests=0;settledAfterCancel=0;
 ApiMonitorEventPacket packet{};packet.pid=GetCurrentProcessId();
 if(mode==0){
  for(unsigned id=1;id<=3;++id){
   packet.apiId=id;DWORD flags=0;
   if(!WritePendingPacketLocked(packet,event.value)||!GetHandleInformation(event.value,&flags))return 31;
   ApiMonitorEventPacket read{};DWORD bytes=0;
   if(!ReadFile(client.value,&read,sizeof(read),&bytes,nullptr)||bytes!=sizeof(read)||read.apiId!=id||read.pid!=packet.pid)return 32;
  }
 }else{
  std::atomic_uint completed{0};std::atomic_bool rejected{false};
  std::thread writer([&]{
   for(unsigned id=0;id<4096;++id){packet.apiId=id;
    if(!WritePendingPacketLocked(packet,event.value)){rejected=true;return;}
    ++completed;
   }
  });
  const DWORD observed=WaitForSingleObject(pending.value,5000);
  if(mode==1)SetEvent(stop.value);else client.reset();
  // The original production writer must settle its OVERLAPPED before returning.
  writer.join();
  DWORD flags=0;
  if(observed!=WAIT_OBJECT_0||!rejected||completed==4096||!GetHandleInformation(event.value,&flags))return 33;
  if(mode==1&&(!cancelRequests||!settledAfterCancel))return 34;
  printf("write mode=%d actualPending=1 completed=%u rejected=1 cancelRequests=%u settledAfterCancel=%u borrowedEventAlive=1\n",
   mode,completed.load(),cancelRequests.load(),settledAfterCancel.load());
 }
 pendingObserved=nullptr;g_senderStopEvent=nullptr;g_senderStopFlag=false;g_pipeHandle=INVALID_HANDLE_VALUE;
 return 0;
}
int batchCase(int mode){
 const auto name=L"\\\\.\\pipe\\KswordBatchWriteTest_"+std::to_wstring(GetCurrentProcessId())+L"_"+std::to_wstring(mode);
 OwnedHandle server(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED,
  PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,mode==3?1000:65536,1000,0,nullptr));
 OwnedHandle client(CreateFileW(name.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr));
 OwnedHandle event(CreateEventW(nullptr,TRUE,TRUE,nullptr)),stop(CreateEventW(nullptr,TRUE,FALSE,nullptr));
 OwnedHandle pending(CreateEventW(nullptr,TRUE,FALSE,nullptr));
 if(!server.valid()||!client.valid()||!event.valid()||!stop.valid()||!pending.valid())return 40;
 g_pipeHandle=server.value;g_senderStopFlag=false;g_senderStopEvent=stop.value;pendingObserved=pending.value;
 writeCalls=0;cancelRequests=0;settledAfterCancel=0;confirmations.clear();actualReadPrefix.clear();g_writtenTicket=699;
 fragmentBytes=(mode==1||mode==2)?1501:0;
 ApiMonitorEventPacket packets[16]{};
 const unsigned count=mode==3?16:6;
 for(unsigned i=0;i<count;++i){packets[i].pid=GetCurrentProcessId();packets[i].apiId=101+i;packets[i].category=static_cast<unsigned>(EventCategory::File);}
 if(mode!=3)packets[2].category=static_cast<unsigned>(EventCategory::Internal);
 if(mode==2)disconnectAfterCompletion=&client.value;
 std::uint32_t confirmed=0;
 if(mode==3){
  std::thread writer([&]{confirmed=WritePendingPacketBatchLocked(packets,count,event.value,700);});
  const DWORD observed=WaitForSingleObject(pending.value,5000);SetEvent(stop.value);writer.join();
  if(observed!=WAIT_OBJECT_0||!cancelRequests||!settledAfterCancel||confirmed>=count)return 41;
 }else confirmed=WritePendingPacketBatchLocked(packets,count,event.value,700);
 const unsigned expected=mode==2?1:mode==3?confirmed:count;
 if(confirmed!=expected||g_writtenTicket!=699+expected||confirmations.size()!=expected)return 42;
 for(unsigned i=0;i<expected;++i)if(confirmations[i].api!=101+i)return 43;
 if(mode==0&&(writeCalls!=2||confirmations[2].writeCall!=1||confirmations[3].writeCall!=2))return 44;
 if(mode==1&&(writeCalls!=4||confirmations[0].writeCall!=1||confirmations[1].writeCall!=2))return 45;
 if(mode==2&&(actualReadPrefix.size()!=1501||memcmp(actualReadPrefix.data(),packets,1501)))return 46;
 if(mode<2){
  std::vector<unsigned char> bytes(count*sizeof(ApiMonitorEventPacket));std::size_t offset=0;
  // Deliberately fragmented reads also cross packet boundaries; compare every byte of the true stream.
  while(offset<bytes.size()){DWORD got=0;const auto want=static_cast<DWORD>((std::min)(std::size_t{1373},bytes.size()-offset));
   if(!ReadFile(client.value,bytes.data()+offset,want,&got,nullptr)||!got)return 47;offset+=got;
  }
  if(memcmp(bytes.data(),packets,bytes.size()))return 48;
 }
 DWORD flags=0;if(!GetHandleInformation(event.value,&flags))return 49;
 printf("batch mode=%d confirmed=%u ticket=%llu nativeWriteCalls=%u forcedNativeFragmentBytes=%lu cancelRequests=%u settledAfterCancel=%u\n",
  mode,confirmed,static_cast<unsigned long long>(g_writtenTicket.load()),writeCalls,fragmentBytes,cancelRequests.load(),settledAfterCancel.load());
 pendingObserved=nullptr;disconnectAfterCompletion=nullptr;fragmentBytes=0;g_senderStopEvent=nullptr;g_senderStopFlag=false;g_pipeHandle=INVALID_HANDLE_VALUE;
 return 0;
}
int main(){
 if(run(true)||run(false))return 1;
 for(int mode=0;mode<3;++mode){const int error=writeCase(mode);if(error)return error;}
 for(int mode=0;mode<4;++mode){const int error=batchCase(mode);if(error)return error;}
 puts("PASS: graceful close, real batch byte stream/control boundary, controlled native fragments with exact prefix tickets, pending cancellation/disconnect and borrowed-event lifetime");
}
'''.replace("COVERAGE",(root/"shared/ApiMonitorCoverage.h").as_posix()).replace("RESUME",(root/"shared/evidence/ApiThreadResumeFields.h").as_posix()).replace("DIAGNOSTICS",(root/"APIMonitor_x64/core/MonitorDiagnostics.h").as_posix()).replace("WRITE",write).replace("CLOSE",close).replace("BATCH",batch)

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--compile-only",action="store_true")
    args=parser.parse_args()
    compiler=Path(shutil.which("cl") or "").resolve()
    if not compiler.is_file() or tuple(p.lower() for p in compiler.parts[-3:])!=("hostx64","x64","cl.exe"):
        raise SystemExit("An existing HostX64/x64 developer environment is required.")
    folder=root/"tools/api_monitor/x64/Release/pipe_shutdown"
    output=root/"Ksword5.1/x64/Release"
    folder.mkdir(parents=True,exist_ok=True);output.mkdir(parents=True,exist_ok=True)
    cpp=folder/"fixture.cpp";exe=output/"ApiMonitorPipeShutdownValidation.exe"
    cpp.write_text(source,encoding="utf-8")
    print(f"IntDir={folder}\nOutDir={output}\nHostX64={compiler}",flush=True)
    subprocess.run([str(compiler),"/nologo","/EHsc","/std:c++20","/utf-8",str(cpp),
                    "/Fe:"+str(exe),"/Fo:"+str(folder/"fixture.obj"),"/Fd:"+str(folder/"compiler.pdb"),
                    "/link","/INCREMENTAL:NO","/PDB:"+str(output/"ApiMonitorPipeShutdownValidation.pdb")],
                   cwd=folder,check=True,creationflags=subprocess.BELOW_NORMAL_PRIORITY_CLASS)
    if not args.compile_only:
        subprocess.run([str(exe)],check=True,timeout=30)

if __name__=="__main__":
    main()
