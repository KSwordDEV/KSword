"""Exercise the production coverage sender over real local pipes and cancellation."""
import argparse
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
pipe = (ROOT / 'APIMonitor_x64/core/MonitorPipe.cpp').read_text(encoding='utf-8-sig')
write = pipe[pipe.index('        struct PendingPipeWrite'):pipe.index('        // 单包调用保持')]
close = pipe[pipe.index('        void ClosePipeLocked('):pipe.index('        // WritePendingPacketLocked')]
flush_begin = pipe.index('    std::uint32_t FlushCoverageSnapshot(const std::uint32_t budget)')
flush = pipe[flush_begin:
             pipe.index('    std::uint32_t FlushPendingMonitorEvents(const std::uint32_t maxPacketsToFlush)', flush_begin)]
source = r'''
#define NOMINMAX
#include <Windows.h>
#include <atomic>
#include <cstdio>
#include <cstring>
#include <memory>
#include <iterator>
#include <thread>
#include <vector>
#include "COVERAGE"
#include "COMMON"
#include "DIAGNOSTICS"
using namespace ks::winapi_monitor;
struct CoverageSnapshot {
 std::uint64_t session=123,revision=1;
 std::vector<ApiMonitorEventPacket> items;
};
static HANDLE g_pipeHandle=INVALID_HANDLE_VALUE,g_senderStopEvent=nullptr,pendingObserved=nullptr;
static std::atomic_uintptr_t g_pipeHandleValue{0};
static std::atomic_bool g_senderStopFlag{false},businessPending{false};
static SRWLOCK g_pipeLock=SRWLOCK_INIT,g_queueLock=SRWLOCK_INIT;
static std::atomic_uint64_t g_lastCoverageRevision{0};
static std::shared_ptr<const CoverageSnapshot> latest,g_sendingCoverage;
static unsigned g_coverageSendIndex=0,writeCalls=0,createdEvents=0;
static bool eventFailure=false,yieldAfterFirst=false,shortWrites=false;
static std::atomic_uint cancelled{0},settled{0};
static constexpr char kDefinitionSha256[65]="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
struct Queue { bool Empty()const{return !businessPending.load();} } g_pendingPackets;
static auto LatestCoverageSnapshot(){return latest;}
static BOOL TracedWrite(HANDLE h,LPCVOID data,DWORD bytes,LPDWORD count,LPOVERLAPPED ov){
 ++writeCalls;if(shortWrites&&bytes>137)bytes=137;
 const BOOL result=::WriteFile(h,data,bytes,count,ov);const DWORD error=GetLastError();
 if(!result&&error==ERROR_IO_PENDING&&pendingObserved)SetEvent(pendingObserved);
 SetLastError(error);return result;
}
static BOOL TracedResult(HANDLE h,LPOVERLAPPED ov,LPDWORD count,BOOL wait){
 const BOOL result=::GetOverlappedResult(h,ov,count,wait);const DWORD error=GetLastError();
 if(cancelled&&(result||error!=ERROR_IO_INCOMPLETE))++settled;
 if(result&&yieldAfterFirst){businessPending=true;yieldAfterFirst=false;}
 SetLastError(error);return result;
}
static BOOL TracedCancel(HANDLE h,LPOVERLAPPED ov){++cancelled;return ::CancelIoEx(h,ov);}
#define WriteFile TracedWrite
#define GetOverlappedResult TracedResult
#define CancelIoEx TracedCancel
WRITE
#undef WriteFile
#undef GetOverlappedResult
#undef CancelIoEx
CLOSE
static HANDLE CoverageEvent(LPSECURITY_ATTRIBUTES a,BOOL manual,BOOL initial,LPCWSTR name){
 ++createdEvents;
 if(eventFailure){SetLastError(ERROR_NOT_ENOUGH_MEMORY);return nullptr;}
 return ::CreateEventW(a,manual,initial,name);
}
#define CreateEventW CoverageEvent
FLUSH
#undef CreateEventW
struct Handle {
 HANDLE value=nullptr;
 explicit Handle(HANDLE h=nullptr):value(h){}
 ~Handle(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);}
 void reset(){if(value&&value!=INVALID_HANDLE_VALUE)CloseHandle(value);value=nullptr;}
};
static int exercise(int mode){
 const auto name=L"\\\\.\\pipe\\KswordCoverageEvent_"+std::to_wstring(GetCurrentProcessId())+L"_"+std::to_wstring(mode);
 Handle server(CreateNamedPipeW(name.c_str(),PIPE_ACCESS_OUTBOUND|FILE_FLAG_OVERLAPPED,
  PIPE_TYPE_BYTE|PIPE_READMODE_BYTE|PIPE_WAIT,1,mode<2?65536:1000,1000,0,nullptr));
 Handle client(CreateFileW(name.c_str(),GENERIC_READ,0,nullptr,OPEN_EXISTING,0,nullptr));
 Handle stop(CreateEventW(nullptr,TRUE,FALSE,nullptr)),pending(CreateEventW(nullptr,TRUE,FALSE,nullptr));
 if(server.value==INVALID_HANDLE_VALUE||client.value==INVALID_HANDLE_VALUE||!stop.value||!pending.value)return 1;
 g_pipeHandle=server.value;g_pipeHandleValue=reinterpret_cast<std::uintptr_t>(server.value);
 g_senderStopEvent=stop.value;pendingObserved=pending.value;g_senderStopFlag=false;
 g_lastCoverageRevision=0;g_sendingCoverage.reset();g_coverageSendIndex=0;
 businessPending=false;writeCalls=createdEvents=0;cancelled=settled=0;eventFailure=false;yieldAfterFirst=false;shortWrites=mode==4;
 auto snapshot=std::make_shared<CoverageSnapshot>();snapshot->items.resize(129);
 for(unsigned i=0;i<snapshot->items.size();++i){auto& row=snapshot->items[i];row.apiId=i+1;
  row.pid=GetCurrentProcessId();row.eventKind=static_cast<unsigned>(EventKind::CoverageItem);
  row.snapshotIndex=i;row.coverageState=static_cast<unsigned>(CoverageState::Installed);}
 latest=snapshot;
 const auto check=[&](bool ok,int code){if(!ok)printf("FAIL mode=%d code=%d writes=%u events=%u\n",mode,code,writeCalls,createdEvents);return ok;};
 int error=0;
 if(mode==0){
  // The next bounded write yields to business, even within a 64-packet caller budget.
  if(!check(FlushCoverageSnapshot(0)==0&&createdEvents==0&&!g_sendingCoverage,2))error=2;
  yieldAfterFirst=true;
  if(!error&&!check(FlushCoverageSnapshot(64)==16&&createdEvents==1&&writeCalls==1&&g_lastCoverageRevision==0,3))error=3;
  if(!error&&!check(FlushCoverageSnapshot(64)==0&&createdEvents==1,4))error=4;
  CoverageSnapshotReceiver receiver(GetCurrentProcessId(),snapshot->session);
  auto receive=[&](unsigned count){for(unsigned i=0;i<count;++i){ApiMonitorEventPacket row{};DWORD bytes=0;
   if(!ReadFile(client.value,&row,sizeof(row),&bytes,nullptr)||bytes!=sizeof(row))return false;
   receiver.consume(row);}return true;};
  if(!error&&!receive(16))error=5;
  businessPending=false;
  // A real API frame precedes continuation of the same coverage revision.
  ApiMonitorEventPacket business{};business.apiId=999;business.pid=GetCurrentProcessId();
  Handle ownEvent(CreateEventW(nullptr,TRUE,FALSE,nullptr));
  if(!error&&!WritePendingPacketLocked(business,ownEvent.value))error=6;
  ApiMonitorEventPacket actual{};DWORD bytes=0;
  if(!error&&(!ReadFile(client.value,&actual,sizeof(actual),&bytes,nullptr)||bytes!=sizeof(actual)||actual.apiId!=999))error=7;
  for(unsigned count: {64u,51u}){
   const auto before=createdEvents;
   if(!error&&!check(FlushCoverageSnapshot(64)==count&&createdEvents==before+1,8))error=8;
   if(!error&&!receive(count))error=9;
  }
  if(!error&&!check(!receiver.stale()&&receiver.items().size()==129&&receiver.revision()==1&&g_lastCoverageRevision==1,10))error=10;
  if(!error&&!check(FlushCoverageSnapshot(64)==0&&createdEvents==3&&writeCalls==10,11))error=11;
 }else if(mode==4){
  CoverageSnapshotReceiver receiver(GetCurrentProcessId(),snapshot->session);
  std::atomic_bool exact{true};
  std::thread reader([&]{for(unsigned i=0;i<131;++i){ApiMonitorEventPacket row{};unsigned offset=0;
   while(offset<sizeof(row)){DWORD bytes=0;
    if(!ReadFile(client.value,reinterpret_cast<unsigned char*>(&row)+offset,sizeof(row)-offset,&bytes,nullptr)||!bytes){exact=false;return;}
    offset+=bytes;}
   if(i>0&&i<130&&(row.apiId!=i||row.snapshotIndex!=i-1))exact=false;
   receiver.consume(row);}});
  unsigned total=0;for(unsigned budget:{1u,17u,31u,64u,64u})total+=FlushCoverageSnapshot(budget);
  if(total!=131)CancelSynchronousIo(reader.native_handle());
  reader.join();
  if(!check(total==131&&exact&&!receiver.stale()&&receiver.items().size()==129&&receiver.revision()==1&&g_lastCoverageRevision==1,15))error=15;
 }else if(mode==1){
  eventFailure=true;
  if(!check(FlushCoverageSnapshot(64)==0&&createdEvents==1&&!g_sendingCoverage&&g_lastCoverageRevision==0&&g_pipeHandle==INVALID_HANDLE_VALUE,12))error=12;
 }else{
  std::atomic_uint sent{0};
  std::thread writer([&]{sent=FlushCoverageSnapshot(64);});
  const DWORD observed=WaitForSingleObject(pending.value,5000);
  if(mode==2)SetEvent(stop.value);else client.reset();
  writer.join();
  if(!check(observed==WAIT_OBJECT_0&&createdEvents==1&&sent<64&&!g_sendingCoverage&&g_lastCoverageRevision==0&&g_pipeHandle==INVALID_HANDLE_VALUE,13))error=13;
  if(mode==2&&!check(cancelled&&settled,14))error=14;
 }
 printf("coverage mode=%d status=%s writes=%u events=%u cancelled=%u settled=%u confirmedRevision=%llu\n",
  mode,error?"FAIL":"PASS",writeCalls,createdEvents,cancelled.load(),settled.load(),static_cast<unsigned long long>(g_lastCoverageRevision.load()));
 // ClosePipeLocked owns the native handle on failure.
 if(g_pipeHandle==INVALID_HANDLE_VALUE)server.value=nullptr;
 g_pipeHandle=INVALID_HANDLE_VALUE;g_senderStopEvent=nullptr;pendingObserved=nullptr;eventFailure=false;
 g_sendingCoverage.reset();latest.reset();businessPending=false;
 return error;
}
int main(){for(int mode=0;mode<5;++mode){if(const int error=exercise(mode))return error;}
 puts("PASS: original coverage wire/receiver, business priority after <=16 packets, 131 coverage packets in 9 writes, byte-short-write continuation, batch event lifetime, creation failure, pending cancellation and disconnect");}
'''
source = (source.replace('COVERAGE', (ROOT / 'shared/ApiMonitorCoverage.h').as_posix())
          .replace('COMMON', (ROOT / 'shared/usermode/backend/Common.h').as_posix())
          .replace('DIAGNOSTICS', (ROOT / 'APIMonitor_x64/core/MonitorDiagnostics.h').as_posix())
          .replace('WRITE', write).replace('CLOSE', close).replace('FLUSH', flush))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--build-only', action='store_true')
    mode.add_argument('--run-only', action='store_true')
    args = parser.parse_args()
    folder = ROOT / 'tools/api_monitor/obj/x64/Release/coverage_write_event'
    output = ROOT / 'Ksword5.1/x64/Release'
    exe = output / 'ApiMonitorCoverageWriteEventValidation.exe'
    flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS
    if not args.run_only:
        compiler = shutil.which('cl')
        if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
            raise SystemExit('An existing HostX64/x64 developer environment is required.')
        folder.mkdir(parents=True, exist_ok=True)
        output.mkdir(parents=True, exist_ok=True)
        cpp = folder / 'fixture.cpp'
        cpp.write_text(source, encoding='utf-8')
        print(f'IntDir={folder}\nOutDir={output}\nHostX64={compiler}', flush=True)
        compiled = subprocess.run([compiler, '/nologo', '/EHsc', '/std:c++20', '/utf-8', str(cpp),
                                   str(ROOT / 'shared/usermode/backend/Common.cpp'), '/Fe:' + str(exe),
                                   '/Fo:' + str(folder) + '\\', '/Fd:' + str(folder / 'compiler.pdb'),
                                   '/link', '/INCREMENTAL:NO'], cwd=folder, capture_output=True,
                                  text=True, encoding='mbcs', errors='backslashreplace', creationflags=flags)
        print(compiled.stdout, end='', flush=True)
        print(compiled.stderr, end='', flush=True)
        if compiled.returncode:
            raise SystemExit(compiled.returncode)
    if not args.build_only:
        subprocess.run([str(exe)], check=True, timeout=30, creationflags=flags)


if __name__ == '__main__':
    main()
