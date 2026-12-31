"""Production near walker skips occupied regions, handles races and cancellation."""
from pathlib import Path
import argparse
import shutil
import subprocess

root=Path(__file__).resolve().parents[2]
source=r'''
#define NOMINMAX
#include <Windows.h>
#include <algorithm>
#include <cstdio>
#include <cstring>
using Allocate2=PVOID(WINAPI*)(HANDLE,PVOID,SIZE_T,ULONG,ULONG,MEM_EXTENDED_PARAMETER*,ULONG);
static unsigned systemCalls=0, systemSuccesses=0;
static Allocate2 nativeAllocate=nullptr;
PVOID WINAPI CheckedAllocate(HANDLE process,PVOID base,SIZE_T size,ULONG type,ULONG protection,MEM_EXTENDED_PARAMETER* parameters,ULONG count){
 ++systemCalls;
 if(count!=1 || parameters[0].Type!=MemExtendedParameterAddressRequirements)ExitProcess(91);
 const auto* requirements=static_cast<const MEM_ADDRESS_REQUIREMENTS*>(parameters[0].Pointer);
 if((reinterpret_cast<uintptr_t>(requirements->LowestStartingAddress)&65535)!=0
   ||(reinterpret_cast<uintptr_t>(requirements->HighestEndingAddress)&65535)!=65535)ExitProcess(92);
 auto* result=nativeAllocate(process,base,size,type,protection,parameters,count);if(result)++systemSuccesses;return result;
}
FARPROC WINAPI CheckedProc(HMODULE module,LPCSTR name){
 const auto result=::GetProcAddress(module,name);
 if(std::strcmp(name,"VirtualAlloc2")!=0)return result;
  if(!result)return nullptr;
  std::memcpy(&nativeAllocate,&result,sizeof(result));
 FARPROC checked=nullptr;auto function=&CheckedAllocate;std::memcpy(&checked,&function,sizeof(checked));return checked;
}
#define GetProcAddress CheckedProc
#include "HEADER"
#undef GetProcAddress
static bool cancelled=false;
bool Stop(){return cancelled;}
#define CHECK(x) do{if(!(x)){printf("FAIL %d %s\n",__LINE__,#x);return 1;}}while(0)
int main(){
 constexpr uintptr_t base=0x10000000, end=0x30000000, center=0x20000000;
 unsigned queries=0,allocations=0;
 auto query=[&](const void* address,MEMORY_BASIC_INFORMATION* r){++queries;auto p=reinterpret_cast<uintptr_t>(address);
  r->BaseAddress=reinterpret_cast<void*>(p>=base&&p<end?base:p&~uintptr_t{65535});r->RegionSize=p>=base&&p<end?end-base:65536;r->State=p>=base&&p<end?MEM_RESERVE:MEM_FREE;return true;};
 auto allocate=[&](void* p){++allocations;return static_cast<unsigned char*>(p);};
 auto* memory=apimon::detail::FindNearFreeRegion(center,65536,0x7fffffff,65536,query,allocate,&Stop);
 CHECK(memory&&queries<=3&&allocations==1);CHECK(reinterpret_cast<uintptr_t>(memory)<base||reinterpret_cast<uintptr_t>(memory)>=end);
 cancelled=true;queries=0;CHECK(!apimon::detail::FindNearFreeRegion(center,65536,0x7fffffff,65536,query,allocate,&Stop)&&queries==0);cancelled=false;
 unsigned failures=0;auto raced=[&](void* p)->unsigned char*{if(!failures++)return nullptr;return static_cast<unsigned char*>(p);};
  CHECK(apimon::detail::FindNearFreeRegion(center,65536,0x7fffffff,65536,query,raced,&Stop)&&failures==2);
  // A bounded interval may contain just its final aligned page. Neither a
  // granularity-sized upper rounding nor a failed first candidate may lose it.
   auto freeQuery=[&](const void* address,MEMORY_BASIC_INFORMATION* r){++queries;r->BaseAddress=const_cast<void*>(address);r->RegionSize=65536;r->State=MEM_FREE;return true;};
   // 查询内发生取消时，不允许随后调用分配器；失败分配期间取消也不能启动下一轮。
   auto cancelledQuery=[&](const void* address,MEMORY_BASIC_INFORMATION* r){cancelled=true;return freeQuery(address,r);};
   allocations=0;CHECK(!apimon::detail::FindNearFreeRegion(center,65536,0x7fffffff,65536,cancelledQuery,allocate,&Stop)&&allocations==0);cancelled=false;
   auto cancelledAllocation=[&](void*)->unsigned char*{++allocations;cancelled=true;return nullptr;};
   queries=0;CHECK(!apimon::detail::FindNearFreeRegion(center,65536,0x7fffffff,65536,freeQuery,cancelledAllocation,&Stop)&&allocations==1&&queries==1);cancelled=false;
   CHECK(apimon::detail::FindNearFreeRegion(center,center+65536,center+65536+4096,65536,freeQuery,allocate,&Stop)==reinterpret_cast<unsigned char*>(center+65536));
   CHECK(apimon::detail::FindNearFreeRegion(center,center-65536,center-65536+4096,65536,freeQuery,allocate,&Stop)==reinterpret_cast<unsigned char*>(center-65536));
   // 同侧第一次分配竞争不能跳过紧邻的第二个可用页，不能借另一方向成功掩盖问题。
   failures=0;CHECK(apimon::detail::FindNearFreeRegion(center,center+65536,center+131072+4096,65536,freeQuery,raced,&Stop)==reinterpret_cast<unsigned char*>(center+131072)&&failures==2);
  queries=0;CHECK(!apimon::detail::FindNearFreeRegion(center,65536,0x7fffffff,0,freeQuery,allocate,&Stop)&&queries==0);
  CHECK(!apimon::detail::FindNearFreeRegion(center,65536,0x7fffffff,65535,freeQuery,allocate,&Stop)&&queries==0);
  CHECK(!apimon::detail::FindNearFreeRegion(center,UINTPTR_MAX-1024,UINTPTR_MAX,65536,freeQuery,allocate,&Stop)&&queries==0);
#ifdef _WIN64
 auto* actual=apimon::detail::AllocateNearAddress(reinterpret_cast<void*>(&main),nullptr);CHECK(actual);
 const auto distance=reinterpret_cast<intptr_t>(actual)-reinterpret_cast<intptr_t>(&main);CHECK(distance<0x80000000ll&&distance>-0x80000000ll);VirtualFree(actual,0,MEM_RELEASE);
 CHECK(systemCalls==1&&systemSuccesses==1);
#endif
  puts("PASS: occupied region skip, cancellation, race, bounded final pages, invalid alignment/overflow, and VirtualAlloc2");
}
'''.replace("HEADER",(root/"APIMonitor_x64/hook/NearAllocation.h").as_posix())
parser = argparse.ArgumentParser(description=__doc__)
mode = parser.add_mutually_exclusive_group()
mode.add_argument('--build-only', action='store_true')
mode.add_argument('--run-only', action='store_true')
args = parser.parse_args()
folder = root / 'tools/api_monitor/obj/x64/Release/near_allocation'
executable = root / 'Ksword5.1/x64/Release/ApiMonitorNearAllocationValidation.exe'
flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS
if not args.run_only:
    compiler = shutil.which('cl')
    if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
        raise RuntimeError('HostX64/x64 MSVC developer environment is required')
    folder.mkdir(parents=True, exist_ok=True)
    executable.parent.mkdir(parents=True, exist_ok=True)
    cpp = folder / 'fixture.cpp'
    cpp.write_text(source, encoding='utf-8')
    print(f'IntDir={folder}\nOutDir={executable.parent}\nHostX64={compiler}', flush=True)
    subprocess.run([compiler, '/nologo', '/EHsc', '/std:c++17', '/utf-8', '/O2', '/MT', str(cpp),
                    '/Fe:' + str(executable), '/Fo:' + str(folder / 'fixture.obj')],
                   cwd=folder, check=True, creationflags=flags)
if not args.build_only:
    subprocess.run([str(executable)], check=True, timeout=15, creationflags=flags)
