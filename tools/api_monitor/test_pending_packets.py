"""Exercise the private packet FIFO with owned values and controlled allocation failures."""
from pathlib import Path
import argparse
import shutil
import subprocess

root = Path(__file__).resolve().parents[2]
source = r'''
#include <cstdio>
#include <cstdlib>
#include <map>
#include <memory>
#include "SOURCE"
static thread_local unsigned bypassDepth=0;
namespace apimon {
 ScopedInlineHookInternalBypass::ScopedInlineHookInternalBypass(){++bypassDepth;m_entered=true;}
 ScopedInlineHookInternalBypass::~ScopedInlineHookInternalBypass(){if(m_entered)--bypassDepth;}
}
using Queue=apimon::PendingMonitorPackets;
using Packet=Queue::Packet;
struct Probe {
 bool fail=false;std::size_t attempts=0,allocations=0,releases=0,bytesLive=0,outsideBypass=0;
 std::map<void*,std::size_t> live;
};
void* Allocate(void* context,std::size_t bytes) noexcept {
 auto& p=*static_cast<Probe*>(context);++p.attempts;if(!bypassDepth)++p.outsideBypass;
 if(p.fail)return nullptr;
 void* memory=HeapAlloc(GetProcessHeap(),0,bytes);if(!memory)return nullptr;
 try {p.live.emplace(memory,bytes);}catch(...){HeapFree(GetProcessHeap(),0,memory);return nullptr;}
 ++p.allocations;p.bytesLive+=bytes;return memory;
}
void Release(void* context,void* memory) noexcept {
 auto& p=*static_cast<Probe*>(context);if(!bypassDepth)++p.outsideBypass;
 auto found=p.live.find(memory);if(found==p.live.end())std::abort();
 p.bytesLive-=found->second;std::memset(memory,0xDD,found->second);
 if(!HeapFree(GetProcessHeap(),0,memory))std::abort();
 p.live.erase(found);++p.releases;
}
void Fill(Packet& packet,std::uint64_t id,bool internal) {
 auto* bytes=reinterpret_cast<unsigned char*>(&packet);
 for(std::size_t i=0;i<sizeof(packet);++i)bytes[i]=static_cast<unsigned char>((id+17*i)%251);
 packet.size=sizeof(packet);packet.version=ks::winapi_monitor::kProtocolVersion;
 packet.operationId=id;packet.category=static_cast<unsigned>(internal?ks::winapi_monitor::EventCategory::Internal:ks::winapi_monitor::EventCategory::File);
}
#define CHECK(x) do{if(!(x)){printf("FAIL line=%d check=%s\n",__LINE__,#x);return 1;}}while(0)
int main(){
 static_assert(!std::is_copy_constructible_v<Queue>&&!std::is_move_constructible_v<Queue>);
 static_assert(std::is_nothrow_default_constructible_v<Queue>&&std::is_nothrow_destructible_v<Queue>);
 constexpr auto ordinary=Queue::InitialCapacity-Queue::ControlReserve;
 Probe probe;auto q=std::make_unique<Queue>(Queue::Allocator{&probe,Allocate,Release});
 Packet input{},output{},expected{};
 CHECK(q->Empty()&&q->Size()==0&&q->Front()==nullptr);
 Fill(output,77,false);Fill(expected,77,false);CHECK(!q->TryPop(output));CHECK(std::memcmp(&output,&expected,sizeof(output))==0);
 // Reuse inline slots while partially occupied heap blocks remain in the FIFO.
 const auto initial=ordinary+3*Queue::GrowthBlockPackets+17;
 for(std::size_t i=0;i<initial;++i){Fill(input,i,i%7==0);CHECK(q->TryPush(input,i%7==0));std::memset(&input,0xCC,sizeof(input));}
 CHECK(q->Size()==initial&&probe.live.size()==4);
 for(std::size_t i=0;i<50;++i){CHECK(q->TryPop(output));Fill(expected,i,i%7==0);CHECK(std::memcmp(&output,&expected,sizeof(output))==0);}
 const auto allocated=probe.allocations;
 for(std::size_t i=initial;i<initial+200;++i){Fill(input,i,i%7==0);CHECK(q->TryPush(input,i%7==0));}
 CHECK(probe.allocations==allocated); // 50 inline slots and the existing partial block suffice
 for(std::size_t i=50;i<initial+200;++i){CHECK(q->TryPop(output));Fill(expected,i,i%7==0);CHECK(std::memcmp(&output,&expected,sizeof(output))==0);}
 CHECK(q->Empty()&&probe.live.empty()&&probe.bytesLive==0&&probe.allocations==probe.releases);
 // More than the former ring capacity, mixed control/ordinary traffic, several
 // grow/drain cycles; every original byte survives caller-buffer reuse.
 for(std::size_t round=0;round<5;++round){
  const auto count=10000+37*round;
  for(std::size_t i=0;i<count;++i){const auto id=100000*round+i;Fill(input,id,i%11==0);CHECK(q->TryPush(input,i%11==0));std::memset(&input,0xCC,sizeof(input));}
  CHECK(q->Size()==count);
  for(std::size_t i=0;i<count;++i){const auto id=100000*round+i;CHECK(q->TryPop(output));Fill(expected,id,i%11==0);CHECK(std::memcmp(&output,&expected,sizeof(output))==0);}
  CHECK(q->Empty()&&probe.live.empty()&&probe.bytesLive==0&&probe.allocations==probe.releases);
 }
 // Fail only the controlled allocator, never exhaust host memory. The ordinary
 // path cannot consume the reserve and false leaves the FIFO and count intact.
 probe.fail=true;
 for(std::size_t i=0;i<ordinary;++i){Fill(input,i,false);CHECK(q->TryPush(input,false));}
 const auto before=q->Size();Fill(expected,0,false);CHECK(std::memcmp(q->Front(),&expected,sizeof(expected))==0);
 Fill(input,999999,false);CHECK(!q->TryPush(input,false));CHECK(q->Size()==before);
 CHECK(std::memcmp(q->Front(),&expected,sizeof(expected))==0);
 for(std::size_t i=0;i<Queue::ControlReserve;++i){Fill(input,ordinary+i,true);CHECK(q->TryPush(input,true));}
 CHECK(q->Size()==Queue::InitialCapacity);
 Fill(input,999998,true);CHECK(!q->TryPush(input,true));CHECK(q->Size()==Queue::InitialCapacity);
 Fill(input,999997,false);CHECK(!q->TryPush(input,false));CHECK(q->Size()==Queue::InitialCapacity);
 for(std::size_t i=0;i<Queue::InitialCapacity;++i){CHECK(q->TryPop(output));Fill(expected,i,i>=ordinary);CHECK(std::memcmp(&output,&expected,sizeof(output))==0);}
 CHECK(q->Empty()&&probe.live.empty());
 // Already allocated free nodes remain usable after allocation starts failing;
 // reserved controls are appended after those heap nodes, never at the front.
 probe.fail=false;
 for(std::size_t i=0;i<ordinary+10;++i){Fill(input,i,false);CHECK(q->TryPush(input,false));}
 const auto attempts=probe.attempts;probe.fail=true;
 for(std::size_t i=ordinary+10;i<ordinary+Queue::GrowthBlockPackets;++i){Fill(input,i,false);CHECK(q->TryPush(input,false));}
 CHECK(probe.attempts==attempts&&probe.live.size()==1);
 Fill(input,999996,false);CHECK(!q->TryPush(input,false));
 const auto heapEnd=ordinary+Queue::GrowthBlockPackets;
 for(std::size_t i=0;i<Queue::ControlReserve;++i){Fill(input,heapEnd+i,true);CHECK(q->TryPush(input,true));}
 for(std::size_t i=0;i<heapEnd+Queue::ControlReserve;++i){
  CHECK(q->TryPop(output));Fill(expected,i,i>=heapEnd);CHECK(std::memcmp(&output,&expected,sizeof(output))==0);
  if(i+1==heapEnd)CHECK(probe.live.empty()); // reclaimed while reserved controls are still queued
 }
 CHECK(q->Empty());
 // Clear and destruction also retire live blocks, not only drained ones.
 for(int pass=0;pass<2;++pass){
  probe.fail=false;
  for(std::size_t i=0;i<ordinary+2*Queue::GrowthBlockPackets+1;++i){Fill(input,i,false);CHECK(q->TryPush(input,false));}
  CHECK(probe.live.size()==3);q->Clear();CHECK(q->Empty()&&q->Front()==nullptr&&probe.live.empty());
 }
 for(std::size_t i=0;i<ordinary+1;++i){Fill(input,i,false);CHECK(q->TryPush(input,false));}
 CHECK(probe.live.size()==1);q.reset();
 CHECK(probe.live.empty()&&probe.bytesLive==0&&probe.allocations==probe.releases&&probe.outsideBypass==0&&bypassDepth==0);
 printf("PASS: >4096 owned1000B frames, mixed FIFO, grow/drain/reuse, controlled OOM/%zu-control reserve, unchanged failures, exact block release and leaf bypass\n",Queue::ControlReserve);
}
'''.replace('SOURCE', (root / 'APIMonitor_x64/core/PendingMonitorPackets.h').as_posix())


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--build-only', action='store_true')
    mode.add_argument('--run-only', action='store_true')
    args = parser.parse_args()
    folder = root / 'tools/api_monitor/obj/x64/Release/pending_packets'
    output = root / 'Ksword5.1/x64/Release'
    executable = output / 'ApiMonitorPendingPacketsValidation.exe'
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
        subprocess.run([compiler, '/nologo', '/EHsc', '/std:c++20', '/utf-8', '/MT',
                        '/I' + str(root / 'APIMonitor_x64'), str(cpp), '/Fe:' + str(executable),
                        '/Fo:' + str(folder / 'fixture.obj'), '/Fd:' + str(folder / 'compiler.pdb'),
                        '/link', '/INCREMENTAL:NO'], cwd=folder, check=True, creationflags=flags)
    if not args.build_only:
        subprocess.run([str(executable)], check=True, timeout=30, creationflags=flags)


if __name__ == '__main__':
    main()
