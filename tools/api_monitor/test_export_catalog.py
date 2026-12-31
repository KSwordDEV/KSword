"""Read actual exports and retain only a scoped loan for policy-only providers."""
from pathlib import Path
import argparse
import shutil
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
mode = parser.add_mutually_exclusive_group()
mode.add_argument('--build-only', action='store_true')
mode.add_argument('--run-only', action='store_true')
options = parser.parse_args()

root = Path(__file__).resolve().parents[2]
targets = (root / 'APIMonitor_x64/hook/HookTargets.cpp').read_text(encoding='utf-8-sig')
borrow = targets[targets.index('        struct RawProviderReference'):targets.index('        // This index belongs')]
code = r'''
#include <cstdio>
#include <utility>
#include "SOURCE"
BORROW
extern "C" __declspec(dllexport) DWORD FixtureExport(){return 42;}
#define CHECK(x) do{if(!(x)){printf("FAIL %d\n",__LINE__);return 1;}}while(0)
int wmain(int argc,wchar_t** argv){using namespace apimon;std::vector<std::string> names;
 CHECK(argc==2);
 // This is our own fixed-output DLL, with no target/Agent loading. Dropping
 // the original reference must leave the production loan alive until scope
 // exit, and the borrowed parser must not turn that loan into a permanent PIN.
 for(int pass=0;pass<2;++pass){
  CHECK(GetModuleHandleW(argv[1])==nullptr);
  auto owned=LoadLibraryW(argv[1]);CHECK(owned);
  {
   RawProviderReference reference(owned);CHECK(reference.module==owned);
   RawProviderReference moved(std::move(reference));CHECK(!reference.module&&moved.module==owned);
   CHECK(FreeLibrary(owned));CHECK(GetModuleHandleW(argv[1])==moved.module);
   CHECK(EnumerateNamedExportsBorrowed(moved.module,&names));
   CHECK(std::binary_search(names.begin(),names.end(),"FixtureBorrowedExport"));
  }
  CHECK(GetModuleHandleW(argv[1])==nullptr);
 }
 CHECK(EnumerateNamedExports(GetModuleHandleW(L"ntdll.dll"),&names));CHECK(std::binary_search(names.begin(),names.end(),"NtQueryInformationThread"));
 auto module=GetModuleHandleW(nullptr);CHECK(EnumerateNamedExports(module,&names));CHECK(std::binary_search(names.begin(),names.end(),"FixtureExport")||std::binary_search(names.begin(),names.end(),"_FixtureExport"));
 auto* base=reinterpret_cast<BYTE*>(module);auto* dos=reinterpret_cast<IMAGE_DOS_HEADER*>(base);auto* nt=reinterpret_cast<IMAGE_NT_HEADERS*>(base+dos->e_lfanew);
 auto* exports=reinterpret_cast<IMAGE_EXPORT_DIRECTORY*>(base+nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT].VirtualAddress);
 DWORD previous=0;LONG oldOffset=dos->e_lfanew;VirtualProtect(dos,sizeof(*dos),PAGE_READWRITE,&previous);dos->e_lfanew=0x7fffffff;
 CHECK(!EnumerateNamedExports(module,&names));dos->e_lfanew=oldOffset;DWORD ignored=0;VirtualProtect(dos,sizeof(*dos),previous,&ignored);
 IMAGE_EXPORT_DIRECTORY saved=*exports;VirtualProtect(exports,sizeof(*exports),PAGE_READWRITE,&previous);
 exports->NumberOfNames=0xffffffff;CHECK(!EnumerateNamedExports(module,&names));*exports=saved;
 exports->AddressOfNames=nt->OptionalHeader.SizeOfImage-1;CHECK(!EnumerateNamedExports(module,&names));*exports=saved;
 VirtualProtect(exports,sizeof(*exports),previous,&ignored);CHECK(EnumerateNamedExports(module,&names));
 auto* unreadable=VirtualAlloc(nullptr,4096,MEM_COMMIT|MEM_RESERVE,PAGE_NOACCESS);DWORD value=0;
 CHECK(!ReadExportMemory(unreadable,&value,sizeof(value)));CHECK(!EnumerateNamedExports(reinterpret_cast<HMODULE>(unreadable),&names));VirtualFree(unreadable,0,MEM_RELEASE);
 CHECK(!ReadExportMemory(reinterpret_cast<void*>(static_cast<std::uintptr_t>(-2)),&value,8));
 printf("PASS: real provider unload after scoped/moved loan and borrowed parse; original hook PIN, sorted exports, malformed PE, inaccessible pages and overflow\n");
}
'''.replace("SOURCE", (root / "APIMonitor_x64/hook/ExportCatalog.h").as_posix()).replace('BORROW', borrow)
folder = root / 'tools/api_monitor/obj/x64/Release/export_catalog'
release = root / 'Ksword5.1/x64/Release'
executable = release / 'ApiMonitorExportCatalogValidation.exe'
provider = release / 'ApiMonitorExportBorrowProvider.dll'
flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS
if not options.run_only:
    compiler = shutil.which('cl')
    if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
        raise RuntimeError('HostX64/x64 MSVC developer environment is required')
    folder.mkdir(parents=True, exist_ok=True)
    release.mkdir(parents=True, exist_ok=True)
    print(f'IntDir={folder}\nOutDir={release}\nHostX64={compiler}', flush=True)
    provider_cpp = folder / 'provider.cpp'
    provider_cpp.write_text('#include <Windows.h>\nextern "C" __declspec(dllexport) DWORD FixtureBorrowedExport(){return 42;}\n', encoding='utf-8')
    subprocess.run([compiler, '/nologo', '/LD', '/MT', '/EHsc', str(provider_cpp),
                    '/Fo:' + str(folder / 'provider.obj'), '/link', '/OUT:' + str(provider),
                    '/IMPLIB:' + str(folder / 'provider.lib')], cwd=folder, check=True, creationflags=flags)
    cpp = folder / "fixture.cpp"
    cpp.write_text(code, encoding="utf-8")
    subprocess.run([compiler, "/nologo", "/EHsc", "/std:c++20", "/utf-8", str(cpp),
                    "/Fe:" + str(executable), "/Fo:" + str(folder / "fixture.obj")],
                   cwd=folder, check=True, creationflags=flags)
if not options.build_only:
    subprocess.run([str(executable), str(provider)], check=True, timeout=30, creationflags=flags)
