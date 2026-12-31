"""Exercise production registry rename with API fixtures; never changes a real key."""
from pathlib import Path
import json
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[1]
OUTPUT = ROOT / 'artifacts/cli-r3-registry-tests'
HEADER = r'''
#pragma once
#include <Windows.h>
LSTATUS WINAPI FixtureOpen(HKEY,LPCWSTR,DWORD,REGSAM,PHKEY);
LSTATUS WINAPI FixtureClose(HKEY);
LSTATUS WINAPI FixtureQuery(HKEY,LPCWSTR,LPDWORD,LPDWORD,LPBYTE,LPDWORD);
LSTATUS WINAPI FixtureSet(HKEY,LPCWSTR,DWORD,DWORD,const BYTE*,DWORD);
LSTATUS WINAPI FixtureDelete(HKEY,LPCWSTR);
#define RegOpenKeyExW FixtureOpen
#define RegCloseKey FixtureClose
#define RegQueryValueExW FixtureQuery
#define RegSetValueExW FixtureSet
#define RegDeleteValueW FixtureDelete
'''
SOURCE = r'''
#include "mock.h"
#include "REGISTRY"
#include <fcntl.h>
#include <io.h>
#include <cstring>
#include <cwchar>
static unsigned writes,deletes;
static bool copied;
LSTATUS WINAPI FixtureOpen(HKEY,LPCWSTR,DWORD,REGSAM,PHKEY key) {*key=reinterpret_cast<HKEY>(123);return ERROR_SUCCESS;}
LSTATUS WINAPI FixtureClose(HKEY) {return ERROR_SUCCESS;}
LSTATUS WINAPI FixtureQuery(HKEY,LPCWSTR name,LPDWORD,LPDWORD type,LPBYTE data,LPDWORD bytes) {
    if(name && _wcsicmp(name,L"denied")==0) return ERROR_ACCESS_DENIED;
    if(name && _wcsicmp(name,L"taken")==0) {
        *type=REG_DWORD; if(data) {if(*bytes<4) {*bytes=4;return ERROR_MORE_DATA;}std::memset(data,7,4);}
        *bytes=4;return ERROR_SUCCESS;
    }
    if(!name || (_wcsicmp(name,L"old")!=0 && (!copied || _wcsicmp(name,L"new")!=0))) return ERROR_FILE_NOT_FOUND;
    static const BYTE value[]{0,255,34,92}; *type=REG_BINARY;
    if(data) {if(*bytes<sizeof(value)) {*bytes=sizeof(value);return ERROR_MORE_DATA;}std::memcpy(data,value,sizeof(value));}
    *bytes=sizeof(value);return ERROR_SUCCESS;
}
LSTATUS WINAPI FixtureSet(HKEY,LPCWSTR,DWORD,DWORD,const BYTE*,DWORD) {++writes;copied=true;return ERROR_SUCCESS;}
LSTATUS WINAPI FixtureDelete(HKEY,LPCWSTR) {++deletes;return ERROR_ACCESS_DENIED;}
int wmain(int argc,wchar_t* argv[]) {
    _setmode(_fileno(stdout),_O_U8TEXT);_setmode(_fileno(stderr),_O_U8TEXT);
    ks::cli::registerRegistryMutations();const auto result=ks::cli::dispatchR3(argc,argv).value_or(1);
    const bool untouched=std::wcscmp(argv[9],L"new")!=0;
    if(untouched ? writes!=0 || deletes!=0 : writes!=1 || deletes!=1) return 9;
    return result;
}
'''


def main():
    # 固定输出目录，只供本脚本使用；artifacts/ 已被仓库忽略，结束时整目录清除。
    directory = OUTPUT
    directory.mkdir(parents=True, exist_ok=True)
    try:
        (directory / 'mock.h').write_text(HEADER)
        source = SOURCE.replace('REGISTRY', (ROOT / 'KswordCLI/CommandRegistry.h').as_posix())
        (directory / 'fixture.cpp').write_text(source)
        binary = directory / 'fixture.exe'
        sources = ['KswordCLI/CommandRegistry.cpp', 'KswordCLI/R3RegistryMutations.cpp', 'KswordCLI/R3Input.cpp',
                   'shared/usermode/backend/registry/RegistryMutations.cpp',
                   'shared/usermode/backend/registry/RegistryBrowse.cpp', 'shared/usermode/backend/registry/RegistryModel.cpp']
        subprocess.run(['cl', '/nologo', '/std:c++20', '/EHsc', '/utf-8', '/O2', '/DNOMINMAX', '/DUNICODE', '/D_UNICODE',
                        '/FI' + str(directory / 'mock.h'), str(directory / 'fixture.cpp'),
                        *[str(ROOT / source) for source in sources], '/Fe:' + str(binary), '/link', 'Advapi32.lib'], cwd=directory, check=True)
        def run(new, code):
            result = subprocess.run([str(binary), 'registry', 'value', 'rename', '--path', r'HKLM\Software\Fixture',
                                     '--old-name', 'old', '--new-name', new, '--confirm', '--json'], capture_output=True, timeout=10)
            assert result.returncode == code, (result.returncode, result.stdout, result.stderr)
            return json.loads(result.stdout)['data']
        partial = run('new', 6)
        assert partial['partial'] and partial['win32Error'] == 5 and not partial['requestSucceeded']
        assert partial['result']['oldPostcheck']['present'] and partial['result']['newPostcheck']['present']
        assert partial['result']['newPostcheck']['dataHex'] == '00ff225c'
        unchanged = run('OLD', 0)
        assert unchanged['unchanged'] and unchanged['verified'] and unchanged['result']['oldPostcheck']['present']
        # An occupied or unreadable target must stop the rename before any write or delete.
        taken = run('TAKEN', 3)
        assert taken['win32Error'] == 183 and not taken['requestSucceeded'] and not taken['partial']
        assert taken['result']['oldPostcheck']['present'] and taken['result']['newPostcheck']['dataHex'] == '07070707'
        denied = run('denied', 3)
        assert denied['win32Error'] == 5 and not denied['requestSucceeded'] and not denied['partial']
        print('R3_REGISTRY_FIXTURE_PASS copy/delete partial failure, same-name no-op, occupied/unreadable target refusal, exact bytes')
    finally:
        shutil.rmtree(directory)


if __name__ == '__main__':
    main()
