"""Check production observation lifetime reads with real Win32 object states."""
from pathlib import Path
import argparse
import shutil
import subprocess

root = Path(__file__).resolve().parents[2]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--build-only', action='store_true')
    parser.add_argument('--run-only', action='store_true')
    args = parser.parse_args()
    folder = root / 'tools/api_monitor/obj/x64/Release/observation_object_exit'
    exe = root / 'Ksword5.1/x64/Release/ObservationObjectExitValidation.exe'
    flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS
    if not args.run_only:
        compiler = shutil.which('cl')
        if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
            raise SystemExit('An existing HostX64/x64 developer environment is required.')
        source = (root / 'KswordCLI/BehaviorAnalysis/Project/ApiExplicitTargets.cpp').read_text(encoding='utf-8-sig')
        start = source.index('DWORD ReadObservationObjectExit(')
        end = source.index('// 从真实线程对象', start)
        code = '#include <Windows.h>\n#include <cstdio>\n' + source[start:end] + r'''
DWORD WINAPI Worker(void*) { return 0; }
int main() {
    bool exited = true;
    if (ReadObservationObjectExit(nullptr, exited) != ERROR_INVALID_HANDLE || exited) return 1;
    HANDLE event = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    if (!event) return 2;
    // A valid but non-synchronizable handle exercises a real WAIT_FAILED.
    HANDLE denied = nullptr;
    if (!DuplicateHandle(GetCurrentProcess(), event, GetCurrentProcess(), &denied,
        EVENT_MODIFY_STATE, FALSE, 0)) return 3;
    const DWORD error = ReadObservationObjectExit(denied, exited);
    CloseHandle(denied);
    if (error != ERROR_ACCESS_DENIED || exited) return 4;
    if (ReadObservationObjectExit(event, exited) || exited) return 5;
    if (!SetEvent(event) || ReadObservationObjectExit(event, exited) || !exited) return 6;
    CloseHandle(event);
    if (ReadObservationObjectExit(GetCurrentProcess(), exited) || exited) return 7;
    HANDLE thread = CreateThread(nullptr, 0, Worker, nullptr, 0, nullptr);
    if (!thread || WaitForSingleObject(thread, 5000) != WAIT_OBJECT_0) return 8;
    const DWORD endedError = ReadObservationObjectExit(thread, exited);
    CloseHandle(thread);
    if (endedError || !exited) return 9;
    puts("PASS: null handle, actual access-denied wait, live/signaled event, live process and exited thread");
}
'''
        folder.mkdir(parents=True, exist_ok=True)
        cpp = folder / 'fixture.cpp'
        cpp.write_text(code, encoding='utf-8')
        print(f'IntDir={folder}\nOutDir={exe.parent}\nHostX64={compiler}', flush=True)
        subprocess.run([compiler, '/nologo', '/EHsc', '/std:c++20', '/utf-8', str(cpp),
                        '/Fe:' + str(exe), '/Fo:' + str(folder / 'fixture.obj'),
                        '/Fd:' + str(folder / 'compiler.pdb'), '/link', '/INCREMENTAL:NO',
                        '/PDB:' + str(exe.with_suffix('.pdb'))], cwd=folder, check=True, creationflags=flags)
    if not args.build_only:
        subprocess.run([str(exe)], check=True, timeout=15, creationflags=flags)


if __name__ == '__main__':
    main()
