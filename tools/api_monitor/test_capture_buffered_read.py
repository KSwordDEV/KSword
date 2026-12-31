"""用真实字节管道验证生产pollReader的批量读取、短读、让出和EOF。"""
import argparse
from pathlib import Path
import shutil
import subprocess

ROOT = Path(__file__).resolve().parents[2]
capture = (ROOT / 'shared/ApiMonitorCapture.cpp').read_text(encoding='utf-8-sig')
reader_start = capture.index('    ApiMonitorEventPacket packet{};', capture.index('struct Reader {'))
reader_fields = capture[reader_start:capture.index('    bool agentFailed', reader_start)]
poll_start = capture.index('bool Capture::pollReader(Reader& reader) {')
poll = capture[poll_start:capture.index('void Capture::discoverChildren()', poll_start)]
# 原函数和原缓冲字段直接提取；夹具只提供不参与此修订的身份/回调外壳。
source = r'''
#define NOMINMAX
#include <Windows.h>
#include <algorithm>
#include <array>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include "PROTOCOL"
using namespace ks::winapi_monitor;
struct Handle {
    HANDLE value = nullptr;
    void reset(HANDLE next = nullptr) {
        if (value && value != INVALID_HANDLE_VALUE) CloseHandle(value);
        value = next;
    }
    ~Handle() { reset(); }
};
struct Evidence {
    DWORD pid = GetCurrentProcessId();
    std::uint64_t creation = 1;
    bool exited = false, pipeDisconnected = false, connected = true;
    DWORD pipeError = 0;
};
struct Reader {
    Evidence evidence;
    Handle process, pipe;
    std::wstring pipeName;
    READER_FIELDS
};
// 身份附加分支保持可编译；本夹具始终从已连接的自有真实pipe进入原读取函数。
static void observeProcessExit(Reader&) {}
static std::uint64_t processCreationIdentity(HANDLE) { return 1; }
static bool processAlive(HANDLE) { return true; }
enum class CaptureStartupStage { PipeConnected };
struct CaptureIntervalScope { explicit CaptureIntervalScope(int) {} };
struct CaptureResult { std::array<int, 3> workerTiming{}; };
struct Capture {
    struct { DWORD pid = GetCurrentProcessId(); } request;
    CaptureResult result;
    std::vector<ApiMonitorEventPacket> received;
    bool delayFirst = false;
    bool strictObservation() const { return true; }
    bool reportStartup(CaptureStartupStage) { return true; }
    void consume(Reader&, const ApiMonitorEventPacket& packet) {
        received.push_back(packet);
        if (delayFirst) { delayFirst = false; Sleep(15); }
    }
    bool pollReader(Reader& reader);
};
// 仅拦截系统调用计数/人为短读；仍使用同一原管道的真实ReadFile结果。
static unsigned reads = 0, peeks = 0;
static DWORD maxRead = MAXDWORD, finishError = 0, finishOffset = 0;
static BOOL TracedRead(HANDLE pipe, LPVOID bytes, DWORD size, LPDWORD count, LPOVERLAPPED io) {
    ++reads;
    return ::ReadFile(pipe, bytes, (std::min)(size, maxRead), count, io);
}
static BOOL TracedPeek(HANDLE pipe, LPVOID bytes, DWORD size, LPDWORD read, LPDWORD total, LPDWORD left) {
    ++peeks;
    return ::PeekNamedPipe(pipe, bytes, size, read, total, left);
}
static void finishPipeRead(Reader& reader, CaptureResult&, DWORD error) {
    finishError = error;
    finishOffset = reader.offset;
    reader.pipe.reset();
}
#define ReadFile TracedRead
#define PeekNamedPipe TracedPeek
POLL
#undef ReadFile
#undef PeekNamedPipe
static bool writeBytes(HANDLE pipe, const void* data, DWORD count) {
    DWORD written = 0;
    return WriteFile(pipe, data, count, &written, nullptr) && written == count;
}
static int exercise(unsigned mode) {
    const auto name = L"\\\\.\\pipe\\KSwordCaptureBuffer_" + std::to_wstring(GetCurrentProcessId()) + L"_" + std::to_wstring(mode);
    Handle server;
    server.value = CreateNamedPipeW(name.c_str(), PIPE_ACCESS_OUTBOUND,
        PIPE_TYPE_BYTE | PIPE_READMODE_BYTE | PIPE_WAIT, 1, 1024 * 1024, 1024, 0, nullptr);
    Reader reader;
    reader.pipe.value = CreateFileW(name.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING, 0, nullptr);
    if (server.value == INVALID_HANDLE_VALUE || reader.pipe.value == INVALID_HANDLE_VALUE) return 1;
    std::vector<ApiMonitorEventPacket> packets(mode == 0 ? 768 : mode == 1 ? 64 : 3);
    for (std::size_t index = 0; index < packets.size(); ++index) {
        auto& packet = packets[index];
        packet.operationId = index + 1;
        packet.timestamp100ns = 111111 + index;
        packet.pid = GetCurrentProcessId();
        packet.detailText[index % 100] = static_cast<wchar_t>(index + 1);
    }
    Capture capture;
    reads = peeks = finishError = finishOffset = 0;
    maxRead = mode == 2 ? 137 : MAXDWORD;
    capture.delayFirst = mode == 1;
    const DWORD bytes = static_cast<DWORD>(packets.size() * sizeof(packets.front()));
    if (!writeBytes(server.value, packets.data(), mode == 3 ? bytes - 111 : bytes)) return 2;
    const bool backlog = capture.pollReader(reader);
    if (mode == 0 && (!backlog || capture.received.size() >= packets.size() || reads > 8)) return 3;
    if (mode == 1 && (!backlog || capture.received.size() != 1 || reads != 1 || reader.readOffset == reader.readBytes)) return 4;
    if (mode == 1) server.reset(); // 缓冲内还有63个完整原包；先全部交付，随后才确认EOF。
    if (mode == 3 && (capture.received.size() != 2 || reader.offset != sizeof(ApiMonitorEventPacket) - 111)) return 5;
    if (mode != 1) {
        // 空读保持当前短包；补齐最后111字节或追加新的111字节后才关闭写端。
        if (mode == 3 && capture.pollReader(reader)) return 6;
        if (mode == 3 && !writeBytes(server.value, reinterpret_cast<const unsigned char*>(packets.data()) + bytes - 111, 111)) return 7;
    }
    for (unsigned turn = 0; turn < 100 && capture.received.size() < packets.size(); ++turn) capture.pollReader(reader);
    if (capture.received.size() != packets.size() || std::memcmp(capture.received.data(), packets.data(), bytes)) return 8;
    const auto completeReads = reads;
    if (mode == 3) {
        // 完整3包之后再制造真实截断尾；不能把它报告成干净的包边界EOF。
        if (!writeBytes(server.value, packets.data(), 111)) return 9;
        capture.pollReader(reader);
    }
    server.reset();
    for (unsigned turn = 0; turn < 3 && reader.pipe.value; ++turn) capture.pollReader(reader);
    if (!finishError || finishOffset != (mode == 3 ? 111u : 0u)) return 10;
    if (mode == 0 && completeReads > 12) return 11;
    printf("buffer mode=%u PASS packets=%zu reads=%u peeks=%u eofError=%lu partial=%lu\n",
        mode, capture.received.size(), completeReads, peeks, finishError, finishOffset);
    return 0;
}
int main() {
    for (unsigned mode = 0; mode < 4; ++mode) {
        if (const int error = exercise(mode)) { printf("FAIL mode=%u error=%d\n", mode, error); return error; }
    }
    puts("PASS: production reader byte order, bounded syscall batching, time-slice backlog, short reads and EOF");
}
'''
source = source.replace('PROTOCOL', (ROOT / 'shared/WinApiMonitorProtocol.h').as_posix())
source = source.replace('READER_FIELDS', reader_fields).replace('POLL', poll)


def main():
    """固定IntDir/Release构建夹具，或只运行已构建产物；不部署另一份运行时。"""
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument('--build-only', action='store_true')
    mode.add_argument('--run-only', action='store_true')
    args = parser.parse_args()
    folder = ROOT / 'tools/api_monitor/obj/x64/Release/capture_buffered_read'
    output = ROOT / 'Ksword5.1/x64/Release'
    exe = output / 'ApiMonitorCaptureBufferedReadValidation.exe'
    flags = subprocess.CREATE_NO_WINDOW | subprocess.BELOW_NORMAL_PRIORITY_CLASS
    if not args.run_only:
        compiler = shutil.which('cl')
        if not compiler or '/hostx64/x64/' not in Path(compiler).as_posix().lower():
            raise SystemExit('An existing HostX64/x64 developer environment is required.')
        folder.mkdir(parents=True, exist_ok=True)
        cpp = folder / 'fixture.cpp'
        cpp.write_text(source, encoding='utf-8')
        print(f'IntDir={folder}\nOutDir={output}\nHostX64={compiler}', flush=True)
        compiled = subprocess.run([compiler, '/nologo', '/EHsc', '/std:c++20', '/utf-8', str(cpp),
            '/Fe:' + str(exe), '/Fo:' + str(folder) + '\\', '/Fd:' + str(folder / 'compiler.pdb'),
            '/link', '/INCREMENTAL:NO'], cwd=folder, capture_output=True, text=True,
            encoding='mbcs', errors='backslashreplace', creationflags=flags)
        print(compiled.stdout, end='', flush=True)
        print(compiled.stderr, end='', flush=True)
        if compiled.returncode:
            raise SystemExit(compiled.returncode)
    if not args.build_only:
        subprocess.run([str(exe)], check=True, timeout=30, creationflags=flags)


if __name__ == '__main__':
    main()
