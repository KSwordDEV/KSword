#include "LaunchedTargetStdio.h"

#include <process.h>
#include <wincrypt.h>
#include <algorithm>
#include <atomic>
#include <string>
#include <condition_variable>
#include <deque>
#include <mutex>

#pragma comment(lib, "Crypt32.lib")

namespace ks::cli::behavior_analysis {
namespace {
using V = Ksword::Evidence::JsonValue;
V Count(std::uint64_t value) { return V::makeString(std::to_string(value)); }
void Close(HANDLE& handle) noexcept
{
    if (handle && handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
    handle = nullptr;
}
bool Valid(HANDLE handle) { return handle && handle != INVALID_HANDLE_VALUE; }
DWORD LastError() { const auto error = GetLastError(); return error ? error : ERROR_GEN_FAILURE; }

std::string Base64(const char* bytes, DWORD size)
{
    DWORD length = 0;
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(bytes), size,
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, nullptr, &length)) return {};
    std::string output(length, '\0');
    if (!CryptBinaryToStringA(reinterpret_cast<const BYTE*>(bytes), size,
        CRYPT_STRING_BASE64 | CRYPT_STRING_NOCRLF, output.data(), &length)) return {};
    output.resize(length && output[length - 1] == '\0' ? length - 1 : length);
    return output;
}
} // namespace

struct LaunchedTargetStdio::Impl {
    explicit Impl(Emit output) : emit(std::move(output)) {}
    ~Impl()
    {
        Close(childInput); Close(childOutput); Close(childError);
        Close(inputWriter); Close(outputReader); Close(errorReader); Close(process);
    }

    Emit emit; // 只在原命令worker使用；输入线程不访问进度对象、项目或writer。
    HANDLE childInput = nullptr, childOutput = nullptr, childError = nullptr;
    HANDLE inputWriter = nullptr, outputReader = nullptr, errorReader = nullptr;
    HANDLE sourceInput = nullptr, inputThread = nullptr, process = nullptr;
    std::atomic_bool stopInput{false}, inputEof{false}, inputPeerClosed{false}, inputClosed{false};
    std::atomic<DWORD> inputReadError{0}, inputWriteError{0};
    std::atomic<std::uint64_t> inputRead{0}, inputWritten{0};
    std::uint64_t outputBytes = 0, errorBytes = 0, enqueued = 0, dropped = 0;
    DWORD outputReadError = 0, errorReadError = 0, exitQueryError = 0;
    DWORD pid = 0, exitCode = 0;
    std::uint64_t creation = 0;
    bool prepared = false, started = false, finished = false, exited = false;
    bool inputWorkerStarted = false, processHandleDuplicated = false;
    bool protocolInput = false, protocolEof = false;
    std::mutex inputMutex;
    std::condition_variable inputWake;
    std::deque<std::string> inputQueue;
    std::size_t queuedInputBytes = 0;
    bool outputEof = false, errorEof = false, drainTimedOut = false, processHandleClosed = false;

    DWORD Pipe(HANDLE& reader, HANDLE& writer, bool readerIsParent)
    {
        SECURITY_ATTRIBUTES security{sizeof(security), nullptr, TRUE};
        if (!CreatePipe(&reader, &writer, &security, 0)) return LastError();
        if (!SetHandleInformation(readerIsParent ? reader : writer, HANDLE_FLAG_INHERIT, 0)) return LastError();
        return ERROR_SUCCESS;
    }

    bool WriteInput(const char* bytes, DWORD count)
    {
        for (DWORD at = 0; at < count && !stopInput.load();)
        {
            DWORD written = 0;
            if (!WriteFile(inputWriter, bytes + at, count - at, &written, nullptr) || !written)
            {
                const auto error = LastError();
                if (error == ERROR_BROKEN_PIPE || error == ERROR_NO_DATA) inputPeerClosed.store(true);
                else if (!(stopInput.load() && error == ERROR_OPERATION_ABORTED)) inputWriteError.store(error);
                return false;
            }
            at += written;
            inputWritten.fetch_add(written);
        }
        return !stopInput.load();
    }

    void ReadInput()
    {
        DWORD mode = 0;
        const bool console = GetConsoleMode(sourceInput, &mode) != FALSE;
        wchar_t high = 0;
        while (!stopInput.load())
        {
            char bytes[8192];
            wchar_t wide[2049];
            DWORD count = 0;
            const BOOL ok = console ? ReadConsoleW(sourceInput, wide + 1, 2048, &count, nullptr) :
                ReadFile(sourceInput, bytes, sizeof(bytes), &count, nullptr);
            const auto error = ok ? ERROR_SUCCESS : GetLastError();
            if (stopInput.load()) break;
            if (console && error == ERROR_OPERATION_ABORTED) continue;
            if (!ok || !count)
            {
                if (ok || error == ERROR_BROKEN_PIPE || error == ERROR_HANDLE_EOF) inputEof.store(true);
                else inputReadError.store(error);
                break;
            }
            if (!console)
            {
                inputRead.fetch_add(count);
                if (!WriteInput(bytes, count)) break;
                continue;
            }
            // Ctrl+Z后回车保留Windows终端EOF语义；字节流中的0x1a仍按原字节传给目标。
            if (count && wide[1] == L'\x1a' &&
                (count == 1 || wide[2] == L'\r' || wide[2] == L'\n'))
            {
                inputEof.store(true);
                break;
            }
            auto* begin = wide + 1;
            if (high) { wide[0] = high; begin = wide; ++count; high = 0; }
            if (begin[count - 1] >= 0xd800 && begin[count - 1] <= 0xdbff) high = begin[--count];
            if (!count) continue;
            const auto size = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, begin,
                static_cast<int>(count), bytes, sizeof(bytes), nullptr, nullptr);
            if (!size) { inputReadError.store(LastError()); break; }
            inputRead.fetch_add(size);
            if (!WriteInput(bytes, static_cast<DWORD>(size))) break;
        }
        if (high && inputEof.load()) inputReadError.store(ERROR_NO_UNICODE_TRANSLATION);
        Close(inputWriter); // 该唯一写端关闭，目标从普通stdin读取EOF；不向目标发送特制命令。
        inputClosed.store(true);
    }

    static unsigned __stdcall InputEntry(void* value) noexcept
    {
        auto& self = *static_cast<Impl*>(value);
        try
        {
            if (self.protocolInput)
            {
                for (;;)
                {
                    std::unique_lock lock(self.inputMutex);
                    self.inputWake.wait(lock, [&] { return self.stopInput.load() || self.protocolEof || !self.inputQueue.empty(); });
                    if (self.stopInput.load()) break;
                    if (self.inputQueue.empty()) { self.inputEof.store(true); break; }
                    auto bytes = std::move(self.inputQueue.front());
                    self.inputQueue.pop_front();
                    self.queuedInputBytes -= bytes.size();
                    lock.unlock();
                    if (!self.WriteInput(bytes.data(), static_cast<DWORD>(bytes.size()))) break;
                }
                Close(self.inputWriter);
                self.inputClosed.store(true);
            }
            else self.ReadInput();
        }
        catch (...) { self.inputReadError.store(ERROR_GEN_FAILURE); Close(self.inputWriter); self.inputClosed.store(true); }
        return 0;
    }

    void StopInput() noexcept
    {
        stopInput.store(true);
        inputWake.notify_all();
        if (inputThread)
        {
            // CancelSynchronousIo只取消已提交IO；重复取消覆盖线程正从读转写的窄竞争，不关闭别人的stdin。
            while (WaitForSingleObject(inputThread, 20) == WAIT_TIMEOUT) (void)CancelSynchronousIo(inputThread);
            Close(inputThread);
        }
        Close(inputWriter);
        inputClosed.store(true);
    }

    void ObserveExit() noexcept
    {
        if (!process || exited) return;
        const auto waited = WaitForSingleObject(process, 0);
        if (waited == WAIT_FAILED) { if (!exitQueryError) exitQueryError = LastError(); return; }
        if (waited != WAIT_OBJECT_0) return;
        exited = true;
        if (!GetExitCodeProcess(process, &exitCode)) exitQueryError = LastError();
    }

    void Drain(HANDLE& reader, bool& eof, DWORD& readError, std::uint64_t& offset, const char* stream)
    {
        if (!reader || eof || readError) return;
        // 每次worker回调最多读取64KiB/流，持续输出不能饿死原采集控制与清退。
        for (DWORD budget = 64u << 10; budget;)
        {
            DWORD available = 0;
            if (!PeekNamedPipe(reader, nullptr, 0, nullptr, &available, nullptr))
            {
                const auto error = LastError();
                if (error == ERROR_BROKEN_PIPE) eof = true;
                else readError = error;
                Close(reader); // 无法再读取的自有读端不能留着让目标永远堵在一个无人排空的管道。
                return;
            }
            if (!available) return;
            char bytes[4096];
            DWORD read = 0;
            if (!ReadFile(reader, bytes, (std::min)({available, budget, static_cast<DWORD>(sizeof(bytes))}), &read, nullptr) || !read)
            {
                const auto error = LastError();
                if (error == ERROR_BROKEN_PIPE) eof = true;
                else readError = error;
                Close(reader);
                return;
            }
            const auto start = offset;
            offset += read;
            budget -= read;
            try
            {
                const auto encoded = Base64(bytes, read);
                const bool utf8 = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, bytes,
                    static_cast<int>(read), nullptr, 0) != 0;
                const auto frame = V::makeObject({{"kind", V::makeString("launch-target-output")},
                    {"pid", V::makeUInt(pid)}, {"creationFileTime", Count(creation)},
                    {"stream", V::makeString(stream)}, {"byteOffset", Count(start)},
                    {"byteCount", V::makeUInt(read)}, {"encoding", V::makeString("base64")},
                    {"data", V::makeString(encoded)},
                    {"text", utf8 ? V::makeString(std::string(bytes, read)) : V::makeNull()}});
                if (!encoded.empty() && emit && emit(frame)) ++enqueued;
                else ++dropped;
            }
            catch (...) { ++dropped; } // 旁路格式化/交付异常不能挡住原管道排空或采集清退。
        }
    }
};

LaunchedTargetStdio::LaunchedTargetStdio(Emit emit) : impl_(std::make_unique<Impl>(std::move(emit))) {}
LaunchedTargetStdio::~LaunchedTargetStdio() { Finish(); }

DWORD LaunchedTargetStdio::Prepare(control::SuspendedImageLaunchOptions& options, bool protocolInput)
{
    auto& state = *impl_;
    if (state.prepared || options.standardHandles) return ERROR_INVALID_STATE;
    if (options.explorerParent) return ERROR_NOT_SUPPORTED;
    state.protocolInput = protocolInput;
    if (!protocolInput)
    {
        state.sourceInput = GetStdHandle(STD_INPUT_HANDLE); // 仅直接命令借用stdin；session始终走显式消息。
        if (!Valid(state.sourceInput)) return ERROR_INVALID_HANDLE;
    }
    if (const auto error = state.Pipe(state.childInput, state.inputWriter, false)) return error;
    if (const auto error = state.Pipe(state.outputReader, state.childOutput, true)) return error;
    if (const auto error = state.Pipe(state.errorReader, state.childError, true)) return error;
    state.prepared = true;
    options.standardHandles = control::SuspendedImageStandardHandles{state.childInput, state.childOutput, state.childError};
    return ERROR_SUCCESS;
}

bool LaunchedTargetStdio::SubmitInput(std::string bytes, bool eof)
{
    auto& state = *impl_;
    if (!state.protocolInput || bytes.size() > (64u << 10)) return false;
    const std::lock_guard lock(state.inputMutex);
    if (state.stopInput.load() || state.protocolEof || bytes.size() > (64u << 10) - state.queuedInputBytes) return false;
    const auto count = bytes.size();
    if (!bytes.empty()) state.inputQueue.push_back(std::move(bytes));
    state.queuedInputBytes += count;
    state.inputRead.fetch_add(count);
    state.protocolEof = eof;
    state.inputWake.notify_all();
    return true;
}

DWORD LaunchedTargetStdio::Start(HANDLE createdProcess)
{
    auto& state = *impl_;
    if (!state.prepared || state.started || state.finished) return ERROR_INVALID_STATE;
    if (!DuplicateHandle(GetCurrentProcess(), createdProcess, GetCurrentProcess(), &state.process,
        PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, 0)) return LastError();
    state.processHandleDuplicated = true;
    state.pid = GetProcessId(state.process);
    FILETIME creation{}, exited{}, kernel{}, user{};
    if (!state.pid || !GetProcessTimes(state.process, &creation, &exited, &kernel, &user)) return LastError();
    state.creation = (std::uint64_t(creation.dwHighDateTime) << 32) | creation.dwLowDateTime;
    Close(state.childInput); Close(state.childOutput); Close(state.childError); // 仅目标持有剩余目标端，EOF才可观察。
    state.inputThread = reinterpret_cast<HANDLE>(_beginthreadex(nullptr, 0, Impl::InputEntry, &state, 0, nullptr));
    if (!state.inputThread) return ERROR_NOT_ENOUGH_MEMORY;
    state.inputWorkerStarted = true;
    state.started = true;
    return ERROR_SUCCESS;
}

void LaunchedTargetStdio::Poll(bool closeInput)
{
    auto& state = *impl_;
    if (state.finished) return;
    if (closeInput) state.StopInput();
    state.Drain(state.outputReader, state.outputEof, state.outputReadError, state.outputBytes, "stdout");
    state.Drain(state.errorReader, state.errorEof, state.errorReadError, state.errorBytes, "stderr");
    state.ObserveExit();
}

void LaunchedTargetStdio::Finish()
{
    auto& state = *impl_;
    if (state.finished) return;
    state.StopInput();
    Close(state.childInput); Close(state.childOutput); Close(state.childError);
    const auto deadline = GetTickCount64() + 5000; // 只等待普通EOF；不把监控停止解释成终止已放行进程。
    if (state.process)
    {
        do
        {
            Poll();
            if (state.exited && (state.outputEof || state.outputReadError) && (state.errorEof || state.errorReadError)) break;
            if (GetTickCount64() >= deadline) { state.drainTimedOut = true; break; }
            Sleep(10);
        } while (true);
    }
    Close(state.outputReader); Close(state.errorReader);
    Close(state.process);
    state.processHandleClosed = true;
    state.finished = true;
}

bool LaunchedTargetStdio::InputFailed() const noexcept
{
    return impl_->inputReadError.load() || impl_->inputWriteError.load();
}

bool LaunchedTargetStdio::Incomplete() const noexcept
{
    const auto& state = *impl_;
    return InputFailed() || state.outputReadError || state.errorReadError || state.exitQueryError ||
        state.inputRead.load() != state.inputWritten.load() ||
        state.dropped || state.drainTimedOut || (state.started && (!state.exited || !state.outputEof || !state.errorEof));
}

V LaunchedTargetStdio::Report() const
{
    const auto& state = *impl_;
    const auto written = state.inputWritten.load();
    const auto read = state.inputRead.load(); // 接纳先于写入；按此顺序读原子计数，快照差值不下溢。
    return V::makeObject({{"mode", V::makeString("pipe")}, {"inputOwner", V::makeString(state.protocolInput ? "session-target-input" : "direct-command")},
        {"prepared", V::makeBool(state.prepared)}, {"started", V::makeBool(state.started)},
        {"inputBytesRead", Count(read)}, {"inputBytesWritten", Count(written)},
        {"inputBytesUnwritten", Count(read - written)},
        {"inputEof", V::makeBool(state.inputEof.load())}, {"inputCloseRequested", V::makeBool(state.stopInput.load())},
        {"inputClosed", V::makeBool(state.inputClosed.load())}, {"inputPeerClosed", V::makeBool(state.inputPeerClosed.load())},
        {"inputReadError", V::makeUInt(state.inputReadError.load())}, {"inputWriteError", V::makeUInt(state.inputWriteError.load())},
        {"stdoutBytes", Count(state.outputBytes)}, {"stderrBytes", Count(state.errorBytes)},
        {"stdoutEof", V::makeBool(state.outputEof)}, {"stderrEof", V::makeBool(state.errorEof)},
        {"stdoutReadError", V::makeUInt(state.outputReadError)}, {"stderrReadError", V::makeUInt(state.errorReadError)},
        {"outputFramesEnqueued", Count(state.enqueued)}, {"outputFramesDropped", Count(state.dropped)},
        {"outputDrainTimedOut", V::makeBool(state.drainTimedOut)},
        {"pid", state.pid ? V::makeUInt(state.pid) : V::makeNull()},
        {"creationFileTime", state.pid ? Count(state.creation) : V::makeNull()},
        {"processExited", V::makeBool(state.exited)},
        {"exitCode", state.exited && !state.exitQueryError ? V::makeUInt(state.exitCode) : V::makeNull()},
        {"exitQueryError", V::makeUInt(state.exitQueryError)},
        {"processObservationHandleDuplicated", V::makeBool(state.processHandleDuplicated)},
        {"processObservationHandleClosed", state.processHandleDuplicated ? V::makeBool(state.processHandleClosed) : V::makeNull()},
        {"inputWorkerStarted", V::makeBool(state.inputWorkerStarted)},
        {"inputWorkerJoined", state.inputWorkerStarted ? V::makeBool(state.finished && !state.inputThread) : V::makeNull()},
        {"complete", V::makeBool(state.started && state.finished && !Incomplete())}});
}

} // namespace ks::cli::behavior_analysis
