        template<class T> bool TrySafeIoValue(const T* value, T* output)
        {
            if (!value || !output) return false;
            __try { *output = *value; return true; }
            __except (EXCEPTION_EXECUTE_HANDLER) { return false; }
        }
        template<class T> T SafeIoValue(const T* value, T fallback = {})
        {
            __try { return value ? *value : fallback; }
            __except (EXCEPTION_EXECUTE_HANDLER) { return fallback; }
        }
        // A query failure can be caused by its own arguments or wait, not by
        // completion of the I/O. Require a readable failing NTSTATUS whose
        // mapped error agrees with the query before marking it complete.
        bool ConfirmFailedIoCompletion(const OVERLAPPED* overlapped, DWORD error)
        {
            ULONG_PTR internal = 0;
            if (!overlapped || !TrySafeIoValue(&overlapped->Internal, &internal)) return false;
            const NTSTATUS status = static_cast<NTSTATUS>(internal);
            if (status >= 0) return false;
            using Convert = ULONG(NTAPI*)(NTSTATUS);
            const auto convert = reinterpret_cast<Convert>(::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "RtlNtStatusToDosError"));
            return convert && convert(status) == error;
        }
        void CaptureDatagramCompletion(const IoToken& operation, wchar_t* output, std::size_t capacity)
        {
            wchar_t detail[ks::winapi_monitor::kMaxDetailChars]{};
            AppendWideText(detail, L"remote=");
            AppendSocketAddress(detail, static_cast<const sockaddr*>(operation->captureAddress),
                SafeIoValue(operation->captureAddressLength));
            wcsncpy_s(output, capacity, detail, _TRUNCATE);
        }
        struct IoCallbackContext
        {
            IoToken operation;
            LPOVERLAPPED_COMPLETION_ROUTINE fileCallback = nullptr;
            LPWSAOVERLAPPED_COMPLETION_ROUTINE wsaCallback = nullptr;
        };
        void CALLBACK FileIoCallback(IoCallbackContext* context, DWORD error, DWORD bytes, LPOVERLAPPED ov)
        {
            const DWORD saved = ReadHookLastError();
            const int wsa = ReadHookWsaError();
            CompleteIo(context->operation, error, bytes);
            WriteHookWsaError(wsa); WriteHookLastError(saved);
            context->fileCallback(error, bytes, ov);
        }
        void CALLBACK WsaIoCallback(IoCallbackContext* context, DWORD error, DWORD bytes, LPWSAOVERLAPPED ov, DWORD flags)
        {
            const DWORD saved = ReadHookLastError();
            const int wsa = ReadHookWsaError();
            CompleteIo(context->operation, error, bytes);
            WriteHookWsaError(wsa); WriteHookLastError(saved);
            context->wsaCallback(error, bytes, ov, flags);
        }
        void* PrepareIoCallback(const IoToken& operation, LPOVERLAPPED_COMPLETION_ROUTINE file,
            LPWSAOVERLAPPED_COMPLETION_ROUTINE wsa)
        {
            if (!operation || (!file && !wsa)) return nullptr;
            auto* context = new(std::nothrow) IoCallbackContext;
            if (!context) { AbortIo(operation); return nullptr; }
            context->operation = operation; context->fileCallback = file; context->wsaCallback = wsa;
            void* code = BuildContextThunk(context,
                wsa ? reinterpret_cast<void*>(&WsaIoCallback) : reinterpret_cast<void*>(&FileIoCallback), wsa ? 4 : 3);
            if (!code) { delete context; AbortIo(operation); }
            return code;
        }
        BOOL WINAPI HookedReadFileEx(HANDLE file, LPVOID buffer, DWORD length, LPOVERLAPPED ov,
            LPOVERLAPPED_COMPLETION_ROUTINE callback)
        {
            ScopedHookGuard guard;
            if (guard.bypass()) return g_readFileExOriginal(file, buffer, length, ov, callback);
            const DWORD incoming = ReadHookLastError();
            auto op = BeginIo(reinterpret_cast<std::uintptr_t>(file), ov, L"KernelBase", L"ReadFileEx",
                ks::winapi_monitor::EventCategory::File, length, callback != nullptr);
            auto replacement = reinterpret_cast<LPOVERLAPPED_COMPLETION_ROUTINE>(PrepareIoCallback(op, callback, nullptr));
            if (callback && !replacement) op.reset();
            WriteHookLastError(incoming);
            const auto callClock = BeginApiCallClock();
            const BOOL result = g_readFileExOriginal(file, buffer, length, ov, replacement ? replacement : callback);
            const DWORD error = ReadHookLastError();
            const auto duration = EndApiCallClock(callClock);
            FinishIo(op, result != FALSE, result != FALSE, result ? 0 : error, 0, false);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"ReadFileEx",
                result ? 0 : error, op ? L"asynchronous submission result" : L"asynchronous submission result; operation untracked", true, ApiReturnBits(result), duration, 0, op ? op->id : 0);
            WriteHookLastError(error); return result;
        }
        BOOL WINAPI HookedWriteFileEx(HANDLE file, LPCVOID buffer, DWORD length, LPOVERLAPPED ov,
            LPOVERLAPPED_COMPLETION_ROUTINE callback)
        {
            ScopedHookGuard guard;
            if (guard.bypass()) return g_writeFileExOriginal(file, buffer, length, ov, callback);
            const DWORD incoming = ReadHookLastError();
            auto op = BeginIo(reinterpret_cast<std::uintptr_t>(file), ov, L"KernelBase", L"WriteFileEx",
                ks::winapi_monitor::EventCategory::File, length, callback != nullptr);
            auto replacement = reinterpret_cast<LPOVERLAPPED_COMPLETION_ROUTINE>(PrepareIoCallback(op, callback, nullptr));
            if (callback && !replacement) op.reset();
            WriteHookLastError(incoming);
            const auto callClock = BeginApiCallClock();
            const BOOL result = g_writeFileExOriginal(file, buffer, length, ov, replacement ? replacement : callback);
            const DWORD error = ReadHookLastError();
            const auto duration = EndApiCallClock(callClock);
            FinishIo(op, result != FALSE, result != FALSE, result ? 0 : error, 0, false);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File, L"KernelBase", L"WriteFileEx",
                result ? 0 : error, op ? L"asynchronous submission result" : L"asynchronous submission result; operation untracked", true, ApiReturnBits(result), duration, 0, op ? op->id : 0);
            WriteHookLastError(error); return result;
        }
        BOOL WINAPI HookedGetOverlappedResult(HANDLE file, LPOVERLAPPED ov, LPDWORD bytes, BOOL wait)
        {
            ScopedHookGuard guard;
            const auto callClock = guard.bypass() ? ApiCallClock{} : BeginApiCallClock();
            const BOOL result = g_getOverlappedResultOriginal(file, ov, bytes, wait);
            const DWORD error = ReadHookLastError();
            const auto duration = guard.bypass() ? ApiCallDuration{} : EndApiCallClock(callClock);
            if (!guard.bypass()) {
                DWORD observedBytes = 0;
                const bool bytesKnown = result != FALSE && TrySafeIoValue(bytes, &observedBytes);
                ObserveIoResult(reinterpret_cast<std::uintptr_t>(file), ov,
                    result != FALSE || ConfirmFailedIoCompletion(ov, error), result ? 0 : error, observedBytes, bytesKnown);
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"GetOverlappedResult",result ? 0 : error,L"completion observation",true,ApiReturnBits(result),duration);
            }
            WriteHookLastError(error); return result;
        }
        BOOL WINAPI HookedGetOverlappedResultEx(HANDLE file, LPOVERLAPPED ov, LPDWORD bytes, DWORD milliseconds, BOOL alertable)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_getOverlappedResultExOriginal(file, ov, bytes, milliseconds, alertable);
            }, [&](BOOL result, const ApiCallDuration& duration, DWORD error, int) {
                DWORD observedBytes = 0;
                const bool bytesKnown = result != FALSE && TrySafeIoValue(bytes, &observedBytes);
                ObserveIoResult(reinterpret_cast<std::uintptr_t>(file), ov,
                    result != FALSE || ConfirmFailedIoCompletion(ov, error),
                    result ? 0 : error, observedBytes, bytesKnown);
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"GetOverlappedResultEx",result ? 0 : error,L"completion observation",true,ApiReturnBits(result),duration);
            });
        }
        BOOL WINAPI HookedGetQueuedCompletionStatus(HANDLE port, LPDWORD bytes, PULONG_PTR key, LPOVERLAPPED* ov, DWORD timeout)
        {
            ScopedHookGuard guard;
            const auto callClock = guard.bypass() ? ApiCallClock{} : BeginApiCallClock();
            const BOOL result = g_getQueuedCompletionStatusOriginal(port, bytes, key, ov, timeout);
            const DWORD error = ReadHookLastError();
            const auto duration = guard.bypass() ? ApiCallDuration{} : EndApiCallClock(callClock);
            if (!guard.bypass()) {
                const auto completed = SafeIoValue(ov);
                if (completed) ObservePortCompletion(port, completed, result ? 0 : error, SafeIoValue(bytes), SafeIoValue(key));
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"GetQueuedCompletionStatus",result ? 0 : error,L"IOCP observation",true,ApiReturnBits(result),duration);
            }
            WriteHookLastError(error); return result;
        }
        DWORD IoStatusError(ULONG_PTR status)
        {
            using Convert = ULONG(NTAPI*)(NTSTATUS);
            const auto convert = reinterpret_cast<Convert>(::GetProcAddress(::GetModuleHandleW(L"ntdll.dll"), "RtlNtStatusToDosError"));
            return static_cast<NTSTATUS>(status) >= 0 ? 0 : convert ? convert(static_cast<NTSTATUS>(status)) : ERROR_GEN_FAILURE;
        }
        BOOL WINAPI HookedGetQueuedCompletionStatusEx(HANDLE port, LPOVERLAPPED_ENTRY entries, ULONG capacity, PULONG removed, DWORD timeout, BOOL alertable)
        {
            return ObserveCallbackBoundary([] {}, [&] {
                return g_getQueuedCompletionStatusExOriginal(port, entries, capacity, removed, timeout, alertable);
            }, [&](BOOL result, const ApiCallDuration& duration, DWORD error, int) {
                const ULONG count = result ? (std::min)((std::min)(SafeIoValue(removed), capacity), 8192UL) : 0;
                for (ULONG index = 0; entries && index < count; ++index) {
                    const auto entry = SafeIoValue(entries + index);
                    if (entry.lpOverlapped) ObservePortCompletion(port, entry.lpOverlapped, IoStatusError(entry.Internal), entry.dwNumberOfBytesTransferred, entry.lpCompletionKey);
                }
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"GetQueuedCompletionStatusEx",result ? 0 : error,L"IOCP batch observation",true,ApiReturnBits(result),duration);
            });
        }
        HANDLE WINAPI HookedCreateIoCompletionPort(HANDLE file, HANDLE port, ULONG_PTR key, DWORD concurrency)
        {
            ScopedHookGuard guard;
            const auto callClock = guard.bypass() ? ApiCallClock{} : BeginApiCallClock();
            const HANDLE result = g_createIoCompletionPortOriginal(file, port, key, concurrency);
            const DWORD error = ReadHookLastError();
            const auto duration = guard.bypass() ? ApiCallDuration{} : EndApiCallClock(callClock);
            if (!guard.bypass()) {
                if (result && file != INVALID_HANDLE_VALUE) BindIoPort(reinterpret_cast<std::uintptr_t>(file), result, key);
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"CreateIoCompletionPort",result ? 0 : error,L"IOCP association",true,ApiReturnBits(result),duration);
            }
            WriteHookLastError(error); return result;
        }
        BOOL WINAPI HookedSetFileCompletionNotificationModes(HANDLE file, UCHAR flags)
        {
            ScopedHookGuard guard;
            const auto callClock = guard.bypass() ? ApiCallClock{} : BeginApiCallClock();
            const BOOL result = g_setFileCompletionNotificationModesOriginal(file, flags);
            const DWORD error = ReadHookLastError();
            const auto duration = guard.bypass() ? ApiCallDuration{} : EndApiCallClock(callClock);
            if (!guard.bypass()) {
                if (result) SetIoNotificationMode(reinterpret_cast<std::uintptr_t>(file), flags);
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"SetFileCompletionNotificationModes",result ? 0 : error,L"completion notification modes",true,ApiReturnBits(result),duration);
            }
            WriteHookLastError(error); return result;
        }
        BOOL WSAAPI HookedWSAGetOverlappedResult(SOCKET socket, LPWSAOVERLAPPED ov, LPDWORD bytes, BOOL wait, LPDWORD flags)
        {
            return ObserveCallbackBoundary([] {}, [&] { return g_wSAGetOverlappedResultOriginal(socket, ov, bytes, wait, flags); },
            [&](BOOL result, const ApiCallDuration& duration, DWORD, int error) {
                DWORD observedBytes = 0;
                const bool bytesKnown = result != FALSE && TrySafeIoValue(bytes, &observedBytes);
                ObserveIoResult(socket, ov, result != FALSE || ConfirmFailedIoCompletion(ov, error), result ? 0 : error, observedBytes, bytesKnown);
                SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network,L"Ws2_32",L"WSAGetOverlappedResult",result ? 0 : error,L"socket completion observation",true,ApiReturnBits(result),duration);
            });
        }
        BOOL WINAPI HookedCancelIo(HANDLE file)
        {
            ScopedHookGuard guard;
            const auto callClock = guard.bypass() ? ApiCallClock{} : BeginApiCallClock();
            const BOOL result = g_cancelIoOriginal(file); const DWORD error = ReadHookLastError();
            const auto duration = guard.bypass() ? ApiCallDuration{} : EndApiCallClock(callClock);
            if (!guard.bypass()) {
                ObserveIoCancellation(reinterpret_cast<std::uintptr_t>(file), nullptr, result ? 0 : error, true);
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"CancelIo",result ? 0 : error,L"cancellation request",true,ApiReturnBits(result),duration);
            }
            WriteHookLastError(error); return result;
        }
        BOOL WINAPI HookedCancelIoEx(HANDLE file, LPOVERLAPPED ov)
        {
            ScopedHookGuard guard;
            const auto callClock = guard.bypass() ? ApiCallClock{} : BeginApiCallClock();
            const BOOL result = g_cancelIoExOriginal(file, ov); const DWORD error = ReadHookLastError();
            const auto duration = guard.bypass() ? ApiCallDuration{} : EndApiCallClock(callClock);
            if (!guard.bypass()) {
                ObserveIoCancellation(reinterpret_cast<std::uintptr_t>(file), ov, result ? 0 : error);
                if (ActiveConfig().enableFile) SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::File,L"KernelBase",L"CancelIoEx",result ? 0 : error,L"cancellation request",true,ApiReturnBits(result),duration);
            }
            WriteHookLastError(error); return result;
        }

        int WSAAPI HookedWSASendTo(SOCKET socketValue, LPWSABUF buffersPointer, DWORD bufferCount, LPDWORD bytesSentPointer, DWORD flagsValue, const sockaddr* toPointer, int toLength, LPWSAOVERLAPPED overlappedPointer, LPWSAOVERLAPPED_COMPLETION_ROUTINE completionRoutinePointer)
        {
            std::uint64_t requestLength = 0;
            IoSubmissionReference submission{};
            LPWSAOVERLAPPED_COMPLETION_ROUTINE replacement = nullptr;
            return ObserveCallbackBoundary([&] {
            requestLength = SumWsaBufferLength(buffersPointer, bufferCount);
            auto operation = BeginIo(socketValue, overlappedPointer, L"Ws2_32", L"WSASendTo",
                ks::winapi_monitor::EventCategory::Network, requestLength, completionRoutinePointer != nullptr);
            replacement = reinterpret_cast<LPWSAOVERLAPPED_COMPLETION_ROUTINE>(PrepareIoCallback(operation, nullptr, completionRoutinePointer));
            if (completionRoutinePointer && !replacement) operation.reset();
            submission = IoSubmissionKey(operation);
            }, [&] {
                return g_wsaSendToOriginal(socketValue, buffersPointer, bufferCount, bytesSentPointer, flagsValue, toPointer, toLength, overlappedPointer, replacement ? replacement : completionRoutinePointer);
            }, [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const auto operation = FindIoSubmission(submission);
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            DWORD sentValue = 0;
            const bool sentKnown = resultValue == 0 && !overlappedPointer && TrySafeIoValue(bytesSentPointer, &sentValue);
            FinishIo(operation, resultValue == 0 || errorValue == WSA_IO_PENDING,
                resultValue != 0 && errorValue == WSA_IO_PENDING, errorValue, sentValue, sentKnown);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"sendto", socketValue, requestLength, sentValue, flagsValue, toPointer, toLength, sentKnown, true);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network,L"Ws2_32",L"WSASendTo",errorValue,detailBuffer,true,ApiReturnBits(resultValue),duration);
            });
        }
        int WSAAPI HookedWSARecvFrom(SOCKET socketValue, LPWSABUF buffersPointer, DWORD bufferCount, LPDWORD bytesReceivedPointer, LPDWORD flagsPointer, sockaddr* fromPointer, LPINT fromLengthPointer, LPWSAOVERLAPPED overlappedPointer, LPWSAOVERLAPPED_COMPLETION_ROUTINE completionRoutinePointer)
        {
            std::uint64_t requestLength = 0;
            IoSubmissionReference submission{};
            LPWSAOVERLAPPED_COMPLETION_ROUTINE replacement = nullptr;
            return ObserveCallbackBoundary([&] {
            requestLength = SumWsaBufferLength(buffersPointer, bufferCount);
            auto operation = BeginIo(socketValue, overlappedPointer, L"Ws2_32", L"WSARecvFrom",
                ks::winapi_monitor::EventCategory::Network, requestLength, completionRoutinePointer != nullptr);
            if (operation) {
                operation->captureAddress = fromPointer; operation->captureAddressLength = fromLengthPointer;
                operation->completionDetail = &CaptureDatagramCompletion;
            }
            replacement = reinterpret_cast<LPWSAOVERLAPPED_COMPLETION_ROUTINE>(PrepareIoCallback(operation, nullptr, completionRoutinePointer));
            if (completionRoutinePointer && !replacement) operation.reset();
            submission = IoSubmissionKey(operation);
            }, [&] {
                return g_wsaRecvFromOriginal(socketValue, buffersPointer, bufferCount, bytesReceivedPointer, flagsPointer, fromPointer, fromLengthPointer, overlappedPointer, replacement ? replacement : completionRoutinePointer);
            }, [&](int resultValue, const ApiCallDuration& duration, DWORD, int savedWsa) {
            const auto operation = FindIoSubmission(submission);
            const int errorValue = resultValue == 0 ? 0 : savedWsa;
            DWORD receivedValue = 0, flagsValue = 0;
            const bool receivedKnown = resultValue == 0 && !overlappedPointer && TrySafeIoValue(bytesReceivedPointer, &receivedValue);
            const bool flagsKnown = resultValue == 0 && !overlappedPointer && TrySafeIoValue(flagsPointer, &flagsValue);
            const bool addressKnown = resultValue == 0 && !overlappedPointer;
            FinishIo(operation, resultValue == 0 || errorValue == WSA_IO_PENDING,
                resultValue != 0 && errorValue == WSA_IO_PENDING, errorValue, receivedValue, receivedKnown);
            wchar_t detailBuffer[ks::winapi_monitor::kMaxDetailChars] = {};
            BuildSocketDetail(detailBuffer, L"recvfrom", socketValue, requestLength, receivedValue, flagsValue,
                addressKnown ? fromPointer : nullptr, addressKnown ? SafeIoValue(fromLengthPointer) : 0, receivedKnown, flagsKnown);
            SendRawEventWithMetrics(ks::winapi_monitor::EventCategory::Network,L"Ws2_32",L"WSARecvFrom",errorValue,detailBuffer,true,ApiReturnBits(resultValue),duration);
            });
        }
