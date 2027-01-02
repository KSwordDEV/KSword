#include "WindowScreenshots.h"

#include "ProjectStorage.h"

#include <Windows.h>
#include <dwmapi.h>
#include <wincodec.h>
#include <wrl/client.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdlib>
#include <deque>
#include <map>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

#pragma comment(lib, "dwmapi.lib")
#pragma comment(lib, "gdi32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "user32.lib")
#pragma comment(lib, "windowscodecs.lib")

namespace Ksword::BehaviorAnalysis {

// 与其它证据写入器相同：只借用项目已固定的目录。
struct ScreenshotAccess {
    static const ProjectStorage::Directory* Root(const ProjectDocument& project) { return project.RootForRead(); }
};

namespace {
using namespace ProjectStorage;
using Microsoft::WRL::ComPtr;

constexpr DWORD kScanInterval = 400;           // 两次扫描窗口的间隔，毫秒。
constexpr std::uint64_t kWindowInterval = 1000; // 同一窗口两张截图的最短间隔，毫秒。
constexpr int kThumbnail = 32;                 // 比较画面变化用的缩略图边长。
constexpr std::size_t kQueueLimit = 4;         // 等待写入的图像数上限，写入跟不上时跳过新画面。
constexpr std::uint64_t kMaxPngBytes = 32ull << 20; // 单张图像的字节上限。

using Thumbnail = std::array<std::uint8_t, kThumbnail * kThumbnail>; // 灰度缩略图。

// Shot：截图线程交给写入线程的一张图。
struct Shot {
    Screenshot info;  // 说明，序号与摘要由写入端填写。
    std::string png;  // PNG 内容。
};

// Pixels：一块 32 位位图，行从上到下。
struct Pixels {
    int width = 0, height = 0;       // 尺寸。
    std::vector<std::uint8_t> data;  // BGRA 像素。
};

// ProcessCreation：进程创建时间；打不开时返回 0。
std::uint64_t ProcessCreation(DWORD pid)
{
    const HANDLE opened = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid); // 只查询；失败时为空指针。
    if (!opened)
    {
        return 0;
    }
    Handle process(opened); // 离开作用域时关闭。
    FILETIME created{}, ignored{}; // 创建时间与不使用的其它时间。
    if (!GetProcessTimes(process.get(), &created, &ignored, &ignored, &ignored))
    {
        return 0;
    }
    return std::uint64_t{created.dwHighDateTime} << 32 | created.dwLowDateTime;
}

// IsTranslucent：窗口是否会透出后面的画面。从屏幕复制时，透出的其它程序内容会一起进入截图。
bool IsTranslucent(HWND window)
{
    if (!(GetWindowLongPtrW(window, GWL_EXSTYLE) & WS_EX_LAYERED))
    {
        return false;
    }
    COLORREF key = 0; // 透明色。
    BYTE alpha = 0;   // 整体不透明度。
    DWORD flags = 0;  // 哪些设置有效。
    // 取不到设置的分层窗口逐个像素指定透明度，无法确认它不透明。
    return !GetLayeredWindowAttributes(window, &key, &alpha, &flags) || (flags & LWA_COLORKEY) != 0 || ((flags & LWA_ALPHA) != 0 && alpha != 255);
}

// VisibleRect：窗口在屏幕上的可见范围，不含阴影，裁到屏幕内；不适合截图时返回空。
std::optional<RECT> VisibleRect(HWND window)
{
    DWORD cloaked = 0; // 被系统隐藏的窗口（例如其它虚拟桌面上的）。
    if (!IsWindowVisible(window) || IsIconic(window) || IsTranslucent(window) ||
        (SUCCEEDED(DwmGetWindowAttribute(window, DWMWA_CLOAKED, &cloaked, sizeof(cloaked))) && cloaked))
    {
        return std::nullopt;
    }
    RECT frame{}; // 窗口边框范围。
    if (FAILED(DwmGetWindowAttribute(window, DWMWA_EXTENDED_FRAME_BOUNDS, &frame, sizeof(frame))) && !GetWindowRect(window, &frame))
    {
        return std::nullopt;
    }
    const int left = GetSystemMetrics(SM_XVIRTUALSCREEN), top = GetSystemMetrics(SM_YVIRTUALSCREEN); // 全部显示器的范围。
    const RECT screen{left, top, left + GetSystemMetrics(SM_CXVIRTUALSCREEN), top + GetSystemMetrics(SM_CYVIRTUALSCREEN)};
    RECT shown{}; // 实际可见的部分。
    if (!IntersectRect(&shown, &frame, &screen) || shown.right - shown.left < 64 || shown.bottom - shown.top < 32)
    {
        return std::nullopt;
    }
    return shown;
}

// IsUncovered：窗口没有被其它程序盖住才截图。盖在上面的是目标自己的窗口（例如它弹出的对话框）时照常截。
// 先在窗口范围内取 5×5 个点，再逐个检查上层窗口与它重叠的部分，避免漏掉通知、提示这类小窗口。
bool IsUncovered(HWND window, const RECT& area, const std::map<std::uint32_t, std::uint64_t>& targets)
{
    const auto owned = [&](HWND hit) // 这一点是不是落在目标自己的窗口上。
    {
        const HWND root = hit ? GetAncestor(hit, GA_ROOT) : nullptr; // 所在的顶层窗口。
        DWORD pid = 0; // 它所属的进程。
        return root && (root == window || (GetWindowThreadProcessId(root, &pid) && targets.contains(pid)));
    };
    for (int row = 1; row <= 5; ++row)
    {
        for (int column = 1; column <= 5; ++column)
        {
            const POINT point{area.left + (area.right - area.left) * column / 6, area.top + (area.bottom - area.top) * row / 6}; // 取样点。
            if (!owned(WindowFromPoint(point)))
            {
                return false;
            }
        }
    }
    // 窗口次序可能在遍历中变化，次数上限保证一定结束。
    HWND above = GetWindow(window, GW_HWNDPREV); // 上面一层的窗口。
    for (int index = 0; above && index < 1000; ++index, above = GetWindow(above, GW_HWNDPREV))
    {
        RECT frame{}, overlap{}; // 上层窗口的范围与重叠部分。
        if (!IsWindowVisible(above) || !GetWindowRect(above, &frame) || !IntersectRect(&overlap, &frame, &area) || owned(above))
        {
            continue;
        }
        // 全屏的透明叠加层不接收鼠标，取到的不是它本身，不算遮挡。
        const HWND hit = WindowFromPoint({(overlap.left + overlap.right) / 2, (overlap.top + overlap.bottom) / 2});
        if (hit && GetAncestor(hit, GA_ROOT) == above)
        {
            return false;
        }
    }
    return true;
}

// CopyScreen：从屏幕复制一块像素；失败时返回空。
std::optional<Pixels> CopyScreen(const RECT& area)
{
    Pixels out; // 输出。
    out.width = area.right - area.left;
    out.height = area.bottom - area.top;
    const HDC screen = GetDC(nullptr);                        // 屏幕。
    const HDC memory = screen ? CreateCompatibleDC(screen) : nullptr; // 内存画布。
    BITMAPINFO info{}; // 32 位、从上到下的位图格式。
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = out.width;
    info.bmiHeader.biHeight = -out.height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    void* bits = nullptr; // 位图内存。
    const HBITMAP bitmap = memory ? CreateDIBSection(memory, &info, DIB_RGB_COLORS, &bits, nullptr, 0) : nullptr;
    bool copied = false; // 是否复制成功。
    if (bitmap && bits)
    {
        const HGDIOBJ previous = SelectObject(memory, bitmap);
        copied = BitBlt(memory, 0, 0, out.width, out.height, screen, area.left, area.top, SRCCOPY) != FALSE;
        GdiFlush();
        const auto* source = static_cast<const std::uint8_t*>(bits); // 像素。
        out.data.assign(source, source + static_cast<std::size_t>(out.width) * static_cast<std::size_t>(out.height) * 4);
        SelectObject(memory, previous);
    }
    if (bitmap) DeleteObject(bitmap);
    if (memory) DeleteDC(memory);
    if (screen) ReleaseDC(nullptr, screen);
    return copied ? std::optional(std::move(out)) : std::nullopt;
}

// MakeThumbnail：缩成 32×32 的灰度图，用来判断画面有没有变化。
Thumbnail MakeThumbnail(const Pixels& pixels)
{
    Thumbnail out{}; // 输出。
    for (int row = 0; row < kThumbnail; ++row)
    {
        for (int column = 0; column < kThumbnail; ++column)
        {
            // 每格取 4×4 个点的平均值，足够区分弹窗、换页这类变化。
            unsigned sum = 0; // 累积亮度。
            for (int sample = 0; sample < 16; ++sample)
            {
                const auto x = static_cast<std::size_t>((column * 4 + sample % 4) * pixels.width / (kThumbnail * 4)); // 取样位置。
                const auto y = static_cast<std::size_t>((row * 4 + sample / 4) * pixels.height / (kThumbnail * 4));
                const auto* pixel = pixels.data.data() + (y * static_cast<std::size_t>(pixels.width) + x) * 4;
                sum += (pixel[0] + pixel[1] * 2u + pixel[2]) / 4;
            }
            out[static_cast<std::size_t>(row * kThumbnail + column)] = static_cast<std::uint8_t>(sum / 16);
        }
    }
    return out;
}

// Changed：两张缩略图是否有可见差异。光标闪烁只影响个别格子，不算变化。
bool Changed(const Thumbnail& left, const Thumbnail& right)
{
    int different = 0; // 明显不同的格子数。
    for (std::size_t index = 0; index < left.size(); ++index)
    {
        different += std::abs(static_cast<int>(left[index]) - static_cast<int>(right[index])) > 12;
    }
    return different > 6;
}

// EncodePng：编码成 PNG；失败时返回空串。
std::string EncodePng(IWICImagingFactory* factory, Pixels& pixels)
{
    for (std::size_t index = 3; index < pixels.data.size(); index += 4)
    {
        pixels.data[index] = 0xFF; // 屏幕像素没有透明度信息，统一写成不透明。
    }
    ComPtr<IStream> stream;              // 内存流。
    ComPtr<IWICBitmapEncoder> encoder;   // 编码器。
    ComPtr<IWICBitmapFrameEncode> frame; // 唯一一帧。
    WICPixelFormatGUID format = GUID_WICPixelFormat32bppBGRA; // 像素格式。
    const auto stride = static_cast<UINT>(pixels.width) * 4; // 每行字节数。
    if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream)) || FAILED(factory->CreateEncoder(GUID_ContainerFormatPng, nullptr, &encoder)) ||
        FAILED(encoder->Initialize(stream.Get(), WICBitmapEncoderNoCache)) || FAILED(encoder->CreateNewFrame(&frame, nullptr)) || FAILED(frame->Initialize(nullptr)) ||
        FAILED(frame->SetSize(static_cast<UINT>(pixels.width), static_cast<UINT>(pixels.height))) || FAILED(frame->SetPixelFormat(&format)) ||
        format != GUID_WICPixelFormat32bppBGRA || FAILED(frame->WritePixels(static_cast<UINT>(pixels.height), stride, static_cast<UINT>(pixels.data.size()), pixels.data.data())) ||
        FAILED(frame->Commit()) || FAILED(encoder->Commit()))
    {
        return {};
    }
    STATSTG size{}; // 流长度。
    const LARGE_INTEGER begin{}; // 开头。
    if (FAILED(stream->Stat(&size, STATFLAG_NONAME)) || size.cbSize.QuadPart > kMaxPngBytes || FAILED(stream->Seek(begin, STREAM_SEEK_SET, nullptr)))
    {
        return {};
    }
    std::string png(static_cast<std::size_t>(size.cbSize.QuadPart), '\0'); // 输出。
    ULONG read = 0; // 实际读出长度。
    return SUCCEEDED(stream->Read(png.data(), static_cast<ULONG>(png.size()), &read)) && read == png.size() ? png : std::string();
}

// Utf8：宽文本转 UTF-8；无法转换时返回空串。
std::string Utf8(std::wstring_view text)
{
    const int size = text.empty() ? 0 : WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), nullptr, 0, nullptr, nullptr); // 输出长度。
    std::string out(static_cast<std::size_t>(size), '\0');
    if (size)
    {
        WideCharToMultiByte(CP_UTF8, 0, text.data(), static_cast<int>(text.size()), out.data(), size, nullptr, nullptr);
    }
    return out;
}

// PngName：图像文件名。
std::wstring PngName(std::uint64_t ordinal) { return std::to_wstring(ordinal) + L".png"; }

constexpr std::wstring_view kImages = L"raw-screenshot";          // 图像所在的目录名。
constexpr std::wstring_view kMarkers = L"checkpoints-screenshot"; // 记录所在的目录名。

// OpenOrCreate：打开采样下的一个目录，第一次使用时创建。
ProjectResult OpenOrCreate(const Directory& root, std::wstring_view sample, std::wstring_view name, Directory& out)
{
    const auto status = OpenDirectory(root, {L"samples", sample, name}, out);
    return status.error == ProjectError::NotFound ? OpenDirectory(root, {L"samples", sample, name}, out, true) : status;
}

// ReadMarker：读取并核对一条截图记录。
ProjectResult ReadMarker(const ProjectDocument& project, std::string_view sampleId, std::uint64_t ordinal, Screenshot& out)
{
    const auto* root = ScreenshotAccess::Root(project); // 项目目录。
    if (!root || !project.Info())
    {
        return Failure(ProjectError::NotOpen, "screenshotProject");
    }
    if (!IsUuid(sampleId) || !ordinal)
    {
        return Failure(ProjectError::InvalidArgument, "screenshotIdentity");
    }
    JsonValue marker; // 记录内容。
    const auto sample = WideAscii(sampleId); // 采样目录名。
    if (const auto status = Read(*root, {L"samples", sample, kMarkers}, NumberFile(ordinal), {}, marker); !status)
    {
        return status;
    }
    Screenshot shot; // 草稿，全部字段核对后才返回。
    std::uint64_t pid = 0, width = 0, height = 0; // 需要收窄的字段。
    if (!IsString(marker, "kind", "window-screenshot-v1") || !IsString(marker, "projectId", project.Info()->projectId) || !IsString(marker, "sampleId", sampleId) ||
        !GetNumber(marker, "ordinal", shot.ordinal) || shot.ordinal != ordinal || !GetNumber(marker, "time", shot.time) || !GetNumber(marker, "pid", pid) || !pid || pid > UINT32_MAX ||
        !GetNumber(marker, "creation", shot.creation) || !GetString(marker, "title", shot.title) || !GetNumber(marker, "width", width) || !width || width > 65535 ||
        !GetNumber(marker, "height", height) || !height || height > 65535 || !GetNumber(marker, "bytes", shot.bytes) || !shot.bytes || shot.bytes > kMaxPngBytes ||
        !GetHash(marker, "sha256", shot.sha256))
    {
        return Failure(ProjectError::Corrupt, "screenshotRecord");
    }
    shot.pid = static_cast<std::uint32_t>(pid);
    shot.width = static_cast<std::uint32_t>(width);
    shot.height = static_cast<std::uint32_t>(height);
    out = std::move(shot);
    return {};
}
} // namespace

// State：截图线程与写入端共享的状态。mutex 保护 targets、queue、stop、skipped、encoderMissing；其余只由写入端使用。
struct WindowScreenshotRecorder::State {
    ProjectDocument& project;     // 可写项目。
    std::string sampleId;         // 采样。
    std::mutex mutex;             // 保护 targets、queue、stop、skipped 与 encoderMissing。
    std::condition_variable wake; // 停止时唤醒截图线程。
    std::map<std::uint32_t, std::uint64_t> targets; // PID → 创建时间。
    std::deque<Shot> queue;       // 等待写入的图像。
    bool stop = false;            // 要求停止。
    std::uint64_t skipped = 0;    // 写入跟不上、编码失败或内存不足而跳过的画面数。
    bool encoderMissing = false;  // 系统的图像编码组件不可用，整次采集都没有截图。
    std::uint64_t saved = 0;      // 已保存数。
    ProjectResult failure;        // 首个写入错误；出错后不再写入。
    std::thread thread;           // 截图线程。

    State(ProjectDocument& document, std::string sample) : project(document), sampleId(std::move(sample)) {}

    // Scan：扫描一遍目标窗口，把有变化的画面放进队列。
    void Scan(IWICImagingFactory* factory)
    {
        std::map<std::uint32_t, std::uint64_t> wanted; // 本轮目标。
        {
            std::lock_guard lock(mutex);
            if (queue.size() >= kQueueLimit || taken >= kScreenshotLimit)
            {
                return;
            }
            wanted = targets;
        }
        struct Window {
            HWND handle;  // 窗口。
            DWORD pid;    // 所属进程。
        };
        struct Search {
            const std::map<std::uint32_t, std::uint64_t>& wanted; // 目标进程。
            std::vector<Window> found;                            // 找到的顶层窗口。
        } search{wanted, {}};
        EnumWindows([](HWND handle, LPARAM parameter) -> BOOL
        {
            auto& state = *reinterpret_cast<Search*>(parameter);
            DWORD pid = 0; // 窗口所属进程。
            GetWindowThreadProcessId(handle, &pid);
            if (state.wanted.contains(pid))
            {
                state.found.push_back({handle, pid});
            }
            return TRUE;
        }, reinterpret_cast<LPARAM>(&search));
        for (const auto& window : search.found)
        {
            auto& last = previous[window.handle]; // 这个窗口上一次的画面。
            const auto now = GetTickCount64();
            if (last.time && now - last.time < kWindowInterval)
            {
                continue;
            }
            const auto area = VisibleRect(window.handle); // 可见范围。
            // 连续两次扫描位置不变才截图，避开打开动画和拖动过程，那时边缘会露出后面的内容。
            const bool steady = area && EqualRect(&*area, &last.area);
            last.area = area.value_or(RECT{});
            // PID 可能已被系统重新分配给别的程序，截图前核对创建时间。
            if (!steady || ProcessCreation(window.pid) != wanted[window.pid] || !IsUncovered(window.handle, *area, wanted))
            {
                continue;
            }
            auto pixels = CopyScreen(*area); // 屏幕像素。
            if (!pixels)
            {
                continue;
            }
            const auto thumbnail = MakeThumbnail(*pixels);
            if (last.time && !Changed(thumbnail, last.thumbnail))
            {
                continue;
            }
            // 没能放进队列的画面不记为已保存，下一轮再试。
            if (Keep(factory, window.handle, window.pid, wanted[window.pid], *pixels))
            {
                last.time = now;
                last.thumbnail = thumbnail;
            }
        }
    }

    // Keep：编码并放进队列；队列已满、达到张数上限或编码失败时返回 false。
    bool Keep(IWICImagingFactory* factory, HWND window, DWORD pid, std::uint64_t creation, Pixels& pixels)
    {
        Shot shot; // 新图像。
        FILETIME now{}; // 当前时间。
        GetSystemTimePreciseAsFileTime(&now);
        std::array<wchar_t, 256> title{}; // 窗口标题；读取其它进程的标题不会发送消息。
        const int length = GetWindowTextW(window, title.data(), static_cast<int>(title.size()));
        shot.info.time = std::uint64_t{now.dwHighDateTime} << 32 | now.dwLowDateTime;
        shot.info.pid = pid;
        shot.info.creation = creation;
        shot.info.title = Utf8(std::wstring_view(title.data(), static_cast<std::size_t>((std::max)(length, 0))));
        shot.info.width = static_cast<std::uint32_t>(pixels.width);
        shot.info.height = static_cast<std::uint32_t>(pixels.height);
        shot.png = EncodePng(factory, pixels);
        std::lock_guard lock(mutex);
        if (shot.png.empty() || queue.size() >= kQueueLimit || taken >= kScreenshotLimit)
        {
            ++skipped;
            return false;
        }
        ++taken;
        queue.push_back(std::move(shot));
        return true;
    }

    // Run：截图线程。
    void Run()
    {
        SetThreadDpiAwarenessContext(DPI_AWARENESS_CONTEXT_PER_MONITOR_AWARE_V2); // 坐标与像素都按物理尺寸。
        const bool initialized = SUCCEEDED(CoInitializeEx(nullptr, COINIT_MULTITHREADED)); // 图像编码需要 COM。
        {
            ComPtr<IWICImagingFactory> factory; // 编码器工厂。
            const bool ready = SUCCEEDED(CoCreateInstance(CLSID_WICImagingFactory, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&factory)));
            std::unique_lock lock(mutex);
            encoderMissing = !ready;
            while (ready && !stop)
            {
                lock.unlock();
                bool scanned = false; // 这一轮是否正常完成。
                try
                {
                    Scan(factory.Get());
                    scanned = true;
                }
                catch (...)
                {
                    // 内存不足等异常只丢这一轮画面；异常离开线程会让整个程序退出。
                }
                lock.lock();
                skipped += scanned ? 0 : 1;
                wake.wait_for(lock, std::chrono::milliseconds(kScanInterval), [this] { return stop; });
            }
        }
        if (initialized)
        {
            CoUninitialize();
        }
    }

private:
    // Seen：一个窗口上次保存的画面。
    struct Seen {
        std::uint64_t time = 0; // 保存时间，毫秒计数；0 表示还没保存过。
        Thumbnail thumbnail{};  // 缩略图。
        RECT area{};            // 上一次扫描时的位置。
    };
    std::map<HWND, Seen> previous; // 只由截图线程使用。
    std::uint64_t taken = 0;       // 已放进队列的总数，由 mutex 保护。
};

WindowScreenshotRecorder::WindowScreenshotRecorder(ProjectDocument& project, std::string sampleId)
    : state_(std::make_unique<State>(project, std::move(sampleId)))
{
    state_->thread = std::thread([state = state_.get()] { state->Run(); });
}

WindowScreenshotRecorder::~WindowScreenshotRecorder()
{
    try
    {
        Stop();
    }
    catch (...)
    {
        // 析构只在采集异常退出时走到这里；截图丢失已经无法报告，不能让异常继续向外传播。
    }
}

void WindowScreenshotRecorder::AddTarget(std::uint32_t pid, std::uint64_t creation)
{
    std::lock_guard lock(state_->mutex);
    state_->targets[pid] = creation; // 同一 PID 换了实例时以新的为准。
}

void WindowScreenshotRecorder::Poll()
{
    for (;;)
    {
        Shot shot; // 取出的一张图。
        {
            std::lock_guard lock(state_->mutex);
            if (state_->queue.empty())
            {
                return;
            }
            shot = std::move(state_->queue.front());
            state_->queue.pop_front();
        }
        if (!state_->failure)
        {
            continue; // 已经写入失败，丢弃剩余图像，采集照常进行。
        }
        shot.info.ordinal = state_->saved + 1;
        state_->failure = SaveScreenshot(state_->project, state_->sampleId, shot.info, shot.png);
        state_->saved += state_->failure ? 1 : 0;
    }
}

void WindowScreenshotRecorder::Stop()
{
    if (!state_->thread.joinable())
    {
        return;
    }
    {
        std::lock_guard lock(state_->mutex);
        state_->stop = true;
    }
    state_->wake.notify_all();
    state_->thread.join(); // 截图不等待任何外部程序，最多等完一次扫描。
    Poll();
}

Evidence::JsonValue WindowScreenshotRecorder::Status() const
{
    std::lock_guard lock(state_->mutex);
    return Object({{"saved", Number(state_->saved)}, {"skipped", Number(state_->skipped)}, {"limit", Number(kScreenshotLimit)},
        {"error", !state_->failure ? Text(ProjectErrorName(state_->failure.error)) : state_->encoderMissing ? Text("image-encoder-unavailable") : JsonValue::makeNull()},
        {"detail", state_->failure ? JsonValue::makeNull() : Text(state_->failure.detail)}});
}

ProjectResult SaveScreenshot(ProjectDocument& project, std::string_view sampleId, Screenshot& info, std::string_view png)
{
    const auto* root = ScreenshotAccess::Root(project); // 项目目录。
    if (!root || !project.Info())
    {
        return Failure(ProjectError::NotOpen, "screenshotProject");
    }
    if (!IsUuid(sampleId) || !info.ordinal || info.ordinal > kScreenshotLimit || !info.pid || !info.width || !info.height || !png.starts_with("\x89PNG") ||
        png.size() > kMaxPngBytes)
    {
        return Failure(ProjectError::InvalidArgument, "screenshotContent");
    }
    // 先写图像并刷盘，再发布记录：中途断电时只会多出一个没有记录的图像文件。
    const auto sample = WideAscii(sampleId); // 采样目录名。
    Directory folder; // 图像目录。
    auto status = OpenOrCreate(*root, sample, kImages, folder);
    Handle file; // 新图像文件。
    if (status)
    {
        status = OpenFile(folder, PngName(info.ordinal), GENERIC_READ | GENERIC_WRITE, 0, CREATE_NEW, file);
    }
    DWORD written = 0; // 实际写入长度。
    if (status && (!WriteFile(file.get(), png.data(), static_cast<DWORD>(png.size()), &written, nullptr) || written != png.size() || !FlushFileBuffers(file.get())))
    {
        status = WinFailure("screenshotWrite", GetLastError());
    }
    if (status)
    {
        status = HashArchiveBytes(png, info.sha256);
    }
    if (!status)
    {
        return status;
    }
    info.bytes = png.size();
    const auto marker = Object({{"kind", Text("window-screenshot-v1")}, {"projectId", Text(project.Info()->projectId)}, {"sampleId", Text(sampleId)},
        {"ordinal", Number(info.ordinal)}, {"time", Number(info.time)}, {"pid", Number(info.pid)}, {"creation", Number(info.creation)}, {"title", Text(info.title)},
        {"width", Number(info.width)}, {"height", Number(info.height)}, {"bytes", Number(info.bytes)}, {"sha256", Text(info.sha256)}}); // 记录。
    Directory markers; // 记录目录。
    status = OpenOrCreate(*root, sample, kMarkers, markers);
    return status ? Publish(*root, {L"samples", sample, kMarkers}, NumberFile(info.ordinal), marker, false) : status;
}

ProjectResult ListScreenshots(const ProjectDocument& project, std::string_view sampleId, std::vector<Screenshot>& out)
{
    out.clear();
    for (std::uint64_t ordinal = 1; ordinal <= kScreenshotLimit; ++ordinal)
    {
        Screenshot shot; // 一条记录。
        const auto status = ReadMarker(project, sampleId, ordinal, shot);
        if (status.error == ProjectError::NotFound)
        {
            return {}; // 序号连续，第一个不存在的就是结尾。
        }
        if (!status)
        {
            return status;
        }
        out.push_back(std::move(shot));
    }
    return {};
}

ProjectResult ReadScreenshot(const ProjectDocument& project, std::string_view sampleId, std::uint64_t ordinal, Screenshot& out, std::string& png)
{
    png.clear();
    Screenshot shot; // 记录。
    if (const auto status = ReadMarker(project, sampleId, ordinal, shot); !status)
    {
        return status;
    }
    Directory folder; // 图像目录。
    Handle file;      // 图像文件。
    const auto sample = WideAscii(sampleId); // 采样目录名。
    if (const auto status = OpenDirectory(*ScreenshotAccess::Root(project), {L"samples", sample, kImages}, folder); !status)
    {
        return status;
    }
    if (const auto status = OpenFile(folder, PngName(ordinal), GENERIC_READ, FILE_SHARE_READ, OPEN_EXISTING, file); !status)
    {
        return status;
    }
    std::string bytes(static_cast<std::size_t>(shot.bytes), '\0'); // 图像内容。
    LARGE_INTEGER size{};  // 实际文件大小。
    DWORD read = 0;        // 实际读出长度。
    std::string hash;      // 实际摘要。
    if (!GetFileSizeEx(file.get(), &size) || static_cast<std::uint64_t>(size.QuadPart) != shot.bytes ||
        !ReadFile(file.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &read, nullptr) || read != bytes.size() || !HashArchiveBytes(bytes, hash) ||
        hash != shot.sha256 || !bytes.starts_with("\x89PNG"))
    {
        return Failure(ProjectError::Corrupt, "screenshotImage");
    }
    out = std::move(shot);
    png = std::move(bytes);
    return {};
}

} // namespace Ksword::BehaviorAnalysis
