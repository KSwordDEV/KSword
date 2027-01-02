// 窗口截图的保存与读取往返测试。
//
// 用正式的项目写入与读取接口验证：
//   * 保存后能列出、能读回，标题、尺寸、进程与摘要一致；
//   * 同一序号不能写两次，非 PNG 内容拒绝保存；
//   * 图像内容被改动后读取报错，说明仍能列出；
//   * 没有截图的采样返回空清单；没有目标窗口时采集端能正常停止。
// 输出固定在测试程序旁边的 window-screenshots-test 文件夹，结束时删除。

#include "TestSupport.h"

#include "../KswordCLI/BehaviorAnalysis/Project/WindowScreenshots.h"

#include <Windows.h>

#include <filesystem>
#include <fstream>
#include <string>
#include <vector>

namespace
{
namespace project = Ksword::BehaviorAnalysis;

// OutputFolder：测试输出位置，固定在测试程序旁边。
std::filesystem::path OutputFolder()
{
    std::wstring image(32768, L'\0'); // 测试程序路径。
    image.resize(GetModuleFileNameW(nullptr, image.data(), static_cast<DWORD>(image.size())));
    return std::filesystem::path(image).parent_path() / L"window-screenshots-test";
}

// Shot：一张截图的说明；序号由参数给出，其余为固定值。
project::Screenshot Shot(std::uint64_t ordinal)
{
    project::Screenshot out; // 说明。
    out.ordinal = ordinal;
    out.time = 133536384000000000ull + ordinal;
    out.pid = 4321;
    out.creation = 133536383000000000ull;
    out.title = "\xE5\xAE\x89\xE8\xA3\x85"; // “安装”的 UTF-8。
    out.width = 640;
    out.height = 480;
    return out;
}
} // namespace

int RunWindowScreenshotsTests()
{
    KswordTests::Suite suite(L"BA window shots"); // 套件名与 scripts/ksword-expected-suites.json 一致。
    const auto folder = OutputFolder(); // 固定输出位置，只含本测试创建的文件。
    std::error_code ignored;            // 删除失败不影响结论，下面的创建会报告。
    std::filesystem::remove_all(folder, ignored);
    std::filesystem::create_directories(folder, ignored);
    {
        project::ProjectDocument document; // 可写项目。
        project::SampleInfo sample, empty; // 有截图与没有截图的采样。
        const bool created = document.Create((folder / L"project").wstring(), {"screenshot test", ""}) && document.CreateSample("window", sample) &&
            document.CreateSample("empty", empty);
        suite.expect(created, L"建立测试项目");
        if (created)
        {
            const std::string png = "\x89PNG\r\n\x1A\n first", second = "\x89PNG\r\n\x1A\n second"; // 存取层只核对文件头与摘要。
            auto one = Shot(1), two = Shot(2); // 两张截图的说明。
            suite.expect(project::SaveScreenshot(document, sample.sampleId, one, png) && one.bytes == png.size() && one.sha256.size() == 64, L"保存第一张");
            suite.expect(static_cast<bool>(project::SaveScreenshot(document, sample.sampleId, two, second)), L"保存第二张");
            auto repeated = Shot(1), wrong = Shot(3); // 重复序号与错误内容。
            suite.expect(!project::SaveScreenshot(document, sample.sampleId, repeated, second), L"同一序号不能写两次");
            suite.expect(!project::SaveScreenshot(document, sample.sampleId, wrong, "BM not a png"), L"拒绝不是 PNG 的内容");

            std::vector<project::Screenshot> list; // 读回的清单。
            suite.expect(project::ListScreenshots(document, sample.sampleId, list) && list.size() == 2, L"列出两张");
            suite.expect(list.size() == 2 && list[0].title == one.title && list[0].pid == 4321 && list[0].creation == one.creation && list[0].width == 640 &&
                list[0].height == 480 && list[0].time == one.time && list[0].sha256 == one.sha256, L"说明逐项一致");
            project::Screenshot read; // 读回的说明。
            std::string bytes;        // 读回的图像。
            suite.expect(project::ReadScreenshot(document, sample.sampleId, 2, read, bytes) && bytes == second && read.ordinal == 2, L"图像逐字节一致");
            suite.expect(project::ReadScreenshot(document, sample.sampleId, 9, read, bytes).error == project::ProjectError::NotFound, L"不存在的序号");

            // 改掉第二张图像的最后一个字节：读取必须报错，说明不受影响。
            {
                std::fstream damaged(folder / L"project" / L"samples" / sample.sampleId / L"raw-screenshot" / L"2.png", std::ios::in | std::ios::out | std::ios::binary);
                damaged.seekp(static_cast<std::streamoff>(second.size() - 1));
                damaged.put('X');
            }
            suite.expect(project::ReadScreenshot(document, sample.sampleId, 2, read, bytes).error == project::ProjectError::Corrupt && bytes.empty(), L"图像被改动时报错");
            suite.expect(project::ListScreenshots(document, sample.sampleId, list) && list.size() == 2, L"说明仍能列出");

            // 采集端没有任何目标时不产生截图，停止后可以重复调用。
            project::WindowScreenshotRecorder recorder(document, empty.sampleId);
            recorder.Poll();
            recorder.Stop();
            recorder.Stop();
            suite.expect(project::ListScreenshots(document, empty.sampleId, list) && list.empty(), L"没有目标窗口时没有截图");
        }
    }
    std::filesystem::remove_all(folder, ignored);
    suite.report();
    return suite.failures();
}
