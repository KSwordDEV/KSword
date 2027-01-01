// ============================================================
// MinidumpNavigation.cpp
// 作用：
// - 实现 MinidumpNavigation.h 的页面登记表与“在转储分析中打开”跳转入口；
// - 跳转分两步排队执行：先用功能目录同一条路径切到“杂项 → 转储分析”
//  （惰性页在这一步创建），再把文件交给登记表里最新的转储分析页解析；
// - 两步都在 UI 线程按投递顺序执行；切页过程若推迟了页面创建，第二步按固定间隔重试有限次数。
// ============================================================

#include "MinidumpNavigation.h"

#include "MinidumpDock.h"

#include "../Framework.h"
#include "../UI/MainWindowNavigation.h"

#include <QCoreApplication>
#include <QDir>
#include <QTimer>

#include <algorithm>
#include <vector>

namespace
{
    // kOpenRetryLimit：页面尚未创建时最多再尝试的次数。
    constexpr int kOpenRetryLimit = 20;
    // kOpenRetryIntervalMs：两次尝试之间的间隔毫秒数（总等待约 1 秒）。
    constexpr int kOpenRetryIntervalMs = 50;

    // analyzerPages 作用：返回当前存活的转储分析页列表（按创建先后排列）。
    // 调用方式：只在 UI 线程读写；函数内静态对象在首次使用时构造。
    std::vector<MinidumpDock*>& analyzerPages()
    {
        // pages：存活页面指针；页面析构时由 UnregisterAnalyzerPage 移除，列表里不会留下悬空指针。
        static std::vector<MinidumpDock*> pages;
        return pages;
    }

    // scheduleOpen 作用：排队把文件交给最新的转储分析页；页面还没创建时按间隔重试。
    // 传入 filePath：已规范化的文件路径；attempt：本次是第几次尝试，从 0 开始。
    void scheduleOpen(const QString& filePath, const int attempt)
    {
        // delay：首次立即排队（排在切页请求之后执行），重试时等待固定间隔。
        const int delay = attempt == 0 ? 0 : kOpenRetryIntervalMs;
        QTimer::singleShot(delay, QCoreApplication::instance(), [filePath, attempt]()
        {
            // page：最近创建且仍存活的转储分析页；没有时说明切页还没完成或失败。
            MinidumpDock* const page = analyzerPages().empty() ? nullptr : analyzerPages().back();
            if (page == nullptr)
            {
                if (attempt < kOpenRetryLimit)
                {
                    scheduleOpen(filePath, attempt + 1);
                    return;
                }
                kLogEvent openEvent;
                warn << openEvent
                    << "[MinidumpNavigation] 转储分析页没有创建出来，无法载入文件: "
                    << filePath.toStdString()
                    << eol;
                return;
            }
            // 交给页面现有的打开流程：填入路径并在后台解析，正在解析其它文件时由页面提示。
            page->openDumpFile(filePath);
        });
    }
}

namespace ks::minidump
{
    void RegisterAnalyzerPage(MinidumpDock* const page)
    {
        if (page == nullptr)
        {
            return;
        }
        // 重复登记同一页面时只保留一份，并把它移到末尾作为最新页面。
        std::vector<MinidumpDock*>& pages = analyzerPages();
        pages.erase(std::remove(pages.begin(), pages.end(), page), pages.end());
        pages.push_back(page);
    }

    void UnregisterAnalyzerPage(MinidumpDock* const page)
    {
        std::vector<MinidumpDock*>& pages = analyzerPages();
        pages.erase(std::remove(pages.begin(), pages.end(), page), pages.end());
    }

    bool RequestOpenDumpInAnalyzer(const QString& filePath)
    {
        // normalizedPath：去掉首尾空白并换成本机分隔符的路径；空路径没有可打开的目标。
        const QString normalizedPath = QDir::toNativeSeparators(filePath.trimmed());
        if (normalizedPath.isEmpty())
        {
            return false;
        }

        // 第一步：与功能目录、页面引导同一条路径切到“杂项 → 转储分析”，惰性页在这一步创建。
        if (!ks::ui::RequestFocusRegisteredPage(QStringLiteral("misc"), QStringLiteral("misc.minidump")))
        {
            return false;
        }

        // 第二步：排在切页请求之后把文件交给页面。
        scheduleOpen(normalizedPath, 0);
        return true;
    }
}
