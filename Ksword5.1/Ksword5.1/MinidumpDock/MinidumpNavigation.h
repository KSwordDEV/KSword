#pragma once

// ============================================================
// MinidumpNavigation.h
// 作用：
// - 给其它页面提供“在转储分析中打开某个文件”的跳转入口，调用方不需要包含 MainWindow.h；
// - 维护当前存活的转储分析页登记表：转储分析页是“杂项”Dock 里的惰性子页，
//   跳转先经已登记的页面目录切过去（这一步会创建页面），再把文件交给页面解析。
// 调用方式：
// - MinidumpDock 构造时调用 RegisterAnalyzerPage(this)，析构时调用 UnregisterAnalyzerPage(this)；
// - 导出完成提示等处调用 RequestOpenDumpInAnalyzer(文件路径)；
// - 全部函数只能在 UI 线程调用。
// ============================================================

#include <QString>

class MinidumpDock;

namespace ks::minidump
{
    // RegisterAnalyzerPage 作用：登记一个刚创建的转储分析页，供跳转入口找到它。
    // 传入 page：新建的页面；空指针忽略。返回值：无。
    void RegisterAnalyzerPage(MinidumpDock* page);

    // UnregisterAnalyzerPage 作用：页面析构时移除登记，之后跳转不会再访问它。
    // 传入 page：即将销毁的页面；未登记时忽略。返回值：无。
    void UnregisterAnalyzerPage(MinidumpDock* page);

    // RequestOpenDumpInAnalyzer 作用：切到“杂项 → 转储分析”页并在后台解析指定文件。
    // 传入 filePath：转储文件完整路径（.dmp/.mdmp/.kmdump 等，按文件签名识别格式）；空路径返回 false。
    // 返回：true 表示已排队跳转请求（切页与解析异步完成）；false 表示没有找到可接收跳转的主窗口。
    bool RequestOpenDumpInAnalyzer(const QString& filePath);
}
