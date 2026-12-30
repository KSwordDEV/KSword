#pragma once

// ============================================================
// TamperDetectionScan.h
// 作用：
// - 篡改检测页的后台采集：对同一段内存逐页、逐轮走多条读取路径，
//   把每页的多轮样本交给 shared/evidence 的判定层，得到该页结论；
// - 从 TamperDetectionPage.cpp 拆出，页面文件只保留界面与结果展示；
// - 本模块不触碰任何 Qt 控件，可直接在线程池里运行。
//
// 调用方式：
//   auto control = std::make_shared<TamperScanControl>();
//   // 工作线程：
//   const TamperScanOutcome outcome = RunTamperScan(request, *control);
//   // 界面线程：定时读取 control->completedPages 更新进度；
//   //           用户点停止时 control->cancelRequested.store(true)。
// ============================================================

#include "TamperDetectionPage.h"

#include <QString>

#include <atomic>
#include <cstdint>
#include <vector>

namespace ksword::memory_dock
{
    // kTamperPageBytes：逐页比对的粒度。DDMA 一次传输就是一页，更小的粒度只会让
    // 磁盘往返次数成倍增加而不增加任何判据。
    inline constexpr std::uint64_t kTamperPageBytes = 4096ULL;

    // TamperScanControl：界面线程与工作线程共享的进度与停止标记。
    // 只含原子量，双方都不需要加锁。
    struct TamperScanControl
    {
        std::atomic<std::uint64_t> completedPages{ 0 }; // completedPages：已完成全部轮次并得出结论的页数。
        std::atomic_bool cancelRequested{ false };      // cancelRequested：用户点了停止或页面已销毁。
    };

    // TamperScanOutcome：一次扫描的产出，全部是值类型，可安全跨线程搬运。
    struct TamperScanOutcome
    {
        std::vector<TamperPageResult> results; // results：已完成页的采集与结论，按地址顺序。
        QString abortReason;                   // abortReason：非空表示整轮有一条参考没能建立，原因要如实带回界面。
        bool cancelled = false;                // cancelled：用户中途停止；results 只含停止前已完整完成的页。
    };

    // RunTamperScan 作用：在工作线程里跑完整轮扫描。
    // 调用方式：只能在工作线程调用；request 按值拷贝自界面，control 由界面线程共同持有。
    // 传入：request 为扫描参数；control 为进度与停止标记。
    // 传出：TamperScanOutcome。停止只在页与页之间、轮与轮之间检查：
    //       一页的轮次没跑完就停止时，这一页整页丢弃，不用缺轮的样本下结论。
    TamperScanOutcome RunTamperScan(const TamperScanRequest& request, TamperScanControl& control);
}
