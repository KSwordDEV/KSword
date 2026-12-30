#pragma once

// ============================================================
// VirusTotalProgressStrip.h
// 作用：
// 1) 为 VirusTotal 实时结果窗口顶部提供一条共用的进度行：本地哈希（字节百分比）、
//    上传样本（字节百分比）、IOC 关系（第几项/共几项）、分析轮询与限流等待；
// 2) “调用所有 API”串行模式下在阶段文字后追加“第几个 API/共几个”；
// 3) 429 限流等待期间每秒刷新剩余秒数，等待结束或进入下一阶段时自动停止。
//
// 调用方式：
//   窗口构建时：vt_progress::createDialogStrip(dialog, toolbarRow);
//   阶段变化时：vt_progress::showStage(findDialogStrip(dialog), 阶段文字, 已完成, 总量, 是否百分比, 位置);
//   计数变化时：vt_progress::updateCount(findDialogStrip(dialog), 已完成, 总量);
//   全部空闲时：vt_progress::finish(findDialogStrip(dialog));
// 说明：所有函数只在 UI 线程调用；进度行为空时一律安全返回。
// ============================================================

#include <QString>
#include <QtGlobal>

class QBoxLayout;
class QObject;
class QWidget;

namespace ks::ui
{
    class InlineProgressStrip;
}

namespace ks::online_scan::vt_progress
{
    // kAllApiTotalProperty：扫描对象上记录“本次调用所有 API 的总个数”的动态属性名（下划线命名，不进入翻译审计）。
    constexpr const char* kAllApiTotalProperty = "vt_all_api_progress_total";

    // kIocTotalProperty：扫描对象上记录“本轮 IOC 关系请求总数”的动态属性名（下划线命名，不进入翻译审计）。
    constexpr const char* kIocTotalProperty = "vt_ioc_progress_total";

    // AllApiPosition 作用：“调用所有 API”模式下当前 API 的位置；index/count 为 -1 表示不显示序号。
    struct AllApiPosition
    {
        int index = -1; // index：当前 API 的序号，从 0 开始。
        int count = -1; // count：本次串行执行的 API 总数。
    };

    // createDialogStrip 作用：在结果窗口的工具行中追加一条默认隐藏的进度行。
    // 调用方式：结果窗口构建时调用一次；同一窗口内跨多次 API 请求复用。
    // 传入：dialog 为进度行父控件；row 为工具行布局。
    // 传出：新建的进度行；任一参数为空时返回 nullptr。
    ks::ui::InlineProgressStrip* createDialogStrip(QWidget* dialog, QBoxLayout* row);

    // findDialogStrip 作用：查找结果窗口直接拥有的进度行。
    // 传入：dialog 为结果窗口，可为空（窗口已关闭）。
    // 传出：进度行指针；窗口为空或没有进度行时返回 nullptr。
    ks::ui::InlineProgressStrip* findDialogStrip(QWidget* dialog);

    // allApiPosition 作用：根据串行队列剩余数量计算当前 API 是第几个。
    // 传入：scanner 为扫描对象（读取总数属性）；allApisMode 为是否处于全部 API 模式；
    //      queuedAllApis 为队列中尚未开始的 API 数量。
    // 传出：位置；不在全部 API 模式或尚未开始执行时返回 -1/-1。
    AllApiPosition allApiPosition(const QObject* scanner, bool allApisMode, qsizetype queuedAllApis);

    // showStage 作用：进入新阶段；进度行未运行时开始新一轮，已运行时保留用时只换阶段。
    // 传入：strip 为进度行，可为空；stageText 为中文源文或已翻译的阶段文字；
    //      done/total 为本阶段计数（total <= 0 表示忙碌滑块）；percent 为 true 时数值写成百分比；
    //      position 为全部 API 模式下的位置。
    // 传出：无；会停止正在进行的限流倒计时。
    void showStage(ks::ui::InlineProgressStrip* strip, const QString& stageText,
        qint64 done, qint64 total, bool percent, const AllApiPosition& position);

    // updateCount 作用：只更新本阶段的计数，阶段文字与序号保持不变。
    // 传入：strip 为进度行，可为空；done/total 为已完成量与总量。
    // 传出：无；进度行未运行时忽略。
    void updateCount(ks::ui::InlineProgressStrip* strip, qint64 done, qint64 total);

    // startRetryCountdown 作用：VirusTotal 返回 429 后开始每秒刷新的剩余秒数提示。
    // 传入：strip 为进度行，可为空；delayMs 为等待毫秒数。
    // 传出：无；下一次 showStage 或 finish 会停止倒计时。
    void startRetryCountdown(ks::ui::InlineProgressStrip* strip, int delayMs);

    // finish 作用：停止倒计时并收起进度行；可以重复调用。
    // 传入：strip 为进度行，可为空。
    void finish(ks::ui::InlineProgressStrip* strip);
}
