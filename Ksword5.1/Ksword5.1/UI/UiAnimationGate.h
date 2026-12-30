#pragma once
#include <QEvent>

class QObject;

// 应用内界面动画总开关：
// - 默认启用，由设置页“界面动画”下发，运行时即时生效；
// - 与系统“减少动画”(SPI_GETCLIENTAREAANIMATION) 相互独立，任一关闭即不播放动画；
// - 只覆盖界面过渡动画：滚动缓动、页签切换、弹层淡入、浮动滚动条淡出等；
//   不影响图表采样插值等数据呈现动画。
namespace ks::ui
{
    void SetGlobalUiAnimationsEnabled(bool enabled);
    bool AreUiAnimationsEnabled();
    QEvent::Type UiAnimationsChangedEventType();
    void ObserveUiAnimations(QObject* observer);

    // ShouldAnimateUiTransitions 作用：此刻是否应播放界面过渡动画。
    // 返回：系统客户区动画未关闭（查询失败按开启处理）且设置页“界面动画”开启时为 true。
    // 调用方式：过渡开始前调用一次；为 false 时直接落定终态。
    bool ShouldAnimateUiTransitions();
}
