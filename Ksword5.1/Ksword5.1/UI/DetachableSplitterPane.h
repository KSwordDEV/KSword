#pragma once

class QSplitter;
class QWidget;
class QAbstractButton;

namespace ks::ui
{
    // 在splitter中借出同一专业内容控件；按钮触发分离，关闭独立窗或再次点击后回嵌。
    // splitter拥有控制器及辅助窗，content保留原业务连接；空参数不执行，无返回值。
    void InstallDetachableSplitterPane(QSplitter* splitter, QWidget* content, QAbstractButton* button,
        const char* titleSource, const char* detachSource, const char* restoreSource);
}
