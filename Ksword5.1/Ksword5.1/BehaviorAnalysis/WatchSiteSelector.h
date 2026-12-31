#pragma once

// ============================================================
// WatchSiteSelector.h
// 作用：
// 1) 断点页“监视对象”选择：按用户任务分三类（启动程序并停在入口 / 在已运行进程的模块位置下断点 /
//    监视进程内存地址），每类再选具体方式；
// 2) 只对配合测试程序可用的三种方式放进“开发者选项”分区，默认折叠，不删除后端能力；
// 3) 对外只暴露一个模式值（0–9，与原数据绑定方式取值完全相同），页面其余逻辑不变。
// 调用方式：
//   auto* selector = new WatchSiteSelector(form容器);
//   form->addRow(selector);
//   parameters->addWidget(ks::ui::FoldParameterSection(selector->DeveloperSection(), false));
//   selector->changed = [this] { ... selector->Kind() ... };
// ============================================================

#include <QWidget>
#include <functional>

class QCheckBox;
class QComboBox;
class QGroupBox;
class QLabel;

namespace ks::behavior_analysis
{
    class WatchSiteSelector final : public QWidget
    {
    public:
        // 构造：建立两级下拉与开发者分区，默认选中“启动程序并停在入口”（模式 8）。
        explicit WatchSiteSelector(QWidget* parent);

        // Kind：返回当前有效的模式值；勾选开发者选项时返回开发者方式（0–2）。
        int Kind() const;
        // SetKind：程序设置模式值并同步两级下拉与开发者分区；不发出 changed。
        void SetKind(int kind);
        // DeveloperSection：返回开发者选项分区（原始 QGroupBox），由宿主折叠后加入参数区。
        QGroupBox* DeveloperSection() const { return m_developer; }
        // SetActive：活会话期间禁用全部选择，保留当前选择。
        void SetActive(bool active);
        // Retranslate：语言切换时刷新标签和选项文字，保留当前选择。
        void Retranslate();
        // FocusSelector：把键盘焦点放到“监视对象”下拉框。
        void FocusSelector();

        std::function<void()> changed; // 用户改变选择后通知宿主页。

    private:
        // fillVariants：按当前类别重建“方式”下拉，尽量保留与 preferred 相同的模式值。
        void fillVariants(int preferred);
        // categoryOf：返回模式值所属的类别序号（0–2），开发者方式返回 -1。
        static int categoryOf(int kind);
        // emitChanged：非程序设置期间转发变化。
        void emitChanged();

        QLabel* m_categoryLabel = nullptr; // “监视对象”标签。
        QLabel* m_variantLabel = nullptr; // “方式”标签。
        QComboBox* m_category = nullptr; // 三个用户任务类别。
        QComboBox* m_variant = nullptr; // 当前类别下的具体方式，数据为模式值。
        QGroupBox* m_developer = nullptr; // 开发者选项分区。
        QCheckBox* m_useDeveloper = nullptr; // 是否改用配合测试程序的方式。
        QComboBox* m_developerKind = nullptr; // 配合测试程序的三种方式（模式 0–2）。
        QLabel* m_developerHint = nullptr; // 开发者选项的适用范围说明。
        bool m_updating = false; // 程序设置期间为 true，避免重复通知。
    };
}
