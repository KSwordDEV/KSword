#pragma once

#include "../UI/StructuredFieldView.h"
#include <QWidget>
#include "../UI/PageNavigationCatalog.h"
#include <QLabel>
#include <QPushButton>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QVector>
#include <QDesktopServices>
#include <QUrl>

class QEvent;
class QGridLayout;
class QScrollArea;
class QShowEvent;
class QToolButton;
class HardwareDock;
class PerformanceNavCard;
namespace ks::home { class HomeHealthPanel; }

class WelcomeDock : public QWidget
{
    Q_OBJECT
public:
    static ks::ui::PageNavigationCatalog navigationCatalog(const WelcomeDock* existing = nullptr);
    QWidget* activateNavigationDescriptor(const QString& id);

    explicit WelcomeDock(QWidget* parent = nullptr);

    QLabel* m_leftImage;       // 左侧图片：展示欢迎页主 Logo。
    QPushButton* m_languageSettingsBtn; // 语言设置按钮：打开设置对话框中的语言页签。
    QLabel* m_copyright;       // 版权信息：展示版权、版本号和编译时间。
    QLabel* m_contributors;    // 贡献者信息：展示当前参与名单。
    QLabel* m_referenceTitle;  // 参考项目标题：说明下方按钮均为外部参考仓库入口。
    QLabel* m_donors;          // 捐赠者信息：展示当前公开感谢的捐赠者名单。
    QPushButton* m_githubBtn;  // Github按钮：打开项目仓库入口。
    QPushButton* m_qqBtn;      // QQ群按钮：保留项目交流群入口。
    QPushButton* m_pplControlBtn;      // PPLcontrol按钮：打开 PPLcontrol 参考仓库。
    QPushButton* m_systemInformerBtn;  // System Informer按钮：打开 System Informer 参考仓库。
    QPushButton* m_skt64Btn;           // SKT64按钮：打开 SKT64 参考仓库。

    // 布局管理器：欢迎页只保留主内容区，并在主入口下方展示贡献者和参考项目。
    QHBoxLayout* m_mainLayout;      // 主布局：承载欢迎页主体内容。
    QVBoxLayout* m_leftLayout;      // 左侧垂直布局：按 Logo、发布信息、按钮区和扩展信息排列。
    QHBoxLayout* m_btnLayout;       // 按钮水平布局：放置 Github 与 QQ 群按钮。
    QHBoxLayout* m_referenceLayout; // 参考项目布局：横向放置外部参考仓库按钮。

    // 欢迎页专用布局控件。所有尺寸都允许压缩，避免 ADS 在 Dock 层级创建滚动条。
    QHBoxLayout* m_performanceLayout = nullptr;
    QWidget* m_systemInfoPanel = nullptr;
    QGridLayout* m_systemInfoLayout = nullptr;
    QToolButton* m_contributorsCollapse = nullptr;
    QToolButton* m_donorsCollapse = nullptr;
    QScrollArea* m_contributorsScroll = nullptr;
    QScrollArea* m_donorsScroll = nullptr;
    QWidget* m_contributorsBody = nullptr;
    QWidget* m_donorsBody = nullptr;
    QVector<PerformanceNavCard*> m_performanceCards;

    // 首页排查入口：体检区域在最上方；系统信息与项目信息放在下方的可折叠分区。
    ks::home::HomeHealthPanel* m_healthPanel = nullptr; // m_healthPanel：本机体检区域。
    QLabel* m_performanceTitle = nullptr;               // m_performanceTitle：“实时性能”分区标题。
    QToolButton* m_systemInfoToggle = nullptr;          // m_systemInfoToggle：“系统信息”折叠开关。
    QWidget* m_systemInfoSection = nullptr;             // m_systemInfoSection：系统信息内容区（默认折叠）。
    QToolButton* m_aboutToggle = nullptr;               // m_aboutToggle：“项目与社区”折叠开关。
    QWidget* m_aboutSection = nullptr;                  // m_aboutSection：项目与社区内容区（默认展开）。

    // WelcomeDock 复用 HardwareDock 的实时采样结果；硬件 Dock 即使尚未打开也会被主窗口启动采样。
    HardwareDock* m_hardwareDock = nullptr;
    double m_diskDisplayScale = 1024.0 * 1024.0;
    double m_networkDisplayScale = 1024.0 * 1024.0;

signals:
    // languageSettingsRequested 作用：通知主窗口打开设置对话框并定位到语言页签。
    void languageSettingsRequested();
    void mouselessTutorialRequested();
    // navigationRequested 作用：首页体检请求跳转到某个 Dock 的某页，并尽量应用筛选。
    void navigationRequested(const QString& dockKey, const QString& pageId, const QString& filterId);
    // driverEnableRequested 作用：首页体检请求加载 KswordARK 驱动（主窗口走现有启用流程）。
    void driverEnableRequested();
    // adminRestartRequested 作用：首页体检请求以管理员重启（主窗口走协调退出后的提权重启）。
    void adminRestartRequested();

public:
    // notifyDriverStarted 作用：主窗口确认驱动服务已启动后调用，首页横幅随之更新。
    void notifyDriverStarted();

protected:
    void changeEvent(QEvent* event) override;
    void showEvent(QShowEvent* event) override;

private:
    void retranslateUi();
    void initializeLanguageButtonStyle();
    // refreshThemeColors 只更新已有欢迎页控件的主题角色，不重建内容或请求硬件采样。
    void refreshThemeColors();
    // scheduleThemeRefresh 合并 palette 通知；退出 Qt 子树传播栈后再重设局部样式。
    void scheduleThemeRefresh();
    void initializePerformanceCards();
    void initializeContributorCollapse();
    // createSectionToggle 作用：创建一个整行可点的折叠开关，控制 body 的显隐。
    // 入参 body：被控制的内容区；expanded：初始是否展开；返回新建的开关按钮。
    QToolButton* createSectionToggle(QWidget* body, bool expanded);
    void updateCollapseState(bool contributorsExpanded);
    void updatePerformanceSnapshot(
        double cpuUsagePercent,
        double memoryUsagePercent,
        double diskReadBytesPerSec,
        double diskWriteBytesPerSec,
        double networkRxBytesPerSec,
        double networkTxBytesPerSec,
        double gpuUsagePercent);
    void updateSystemInfoFromHardwareFields(const ks::ui::FieldDocument& overviewFields);

public:
    // setHardwareDock 作用：把 WelcomeDock 接到主窗口已创建的 HardwareDock 采样源。
    void setHardwareDock(HardwareDock* hardwareDock);

private:
    bool m_themeRefreshScheduled = false; // 当前事件轮只排队一次主题刷新。
    bool m_themeRefreshDirty = true; // 隐藏只记dirty，Show在首帧前消费。
    bool m_themeRefreshInProgress = false;
    quint64 m_appliedThemeSeed = 0;
    qint64 m_appliedPaletteKey = 0;
    QString m_appliedLanguageStyle;
    QString m_appliedActionStyle;
    QString m_appliedCollapseStyle;
};
