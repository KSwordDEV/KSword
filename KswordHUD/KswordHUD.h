#pragma once

#include <QtWidgets/QMainWindow>
#include <QWidget>
#include <QHBoxLayout>
#include <QVBoxLayout>
#include <QTableWidget>
#include <QSpacerItem>
#include <QOpenGLWidget>
#include <QOpenGLFunctions>
#include <QPropertyAnimation>
#include <QParallelAnimationGroup>
#include <QPixmap>
#include <QPainter>
#include <QKeyEvent>
#include <QRect>
#include <QAbstractAnimation>
#include <QDebug>
#include <QElapsedTimer>
#include <QGraphicsOpacityEffect>
#include <QPointer>

// 仓库内 QWidget + QPainter 图表组件。
#include "../shared/ui/KsPainterChart.h"
#include "hGet.h"

class HudPerformancePanel;
class HudProcessListPanel;
class QTabWidget;
class QTimer;

// 自定义OpenGL部件，用于硬件加速渲染
class OpenGLWidget : public QOpenGLWidget, protected QOpenGLFunctions
{
    Q_OBJECT
public:
    explicit OpenGLWidget(QWidget* parent = nullptr);
    ~OpenGLWidget();
    qreal opacity() const { return m_opacity; } // 新增获取当前透明度的接口
    void setBackgroundPixmap(const QPixmap& pixmap);
    void setOpacity(qreal opacity);
    void setChildWidgets(QWidget* left, QWidget* right);
    // 按与背景绘制相同的缩放及 alpha 采样面板底色；透明桌面内容不在此快照内。
    QColor effectivePanelBackground(const QWidget* panel, const QColor& fillColor, int opacityPercent) const;

signals:
    void backdropChanged(); // 背景图片、透明度或面板位置变化后重算前景配色。

protected:
    void initializeGL() override;
    void resizeGL(int w, int h) override;
    void paintGL() override;

private:
    QPixmap m_backgroundPixmap;
    qreal m_opacity;
    QWidget* m_leftWidget = nullptr;
    QWidget* m_rightWidget = nullptr;
};

class KswordHUD : public QMainWindow
{
    Q_OBJECT

        Q_PROPERTY(qreal windowOpacity READ windowOpacity WRITE setWindowOpacity)

public:
    KswordHUD(QWidget* parent = nullptr);
    ~KswordHUD();

    qreal windowOpacity() const { return m_windowOpacity; }
    void setWindowOpacity(qreal opacity);

protected:
    bool nativeEvent(const QByteArray& eventType, void* message, qintptr* result) override;
    void keyPressEvent(QKeyEvent* event) override;
    void resizeEvent(QResizeEvent* event) override;
    // 在进程列表以外的区域点右键时显示“退出 HUD”菜单。
    void contextMenuEvent(QContextMenuEvent* event) override;

private:
    struct HudConfig
    {
        QString backgroundImagePath;
        int leftWidgetOpacityPercent = 100;
        int rightWidgetOpacityPercent = 100;
        QString leftWidgetBackgroundColor = "#0A0F16";
        int leftWidgetBackgroundOpacityPercent = 0;
        QString leftProcessTableFontColor = "#FFFFFF";
        QString rightWidgetBackgroundColor = "#0A0F16";
        int rightWidgetBackgroundOpacityPercent = 0;
    };

    static LRESULT CALLBACK LowLevelKeyboardProc(int nCode, WPARAM wParam, LPARAM lParam);
    static bool IsRightCtrlEvent(WPARAM wParam, const KBDLLHOOKSTRUCT* keyboardInfo);

    qreal m_windowOpacity;
    bool m_isVisible;
    bool m_isAnimating;
    bool m_pendingToggleRequest = false;
    QRect m_originalRect;
    QWidget* m_leftWidget;
    QWidget* m_rightWidget;
    QTableWidget* m_tableWidget;
    QPropertyAnimation* m_hideAnimation;
    QPropertyAnimation* m_showAnimation;
    OpenGLWidget* m_glWidget;


    // 调试相关
    QElapsedTimer m_debugTimer;

    // 手动启动时短暂提示用哪个键显示 HUD；按键监听失败时改为说明原因和处理方法。
    void showStartupHint();
    QPointer<QWidget> m_startupHint;    // 启动提示窗，关闭后自动置空。
    DWORD m_keyboardHookError = 0;      // 安装右 Ctrl 按键监听失败时的系统错误码。

    void toggleVisibility();
    void initializeAnimations();
    HudConfig loadOrCreateConfig() const;
    void applyHudConfig(const HudConfig& config);
    void refreshPaneColors(); // 仅刷新前景对比色，保留原始背景与普通行用户字体。
    HudConfig m_hudConfig; // 当前独立 HUD 配置，供背景尺寸变化后的颜色重算使用。
    void debugOutput(const QString& message);

    HardwareMonitor* m_hwMonitor = nullptr;    // 旧硬件监控对象（已停用）
    QTimer* m_updateTimer = nullptr;           // 旧定时器（已停用）

    // 2. 右侧TabWidget及图表相关
    QTabWidget* m_rightTabWidget = nullptr;    // 右侧Tab容器
    HudProcessListPanel* m_processListPanel = nullptr;
    HudPerformancePanel* m_performancePanel = nullptr;
    QGraphicsOpacityEffect* m_leftOpacityEffect = nullptr;
    QGraphicsOpacityEffect* m_rightOpacityEffect = nullptr;
    // CPU图表（系列+数据集+坐标轴+视图）
    QBarSeries* m_cpuSeries = nullptr;
    QList<QBarSet*> m_cpuBarSets;
    QValueAxis* m_cpuAxisX = nullptr;
    QValueAxis* m_cpuAxisY = nullptr;
    QChartView* m_cpuChartView = nullptr;
    // RAM图表（同上）
    QBarSeries* m_ramSeries = nullptr;
    QList<QBarSet*> m_ramBarSets;
    QValueAxis* m_ramAxisX = nullptr;
    QValueAxis* m_ramAxisY = nullptr;
    QChartView* m_ramChartView = nullptr;
    // Disk图表（同上）
    QBarSeries* m_diskSeries = nullptr;
    QList<QBarSet*> m_diskBarSets;
    QValueAxis* m_diskAxisX = nullptr;
    QValueAxis* m_diskAxisY = nullptr;
    QChartView* m_diskChartView = nullptr;

    // 3. 新增函数声明
    void initCPUChart();     // 初始化CPU条形图
    void initRAMChart();     // 初始化RAM条形图
    void initDiskChart();    // 初始化Disk条形图
    void onUpdateTimerTimeout(); // 定时器槽函数（每秒更新数据）

    static HHOOK s_keyboardHook;
    static KswordHUD* s_instance;
    static bool s_rightCtrlDown;
};
