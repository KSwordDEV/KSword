#pragma once

// ============================================================
// ServiceDock.Internal.h
// 作用：
// 1) 统一 ServiceDock 多实现文件共享 include；
// 2) 声明内部工具函数，避免跨文件重复实现；
// 3) 约束内部角色常量，减少魔法值散落。
// ============================================================

#include "ServiceDock.h"
#include "../UI/CodeEditorWidget.h"

#include <QApplication>
#include <QCheckBox>
#include <QClipboard>
#include <QComboBox>
#include <QDesktopServices>
#include <QDir>
#include <QFileInfo>
#include <QFormLayout>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QMetaObject>
#include <QPlainTextEdit>
#include <QPoint>
#include <QPointer>
#include <QProcess>
#include <QPushButton>
#include <QRadioButton>
#include <QSignalBlocker>
#include <QSplitter>
#include <QSpinBox>
#include <QSvgRenderer>
#include <QTabWidget>
#include <QTableWidget>
#include <QTimer>
#include <QToolButton>
#include <QUrl>
#include <QVBoxLayout>

#include <Windows.h>
#include <Objbase.h>

#include <algorithm>  // std::sort：过滤后排序。
#include <cstdint>    // std::uint8_t：Win32 缓冲区字节容器。
#include <optional>   // std::optional：可选错误文本返回。
#include <string>     // std::string：日志与 Win32 文本桥接。
#include <utility>    // std::pair：详情页键值构造。

namespace ks::ui
{
    class InlineProgressStrip; // 服务动作进度行，完整定义见 UI/InlineProgressStrip.h。
}

namespace service_dock_detail
{
    // RegistryServiceSnapshot 作用：
    // - 承载 HKLM\SYSTEM\CurrentControlSet\Services 下单个键的独立快照；
    // - 与 SCM ServiceRecord 分离，确保幽灵服务检测保留独立数据来源。
    struct RegistryServiceSnapshot
    {
        QString serviceNameText;       // serviceNameText：Services 根键下的子键名。
        QString displayNameText;       // displayNameText：注册表 DisplayName 原始文本。
        QString descriptionText;       // descriptionText：注册表 Description 原始文本。
        QString binaryPathText;        // binaryPathText：注册表 ImagePath 原始文本。
        QString serviceDllPathText;    // serviceDllPathText：Parameters\\ServiceDll 原始文本。
        QString accountText;           // accountText：注册表 ObjectName 原始文本。
        DWORD serviceTypeValue = 0;    // serviceTypeValue：Type DWORD 值。
        DWORD startTypeValue = 0;      // startTypeValue：Start DWORD 值。
        DWORD errorControlValue = 0;   // errorControlValue：ErrorControl DWORD 值。
        bool delayedAutoStart = false; // delayedAutoStart：DelayedAutostart DWORD 状态。
        bool keyReadable = false;      // keyReadable：子键是否成功以 KEY_READ 打开。
        bool hasServiceType = false;   // hasServiceType：Type 值是否存在且类型正确。
        bool hasStartType = false;     // hasStartType：Start 值是否存在且类型正确。
        bool hasErrorControl = false;  // hasErrorControl：ErrorControl 值是否存在且类型正确。
    };

    // 列表行绑定角色定义：
    // - kServiceNameRole：在首列 item 上保存服务短名，供选择映射。
    inline constexpr int kServiceNameRole = Qt::UserRole;

    // kServiceSourceIndexRole：首列 item 上保存该行在 m_serviceList 中的下标（rebuildServiceTable 写入 Qt::UserRole + 91）。
    // 只在列表没有待重建（m_serviceRowsDirty 为 false）时可信：列表替换后要等重建才会更新。
    inline constexpr int kServiceSourceIndexRole = Qt::UserRole + 91;

    // 依存页相关服务列表的数据角色：
    // - kDependencyNameRole：列表项上冻结的服务短名（服务组为去掉 + 的组名）；
    // - kDependencyKindRole：列表项上冻结的类别，取值见 DependencyJumpKind。
    inline constexpr int kDependencyNameRole = Qt::UserRole + 20;
    inline constexpr int kDependencyKindRole = Qt::UserRole + 21;

    // DependencyJumpKind 作用：相关服务列表项的类别，决定“转到”能否执行。
    enum DependencyJumpKind : int
    {
        DependencyJumpService = 0,  // DependencyJumpService：服务列表里存在的单个服务，可以转到。
        DependencyJumpGroup = 1,    // DependencyJumpGroup：服务组，包含多个服务，不能转到。
        DependencyJumpMissing = 2   // DependencyJumpMissing：服务列表里没有这个服务，不能转到。
    };

    // createBlueIcon 作用：
    // - 把 SVG 渲染为统一蓝色主题图标。
    QIcon createBlueIcon(const char* resourcePath, const QSize& iconSize = QSize(16, 16));

    // createReadOnlyItem 作用：
    // - 构造不可编辑、带 tooltip 的表格项。
    QTableWidgetItem* createReadOnlyItem(const QString& textValue);

    // buildPropertyActionButton 作用：
    // - 构建详情属性页顶部的图标动作按钮（统一图标、尺寸、中性实底与悬停释义）；
    // - 调用方式：常规/登录/恢复/依存关系页创建动作按钮时调用；
    // - 入参：parentWidget 父控件；iconPath 图标资源路径；toolTipText 悬停释义中文源文；
    // - 返回：新建的按钮，归 parentWidget 所有。
    QToolButton* buildPropertyActionButton(
        QWidget* parentWidget,
        const char* iconPath,
        const QString& toolTipText);

    // createServiceCardBody 作用：
    // - 为服务编辑页创建唯一的纵向滚动正文，顶部动作行保持固定；
    // - 入参：page 业务页；root 页根布局（滚动区会加入其中）；
    // - 返回：正文的纵向布局，调用方向其中加入详情卡片。
    QVBoxLayout* createServiceCardBody(QWidget* page, QVBoxLayout* root);

    // configureServiceValue 作用：
    // - 把只读值标签约束在当前列内，长文本按窗口宽度换行、可选中复制；
    // - 入参：value 需要配置的值标签；无返回值。
    void configureServiceValue(QLabel* value);

    // winErrorText 作用：
    // - 把 Win32 错误码转换为可读字符串。
    QString winErrorText(DWORD errorCode);

    // serviceStateToText 作用：
    // - 把服务运行状态值转为中文文本。
    QString serviceStateToText(DWORD stateValue);

    // startTypeToText 作用：
    // - 把启动类型值与延迟标记转为中文文本。
    QString startTypeToText(DWORD startTypeValue, bool delayedAutoStart);

    // serviceTypeToText 作用：
    // - 把服务类型位掩码转为中文文本。
    QString serviceTypeToText(DWORD serviceTypeValue);

    // errorControlToText 作用：
    // - 把错误控制值转为中文文本。
    QString errorControlToText(DWORD errorControlValue);

    // isServiceStatePending 作用：
    // - 判断服务是否处于 Pending 过渡状态。
    bool isServiceStatePending(DWORD stateValue);

    // normalizeServiceImagePath 作用：
    // - 从 BinaryPath 文本中提取可执行路径。
    QString normalizeServiceImagePath(const QString& rawBinaryPathText);

    // enumerateRegistryServiceSnapshots 作用：独立枚举 Services 注册表根键。
    // 入参：snapshotListOut 接收全部子键；errorTextOut/errorCodeOut 接收根扫描错误。
    // 返回：完整枚举成功返回 true；单个受保护子键仍会以 keyReadable=false 保留名字。
    bool enumerateRegistryServiceSnapshots(
        std::vector<RegistryServiceSnapshot>* snapshotListOut,
        QString* errorTextOut = nullptr,
        DWORD* errorCodeOut = nullptr,
        const std::function<bool()>& shouldStop = {});

    // queryRegistryServiceSnapshot 作用：读取单个服务注册表配置快照。
    // 入参：serviceNameText 为不含路径分隔符的服务短名；snapshotOut 接收快照。
    // 返回：键存在且可读时返回 true。
    bool queryRegistryServiceSnapshot(
        const QString& serviceNameText,
        RegistryServiceSnapshot* snapshotOut,
        QString* errorTextOut = nullptr,
        DWORD* errorCodeOut = nullptr);

    // deleteRegistryServiceKey 作用：删除 SCM 不可见服务的完整注册表键树。
    // 入参：serviceNameText 为经过校验的服务短名；错误输出用于 UI 提权恢复提示。
    // 返回：键已删除、已不存在时返回 true。
    bool deleteRegistryServiceKey(
        const QString& serviceNameText,
        QString* errorTextOut = nullptr,
        DWORD* errorCodeOut = nullptr);

    // querySingleServiceSnapshot 作用：后台刷新单条 SCM/注册表服务快照。
    // 入参中的 sourceScmRecordPresent/sourceRegistryScanCompleted 保留全量交叉扫描语义。
    // 返回：任一可信来源仍能提供目标快照时返回 true。
    bool querySingleServiceSnapshot(
        const QString& serviceNameText,
        bool sourceScmRecordPresent,
        bool sourceRegistryScanCompleted,
        ServiceDock::ServiceEntry* entryOut,
        QString* errorTextOut,
        ks::service::ServiceRecord* scmRecordOut = nullptr);

    // serviceActionProgressStrip 作用：取回服务页“服务动作”进度行（启停、删除、单条刷新、写配置、导出共用）。
    // 调用方式：在 UI 线程调用；返回的进度行配合 ks::ui::BeginInlineProgressRun 等轮次函数使用。
    // 入参：dock 为服务页；返回：进度行，未创建时为 nullptr（调用方必须判空）。
    ks::ui::InlineProgressStrip* serviceActionProgressStrip(const QWidget* dock);
}
