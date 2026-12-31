#include "../Framework/BackgroundTaskRegistry.h"
#include "../Framework/DestructiveActionConfirmation.h" // 应用会拒绝全部程序的规则前显示确认框。
#include "KernelNavigationCatalog.h"
#include "KernelDock.h"
#include "../UI/TableContextMenu.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/CodeTextEdit.h"
#include "../UI/AsyncOperation.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/SecondaryPageLayout.h"
#include "../UI/UI_All.h"
#include "../UI/InlineProgressStrip.h" // 页内进度行：应用规则到驱动时在状态行下方显示忙碌滑块。
#include "../UI/VisibleTableWidget.h"
#include "../UI/ProcessSelector.h" // 进程选择器：保护目标、信任项和 Minifilter 白名单用它代替手敲 PID。

#include "KernelDock.CallbackIntercept.h"
#include "KernelDock.CallbackPromptManager.h"
#include "CallbackInterceptProcessProtectPage.h"
#include "CallbackInterceptRuleHelp.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../SettingsDock/AppearanceSettings.h"
#include "../UI/TableInteractionSupport.h"
#include "../UI/TableHeaderSortingSupport.h"
#include "../UI/TableRowFilterSupport.h"
#include "../theme.h"
#include "../ArkDriverClient/ArkDriverClient.h"

#include <QApplication>
#include <QAbstractItemView>
#include <QAbstractItemModel>
#include <QAbstractTableModel>
#include <QSortFilterProxyModel>
#include <QPersistentModelIndex>
#include <QCheckBox>
#include <QComboBox>
#include <QCoreApplication>
#include <QDateTime>
#include <QDialog>
#include <QTextDocument>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFrame>
#include <QGridLayout>
#include <QGroupBox>
#include <QHeaderView>
#include <QHash>
#include <QIcon>
#include <QMenu>
#include <QInputDialog>
#include <QLabel>
#include <QLineEdit>
#include <QMessageBox>
#include <QClipboard>
#include <QIODevice>
#include <QPlainTextEdit>
#include <QPainter>
#include <QPen>
#include <QPixmap>
#include <QPointer>
#include <QPushButton>
#include <QScrollArea>
#include <QScrollBar>
#include <QSize>
#include <QSpinBox>
#include <QSplitter>
#include <QStringList>
#include <QStyledItemDelegate>
#include <QStandardItemModel>
#include <QSignalBlocker>
#include <QScopedValueRollback>
#include <QElapsedTimer>
#include <QEvent>
#include <QStyle>
#include <QTabWidget>
#include <QTableView>
#include <QTableWidget>
#include <QTableWidgetItem>
#include <QThreadPool>
#include <QTimer>
#include <QTimeZone>
#include <QUrl>
#include <QVariant>
#include <QVBoxLayout>
#include <QVector>

#include <Windows.h>
#include <sddl.h>

#include <algorithm>
#include <deque>
#include <memory>
#include <limits>
#include <utility>
#include <vector>

using ksword::kernel_dock_internal::kernelText;

Q_DECLARE_METATYPE(CallbackRuleModel)

namespace
{
    constexpr int RuleCustomMaskDraftRole = Qt::UserRole + 1;
    constexpr int RuleEditorCursorRole = Qt::UserRole + 2;

    enum class GroupColumn : int
    {
        Id = 0,
        Name,
        Enabled,
        Priority,
        Comment,
        Count
    };

    enum class RuleColumn : int
    {
        Enabled,
        RuleId,
        GroupId,
        RuleName,
        OperationMask,
        MatchMode,
        Action,
        TimeoutMs,
        TimeoutDefaultDecision,
        Priority,
        Count
    };

    enum class FileMonitorColumn : int
    {
        Time = 0,
        Pid,
        Process,
        Path,
        FsctlName,
        ControlCode,
        Status,
        FileObject,
        InputLength,
        OutputLength,
        Count
    };

    enum class MinifilterBypassPidColumn : int
    {
        Pid = 0,
        Process,
        Count
    };

    enum class ProcessProtectRuleColumn : int
    {
        Enabled = 0,
        Kind,
        Target,
        AccessMask,
        ProtectThreads,
        KernelProtection,
        Guard,
        RuleName,
        HitCount,
        KernelApplyCount,
        Count
    };

    enum class ProcessProtectTrustedColumn : int
    {
        Kind = 0,
        Target,
        Count
    };

    // callbackBackgroundImageReady 作用：
    // - 输入 rawImagePath：外观设置中的背景图路径，可为绝对路径或相对 exe 目录路径；
    // - 处理：只判断文件是否存在，不加载图片，避免样式判断带来额外开销；
    // - 返回：背景图可用返回 true，否则返回 false。
    bool callbackBackgroundImageReady(const QString& rawImagePath)
    {
        const QString trimmedPath = rawImagePath.trimmed();
        if (trimmedPath.isEmpty())
        {
            return false;
        }

        const QString resolvedPath = QDir::isAbsolutePath(trimmedPath)
            ? QDir::cleanPath(trimmedPath)
            : QDir(QCoreApplication::applicationDirPath()).absoluteFilePath(trimmedPath);
        const QFileInfo imageFileInfo(QDir::cleanPath(resolvedPath));
        return imageFileInfo.exists() && imageFileInfo.isFile();
    }

    // callbackAllowWallpaperThroughControls 作用：
    // - 输入：无，读取当前外观配置；
    // - 处理：用于驱动回调 Tab 判断局部表格/面板是否应透明；
    // - 返回：true 表示应透出后方内容，局部容器应尽量透明。
    //
    // 两个条件必须都算，与 MainWindow::shouldRenderTransparentDockContent() 保持同一口径：
    // 只看背景图存不存在，会把「开了透明窗口背景但没设背景图」这个常见配置判成不透明，
    // 而控件自身 styleSheet 压过 MainWindow 下发的全局 QSS，错判之后没有任何东西能纠正它。
    // 这正是 issue #161 的成因（另见 KernelDock.cpp 中同一问题的注释）。
    bool callbackAllowWallpaperThroughControls()
    {
        const ks::settings::AppearanceSettings settings = ks::settings::loadAppearanceSettings();
        return callbackBackgroundImageReady(settings.backgroundImagePath)
            || settings.backgroundTransparencyEnabled;
    }

    class OpaqueTableEditorDelegate final : public QStyledItemDelegate
    {
    public:
        explicit OpaqueTableEditorDelegate(QTableView* tableView)
            : QStyledItemDelegate(tableView)
            , m_tableView(tableView)
        {
        }

        void paint(QPainter* painter, const QStyleOptionViewItem& option, const QModelIndex& index) const override
        {
            QStyleOptionViewItem itemOption(option);
            const bool rowSelected = (itemOption.state & QStyle::State_Selected) != 0;
            itemOption.state &= ~QStyle::State_Selected;
            itemOption.state &= ~QStyle::State_HasFocus;
            QStyledItemDelegate::paint(painter, itemOption, index);
            if (rowSelected)
            {
                drawRowSelectionOutline(painter, option, index);
            }
        }

        QWidget* createEditor(
            QWidget* parent,
            const QStyleOptionViewItem& option,
            const QModelIndex& index) const override
        {
            QWidget* editor = QStyledItemDelegate::createEditor(parent, option, index);
            auto* lineEdit = qobject_cast<QLineEdit*>(editor);
            if (lineEdit != nullptr)
            {
                lineEdit->setAutoFillBackground(true);
                lineEdit->setFrame(true);
                lineEdit->setStyleSheet(
                    QStringLiteral(
                        "QLineEdit{"
                        "  background:%1;"
                        "  color:%2;"
                        "  border:1px solid %3;"
                        "  border-radius:2px;"
                        "  padding:0px 4px;"
                        "}")
                    .arg(KswordTheme::SurfaceHex())
                    .arg(KswordTheme::TextPrimaryHex())
                    .arg(KswordTheme::BorderHex()));
            }
            return editor;
        }

    private:
        void drawRowSelectionOutline(
            QPainter* painter,
            const QStyleOptionViewItem& option,
            const QModelIndex& index) const
        {
            if (painter == nullptr || m_tableView == nullptr || !index.isValid())
            {
                return;
            }

            QHeaderView* headerView = m_tableView->horizontalHeader();
            const QAbstractItemModel* model = index.model();
            if (headerView == nullptr || model == nullptr)
            {
                return;
            }

            int firstVisibleVisualIndex = std::numeric_limits<int>::max();
            int lastVisibleVisualIndex = std::numeric_limits<int>::min();
            const int columnCount = model->columnCount(index.parent());
            for (int columnIndex = 0; columnIndex < columnCount; ++columnIndex)
            {
                if (m_tableView->isColumnHidden(columnIndex))
                {
                    continue;
                }

                const int visualIndex = headerView->visualIndex(columnIndex);
                if (visualIndex < 0)
                {
                    continue;
                }
                firstVisibleVisualIndex = std::min(firstVisibleVisualIndex, visualIndex);
                lastVisibleVisualIndex = std::max(lastVisibleVisualIndex, visualIndex);
            }

            const int currentVisualIndex = headerView->visualIndex(index.column());
            if (currentVisualIndex < 0 ||
                firstVisibleVisualIndex == std::numeric_limits<int>::max() ||
                lastVisibleVisualIndex == std::numeric_limits<int>::min())
            {
                return;
            }

            const QRect borderRect = option.rect.adjusted(0, 1, -1, -2);
            if (!borderRect.isValid())
            {
                return;
            }

            painter->save();
            painter->setRenderHint(QPainter::Antialiasing, false);
            painter->setBrush(Qt::NoBrush);
            painter->setPen(QPen(KswordTheme::PrimaryBlueColor, 3.0));
            painter->drawLine(borderRect.topLeft(), borderRect.topRight());
            painter->drawLine(borderRect.bottomLeft(), borderRect.bottomRight());
            if (currentVisualIndex == firstVisibleVisualIndex)
            {
                painter->drawLine(borderRect.topLeft(), borderRect.bottomLeft());
            }
            if (currentVisualIndex == lastVisibleVisualIndex)
            {
                painter->drawLine(borderRect.topRight(), borderRect.bottomRight());
            }
            painter->restore();
        }

        QPointer<QTableView> m_tableView;
    };

    quint32 defaultOperationMaskByType(const quint32 callbackType)
    {
        // 作用：为新增规则提供默认操作掩码，只包含当前 UI 暴露的基础操作位。
        // 返回：协议层 operationMask，后续仍可通过“自定义掩码”补充额外位。
        switch (callbackType)
        {
        case KSWORD_ARK_CALLBACK_TYPE_REGISTRY:
            return KSWORD_ARK_REG_OP_CREATE_KEY |
                KSWORD_ARK_REG_OP_OPEN_KEY |
                KSWORD_ARK_REG_OP_DELETE_KEY |
                KSWORD_ARK_REG_OP_SET_VALUE |
                KSWORD_ARK_REG_OP_DELETE_VALUE |
                KSWORD_ARK_REG_OP_RENAME_KEY |
                KSWORD_ARK_REG_OP_SET_INFO |
                KSWORD_ARK_REG_OP_QUERY_VALUE;
        case KSWORD_ARK_CALLBACK_TYPE_PROCESS_CREATE: return KSWORD_ARK_PROCESS_OP_CREATE;
        case KSWORD_ARK_CALLBACK_TYPE_THREAD_CREATE: return KSWORD_ARK_THREAD_OP_CREATE | KSWORD_ARK_THREAD_OP_EXIT;
        case KSWORD_ARK_CALLBACK_TYPE_IMAGE_LOAD: return KSWORD_ARK_IMAGE_OP_LOAD;
        case KSWORD_ARK_CALLBACK_TYPE_OBJECT:
            return KSWORD_ARK_OBJECT_OP_HANDLE_CREATE |
                KSWORD_ARK_OBJECT_OP_HANDLE_DUPLICATE |
                KSWORD_ARK_OBJECT_OP_TYPE_PROCESS |
                KSWORD_ARK_OBJECT_OP_TYPE_THREAD;
        case KSWORD_ARK_CALLBACK_TYPE_MINIFILTER:
            return KSWORD_ARK_MINIFILTER_OP_ALL;
        default:
            return 0U;
        }
    }

    QList<QPair<QString, quint32>> allowedActionListByType(const quint32 callbackType)
    {
        switch (callbackType)
        {
        case KSWORD_ARK_CALLBACK_TYPE_REGISTRY:
            return {
                { kernelText("kernel.callback.intercept.action.allow", QStringLiteral("允许")), KSWORD_ARK_RULE_ACTION_ALLOW },
                { kernelText("kernel.callback.intercept.action.deny", QStringLiteral("拒绝")), KSWORD_ARK_RULE_ACTION_DENY },
                { kernelText("kernel.callback.intercept.action.ask_user", QStringLiteral("询问用户")), KSWORD_ARK_RULE_ACTION_ASK_USER },
                { kernelText("kernel.callback.intercept.action.log_only", QStringLiteral("记录日志")), KSWORD_ARK_RULE_ACTION_LOG_ONLY }
            };
        case KSWORD_ARK_CALLBACK_TYPE_PROCESS_CREATE:
            return {
                { kernelText("kernel.callback.intercept.action.allow", QStringLiteral("允许")), KSWORD_ARK_RULE_ACTION_ALLOW },
                { kernelText("kernel.callback.intercept.action.deny", QStringLiteral("拒绝")), KSWORD_ARK_RULE_ACTION_DENY },
                { kernelText("kernel.callback.intercept.action.log_only", QStringLiteral("记录日志")), KSWORD_ARK_RULE_ACTION_LOG_ONLY }
            };
        case KSWORD_ARK_CALLBACK_TYPE_THREAD_CREATE:
        case KSWORD_ARK_CALLBACK_TYPE_IMAGE_LOAD:
            return {
                { kernelText("kernel.callback.intercept.action.log_only", QStringLiteral("记录日志")), KSWORD_ARK_RULE_ACTION_LOG_ONLY }
            };
        case KSWORD_ARK_CALLBACK_TYPE_OBJECT:
            return {
                { kernelText("kernel.callback.intercept.action.allow", QStringLiteral("允许")), KSWORD_ARK_RULE_ACTION_ALLOW },
                { kernelText("kernel.callback.intercept.action.strip_access", QStringLiteral("降权拦截")), KSWORD_ARK_RULE_ACTION_STRIP_ACCESS },
                { kernelText("kernel.callback.intercept.action.log_only", QStringLiteral("记录日志")), KSWORD_ARK_RULE_ACTION_LOG_ONLY }
            };
        case KSWORD_ARK_CALLBACK_TYPE_MINIFILTER:
            return {
                { kernelText("kernel.callback.intercept.action.allow", QStringLiteral("允许")), KSWORD_ARK_RULE_ACTION_ALLOW },
                { kernelText("kernel.callback.intercept.action.deny", QStringLiteral("拒绝")), KSWORD_ARK_RULE_ACTION_DENY },
                { kernelText("kernel.callback.intercept.action.ask_user", QStringLiteral("询问用户")), KSWORD_ARK_RULE_ACTION_ASK_USER },
                { kernelText("kernel.callback.intercept.action.log_only", QStringLiteral("记录日志")), KSWORD_ARK_RULE_ACTION_LOG_ONLY }
            };
        default:
            return {};
        }
    }

    QList<QPair<QString, quint32>> allowedMatchModeListByType(const quint32 callbackType)
    {
        // 注册表和文件系统微过滤器都支持 ASK_USER 前置的 Regex 规则。
        // 这里必须与 R0 blob 校验保持一致，否则 UI 无法选择已支持的匹配模式。
        if (callbackType == KSWORD_ARK_CALLBACK_TYPE_REGISTRY ||
            callbackType == KSWORD_ARK_CALLBACK_TYPE_MINIFILTER)
        {
            return {
                { kernelText("kernel.callback.intercept.match.exact", QStringLiteral("精确匹配")), KSWORD_ARK_MATCH_MODE_EXACT },
                { kernelText("kernel.callback.intercept.match.prefix", QStringLiteral("前缀匹配")), KSWORD_ARK_MATCH_MODE_PREFIX },
                { kernelText("kernel.callback.intercept.match.wildcard", QStringLiteral("通配符匹配")), KSWORD_ARK_MATCH_MODE_WILDCARD },
                { kernelText("kernel.callback.intercept.match.regex", QStringLiteral("正则匹配")), KSWORD_ARK_MATCH_MODE_REGEX }
            };
        }

        return {
            { kernelText("kernel.callback.intercept.match.exact", QStringLiteral("精确匹配")), KSWORD_ARK_MATCH_MODE_EXACT },
            { kernelText("kernel.callback.intercept.match.prefix", QStringLiteral("前缀匹配")), KSWORD_ARK_MATCH_MODE_PREFIX },
            { kernelText("kernel.callback.intercept.match.wildcard", QStringLiteral("通配符匹配")), KSWORD_ARK_MATCH_MODE_WILDCARD }
        };
    }

    bool hasActiveMinifilterRule(const CallbackConfigDocument& configDocument)
    {
        // 作用：判断应用后的配置中是否存在真正会进入 R0 快路径的 Minifilter 规则。
        // 返回：存在“规则启用 + 规则组启用”的文件系统微过滤器规则时返回 true。
        QHash<quint32, bool> groupEnabledById;
        for (const CallbackRuleGroupModel& groupModel : configDocument.groups)
        {
            groupEnabledById.insert(groupModel.groupId, groupModel.enabled);
        }

        for (const CallbackRuleModel& ruleModel : configDocument.rules)
        {
            if (!ruleModel.enabled)
            {
                continue;
            }
            if (ruleModel.callbackType != KSWORD_ARK_CALLBACK_TYPE_MINIFILTER)
            {
                continue;
            }
            if (!groupEnabledById.value(ruleModel.groupId, false))
            {
                continue;
            }
            return true;
        }
        return false;
    }

    QString formatCallbackNtStatusHex(const long statusValue)
    {
        // 作用：将 R0 返回的 NTSTATUS 统一格式化为 8 位十六进制。
        // 返回：形如 0xC0000184 的字符串，便于和驱动日志、WinDbg 常量对齐。
        return QStringLiteral("0x%1")
            .arg(static_cast<quint32>(statusValue), 8, 16, QChar('0'))
            .toUpper();
    }

    QList<QPair<QString, quint32>> decisionOptionList()
    {
        return {
            { kernelText("kernel.callback.intercept.decision.allow", QStringLiteral("允许")), KSWORD_ARK_DECISION_ALLOW },
            { kernelText("kernel.callback.intercept.decision.deny", QStringLiteral("拒绝")), KSWORD_ARK_DECISION_DENY }
        };
    }

    bool containsOptionValue(
        const QList<QPair<QString, quint32>>& optionList,
        const quint32 valueToFind)
    {
        for (const QPair<QString, quint32>& optionPair : optionList)
        {
            if (optionPair.second == valueToFind)
            {
                return true;
            }
        }
        return false;
    }

    bool parseUnsignedText(const QString& rawText, quint32* valueOut)
    {
        if (valueOut == nullptr)
        {
            return false;
        }

        QString textValue = rawText.trimmed();
        int base = 10;
        if (textValue.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            textValue = textValue.mid(2);
            base = 16;
        }

        bool convertOk = false;
        const qulonglong parsedValue = textValue.toULongLong(&convertOk, base);
        if (!convertOk || parsedValue > std::numeric_limits<quint32>::max())
        {
            return false;
        }

        *valueOut = static_cast<quint32>(parsedValue);
        return true;
    }

    QString operationMaskToText(const quint32 operationMask)
    {
        return QStringLiteral("0x%1")
            .arg(static_cast<qulonglong>(operationMask), 8, 16, QChar('0'))
            .toUpper();
    }

    QList<QPair<QString, quint32>> operationCheckboxListByType(const quint32 callbackType)
    {
        // 作用：把原来的“操作类型下拉预设”拆成可直接勾选的基础位。
        // 入参 callbackType：当前回调 Tab 类型；返回值：显示名称与协议掩码位。
        switch (callbackType)
        {
        case KSWORD_ARK_CALLBACK_TYPE_REGISTRY:
            return {
                { kernelText("kernel.callback.intercept.operation.registry.create_key", QStringLiteral("创建键")), KSWORD_ARK_REG_OP_CREATE_KEY },
                { kernelText("kernel.callback.intercept.operation.registry.open_key", QStringLiteral("打开键")), KSWORD_ARK_REG_OP_OPEN_KEY },
                { kernelText("kernel.callback.intercept.operation.registry.delete_key", QStringLiteral("删除键")), KSWORD_ARK_REG_OP_DELETE_KEY },
                { kernelText("kernel.callback.intercept.operation.registry.set_value", QStringLiteral("写入值")), KSWORD_ARK_REG_OP_SET_VALUE },
                { kernelText("kernel.callback.intercept.operation.registry.delete_value", QStringLiteral("删除值")), KSWORD_ARK_REG_OP_DELETE_VALUE },
                { kernelText("kernel.callback.intercept.operation.registry.rename_key", QStringLiteral("重命名键")), KSWORD_ARK_REG_OP_RENAME_KEY },
                { kernelText("kernel.callback.intercept.operation.registry.set_info", QStringLiteral("设置键信息")), KSWORD_ARK_REG_OP_SET_INFO },
                { kernelText("kernel.callback.intercept.operation.registry.query_value", QStringLiteral("查询值")), KSWORD_ARK_REG_OP_QUERY_VALUE }
            };

        case KSWORD_ARK_CALLBACK_TYPE_PROCESS_CREATE:
            return {
                { kernelText("kernel.callback.intercept.operation.process.create", QStringLiteral("进程创建")), KSWORD_ARK_PROCESS_OP_CREATE }
            };

        case KSWORD_ARK_CALLBACK_TYPE_THREAD_CREATE:
            return {
                { kernelText("kernel.callback.intercept.operation.thread.create", QStringLiteral("线程创建")), KSWORD_ARK_THREAD_OP_CREATE },
                { kernelText("kernel.callback.intercept.operation.thread.exit", QStringLiteral("线程退出")), KSWORD_ARK_THREAD_OP_EXIT }
            };

        case KSWORD_ARK_CALLBACK_TYPE_IMAGE_LOAD:
            return {
                { kernelText("kernel.callback.intercept.operation.image.load", QStringLiteral("镜像加载")), KSWORD_ARK_IMAGE_OP_LOAD }
            };

        case KSWORD_ARK_CALLBACK_TYPE_OBJECT:
            return {
                { kernelText("kernel.callback.intercept.operation.object.handle_create", QStringLiteral("句柄创建")), KSWORD_ARK_OBJECT_OP_HANDLE_CREATE },
                { kernelText("kernel.callback.intercept.operation.object.handle_duplicate", QStringLiteral("句柄复制")), KSWORD_ARK_OBJECT_OP_HANDLE_DUPLICATE },
                { kernelText("kernel.callback.intercept.operation.object.process", QStringLiteral("进程对象")), KSWORD_ARK_OBJECT_OP_TYPE_PROCESS },
                { kernelText("kernel.callback.intercept.operation.object.thread", QStringLiteral("线程对象")), KSWORD_ARK_OBJECT_OP_TYPE_THREAD }
            };
        case KSWORD_ARK_CALLBACK_TYPE_MINIFILTER:
            return {
                { kernelText("kernel.callback.intercept.operation.minifilter.create", QStringLiteral("创建/打开")), KSWORD_ARK_MINIFILTER_OP_CREATE },
                { kernelText("kernel.callback.intercept.operation.minifilter.read", QStringLiteral("读取")), KSWORD_ARK_MINIFILTER_OP_READ },
                { kernelText("kernel.callback.intercept.operation.minifilter.write", QStringLiteral("写入")), KSWORD_ARK_MINIFILTER_OP_WRITE },
                { kernelText("kernel.callback.intercept.operation.minifilter.set_info", QStringLiteral("设置信息")), KSWORD_ARK_MINIFILTER_OP_SETINFO },
                { kernelText("kernel.callback.intercept.operation.minifilter.rename", QStringLiteral("重命名/硬链")), KSWORD_ARK_MINIFILTER_OP_RENAME },
                { kernelText("kernel.callback.intercept.operation.minifilter.delete", QStringLiteral("删除")), KSWORD_ARK_MINIFILTER_OP_DELETE },
                { kernelText("kernel.callback.intercept.operation.minifilter.cleanup", QStringLiteral("清理")), KSWORD_ARK_MINIFILTER_OP_CLEANUP },
                { kernelText("kernel.callback.intercept.operation.minifilter.close", QStringLiteral("关闭")), KSWORD_ARK_MINIFILTER_OP_CLOSE }
            };

        default:
            return {};
        }
    }

    QString normalizeMaskTextForEdit(const QString& rawText)
    {
        // 作用：规范用户输入的自定义掩码，缺少 0x 前缀时自动补齐。
        // 入参 rawText：用户原始输入；返回值：空文本或大写 0x 十六进制文本。
        QString textValue = rawText.trimmed();
        if (textValue.isEmpty())
        {
            return QString();
        }

        if (!textValue.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
        {
            textValue.prepend(QStringLiteral("0x"));
        }

        return textValue.left(2).toLower() + textValue.mid(2).toUpper();
    }

    QString callbackRulePanelStyle()
    {
        // 作用：提供自定义单元格面板样式；背景图模式下透明，普通主题下保持实底。
        // 返回：Qt stylesheet 字符串，供第一排操作复选区和第二排详情区复用。
        const QString panelBackground = callbackAllowWallpaperThroughControls()
            ? QStringLiteral("transparent")
            : KswordTheme::SurfaceHex();
        return QStringLiteral(
            "QWidget#ksCallbackRuleOperationPanel,"
            "QWidget#ksCallbackRuleDetailPanel{"
            "  background:%1;"
            "  background-color:%1;"
            "  color:%2;"
            "}"
            "QWidget#ksCallbackRuleOperationPanel QCheckBox,"
            "QWidget#ksCallbackRuleDetailPanel QLabel{"
            "  color:%2;"
            "}"
            "QLabel#ksCallbackRuleFieldTitle{"
            "  color:%3;"
            "  font-weight:600;"
            "}")
            .arg(panelBackground)
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::PrimaryBlueHex);
    }

    QString callbackRuleTableStyle()
    {
        // 作用：统一回调规则表格的背景、表头、选中态和网格颜色。
        // 返回：Qt stylesheet 字符串，所有回调类型 Tab 共享。
        const bool allowWallpaperThrough = callbackAllowWallpaperThroughControls();
        const QString tableBackground = allowWallpaperThrough
            ? QStringLiteral("transparent")
            : KswordTheme::SurfaceHex();
        const QString alternateBackground = allowWallpaperThrough
            ? QStringLiteral("transparent")
            : KswordTheme::SurfaceAltHex();
        return QStringLiteral(
            "QTableWidget{"
            "  background:%1;"
            "  background-color:%1;"
            "  alternate-background-color:%2;"
            "  color:%3;"
            "  gridline-color:%4;"
            "}"
            "QTableWidget::viewport{"
            "  background:%1;"
            "  background-color:%1;"
            "}"
            "QHeaderView::section{"
            "  background:%5;"
            "  color:%3;"
            "  border:0;border-bottom:1px solid %4;"
            "  padding:4px 8px;"
            "  font-weight:500;"
            "}")
            .arg(tableBackground)
            .arg(alternateBackground)
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::BorderHex())
            // 规则编辑器的表头始终是稳定输入层；行底仍保留既有背景穿透选择。
            .arg(KswordTheme::SurfaceAltHex());
    }

    QString callbackRuleContextMenuStyle()
    {
        // 作用：右键菜单强制使用不透明背景，避免浅色模式继承黑底黑字。
        // 返回：Qt stylesheet 字符串，仅用于驱动回调规则表菜单。
        return QStringLiteral(
            "QMenu{"
            "  background:%1;"
            "  color:%2;"
            "  border:1px solid %3;"
            "}"
            "QMenu::item{"
            "  background:transparent;"
            "  color:%2;"
            "  padding:5px 26px 5px 26px;"
            "}"
            "QMenu::item:selected{"
            "  background:%4;"
            "  color:palette(highlighted-text);"
            "}"
            "QMenu::item:disabled{"
            "  color:%5;"
            "}"
            "QMenu::separator{"
            "  height:1px;"
            "  background:%3;"
            "  margin:4px 8px;"
            "}")
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::PrimaryBlueHex)
            .arg(KswordTheme::TextDisabledColorHex());
    }

    // callbackRuleIoMessageText：
    // - 输入：ArkDriverClient 返回的原始 IO/状态 message；
    // - 处理：识别 DeviceIoControl/unsupported/capability/buffer/version 等底层词汇；
    // - 返回：回调拦截页日志、状态栏和详情框可直接展示的人读说明。
    QString callbackRuleIoMessageText(const QString& rawMessageText)
    {
        const QString trimmedText = rawMessageText.trimmed();
        if (trimmedText.isEmpty())
        {
            return kernelText("kernel.callback.intercept.message.no_driver_details", QStringLiteral("驱动未返回额外说明。"));
        }

        const QString lowerText = trimmedText.toLower();
        if (lowerText.contains(QStringLiteral("deviceiocontrol")))
        {
            return kernelText("kernel.callback.intercept.message.io_failure", QStringLiteral("驱动 IOCTL 调用失败或当前驱动版本不匹配。"));
        }
        if (lowerText.contains(QStringLiteral("unsupported")) ||
            lowerText.contains(QStringLiteral("not supported")) ||
            lowerText.contains(QStringLiteral("status=0xc00000bb")))
        {
            return kernelText("kernel.callback.intercept.message.unsupported", QStringLiteral("当前驱动暂不支持该回调/文件监控接口。"));
        }
        if (lowerText.contains(QStringLiteral("capability")) ||
            lowerText.contains(QStringLiteral("dyndata")))
        {
            return kernelText("kernel.callback.intercept.message.capability", QStringLiteral("动态偏移能力未满足，相关回调或文件监控字段暂不可用。"));
        }
        if (lowerText.contains(QStringLiteral("version mismatch")) ||
            lowerText.contains(QStringLiteral("protocol")))
        {
            return kernelText("kernel.callback.intercept.message.protocol", QStringLiteral("R3/R0 协议版本不匹配，请同步 shared 协议与驱动。"));
        }
        if (lowerText.contains(QStringLiteral("buffer")) &&
            (lowerText.contains(QStringLiteral("small")) || lowerText.contains(QStringLiteral("trunc"))))
        {
            return kernelText("kernel.callback.intercept.message.buffer_short", QStringLiteral("驱动返回缓冲区不足，当前结果可能被截断。"));
        }
        return trimmedText;
    }

    void installCallbackTableCopyMenu(QTableView* tableWidget, const int processIdColumn)
    {
        if (tableWidget == nullptr) return;
        tableWidget->setContextMenuPolicy(Qt::CustomContextMenu);
        QObject::connect(tableWidget, &QTableView::customContextMenuRequested, tableWidget, [tableWidget, processIdColumn](const QPoint& localPosition)
        {
            const auto hit = tableWidget->indexAt(localPosition);
            if (hit.isValid()) tableWidget->setCurrentIndex(hit);
            const QPersistentModelIndex current(tableWidget->currentIndex());
            const QPointer<QTableView> guard(tableWidget);
            QMenu contextMenu(tableWidget);
            contextMenu.setStyleSheet(callbackRuleContextMenuStyle());
            QAction* copyRowAction = contextMenu.addAction(
                QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
                kernelText("kernel.callback.intercept.menu.copy_current_row", QStringLiteral("复制当前行")));
            ks::ui::SetTableContextActionRole(copyRowAction, ks::ui::TableContextActionRole::CopyRows);
            copyRowAction->setEnabled(current.isValid());
            bool processIdOk = false;
            const quint32 processId = current.isValid() && processIdColumn >= 0
                ? QModelIndex(current).siblingAtColumn(processIdColumn).data().toString().trimmed().toUInt(&processIdOk, 10) : 0U;
            QAction* openProcessAction = nullptr;
            if (processIdColumn >= 0)
            {
                openProcessAction = contextMenu.addAction(QIcon(QStringLiteral(":/Icon/process_details.svg")), QStringLiteral("转到进程详细信息"));
                openProcessAction->setEnabled(processIdOk && processId != 0U);
            }
            QAction* selectedAction = contextMenu.exec(tableWidget->viewport()->mapToGlobal(localPosition));
            if (guard.isNull() || !current.isValid() || current.model() != guard->model()) return;
            if (selectedAction == openProcessAction && openProcessAction != nullptr) { ks::ui::OpenProcessDetailByPid(processId); return; }
            if (selectedAction != copyRowAction) return;
            QClipboard* clipboard = QApplication::clipboard();
            if (clipboard == nullptr) return;
            QStringList fields;
            for (int column = 0; column < guard->model()->columnCount(); ++column)
                fields.push_back(QModelIndex(current).siblingAtColumn(column).data().toString());
            clipboard->setText(fields.join(QLatin1Char('\t')));
        });
    }

    // applyCallbackTableTransparency 作用：
    // - 输入 tableWidget：驱动回调 Tab 内的表格；
    // - 处理：背景图模式下关闭表格和 viewport 的自动填充，确保背景图能透过表格空白区；
    // - 返回：无返回值。
    void applyCallbackTableTransparency(QTableView* tableWidget)
    {
        if (tableWidget == nullptr)
        {
            return;
        }

        const bool allowWallpaperThrough = callbackAllowWallpaperThroughControls();
        tableWidget->setAutoFillBackground(!allowWallpaperThrough);
        tableWidget->setAttribute(Qt::WA_StyledBackground, !allowWallpaperThrough);
        tableWidget->viewport()->setAutoFillBackground(!allowWallpaperThrough);
        tableWidget->viewport()->setAttribute(Qt::WA_StyledBackground, !allowWallpaperThrough);
        if (allowWallpaperThrough)
        {
            tableWidget->setAlternatingRowColors(false);
        }
    }

    QString normalizeCustomMaskEditText(QLineEdit* maskEdit)
    {
        // 作用：在用户离开自定义掩码输入框时补齐 0x 前缀，并同步规范显示。
        // 入参 maskEdit：自定义掩码输入框；返回：规范后的文本，空指针时返回空串。
        if (maskEdit == nullptr)
        {
            return QString();
        }

        const QString normalizedText = normalizeMaskTextForEdit(maskEdit->text());
        if (normalizedText != maskEdit->text())
        {
            maskEdit->setText(normalizedText);
        }
        return normalizedText;
    }

    // initiatorPlaceholderByType 作用：返回“发起程序匹配”输入框的占位文字，写明留空时匹配全部并给出示例。
    // 入参 callbackType：回调类型；返回：已翻译的占位文字。
    QString initiatorPlaceholderByType(const quint32 callbackType)
    {
        switch (callbackType)
        {
        case KSWORD_ARK_CALLBACK_TYPE_REGISTRY:
            return kernelText("kernel.callback.intercept.placeholder.initiator.registry", QStringLiteral("留空匹配全部；例如：* 或 C:\\Windows\\System32\\reg.exe（支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_PROCESS_CREATE:
            return kernelText("kernel.callback.intercept.placeholder.initiator.process", QStringLiteral("留空匹配全部；例如：* 或 C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe（支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_THREAD_CREATE:
            return kernelText("kernel.callback.intercept.placeholder.initiator.thread", QStringLiteral("留空匹配全部；例如：* 或 C:\\Windows\\System32\\notepad.exe（支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_IMAGE_LOAD:
            return kernelText("kernel.callback.intercept.placeholder.initiator.image", QStringLiteral("留空匹配全部；例如：* 或 C:\\Windows\\System32\\notepad.exe（支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_OBJECT:
            return kernelText("kernel.callback.intercept.placeholder.initiator.object", QStringLiteral("留空匹配全部；例如：* 或 C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe（支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_MINIFILTER:
            return kernelText("kernel.callback.intercept.placeholder.initiator.minifilter", QStringLiteral("留空匹配全部；例如：* 或 C:\\Windows\\System32\\notepad.exe（支持自动转换）"));
        default:
            return kernelText("kernel.callback.intercept.placeholder.initiator.default", QStringLiteral("留空匹配全部；例如：*"));
        }
    }

    // targetPlaceholderByType 作用：返回“目标程序匹配”输入框的占位文字，写明留空时匹配全部并给出示例。
    // 入参 callbackType：回调类型；返回：已翻译的占位文字。
    QString targetPlaceholderByType(const quint32 callbackType)
    {
        switch (callbackType)
        {
        case KSWORD_ARK_CALLBACK_TYPE_REGISTRY:
            return kernelText("kernel.callback.intercept.placeholder.target.registry", QStringLiteral("留空匹配全部；例如：HKCU\\Software\\KswordDemo 或 \\REGISTRY\\USER\\*\\Software\\KswordDemo"));
        case KSWORD_ARK_CALLBACK_TYPE_PROCESS_CREATE:
            return kernelText("kernel.callback.intercept.placeholder.target.process", QStringLiteral("留空匹配全部；例如：C:\\Windows\\System32\\notepad.exe（支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_THREAD_CREATE:
            return kernelText("kernel.callback.intercept.placeholder.target.thread", QStringLiteral("留空匹配全部；例如：C:\\Windows\\System32\\notepad.exe（目标进程镜像，支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_IMAGE_LOAD:
            return kernelText("kernel.callback.intercept.placeholder.target.image", QStringLiteral("留空匹配全部；例如：C:\\Windows\\System32\\kernel32.dll（支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_OBJECT:
            return kernelText("kernel.callback.intercept.placeholder.target.object", QStringLiteral("留空匹配全部；例如：C:\\Windows\\System32\\notepad.exe（被打开句柄的目标进程，支持自动转换）"));
        case KSWORD_ARK_CALLBACK_TYPE_MINIFILTER:
            return kernelText("kernel.callback.intercept.placeholder.target.minifilter", QStringLiteral("留空匹配全部；例如：C:\\Users\\*\\Documents\\*.docx 或 \\Device\\HarddiskVolume*\\*.sys"));
        default:
            return kernelText("kernel.callback.intercept.placeholder.target.default", QStringLiteral("留空匹配全部；例如：*"));
        }
    }

    quint32 currentOperationMaskFromPanel(const QWidget* operationPanel, bool* okOut)
    {
        // 作用：从“操作类型”复选区和自定义掩码输入框合成最终 operationMask。
        // 入参 operationPanel：表格第一排操作单元格控件；okOut：返回解析状态。
        if (okOut != nullptr)
        {
            *okOut = false;
        }
        if (operationPanel == nullptr)
        {
            return 0U;
        }

        quint32 operationMask = 0U;
        const QList<QCheckBox*> checkBoxList = operationPanel->findChildren<QCheckBox*>(
            QString(),
            Qt::FindDirectChildrenOnly);
        for (const QCheckBox* checkBox : checkBoxList)
        {
            if (checkBox == nullptr || !checkBox->isChecked())
            {
                continue;
            }

            bool bitOk = false;
            const quint32 bitValue = checkBox->property("operationMaskBit").toUInt(&bitOk);
            if (bitOk)
            {
                operationMask |= bitValue;
            }
        }

        const auto* customMaskEdit = operationPanel->findChild<QLineEdit*>(
            QStringLiteral("ksCallbackRuleCustomMaskEdit"),
            Qt::FindDirectChildrenOnly);
        if (customMaskEdit != nullptr)
        {
            const QString maskText = customMaskEdit->text().trimmed();
            if (!maskText.isEmpty())
            {
                quint32 customMask = 0U;
                if (!parseUnsignedText(normalizeMaskTextForEdit(maskText), &customMask))
                {
                    return 0U;
                }
                operationMask |= customMask;
            }
        }

        if (okOut != nullptr)
        {
            *okOut = true;
        }
        return operationMask;
    }

    QString normalizeMatchAllPattern(const QString& rawPatternText)
    {
        const QString trimmedText = rawPatternText.trimmed();
        if (trimmedText == QStringLiteral("*") || trimmedText == QStringLiteral("**"))
        {
            return QString();
        }
        return rawPatternText;
    }

    // rulePatternMatchesAll 作用：判断一个匹配文本是否会命中全部对象。
    // 入参 patternText：准备下发的匹配文本；matchMode：匹配模式。
    // 返回：空文本，或通配符模式下的“*”“**”返回 true，其余返回 false。
    bool rulePatternMatchesAll(const QString& patternText, const quint32 matchMode)
    {
        if (patternText.isEmpty())
        {
            return true;
        }
        return matchMode == KSWORD_ARK_MATCH_MODE_WILDCARD &&
            normalizeMatchAllPattern(patternText).isEmpty();
    }

    // collectMatchAllDenyRules 作用：找出应用后会拒绝全部程序操作的规则。
    // 入参 configDocument：准备下发的完整配置。
    // 返回：全局开关、规则组和规则都启用，动作为“拒绝”，且发起程序与目标都匹配全部的规则；没有时为空。
    QList<CallbackRuleModel> collectMatchAllDenyRules(const CallbackConfigDocument& configDocument)
    {
        QList<CallbackRuleModel> matchedRuleList; // matchedRuleList：需要用户确认的规则。
        if (!configDocument.globalEnabled)
        {
            return matchedRuleList;
        }

        // enabledGroupById：规则组 ID 到启用状态，停用组里的规则不会进入驱动快照。
        QHash<quint32, bool> enabledGroupById;
        for (const CallbackRuleGroupModel& groupModel : configDocument.groups)
        {
            enabledGroupById.insert(groupModel.groupId, groupModel.enabled);
        }

        for (const CallbackRuleModel& ruleModel : configDocument.rules)
        {
            if (!ruleModel.enabled || ruleModel.action != KSWORD_ARK_RULE_ACTION_DENY)
            {
                continue;
            }
            if (!enabledGroupById.value(ruleModel.groupId, false))
            {
                continue;
            }
            if (rulePatternMatchesAll(ruleModel.initiatorPattern, ruleModel.matchMode) &&
                rulePatternMatchesAll(ruleModel.targetPattern, ruleModel.matchMode))
            {
                matchedRuleList.push_back(ruleModel);
            }
        }
        return matchedRuleList;
    }

    // operationMaskToNameText 作用：把操作掩码写成操作名称清单，供确认框展示。
    // 入参 callbackType：回调类型；operationMask：规则的操作掩码。
    // 返回：“创建键、删除键”形式的文本；没有名称的位以十六进制附在末尾。
    QString operationMaskToNameText(const quint32 callbackType, const quint32 operationMask)
    {
        const QList<QPair<QString, quint32>> optionList = operationCheckboxListByType(callbackType); // optionList：该类型的操作名称与掩码位。
        QStringList nameList;                  // nameList：已勾选的操作名称。
        quint32 unnamedMask = operationMask;   // unnamedMask：还没有对应名称的掩码位。
        for (const QPair<QString, quint32>& optionPair : optionList)
        {
            if ((operationMask & optionPair.second) == 0U)
            {
                continue;
            }
            nameList.push_back(optionPair.first);
            unnamedMask &= ~optionPair.second;
        }
        if (unnamedMask != 0U)
        {
            nameList.push_back(operationMaskToText(unnamedMask));
        }
        return nameList.join(QStringLiteral("、"));
    }

    QString normalizeUserModeFilePathPatternForKernel(const QString& rawPatternText)
    {
        QString pathPattern = rawPatternText.trimmed();
        if (pathPattern.isEmpty())
        {
            return pathPattern;
        }

        pathPattern.replace('/', '\\');

        auto startsWithInsensitive = [](const QString& textValue, const QString& prefixText) -> bool
            {
                return textValue.startsWith(prefixText, Qt::CaseInsensitive);
            };

        // 已是内核常见路径格式则直接透传。
        if (startsWithInsensitive(pathPattern, QStringLiteral("\\Device\\")) ||
            startsWithInsensitive(pathPattern, QStringLiteral("\\REGISTRY\\")) ||
            startsWithInsensitive(pathPattern, QStringLiteral("\\??\\")))
        {
            return pathPattern;
        }

        // 兼容 "\\??\\C:\..." 这种多一个反斜杠的写法。
        if (startsWithInsensitive(pathPattern, QStringLiteral("\\\\??\\")))
        {
            pathPattern.remove(0, 1);
            return pathPattern;
        }

        // 兼容 Win32 扩展前缀 "\\?\C:\..." / "\\?\UNC\server\share\..."
        if (startsWithInsensitive(pathPattern, QStringLiteral("\\\\?\\UNC\\")))
        {
            pathPattern = QStringLiteral("\\\\") + pathPattern.mid(8);
        }
        else if (startsWithInsensitive(pathPattern, QStringLiteral("\\\\?\\")))
        {
            pathPattern = pathPattern.mid(4);
        }

        // UNC 路径转换：\\server\share\foo -> \Device\Mup\server\share\foo
        if (pathPattern.startsWith(QStringLiteral("\\\\")))
        {
            QString uncRest = pathPattern.mid(2);
            while (uncRest.startsWith('\\'))
            {
                uncRest.remove(0, 1);
            }
            if (uncRest.isEmpty())
            {
                return QStringLiteral("\\Device\\Mup");
            }
            return QStringLiteral("\\Device\\Mup\\%1").arg(uncRest);
        }

        // 盘符路径转换：C:\foo -> \Device\HarddiskVolumeX\foo（优先），失败回退 \??\C:\foo。
        if (pathPattern.size() >= 2 &&
            pathPattern[0].isLetter() &&
            pathPattern[1] == QLatin1Char(':'))
        {
            const QString driveText = pathPattern.left(2).toUpper();
            wchar_t targetBuffer[1024] = {};
            const DWORD queryChars = ::QueryDosDeviceW(
                reinterpret_cast<LPCWSTR>(driveText.utf16()),
                targetBuffer,
                static_cast<DWORD>(sizeof(targetBuffer) / sizeof(targetBuffer[0])));

            QString restPath = pathPattern.mid(2);
            while (restPath.startsWith('\\'))
            {
                restPath.remove(0, 1);
            }

            if (queryChars > 0U && targetBuffer[0] != L'\0')
            {
                const QString ntDevicePrefix = QString::fromWCharArray(targetBuffer);
                if (!ntDevicePrefix.trimmed().isEmpty())
                {
                    return restPath.isEmpty()
                        ? ntDevicePrefix
                        : QStringLiteral("%1\\%2").arg(ntDevicePrefix, restPath);
                }
            }

            return QStringLiteral("\\??\\%1").arg(pathPattern);
        }

        return pathPattern;
    }

    QString normalizeRegistryTargetPatternForKernel(const QString& rawTargetPattern)
    {
        // 输入：用户在注册表规则“目标程序/路径”里输入的 Win32 注册表路径或内核路径。
        // 处理：剥离 regedit 地址栏常见的“计算机\”显示根，并把 HK* 根别名转换为
        //       Cm callback 实际用于匹配的 \REGISTRY\... 对象名。
        // 返回：可直接下发给 R0 规则引擎的匹配 pattern；无法识别时保留用户原文。
        QString targetPattern = rawTargetPattern.trimmed();
        if (targetPattern.isEmpty())
        {
            return targetPattern;
        }

        targetPattern.replace('/', '\\');

        auto stripDisplayComputerRoot = [&targetPattern](const QString& displayRootText) {
            // 输入：regedit 地址栏展示层根名，例如“计算机”或英文系统上的“Computer”。
            // 处理：仅当根名后面确实跟路径分隔符时剥离，避免误伤普通键名。
            // 返回：无；通过捕获的 targetPattern 原地更新。
            if (targetPattern.compare(displayRootText, Qt::CaseInsensitive) == 0)
            {
                targetPattern.clear();
                return;
            }
            const QString rootPrefix = QStringLiteral("%1\\").arg(displayRootText);
            if (targetPattern.startsWith(rootPrefix, Qt::CaseInsensitive))
            {
                targetPattern.remove(0, rootPrefix.size());
            }
        };

        auto trimLeadingSlash = [](QString* textValue) {
            if (textValue == nullptr)
            {
                return;
            }
            while (textValue->startsWith('\\'))
            {
                textValue->remove(0, 1);
            }
        };

        auto queryDwordRegistryValue = [](
            const HKEY rootKey,
            const QString& subKeyText,
            const QString& valueNameText,
            DWORD* valueOut) -> bool {
            // 输入：注册表根、子键和值名。
            // 处理：用 Win32 API 读取 REG_DWORD，用于把 HKCC 的两个别名层解析成
            //       Cm callback 已确认会返回的真实 ControlSet/Profile 对象名。
            // 返回：读取到 DWORD 时返回 true；失败时返回 false，调用方使用兼容回退。
            HKEY keyHandle = nullptr;
            DWORD valueType = 0U;
            DWORD valueData = 0U;
            DWORD valueBytes = sizeof(valueData);

            if (valueOut == nullptr)
            {
                return false;
            }
            *valueOut = 0U;

            if (::RegOpenKeyExW(
                rootKey,
                reinterpret_cast<LPCWSTR>(subKeyText.utf16()),
                0U,
                KEY_QUERY_VALUE,
                &keyHandle) != ERROR_SUCCESS)
            {
                return false;
            }

            const LONG queryStatus = ::RegQueryValueExW(
                keyHandle,
                reinterpret_cast<LPCWSTR>(valueNameText.utf16()),
                nullptr,
                &valueType,
                reinterpret_cast<LPBYTE>(&valueData),
                &valueBytes);
            ::RegCloseKey(keyHandle);

            if (queryStatus != ERROR_SUCCESS ||
                valueType != REG_DWORD ||
                valueBytes != sizeof(valueData) ||
                valueData == 0U)
            {
                return false;
            }

            *valueOut = valueData;
            return true;
        };

        auto currentConfigRegistryRoot = [&queryDwordRegistryValue]() -> QString {
            // 输入：无；读取本机 HKLM\SYSTEM\Select\Current 和
            //       HKLM\SYSTEM\CurrentControlSet\Control\IDConfigDB\CurrentConfig。
            // 处理：把 HKCC/HKEY_CURRENT_CONFIG 解析成注册表回调实际观察到的
            //       \REGISTRY\MACHINE\SYSTEM\ControlSet00X\Hardware Profiles\000Y。
            // 返回：成功时返回真实 HKCC 内核根；读取失败时回退到历史别名路径。
            DWORD controlSetIndex = 0U;
            DWORD hardwareProfileIndex = 0U;

            if (!queryDwordRegistryValue(
                HKEY_LOCAL_MACHINE,
                QStringLiteral("SYSTEM\\Select"),
                QStringLiteral("Current"),
                &controlSetIndex))
            {
                return QStringLiteral("\\REGISTRY\\MACHINE\\SYSTEM\\CurrentControlSet\\Hardware Profiles\\Current");
            }

            if (!queryDwordRegistryValue(
                HKEY_LOCAL_MACHINE,
                QStringLiteral("SYSTEM\\CurrentControlSet\\Control\\IDConfigDB"),
                QStringLiteral("CurrentConfig"),
                &hardwareProfileIndex))
            {
                return QStringLiteral("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet%1\\Hardware Profiles\\Current")
                    .arg(controlSetIndex, 3, 10, QChar('0'));
            }

            return QStringLiteral("\\REGISTRY\\MACHINE\\SYSTEM\\ControlSet%1\\Hardware Profiles\\%2")
                .arg(controlSetIndex, 3, 10, QChar('0'))
                .arg(hardwareProfileIndex, 4, 10, QChar('0'));
        };

        auto restPathAfterRoot = [&](const QString& rootText) {
            QString restText = targetPattern.mid(rootText.size());
            trimLeadingSlash(&restText);
            return restText;
        };

        auto buildWithRoot = [](const QString& kernelRootText, const QString& restText) {
            if (restText.trimmed().isEmpty())
            {
                return kernelRootText;
            }
            return QStringLiteral("%1\\%2").arg(kernelRootText, restText);
        };

        auto currentUserSidText = []() -> QString {
            HANDLE tokenHandle = nullptr;
            if (::OpenProcessToken(::GetCurrentProcess(), TOKEN_QUERY, &tokenHandle) == FALSE)
            {
                return QString();
            }

            DWORD tokenBytes = 0;
            (void)::GetTokenInformation(tokenHandle, TokenUser, nullptr, 0, &tokenBytes);
            if (tokenBytes == 0U)
            {
                ::CloseHandle(tokenHandle);
                return QString();
            }

            QByteArray tokenBuffer(static_cast<int>(tokenBytes), 0);
            if (::GetTokenInformation(tokenHandle, TokenUser, tokenBuffer.data(), tokenBytes, &tokenBytes) == FALSE)
            {
                ::CloseHandle(tokenHandle);
                return QString();
            }
            ::CloseHandle(tokenHandle);

            const auto* tokenUser = reinterpret_cast<const TOKEN_USER*>(tokenBuffer.constData());
            if (tokenUser == nullptr || tokenUser->User.Sid == nullptr)
            {
                return QString();
            }

            LPWSTR sidWideText = nullptr;
            if (::ConvertSidToStringSidW(tokenUser->User.Sid, &sidWideText) == FALSE || sidWideText == nullptr)
            {
                return QString();
            }

            const QString sidText = QString::fromWCharArray(sidWideText);
            ::LocalFree(sidWideText);
            return sidText;
        };

        stripDisplayComputerRoot(QStringLiteral("计算机"));
        stripDisplayComputerRoot(QStringLiteral("Computer"));
        if (targetPattern.isEmpty())
        {
            return targetPattern;
        }

        if (targetPattern.startsWith(QStringLiteral("\\REGISTRY\\"), Qt::CaseInsensitive) ||
            targetPattern.compare(QStringLiteral("\\REGISTRY"), Qt::CaseInsensitive) == 0)
        {
            return targetPattern;
        }

        if (targetPattern.startsWith(QStringLiteral("HKLM"), Qt::CaseInsensitive))
        {
            return buildWithRoot(QStringLiteral("\\REGISTRY\\MACHINE"), restPathAfterRoot(QStringLiteral("HKLM")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKEY_LOCAL_MACHINE"), Qt::CaseInsensitive))
        {
            return buildWithRoot(QStringLiteral("\\REGISTRY\\MACHINE"), restPathAfterRoot(QStringLiteral("HKEY_LOCAL_MACHINE")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKU"), Qt::CaseInsensitive))
        {
            return buildWithRoot(QStringLiteral("\\REGISTRY\\USER"), restPathAfterRoot(QStringLiteral("HKU")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKEY_USERS"), Qt::CaseInsensitive))
        {
            return buildWithRoot(QStringLiteral("\\REGISTRY\\USER"), restPathAfterRoot(QStringLiteral("HKEY_USERS")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKCR"), Qt::CaseInsensitive))
        {
            return buildWithRoot(QStringLiteral("\\REGISTRY\\MACHINE\\SOFTWARE\\Classes"), restPathAfterRoot(QStringLiteral("HKCR")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKEY_CLASSES_ROOT"), Qt::CaseInsensitive))
        {
            return buildWithRoot(QStringLiteral("\\REGISTRY\\MACHINE\\SOFTWARE\\Classes"), restPathAfterRoot(QStringLiteral("HKEY_CLASSES_ROOT")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKCC"), Qt::CaseInsensitive))
        {
            return buildWithRoot(currentConfigRegistryRoot(), restPathAfterRoot(QStringLiteral("HKCC")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKEY_CURRENT_CONFIG"), Qt::CaseInsensitive))
        {
            return buildWithRoot(currentConfigRegistryRoot(), restPathAfterRoot(QStringLiteral("HKEY_CURRENT_CONFIG")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKCU"), Qt::CaseInsensitive))
        {
            const QString sidText = currentUserSidText();
            const QString rootText = sidText.isEmpty()
                ? QStringLiteral("\\REGISTRY\\USER\\*")
                : QStringLiteral("\\REGISTRY\\USER\\%1").arg(sidText);
            return buildWithRoot(rootText, restPathAfterRoot(QStringLiteral("HKCU")));
        }
        if (targetPattern.startsWith(QStringLiteral("HKEY_CURRENT_USER"), Qt::CaseInsensitive))
        {
            const QString sidText = currentUserSidText();
            const QString rootText = sidText.isEmpty()
                ? QStringLiteral("\\REGISTRY\\USER\\*")
                : QStringLiteral("\\REGISTRY\\USER\\%1").arg(sidText);
            return buildWithRoot(rootText, restPathAfterRoot(QStringLiteral("HKEY_CURRENT_USER")));
        }

        return targetPattern;
    }

    QString utc100nsToDisplayText(const quint64 utc100ns)
    {
        if (utc100ns == 0ULL)
        {
            return QStringLiteral("-");
        }

        constexpr qint64 kFileTimeToUnixEpoch100ns = 116444736000000000LL;
        const qint64 value100ns = static_cast<qint64>(utc100ns);
        if (value100ns < kFileTimeToUnixEpoch100ns)
        {
            return QStringLiteral("-");
        }

        const qint64 unixMs = (value100ns - kFileTimeToUnixEpoch100ns) / 10000LL;
        const QDateTime utcDateTime = QDateTime::fromMSecsSinceEpoch(unixMs, QTimeZone::UTC);
        if (!utcDateTime.isValid())
        {
            return QStringLiteral("-");
        }
        return utcDateTime.toLocalTime().toString(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
    }

    QTableWidgetItem* makeReadOnlyItem(const QString& textValue)
    {
        auto* item = new QTableWidgetItem(textValue);
        item->setFlags(item->flags() & ~Qt::ItemIsEditable);
        return item;
    }

    QString formatFileMonitorHex32(const quint32 value)
    {
        return QStringLiteral("0x%1").arg(value, 8, 16, QChar('0')).toUpper();
    }

    // processProtectFixedWideToQString：
    // - 输入 textBuffer/maxChars：R0 定长宽字符字段，未必带终止符；
    // - 处理：在容量内查找终止符，越界时按满长度截断；
    // - 返回：安全转换后的 QString。
    QString processProtectFixedWideToQString(const wchar_t* const textBuffer, const std::size_t maxChars)
    {
        if (textBuffer == nullptr || maxChars == 0U)
        {
            return {};
        }
        std::size_t textLength = 0U;
        while (textLength < maxChars && textBuffer[textLength] != L'\0')
        {
            ++textLength;
        }
        return QString::fromWCharArray(textBuffer, static_cast<int>(textLength));
    }

    // processProtectCopyQStringToFixedWide：
    // - 输入 sourceText 与目标定长缓冲；
    // - 处理：按容量截断并强制写入终止符，保证 R0 侧按 NUL 结尾比较不会越界；
    // - 返回：无。
    void processProtectCopyQStringToFixedWide(
        const QString& sourceText,
        wchar_t* const destination,
        const std::size_t maxChars)
    {
        if (destination == nullptr || maxChars == 0U)
        {
            return;
        }
        const int copyChars = std::min<int>(sourceText.size(), static_cast<int>(maxChars) - 1);
        if (copyChars > 0)
        {
            sourceText.left(copyChars).toWCharArray(destination);
        }
        destination[copyChars > 0 ? copyChars : 0] = L'\0';
    }

    QString processProtectKindText(const quint32 targetKind)
    {
        switch (targetKind)
        {
        case KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID:
            return kernelText("kernel.callback.intercept.process_protect.kind.pid", QStringLiteral("PID"));
        case KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_NAME:
            return kernelText("kernel.callback.intercept.process_protect.kind.image_name", QStringLiteral("映像名"));
        case KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_PATH:
            return kernelText("kernel.callback.intercept.process_protect.kind.image_path", QStringLiteral("完整路径"));
        default:
            return kernelText("kernel.callback.intercept.process_protect.kind.unknown", QStringLiteral("未知"));
        }
    }

    // processProtectAccessSummaryText：
    // - 输入 accessMask：KSWORD_ARK_PROCESS_PROTECT_ACCESS_* 组合；
    // - 处理：逐位翻译成人类可读的短标签；
    // - 返回：以 "+" 连接的摘要，空掩码返回占位符。
    // processProtectKernelProtectionText：
    // - 输入 protectionByte：PS_PROTECTION 原始字节，0 表示不施加内核保护；
    // - 处理：拆出 Type/Signer 译成 "PP WinTcb [0x62]" 形式；
    // - 返回：表格与菜单共用的展示文本。
    QString processProtectKernelProtectionText(const quint32 protectionByte)
    {
        if (protectionByte == 0U)
        {
            return kernelText("kernel.callback.intercept.process_protect.kernel.none", QStringLiteral("不施加"));
        }

        const quint32 protectionType = protectionByte & 0x07U;
        const quint32 signerValue = (protectionByte & 0xF0U) >> 4U;
        const QString typeText = (protectionType == KSWORD_PS_PROTECTED_TYPE_FULL)
            ? QStringLiteral("PP")
            : QStringLiteral("PPL");
        static const char* const signerNames[] = {
            "None", "Authenticode", "CodeGen", "Antimalware",
            "Lsa", "Windows", "WinTcb", "WinSystem", "App"
        };
        const QString signerText = (signerValue < (sizeof(signerNames) / sizeof(signerNames[0])))
            ? QString::fromLatin1(signerNames[signerValue])
            : QString::number(signerValue);
        return QStringLiteral("%1 %2 [0x%3]")
            .arg(typeText)
            .arg(signerText)
            .arg(protectionByte, 2, 16, QChar('0'));
    }

    // processProtectGuardSummaryText：
    // - 输入规则 flags 与 hardenFlags；
    // - 处理：把"创建即用/自愈/清调试端口"拼成一列摘要；
    // - 返回：无任何守护动作时给占位符。
    QString processProtectGuardSummaryText(const quint32 ruleFlags, const quint32 hardenFlags)
    {
        QStringList parts;
        if ((ruleFlags & KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_APPLY_ON_CREATE) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.guard.on_create", QStringLiteral("创建即用"));
        }
        if ((ruleFlags & KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_SELF_HEAL) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.guard.self_heal", QStringLiteral("自愈"));
        }
        if ((hardenFlags & KSWORD_ARK_PROCESS_PROTECT_HARDEN_CLEAR_DEBUG_PORT) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.guard.clear_debug_port", QStringLiteral("清调试端口"));
        }
        if (parts.isEmpty())
        {
            return QStringLiteral("-");
        }
        return parts.join(QStringLiteral(" + "));
    }

    QString processProtectAccessSummaryText(const quint32 accessMask)
    {
        QStringList parts;
        if ((accessMask & KSWORD_ARK_PROCESS_PROTECT_ACCESS_TERMINATE) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.access.terminate", QStringLiteral("结束进程"));
        }
        if ((accessMask & KSWORD_ARK_PROCESS_PROTECT_ACCESS_VM_READ) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.access.vm_read", QStringLiteral("读内存"));
        }
        if ((accessMask & KSWORD_ARK_PROCESS_PROTECT_ACCESS_VM_WRITE) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.access.vm_write", QStringLiteral("写内存"));
        }
        if ((accessMask & KSWORD_ARK_PROCESS_PROTECT_ACCESS_CREATE_THREAD) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.access.create_thread", QStringLiteral("远程建线程"));
        }
        if ((accessMask & KSWORD_ARK_PROCESS_PROTECT_ACCESS_SUSPEND_RESUME) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.access.suspend", QStringLiteral("挂起恢复"));
        }
        if ((accessMask & KSWORD_ARK_PROCESS_PROTECT_ACCESS_SET_INFORMATION) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.access.set_information", QStringLiteral("改属性"));
        }
        if ((accessMask & KSWORD_ARK_PROCESS_PROTECT_ACCESS_DUP_HANDLE) != 0U)
        {
            parts << kernelText("kernel.callback.intercept.process_protect.access.dup_handle", QStringLiteral("复制句柄"));
        }
        if (parts.isEmpty())
        {
            return kernelText("kernel.callback.intercept.process_protect.access.none", QStringLiteral("（未选择）"));
        }
        return parts.join(QStringLiteral(" + "));
    }

    QString formatFileMonitorHex64(const quint64 value)
    {
        return QStringLiteral("0x%1").arg(value, 16, 16, QChar('0')).toUpper();
    }

    QString fileMonitorFsctlNameText(const quint32 fsControlCode)
    {
        const wchar_t* nameText = KswordARKFileMonitorFsctlCodeToText(fsControlCode);
        return nameText != nullptr
            ? QString::fromWCharArray(nameText)
            : QStringLiteral("UNKNOWN_FSCTL");
    }

    void applyRuleLineEditStyle(QLineEdit* lineEdit)
    {
        if (lineEdit == nullptr)
        {
            return;
        }
        lineEdit->setAutoFillBackground(true);
        lineEdit->setStyleSheet(
            QStringLiteral(
                "QLineEdit{"
                "  background:%1;"
                "  color:%2;"
                "  border:1px solid %3;"
                "  border-radius:2px;"
                "  padding:2px 6px;"
                "}"
                "QLineEdit:focus{"
                "  border:1px solid %4;"
                "}")
            .arg(KswordTheme::SurfaceHex())
            .arg(KswordTheme::TextPrimaryHex())
            .arg(KswordTheme::BorderHex())
            .arg(KswordTheme::PrimaryBlueHex));
    }

    QString encodeRuleClipboardText(const QString& rawText)
    {
        return QString::fromLatin1(QUrl::toPercentEncoding(rawText));
    }

    QString decodeRuleClipboardText(const QString& encodedText)
    {
        return QUrl::fromPercentEncoding(encodedText.toLatin1());
    }

    QString serializeRuleToClipboardText(const CallbackRuleModel& ruleModel)
    {
        QStringList lineList;
        lineList.push_back(QStringLiteral("KSWORD_CALLBACK_RULE_V1"));
        lineList.push_back(QStringLiteral("enabled=%1").arg(ruleModel.enabled ? 1 : 0));
        lineList.push_back(QStringLiteral("ruleId=%1").arg(ruleModel.ruleId));
        lineList.push_back(QStringLiteral("groupId=%1").arg(ruleModel.groupId));
        lineList.push_back(QStringLiteral("ruleName=%1").arg(encodeRuleClipboardText(ruleModel.ruleName)));
        lineList.push_back(QStringLiteral("callbackType=%1").arg(ruleModel.callbackType));
        lineList.push_back(QStringLiteral("operationMask=%1").arg(operationMaskToText(ruleModel.operationMask)));
        lineList.push_back(QStringLiteral("initiatorPattern=%1").arg(encodeRuleClipboardText(ruleModel.initiatorPattern)));
        lineList.push_back(QStringLiteral("targetPattern=%1").arg(encodeRuleClipboardText(ruleModel.targetPattern)));
        lineList.push_back(QStringLiteral("matchMode=%1").arg(ruleModel.matchMode));
        lineList.push_back(QStringLiteral("action=%1").arg(ruleModel.action));
        lineList.push_back(QStringLiteral("timeoutMs=%1").arg(ruleModel.timeoutMs));
        lineList.push_back(QStringLiteral("timeoutDefaultDecision=%1").arg(ruleModel.timeoutDefaultDecision));
        lineList.push_back(QStringLiteral("priority=%1").arg(ruleModel.priority));
        lineList.push_back(QStringLiteral("comment=%1").arg(encodeRuleClipboardText(ruleModel.comment)));
        return lineList.join(QLatin1Char('\n'));
    }

    bool deserializeRuleFromClipboardText(
        const QString& clipboardText,
        CallbackRuleModel* ruleOut,
        QString* errorTextOut)
    {
        if (ruleOut == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.clipboard.parse.rule_out_null", QStringLiteral("解析失败：ruleOut 为空。"));
            }
            return false;
        }

        QString textValue = clipboardText;
        textValue.replace(QStringLiteral("\r\n"), QStringLiteral("\n"));
        textValue.replace(QStringLiteral("\r"), QStringLiteral("\n"));
        const QStringList rawLineList = textValue.split(QLatin1Char('\n'), Qt::SkipEmptyParts);
        if (rawLineList.isEmpty() || rawLineList.front().trimmed() != QStringLiteral("KSWORD_CALLBACK_RULE_V1"))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.clipboard.parse.unsupported_format", QStringLiteral("解析失败：不是支持的规则文本格式。"));
            }
            return false;
        }

        QHash<QString, QString> valueMap;
        for (int lineIndex = 1; lineIndex < rawLineList.size(); ++lineIndex)
        {
            const QString lineText = rawLineList[lineIndex].trimmed();
            const int separatorIndex = lineText.indexOf('=');
            if (separatorIndex <= 0)
            {
                continue;
            }
            const QString keyText = lineText.left(separatorIndex).trimmed();
            const QString valueTextPart = lineText.mid(separatorIndex + 1);
            valueMap.insert(keyText, valueTextPart);
        }

        CallbackRuleModel parsedRuleModel;
        parsedRuleModel.enabled = (valueMap.value(QStringLiteral("enabled")).trimmed() != QStringLiteral("0"));

        auto parseUIntField = [&](const QString& keyText, quint32* valueOut) -> bool {
            return parseUnsignedText(valueMap.value(keyText).trimmed(), valueOut);
        };

        if (!parseUIntField(QStringLiteral("ruleId"), &parsedRuleModel.ruleId) ||
            !parseUIntField(QStringLiteral("groupId"), &parsedRuleModel.groupId) ||
            !parseUIntField(QStringLiteral("callbackType"), &parsedRuleModel.callbackType) ||
            !parseUIntField(QStringLiteral("operationMask"), &parsedRuleModel.operationMask) ||
            !parseUIntField(QStringLiteral("matchMode"), &parsedRuleModel.matchMode) ||
            !parseUIntField(QStringLiteral("action"), &parsedRuleModel.action) ||
            !parseUIntField(QStringLiteral("timeoutMs"), &parsedRuleModel.timeoutMs) ||
            !parseUIntField(QStringLiteral("timeoutDefaultDecision"), &parsedRuleModel.timeoutDefaultDecision))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.clipboard.parse.numeric_invalid", QStringLiteral("解析失败：数值字段不合法。"));
            }
            return false;
        }

        bool priorityOk = false;
        parsedRuleModel.priority = valueMap.value(QStringLiteral("priority")).trimmed().toInt(&priorityOk);
        if (!priorityOk)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.clipboard.parse.priority_invalid", QStringLiteral("解析失败：priority 不合法。"));
            }
            return false;
        }

        parsedRuleModel.ruleName = decodeRuleClipboardText(valueMap.value(QStringLiteral("ruleName")));
        parsedRuleModel.initiatorPattern = decodeRuleClipboardText(valueMap.value(QStringLiteral("initiatorPattern")));
        parsedRuleModel.targetPattern = decodeRuleClipboardText(valueMap.value(QStringLiteral("targetPattern")));
        parsedRuleModel.comment = decodeRuleClipboardText(valueMap.value(QStringLiteral("comment")));

        *ruleOut = parsedRuleModel;
        return true;
    }

    QString callbackRuleComboStyle()
    {
        return KswordTheme::ThemedComboBoxStyle();
    }

    void applyRuleComboStyle(QComboBox* comboBox)
    {
        if (comboBox == nullptr)
        {
            return;
        }

        const QString style = callbackRuleComboStyle();
        if (comboBox->styleSheet() != style) comboBox->setStyleSheet(style);
        // The standard combo popup lifecycle supplies popup theme on first show.
        // Do not construct every hidden rule popup during import/group updates.
    }

    // resolveFileMonitorProcessNameText：
    // - 输入 processId：R0 事件的发起进程；nameCache：调用方私有的 PID→进程名缓存；
    // - 处理：命中缓存直接返回，未命中才 OpenProcess + QueryFullProcessImageNameW 取镜像名；
    // - 返回：可直接填表的进程名文本；解析失败回落到 "PID %1"。
    // 说明：只用 Win32 与 Qt 值类型，可在后台线程调用。
    QString resolveFileMonitorProcessNameText(const quint32 processId, QHash<quint32, QString>& nameCache)
    {
        if (processId == 0U)
        {
            return QStringLiteral("Idle");
        }
        if (processId == 4U)
        {
            return QStringLiteral("System");
        }
        const auto cacheIterator = nameCache.constFind(processId);
        if (cacheIterator != nameCache.constEnd())
        {
            return cacheIterator.value();
        }

        QString processName;
        HANDLE processHandle = ::OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, processId);
        if (processHandle != nullptr)
        {
            wchar_t imagePathBuffer[MAX_PATH * 4] = {};
            DWORD imagePathChars = static_cast<DWORD>(sizeof(imagePathBuffer) / sizeof(imagePathBuffer[0]));
            if (::QueryFullProcessImageNameW(processHandle, 0, imagePathBuffer, &imagePathChars) != FALSE)
            {
                processName = QFileInfo(QString::fromWCharArray(imagePathBuffer, static_cast<int>(imagePathChars))).fileName();
            }
            ::CloseHandle(processHandle);
        }
        if (processName.isEmpty())
        {
            processName = QStringLiteral("PID %1").arg(processId);
        }
        nameCache.insert(processId, processName);
        return processName;
    }

    // FileMonitorPreparedEvent：
    // - 用途：后台 drain 任务回投给 UI 线程的纯值类型行数据；
    // - 输入：R0 事件行加上后台已经解析好的进程名；
    // - 输出：UI 线程只需按字段填表，不再触碰 OpenProcess。
    struct FileMonitorPreparedEvent
    {
        ksword::ark::FileMonitorEventRow eventRow;  // eventRow：R0 原始事件行。
        QString processNameText;                    // processNameText：后台解析好的进程名。
    };

    // FileMonitorDrainSnapshot：
    // - 用途：一次后台 drain 的完整结果，全部是值类型；
    // - 输入：由 QThreadPool 任务填充；
    // - 输出：UI 线程据此追加表格行并刷新状态标签。
    struct FileMonitorDrainSnapshot
    {
        bool ioOk = false;                          // ioOk：drain IOCTL 是否成功。
        unsigned long win32Error = 0UL;             // win32Error：失败时的 Win32 错误码。
        quint32 totalQueuedBeforeDrain = 0U;        // totalQueuedBeforeDrain：取出前队列深度。
        quint32 droppedCount = 0U;                  // droppedCount：累计丢弃事件数。
        QVector<FileMonitorPreparedEvent> events;   // events：已解析完进程名的事件行。
    };
    // One append-only canonical value archive; the view requests only painted cells.
    class FileMonitorEventModel final : public QAbstractTableModel
    {
    public:
        FileMonitorEventModel(QStringList headers, QObject* parent) : QAbstractTableModel(parent), m_headers(std::move(headers)) {}
        int rowCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : static_cast<int>(m_events.size()); }
        int columnCount(const QModelIndex& parent = {}) const override { return parent.isValid() ? 0 : m_headers.size(); }
        QVariant headerData(int section, Qt::Orientation orientation, int role = Qt::DisplayRole) const override
        {
            if (orientation != Qt::Horizontal || section < 0 || section >= m_headers.size())
                return QAbstractTableModel::headerData(section, orientation, role);
            if (role == Qt::DisplayRole || role == Qt::EditRole) return m_headers[section];
            return m_headerRoles.value(section).value(role);
        }
        bool setHeaderData(int section, Qt::Orientation orientation, const QVariant& value, int role) override
        {
            if (orientation != Qt::Horizontal || section < 0 || section >= m_headers.size()) return false;
            if (role == Qt::DisplayRole || role == Qt::EditRole) m_headers[section] = value.toString();
            else m_headerRoles[section][role] = value;
            emit headerDataChanged(orientation, section, section); return true;
        }
        QVariant data(const QModelIndex& index, int role = Qt::DisplayRole) const override
        {
            if (!index.isValid() || index.row() < 0 || index.row() >= rowCount()) return {};
            const auto& prepared = m_events[static_cast<std::size_t>(index.row())];
            const auto& row = prepared.eventRow;
            const bool fsctl = (row.operationType & KSWORD_ARK_FILE_MONITOR_OPERATION_FSCTL) != 0U;
            if (role == Qt::UserRole) return fsctl;
            if (role != Qt::DisplayRole && role != Qt::ToolTipRole) return {};
            switch (static_cast<FileMonitorColumn>(index.column()))
            {
            case FileMonitorColumn::Time: return utc100nsToDisplayText(static_cast<quint64>(row.timeUtc100ns));
            case FileMonitorColumn::Pid: return QString::number(row.processId);
            case FileMonitorColumn::Process: return prepared.processNameText;
            case FileMonitorColumn::Path: return QString::fromStdWString(row.path);
            case FileMonitorColumn::FsctlName: return fsctl ? fileMonitorFsctlNameText(row.fsControlCode) : QStringLiteral("-");
            case FileMonitorColumn::ControlCode: return fsctl ? formatFileMonitorHex32(row.fsControlCode) : QStringLiteral("-");
            case FileMonitorColumn::Status: return (row.fieldFlags & KSWORD_ARK_FILE_MONITOR_FIELD_RESULT_PRESENT) != 0U ? formatFileMonitorHex32(static_cast<quint32>(row.resultStatus)) : QStringLiteral("-");
            case FileMonitorColumn::FileObject: return formatFileMonitorHex64(row.fileObjectAddress);
            case FileMonitorColumn::InputLength: return fsctl ? QString::number(row.fsInputBufferLength) : QStringLiteral("-");
            case FileMonitorColumn::OutputLength: return fsctl ? QString::number(row.fsOutputBufferLength) : QStringLiteral("-");
            default: return {};
            }
        }
        void append(QVector<FileMonitorPreparedEvent> events)
        {
            if (events.isEmpty()) return;
            const int first = rowCount();
            beginInsertRows({}, first, first + static_cast<int>(events.size()) - 1);
            for (auto& event : events) m_events.push_back(std::move(event));
            endInsertRows();
        }
        void clear() { if (m_events.empty()) return; beginResetModel(); m_events.clear(); endResetModel(); }
    private:
        std::deque<FileMonitorPreparedEvent> m_events;
        QStringList m_headers;
        QHash<int, QHash<int, QVariant>> m_headerRoles;
    };
    class FileMonitorEventFilter final : public QSortFilterProxyModel
    {
    public:
        explicit FileMonitorEventFilter(FileMonitorEventModel* source, QObject* parent) : QSortFilterProxyModel(parent)
        { setDynamicSortFilter(false); setSortRole(Qt::DisplayRole); setSortLocaleAware(true); setSourceModel(source); }
        void setFsctlOnly(bool only) { if (m_only == only) return; m_only = only; invalidateFilter(); }
    protected:
        bool filterAcceptsRow(int row, const QModelIndex& parent) const override
        { return !m_only || sourceModel()->index(row, 0, parent).data(Qt::UserRole).toBool(); }
    private:
        bool m_only = true;
    };

}

class CallbackInterceptController final : public QObject
{
public:
    explicit CallbackInterceptController(QWidget* hostPage, QObject* parent = nullptr)
        : QObject(parent)
        , m_hostPage(hostPage)
    {
        m_runtimeQuery = new ks::ui::AsyncOperation(this);
        m_controlOperation = new ks::ui::AsyncOperation(this);
        m_importOperation = new ks::ui::AsyncOperation(this);
        initializeUi();
        initializeConnections();
        m_controlOperation->setStateChangedCallback([this]() { updateControlActions(); });
        m_importOperation->setStateChangedCallback([this]() {
            if (m_importOperation->isBusy())
            {
                // Preserve the old import's atomic replacement of the draft,
                // while allowing the rest of the window to keep responding.
                if (!m_hostPage->testAttribute(Qt::WA_ForceDisabled))
                {
                    m_importDisabledHost = true;
                    m_hostPage->setEnabled(false);
                }
            }
            else if (m_importDisabledHost)
            {
                m_importDisabledHost = false;
                m_hostPage->setEnabled(true);
            }
            updateControlActions();
        });
        updateControlActions();

        m_ruleProjectionTimer = new QTimer(this);
        m_ruleProjectionTimer->setInterval(0);
        connect(m_ruleProjectionTimer, &QTimer::timeout, this, [this]() { projectPendingRules(); });
        m_ruleTabWidget->installEventFilter(this);
        addDefaultGroupIfNeeded();
        refreshRuleGroupComboOptions();
        reloadRuntimeState();

        m_promptManager = CallbackPromptManager::ensureGlobalManager(
            m_hostPage != nullptr ? m_hostPage->window() : nullptr);
        if (m_promptManager != nullptr)
        {
            connect(
                m_promptManager,
                &CallbackPromptManager::logLineGenerated,
                m_hostPage,
                [this](const QString& logText) {
                    appendEventLog(logText);
                });
            m_promptManager->start();
            appendAppLog(kernelText("kernel.callback.intercept.log.prompt_manager_started", QStringLiteral("驱动回调询问管理器已启动。")));
        }
    }

    ~CallbackInterceptController() override
    {
        if (m_importOperation != nullptr) m_importOperation->close();
        if (m_controlOperation != nullptr) m_controlOperation->close();
        if (m_runtimeQuery != nullptr) m_runtimeQuery->close();
    }

    // showProcessProtectPage：
    // - 作用：把规则区的二级页切到“进程保护”；
    // - 调用方式：KernelDock::focusProcessProtectTab 在驱动回调页同步构建完成后调用；
    // - 入参：无；
    // - 返回：true 表示进程保护页存在且已在前台，false 表示页面尚未建立。
    bool showProcessProtectPage()
    {
        if (m_ruleTabWidget == nullptr || m_processProtectPage == nullptr)
        {
            return false;
        }
        m_ruleTabWidget->setCurrentWidget(m_processProtectPage);
        return m_ruleTabWidget->currentWidget() == m_processProtectPage;
    }

    // prefillProcessProtectTarget：
    // - 作用：把进程页带来的目标 PID 填进“受保护目标”输入框，作为待添加的草稿；
    // - 调用方式：KernelDock::focusProcessProtectTarget 在切到进程保护页后调用；
    // - 入参 processId：进程页菜单弹出前冻结的目标 PID，必须非零；
    // - 入参 processName：同一时刻冻结的进程名，可为空；
    // - 返回：true 表示已填入，false 表示 PID 无效或页面控件缺失；
    // - 约束：只改匹配方式、目标输入框、规则名草稿和状态行，不添加规则，也不下发驱动。
    bool prefillProcessProtectTarget(const quint32 processId, const QString& processName)
    {
        if (processId == 0U ||
            m_processProtectKindCombo == nullptr ||
            m_processProtectTargetEdit == nullptr)
        {
            return false;
        }
        if (!showProcessProtectPage())
        {
            return false;
        }

        // 匹配方式切到 PID：添加规则时 parseProcessProtectTargetInput 会按 PID 解析输入框。
        // 匹配方式是 EnumValueCombo，取值存在它自己的数据角色里，按取值选中而不是 findData。
        if (!m_processProtectKindCombo->setValue(static_cast<qint64>(KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID)))
        {
            return false;
        }
        m_processProtectTargetEdit->setText(QString::number(processId));
        // 选择器同步显示同一个进程：候选已载入时显示“进程名 [PID n] 路径”，方便核对填入的是谁。
        if (m_processProtectTargetSelector != nullptr)
        {
            m_processProtectTargetSelector->setPidText(static_cast<std::uint32_t>(processId));
        }

        // 规则名草稿：只在规则名框为空、或仍是上一次自动填入的名字时替换，
        // 用户自己写的规则名保留不动；“添加规则”成功后该框会被清空，下次跳转可再次填入。
        const QString trimmedProcessName = processName.trimmed(); // trimmedProcessName：去掉首尾空白的进程名。
        if (m_processProtectRuleNameEdit != nullptr)
        {
            const QString currentRuleName = m_processProtectRuleNameEdit->text().trimmed(); // currentRuleName：规则名框里现有的内容。
            if (currentRuleName.isEmpty() || currentRuleName == m_processProtectAutoRuleName)
            {
                const QString ruleNameDraft = trimmedProcessName.left(
                    static_cast<int>(KSWORD_ARK_PROCESS_PROTECT_NAME_CHARS - 1U)); // ruleNameDraft：按协议长度截断后的规则名。
                m_processProtectRuleNameEdit->setText(ruleNameDraft);
                m_processProtectAutoRuleName = ruleNameDraft;
            }
        }

        // 状态行写清填入了哪个进程，以及还需要用户自己完成的步骤；总开关未勾选时先提示勾选。
        if (trimmedProcessName.isEmpty())
        {
            setProcessProtectDraftStatusText(
                kernelText("kernel.callback.intercept.process_protect.status.prefilled_pid",
                    QStringLiteral("已填入 PID %1。确认后点“添加规则”，再点“应用到驱动”生效。"))
                    .arg(processId));
        }
        else
        {
            // 用多参数 arg 一次替换，进程名里即使含有“%2”也不会被二次替换。
            setProcessProtectDraftStatusText(
                kernelText("kernel.callback.intercept.process_protect.status.prefilled",
                    QStringLiteral("已填入进程 %1（PID %2）。确认后点“添加规则”，再点“应用到驱动”生效。"))
                    .arg(trimmedProcessName, QString::number(processId)));
        }

        // 延后一轮再滚动和聚焦：调用方随后才把内核 Dock 置顶，此时输入框可能还不可见。
        // 由内向外让每层滚动区都露出输入框，最后聚焦并全选，用户一眼能看到填入的 PID。
        QLineEdit* const targetEdit = m_processProtectTargetEdit; // targetEdit：要露出并聚焦的受保护目标输入框。
        QWidget* const hostPage = m_hostPage;                     // hostPage：驱动回调页根，滚动区查找到这里为止。
        QTimer::singleShot(0, targetEdit, [targetEdit, hostPage]()
        {
            for (QWidget* ancestor = targetEdit->parentWidget();
                 ancestor != nullptr && ancestor != hostPage;
                 ancestor = ancestor->parentWidget())
            {
                if (auto* scrollArea = qobject_cast<QScrollArea*>(ancestor))
                {
                    scrollArea->ensureWidgetVisible(targetEdit, 16, 16);
                }
            }
            targetEdit->setFocus(Qt::OtherFocusReason);
            targetEdit->selectAll();
        });
        return true;
    }

private:
    void updateControlActions()
    {
        const bool ready = !m_controlOperation->isBusy() && !m_importOperation->isBusy();
        for (auto* button : {m_applyButton, m_minifilterBypassApplyButton, m_minifilterBypassClearButton,
            m_minifilterBypassRefreshButton, m_processProtectApplyButton, m_processProtectClearButton,
            m_processProtectRefreshButton, m_startFileMonitorFsctlButton})
            if (button != nullptr) button->setEnabled(ready);
        if (m_reloadStateButton != nullptr) m_reloadStateButton->setEnabled(ready && !m_runtimeQuery->isBusy());
        if (m_importButton != nullptr) m_importButton->setEnabled(ready);
        // Successful protect writes read back the canonical driver configuration.
        // Keep this local draft stable until that accepted receipt is presented.
        if (m_processProtectPage != nullptr) m_processProtectPage->setEnabled(ready);
        if (m_minifilterBypassPage != nullptr) m_minifilterBypassPage->setEnabled(ready);
    }

    void controlOperationFailed()
    {
        // An exception is not proof that an accepted driver write failed. Keep
        // its draft/known state and use the existing failure wording; never retry.
        appendAppLog(kernelText("kernel.driver_editor.status.background_failed", QStringLiteral("状态：后台查询失败，请刷新后重试。")));
    }

    void initializeUi()
    {
        if (m_hostPage == nullptr)
        {
            return;
        }

        auto* outerLayout = new QVBoxLayout(m_hostPage);
        outerLayout->setContentsMargins(0, 0, 0, 0);
        outerLayout->setSpacing(0);

        auto* scrollArea = new QScrollArea(m_hostPage);
        scrollArea->setWidgetResizable(true);
        scrollArea->setFrameShape(QFrame::NoFrame);
        scrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        scrollArea->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        scrollArea->setAutoFillBackground(false);
        scrollArea->setAttribute(Qt::WA_StyledBackground, false);
        scrollArea->viewport()->setAutoFillBackground(false);
        scrollArea->viewport()->setAttribute(Qt::WA_StyledBackground, false);
        scrollArea->setStyleSheet(QStringLiteral(
            "QScrollArea,QScrollArea > QWidget,QScrollArea::viewport{"
            "  background:transparent;"
            "  background-color:transparent;"
            "}"));
        outerLayout->addWidget(scrollArea, 1);

        auto* scrollContent = new QWidget(scrollArea);
        scrollContent->setObjectName(QStringLiteral("ksCallbackInterceptScrollContent"));
        scrollContent->setAutoFillBackground(false);
        scrollContent->setAttribute(Qt::WA_StyledBackground, false);
        if (callbackAllowWallpaperThroughControls())
        {
            scrollContent->setStyleSheet(QStringLiteral(
                "QWidget#ksCallbackInterceptScrollContent,"
                "QWidget#ksCallbackInterceptScrollContent QWidget,"
                "QWidget#ksCallbackInterceptScrollContent QSplitter,"
                "QWidget#ksCallbackInterceptScrollContent QTabWidget::pane,"
                "QWidget#ksCallbackInterceptScrollContent QTabBar::tab:!selected{"
                "  background:transparent;"
                "  background-color:transparent;"
                "}"));
        }
        scrollArea->setWidget(scrollContent);

        auto* rootLayout = new QVBoxLayout(scrollContent);
        rootLayout->setContentsMargins(4, 4, 4, 4);
        rootLayout->setSpacing(6);

        auto* topBarLayout = new QHBoxLayout();
        topBarLayout->setContentsMargins(0, 0, 0, 0);
        topBarLayout->setSpacing(6);

        m_globalEnabledCheck = new QCheckBox(kernelText("kernel.callback.intercept.toolbar.global_enabled", QStringLiteral("全局启用")), scrollContent);
        m_globalEnabledCheck->setChecked(true);
        m_applyButton = new QPushButton(kernelText("kernel.callback.intercept.toolbar.apply", QStringLiteral("应用")), scrollContent);
        // 逐页引导目标：应用规则按钮。
        m_applyButton->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_apply"));
        m_reloadStateButton = new QPushButton(kernelText("kernel.callback.intercept.toolbar.reload_state", QStringLiteral("重新加载驱动状态")), scrollContent);
        m_importButton = new QPushButton(kernelText("kernel.callback.intercept.toolbar.import", QStringLiteral("导入配置")), scrollContent);
        m_exportButton = new QPushButton(kernelText("kernel.callback.intercept.toolbar.export", QStringLiteral("导出配置")), scrollContent);

        const auto setupIconButton = [this](QPushButton* button, const QIcon& iconValue, const QString& tipText) {
            if (button == nullptr || m_hostPage == nullptr)
            {
                return;
            }
            button->setText(QString());
            button->setIcon(iconValue);
            button->setToolTip(tipText);
            button->setFixedSize(30, 26);
            button->setIconSize(QSize(16, 16));
        };
        setupIconButton(m_applyButton, QIcon(QStringLiteral(":/Icon/process_start.svg")), kernelText("kernel.callback.intercept.tooltip.apply", QStringLiteral("应用规则")));
        setupIconButton(m_reloadStateButton, QIcon(QStringLiteral(":/Icon/process_refresh.svg")), kernelText("kernel.callback.intercept.tooltip.reload_state", QStringLiteral("重新加载驱动状态")));
        setupIconButton(m_importButton, QIcon(QStringLiteral(":/Icon/codeeditor_open.svg")), kernelText("kernel.callback.intercept.tooltip.import", QStringLiteral("导入配置")));
        setupIconButton(m_exportButton, QIcon(QStringLiteral(":/Icon/log_export.svg")), kernelText("kernel.callback.intercept.tooltip.export", QStringLiteral("导出配置")));

        topBarLayout->addWidget(m_globalEnabledCheck, 0);
        topBarLayout->addWidget(m_applyButton, 0);
        topBarLayout->addWidget(m_reloadStateButton, 0);
        topBarLayout->addWidget(m_importButton, 0);
        topBarLayout->addWidget(m_exportButton, 0);
        topBarLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(topBarLayout);
        rootLayout->addLayout(topBarLayout, 0);

        m_statusLabel = new QLabel(kernelText("kernel.callback.intercept.status.waiting_refresh", QStringLiteral("状态：等待刷新")), scrollContent);
        m_statusLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextSecondaryHex()));
        rootLayout->addWidget(m_statusLabel, 0);

        // 应用进度行：紧贴状态行下方，默认隐藏不占位；写入规则、按需启动 Minifilter 并读取驱动状态
        // 在一次后台事务里完成，显示忙碌滑块。写入事务不可撤回，因此不提供取消。
        m_applyProgressStrip = new ks::ui::InlineProgressStrip(scrollContent);
        rootLayout->addWidget(m_applyProgressStrip, 0);

        auto* mainSplitter = new QSplitter(Qt::Horizontal, scrollContent);
        rootLayout->addWidget(mainSplitter, 1);

        auto* groupPane = new QWidget(mainSplitter);
        auto* groupLayout = new QVBoxLayout(groupPane);
        groupLayout->setContentsMargins(0, 0, 0, 0);
        groupLayout->setSpacing(6);

        auto* groupButtonLayout = new QHBoxLayout();
        groupButtonLayout->setContentsMargins(0, 0, 0, 0);
        groupButtonLayout->setSpacing(6);
        m_addGroupButton = new QPushButton(kernelText("kernel.callback.intercept.group.add", QStringLiteral("新增组")), groupPane);
        m_removeGroupButton = new QPushButton(kernelText("kernel.callback.intercept.group.remove", QStringLiteral("删除组")), groupPane);
        m_renameGroupButton = new QPushButton(kernelText("kernel.callback.intercept.group.rename", QStringLiteral("重命名")), groupPane);
        m_moveGroupUpButton = new QPushButton(kernelText("kernel.callback.intercept.group.move_up_short", QStringLiteral("上移")), groupPane);
        m_moveGroupDownButton = new QPushButton(kernelText("kernel.callback.intercept.group.move_down_short", QStringLiteral("下移")), groupPane);
        setupIconButton(m_addGroupButton, QIcon(QStringLiteral(":/Icon/plus.svg")), kernelText("kernel.callback.intercept.group.add_tooltip", QStringLiteral("新增规则组")));
        setupIconButton(m_removeGroupButton, QIcon(QStringLiteral(":/Icon/log_clear.svg")), kernelText("kernel.callback.intercept.group.remove_tooltip", QStringLiteral("删除当前规则组")));
        setupIconButton(m_renameGroupButton, QIcon(QStringLiteral(":/Icon/process_details.svg")), kernelText("kernel.callback.intercept.group.rename_tooltip", QStringLiteral("重命名当前规则组")));
        setupIconButton(m_moveGroupUpButton, QIcon(QStringLiteral(":/Icon/file_nav_up.svg")), kernelText("kernel.callback.intercept.group.move_up_tooltip", QStringLiteral("规则组上移")));
        setupIconButton(m_moveGroupDownButton, QIcon(QStringLiteral(":/Icon/codeeditor_goto.svg")), kernelText("kernel.callback.intercept.group.move_down_tooltip", QStringLiteral("规则组下移")));
        groupButtonLayout->addWidget(m_addGroupButton, 0);
        groupButtonLayout->addWidget(m_removeGroupButton, 0);
        groupButtonLayout->addWidget(m_renameGroupButton, 0);
        groupButtonLayout->addWidget(m_moveGroupUpButton, 0);
        groupButtonLayout->addWidget(m_moveGroupDownButton, 0);
        groupButtonLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(groupButtonLayout);
        groupLayout->addLayout(groupButtonLayout, 0);

        m_groupTable = new ks::ui::VisibleTableWidget(groupPane);
        // 逐页引导目标：规则组表。
        m_groupTable->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_groups"));
        // 规则组为可编辑配置，页面已有导入导出，不需要快照栏。
        ks::ui::SetTableActionBarMode(m_groupTable, ks::ui::TableActionBarMode::None);
        m_groupTable->setColumnCount(static_cast<int>(GroupColumn::Count));
        m_groupTable->setHorizontalHeaderLabels(QStringList{
            QStringLiteral("groupId"),
            kernelText("kernel.callback.intercept.group.header.name", QStringLiteral("组名称")),
            kernelText("kernel.callback.intercept.group.header.enabled", QStringLiteral("启用")),
            kernelText("kernel.callback.intercept.group.header.priority", QStringLiteral("优先级")),
            kernelText("kernel.callback.intercept.group.header.comment", QStringLiteral("备注"))
            });
        m_groupTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_groupTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_groupTable->setEditTriggers(
            QAbstractItemView::DoubleClicked |
            QAbstractItemView::SelectedClicked |
            QAbstractItemView::EditKeyPressed);
        m_groupTable->setItemDelegate(new OpaqueTableEditorDelegate(m_groupTable));
        m_groupTable->setProperty("ksword_preserve_custom_table_delegate", true);
        m_groupTable->verticalHeader()->setVisible(false);
        m_groupTable->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        m_groupTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(GroupColumn::Comment), QHeaderView::Stretch);
        m_groupTable->setStyleSheet(callbackRuleTableStyle());
        applyCallbackTableTransparency(m_groupTable);
        installCallbackTableCopyMenu(m_groupTable, -1);
        groupLayout->addWidget(m_groupTable, 1);

        auto* rightPane = new QWidget(mainSplitter);
        auto* rightLayout = new QVBoxLayout(rightPane);
        rightLayout->setContentsMargins(0, 0, 0, 0);
        // 右侧只包含规则动作与规则页签，两者直接相连，左侧分组布局仍独立。
        rightLayout->setSpacing(0);

        auto* ruleHeader = new QWidget(rightPane);
        auto* ruleToolbarLayout = new QHBoxLayout(ruleHeader);
        ruleToolbarLayout->setContentsMargins(8, 4, 8, 4);
        ruleToolbarLayout->setSpacing(6);
        m_addRuleButton = new QPushButton(kernelText("kernel.callback.intercept.rule.add", QStringLiteral("新增规则")), rightPane);
        m_removeRuleButton = new QPushButton(kernelText("kernel.callback.intercept.rule.remove", QStringLiteral("删除规则")), rightPane);
        m_moveRuleUpButton = new QPushButton(kernelText("kernel.callback.intercept.rule.move_up", QStringLiteral("规则上移")), rightPane);
        m_moveRuleDownButton = new QPushButton(kernelText("kernel.callback.intercept.rule.move_down", QStringLiteral("规则下移")), rightPane);
        setupIconButton(m_addRuleButton, QIcon(QStringLiteral(":/Icon/plus.svg")), kernelText("kernel.callback.intercept.rule.add_tooltip", QStringLiteral("新增规则")));
        setupIconButton(m_removeRuleButton, QIcon(QStringLiteral(":/Icon/log_clear.svg")), kernelText("kernel.callback.intercept.rule.remove_tooltip", QStringLiteral("删除当前规则")));
        setupIconButton(m_moveRuleUpButton, QIcon(QStringLiteral(":/Icon/file_nav_up.svg")), kernelText("kernel.callback.intercept.rule.move_up_tooltip", QStringLiteral("规则上移")));
        setupIconButton(m_moveRuleDownButton, QIcon(QStringLiteral(":/Icon/codeeditor_goto.svg")), kernelText("kernel.callback.intercept.rule.move_down_tooltip", QStringLiteral("规则下移")));
        ruleToolbarLayout->addWidget(m_addRuleButton, 0);
        ruleToolbarLayout->addWidget(m_removeRuleButton, 0);
        ruleToolbarLayout->addWidget(m_moveRuleUpButton, 0);
        ruleToolbarLayout->addWidget(m_moveRuleDownButton, 0);
        ruleToolbarLayout->addStretch(1);
        ks::ui::NormalizeToolbarRow(ruleToolbarLayout);
        rightLayout->addWidget(ruleHeader, 0);

        m_ruleTabWidget = new QTabWidget(rightPane);
        // 逐页引导目标：按回调类型分页的拦截规则页签。
        m_ruleTabWidget->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_rule_tabs"));
        ks::ui::StyleJoinedResultTabs(m_ruleTabWidget, ruleHeader);
        rightLayout->addWidget(m_ruleTabWidget, 1);

        createRuleTableTab(KSWORD_ARK_CALLBACK_TYPE_REGISTRY, "audit.intercept.registry");
        createRuleTableTab(KSWORD_ARK_CALLBACK_TYPE_PROCESS_CREATE, "audit.intercept.process");
        createRuleTableTab(KSWORD_ARK_CALLBACK_TYPE_THREAD_CREATE, "audit.intercept.thread");
        createRuleTableTab(KSWORD_ARK_CALLBACK_TYPE_IMAGE_LOAD, "audit.intercept.image");
        createRuleTableTab(KSWORD_ARK_CALLBACK_TYPE_OBJECT, "audit.intercept.object");
        createRuleTableTab(KSWORD_ARK_CALLBACK_TYPE_MINIFILTER, "audit.intercept.minifilter");
        createMinifilterBypassPidTab(m_ruleTabWidget);
        createProcessProtectTab(m_ruleTabWidget);

        auto* logTabWidget = new QTabWidget(scrollContent);
        ks::ui::StylePageTabsContentFrame(logTabWidget);
        m_appLogEditor = new CodeTextEdit(logTabWidget);
        static_cast<CodeTextEdit*>(m_appLogEditor)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
        auto* eventLogPage = new QWidget(logTabWidget);
        auto* eventLogLayout = new QVBoxLayout(eventLogPage);
        eventLogLayout->setContentsMargins(0, 0, 0, 0);
        eventLogLayout->setSpacing(6);
        auto* eventLogTools = new QHBoxLayout();
        auto* openArchiveButton = new QPushButton(kernelText("kernel.callback.intercept.logs.open_full", QStringLiteral("完整事件日志")), eventLogPage);
        auto* retention = new QLabel(kernelText("kernel.callback.intercept.logs.recent_window", QStringLiteral("此处显示最近 4096 行；完整搜索、复制和导出请打开完整日志。")), eventLogPage);
        retention->setWordWrap(true);
        eventLogTools->addWidget(openArchiveButton);
        eventLogTools->addWidget(retention, 1);
        ks::ui::NormalizeToolbarRow(eventLogTools);
        eventLogLayout->addLayout(eventLogTools);
        m_eventLogEditor = new CodeTextEdit(eventLogPage);
        static_cast<CodeTextEdit*>(m_eventLogEditor)->setSyntaxLanguage(CodeTextEdit::SyntaxLanguage::PlainText);
        m_eventLogEditor->document()->setMaximumBlockCount(4096);
        eventLogLayout->addWidget(m_eventLogEditor, 1);
        m_eventLogFlushTimer = new QTimer(this);
        m_eventLogFlushTimer->setSingleShot(true);
        m_eventLogFlushTimer->setInterval(16);
    ks::ui::BackgroundTaskRegistry::Policy taskPolicy_kernel_callback_events;
    taskPolicy_kernel_callback_events.canPause = false;
    taskPolicy_kernel_callback_events.canChangeInterval = false;
    taskPolicy_kernel_callback_events.minimumIntervalMs = 1;
    taskPolicy_kernel_callback_events.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("kernel.callback_events"), QStringLiteral("回调事件排空"),
        QStringLiteral("事件采集"), m_eventLogFlushTimer, std::move(taskPolicy_kernel_callback_events));
        connect(m_eventLogFlushTimer, &QTimer::timeout, this, [this]() { flushEventLogWindow(); });
        connect(openArchiveButton, &QPushButton::clicked, this, [this]() { openCompleteEventLog(); });
        m_eventLogEditor->installEventFilter(this);
        m_appLogEditor->setReadOnly(true);
        m_eventLogEditor->setReadOnly(true);
        ksword::kernel_navigation::addTab(logTabWidget, m_appLogEditor, "audit.intercept.application");
        ksword::kernel_navigation::addTab(logTabWidget, eventLogPage, "audit.intercept.events");
        rootLayout->addWidget(logTabWidget, 0);

        auto* fileMonitorFrame = new QFrame(scrollContent);
        fileMonitorFrame->setFrameShape(QFrame::StyledPanel);
        const bool allowWallpaperThroughFileMonitor = callbackAllowWallpaperThroughControls();
        fileMonitorFrame->setAutoFillBackground(!allowWallpaperThroughFileMonitor);
        fileMonitorFrame->setAttribute(Qt::WA_StyledBackground, !allowWallpaperThroughFileMonitor);
        fileMonitorFrame->setStyleSheet(allowWallpaperThroughFileMonitor
            ? QStringLiteral("QFrame{background:transparent;background-color:transparent;border:1px solid %1;}")
                .arg(KswordTheme::BorderHex())
            : QStringLiteral("QFrame{background:%1;background-color:%1;border:1px solid %2;}")
                .arg(KswordTheme::SurfaceHex())
                .arg(KswordTheme::BorderHex()));
        auto* fileMonitorLayout = new QVBoxLayout(fileMonitorFrame);
        fileMonitorLayout->setContentsMargins(8, 8, 8, 8);
        fileMonitorLayout->setSpacing(6);

        auto* fileMonitorToolbar = new QHBoxLayout();
        fileMonitorToolbar->setContentsMargins(0, 0, 0, 0);
        fileMonitorToolbar->setSpacing(6);
        auto* fileMonitorTitleLabel = new QLabel(kernelText("kernel.callback.intercept.file_monitor.title", QStringLiteral("文件监控：Oplock / FSCTL")), fileMonitorFrame);
        fileMonitorTitleLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextPrimaryHex()));
        m_startFileMonitorFsctlButton = new QPushButton(fileMonitorFrame);
        m_drainFileMonitorButton = new QPushButton(fileMonitorFrame);
        m_clearFileMonitorButton = new QPushButton(fileMonitorFrame);
        m_exportFileMonitorButton = new QPushButton(fileMonitorFrame);
        setupIconButton(m_startFileMonitorFsctlButton, QIcon(QStringLiteral(":/Icon/process_start.svg")), kernelText("kernel.callback.intercept.file_monitor.start_tooltip", QStringLiteral("启动/补充 FSCTL 文件监控")));
        setupIconButton(m_drainFileMonitorButton, QIcon(QStringLiteral(":/Icon/process_refresh.svg")), kernelText("kernel.callback.intercept.file_monitor.read_tooltip", QStringLiteral("读取文件监控事件")));
        setupIconButton(m_clearFileMonitorButton, QIcon(QStringLiteral(":/Icon/log_clear.svg")), kernelText("kernel.callback.intercept.file_monitor.clear_tooltip", QStringLiteral("清空当前文件监控表格")));
        setupIconButton(m_exportFileMonitorButton, QIcon(QStringLiteral(":/Icon/log_export.svg")), kernelText("kernel.callback.intercept.file_monitor.export_tooltip", QStringLiteral("导出当前可见文件监控事件")));
        m_fileMonitorFsctlOnlyCheck = new QCheckBox(kernelText("kernel.callback.intercept.file_monitor.fsctl_only", QStringLiteral("仅显示 Oplock / FSCTL")), fileMonitorFrame);
        m_fileMonitorFsctlOnlyCheck->setChecked(true);
        m_fileMonitorStatusLabel = new QLabel(kernelText("kernel.callback.intercept.file_monitor.waiting", QStringLiteral("等待启动或读取事件")), fileMonitorFrame);
        m_fileMonitorStatusLabel->setStyleSheet(QStringLiteral("color:%1;").arg(KswordTheme::TextSecondaryHex()));

        fileMonitorToolbar->addWidget(fileMonitorTitleLabel, 0);
        fileMonitorToolbar->addWidget(m_startFileMonitorFsctlButton, 0);
        fileMonitorToolbar->addWidget(m_drainFileMonitorButton, 0);
        fileMonitorToolbar->addWidget(m_clearFileMonitorButton, 0);
        fileMonitorToolbar->addWidget(m_exportFileMonitorButton, 0);
        fileMonitorToolbar->addWidget(m_fileMonitorFsctlOnlyCheck, 0);
        fileMonitorToolbar->addStretch(1);
        fileMonitorToolbar->addWidget(m_fileMonitorStatusLabel, 0);
        ks::ui::NormalizeToolbarRow(fileMonitorToolbar);
        fileMonitorLayout->addLayout(fileMonitorToolbar, 0);

        m_fileMonitorTable = new ks::ui::TableActionTableView(fileMonitorFrame);
        ks::ui::SetTableActionBarMode(m_fileMonitorTable, ks::ui::TableActionBarMode::Compact);
        ks::ui::SetTableRowFilterBusinessOwnership(m_fileMonitorTable, ks::ui::TableRowFilterBusinessOwnership::ExclusiveSharedIdentity);
        m_fileMonitorModel = new FileMonitorEventModel(QStringList{
            kernelText("kernel.callback.intercept.file_monitor.header.time", QStringLiteral("时间")),
            QStringLiteral("PID"),
            kernelText("kernel.callback.intercept.file_monitor.header.process", QStringLiteral("进程")),
            kernelText("kernel.callback.intercept.file_monitor.header.path", QStringLiteral("文件路径")),
            kernelText("kernel.callback.intercept.file_monitor.header.fsctl", QStringLiteral("FSCTL 名称")),
            kernelText("kernel.callback.intercept.file_monitor.header.control_code", QStringLiteral("控制码")),
            kernelText("kernel.callback.intercept.file_monitor.header.status", QStringLiteral("状态码")),
            QStringLiteral("FileObject"),
            QStringLiteral("In"),
            QStringLiteral("Out")
            }, m_fileMonitorTable);
        m_fileMonitorProxy = new FileMonitorEventFilter(m_fileMonitorModel, m_fileMonitorTable);
        m_fileMonitorTable->setModel(m_fileMonitorProxy);
        ks::ui::InstallTableHeaderClickSorting(m_fileMonitorTable);
        m_fileMonitorTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_fileMonitorTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_fileMonitorTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_fileMonitorTable->setAlternatingRowColors(true);
        m_fileMonitorTable->setWordWrap(false);
        m_fileMonitorTable->verticalHeader()->setVisible(false);
        m_fileMonitorTable->horizontalHeader()->setResizeContentsPrecision(100);
        m_fileMonitorTable->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
        m_fileMonitorTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(FileMonitorColumn::Path), QHeaderView::Stretch);
        m_fileMonitorTable->setStyleSheet(QString(callbackRuleTableStyle()).replace(QStringLiteral("QTableWidget"), QStringLiteral("QTableView")));
        applyCallbackTableTransparency(m_fileMonitorTable);
        installCallbackTableCopyMenu(m_fileMonitorTable, static_cast<int>(FileMonitorColumn::Pid));
        fileMonitorLayout->addWidget(m_fileMonitorTable, 1);
        rootLayout->addWidget(fileMonitorFrame, 1);

        m_fileMonitorDrainTimer = new QTimer(m_hostPage);
        m_fileMonitorDrainTimer->setInterval(1500);
    ks::ui::BackgroundTaskRegistry::Policy taskPolicy_kernel_file_events;
    taskPolicy_kernel_file_events.canPause = false;
    taskPolicy_kernel_file_events.canChangeInterval = false;
    taskPolicy_kernel_file_events.minimumIntervalMs = 1;
    taskPolicy_kernel_file_events.restriction = QStringLiteral("事件队列必须随会话排空；请使用所属页面的停止入口。");
    ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("kernel.file_events"), QStringLiteral("文件监控事件排空"),
        QStringLiteral("事件采集"), m_fileMonitorDrainTimer, std::move(taskPolicy_kernel_file_events));

        mainSplitter->setStretchFactor(0, 3);
        mainSplitter->setStretchFactor(1, 7);
    }

    void initializeConnections()
    {
        if (m_globalEnabledCheck != nullptr)
        {
            connect(m_globalEnabledCheck, &QCheckBox::toggled, m_hostPage, [this](bool) {
                setDirtyState(true);
            });
        }

        connect(m_applyButton, &QPushButton::clicked, m_hostPage, [this]() {
            applyRulesToDriver();
        });
        connect(m_reloadStateButton, &QPushButton::clicked, m_hostPage, [this]() {
            reloadRuntimeState();
        });
        connect(m_importButton, &QPushButton::clicked, m_hostPage, [this]() {
            importConfigFromFile();
        });
        connect(m_exportButton, &QPushButton::clicked, m_hostPage, [this]() {
            exportConfigToFile();
        });

        connect(m_addGroupButton, &QPushButton::clicked, m_hostPage, [this]() {
            addGroupRow(0U);
        });
        connect(m_removeGroupButton, &QPushButton::clicked, m_hostPage, [this]() {
            removeCurrentGroup();
        });
        connect(m_renameGroupButton, &QPushButton::clicked, m_hostPage, [this]() {
            renameCurrentGroup();
        });
        connect(m_moveGroupUpButton, &QPushButton::clicked, m_hostPage, [this]() {
            moveCurrentGroup(-1);
        });
        connect(m_moveGroupDownButton, &QPushButton::clicked, m_hostPage, [this]() {
            moveCurrentGroup(1);
        });

        connect(m_addRuleButton, &QPushButton::clicked, m_hostPage, [this]() {
            addRuleToCurrentTab();
        });
        connect(m_removeRuleButton, &QPushButton::clicked, m_hostPage, [this]() {
            removeCurrentRule();
        });
        connect(m_moveRuleUpButton, &QPushButton::clicked, m_hostPage, [this]() {
            moveCurrentRule(-1);
        });
        connect(m_moveRuleDownButton, &QPushButton::clicked, m_hostPage, [this]() {
            moveCurrentRule(1);
        });

        connect(m_minifilterBypassAddButton, &QPushButton::clicked, m_hostPage, [this]() {
            addMinifilterBypassPidFromEdit();
        });
        connect(m_minifilterBypassRemoveButton, &QPushButton::clicked, m_hostPage, [this]() {
            removeCurrentMinifilterBypassPid();
        });
        connect(m_minifilterBypassApplyButton, &QPushButton::clicked, m_hostPage, [this]() {
            applyMinifilterBypassPidsToDriver();
        });
        connect(m_minifilterBypassClearButton, &QPushButton::clicked, m_hostPage, [this]() {
            clearMinifilterBypassPidsAndApply();
        });
        connect(m_minifilterBypassRefreshButton, &QPushButton::clicked, m_hostPage, [this]() {
            refreshMinifilterBypassPidsFromDriver();
        });

        connect(m_processProtectAddRuleButton, &QPushButton::clicked, m_hostPage, [this]() {
            addProcessProtectRuleFromInput();
        });
        connect(m_processProtectApplyPresetButton, &QPushButton::clicked, m_hostPage, [this]() {
            applyProcessProtectPresetToSelection();
        });
        connect(m_processProtectApplyKernelButton, &QPushButton::clicked, m_hostPage, [this]() {
            applyProcessProtectKernelPresetToSelection();
        });
        connect(m_processProtectRemoveRuleButton, &QPushButton::clicked, m_hostPage, [this]() {
            removeCurrentProcessProtectRule();
        });
        connect(m_processProtectTargetEdit, &QLineEdit::returnPressed, m_hostPage, [this]() {
            addProcessProtectRuleFromInput();
        });
        connect(m_processProtectTrustedAddButton, &QPushButton::clicked, m_hostPage, [this]() {
            addProcessProtectTrustedFromInput();
        });
        connect(m_processProtectTrustedRemoveButton, &QPushButton::clicked, m_hostPage, [this]() {
            removeCurrentProcessProtectTrusted();
        });
        connect(m_processProtectTrustedTargetEdit, &QLineEdit::returnPressed, m_hostPage, [this]() {
            addProcessProtectTrustedFromInput();
        });
        connect(m_processProtectApplyButton, &QPushButton::clicked, m_hostPage, [this]() {
            applyProcessProtectToDriver();
        });
        connect(m_processProtectRefreshButton, &QPushButton::clicked, m_hostPage, [this]() {
            refreshProcessProtectFromDriver();
        });
        connect(m_processProtectClearButton, &QPushButton::clicked, m_hostPage, [this]() {
            clearProcessProtectAndApply();
        });
        connect(m_minifilterBypassPidEdit, &QLineEdit::returnPressed, m_hostPage, [this]() {
            addMinifilterBypassPidFromEdit();
        });

        // 三个进程选择器旁的图标按钮：只把选中进程的 PID（保护页按匹配方式也可能是名称或路径）
        // 填入草稿或加入白名单表，不下发驱动。
        // 选择器输入框的回车不接任何动作：在补全弹层里按回车挑候选时，输入框会先收到这次回车，
        // 此时文字还是半截输入，接上动作会按错误内容填入或弹出提示。
        connect(m_minifilterBypassSelectorAddButton, &QPushButton::clicked, m_hostPage, [this]() {
            addMinifilterBypassPidFromSelector();
        });
        connect(m_processProtectTargetFillButton, &QPushButton::clicked, m_hostPage, [this]() {
            fillProcessProtectTargetFromSelector();
        });
        connect(m_processProtectTrustedFillButton, &QPushButton::clicked, m_hostPage, [this]() {
            fillProcessProtectTrustedFromSelector();
        });

        connect(m_groupTable, &QTableWidget::itemChanged, m_hostPage, [this](QTableWidgetItem*) {
            if (m_ignoreUiSignal)
            {
                return;
            }
            refreshRuleGroupComboOptions();
            setDirtyState(true);
        });

        connect(m_ruleTabWidget, &QTabWidget::currentChanged, m_hostPage, [this](int) {
            // 当前所有回调类型均已经接入规则表；切换 Tab 时保持工具按钮可用。
            scheduleRuleProjection();
        });

        connect(m_startFileMonitorFsctlButton, &QPushButton::clicked, m_hostPage, [this]() {
            startFileMonitorFsctlCapture();
        });
        connect(m_drainFileMonitorButton, &QPushButton::clicked, m_hostPage, [this]() {
            drainFileMonitorEvents();
        });
        connect(m_clearFileMonitorButton, &QPushButton::clicked, m_hostPage, [this]() {
            clearFileMonitorEvents();
        });
        connect(m_exportFileMonitorButton, &QPushButton::clicked, m_hostPage, [this]() {
            exportVisibleFileMonitorEvents();
        });
        connect(m_fileMonitorFsctlOnlyCheck, &QCheckBox::toggled, m_hostPage, [this](bool) {
            applyFileMonitorEventFilter();
        });
        connect(m_fileMonitorDrainTimer, &QTimer::timeout, m_hostPage, [this]() {
            drainFileMonitorEvents();
        });
    }

    QString resolveProcessNameForFileMonitor(const quint32 processId)
    {
        // resolveProcessNameForFileMonitor：
        // - 输入 processId：需要展示进程名的 PID；
        // - 处理：复用控制器自己的 PID→进程名缓存，交给文件级解析函数完成 Win32 查询；
        // - 返回：可直接填表的进程名文本。
        // 说明：仅供 UI 线程的单次、低频路径（白名单表）使用；文件监控 drain 的批量
        // 解析已经搬到后台线程，不再走这里。
        QHash<quint32, QString> names;
        return resolveFileMonitorProcessNameText(processId, names);
    }

    void startFileMonitorFsctlCapture()
    {
        if (m_controlOperation->isBusy()) return;
        struct Result { ksword::ark::IoResult startResult; unsigned long requestedMask = 0UL; };
        m_controlOperation->submitTransaction<int, Result>(0,
            [](int) {
                const ksword::ark::DriverClient driverClient;
                const auto beforeStatus = driverClient.queryFileMonitorStatus();
                Result result;
                result.requestedMask = KSWORD_ARK_FILE_MONITOR_OPERATION_FSCTL;
                if (beforeStatus.io.ok && (beforeStatus.runtimeFlags & KSWORD_ARK_FILE_MONITOR_RUNTIME_STARTED) != 0U)
                    result.requestedMask = beforeStatus.operationMask | KSWORD_ARK_FILE_MONITOR_OPERATION_FSCTL;
                result.startResult = driverClient.controlFileMonitor(KSWORD_ARK_FILE_MONITOR_ACTION_START,
                    result.requestedMask, beforeStatus.io.ok ? beforeStatus.processIdFilter : 0UL, 0UL);
                return result;
            },
            [this](const Result& result, std::uint64_t) {
                const auto& startResult = result.startResult;
                const auto requestedMask = result.requestedMask;
                if (!startResult.ok)
                {
                    const QString detailText = callbackRuleIoMessageText(QString::fromStdString(startResult.message));
                    m_fileMonitorStatusLabel->setText(kernelText("kernel.callback.intercept.file_monitor.status.start_failed", QStringLiteral("启动失败：error=%1")).arg(startResult.win32Error));
                    appendAppLog(kernelText("kernel.callback.intercept.file_monitor.log.start_failed", QStringLiteral("文件监控 FSCTL 启动失败：%1")).arg(detailText));
                    return true;
                }

                m_fileMonitorStatusLabel->setText(kernelText("kernel.callback.intercept.file_monitor.status.started", QStringLiteral("FSCTL 文件监控已启动，mask=0x%1"))
                    .arg(requestedMask, 8, 16, QChar('0')).toUpper());
                appendAppLog(kernelText("kernel.callback.intercept.file_monitor.log.started", QStringLiteral("文件监控 FSCTL 已启动：mask=0x%1"))
                    .arg(requestedMask, 8, 16, QChar('0')).toUpper());
                if (m_fileMonitorDrainTimer != nullptr && !m_fileMonitorDrainTimer->isActive())
                {
                    m_fileMonitorDrainTimer->start();
                }
                drainFileMonitorEvents();
                return true;
            }, [this](std::exception_ptr) { controlOperationFailed(); });
    }

    void drainFileMonitorEvents()
    {
        if (m_fileMonitorTable == nullptr)
        {
            return;
        }

        // 定时读取本身会消费驱动队列；菜单打开时必须在 drain IOCTL 前延后，
        // 否则 latest-wins 只能保留最后一个已消费批次。
        const QPointer<CallbackInterceptController> guardThis(this);
        if (ks::ui::DeferTableUiCommitIfContextMenuOpen(
            this,
            QStringLiteral("kernel-callback-file-monitor-drain"),
            { m_fileMonitorTable },
            [guardThis]()
            {
                if (!guardThis.isNull())
                {
                    guardThis->drainFileMonitorEvents();
                }
            }))
        {
            return;
        }

        // drain IOCTL 每次都要 CreateFileW + 同步 DeviceIoControl，单批还要为每个新 PID
        // 做一次 OpenProcess + QueryFullProcessImageNameW；1500ms 周期定时器直接在 UI
        // 线程跑会持续掉帧。这里只投递后台任务，UI 线程仅负责回投后的填表。
        if (m_fileMonitorDrainInFlight)
        {
            return;
        }
        m_fileMonitorDrainInFlight = true;

        QThreadPool::globalInstance()->start(
            [guardThis]()
            {
                QHash<quint32, QString> workerNameCache;
                FileMonitorDrainSnapshot snapshot;

                const ksword::ark::DriverClient driverClient;
                const ksword::ark::FileMonitorDrainResult drainResult = driverClient.drainFileMonitor(128UL, 0UL);
                snapshot.ioOk = drainResult.io.ok;
                snapshot.win32Error = drainResult.io.win32Error;
                snapshot.totalQueuedBeforeDrain = drainResult.totalQueuedBeforeDrain;
                snapshot.droppedCount = drainResult.droppedCount;
                if (snapshot.ioOk)
                {
                    snapshot.events.reserve(static_cast<qsizetype>(drainResult.events.size()));
                    for (const ksword::ark::FileMonitorEventRow& eventRow : drainResult.events)
                    {
                        FileMonitorPreparedEvent preparedEvent;
                        preparedEvent.eventRow = eventRow;
                        preparedEvent.processNameText =
                            resolveFileMonitorProcessNameText(eventRow.processId, workerNameCache);
                        snapshot.events.push_back(std::move(preparedEvent));
                    }
                }

                QCoreApplication* const appInstance = QCoreApplication::instance();
                if (appInstance == nullptr)
                {
                    return;
                }
                QMetaObject::invokeMethod(appInstance,
                    [guardThis, snapshot = std::move(snapshot)]() mutable
                    {
                        if (guardThis.isNull())
                        {
                            return;
                        }
                        guardThis->applyFileMonitorDrainSnapshot(std::move(snapshot));
                    });
            });
    }

    void applyFileMonitorDrainSnapshot(FileMonitorDrainSnapshot snapshot)
    {
        const QPointer<CallbackInterceptController> guard(this);
        auto pending = std::make_shared<FileMonitorDrainSnapshot>(std::move(snapshot));
        if (ks::ui::DeferItemViewUiCommitIfContextMenuOpen(this, QStringLiteral("callback-fsctl-accepted-batch"),
            {m_fileMonitorTable}, [guard, pending]() { if (guard) guard->applyFileMonitorDrainSnapshot(std::move(*pending)); })) return;
        snapshot = std::move(*pending);
        m_fileMonitorDrainInFlight = false;
        if (m_fileMonitorTable == nullptr || m_fileMonitorStatusLabel == nullptr)
        {
            return;
        }

        if (!snapshot.ioOk)
        {
            m_fileMonitorStatusLabel->setText(kernelText("kernel.callback.intercept.file_monitor.status.read_failed", QStringLiteral("读取失败：error=%1")).arg(snapshot.win32Error));
            return;
        }

        const auto acceptedCount = snapshot.events.size();
        m_fileMonitorModel->append(std::move(snapshot.events));
        m_fileMonitorStatusLabel->setText(
            kernelText("kernel.callback.intercept.file_monitor.status.drained", QStringLiteral("读取 %1 条，队列前=%2，丢弃=%3"))
            .arg(acceptedCount)
            .arg(snapshot.totalQueuedBeforeDrain)
            .arg(snapshot.droppedCount));
    }

    void applyFileMonitorEventFilter()
    {
        if (m_fileMonitorProxy != nullptr && m_fileMonitorFsctlOnlyCheck != nullptr)
            m_fileMonitorProxy->setFsctlOnly(m_fileMonitorFsctlOnlyCheck->isChecked());
    }

    void clearFileMonitorEvents()
    {
        if (m_fileMonitorTable != nullptr)
        {
            m_fileMonitorModel->clear();
        }
        if (m_fileMonitorStatusLabel != nullptr)
        {
            m_fileMonitorStatusLabel->setText(kernelText("kernel.callback.intercept.file_monitor.status.cleared", QStringLiteral("当前表格已清空")));
        }
    }

    void exportVisibleFileMonitorEvents()
    {
        if (m_fileMonitorTable == nullptr)
        {
            return;
        }

        const QString filePath = QFileDialog::getSaveFileName(
            m_hostPage,
            kernelText("kernel.callback.intercept.file_monitor.dialog.export_title", QStringLiteral("导出文件监控事件")),
            QStringLiteral("file_monitor_fsctl.tsv"),
            kernelText("kernel.callback.intercept.file_monitor.dialog.file_filter", QStringLiteral("TSV 文件 (*.tsv);;所有文件 (*.*)")));
        if (filePath.isEmpty())
        {
            return;
        }

        QFile outputFile(filePath);
        if (!outputFile.open(QIODevice::WriteOnly | QIODevice::Text | QIODevice::Truncate))
        {
            QMessageBox::warning(m_hostPage,
                kernelText("kernel.callback.intercept.file_monitor.dialog.title", QStringLiteral("文件监控")),
                kernelText("kernel.callback.intercept.file_monitor.status.export_failed", QStringLiteral("无法写入导出文件：%1")).arg(filePath));
            return;
        }

        QStringList lines;
        QStringList headerCells;
        for (int columnIndex = 0; columnIndex < m_fileMonitorTable->model()->columnCount(); ++columnIndex)
        {
            headerCells << m_fileMonitorTable->model()->headerData(columnIndex, Qt::Horizontal).toString();
        }
        lines << headerCells.join(QLatin1Char('\t'));

        for (int rowIndex = 0; rowIndex < m_fileMonitorTable->model()->rowCount(); ++rowIndex)
        {
            if (m_fileMonitorTable->isRowHidden(rowIndex))
            {
                continue;
            }
            QStringList rowCells;
            for (int columnIndex = 0; columnIndex < m_fileMonitorTable->model()->columnCount(); ++columnIndex)
            {
                QString cellText = m_fileMonitorTable->model()->index(rowIndex, columnIndex).data().toString();
                cellText.replace(QLatin1Char('\t'), QLatin1Char(' '));
                cellText.replace(QLatin1Char('\n'), QLatin1Char(' '));
                cellText.replace(QLatin1Char('\r'), QLatin1Char(' '));
                rowCells << cellText;
            }
            lines << rowCells.join(QLatin1Char('\t'));
        }

        outputFile.write(lines.join(QLatin1Char('\n')).toUtf8());
        outputFile.write("\n");
        m_fileMonitorStatusLabel->setText(kernelText("kernel.callback.intercept.file_monitor.status.exported", QStringLiteral("已导出：%1")).arg(filePath));
    }

    // createProcessPickerRow：
    // - 作用：搭一行“进程选择器 + 图标按钮”，供受保护目标、信任项和 Minifilter 白名单三处共用；
    // - 调用方式：建对应页面控件时调用，返回的行布局由调用方放进自己的分区；
    //   按钮的点击动作由 initializeConnections 统一连接；
    // - 入参 parentWidget：新控件的父对象；
    // - 入参 leadingLabel：可选的行首标签，nullptr 表示这一行不放标签；
    // - 入参 placeholderText：选择器输入框的占位文字；
    // - 入参 buttonToolTip：图标按钮的悬停释义；
    // - 出参 selectorOut / buttonOut：写出新建的选择器与按钮，可为 nullptr；
    // - 返回：已统一控件高度的行布局。
    QHBoxLayout* createProcessPickerRow(
        QWidget* parentWidget,
        QLabel* leadingLabel,
        const QString& placeholderText,
        const QString& buttonToolTip,
        ks::ui::ProcessSelector** selectorOut,
        QPushButton** buttonOut)
    {
        auto* pickerRow = new QHBoxLayout(); // pickerRow：选择器占满剩余宽度，图标按钮固定在右侧。
        pickerRow->setContentsMargins(0, 0, 0, 0);

        // 选择器：首次显示时后台载入进程候选，也可以直接输入 PID 或进程名。
        auto* selector = new ks::ui::ProcessSelector(parentWidget); // selector：本行的进程选择器。
        if (QComboBox* const selectorCombo = selector->comboBox())
        {
            if (selectorCombo->lineEdit() != nullptr)
            {
                selectorCombo->lineEdit()->setPlaceholderText(placeholderText);
            }
        }

        // 图标按钮：沿用页面已有的加号图标，紧凑尺寸并配释义；行规整后保持方形。
        auto* pickButton = new QPushButton(QIcon(QStringLiteral(":/Icon/plus.svg")), QString(), parentWidget); // pickButton：填入或加入动作。
        pickButton->setToolTip(buttonToolTip);
        KswordTheme::ApplyCompactIconButtonMetrics(pickButton);

        // 组装：可选标签 → 选择器 → 按钮；选择器自带的刷新按钮已在它内部，这里不再加第二个。
        if (leadingLabel != nullptr)
        {
            pickerRow->addWidget(leadingLabel, 0);
        }
        pickerRow->addWidget(selector, 1);
        pickerRow->addWidget(pickButton, 0);
        ks::ui::NormalizeToolbarRow(pickerRow);

        if (selectorOut != nullptr)
        {
            *selectorOut = selector;
        }
        if (buttonOut != nullptr)
        {
            *buttonOut = pickButton;
        }
        return pickerRow;
    }

    void createMinifilterBypassPidTab(QWidget* parentWidget)
    {
        // 输入：父 TabWidget；处理：创建 PID 白名单输入区、表格和状态栏；
        // 返回：无，控件指针保存在成员变量中供按钮槽函数使用。
        if (m_ruleTabWidget == nullptr)
        {
            return;
        }

        auto* tabPage = new QWidget(parentWidget);
        m_minifilterBypassPage = tabPage;
        auto* tabLayout = new QVBoxLayout(tabPage);
        tabLayout->setContentsMargins(8, 8, 8, 8);
        tabLayout->setSpacing(8);

        auto* hintLabel = new QLabel(
            kernelText("kernel.callback.intercept.minifilter.hint", QStringLiteral("白名单 PID 的文件系统请求会在 minifilter 入口直接放行，跳过回调规则、重定向和文件监控采集。")),
            tabPage);
        hintLabel->setWordWrap(true);
        hintLabel->setStyleSheet(QStringLiteral("color:%1;").arg(KswordTheme::TextSecondaryHex()));
        tabLayout->addWidget(hintLabel, 0);

        auto* inputLayout = new QHBoxLayout();
        inputLayout->setContentsMargins(0, 0, 0, 0);
        inputLayout->setSpacing(6);

        auto* pidLabel = new QLabel(kernelText("kernel.callback.intercept.minifilter.pid_allowlist", QStringLiteral("PID 白名单")), tabPage);
        pidLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextPrimaryHex()));
        m_minifilterBypassPidEdit = new QLineEdit(tabPage);
        // 逐页引导目标：PID 白名单输入框。
        m_minifilterBypassPidEdit->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_bypass_pid"));
        m_minifilterBypassPidEdit->setPlaceholderText(kernelText("kernel.callback.intercept.minifilter.input_placeholder", QStringLiteral("输入 PID，支持 1234 / 0x4D2；多个 PID 用空格、逗号或换行分隔")));
        applyRuleLineEditStyle(m_minifilterBypassPidEdit);
        m_minifilterBypassAddButton = new QPushButton(kernelText("kernel.callback.intercept.minifilter.add", QStringLiteral("添加")), tabPage);
        m_minifilterBypassRemoveButton = new QPushButton(kernelText("kernel.callback.intercept.minifilter.remove_selected", QStringLiteral("移除选中")), tabPage);
        m_minifilterBypassApplyButton = new QPushButton(kernelText("kernel.callback.intercept.minifilter.apply", QStringLiteral("应用到驱动")), tabPage);
        // 逐页引导目标：PID 白名单应用到驱动按钮。
        m_minifilterBypassApplyButton->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_bypass_apply"));
        m_minifilterBypassClearButton = new QPushButton(kernelText("kernel.callback.intercept.minifilter.clear_apply", QStringLiteral("清空并应用")), tabPage);
        m_minifilterBypassRefreshButton = new QPushButton(kernelText("kernel.callback.intercept.minifilter.refresh", QStringLiteral("从驱动刷新")), tabPage);

        inputLayout->addWidget(pidLabel, 0);
        inputLayout->addWidget(m_minifilterBypassPidEdit, 1);
        inputLayout->addWidget(m_minifilterBypassAddButton, 0);
        inputLayout->addWidget(m_minifilterBypassRemoveButton, 0);
        inputLayout->addWidget(m_minifilterBypassApplyButton, 0);
        inputLayout->addWidget(m_minifilterBypassClearButton, 0);
        inputLayout->addWidget(m_minifilterBypassRefreshButton, 0);
        ks::ui::NormalizeToolbarRow(inputLayout);
        tabLayout->addLayout(inputLayout, 0);

        // 第二行：从进程列表挑一个进程，点“+”直接加入下方白名单表；
        // 上一行的输入框保留，用于一次粘贴多个 PID。两行都只改草稿，仍需“应用到驱动”。
        auto* pickerLabel = new QLabel(
            kernelText("kernel.callback.intercept.minifilter.picker_label", QStringLiteral("选择进程")),
            tabPage); // pickerLabel：第二行行首标签，样式与“PID 白名单”一致。
        pickerLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextPrimaryHex()));
        QHBoxLayout* const pickerLayout = createProcessPickerRow(
            tabPage,
            pickerLabel,
            kernelText("kernel.callback.intercept.minifilter.picker_placeholder", QStringLiteral("选择进程或输入 PID")),
            kernelText("kernel.callback.intercept.minifilter.picker_add_tooltip", QStringLiteral("把选中进程的 PID 加入白名单")),
            &m_minifilterBypassProcessSelector,
            &m_minifilterBypassSelectorAddButton); // pickerLayout：选择器 + 加入按钮所在的行。
        tabLayout->addLayout(pickerLayout, 0);

        m_minifilterBypassPidTable = new ks::ui::VisibleTableWidget(tabPage);
        // PID 白名单是待应用配置，不需要冻结或快照比较。
        ks::ui::SetTableActionBarMode(m_minifilterBypassPidTable, ks::ui::TableActionBarMode::None);
        m_minifilterBypassPidTable->setColumnCount(static_cast<int>(MinifilterBypassPidColumn::Count));
        m_minifilterBypassPidTable->setHorizontalHeaderLabels(QStringList{
            QStringLiteral("PID"),
            kernelText("kernel.callback.intercept.minifilter.header.process", QStringLiteral("进程"))
            });
        m_minifilterBypassPidTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_minifilterBypassPidTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_minifilterBypassPidTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_minifilterBypassPidTable->setSortingEnabled(false);
        m_minifilterBypassPidTable->setWordWrap(false);
        m_minifilterBypassPidTable->verticalHeader()->setVisible(false);
        m_minifilterBypassPidTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(MinifilterBypassPidColumn::Pid), QHeaderView::ResizeToContents);
        m_minifilterBypassPidTable->horizontalHeader()->setSectionResizeMode(static_cast<int>(MinifilterBypassPidColumn::Process), QHeaderView::Stretch);
        m_minifilterBypassPidTable->setStyleSheet(callbackRuleTableStyle());
        applyCallbackTableTransparency(m_minifilterBypassPidTable);
        installCallbackTableCopyMenu(m_minifilterBypassPidTable, static_cast<int>(MinifilterBypassPidColumn::Pid));
        tabLayout->addWidget(m_minifilterBypassPidTable, 1);

        m_minifilterBypassStatusLabel = new QLabel(kernelText("kernel.callback.intercept.minifilter.status.not_refreshed", QStringLiteral("尚未从驱动刷新；编辑后点击“应用到驱动”生效。")), tabPage);
        m_minifilterBypassStatusLabel->setStyleSheet(QStringLiteral("color:%1;").arg(KswordTheme::TextSecondaryHex()));
        tabLayout->addWidget(m_minifilterBypassStatusLabel, 0);

        ksword::kernel_navigation::addTab(m_ruleTabWidget, tabPage, "audit.intercept.bypass");
    }

    QList<quint32> parseMinifilterBypassPidText(const QString& rawText, QString* errorTextOut) const
    {
        // 输入：用户输入的 PID 字符串；处理：按空白/逗号/分号拆分并支持 0x 十六进制；
        // 返回：去重后的 PID 列表，失败时返回空列表并写入 errorTextOut。
        QList<quint32> pidList;
        QString normalizedText = rawText;
        normalizedText.replace(QLatin1Char(','), QLatin1Char(' '));
        normalizedText.replace(QLatin1Char(';'), QLatin1Char(' '));
        normalizedText.replace(QLatin1Char('\n'), QLatin1Char(' '));
        normalizedText.replace(QLatin1Char('\r'), QLatin1Char(' '));
        normalizedText.replace(QLatin1Char('\t'), QLatin1Char(' '));

        const QStringList tokenList = normalizedText.split(QLatin1Char(' '), Qt::SkipEmptyParts);
        if (tokenList.isEmpty())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.minifilter.error.empty", QStringLiteral("请输入至少一个 PID。"));
            }
            return {};
        }

        for (const QString& tokenText : tokenList)
        {
            quint32 processId = 0U;
            if (!parseUnsignedText(tokenText, &processId) || processId == 0U)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.minifilter.error.invalid_pid", QStringLiteral("PID 无效：%1")).arg(tokenText);
                }
                return {};
            }
            if (!pidList.contains(processId))
            {
                pidList.append(processId);
            }
        }
        return pidList;
    }

    int findMinifilterBypassPidRow(const quint32 processId) const
    {
        // 输入：目标 PID；处理：扫描白名单表格 PID 列的 UserRole/文本；
        // 返回：命中的行号，未命中返回 -1。
        if (m_minifilterBypassPidTable == nullptr)
        {
            return -1;
        }

        for (int rowIndex = 0; rowIndex < m_minifilterBypassPidTable->rowCount(); ++rowIndex)
        {
            const QTableWidgetItem* pidItem =
                m_minifilterBypassPidTable->item(rowIndex, static_cast<int>(MinifilterBypassPidColumn::Pid));
            if (pidItem != nullptr && static_cast<quint32>(pidItem->data(Qt::UserRole).toUInt()) == processId)
            {
                return rowIndex;
            }
        }
        return -1;
    }

    bool appendMinifilterBypassPidRow(const quint32 processId)
    {
        // 输入：一个有效 PID；处理：跳过重复项并追加 PID/进程名只读行；
        // 返回：成功追加返回 true，重复或超限返回 false。
        if (m_minifilterBypassPidTable == nullptr ||
            processId == 0U ||
            findMinifilterBypassPidRow(processId) >= 0)
        {
            return false;
        }
        if (m_minifilterBypassPidTable->rowCount() >= static_cast<int>(KSWORD_ARK_MINIFILTER_BYPASS_PID_MAX_COUNT))
        {
            return false;
        }

        const int rowIndex = m_minifilterBypassPidTable->rowCount();
        m_minifilterBypassPidTable->insertRow(rowIndex);
        QTableWidgetItem* pidItem = makeReadOnlyItem(QString::number(processId));
        pidItem->setData(Qt::UserRole, processId);
        m_minifilterBypassPidTable->setItem(rowIndex, static_cast<int>(MinifilterBypassPidColumn::Pid), pidItem);
        m_minifilterBypassPidTable->setItem(
            rowIndex,
            static_cast<int>(MinifilterBypassPidColumn::Process),
            makeReadOnlyItem(resolveProcessNameForFileMonitor(processId)));
        return true;
    }

    void addMinifilterBypassPidFromEdit()
    {
        // 输入：PID 输入框文本；处理：解析并追加到本地白名单表；
        // 返回：无；错误通过状态栏和弹窗提示。
        if (m_minifilterBypassPidEdit == nullptr)
        {
            return;
        }

        QString errorText;
        const QList<quint32> pidList = parseMinifilterBypassPidText(m_minifilterBypassPidEdit->text(), &errorText);
        if (!errorText.isEmpty())
        {
            if (m_minifilterBypassStatusLabel != nullptr)
            {
                m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.add_failed", QStringLiteral("添加失败：%1")).arg(errorText));
            }
            QMessageBox::warning(m_hostPage, kernelText("kernel.callback.intercept.minifilter.title", QStringLiteral("Minifilter PID 放行")), errorText);
            return;
        }

        int addedCount = 0;
        for (const quint32 processId : pidList)
        {
            if (appendMinifilterBypassPidRow(processId))
            {
                ++addedCount;
            }
        }

        if (m_minifilterBypassPidTable != nullptr &&
            m_minifilterBypassPidTable->rowCount() >= static_cast<int>(KSWORD_ARK_MINIFILTER_BYPASS_PID_MAX_COUNT) &&
            addedCount < static_cast<int>(pidList.size()))
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.minifilter.title", QStringLiteral("Minifilter PID 放行")),
                kernelText("kernel.callback.intercept.minifilter.warning.limit", QStringLiteral("白名单最多 %1 个 PID，超出的项目未添加。"))
                .arg(KSWORD_ARK_MINIFILTER_BYPASS_PID_MAX_COUNT));
        }

        if (addedCount > 0)
        {
            m_minifilterBypassPidEdit->clear();
        }
        if (m_minifilterBypassStatusLabel != nullptr)
        {
            m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.added", QStringLiteral("已添加 %1 个 PID；点击“应用到驱动”后生效。")).arg(addedCount));
        }
    }

    // addMinifilterBypassPidFromSelector：
    // - 作用：把进程选择器里选中的进程 PID 追加到本地白名单表（草稿），重复的 PID 不再追加；
    // - 调用方式：白名单第二行的“+”按钮点击时调用；
    // - 入参：无，PID 在点击时从选择器读取一次；
    // - 返回：无；结果写到状态栏，无法确定进程或超出上限时弹窗提示；不下发驱动。
    void addMinifilterBypassPidFromSelector()
    {
        if (m_minifilterBypassProcessSelector == nullptr || m_minifilterBypassPidTable == nullptr)
        {
            return;
        }

        // 1) 解析选择器：选中候选、纯数字或唯一同名进程才算确定，其它情况沿用“添加失败”的提示路径。
        const quint32 processId = static_cast<quint32>(m_minifilterBypassProcessSelector->resolvedSinglePid()); // processId：本次要加入的 PID，0 表示无法确定。
        if (processId == 0U)
        {
            const QString errorText = kernelText(
                "kernel.callback.intercept.minifilter.error.no_process",
                QStringLiteral("没有选中进程。请先选择一个进程，或输入一个 PID。")); // errorText：无法确定进程时的提示。
            if (m_minifilterBypassStatusLabel != nullptr)
            {
                m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.add_failed", QStringLiteral("添加失败：%1")).arg(errorText));
            }
            QMessageBox::warning(m_hostPage, kernelText("kernel.callback.intercept.minifilter.title", QStringLiteral("Minifilter PID 放行")), errorText);
            return;
        }

        // 2) 去重：表里已有这个 PID 时只提示，不改表格。
        if (findMinifilterBypassPidRow(processId) >= 0)
        {
            if (m_minifilterBypassStatusLabel != nullptr)
            {
                m_minifilterBypassStatusLabel->setText(
                    kernelText("kernel.callback.intercept.minifilter.status.already_listed", QStringLiteral("PID %1 已在白名单中。"))
                        .arg(processId));
            }
            return;
        }

        // 3) 上限：与输入框添加共用同一条上限提示。
        if (m_minifilterBypassPidTable->rowCount() >= static_cast<int>(KSWORD_ARK_MINIFILTER_BYPASS_PID_MAX_COUNT))
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.minifilter.title", QStringLiteral("Minifilter PID 放行")),
                kernelText("kernel.callback.intercept.minifilter.warning.limit", QStringLiteral("白名单最多 %1 个 PID，超出的项目未添加。"))
                .arg(KSWORD_ARK_MINIFILTER_BYPASS_PID_MAX_COUNT));
            return;
        }

        // 4) 追加：复用表格追加函数（同样会写入进程名列），状态栏沿用输入框添加的文案。
        const int addedCount = appendMinifilterBypassPidRow(processId) ? 1 : 0; // addedCount：实际追加的行数。
        if (m_minifilterBypassStatusLabel != nullptr)
        {
            m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.added", QStringLiteral("已添加 %1 个 PID；点击“应用到驱动”后生效。")).arg(addedCount));
        }
    }

    void removeCurrentMinifilterBypassPid()
    {
        // 输入：当前表格选择；处理：删除选中行；
        // 返回：无；删除只影响 UI，需用户点击应用下发。
        if (m_minifilterBypassPidTable == nullptr)
        {
            return;
        }

        const int rowIndex = m_minifilterBypassPidTable->currentRow();
        if (rowIndex < 0)
        {
            return;
        }

        m_minifilterBypassPidTable->removeRow(rowIndex);
        if (m_minifilterBypassStatusLabel != nullptr)
        {
            m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.removed", QStringLiteral("已移除选中 PID；点击“应用到驱动”后生效。")));
        }
    }

    std::vector<std::uint32_t> collectMinifilterBypassPidsFromUi() const
    {
        // 输入：当前白名单表格；处理：按行读取 PID 并跳过无效/重复项；
        // 返回：用于 ArkDriverClient 下发的 std::vector PID 列表。
        std::vector<std::uint32_t> processIds;
        if (m_minifilterBypassPidTable == nullptr)
        {
            return processIds;
        }

        for (int rowIndex = 0; rowIndex < m_minifilterBypassPidTable->rowCount(); ++rowIndex)
        {
            const QTableWidgetItem* pidItem =
                m_minifilterBypassPidTable->item(rowIndex, static_cast<int>(MinifilterBypassPidColumn::Pid));
            const quint32 processId = pidItem != nullptr
                ? static_cast<quint32>(pidItem->data(Qt::UserRole).toUInt())
                : 0U;
            if (processId == 0U)
            {
                continue;
            }
            if (std::find(processIds.cbegin(), processIds.cend(), static_cast<std::uint32_t>(processId)) == processIds.cend())
            {
                processIds.push_back(static_cast<std::uint32_t>(processId));
            }
        }
        return processIds;
    }

    void populateMinifilterBypassPids(const std::vector<std::uint32_t>& processIds)
    {
        // 输入：驱动返回或本地整理后的 PID 列表；处理：重建表格；
        // 返回：无，表格内容变为 PID 快照。
        if (m_minifilterBypassPidTable == nullptr)
        {
            return;
        }

        m_minifilterBypassPidTable->setRowCount(0);
        for (const std::uint32_t processId : processIds)
        {
            appendMinifilterBypassPidRow(static_cast<quint32>(processId));
        }
    }

    void applyMinifilterBypassPidsToDriver()
    {
        if (m_controlOperation->isBusy()) return;
        const auto processIds = collectMinifilterBypassPidsFromUi();
        m_controlOperation->submitTransaction<std::vector<std::uint32_t>, ksword::ark::IoResult>(processIds,
            [](const std::vector<std::uint32_t>& ids) {
                const ksword::ark::DriverClient driverClient;
                return driverClient.setMinifilterBypassPids(ids);
            },
            [this, processIds](const ksword::ark::IoResult& ioResult, std::uint64_t) {
                if (!ioResult.ok)
                {
                    const QString detailText = callbackRuleIoMessageText(QString::fromStdString(ioResult.message));
                    if (m_minifilterBypassStatusLabel != nullptr)
                    {
                        m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.apply_failed", QStringLiteral("应用失败：error=%1")).arg(ioResult.win32Error));
                    }
                    appendAppLog(kernelText("kernel.callback.intercept.minifilter.log.apply_failed", QStringLiteral("Minifilter PID 放行应用失败：error=%1，detail=%2"))
                        .arg(ioResult.win32Error)
                        .arg(detailText));
                    QMessageBox::warning(
                        m_hostPage,
                        kernelText("kernel.callback.intercept.minifilter.title", QStringLiteral("Minifilter PID 放行")),
                        kernelText("kernel.callback.intercept.minifilter.error.apply_to_driver", QStringLiteral("应用到驱动失败，error=%1。")).arg(ioResult.win32Error));
                    return true;
                }

                if (m_minifilterBypassStatusLabel != nullptr)
                {
                    m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.applied", QStringLiteral("已应用到驱动：%1 个 PID。")).arg(static_cast<qulonglong>(processIds.size())));
                }
                appendAppLog(kernelText("kernel.callback.intercept.minifilter.log.applied", QStringLiteral("Minifilter PID 放行已应用：count=%1。")).arg(static_cast<qulonglong>(processIds.size())));
                return true;
            }, [this](std::exception_ptr) { controlOperationFailed(); });
    }

    void clearMinifilterBypassPidsAndApply()
    {
        if (m_controlOperation->isBusy()) return;
        // 输入：无；处理：清空 UI 表格并立即向驱动下发空白名单；
        // 返回：无，失败时驱动状态可能仍保持原白名单。
        if (m_minifilterBypassPidTable != nullptr)
        {
            m_minifilterBypassPidTable->setRowCount(0);
        }
        applyMinifilterBypassPidsToDriver();
    }

    void refreshMinifilterBypassPidsFromDriver()
    {
        if (m_controlOperation->isBusy()) return;
        // Share the write admission/busy gate: a manual read cannot race a
        // later accepted write or replace its post-write receipt.
        m_controlOperation->submit<int, ksword::ark::MinifilterBypassPidResult>(0,
            [](int, const ks::ui::AsyncOperationToken&) {
                const ksword::ark::DriverClient driverClient;
                return driverClient.queryMinifilterBypassPids();
            },
            [this](const ksword::ark::MinifilterBypassPidResult& queryResult, std::uint64_t) {
                presentMinifilterBypassPidsResult(queryResult);
                return true;
            }, [this](std::exception_ptr) { controlOperationFailed(); });
    }

    void presentMinifilterBypassPidsResult(const ksword::ark::MinifilterBypassPidResult& queryResult)
    {
        // Native failure retains the local draft, as before.
        if (!queryResult.io.ok)
        {
            const QString detailText = callbackRuleIoMessageText(QString::fromStdString(queryResult.io.message));
            if (m_minifilterBypassStatusLabel != nullptr)
            {
                m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.refresh_failed", QStringLiteral("刷新失败：error=%1")).arg(queryResult.io.win32Error));
            }
            appendAppLog(kernelText("kernel.callback.intercept.minifilter.log.refresh_failed", QStringLiteral("Minifilter PID 放行刷新失败：error=%1，detail=%2"))
                .arg(queryResult.io.win32Error)
                .arg(detailText));
            return;
        }

        const unsigned long safeCount = std::min<unsigned long>(
            queryResult.response.pidCount,
            KSWORD_ARK_MINIFILTER_BYPASS_PID_MAX_COUNT);
        std::vector<std::uint32_t> processIds;
        processIds.reserve(static_cast<std::size_t>(safeCount));
        for (unsigned long pidIndex = 0UL; pidIndex < safeCount; ++pidIndex)
        {
            const unsigned long processId = queryResult.response.processIds[pidIndex];
            if (processId != 0UL)
            {
                processIds.push_back(static_cast<std::uint32_t>(processId));
            }
        }

        populateMinifilterBypassPids(processIds);
        if (m_minifilterBypassStatusLabel != nullptr)
        {
            m_minifilterBypassStatusLabel->setText(kernelText("kernel.callback.intercept.minifilter.status.refreshed", QStringLiteral("已从驱动刷新：%1 个 PID。")).arg(static_cast<qulonglong>(processIds.size())));
        }
        appendAppLog(kernelText("kernel.callback.intercept.minifilter.log.refreshed", QStringLiteral("Minifilter PID 放行已刷新：count=%1。")).arg(static_cast<qulonglong>(processIds.size())));
    }

    void createProcessProtectTab(QWidget* parentWidget)
    {
        // 用途：创建“进程保护”页（参数工作区：左侧参数分区 + 固定动作栏，右侧规则表/信任表/状态）。
        // 调用方式：initializeUi 构建驱动回调 Tab 时调用一次。
        // 输入：父 TabWidget；
        // 处理：参数分区交给 CallbackInterceptProcessProtectPage 构建，本函数创建结果区并登记导航；
        // 返回：无，控件指针保存在成员变量中供按钮槽函数使用。
        if (m_ruleTabWidget == nullptr)
        {
            return;
        }

        auto* tabPage = new QWidget(parentWidget);
        m_processProtectPage = tabPage;
        auto* tabLayout = new QVBoxLayout(tabPage);
        tabLayout->setContentsMargins(0, 0, 0, 0);
        auto* workspace = new ks::ui::ParameterWorkspace(tabPage, 460); // 保护参数滚动，规则与信任结果同时保留。
        tabLayout->addWidget(workspace);

        // 1) 参数区（全局开关、保护目标、内核 PP 层、信任白名单与固定动作栏）由独立模块构建；
        //    控制器只取回控件句柄，按钮槽函数、规则表与驱动通信仍由本类负责。
        ksword::callback_intercept::ProcessProtectParameterHooks parameterHooks;
        parameterHooks.kernelProtectionText = [](const quint32 protectionByte) {
            return processProtectKernelProtectionText(protectionByte);
        };
        parameterHooks.styleLineEdit = [](QLineEdit* const lineEdit) {
            applyRuleLineEditStyle(lineEdit);
        };
        // 保护目标与信任发起方下方的选择器行沿用 createProcessPickerRow，与 Minifilter 白名单同一实现；
        // 这两行不放行首标签（标签由参数表单提供），“+”按钮的动作在 initializeConnections 统一连接。
        parameterHooks.createProcessPickerRow = [this](
            QWidget* const pickerParent,
            const QString& placeholderText,
            const QString& buttonToolTip,
            ks::ui::ProcessSelector** const selectorOut,
            QPushButton** const buttonOut) {
            return createProcessPickerRow(
                pickerParent,
                nullptr,
                placeholderText,
                buttonToolTip,
                selectorOut,
                buttonOut);
        };
        m_processProtectParameters = ksword::callback_intercept::BuildProcessProtectParameters(
            workspace, tabPage, parameterHooks);

        // 2) 原有成员指针继续指向同一批控件，提交、刷新与配置回填路径保持不变。
        const ksword::callback_intercept::ProcessProtectParameterWidgets& parameters = m_processProtectParameters;
        m_processProtectEnabledCheck = parameters.enabledCheck;
        m_processProtectLogCheck = parameters.logCheck;
        m_processProtectTrustSystemCheck = parameters.trustSystemCheck;
        m_processProtectTrustPeersCheck = parameters.trustPeersCheck;
        m_processProtectKernelCheck = parameters.kernelCheck;
        m_processProtectSelfHealCheck = parameters.selfHealCheck;
        m_processProtectScanIntervalSpin = parameters.scanIntervalSpin;
        m_processProtectKindCombo = parameters.kindCombo;
        m_processProtectTargetEdit = parameters.targetEdit;
        m_processProtectTargetSelector = parameters.targetSelector;
        m_processProtectTargetFillButton = parameters.targetFillButton;
        m_processProtectPresetCombo = parameters.presetCombo;
        m_processProtectAccessMaskEditor = parameters.accessMaskEditor;
        m_processProtectThreadsCheck = parameters.threadsCheck;
        m_processProtectRuleNameEdit = parameters.ruleNameEdit;
        m_processProtectAddRuleButton = parameters.addRuleButton;
        m_processProtectKernelCombo = parameters.kernelCombo;
        m_processProtectApplyOnCreateCheck = parameters.applyOnCreateCheck;
        m_processProtectSelfHealRuleCheck = parameters.selfHealRuleCheck;
        m_processProtectClearDebugPortCheck = parameters.clearDebugPortCheck;
        m_processProtectApplyKernelButton = parameters.applyKernelButton;
        m_processProtectTrustedKindCombo = parameters.trustedKindCombo;
        m_processProtectTrustedTargetEdit = parameters.trustedTargetEdit;
        m_processProtectTrustedSelector = parameters.trustedSelector;
        m_processProtectTrustedFillButton = parameters.trustedFillButton;
        m_processProtectTrustedAddButton = parameters.trustedAddButton;
        m_processProtectApplyButton = parameters.applyButton;
        m_processProtectRefreshButton = parameters.refreshButton;
        m_processProtectClearButton = parameters.clearButton;

        // 3) 只对选中规则生效的动作紧邻结果表：套用当前权限勾选、移除选中规则。
        m_processProtectApplyPresetButton = new QPushButton(
            kernelText("kernel.callback.intercept.process_protect.apply_preset", QStringLiteral("套用到选中")), tabPage);
        m_processProtectApplyPresetButton->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.ux.apply_preset_tip",
                QStringLiteral("把拦截的权限和线程选项写入选中规则")));
        m_processProtectRemoveRuleButton = new QPushButton(
            kernelText("kernel.callback.intercept.process_protect.remove_rule", QStringLiteral("移除选中")), tabPage);
        m_processProtectRemoveRuleButton->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.ux.remove_rule_tip",
                QStringLiteral("从规则表删除选中规则，应用到驱动后生效")));
        auto* ruleActions = new QHBoxLayout; // 只对选中规则生效的动作紧邻结果表。
        ruleActions->addWidget(m_processProtectApplyPresetButton);
        ruleActions->addWidget(m_processProtectRemoveRuleButton);
        ruleActions->addStretch();
        ks::ui::NormalizeToolbarRow(ruleActions);
        workspace->results()->addLayout(ruleActions);

        // 4) 结果区第一张表：当前草稿中的保护规则（勾选列可直接启停）。
        m_processProtectRuleTable = new ks::ui::VisibleTableWidget(tabPage);
        // 逐页引导目标：进程保护规则表。
        m_processProtectRuleTable->setProperty("ks_tour_target", QStringLiteral("ks_callback_intercept_protect_rules"));
        // 保护规则属于编辑配置，保留页面应用/刷新动作。
        ks::ui::SetTableActionBarMode(m_processProtectRuleTable, ks::ui::TableActionBarMode::None);
        m_processProtectRuleTable->setColumnCount(static_cast<int>(ProcessProtectRuleColumn::Count));
        m_processProtectRuleTable->setHorizontalHeaderLabels(QStringList{
            kernelText("kernel.callback.intercept.process_protect.header.enabled", QStringLiteral("启用")),
            kernelText("kernel.callback.intercept.process_protect.header.kind", QStringLiteral("匹配方式")),
            kernelText("kernel.callback.intercept.process_protect.header.target", QStringLiteral("受保护目标")),
            kernelText("kernel.callback.intercept.process_protect.header.access", QStringLiteral("拦截的权限")),
            kernelText("kernel.callback.intercept.process_protect.header.threads", QStringLiteral("含线程")),
            kernelText("kernel.callback.intercept.process_protect.header.kernel", QStringLiteral("内核保护")),
            kernelText("kernel.callback.intercept.process_protect.header.guard", QStringLiteral("守护")),
            kernelText("kernel.callback.intercept.process_protect.header.rule_name", QStringLiteral("规则名")),
            kernelText("kernel.callback.intercept.process_protect.header.hits", QStringLiteral("削权次数")),
            kernelText("kernel.callback.intercept.process_protect.header.kernel_hits", QStringLiteral("施加次数"))
            });
        m_processProtectRuleTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_processProtectRuleTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_processProtectRuleTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_processProtectRuleTable->setSortingEnabled(false);
        m_processProtectRuleTable->setWordWrap(false);
        m_processProtectRuleTable->verticalHeader()->setVisible(false);
        m_processProtectRuleTable->setAlternatingRowColors(true);
        {
            QHeaderView* ruleHeader = m_processProtectRuleTable->horizontalHeader();
            ruleHeader->setSectionResizeMode(QHeaderView::Interactive);
            ruleHeader->setStretchLastSection(false);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::Enabled), 48);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::Kind), 86);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::Target), 280);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::AccessMask), 280);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::ProtectThreads), 62);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::KernelProtection), 168);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::Guard), 190);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::RuleName), 130);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::HitCount), 76);
            m_processProtectRuleTable->setColumnWidth(static_cast<int>(ProcessProtectRuleColumn::KernelApplyCount), 76);
        }
        m_processProtectRuleTable->setStyleSheet(callbackRuleTableStyle());
        applyCallbackTableTransparency(m_processProtectRuleTable);
        installCallbackTableCopyMenu(m_processProtectRuleTable, -1);
        workspace->results()->addWidget(m_processProtectRuleTable, 3);

        auto* trustedLabel = new QLabel(
            kernelText("kernel.callback.intercept.process_protect.trusted_title",
                QStringLiteral("信任白名单（这些发起方打开受保护进程时不削权）")),
            tabPage);
        trustedLabel->setStyleSheet(QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextPrimaryHex()));
        trustedLabel->setWordWrap(true);
        workspace->results()->addWidget(trustedLabel);

        // 5) 结果区第二张表：信任白名单草稿；添加入口在参数区“信任白名单”分区。
        m_processProtectTrustedRemoveButton = new QPushButton(
            kernelText("kernel.callback.intercept.process_protect.trusted_remove", QStringLiteral("移除选中")), tabPage);
        m_processProtectTrustedRemoveButton->setToolTip(
            kernelText("kernel.callback.intercept.process_protect.ux.trusted_remove_tip",
                QStringLiteral("从信任表删除选中项，应用到驱动后生效")));
        auto* trustedActions = new QHBoxLayout;
        trustedActions->addWidget(m_processProtectTrustedRemoveButton);
        trustedActions->addStretch();
        ks::ui::NormalizeToolbarRow(trustedActions);
        workspace->results()->addLayout(trustedActions);

        m_processProtectTrustedTable = new ks::ui::VisibleTableWidget(tabPage);
        // 受信发起方的小配置列表不需要快照工具条。
        ks::ui::SetTableActionBarMode(m_processProtectTrustedTable, ks::ui::TableActionBarMode::None);
        m_processProtectTrustedTable->setColumnCount(static_cast<int>(ProcessProtectTrustedColumn::Count));
        m_processProtectTrustedTable->setHorizontalHeaderLabels(QStringList{
            kernelText("kernel.callback.intercept.process_protect.header.kind", QStringLiteral("匹配方式")),
            kernelText("kernel.callback.intercept.process_protect.header.trusted_target", QStringLiteral("信任的发起方"))
            });
        m_processProtectTrustedTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_processProtectTrustedTable->setSelectionMode(QAbstractItemView::SingleSelection);
        m_processProtectTrustedTable->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_processProtectTrustedTable->setSortingEnabled(false);
        m_processProtectTrustedTable->setWordWrap(false);
        m_processProtectTrustedTable->verticalHeader()->setVisible(false);
        m_processProtectTrustedTable->horizontalHeader()->setSectionResizeMode(
            static_cast<int>(ProcessProtectTrustedColumn::Kind), QHeaderView::ResizeToContents);
        m_processProtectTrustedTable->horizontalHeader()->setSectionResizeMode(
            static_cast<int>(ProcessProtectTrustedColumn::Target), QHeaderView::Stretch);
        m_processProtectTrustedTable->setStyleSheet(callbackRuleTableStyle());
        applyCallbackTableTransparency(m_processProtectTrustedTable);
        installCallbackTableCopyMenu(m_processProtectTrustedTable, -1);
        workspace->results()->addWidget(m_processProtectTrustedTable, 1);

        m_processProtectStatusLabel = new QLabel(
            kernelText("kernel.callback.intercept.process_protect.status.not_refreshed",
                QStringLiteral("尚未从驱动刷新；勾选“启用进程保护”并点击“应用到驱动”后，规则才生效。")),
            tabPage);
        m_processProtectStatusLabel->setWordWrap(true);
        m_processProtectStatusLabel->setStyleSheet(QStringLiteral("color:%1;").arg(KswordTheme::TextSecondaryHex()));
        workspace->results()->addWidget(m_processProtectStatusLabel);

        // 6) 参数分区排成宽屏两列，并按默认开关隐藏不适用字段；参数区按钮高度已由模块统一。
        ksword::callback_intercept::FinishProcessProtectParameters(workspace, m_processProtectParameters);
        workspace->finish();

        ksword::kernel_navigation::addTab(m_ruleTabWidget, tabPage, "audit.intercept.protect");
    }

    QTableWidgetItem* makeProcessProtectCheckItem(const bool checkedState) const
    {
        auto* checkItem = new QTableWidgetItem();
        checkItem->setFlags((checkItem->flags() & ~Qt::ItemIsEditable) | Qt::ItemIsUserCheckable);
        checkItem->setCheckState(checkedState ? Qt::Checked : Qt::Unchecked);
        return checkItem;
    }

    bool appendProcessProtectRuleRow(
        const quint32 targetKind,
        const quint32 targetProcessId,
        const QString& targetImageText,
        const quint32 accessMask,
        const bool protectThreads,
        const bool ruleEnabled,
        const QString& ruleNameText,
        const qint64 hitCount,
        const quint32 kernelProtection,
        const quint32 guardRuleFlags,
        const quint32 hardenFlags,
        const qint64 kernelApplyCount)
    {
        // 输入：一条完整的保护规则；处理：查重后追加只读行，勾选列可直接点选；
        // 返回：成功追加返回 true，重复或超限返回 false。
        if (m_processProtectRuleTable == nullptr)
        {
            return false;
        }
        if (m_processProtectRuleTable->rowCount() >= static_cast<int>(KSWORD_ARK_PROCESS_PROTECT_MAX_RULES))
        {
            return false;
        }

        const QString targetText = (targetKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID)
            ? QString::number(targetProcessId)
            : targetImageText;
        for (int rowIndex = 0; rowIndex < m_processProtectRuleTable->rowCount(); ++rowIndex)
        {
            const QTableWidgetItem* kindItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Kind));
            const QTableWidgetItem* targetItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Target));
            if (kindItem == nullptr || targetItem == nullptr)
            {
                continue;
            }
            if (static_cast<quint32>(kindItem->data(Qt::UserRole).toUInt()) == targetKind &&
                targetItem->text().compare(targetText, Qt::CaseInsensitive) == 0)
            {
                return false;
            }
        }

        const int rowIndex = m_processProtectRuleTable->rowCount();
        m_processProtectRuleTable->insertRow(rowIndex);

        m_processProtectRuleTable->setItem(
            rowIndex, static_cast<int>(ProcessProtectRuleColumn::Enabled), makeProcessProtectCheckItem(ruleEnabled));

        QTableWidgetItem* kindItem = makeReadOnlyItem(processProtectKindText(targetKind));
        kindItem->setData(Qt::UserRole, targetKind);
        m_processProtectRuleTable->setItem(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Kind), kindItem);

        QTableWidgetItem* targetItem = makeReadOnlyItem(targetText);
        targetItem->setData(Qt::UserRole, targetProcessId);
        targetItem->setToolTip(targetText);
        m_processProtectRuleTable->setItem(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Target), targetItem);

        QTableWidgetItem* accessItem = makeReadOnlyItem(processProtectAccessSummaryText(accessMask));
        accessItem->setData(Qt::UserRole, accessMask);
        m_processProtectRuleTable->setItem(rowIndex, static_cast<int>(ProcessProtectRuleColumn::AccessMask), accessItem);

        m_processProtectRuleTable->setItem(
            rowIndex, static_cast<int>(ProcessProtectRuleColumn::ProtectThreads), makeProcessProtectCheckItem(protectThreads));

        QTableWidgetItem* kernelItem = makeReadOnlyItem(processProtectKernelProtectionText(kernelProtection));
        kernelItem->setData(Qt::UserRole, kernelProtection);
        m_processProtectRuleTable->setItem(
            rowIndex, static_cast<int>(ProcessProtectRuleColumn::KernelProtection), kernelItem);

        // 守护列同时承载规则标志与加固标志：UserRole 存规则位，UserRole+1 存加固位。
        QTableWidgetItem* guardItem =
            makeReadOnlyItem(processProtectGuardSummaryText(guardRuleFlags, hardenFlags));
        guardItem->setData(Qt::UserRole, guardRuleFlags);
        guardItem->setData(Qt::UserRole + 1, hardenFlags);
        m_processProtectRuleTable->setItem(
            rowIndex, static_cast<int>(ProcessProtectRuleColumn::Guard), guardItem);

        m_processProtectRuleTable->setItem(
            rowIndex, static_cast<int>(ProcessProtectRuleColumn::RuleName), makeReadOnlyItem(ruleNameText));

        m_processProtectRuleTable->setItem(
            rowIndex,
            static_cast<int>(ProcessProtectRuleColumn::HitCount),
            makeReadOnlyItem(hitCount >= 0 ? QString::number(hitCount) : QStringLiteral("-")));
        m_processProtectRuleTable->setItem(
            rowIndex,
            static_cast<int>(ProcessProtectRuleColumn::KernelApplyCount),
            makeReadOnlyItem(kernelApplyCount >= 0 ? QString::number(kernelApplyCount) : QStringLiteral("-")));
        return true;
    }

    // collectProcessProtectKernelInputs：
    // - 用途：添加规则或“套用内核档位到选中”时读取内核 PP 层分区的当前值；
    // - 输入：内核档位下拉框与三个守护勾选（只读取当前显示、适用的字段）；
    // - 处理：未开启“启用内核 PP 层”时档位按“不施加”读取；档位为“不施加”时守护位与加固位读为 0。
    //   驱动只对 kernelProtection 非 0 且全局内核层开启的规则使用这三类位，单次下发的效果与改版前相同；
    //   差别是内核层关闭期间新增的规则不再携带隐藏分区里的旧档位，之后开启内核层需用“套用内核档位到选中”补设；
    // - 返回：无；三个 out 参数在控件缺失时保持 0。
    void collectProcessProtectKernelInputs(
        quint32* const kernelProtectionOut,
        quint32* const guardRuleFlagsOut,
        quint32* const hardenFlagsOut) const
    {
        // 1) 内核档位：分区隐藏（全局内核层关闭）时不读取隐藏的旧选择。
        const bool kernelLayerOn = m_processProtectKernelCheck != nullptr && m_processProtectKernelCheck->isChecked();
        bool protectionValid = false;
        const qint64 protectionValue = (kernelLayerOn && m_processProtectKernelCombo != nullptr)
            ? m_processProtectKernelCombo->value(&protectionValid)
            : 0;
        const quint32 kernelProtection = (protectionValid && protectionValue > 0)
            ? static_cast<quint32>(protectionValue)
            : 0U;
        if (kernelProtectionOut != nullptr)
        {
            *kernelProtectionOut = kernelProtection;
        }

        // 2) 守护位：只在选择了 PP/PPL 档位时适用。
        const bool guardsApply = kernelProtection != 0U;
        if (guardRuleFlagsOut != nullptr)
        {
            quint32 guardFlags = 0U;
            if (guardsApply && m_processProtectApplyOnCreateCheck != nullptr && m_processProtectApplyOnCreateCheck->isChecked())
            {
                guardFlags |= KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_APPLY_ON_CREATE;
            }
            if (guardsApply && m_processProtectSelfHealRuleCheck != nullptr && m_processProtectSelfHealRuleCheck->isChecked())
            {
                guardFlags |= KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_SELF_HEAL;
            }
            *guardRuleFlagsOut = guardFlags;
        }

        // 3) 加固位：同样只在选择了档位时适用。
        if (hardenFlagsOut != nullptr)
        {
            *hardenFlagsOut =
                (guardsApply && m_processProtectClearDebugPortCheck != nullptr && m_processProtectClearDebugPortCheck->isChecked())
                ? KSWORD_ARK_PROCESS_PROTECT_HARDEN_CLEAR_DEBUG_PORT
                : 0U;
        }
    }

    void applyProcessProtectKernelPresetToSelection()
    {
        // 输入：当前选中行与内核档位控件；处理：改写该行的内核保护与守护列；
        // 返回：无；改动只作用于 UI，需点击应用下发。
        if (m_processProtectRuleTable == nullptr)
        {
            return;
        }
        const int rowIndex = m_processProtectRuleTable->currentRow();
        if (rowIndex < 0)
        {
            return;
        }

        quint32 kernelProtection = 0U;
        quint32 guardRuleFlags = 0U;
        quint32 hardenFlags = 0U;
        collectProcessProtectKernelInputs(&kernelProtection, &guardRuleFlags, &hardenFlags);

        // 只施加内核档位、不削权的规则若再套用“不施加”，会变成什么都不做的规则，
        // 驱动会因此拒绝整份配置；这里与“套用到选中”使用同一条校验。
        const QTableWidgetItem* const accessItemForCheck =
            m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::AccessMask));
        const quint32 rowAccessMask = accessItemForCheck != nullptr
            ? static_cast<quint32>(accessItemForCheck->data(Qt::UserRole).toUInt())
            : 0U;
        if (rowAccessMask == 0U && kernelProtection == 0U)
        {
            setProcessProtectStatusText(
                kernelText("kernel.callback.intercept.process_protect.ux.error_nothing_to_protect",
                    QStringLiteral("请至少勾选一项要拦截的权限，或选择内核保护档位。")));
            return;
        }

        QTableWidgetItem* kernelItem =
            m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::KernelProtection));
        if (kernelItem != nullptr)
        {
            kernelItem->setText(processProtectKernelProtectionText(kernelProtection));
            kernelItem->setData(Qt::UserRole, kernelProtection);
        }
        QTableWidgetItem* guardItem =
            m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Guard));
        if (guardItem != nullptr)
        {
            guardItem->setText(processProtectGuardSummaryText(guardRuleFlags, hardenFlags));
            guardItem->setData(Qt::UserRole, guardRuleFlags);
            guardItem->setData(Qt::UserRole + 1, hardenFlags);
        }
        setProcessProtectDraftStatusText(
            kernelText("kernel.callback.intercept.process_protect.status.kernel_preset_applied",
                QStringLiteral("已套用内核档位到选中规则；点击“应用到驱动”后生效。")));
    }

    bool appendProcessProtectTrustedRow(
        const quint32 targetKind,
        const quint32 processId,
        const QString& imageText)
    {
        if (m_processProtectTrustedTable == nullptr)
        {
            return false;
        }
        if (m_processProtectTrustedTable->rowCount() >= static_cast<int>(KSWORD_ARK_PROCESS_PROTECT_MAX_TRUSTED))
        {
            return false;
        }

        const QString targetText = (targetKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID)
            ? QString::number(processId)
            : imageText;
        for (int rowIndex = 0; rowIndex < m_processProtectTrustedTable->rowCount(); ++rowIndex)
        {
            const QTableWidgetItem* kindItem =
                m_processProtectTrustedTable->item(rowIndex, static_cast<int>(ProcessProtectTrustedColumn::Kind));
            const QTableWidgetItem* targetItem =
                m_processProtectTrustedTable->item(rowIndex, static_cast<int>(ProcessProtectTrustedColumn::Target));
            if (kindItem == nullptr || targetItem == nullptr)
            {
                continue;
            }
            if (static_cast<quint32>(kindItem->data(Qt::UserRole).toUInt()) == targetKind &&
                targetItem->text().compare(targetText, Qt::CaseInsensitive) == 0)
            {
                return false;
            }
        }

        const int rowIndex = m_processProtectTrustedTable->rowCount();
        m_processProtectTrustedTable->insertRow(rowIndex);

        QTableWidgetItem* kindItem = makeReadOnlyItem(processProtectKindText(targetKind));
        kindItem->setData(Qt::UserRole, targetKind);
        m_processProtectTrustedTable->setItem(rowIndex, static_cast<int>(ProcessProtectTrustedColumn::Kind), kindItem);

        QTableWidgetItem* targetItem = makeReadOnlyItem(targetText);
        targetItem->setData(Qt::UserRole, processId);
        targetItem->setToolTip(targetText);
        m_processProtectTrustedTable->setItem(rowIndex, static_cast<int>(ProcessProtectTrustedColumn::Target), targetItem);
        return true;
    }

    // parseProcessProtectTargetInput：
    // - 输入：匹配方式与用户输入文本；
    // - 处理：PID 方式要求可解析成非零数值，映像方式要求非空；
    // - 返回：解析成功返回 true 并写出 PID/映像文本，失败写出错误说明。
    bool parseProcessProtectTargetInput(
        const quint32 targetKind,
        const QString& rawText,
        quint32* processIdOut,
        QString* imageTextOut,
        QString* errorTextOut) const
    {
        const QString trimmedText = rawText.trimmed();
        if (processIdOut != nullptr)
        {
            *processIdOut = 0U;
        }
        if (imageTextOut != nullptr)
        {
            imageTextOut->clear();
        }

        if (trimmedText.isEmpty())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.process_protect.error.empty_target", QStringLiteral("请输入受保护目标。"));
            }
            return false;
        }

        if (targetKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID)
        {
            quint32 processId = 0U;
            if (!parseUnsignedText(trimmedText, &processId) || processId == 0U)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.process_protect.error.invalid_pid", QStringLiteral("PID 无效：%1")).arg(trimmedText);
                }
                return false;
            }
            if (processIdOut != nullptr)
            {
                *processIdOut = processId;
            }
            return true;
        }

        if (trimmedText.size() >= static_cast<int>(KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS))
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.process_protect.error.target_too_long", QStringLiteral("目标文本超过 %1 个字符。"))
                    .arg(KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS - 1U);
            }
            return false;
        }
        if (imageTextOut != nullptr)
        {
            *imageTextOut = trimmedText;
        }
        return true;
    }

    void addProcessProtectRuleFromInput()
    {
        // 输入：参数区“受保护目标”与“内核 PP 层”的当前值；
        // 处理：校验目标与权限，追加一行规则草稿；返回：无，需点击“应用到驱动”下发。
        if (m_processProtectKindCombo == nullptr ||
            m_processProtectTargetEdit == nullptr ||
            m_processProtectAccessMaskEditor == nullptr)
        {
            return;
        }

        // 1) 目标：匹配方式取值即协议 targetKind，与改版前下拉框数据一致。
        const quint32 targetKind = static_cast<quint32>(m_processProtectKindCombo->value());
        quint32 processId = 0U;
        QString imageText;
        QString errorText;
        if (!parseProcessProtectTargetInput(targetKind, m_processProtectTargetEdit->text(), &processId, &imageText, &errorText))
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.process_protect.title", QStringLiteral("进程保护")),
                errorText);
            return;
        }

        // 2) 权限与内核档位：权限来自位编辑器（预设只是快捷改写它）。
        const quint32 accessMask = static_cast<quint32>(m_processProtectAccessMaskEditor->value());
        const QString ruleNameText = m_processProtectRuleNameEdit != nullptr
            ? m_processProtectRuleNameEdit->text().trimmed().left(KSWORD_ARK_PROCESS_PROTECT_NAME_CHARS - 1U)
            : QString();
        const bool protectThreads = m_processProtectThreadsCheck != nullptr && m_processProtectThreadsCheck->isChecked();
        quint32 kernelProtection = 0U;
        quint32 guardRuleFlags = 0U;
        quint32 hardenFlags = 0U;
        collectProcessProtectKernelInputs(&kernelProtection, &guardRuleFlags, &hardenFlags);

        // 3) 启用的规则至少要削权或施加内核档位，否则驱动会拒绝整份配置。
        if (accessMask == 0U && kernelProtection == 0U)
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.process_protect.title", QStringLiteral("进程保护")),
                kernelText("kernel.callback.intercept.process_protect.ux.error_nothing_to_protect",
                    QStringLiteral("请至少勾选一项要拦截的权限，或选择内核保护档位。")));
            return;
        }

        if (!appendProcessProtectRuleRow(
                targetKind,
                processId,
                imageText,
                accessMask,
                protectThreads,
                true,
                ruleNameText,
                -1,
                kernelProtection,
                guardRuleFlags,
                hardenFlags,
                -1))
        {
            setProcessProtectStatusText(
                kernelText("kernel.callback.intercept.process_protect.status.add_rejected",
                    QStringLiteral("规则未添加：目标重复或已达上限 %1 条。")).arg(KSWORD_ARK_PROCESS_PROTECT_MAX_RULES));
            return;
        }

        m_processProtectTargetEdit->clear();
        if (m_processProtectRuleNameEdit != nullptr)
        {
            m_processProtectRuleNameEdit->clear();
        }
        setProcessProtectDraftStatusText(
            kernelText("kernel.callback.intercept.process_protect.status.rule_added",
                QStringLiteral("已添加规则；点击“应用到驱动”后生效。")));
    }

    void removeCurrentProcessProtectRule()
    {
        if (m_processProtectRuleTable == nullptr)
        {
            return;
        }
        const int rowIndex = m_processProtectRuleTable->currentRow();
        if (rowIndex < 0)
        {
            return;
        }
        m_processProtectRuleTable->removeRow(rowIndex);
        setProcessProtectStatusText(
            kernelText("kernel.callback.intercept.process_protect.status.rule_removed",
                QStringLiteral("已移除选中规则；点击“应用到驱动”后生效。")));
    }

    void applyProcessProtectPresetToSelection()
    {
        // 输入：当前选中行与“拦截的权限”位编辑器；处理：改写该行的权限掩码与线程开关；
        // 返回：无；改动只作用于 UI，需点击应用下发。
        if (m_processProtectRuleTable == nullptr || m_processProtectAccessMaskEditor == nullptr)
        {
            return;
        }
        const int rowIndex = m_processProtectRuleTable->currentRow();
        if (rowIndex < 0)
        {
            return;
        }

        // 1) 权限来自位编辑器；选择预设时它与改版前的预设掩码完全相同。
        const quint32 accessMask = static_cast<quint32>(m_processProtectAccessMaskEditor->value());

        // 2) 一条规则不能既不削权也不施加内核档位，否则驱动会拒绝整份配置。
        const QTableWidgetItem* const kernelItemForCheck =
            m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::KernelProtection));
        const quint32 rowKernelProtection = kernelItemForCheck != nullptr
            ? static_cast<quint32>(kernelItemForCheck->data(Qt::UserRole).toUInt())
            : 0U;
        if (accessMask == 0U && rowKernelProtection == 0U)
        {
            setProcessProtectStatusText(
                kernelText("kernel.callback.intercept.process_protect.ux.error_nothing_to_protect",
                    QStringLiteral("请至少勾选一项要拦截的权限，或选择内核保护档位。")));
            return;
        }

        // 3) 改写选中行的权限列与线程列。
        QTableWidgetItem* accessItem =
            m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::AccessMask));
        if (accessItem != nullptr)
        {
            accessItem->setText(processProtectAccessSummaryText(accessMask));
            accessItem->setData(Qt::UserRole, accessMask);
        }
        QTableWidgetItem* threadItem =
            m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::ProtectThreads));
        if (threadItem != nullptr && m_processProtectThreadsCheck != nullptr)
        {
            threadItem->setCheckState(m_processProtectThreadsCheck->isChecked() ? Qt::Checked : Qt::Unchecked);
        }
        setProcessProtectDraftStatusText(
            kernelText("kernel.callback.intercept.process_protect.status.preset_applied",
                QStringLiteral("已套用预设到选中规则；点击“应用到驱动”后生效。")));
    }

    void addProcessProtectTrustedFromInput()
    {
        if (m_processProtectTrustedKindCombo == nullptr || m_processProtectTrustedTargetEdit == nullptr)
        {
            return;
        }

        // 匹配方式取值即协议 kind，与改版前下拉框数据一致。
        const quint32 targetKind = static_cast<quint32>(m_processProtectTrustedKindCombo->value());
        quint32 processId = 0U;
        QString imageText;
        QString errorText;
        if (!parseProcessProtectTargetInput(targetKind, m_processProtectTrustedTargetEdit->text(), &processId, &imageText, &errorText))
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.process_protect.title", QStringLiteral("进程保护")),
                errorText);
            return;
        }

        if (!appendProcessProtectTrustedRow(targetKind, processId, imageText))
        {
            setProcessProtectStatusText(
                kernelText("kernel.callback.intercept.process_protect.status.trusted_rejected",
                    QStringLiteral("信任项未添加：重复或已达上限 %1 条。")).arg(KSWORD_ARK_PROCESS_PROTECT_MAX_TRUSTED));
            return;
        }

        m_processProtectTrustedTargetEdit->clear();
        setProcessProtectDraftStatusText(
            kernelText("kernel.callback.intercept.process_protect.status.trusted_added",
                QStringLiteral("已添加信任项；点击“应用到驱动”后生效。")));
    }

    // fillProcessProtectInputFromSelector：
    // - 作用：按“匹配方式”下拉框当前的选项，把进程选择器里选中的进程填进目标输入框：
    //   映像名方式填进程文件名，完整路径方式填映像路径，PID 方式填 PID；
    // - 调用方式：fillProcessProtectTargetFromSelector / fillProcessProtectTrustedFromSelector 传入各自的控件；
    // - 入参 selector：读取选中进程的进程选择器；kindCombo：只读取当前匹配方式，不修改它；
    //   targetEdit：要写入名称、路径或 PID 的目标输入框；
    // - 出参 filledKindOut：成功时写出本次按哪种匹配方式填入，可为 nullptr；
    // - 出参 filledTextOut：成功时写出实际填入输入框的文字，可为 nullptr；
    // - 返回：true 表示已填入；false 表示控件缺失或无法取得要填的内容（后者已弹窗提示）；
    // - 约束：只改目标输入框这份草稿，不切换匹配方式，不添加规则或信任项，也不下发驱动。
    bool fillProcessProtectInputFromSelector(
        ks::ui::ProcessSelector* const selector,
        ks::ui::EnumValueCombo* const kindCombo,
        QLineEdit* const targetEdit,
        quint32* const filledKindOut,
        QString* const filledTextOut)
    {
        // 0) 先清空出参，控件缺失时直接返回，不弹窗。
        if (filledKindOut != nullptr)
        {
            *filledKindOut = 0U;
        }
        if (filledTextOut != nullptr)
        {
            filledTextOut->clear();
        }
        if (selector == nullptr || kindCombo == nullptr || targetEdit == nullptr)
        {
            return false;
        }

        // 1) 点击时冻结一次匹配方式和选择器内容，后面的判断都基于这份快照。
        const quint32 targetKind = static_cast<quint32>(kindCombo->value()); // targetKind：当前匹配方式（EnumValueCombo 的取值即协议 targetKind）。
        const QString dialogTitle = kernelText(
            "kernel.callback.intercept.process_protect.title", QStringLiteral("进程保护")); // dialogTitle：提示弹窗标题，与添加规则时一致。
        QString fillText; // fillText：本次要写进目标输入框的文字。

        // 2) 映像名方式：名称只能来自下拉列表里选中的候选，用户只敲数字或改过文字时取不到。
        if (targetKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_NAME)
        {
            fillText = selector->chosenCandidateName();
            if (fillText.isEmpty())
            {
                QMessageBox::warning(
                    m_hostPage,
                    dialogTitle,
                    kernelText("kernel.callback.intercept.process_protect.error.pick_for_name",
                        QStringLiteral("没有从列表选中进程。映像名要从候选里取，请在下拉列表中选一个进程。")));
                return false;
            }
        }
        // 3) 完整路径方式：同样要选中候选；选中了但路径为空，说明载入列表时没读到这个进程的路径。
        else if (targetKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_PATH)
        {
            const QString candidateName = selector->chosenCandidateName(); // candidateName：选中候选的进程名，用于区分“没选中”和“路径读不到”。
            if (candidateName.isEmpty())
            {
                QMessageBox::warning(
                    m_hostPage,
                    dialogTitle,
                    kernelText("kernel.callback.intercept.process_protect.error.pick_for_path",
                        QStringLiteral("没有从列表选中进程。完整路径要从候选里取，请在下拉列表中选一个进程。")));
                return false;
            }
            fillText = selector->chosenCandidateImagePath();
            if (fillText.isEmpty())
            {
                QMessageBox::warning(
                    m_hostPage,
                    dialogTitle,
                    kernelText("kernel.callback.intercept.process_protect.error.path_unavailable",
                        QStringLiteral("读不到 %1（PID %2）的完整路径，可能是权限不足或进程已退出。可以刷新列表后重选，或改用映像名、PID 匹配。"))
                        .arg(candidateName, QString::number(selector->chosenCandidatePid())));
                return false;
            }
        }
        // 4) PID 方式：沿用原规则，选中候选、纯数字或唯一同名进程才算确定。
        else if (targetKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID)
        {
            const quint32 processId = static_cast<quint32>(selector->resolvedSinglePid()); // processId：要填入的 PID，0 表示无法确定。
            if (processId == 0U)
            {
                QMessageBox::warning(
                    m_hostPage,
                    dialogTitle,
                    kernelText("kernel.callback.intercept.process_protect.error.no_process",
                        QStringLiteral("没有选中进程。请先选择一个进程，或输入一个 PID。")));
                return false;
            }
            fillText = QString::number(processId);
        }
        else
        {
            // 下拉框只有上面三种选项；出现其它值时不填，避免写入无法解析的内容。
            return false;
        }

        // 5) 只写目标输入框，匹配方式保持用户当前的选择。
        targetEdit->setText(fillText);
        if (filledKindOut != nullptr)
        {
            *filledKindOut = targetKind;
        }
        if (filledTextOut != nullptr)
        {
            *filledTextOut = fillText;
        }
        return true;
    }

    // fillProcessProtectTargetFromSelector：
    // - 作用：受保护目标选择器旁“+”按钮的动作，按当前匹配方式填入后在状态行写明填了什么和下一步；
    // - 调用方式：initializeConnections 连接到 m_processProtectTargetFillButton；
    // - 入参/返回：无；不添加规则，也不下发驱动。
    void fillProcessProtectTargetFromSelector()
    {
        quint32 filledKind = 0U; // filledKind：本次按哪种匹配方式填入。
        QString filledText;      // filledText：本次实际填入的名称、路径或 PID 文字。
        if (!fillProcessProtectInputFromSelector(
                m_processProtectTargetSelector,
                m_processProtectKindCombo,
                m_processProtectTargetEdit,
                &filledKind,
                &filledText))
        {
            return;
        }

        // 状态行按实际填入的内容写，提醒用户确认后再点“添加规则”。
        QString statusText; // statusText：状态行文字。
        if (filledKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_NAME)
        {
            statusText = kernelText("kernel.callback.intercept.process_protect.status.picker_filled_name",
                QStringLiteral("已填入映像名 %1。确认后点“添加规则”。")).arg(filledText);
        }
        else if (filledKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_PATH)
        {
            statusText = kernelText("kernel.callback.intercept.process_protect.status.picker_filled_path",
                QStringLiteral("已填入完整路径 %1。确认后点“添加规则”。")).arg(filledText);
        }
        else
        {
            statusText = kernelText("kernel.callback.intercept.process_protect.status.picker_filled",
                QStringLiteral("已填入 PID %1，匹配方式为 PID。确认后点“添加规则”。")).arg(filledText);
        }
        setProcessProtectStatusText(statusText);
    }

    // fillProcessProtectTrustedFromSelector：
    // - 作用：信任项选择器旁“+”按钮的动作，按当前匹配方式填入后在状态行写明填了什么和下一步；
    // - 调用方式：initializeConnections 连接到 m_processProtectTrustedFillButton；
    // - 入参/返回：无；不添加信任项，也不下发驱动。
    void fillProcessProtectTrustedFromSelector()
    {
        quint32 filledKind = 0U; // filledKind：本次按哪种匹配方式填入。
        QString filledText;      // filledText：本次实际填入的名称、路径或 PID 文字。
        if (!fillProcessProtectInputFromSelector(
                m_processProtectTrustedSelector,
                m_processProtectTrustedKindCombo,
                m_processProtectTrustedTargetEdit,
                &filledKind,
                &filledText))
        {
            return;
        }

        // 状态行按实际填入的内容写，提醒用户确认后再点“添加信任”。
        QString statusText; // statusText：状态行文字。
        if (filledKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_NAME)
        {
            statusText = kernelText("kernel.callback.intercept.process_protect.status.trusted_picker_filled_name",
                QStringLiteral("已填入映像名 %1。确认后点“添加信任”。")).arg(filledText);
        }
        else if (filledKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_IMAGE_PATH)
        {
            statusText = kernelText("kernel.callback.intercept.process_protect.status.trusted_picker_filled_path",
                QStringLiteral("已填入完整路径 %1。确认后点“添加信任”。")).arg(filledText);
        }
        else
        {
            statusText = kernelText("kernel.callback.intercept.process_protect.status.trusted_picker_filled",
                QStringLiteral("已填入 PID %1，匹配方式为 PID。确认后点“添加信任”。")).arg(filledText);
        }
        setProcessProtectStatusText(statusText);
    }

    void removeCurrentProcessProtectTrusted()
    {
        if (m_processProtectTrustedTable == nullptr)
        {
            return;
        }
        const int rowIndex = m_processProtectTrustedTable->currentRow();
        if (rowIndex < 0)
        {
            return;
        }
        m_processProtectTrustedTable->removeRow(rowIndex);
        setProcessProtectStatusText(
            kernelText("kernel.callback.intercept.process_protect.status.trusted_removed",
                QStringLiteral("已移除选中信任项；点击“应用到驱动”后生效。")));
    }

    quint32 collectProcessProtectGlobalFlags() const
    {
        quint32 globalFlags = 0U;
        if (m_processProtectEnabledCheck != nullptr && m_processProtectEnabledCheck->isChecked())
        {
            globalFlags |= KSWORD_ARK_PROCESS_PROTECT_FLAG_ENABLED;
        }
        if (m_processProtectLogCheck != nullptr && m_processProtectLogCheck->isChecked())
        {
            globalFlags |= KSWORD_ARK_PROCESS_PROTECT_FLAG_LOG_BLOCKED;
        }
        if (m_processProtectTrustSystemCheck != nullptr && m_processProtectTrustSystemCheck->isChecked())
        {
            globalFlags |= KSWORD_ARK_PROCESS_PROTECT_FLAG_TRUST_SYSTEM;
        }
        if (m_processProtectTrustPeersCheck != nullptr && m_processProtectTrustPeersCheck->isChecked())
        {
            globalFlags |= KSWORD_ARK_PROCESS_PROTECT_FLAG_TRUST_PROTECTED_PEERS;
        }
        if (m_processProtectKernelCheck != nullptr && m_processProtectKernelCheck->isChecked())
        {
            globalFlags |= KSWORD_ARK_PROCESS_PROTECT_FLAG_KERNEL_PROTECTION;
        }
        if (m_processProtectSelfHealCheck != nullptr && m_processProtectSelfHealCheck->isChecked())
        {
            globalFlags |= KSWORD_ARK_PROCESS_PROTECT_FLAG_SELF_HEAL_SCAN;
        }
        return globalFlags;
    }

    std::vector<KSWORD_ARK_PROCESS_PROTECT_RULE> collectProcessProtectRulesFromUi() const
    {
        // 输入：规则表格；处理：逐行装配共享协议行，ruleId 按行序重新编号；
        // 返回：可直接交给 ArkDriverClient 的规则数组。
        std::vector<KSWORD_ARK_PROCESS_PROTECT_RULE> ruleList;
        if (m_processProtectRuleTable == nullptr)
        {
            return ruleList;
        }

        for (int rowIndex = 0; rowIndex < m_processProtectRuleTable->rowCount(); ++rowIndex)
        {
            const QTableWidgetItem* enabledItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Enabled));
            const QTableWidgetItem* kindItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Kind));
            const QTableWidgetItem* targetItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Target));
            const QTableWidgetItem* accessItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::AccessMask));
            const QTableWidgetItem* threadItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::ProtectThreads));
            const QTableWidgetItem* nameItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::RuleName));
            const QTableWidgetItem* kernelItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::KernelProtection));
            const QTableWidgetItem* guardItem =
                m_processProtectRuleTable->item(rowIndex, static_cast<int>(ProcessProtectRuleColumn::Guard));
            if (kindItem == nullptr || targetItem == nullptr || accessItem == nullptr)
            {
                continue;
            }

            KSWORD_ARK_PROCESS_PROTECT_RULE protectRule{};
            protectRule.ruleId = static_cast<unsigned long>(rowIndex) + 1UL;
            protectRule.targetKind = static_cast<unsigned long>(kindItem->data(Qt::UserRole).toUInt());
            protectRule.protectAccessMask = static_cast<unsigned long>(accessItem->data(Qt::UserRole).toUInt());
            protectRule.kernelProtection = kernelItem != nullptr
                ? static_cast<unsigned long>(kernelItem->data(Qt::UserRole).toUInt())
                : 0UL;
            protectRule.hardenFlags = guardItem != nullptr
                ? static_cast<unsigned long>(guardItem->data(Qt::UserRole + 1).toUInt())
                : 0UL;
            if (guardItem != nullptr)
            {
                protectRule.flags |= static_cast<unsigned long>(guardItem->data(Qt::UserRole).toUInt());
            }
            if (enabledItem != nullptr && enabledItem->checkState() == Qt::Checked)
            {
                protectRule.flags |= KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_ENABLED;
            }
            if (threadItem != nullptr && threadItem->checkState() == Qt::Checked)
            {
                protectRule.flags |= KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_PROTECT_THREADS;
            }
            if (protectRule.targetKind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID)
            {
                protectRule.targetProcessId = static_cast<unsigned long>(targetItem->data(Qt::UserRole).toUInt());
            }
            else
            {
                processProtectCopyQStringToFixedWide(
                    targetItem->text(), protectRule.targetImage, KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS);
            }
            processProtectCopyQStringToFixedWide(
                nameItem != nullptr ? nameItem->text() : QString(),
                protectRule.ruleName,
                KSWORD_ARK_PROCESS_PROTECT_NAME_CHARS);

            ruleList.push_back(protectRule);
        }
        return ruleList;
    }

    std::vector<KSWORD_ARK_PROCESS_PROTECT_TRUSTED> collectProcessProtectTrustedFromUi() const
    {
        std::vector<KSWORD_ARK_PROCESS_PROTECT_TRUSTED> trustedList;
        if (m_processProtectTrustedTable == nullptr)
        {
            return trustedList;
        }

        for (int rowIndex = 0; rowIndex < m_processProtectTrustedTable->rowCount(); ++rowIndex)
        {
            const QTableWidgetItem* kindItem =
                m_processProtectTrustedTable->item(rowIndex, static_cast<int>(ProcessProtectTrustedColumn::Kind));
            const QTableWidgetItem* targetItem =
                m_processProtectTrustedTable->item(rowIndex, static_cast<int>(ProcessProtectTrustedColumn::Target));
            if (kindItem == nullptr || targetItem == nullptr)
            {
                continue;
            }

            KSWORD_ARK_PROCESS_PROTECT_TRUSTED trustedEntry{};
            trustedEntry.flags = KSWORD_ARK_PROCESS_PROTECT_TRUSTED_FLAG_ENABLED;
            trustedEntry.kind = static_cast<unsigned long>(kindItem->data(Qt::UserRole).toUInt());
            if (trustedEntry.kind == KSWORD_ARK_PROCESS_PROTECT_TARGET_KIND_PID)
            {
                trustedEntry.processId = static_cast<unsigned long>(targetItem->data(Qt::UserRole).toUInt());
            }
            else
            {
                processProtectCopyQStringToFixedWide(
                    targetItem->text(), trustedEntry.image, KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS);
            }
            trustedList.push_back(trustedEntry);
        }
        return trustedList;
    }

    void setProcessProtectStatusText(const QString& statusText)
    {
        if (m_processProtectStatusLabel != nullptr)
        {
            m_processProtectStatusLabel->setText(statusText);
        }
    }

    // setProcessProtectDraftStatusText 作用：显示“改了草稿、应用后生效”这类状态；
    //   “启用进程保护”未勾选时驱动忽略全部规则，在前面加上先勾选开关的提示。
    // 调用方式：预填目标、添加规则或信任项、套用预设后调用。
    // 入参 statusText：已翻译的状态文字；返回：无，只改状态行，不改动开关。
    void setProcessProtectDraftStatusText(const QString& statusText)
    {
        if (m_processProtectEnabledCheck == nullptr || m_processProtectEnabledCheck->isChecked())
        {
            setProcessProtectStatusText(statusText);
            return;
        }
        setProcessProtectStatusText(
            kernelText("kernel.callback.intercept.process_protect.status.enable_first",
                QStringLiteral("请先勾选“启用进程保护”。")) + QLatin1Char(' ') + statusText);
    }

    void applyProcessProtectToDriver()
    {
        if (m_controlOperation->isBusy()) return;
        struct Request
        {
            std::vector<KSWORD_ARK_PROCESS_PROTECT_RULE> ruleList;
            std::vector<KSWORD_ARK_PROCESS_PROTECT_TRUSTED> trustedList;
            quint32 globalFlags;
            unsigned long scanIntervalMs;
        };
        struct Result { ksword::ark::IoResult io; ksword::ark::ProcessProtectStateResult state; };
        const Request request{collectProcessProtectRulesFromUi(), collectProcessProtectTrustedFromUi(),
            collectProcessProtectGlobalFlags(), m_processProtectScanIntervalSpin != nullptr
                ? static_cast<unsigned long>(m_processProtectScanIntervalSpin->value())
                : KSWORD_ARK_PROCESS_PROTECT_SCAN_INTERVAL_DEFAULT_MS};
        m_controlOperation->submitTransaction<Request, Result>(request,
            [](const Request& value) {
                const ksword::ark::DriverClient driverClient;
                Result result;
                result.io = driverClient.setProcessProtectConfig(value.globalFlags, value.ruleList,
                    value.trustedList, value.scanIntervalMs);
                if (result.io.ok)
                {
                    try { result.state = driverClient.queryProcessProtectState(); }
                    catch (...) { result.state.io.ok = false; result.state.io.win32Error = ERROR_UNHANDLED_EXCEPTION; }
                }
                return result;
            },
            [this, request](const Result& result, std::uint64_t) {
                const auto& ioResult = result.io;
                const auto& ruleList = request.ruleList;
                const auto& trustedList = request.trustedList;
                const auto globalFlags = request.globalFlags;
                if (!ioResult.ok)
                {
                    const QString detailText = callbackRuleIoMessageText(QString::fromStdString(ioResult.message));
                    setProcessProtectStatusText(
                        kernelText("kernel.callback.intercept.process_protect.status.apply_failed", QStringLiteral("应用失败：error=%1"))
                        .arg(ioResult.win32Error));
                    appendAppLog(
                        kernelText("kernel.callback.intercept.process_protect.log.apply_failed", QStringLiteral("进程保护配置应用失败：error=%1，detail=%2"))
                        .arg(ioResult.win32Error)
                        .arg(detailText));
                    QMessageBox::warning(
                        m_hostPage,
                        kernelText("kernel.callback.intercept.process_protect.title", QStringLiteral("进程保护")),
                        kernelText("kernel.callback.intercept.process_protect.error.apply_to_driver", QStringLiteral("应用到驱动失败，error=%1。"))
                        .arg(ioResult.win32Error));
                    return true;
                }

                appendAppLog(
                    kernelText("kernel.callback.intercept.process_protect.log.applied", QStringLiteral("进程保护配置已应用：rules=%1，trusted=%2，flags=0x%3。"))
                    .arg(static_cast<qulonglong>(ruleList.size()))
                    .arg(static_cast<qulonglong>(trustedList.size()))
                    .arg(globalFlags, 8, 16, QChar('0')));
                presentProcessProtectState(result.state);
                return true;
            }, [this](std::exception_ptr) { controlOperationFailed(); });
    }

    void clearProcessProtectAndApply()
    {
        if (m_controlOperation->isBusy()) return;
        if (m_processProtectRuleTable != nullptr)
        {
            m_processProtectRuleTable->setRowCount(0);
        }
        if (m_processProtectTrustedTable != nullptr)
        {
            m_processProtectTrustedTable->setRowCount(0);
        }
        if (m_processProtectEnabledCheck != nullptr)
        {
            m_processProtectEnabledCheck->setChecked(false);
        }
        applyProcessProtectToDriver();
    }

    void refreshProcessProtectFromDriver()
    {
        if (m_controlOperation->isBusy()) return;
        m_controlOperation->submit<int, ksword::ark::ProcessProtectStateResult>(0,
            [](int, const ks::ui::AsyncOperationToken&) {
                const ksword::ark::DriverClient driverClient;
                return driverClient.queryProcessProtectState();
            },
            [this](const ksword::ark::ProcessProtectStateResult& queryResult, std::uint64_t) {
                presentProcessProtectState(queryResult);
                return true;
            }, [this](std::exception_ptr) { controlOperationFailed(); });
    }

    void presentProcessProtectState(const ksword::ark::ProcessProtectStateResult& queryResult)
    {
        if (!queryResult.io.ok)
        {
            const QString detailText = callbackRuleIoMessageText(QString::fromStdString(queryResult.io.message));
            setProcessProtectStatusText(
                kernelText("kernel.callback.intercept.process_protect.status.refresh_failed", QStringLiteral("刷新失败：error=%1"))
                .arg(queryResult.io.win32Error));
            appendAppLog(
                kernelText("kernel.callback.intercept.process_protect.log.refresh_failed", QStringLiteral("进程保护状态刷新失败：error=%1，detail=%2"))
                .arg(queryResult.io.win32Error)
                .arg(detailText));
            return;
        }

        const KSWORD_ARK_PROCESS_PROTECT_STATE_RESPONSE& stateResponse = queryResult.response;
        if (m_processProtectEnabledCheck != nullptr)
        {
            m_processProtectEnabledCheck->setChecked((stateResponse.globalFlags & KSWORD_ARK_PROCESS_PROTECT_FLAG_ENABLED) != 0U);
        }
        if (m_processProtectLogCheck != nullptr)
        {
            m_processProtectLogCheck->setChecked((stateResponse.globalFlags & KSWORD_ARK_PROCESS_PROTECT_FLAG_LOG_BLOCKED) != 0U);
        }
        if (m_processProtectTrustSystemCheck != nullptr)
        {
            m_processProtectTrustSystemCheck->setChecked((stateResponse.globalFlags & KSWORD_ARK_PROCESS_PROTECT_FLAG_TRUST_SYSTEM) != 0U);
        }
        if (m_processProtectTrustPeersCheck != nullptr)
        {
            m_processProtectTrustPeersCheck->setChecked((stateResponse.globalFlags & KSWORD_ARK_PROCESS_PROTECT_FLAG_TRUST_PROTECTED_PEERS) != 0U);
        }
        if (m_processProtectKernelCheck != nullptr)
        {
            m_processProtectKernelCheck->setChecked((stateResponse.globalFlags & KSWORD_ARK_PROCESS_PROTECT_FLAG_KERNEL_PROTECTION) != 0U);
        }
        if (m_processProtectSelfHealCheck != nullptr)
        {
            m_processProtectSelfHealCheck->setChecked((stateResponse.globalFlags & KSWORD_ARK_PROCESS_PROTECT_FLAG_SELF_HEAL_SCAN) != 0U);
        }
        if (m_processProtectScanIntervalSpin != nullptr && stateResponse.scanIntervalMs != 0U)
        {
            m_processProtectScanIntervalSpin->setValue(static_cast<int>(stateResponse.scanIntervalMs));
        }

        if (m_processProtectRuleTable != nullptr)
        {
            m_processProtectRuleTable->setRowCount(0);
        }
        const unsigned long safeRuleCount =
            std::min<unsigned long>(stateResponse.ruleCount, KSWORD_ARK_PROCESS_PROTECT_MAX_RULES);
        for (unsigned long ruleIndex = 0UL; ruleIndex < safeRuleCount; ++ruleIndex)
        {
            const KSWORD_ARK_PROCESS_PROTECT_RULE& protectRule = stateResponse.rules[ruleIndex];
            appendProcessProtectRuleRow(
                static_cast<quint32>(protectRule.targetKind),
                static_cast<quint32>(protectRule.targetProcessId),
                processProtectFixedWideToQString(protectRule.targetImage, KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS),
                static_cast<quint32>(protectRule.protectAccessMask),
                (protectRule.flags & KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_PROTECT_THREADS) != 0UL,
                (protectRule.flags & KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_ENABLED) != 0UL,
                processProtectFixedWideToQString(protectRule.ruleName, KSWORD_ARK_PROCESS_PROTECT_NAME_CHARS),
                static_cast<qint64>(stateResponse.ruleHitCounts[ruleIndex]),
                static_cast<quint32>(protectRule.kernelProtection),
                static_cast<quint32>(protectRule.flags &
                    (KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_APPLY_ON_CREATE |
                     KSWORD_ARK_PROCESS_PROTECT_RULE_FLAG_SELF_HEAL)),
                static_cast<quint32>(protectRule.hardenFlags),
                static_cast<qint64>(stateResponse.ruleKernelApplyCounts[ruleIndex]));
        }

        if (m_processProtectTrustedTable != nullptr)
        {
            m_processProtectTrustedTable->setRowCount(0);
        }
        const unsigned long safeTrustedCount =
            std::min<unsigned long>(stateResponse.trustedCount, KSWORD_ARK_PROCESS_PROTECT_MAX_TRUSTED);
        for (unsigned long trustedIndex = 0UL; trustedIndex < safeTrustedCount; ++trustedIndex)
        {
            const KSWORD_ARK_PROCESS_PROTECT_TRUSTED& trustedEntry = stateResponse.trusted[trustedIndex];
            appendProcessProtectTrustedRow(
                static_cast<quint32>(trustedEntry.kind),
                static_cast<quint32>(trustedEntry.processId),
                processProtectFixedWideToQString(trustedEntry.image, KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS));
        }

        setProcessProtectStatusText(buildProcessProtectStatusText(stateResponse));
    }

    // buildProcessProtectStatusText：
    // - 输入：R0 状态包；
    // - 处理：拼接能力状态、计数器和最近一次拦截；
    // - 返回：状态栏展示文本。
    QString buildProcessProtectStatusText(const KSWORD_ARK_PROCESS_PROTECT_STATE_RESPONSE& stateResponse) const
    {
        QStringList statusParts;
        if (stateResponse.capabilityStatus == KSWORD_ARK_PROCESS_PROTECT_STATUS_CALLBACK_UNAVAILABLE)
        {
            statusParts << kernelText("kernel.callback.intercept.process_protect.status.callback_unavailable",
                QStringLiteral("对象回调未注册（status=0x%1），本机无法执行进程保护。"))
                .arg(static_cast<quint32>(stateResponse.objectCallbackStatus), 8, 16, QChar('0'));
        }
        else
        {
            // 总开关关闭时驱动保留规则但不执行，结论放在最前面，避免只看到规则条数。
            if (stateResponse.ruleCount != 0U &&
                (stateResponse.globalFlags & KSWORD_ARK_PROCESS_PROTECT_FLAG_ENABLED) == 0U)
            {
                statusParts << kernelText("kernel.callback.intercept.process_protect.status.rules_inactive",
                    QStringLiteral("规则已下发，但进程保护未启用，当前不生效。请勾选“启用进程保护”后再次应用。"));

                // 关闭总开关不会清除已写入进程的内核保护，规则里设置了档位时补充说明。
                const unsigned long returnedRuleCount =
                    std::min<unsigned long>(stateResponse.ruleCount, KSWORD_ARK_PROCESS_PROTECT_MAX_RULES); // returnedRuleCount：状态包里有效的规则条数。
                bool hasKernelLevelRule = false; // hasKernelLevelRule：是否有规则设置了内核保护档位。
                for (unsigned long ruleIndex = 0UL; ruleIndex < returnedRuleCount; ++ruleIndex)
                {
                    if (stateResponse.rules[ruleIndex].kernelProtection != 0UL)
                    {
                        hasKernelLevelRule = true;
                        break;
                    }
                }
                if (hasKernelLevelRule)
                {
                    statusParts << kernelText("kernel.callback.intercept.process_protect.status.kernel_level_kept",
                        QStringLiteral("已施加的内核保护档位会保留到进程退出。"));
                }
            }
            statusParts << kernelText("kernel.callback.intercept.process_protect.status.summary",
                QStringLiteral("已从驱动刷新：规则 %1 条，信任 %2 条，配置版本 %3。"))
                .arg(stateResponse.ruleCount)
                .arg(stateResponse.trustedCount)
                .arg(static_cast<qulonglong>(stateResponse.configVersion));
        }

        statusParts << kernelText("kernel.callback.intercept.process_protect.status.counters",
            QStringLiteral("判定 %1 次，削权 %2 次，信任放行 %3 次。"))
            .arg(static_cast<qulonglong>(stateResponse.evaluatedCount))
            .arg(static_cast<qulonglong>(stateResponse.strippedCount))
            .arg(static_cast<qulonglong>(stateResponse.trustedBypassCount));

        statusParts << kernelText("kernel.callback.intercept.process_protect.status.kernel_counters",
            QStringLiteral("内核层：施加 %1 次，自愈 %2 次，失败 %3 次，加固 %4 次，在管进程 %5 个，巡检 %6ms。"))
            .arg(static_cast<qulonglong>(stateResponse.kernelApplyCount))
            .arg(static_cast<qulonglong>(stateResponse.selfHealCount))
            .arg(static_cast<qulonglong>(stateResponse.kernelApplyFailureCount))
            .arg(static_cast<qulonglong>(stateResponse.hardenApplyCount))
            .arg(stateResponse.trackedProcessCount)
            .arg(stateResponse.scanIntervalMs);

        if (stateResponse.lastKernelApplyStatus != 0)
        {
            statusParts << kernelText("kernel.callback.intercept.process_protect.status.kernel_last_failure",
                QStringLiteral("最近一次施加失败 status=0x%1（通常是本机 DynData 缺少 EPROCESS 偏移）。"))
                .arg(static_cast<quint32>(stateResponse.lastKernelApplyStatus), 8, 16, QChar('0'));
        }

        if (stateResponse.lastTamperUtc100ns != 0ULL)
        {
            const QString tamperImageText =
                processProtectFixedWideToQString(stateResponse.lastTamperImage, KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS);
            statusParts << kernelText("kernel.callback.intercept.process_protect.status.last_tamper",
                QStringLiteral("最近一次篡改：%1 PID %2（%3）的保护被改成 0x%4，已恢复为 0x%5，规则 %6。"))
                .arg(utc100nsToDisplayText(static_cast<quint64>(stateResponse.lastTamperUtc100ns)))
                .arg(stateResponse.lastTamperProcessId)
                .arg(tamperImageText.isEmpty() ? QStringLiteral("-") : tamperImageText)
                .arg(stateResponse.lastTamperObservedProtection, 2, 16, QChar('0'))
                .arg(stateResponse.lastTamperExpectedProtection, 2, 16, QChar('0'))
                .arg(stateResponse.lastTamperRuleId);
        }

        if (stateResponse.lastBlockedUtc100ns != 0ULL)
        {
            const QString initiatorText =
                processProtectFixedWideToQString(stateResponse.lastBlockedInitiatorImage, KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS);
            const QString targetText =
                processProtectFixedWideToQString(stateResponse.lastBlockedTargetImage, KSWORD_ARK_PROCESS_PROTECT_IMAGE_CHARS);
            statusParts << kernelText("kernel.callback.intercept.process_protect.status.last_blocked",
                QStringLiteral("最近一次：%1 发起方 PID %2（%3）访问 PID %4（%5），规则 %6，0x%7 → 0x%8。"))
                .arg(utc100nsToDisplayText(static_cast<quint64>(stateResponse.lastBlockedUtc100ns)))
                .arg(stateResponse.lastBlockedInitiatorPid)
                .arg(initiatorText.isEmpty() ? QStringLiteral("-") : initiatorText)
                .arg(stateResponse.lastBlockedTargetPid)
                .arg(targetText.isEmpty() ? QStringLiteral("-") : targetText)
                .arg(stateResponse.lastBlockedRuleId)
                .arg(stateResponse.lastBlockedOriginalAccess, 8, 16, QChar('0'))
                .arg(stateResponse.lastBlockedGrantedAccess, 8, 16, QChar('0'));
        }
        return statusParts.join(QLatin1Char(' '));
    }

    void createRuleTableTab(quint32 callbackType, const char* navigationId)
    {
        auto* tabPage = new QWidget(m_ruleTabWidget);
        auto* tabLayout = new QVBoxLayout(tabPage);
        tabLayout->setContentsMargins(0, 0, 0, 0);
        tabLayout->setSpacing(0);

        auto* ruleTable = new ks::ui::VisibleTableWidget(tabPage);
        // 六类回调规则编辑表沿用配置导入导出，不混入现场快照动作。
        ks::ui::SetTableActionBarMode(ruleTable, ks::ui::TableActionBarMode::None);
        ruleTable->setColumnCount(static_cast<int>(RuleColumn::Count));
        ruleTable->setHorizontalHeaderLabels(QStringList{
            kernelText("kernel.callback.intercept.rule.header.enabled", QStringLiteral("启用")),
            QStringLiteral("RuleID"),
            QStringLiteral("GroupID"),
            kernelText("kernel.callback.intercept.rule.header.name", QStringLiteral("规则名称")),
            kernelText("kernel.callback.intercept.rule.header.operation", QStringLiteral("操作类型")),
            kernelText("kernel.callback.intercept.rule.header.match_mode", QStringLiteral("匹配模式")),
            kernelText("kernel.callback.intercept.rule.header.action", QStringLiteral("动作")),
            kernelText("kernel.callback.intercept.rule.header.timeout_ms", QStringLiteral("超时毫秒")),
            kernelText("kernel.callback.intercept.rule.header.timeout_decision", QStringLiteral("超时决策")),
            kernelText("kernel.callback.intercept.rule.header.priority", QStringLiteral("优先级"))
            });
        // 表头悬停说明：每列一句话写明用途、单位与生效前提，表头文字保持不变。
        using ksword::callback_intercept::CallbackRuleField;
        const QList<QPair<RuleColumn, CallbackRuleField>> headerHelpList{
            { RuleColumn::Enabled, CallbackRuleField::Enabled },
            { RuleColumn::RuleId, CallbackRuleField::RuleId },
            { RuleColumn::GroupId, CallbackRuleField::GroupId },
            { RuleColumn::RuleName, CallbackRuleField::RuleName },
            { RuleColumn::OperationMask, CallbackRuleField::OperationMask },
            { RuleColumn::MatchMode, CallbackRuleField::MatchMode },
            { RuleColumn::Action, CallbackRuleField::Action },
            { RuleColumn::TimeoutMs, CallbackRuleField::TimeoutMs },
            { RuleColumn::TimeoutDefaultDecision, CallbackRuleField::TimeoutDefaultDecision },
            { RuleColumn::Priority, CallbackRuleField::Priority }
        };
        for (const QPair<RuleColumn, CallbackRuleField>& headerHelp : headerHelpList)
        {
            QTableWidgetItem* const headerItem = ruleTable->horizontalHeaderItem(static_cast<int>(headerHelp.first));
            if (headerItem != nullptr)
            {
                headerItem->setToolTip(ksword::callback_intercept::CallbackRuleFieldToolTip(headerHelp.second));
            }
        }
        ruleTable->setSelectionBehavior(QAbstractItemView::SelectRows);
        ruleTable->setSelectionMode(QAbstractItemView::SingleSelection);
        ruleTable->setEditTriggers(
            QAbstractItemView::DoubleClicked |
            QAbstractItemView::SelectedClicked |
            QAbstractItemView::EditKeyPressed);
        ruleTable->setItemDelegate(new OpaqueTableEditorDelegate(ruleTable));
        ruleTable->setProperty("ksword_preserve_custom_table_delegate", true);
        ruleTable->setSortingEnabled(false);
        ruleTable->setWordWrap(false);
        ruleTable->setContextMenuPolicy(Qt::CustomContextMenu);
        ruleTable->verticalHeader()->setVisible(false);
        ruleTable->setAlternatingRowColors(true);
        ruleTable->setHorizontalScrollMode(QAbstractItemView::ScrollPerPixel);
        ruleTable->setStyleSheet(callbackRuleTableStyle());
        applyCallbackTableTransparency(ruleTable);

        // 表头允许用户拖动调整列宽；默认宽度优先压缩身份列，把空间留给操作和匹配字段。
        QHeaderView* ruleHeader = ruleTable->horizontalHeader();
        ruleHeader->setSectionResizeMode(QHeaderView::Interactive);
        ruleHeader->setStretchLastSection(false);
        ruleHeader->setSectionsMovable(false);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::Enabled), 42);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::RuleId), 58);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::GroupId), 96);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::RuleName), 170);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::OperationMask), 480);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::MatchMode), 104);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::Action), 104);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::TimeoutMs), 72);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::TimeoutDefaultDecision), 78);
        ruleTable->setColumnWidth(static_cast<int>(RuleColumn::Priority), 58);
        tabLayout->addWidget(ruleTable, 1);

        connect(ruleTable, &QTableWidget::itemChanged, m_hostPage, [this](QTableWidgetItem*) {
            if (m_ignoreUiSignal)
            {
                return;
            }
            setDirtyState(true);
        });
        connect(ruleTable, &QWidget::customContextMenuRequested, m_hostPage, [this, ruleTable, callbackType](const QPoint& localPos) {
            showRuleTableContextMenu(ruleTable, callbackType, localPos);
        });

        ruleTable->viewport()->installEventFilter(this);
        connect(ruleTable->verticalScrollBar(), &QScrollBar::valueChanged, this, [this](int) { scheduleRuleProjection(); });
        const int tabIndex = ksword::kernel_navigation::addTab(m_ruleTabWidget, tabPage, navigationId);
        m_tabCallbackTypeMap.insert(tabIndex, callbackType);
        m_ruleTableMap.insert(callbackType, ruleTable);
    }

    bool collectRuleByLogicalIndex(
        QTableWidget* ruleTable,
        const quint32 callbackType,
        const int logicalRuleIndex,
        CallbackRuleModel* ruleOut,
        QString* errorTextOut) const
    {
        if (ruleOut == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.validation.rule_out_null", QStringLiteral("内部错误：ruleOut 为空。"));
            }
            return false;
        }
        if (ruleTable == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.validation.rule_table_null", QStringLiteral("内部错误：ruleTable 为空。"));
            }
            return false;
        }

        QList<CallbackRuleModel> ruleList;
        if (!collectRuleListFromTable(ruleTable, callbackType, &ruleList, errorTextOut))
        {
            return false;
        }
        if (logicalRuleIndex < 0 || logicalRuleIndex >= ruleList.size())
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.validation.no_selected_rule", QStringLiteral("当前未选中有效规则。"));
            }
            return false;
        }

        *ruleOut = ruleList.at(logicalRuleIndex);
        return true;
    }

    void copyCurrentRuleToClipboard(
        QTableWidget* ruleTable,
        const quint32 callbackType)
    {
        if (ruleTable == nullptr)
        {
            return;
        }

        const int logicalRuleIndex = currentRuleLogicalIndex(ruleTable);
        if (logicalRuleIndex < 0)
        {
            return;
        }

        CallbackRuleModel selectedRuleModel;
        QString errorText;
        if (!collectRuleByLogicalIndex(
            ruleTable,
            callbackType,
            logicalRuleIndex,
            &selectedRuleModel,
            &errorText))
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.clipboard.copy_failed", QStringLiteral("复制规则失败：%1")).arg(errorText));
            appendAppLog(kernelText("kernel.callback.intercept.clipboard.copy_failed", QStringLiteral("复制规则失败：%1")).arg(errorText));
            return;
        }

        QClipboard* clipboard = QApplication::clipboard();
        if (clipboard == nullptr)
        {
            appendAppLog(kernelText("kernel.callback.intercept.clipboard.unavailable_copy", QStringLiteral("复制规则失败：系统剪贴板不可用。")));
            return;
        }

        clipboard->setText(serializeRuleToClipboardText(selectedRuleModel));
        appendAppLog(
            kernelText("kernel.callback.intercept.clipboard.copy_success", QStringLiteral("已复制规则到剪贴板：ruleId=%1，类型=%2"))
            .arg(selectedRuleModel.ruleId)
            .arg(callbackTypeToDisplayText(callbackType)));
    }

    void pasteRuleFromClipboard(
        QTableWidget* ruleTable,
        const quint32 callbackType)
    {
        if (!m_pendingRuleRows.value(callbackType).isEmpty()) return;
        if (ruleTable == nullptr)
        {
            return;
        }

        QClipboard* clipboard = QApplication::clipboard();
        if (clipboard == nullptr)
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.clipboard.unavailable_paste", QStringLiteral("粘贴失败：系统剪贴板不可用。")));
            appendAppLog(kernelText("kernel.callback.intercept.clipboard.unavailable_paste", QStringLiteral("粘贴失败：系统剪贴板不可用。")));
            return;
        }

        const QString clipboardText = clipboard->text().trimmed();
        if (clipboardText.isEmpty())
        {
            QMessageBox::information(
                m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.clipboard.empty", QStringLiteral("剪贴板为空，无法粘贴规则。")));
            return;
        }

        CallbackRuleModel pastedRuleModel;
        QString parseErrorText;
        if (!deserializeRuleFromClipboardText(clipboardText, &pastedRuleModel, &parseErrorText))
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.clipboard.paste_failed", QStringLiteral("粘贴失败：%1")).arg(parseErrorText));
            appendAppLog(kernelText("kernel.callback.intercept.clipboard.paste_failed", QStringLiteral("粘贴失败：%1")).arg(parseErrorText));
            return;
        }

        const quint32 sourceCallbackType = pastedRuleModel.callbackType;
        pastedRuleModel.ruleId = allocateNextRuleId();
        pastedRuleModel.callbackType = callbackType;
        pastedRuleModel.initiatorPattern = normalizeMatchAllPattern(pastedRuleModel.initiatorPattern);
        pastedRuleModel.targetPattern = normalizeMatchAllPattern(pastedRuleModel.targetPattern);
        if (pastedRuleModel.ruleName.trimmed().isEmpty())
        {
            pastedRuleModel.ruleName = kernelText("kernel.callback.intercept.clipboard.default_rule_name", QStringLiteral("规则%1")).arg(pastedRuleModel.ruleId);
        }
        if (pastedRuleModel.comment.trimmed().isEmpty())
        {
            pastedRuleModel.comment = kernelText("kernel.callback.intercept.clipboard.pasted_rule_comment", QStringLiteral("粘贴规则"));
        }

        addDefaultGroupIfNeeded();
        if (!groupExists(pastedRuleModel.groupId))
        {
            pastedRuleModel.groupId = firstGroupId();
        }
        if (pastedRuleModel.groupId == 0U)
        {
            QMessageBox::warning(
                m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.clipboard.no_group", QStringLiteral("粘贴失败：当前没有可用规则组。")));
            appendAppLog(kernelText("kernel.callback.intercept.clipboard.no_group", QStringLiteral("粘贴失败：当前没有可用规则组。")));
            return;
        }

        if (pastedRuleModel.operationMask == 0U)
        {
            pastedRuleModel.operationMask = defaultOperationMaskByType(callbackType);
        }

        const QList<QPair<QString, quint32>> matchModeOptionList = allowedMatchModeListByType(callbackType);
        if (!containsOptionValue(matchModeOptionList, pastedRuleModel.matchMode))
        {
            pastedRuleModel.matchMode = matchModeOptionList.isEmpty()
                ? KSWORD_ARK_MATCH_MODE_EXACT
                : matchModeOptionList.front().second;
        }

        const QList<QPair<QString, quint32>> actionOptionList = allowedActionListByType(callbackType);
        if (!containsOptionValue(actionOptionList, pastedRuleModel.action))
        {
            pastedRuleModel.action = actionOptionList.isEmpty()
                ? KSWORD_ARK_RULE_ACTION_LOG_ONLY
                : actionOptionList.front().second;
        }

        if ((callbackType == KSWORD_ARK_CALLBACK_TYPE_REGISTRY ||
            callbackType == KSWORD_ARK_CALLBACK_TYPE_MINIFILTER) &&
            pastedRuleModel.matchMode == KSWORD_ARK_MATCH_MODE_REGEX &&
            pastedRuleModel.action != KSWORD_ARK_RULE_ACTION_ASK_USER &&
            containsOptionValue(actionOptionList, KSWORD_ARK_RULE_ACTION_ASK_USER))
        {
            pastedRuleModel.action = KSWORD_ARK_RULE_ACTION_ASK_USER;
        }

        if (pastedRuleModel.action == KSWORD_ARK_RULE_ACTION_ASK_USER)
        {
            if (pastedRuleModel.timeoutMs == 0U)
            {
                pastedRuleModel.timeoutMs = 5000U;
            }
        }
        else
        {
            pastedRuleModel.timeoutMs = 0U;
        }
        if (pastedRuleModel.timeoutDefaultDecision != KSWORD_ARK_DECISION_ALLOW &&
            pastedRuleModel.timeoutDefaultDecision != KSWORD_ARK_DECISION_DENY)
        {
            pastedRuleModel.timeoutDefaultDecision = KSWORD_ARK_DECISION_ALLOW;
        }

        pastedRuleModel.priority = (ruleCountOfTable(ruleTable) + 1) * 10;

        m_ignoreUiSignal = true;
        appendRuleRow(ruleTable, callbackType, pastedRuleModel);
        m_ignoreUiSignal = false;

        const int newHeaderRow = ruleTable->rowCount() - 2;
        if (newHeaderRow >= 0)
        {
            ruleTable->setCurrentCell(newHeaderRow, static_cast<int>(RuleColumn::RuleName));
        }
        setDirtyState(true);

        if (sourceCallbackType != callbackType)
        {
            appendAppLog(
                kernelText("kernel.callback.intercept.clipboard.type_converted", QStringLiteral("剪贴板规则类型已转换：%1 -> %2"))
                .arg(callbackTypeToDisplayText(sourceCallbackType))
                .arg(callbackTypeToDisplayText(callbackType)));
        }
        appendAppLog(kernelText("kernel.callback.intercept.clipboard.paste_success", QStringLiteral("已从剪贴板粘贴规则：newRuleId=%1")).arg(pastedRuleModel.ruleId));
    }

    void showRuleTableContextMenu(
        QTableWidget* ruleTable,
        const quint32 callbackType,
        const QPoint& localPos)
    {
        if (ruleTable == nullptr)
        {
            return;
        }

        const int clickedRow = ruleTable->rowAt(localPos.y());
        if (clickedRow >= 0)
        {
            const int headerRow = normalizeRuleHeaderRow(clickedRow);
            if (headerRow >= 0)
            {
                ruleTable->setCurrentCell(headerRow, static_cast<int>(RuleColumn::RuleName));
            }
        }

        const int logicalRuleIndex = currentRuleLogicalIndex(ruleTable);
        const int ruleCount = ruleCountOfTable(ruleTable);
        const bool hasCurrentRule = (logicalRuleIndex >= 0 && logicalRuleIndex < ruleCount);

        QMenu contextMenu(ruleTable);
        contextMenu.setStyleSheet(callbackRuleContextMenuStyle());
        QAction* addRuleAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/plus.svg")),
            kernelText("kernel.callback.intercept.context_menu.add_rule", QStringLiteral("新增规则")));
        QAction* removeRuleAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/log_clear.svg")),
            kernelText("kernel.callback.intercept.context_menu.remove_rule", QStringLiteral("删除当前规则")));
        QAction* moveUpRuleAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/file_nav_up.svg")),
            kernelText("kernel.callback.intercept.context_menu.move_up", QStringLiteral("上移当前规则")));
        QAction* moveDownRuleAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/codeeditor_goto.svg")),
            kernelText("kernel.callback.intercept.context_menu.move_down", QStringLiteral("下移当前规则")));
        contextMenu.addSeparator();
        QAction* copyRuleAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/process_copy_row.svg")),
            kernelText("kernel.callback.intercept.context_menu.copy_rule", QStringLiteral("复制规则文本")));
        QAction* pasteRuleAction = contextMenu.addAction(
            QIcon(QStringLiteral(":/Icon/codeeditor_paste.svg")),
            kernelText("kernel.callback.intercept.context_menu.paste_rule", QStringLiteral("粘贴为新规则")));

        const bool projectionComplete = m_pendingRuleRows.value(callbackType).isEmpty();
        addRuleAction->setEnabled(projectionComplete);
        removeRuleAction->setEnabled(projectionComplete && hasCurrentRule);
        moveUpRuleAction->setEnabled(projectionComplete && hasCurrentRule && logicalRuleIndex > 0);
        moveDownRuleAction->setEnabled(projectionComplete && hasCurrentRule && logicalRuleIndex < (ruleCount - 1));
        copyRuleAction->setEnabled(hasCurrentRule);
        pasteRuleAction->setEnabled(projectionComplete && QApplication::clipboard() != nullptr &&
            !QApplication::clipboard()->text().trimmed().isEmpty());

        QAction* selectedAction = contextMenu.exec(ruleTable->viewport()->mapToGlobal(localPos));
        if (selectedAction == nullptr)
        {
            return;
        }

        if (m_ruleTabWidget != nullptr)
        {
            const int tabIndex = m_tabCallbackTypeMap.key(callbackType, -1);
            if (tabIndex >= 0 && tabIndex != m_ruleTabWidget->currentIndex())
            {
                m_ruleTabWidget->setCurrentIndex(tabIndex);
            }
        }

        if (selectedAction != copyRuleAction && !m_pendingRuleRows.value(callbackType).isEmpty()) return;
        if (selectedAction == addRuleAction)
        {
            addRuleToCurrentTab();
            return;
        }
        if (selectedAction == removeRuleAction)
        {
            removeCurrentRule();
            return;
        }
        if (selectedAction == moveUpRuleAction)
        {
            moveCurrentRule(-1);
            return;
        }
        if (selectedAction == moveDownRuleAction)
        {
            moveCurrentRule(1);
            return;
        }
        if (selectedAction == copyRuleAction)
        {
            copyCurrentRuleToClipboard(ruleTable, callbackType);
            return;
        }
        if (selectedAction == pasteRuleAction)
        {
            pasteRuleFromClipboard(ruleTable, callbackType);
            return;
        }
    }

    void addDefaultGroupIfNeeded()
    {
        if (m_groupTable->rowCount() > 0)
        {
            return;
        }

        CallbackRuleGroupModel defaultGroup;
        defaultGroup.groupId = 1U;
        defaultGroup.groupName = kernelText("kernel.callback.intercept.default_group.name", QStringLiteral("默认组"));
        defaultGroup.enabled = true;
        defaultGroup.priority = 10;
        defaultGroup.comment = kernelText("kernel.callback.intercept.default_group.comment", QStringLiteral("默认规则组"));
        appendGroupRow(defaultGroup);
        m_groupTable->setCurrentCell(0, static_cast<int>(GroupColumn::Name));
    }

    void appendGroupRow(const CallbackRuleGroupModel& groupModel)
    {
        const int rowIndex = m_groupTable->rowCount();
        m_groupTable->insertRow(rowIndex);

        m_groupTable->setItem(rowIndex, static_cast<int>(GroupColumn::Id), makeReadOnlyItem(QString::number(groupModel.groupId)));
        m_groupTable->setItem(rowIndex, static_cast<int>(GroupColumn::Name), new QTableWidgetItem(groupModel.groupName));

        auto* enabledItem = new QTableWidgetItem();
        enabledItem->setFlags(enabledItem->flags() | Qt::ItemIsUserCheckable);
        enabledItem->setCheckState(groupModel.enabled ? Qt::Checked : Qt::Unchecked);
        m_groupTable->setItem(rowIndex, static_cast<int>(GroupColumn::Enabled), enabledItem);

        m_groupTable->setItem(rowIndex, static_cast<int>(GroupColumn::Priority), new QTableWidgetItem(QString::number(groupModel.priority)));
        m_groupTable->setItem(rowIndex, static_cast<int>(GroupColumn::Comment), new QTableWidgetItem(groupModel.comment));
    }

    void setDirtyState(const bool dirtyState)
    {
        if (dirtyState) ++m_editRevision;
        m_dirty = dirtyState;
        updateStatusLabel();
    }

    void appendAppLog(const QString& logText)
    {
        if (m_appLogEditor == nullptr)
        {
            return;
        }
        const QString lineText = QStringLiteral("[%1] %2")
            .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")))
            .arg(logText);
        m_appLogEditor->appendPlainText(lineText);
    }

    void appendEventLog(const QString& logText)
    {
        if (m_eventLogEditor == nullptr)
        {
            return;
        }
        const QString lineText = QStringLiteral("[%1] %2")
            .arg(QDateTime::currentDateTime().toString(QStringLiteral("HH:mm:ss")))
            .arg(logText);
        m_eventLogArchive.push_back(lineText);
        m_pendingEventLogLines.push_back(lineText);
        while (m_pendingEventLogLines.size() > 4096) m_pendingEventLogLines.removeFirst();
        if (m_eventLogEditor->isVisible() && !m_eventLogFlushTimer->isActive()) m_eventLogFlushTimer->start();
    }

    void flushEventLogWindow()
    {
        if (m_eventLogEditor == nullptr || !m_eventLogEditor->isVisible() || m_pendingEventLogLines.isEmpty()) return;
        const auto lines = std::exchange(m_pendingEventLogLines, {});
        m_eventLogEditor->appendPlainText(lines.join(QLatin1Char('\n')));
    }

    void openCompleteEventLog()
    {
        auto* dialog = new QDialog(m_hostPage);
        dialog->setAttribute(Qt::WA_DeleteOnClose);
        dialog->setWindowTitle(kernelText("kernel.callback.intercept.logs.full_title", QStringLiteral("完整事件日志（%1 条）")).arg(m_eventLogArchive.size()));
        auto* layout = new QVBoxLayout(dialog);
        ks::ui::StyleSecondaryWindow(dialog);
        ks::ui::StyleSecondaryContentLayout(layout);
        auto* editor = new CodeEditorWidget(dialog);
        editor->setReadOnly(true);
        editor->setReadOnlyExportEnabled(true);
        editor->setRawText(m_eventLogArchive.join(QLatin1Char('\n')));
        layout->addWidget(editor, 1);
        ks::ui::applyResponsiveWindowGeometry(dialog, m_hostPage, QSize(1000, 720), QSize(480, 320));
        dialog->show();
    }

    quint32 allocateNextGroupId() const
    {
        quint32 maxGroupId = 0U;
        for (int rowIndex = 0; rowIndex < m_groupTable->rowCount(); ++rowIndex)
        {
            QTableWidgetItem* groupIdItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Id));
            if (groupIdItem == nullptr)
            {
                continue;
            }
            quint32 groupId = 0U;
            if (parseUnsignedText(groupIdItem->text(), &groupId))
            {
                maxGroupId = std::max(maxGroupId, groupId);
            }
        }
        return maxGroupId + 1U;
    }

    quint32 allocateNextRuleId() const
    {
        quint32 maxRuleId = 0U;
        for (auto iterator = m_ruleTableMap.begin(); iterator != m_ruleTableMap.end(); ++iterator)
        {
            const QTableWidget* ruleTable = iterator.value();
            if (ruleTable == nullptr)
            {
                continue;
            }
            for (int rowIndex = 0; rowIndex < ruleTable->rowCount(); ++rowIndex)
            {
                const QTableWidgetItem* ruleIdItem = ruleTable->item(rowIndex, static_cast<int>(RuleColumn::RuleId));
                if (ruleIdItem == nullptr)
                {
                    continue;
                }
                quint32 ruleId = 0U;
                if (parseUnsignedText(ruleIdItem->text(), &ruleId))
                {
                    maxRuleId = std::max(maxRuleId, ruleId);
                }
            }
        }
        for (auto iterator = m_pendingRuleRows.cbegin(); iterator != m_pendingRuleRows.cend(); ++iterator)
            for (const auto& rule : iterator.value()) maxRuleId = std::max(maxRuleId, rule.ruleId);
        return maxRuleId + 1U;
    }

    quint32 firstGroupId() const
    {
        for (int rowIndex = 0; rowIndex < m_groupTable->rowCount(); ++rowIndex)
        {
            QTableWidgetItem* groupIdItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Id));
            if (groupIdItem == nullptr)
            {
                continue;
            }
            quint32 groupId = 0U;
            if (parseUnsignedText(groupIdItem->text(), &groupId))
            {
                return groupId;
            }
        }
        return 0U;
    }

    bool groupExists(const quint32 groupId) const
    {
        if (groupId == 0U)
        {
            return false;
        }

        for (int rowIndex = 0; rowIndex < m_groupTable->rowCount(); ++rowIndex)
        {
            QTableWidgetItem* groupIdItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Id));
            if (groupIdItem == nullptr)
            {
                continue;
            }
            quint32 currentGroupId = 0U;
            if (parseUnsignedText(groupIdItem->text(), &currentGroupId) && currentGroupId == groupId)
            {
                return true;
            }
        }
        return false;
    }

    void setRuleHeaderCell(
        QTableWidget* ruleTable,
        const int headerRow,
        const RuleColumn column,
        QTableWidgetItem* item)
    {
        // 作用：写入第一排普通单元格，同时清理旧 span，保证重建表格后列宽可调。
        // 入参 ruleTable/headerRow/column/item：目标表、第一排、列枚举和待接管 item。
        if (ruleTable == nullptr || item == nullptr)
        {
            delete item;
            return;
        }

        ruleTable->setSpan(headerRow, static_cast<int>(column), 1, 1);
        ruleTable->setItem(headerRow, static_cast<int>(column), item);
    }

    void setRuleHeaderWidget(
        QTableWidget* ruleTable,
        const int headerRow,
        const RuleColumn column,
        QWidget* widget)
    {
        // 作用：写入第一排控件单元格，所有字段保持表头约束。
        // 入参 widget：Qt 会接管生命周期，空指针时只清理 span。
        if (ruleTable == nullptr)
        {
            delete widget;
            return;
        }

        ruleTable->setSpan(headerRow, static_cast<int>(column), 1, 1);
        ruleTable->setCellWidget(headerRow, static_cast<int>(column), widget);
    }

    void setRuleDetailWidget(
        QTableWidget* ruleTable,
        const int detailRow,
        QWidget* detailWidget)
    {
        // 作用：让第二排从 GroupID 列开始横跨右侧字段区，保留左侧固定身份列。
        // 入参 detailWidget：包含发起程序、目标程序、备注三段 1:1:1 布局的容器。
        if (ruleTable == nullptr)
        {
            delete detailWidget;
            return;
        }

        const int firstColumn = static_cast<int>(RuleColumn::GroupId);
        const int columnCount = static_cast<int>(RuleColumn::Count) - firstColumn;
        ruleTable->setSpan(detailRow, firstColumn, 1, columnCount);
        ruleTable->setCellWidget(detailRow, firstColumn, detailWidget);
    }

    void setRuleIdentityColumnSpan(
        QTableWidget* ruleTable,
        const int headerRow)
    {
        // 作用：把“启用”和 RuleID 固定为跨两排的窄列，右侧再承载规则主体和匹配详情。
        // 入参 ruleTable/headerRow：目标规则表与当前规则第一排；无返回值。
        if (ruleTable == nullptr)
        {
            return;
        }

        ruleTable->setSpan(headerRow, static_cast<int>(RuleColumn::Enabled), 2, 1);
        ruleTable->setSpan(headerRow, static_cast<int>(RuleColumn::RuleId), 2, 1);
    }

    QWidget* createOperationMaskPanel(
        QTableWidget* ruleTable,
        const quint32 callbackType,
        const quint32 operationMask)
    {
        // 作用：创建第一排“操作类型”复选框面板，并追加“自定义掩码”输入。
        // 入参 operationMask：当前规则掩码；返回：可直接放入 QTableWidget 的 QWidget。
        auto* operationPanel = new QWidget(ruleTable);
        operationPanel->setObjectName(QStringLiteral("ksCallbackRuleOperationPanel"));
        const bool allowWallpaperThroughOperationPanel = callbackAllowWallpaperThroughControls();
        operationPanel->setAutoFillBackground(!allowWallpaperThroughOperationPanel);
        operationPanel->setAttribute(Qt::WA_StyledBackground, !allowWallpaperThroughOperationPanel);
        operationPanel->setStyleSheet(callbackRulePanelStyle());

        auto* panelLayout = new QGridLayout(operationPanel);
        panelLayout->setContentsMargins(3, 1, 3, 1);
        panelLayout->setHorizontalSpacing(6);
        panelLayout->setVerticalSpacing(2);

        // kOperationCheckColumns 作用：基础操作位按四列排布，注册表 8 个位正好压成两排。
        constexpr int kOperationCheckColumns = 4;
        constexpr int kOperationTotalColumns = 6;
        const QList<QPair<QString, quint32>> operationBitList = operationCheckboxListByType(callbackType);
        for (int bitIndex = 0; bitIndex < operationBitList.size(); ++bitIndex)
        {
            const QPair<QString, quint32>& bitPair = operationBitList.at(bitIndex);
            auto* checkBox = new QCheckBox(bitPair.first, operationPanel);
            checkBox->setProperty("operationMaskBit", QVariant::fromValue(bitPair.second));
            checkBox->setChecked((operationMask & bitPair.second) == bitPair.second);
            checkBox->setToolTip(
                kernelText("kernel.callback.intercept.operation.tooltip", QStringLiteral("%1：%2"))
                .arg(bitPair.first, operationMaskToText(bitPair.second)));
            connect(checkBox, &QCheckBox::toggled, m_hostPage, [this](bool) {
                if (!m_ignoreUiSignal)
                {
                    setDirtyState(true);
                }
            });

            const int rowIndex = bitIndex / kOperationCheckColumns;
            const int columnIndex = bitIndex % kOperationCheckColumns;
            panelLayout->addWidget(checkBox, rowIndex, columnIndex, Qt::Alignment());
        }

        quint32 checkedOperationMask = 0U;
        for (const QPair<QString, quint32>& bitPair : operationBitList)
        {
            if ((operationMask & bitPair.second) == bitPair.second)
            {
                checkedOperationMask |= bitPair.second;
            }
        }

        const quint32 customMask = operationMask & ~checkedOperationMask;
        auto* customMaskEdit = new QLineEdit(operationPanel);
        customMaskEdit->setObjectName(QStringLiteral("ksCallbackRuleCustomMaskEdit"));
        customMaskEdit->setPlaceholderText(kernelText("kernel.callback.intercept.operation.custom_mask", QStringLiteral("自定义掩码")));
        customMaskEdit->setText(customMask != 0U ? operationMaskToText(customMask) : QString());
        customMaskEdit->setToolTip(kernelText("kernel.callback.intercept.operation.custom_mask_tooltip", QStringLiteral("输入十六进制或十进制掩码；缺少 0x 前缀时会自动补全（大小写不敏感）。")));
        applyRuleLineEditStyle(customMaskEdit);

        connect(customMaskEdit, &QLineEdit::textEdited, m_hostPage, [this](const QString&) {
            if (!m_ignoreUiSignal)
            {
                setDirtyState(true);
            }
        });
        connect(customMaskEdit, &QLineEdit::editingFinished, m_hostPage, [customMaskEdit]() {
            normalizeCustomMaskEditText(customMaskEdit);
        });

        // customRowIndex 作用：小类型把自定义掩码放在第一排；注册表等多位类型放在第二排右侧。
        const int operationBitCount = static_cast<int>(operationBitList.size());
        const int customRowIndex = (operationBitCount > kOperationCheckColumns) ? 1 : 0;
        auto* customMaskLabel = new QLabel(kernelText("kernel.callback.intercept.operation.custom_mask", QStringLiteral("自定义掩码")), operationPanel);
        customMaskLabel->setObjectName(QStringLiteral("ksCallbackRuleFieldTitle"));
        panelLayout->addWidget(customMaskLabel, customRowIndex, 4, 1, 1);
        panelLayout->addWidget(customMaskEdit, customRowIndex, 5, 1, 1);
        for (int columnIndex = 0; columnIndex < kOperationTotalColumns; ++columnIndex)
        {
            const int stretchValue = (columnIndex == 5) ? 2 : 1;
            panelLayout->setColumnStretch(columnIndex, stretchValue);
        }

        return operationPanel;
    }

    QLineEdit* createRuleDetailEdit(
        QWidget* parentWidget,
        const QString& titleText,
        const QString& valueText,
        const QString& placeholderText)
    {
        // 作用：创建第二排三等分字段编辑器，统一标题、占位符和样式。
        // 返回：QLineEdit 指针，调用方用 objectName 再区分字段用途。
        auto* edit = new QLineEdit(parentWidget);
        edit->setText(valueText);
        edit->setPlaceholderText(placeholderText);
        edit->setToolTip(titleText);
        applyRuleLineEditStyle(edit);
        return edit;
    }

    QWidget* createRuleDetailPanel(
        QTableWidget* ruleTable,
        const quint32 callbackType,
        const CallbackRuleModel& ruleModel)
    {
        // 作用：创建第二排横向贯通详情面板，三段字段按 1:1:1 自动分配宽度。
        // 入参 ruleModel：当前规则值；返回：可放入 detailRow 的 QWidget。
        auto* detailPanel = new QWidget(ruleTable);
        detailPanel->setObjectName(QStringLiteral("ksCallbackRuleDetailPanel"));
        const bool allowWallpaperThroughDetailPanel = callbackAllowWallpaperThroughControls();
        detailPanel->setAutoFillBackground(!allowWallpaperThroughDetailPanel);
        detailPanel->setAttribute(Qt::WA_StyledBackground, !allowWallpaperThroughDetailPanel);
        detailPanel->setStyleSheet(callbackRulePanelStyle());

        auto* detailLayout = new QGridLayout(detailPanel);
        detailLayout->setContentsMargins(6, 4, 6, 4);
        detailLayout->setHorizontalSpacing(8);
        detailLayout->setVerticalSpacing(3);

        const QStringList titleList{
            kernelText("kernel.callback.intercept.detail.initiator", QStringLiteral("发起程序匹配")),
            kernelText("kernel.callback.intercept.detail.target", QStringLiteral("目标程序匹配")),
            kernelText("kernel.callback.intercept.detail.comment", QStringLiteral("备注"))
        };
        for (int columnIndex = 0; columnIndex < titleList.size(); ++columnIndex)
        {
            auto* titleLabel = new QLabel(titleList.at(columnIndex), detailPanel);
            titleLabel->setObjectName(QStringLiteral("ksCallbackRuleFieldTitle"));
            detailLayout->addWidget(titleLabel, 0, columnIndex);
            detailLayout->setColumnStretch(columnIndex, 1);
        }

        QLineEdit* initiatorEdit = createRuleDetailEdit(
            detailPanel,
            titleList.at(0),
            ruleModel.initiatorPattern,
            initiatorPlaceholderByType(callbackType));
        initiatorEdit->setObjectName(QStringLiteral("ksCallbackRuleInitiatorEdit"));

        QLineEdit* targetEdit = createRuleDetailEdit(
            detailPanel,
            titleList.at(1),
            ruleModel.targetPattern,
            targetPlaceholderByType(callbackType));
        targetEdit->setObjectName(QStringLiteral("ksCallbackRuleTargetEdit"));

        QLineEdit* commentEdit = createRuleDetailEdit(
            detailPanel,
            titleList.at(2),
            ruleModel.comment,
            kernelText("kernel.callback.intercept.detail.comment_placeholder", QStringLiteral("备注")));
        commentEdit->setObjectName(QStringLiteral("ksCallbackRuleCommentEdit"));

        const QList<QLineEdit*> editList{ initiatorEdit, targetEdit, commentEdit };
        for (int columnIndex = 0; columnIndex < editList.size(); ++columnIndex)
        {
            QLineEdit* edit = editList.at(columnIndex);
            connect(edit, &QLineEdit::textEdited, m_hostPage, [this](const QString&) {
                if (!m_ignoreUiSignal)
                {
                    setDirtyState(true);
                }
            });
            detailLayout->addWidget(edit, 1, columnIndex);
        }

        return detailPanel;
    }

    int ruleCountOfTable(const QTableWidget* ruleTable) const
    {
        if (ruleTable == nullptr || ruleTable->rowCount() <= 0)
        {
            return 0;
        }
        return ruleTable->rowCount() / 2;
    }

    int normalizeRuleHeaderRow(const int anyRowIndex) const
    {
        if (anyRowIndex < 0)
        {
            return -1;
        }
        return (anyRowIndex % 2 == 0) ? anyRowIndex : (anyRowIndex - 1);
    }

    int currentRuleLogicalIndex(const QTableWidget* ruleTable) const
    {
        if (ruleTable == nullptr)
        {
            return -1;
        }
        const int headerRow = normalizeRuleHeaderRow(ruleTable->currentRow());
        if (headerRow < 0)
        {
            return -1;
        }
        return headerRow / 2;
    }

    void addGroupRow(const quint32 preferredId)
    {
        CallbackRuleGroupModel newGroup;
        newGroup.groupId = (preferredId == 0U) ? allocateNextGroupId() : preferredId;
        newGroup.groupName = kernelText("kernel.callback.intercept.group.default_name", QStringLiteral("规则组%1")).arg(newGroup.groupId);
        newGroup.enabled = true;
        newGroup.priority = (m_groupTable->rowCount() + 1) * 10;
        newGroup.comment = kernelText("kernel.callback.intercept.group.default_comment", QStringLiteral("新建规则组"));

        m_ignoreUiSignal = true;
        appendGroupRow(newGroup);
        m_ignoreUiSignal = false;

        refreshRuleGroupComboOptions();
        setDirtyState(true);
        appendAppLog(kernelText("kernel.callback.intercept.group.added_log", QStringLiteral("新增规则组成功：groupId=%1")).arg(newGroup.groupId));
    }

    void removeCurrentGroup()
    {
        const int rowIndex = m_groupTable->currentRow();
        if (rowIndex < 0)
        {
            return;
        }

        QTableWidgetItem* groupIdItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Id));
        if (groupIdItem == nullptr)
        {
            return;
        }

        quint32 groupId = 0U;
        if (!parseUnsignedText(groupIdItem->text(), &groupId))
        {
            return;
        }

        QList<CallbackRuleModel> allRuleList;
        QString ruleErrorText;
        if (!collectAllRulesFromUi(&allRuleList, &ruleErrorText))
        {
            QMessageBox::warning(m_hostPage, kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")), ruleErrorText);
            return;
        }
        allRuleList.erase(
            std::remove_if(
                allRuleList.begin(),
                allRuleList.end(),
                [groupId](const CallbackRuleModel& ruleModel) {
                    return ruleModel.groupId == groupId;
                }),
            allRuleList.end());

        m_ignoreUiSignal = true;
        m_groupTable->removeRow(rowIndex);
        for (auto iterator = m_ruleTableMap.begin(); iterator != m_ruleTableMap.end(); ++iterator)
        {
            QTableWidget* ruleTable = iterator.value();
            if (ruleTable != nullptr)
            {
                ruleTable->setRowCount(0);
            }
        }
        for (const CallbackRuleModel& ruleModel : allRuleList)
        {
            QTableWidget* targetRuleTable = m_ruleTableMap.value(ruleModel.callbackType, nullptr);
            if (targetRuleTable != nullptr)
            {
                appendRuleRow(targetRuleTable, ruleModel.callbackType, ruleModel);
            }
        }
        m_ignoreUiSignal = false;

        refreshRuleGroupComboOptions();
        addDefaultGroupIfNeeded();
        setDirtyState(true);
        appendAppLog(kernelText("kernel.callback.intercept.group.removed_log", QStringLiteral("删除规则组成功：groupId=%1")).arg(groupId));
    }

    void renameCurrentGroup()
    {
        const int rowIndex = m_groupTable->currentRow();
        if (rowIndex < 0)
        {
            return;
        }

        QTableWidgetItem* groupNameItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Name));
        if (groupNameItem == nullptr)
        {
            return;
        }

        bool okPressed = false;
        const QString newNameText = QInputDialog::getText(
            m_hostPage,
            kernelText("kernel.callback.intercept.group.rename_dialog.title", QStringLiteral("重命名规则组")),
            kernelText("kernel.callback.intercept.group.rename_dialog.prompt", QStringLiteral("请输入组名称：")),
            QLineEdit::Normal,
            groupNameItem->text(),
            &okPressed).trimmed();
        if (!okPressed || newNameText.isEmpty())
        {
            return;
        }

        groupNameItem->setText(newNameText);
        refreshRuleGroupComboOptions();
        setDirtyState(true);
        appendAppLog(kernelText("kernel.callback.intercept.group.renamed_log", QStringLiteral("规则组重命名成功：%1")).arg(newNameText));
    }

    void moveCurrentGroup(const int direction)
    {
        const int currentRow = m_groupTable->currentRow();
        if (currentRow < 0)
        {
            return;
        }

        const int targetRow = currentRow + direction;
        if (targetRow < 0 || targetRow >= m_groupTable->rowCount())
        {
            return;
        }

        QList<CallbackRuleGroupModel> groupList;
        QString errorText;
        if (!collectGroupsFromUi(&groupList, &errorText))
        {
            QMessageBox::warning(m_hostPage, kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")), errorText);
            return;
        }

        std::swap(groupList[currentRow], groupList[targetRow]);
        for (int index = 0; index < groupList.size(); ++index)
        {
            groupList[index].priority = (index + 1) * 10;
        }

        m_ignoreUiSignal = true;
        m_groupTable->setRowCount(0);
        for (const CallbackRuleGroupModel& groupModel : groupList)
        {
            appendGroupRow(groupModel);
        }
        m_groupTable->setCurrentCell(targetRow, static_cast<int>(GroupColumn::Name));
        m_ignoreUiSignal = false;

        refreshRuleGroupComboOptions();
        setDirtyState(true);
    }

    void addRuleToCurrentTab()
    {
        const quint32 callbackType = currentRuleCallbackType();
        if (!m_pendingRuleRows.value(callbackType).isEmpty()) return;
        QTableWidget* ruleTable = currentRuleTable();
        if (ruleTable == nullptr)
        {
            return;
        }

        CallbackRuleModel ruleModel;
        ruleModel.ruleId = allocateNextRuleId();
        ruleModel.groupId = firstGroupId();
        ruleModel.ruleName = kernelText("kernel.callback.intercept.rule.default_name", QStringLiteral("规则%1")).arg(ruleModel.ruleId);
        ruleModel.enabled = true;
        ruleModel.callbackType = callbackType;
        ruleModel.operationMask = defaultOperationMaskByType(callbackType);
        ruleModel.initiatorPattern.clear();
        ruleModel.targetPattern.clear();
        ruleModel.matchMode = allowedMatchModeListByType(callbackType).isEmpty()
            ? KSWORD_ARK_MATCH_MODE_EXACT
            : allowedMatchModeListByType(callbackType).front().second;
        ruleModel.action = allowedActionListByType(callbackType).isEmpty()
            ? KSWORD_ARK_RULE_ACTION_LOG_ONLY
            : allowedActionListByType(callbackType).front().second;
        ruleModel.timeoutMs = (ruleModel.action == KSWORD_ARK_RULE_ACTION_ASK_USER) ? 5000U : 0U;
        ruleModel.timeoutDefaultDecision = KSWORD_ARK_DECISION_ALLOW;
        ruleModel.priority = (ruleCountOfTable(ruleTable) + 1) * 10;
        ruleModel.comment = kernelText("kernel.callback.intercept.rule.default_comment", QStringLiteral("新建规则"));

        m_ignoreUiSignal = true;
        appendRuleRow(ruleTable, callbackType, ruleModel);
        m_ignoreUiSignal = false;

        ruleTable->setCurrentCell(ruleTable->rowCount() - 2, static_cast<int>(RuleColumn::RuleName));
        setDirtyState(true);
        appendAppLog(
            kernelText("kernel.callback.intercept.rule.added_log", QStringLiteral("新增规则成功：ruleId=%1，类型=%2"))
            .arg(ruleModel.ruleId)
            .arg(callbackTypeToDisplayText(callbackType)));
    }

    void removeCurrentRule()
    {
        if (!m_pendingRuleRows.value(currentRuleCallbackType()).isEmpty()) return;
        QTableWidget* ruleTable = currentRuleTable();
        const quint32 callbackType = currentRuleCallbackType();
        if (ruleTable == nullptr)
        {
            return;
        }

        QList<CallbackRuleModel> ruleList;
        QString errorText;
        if (!collectRuleListFromTable(ruleTable, callbackType, &ruleList, &errorText))
        {
            QMessageBox::warning(m_hostPage, kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")), errorText);
            return;
        }

        const int currentRuleIndex = currentRuleLogicalIndex(ruleTable);
        if (currentRuleIndex < 0 || currentRuleIndex >= ruleList.size())
        {
            return;
        }
        ruleList.removeAt(currentRuleIndex);

        m_ignoreUiSignal = true;
        ruleTable->removeRow(currentRuleIndex * 2 + 1);
        ruleTable->removeRow(currentRuleIndex * 2);
        m_ignoreUiSignal = false;

        if (ruleCountOfTable(ruleTable) > 0)
        {
            const int targetRuleIndex = std::min(currentRuleIndex, ruleCountOfTable(ruleTable) - 1);
            ruleTable->setCurrentCell(targetRuleIndex * 2, static_cast<int>(RuleColumn::RuleName));
        }
        setDirtyState(true);
        appendAppLog(kernelText("kernel.callback.intercept.rule.removed_log", QStringLiteral("删除规则成功。")));
    }

    void moveCurrentRule(const int direction)
    {
        if (!m_pendingRuleRows.value(currentRuleCallbackType()).isEmpty()) return;
        QTableWidget* ruleTable = currentRuleTable();
        const quint32 callbackType = currentRuleCallbackType();
        if (ruleTable == nullptr)
        {
            return;
        }

        const int currentRuleIndex = currentRuleLogicalIndex(ruleTable);
        if (currentRuleIndex < 0)
        {
            return;
        }

        QList<CallbackRuleModel> ruleList;
        QString errorText;
        if (!collectRuleListFromTable(ruleTable, callbackType, &ruleList, &errorText))
        {
            QMessageBox::warning(m_hostPage, kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")), errorText);
            return;
        }

        const int targetRuleIndex = currentRuleIndex + direction;
        if (targetRuleIndex < 0 || targetRuleIndex >= ruleList.size())
        {
            return;
        }

        std::swap(ruleList[currentRuleIndex], ruleList[targetRuleIndex]);
        for (int index = 0; index < ruleList.size(); ++index)
        {
            ruleList[index].priority = (index + 1) * 10;
        }

        m_ignoreUiSignal = true;
        const int first = std::min(currentRuleIndex, targetRuleIndex);
        // Recreate only the two exchanged rule pairs; preserve every other editor.
        for (int removed = 0; removed < 4; ++removed) ruleTable->removeRow(first * 2);
        appendRuleRow(ruleTable, callbackType, ruleList[first], first);
        appendRuleRow(ruleTable, callbackType, ruleList[first + 1], first + 1);
        for (int index = 0; index < ruleList.size(); ++index)
            if (auto* item = ruleTable->item(index * 2, static_cast<int>(RuleColumn::Priority)))
                item->setText(QString::number(ruleList[index].priority));
        m_ignoreUiSignal = false;

        ruleTable->setCurrentCell(targetRuleIndex * 2, static_cast<int>(RuleColumn::RuleName));
        setDirtyState(true);
    }

    CallbackRuleModel ruleWithComboFallbacks(CallbackRuleModel rule, const quint32 callbackType) const
    {
        const auto selectedValue = [](const quint32 value, const QList<QPair<QString, quint32>>& options) {
            return containsOptionValue(options, value) ? value : (options.isEmpty() ? 0U : options.front().second);
        };
        // Match the existing Combo findData/index-zero fallback without creating an editor.
        if (!m_groupOptionLabels.contains(rule.groupId))
            rule.groupId = m_groupOptions.isEmpty() ? 0U : m_groupOptions.front().first;
        rule.matchMode = selectedValue(rule.matchMode, allowedMatchModeListByType(callbackType));
        rule.action = selectedValue(rule.action, allowedActionListByType(callbackType));
        rule.timeoutDefaultDecision = selectedValue(rule.timeoutDefaultDecision, decisionOptionList());
        return rule;
    }

    void appendRuleRow(
        QTableWidget* ruleTable,
        const quint32 callbackType,
        const CallbackRuleModel& ruleModel,
        const int insertLogicalIndex = -1)
    {
        if (ruleTable == nullptr)
        {
            return;
        }

        if (m_groupOptionsModel == nullptr) refreshRuleGroupComboOptions();
        const auto draft = ruleWithComboFallbacks(ruleModel, callbackType);

        const int headerRow = insertLogicalIndex < 0 ? ruleTable->rowCount() : insertLogicalIndex * 2;
        const int detailRow = headerRow + 1;
        ruleTable->insertRow(headerRow);
        ruleTable->insertRow(detailRow);

        // 每条规则使用两排展示：左侧启用/RuleID 跨两排，右侧第一排放规则属性。
        // 第二排从 GroupID 开始放匹配详情，避免匹配条件脱离表格布局。
        const int operationBitCount = operationCheckboxListByType(callbackType).size();
        const int headerRowHeight = (operationBitCount > 4) ? 60 : 46;
        ruleTable->setRowHeight(headerRow, headerRowHeight);
        ruleTable->setRowHeight(detailRow, 52);

        auto* enabledItem = new QTableWidgetItem();
        enabledItem->setFlags(enabledItem->flags() | Qt::ItemIsUserCheckable);
        enabledItem->setCheckState(draft.enabled ? Qt::Checked : Qt::Unchecked);
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::Enabled, enabledItem);
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::RuleId, makeReadOnlyItem(QString::number(draft.ruleId)));
        setRuleIdentityColumnSpan(ruleTable, headerRow);

        auto* source = ruleTable->item(headerRow, static_cast<int>(RuleColumn::RuleId));
        source->setData(Qt::UserRole, QVariant::fromValue(draft));
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::RuleName, new QTableWidgetItem(draft.ruleName));
        // 超时与优先级是可直接编辑的数值单元格：入表前写好悬停说明（单位与比较规则），
        // 避免入表后再改数据触发 itemChanged 把规则误标为已修改。
        auto* const timeoutItem = new QTableWidgetItem(QString::number(draft.timeoutMs));
        timeoutItem->setToolTip(ksword::callback_intercept::CallbackRuleFieldToolTip(
            ksword::callback_intercept::CallbackRuleField::TimeoutMs));
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::TimeoutMs, timeoutItem);
        auto* const priorityItem = new QTableWidgetItem(QString::number(draft.priority));
        priorityItem->setToolTip(ksword::callback_intercept::CallbackRuleFieldToolTip(
            ksword::callback_intercept::CallbackRuleField::Priority));
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::Priority, priorityItem);
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::GroupId, makeReadOnlyItem(QString::number(draft.groupId)));
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::OperationMask, makeReadOnlyItem(operationMaskToText(draft.operationMask)));
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::MatchMode, makeReadOnlyItem(callbackMatchModeToDisplayText(draft.matchMode)));
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::Action, makeReadOnlyItem(callbackActionToDisplayText(draft.action)));
        setRuleHeaderCell(ruleTable, headerRow, RuleColumn::TimeoutDefaultDecision, makeReadOnlyItem(callbackDecisionToDisplayText(draft.timeoutDefaultDecision)));
        ruleTable->setSpan(detailRow, static_cast<int>(RuleColumn::GroupId), 1,
            static_cast<int>(RuleColumn::Count) - static_cast<int>(RuleColumn::GroupId));
        ruleTable->setItem(detailRow, static_cast<int>(RuleColumn::GroupId),
            makeReadOnlyItem(QStringList{draft.initiatorPattern, draft.targetPattern, draft.comment}.join(QLatin1Char(' '))));
        if (m_ruleProjectionTimer) scheduleRuleProjection();
    }

    void materializeRuleEditors(QTableWidget* ruleTable, const quint32 callbackType,
        const CallbackRuleModel& ruleModel, const int headerRow)
    {
        const int detailRow = headerRow + 1;
        const QPersistentModelIndex ruleAnchor(ruleTable->model()->index(headerRow, 0));
        auto* groupCombo = new QComboBox(ruleTable);
        applyRuleComboStyle(groupCombo);
        // 规则组下拉框共享同一个选项模型（显示“[编号] 组名”），只写控件悬停说明，不改共享模型。
        groupCombo->setToolTip(ksword::callback_intercept::CallbackRuleFieldToolTip(
            ksword::callback_intercept::CallbackRuleField::GroupId));
        setRuleHeaderWidget(ruleTable, headerRow, RuleColumn::GroupId, groupCombo);
        connect(groupCombo, &QComboBox::currentIndexChanged, m_hostPage, [this](int) {
            if (!m_ignoreUiSignal)
            {
                setDirtyState(true);
            }
        });

        QWidget* operationPanel = createOperationMaskPanel(
            ruleTable,
            callbackType,
            ruleModel.operationMask);
        setRuleHeaderWidget(
            ruleTable,
            headerRow,
            RuleColumn::OperationMask,
            operationPanel);

        auto* matchModeCombo = new QComboBox(ruleTable);
        applyRuleComboStyle(matchModeCombo);
        for (const QPair<QString, quint32>& optionPair : allowedMatchModeListByType(callbackType))
        {
            matchModeCombo->addItem(optionPair.first, optionPair.second);
        }
        const int matchModeIndex = matchModeCombo->findData(ruleModel.matchMode);
        matchModeCombo->setCurrentIndex(matchModeIndex >= 0 ? matchModeIndex : 0);
        // 匹配模式逐项说明（大小写、通配符、正则前提），悬停说明随当前选项刷新。
        ksword::callback_intercept::ApplyRuleComboOptionHelp(
            matchModeCombo,
            &ksword::callback_intercept::CallbackMatchModeHelpText,
            ksword::callback_intercept::CallbackRuleFieldToolTip(ksword::callback_intercept::CallbackRuleField::MatchMode));
        connect(matchModeCombo, &QComboBox::currentIndexChanged, m_hostPage, [this, ruleTable, ruleAnchor, callbackType](int) {
            if (!ruleAnchor.isValid()) return;
            const int headerRow = ruleAnchor.row();
            if (m_ignoreUiSignal)
            {
                return;
            }

            auto* currentMatchCombo = qobject_cast<QComboBox*>(
                ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::MatchMode)));
            auto* currentActionCombo = qobject_cast<QComboBox*>(
                ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::Action)));
            const quint32 matchMode =
                (currentMatchCombo != nullptr)
                ? static_cast<quint32>(currentMatchCombo->currentData().toUInt())
                : KSWORD_ARK_MATCH_MODE_EXACT;
            const quint32 actionType =
                (currentActionCombo != nullptr)
                ? static_cast<quint32>(currentActionCombo->currentData().toUInt())
                : KSWORD_ARK_RULE_ACTION_ALLOW;

            if ((callbackType == KSWORD_ARK_CALLBACK_TYPE_REGISTRY ||
                callbackType == KSWORD_ARK_CALLBACK_TYPE_MINIFILTER) &&
                matchMode == KSWORD_ARK_MATCH_MODE_REGEX &&
                actionType != KSWORD_ARK_RULE_ACTION_ASK_USER &&
                currentActionCombo != nullptr)
            {
                const int askUserIndex = currentActionCombo->findData(
                    QVariant::fromValue(static_cast<uint>(KSWORD_ARK_RULE_ACTION_ASK_USER)));
                if (askUserIndex >= 0)
                {
                    m_ignoreUiSignal = true;
                    currentActionCombo->setCurrentIndex(askUserIndex);
                    m_ignoreUiSignal = false;
                }
            }
            setDirtyState(true);
        });
        setRuleHeaderWidget(ruleTable, headerRow, RuleColumn::MatchMode, matchModeCombo);

        auto* actionCombo = new QComboBox(ruleTable);
        applyRuleComboStyle(actionCombo);
        for (const QPair<QString, quint32>& optionPair : allowedActionListByType(callbackType))
        {
            actionCombo->addItem(optionPair.first, optionPair.second);
        }
        const int actionIndex = actionCombo->findData(ruleModel.action);
        actionCombo->setCurrentIndex(actionIndex >= 0 ? actionIndex : 0);
        // 命中动作逐项说明（放行/阻止/询问/记录/削权的后果），悬停说明随当前选项刷新。
        ksword::callback_intercept::ApplyRuleComboOptionHelp(
            actionCombo,
            &ksword::callback_intercept::CallbackActionHelpText,
            ksword::callback_intercept::CallbackRuleFieldToolTip(ksword::callback_intercept::CallbackRuleField::Action));
        connect(actionCombo, &QComboBox::currentIndexChanged, m_hostPage, [this, ruleTable, ruleAnchor](int) {
            if (!ruleAnchor.isValid()) return;
            const int headerRow = ruleAnchor.row();
            if (m_ignoreUiSignal)
            {
                return;
            }
            auto* currentActionCombo = qobject_cast<QComboBox*>(
                ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::Action)));
            auto* currentMatchCombo = qobject_cast<QComboBox*>(
                ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::MatchMode)));
            const quint32 actionType = (currentActionCombo != nullptr)
                ? static_cast<quint32>(currentActionCombo->currentData().toUInt())
                : KSWORD_ARK_RULE_ACTION_ALLOW;
            const quint32 matchMode = (currentMatchCombo != nullptr)
                ? static_cast<quint32>(currentMatchCombo->currentData().toUInt())
                : KSWORD_ARK_MATCH_MODE_EXACT;
            QTableWidgetItem* timeoutItem = ruleTable->item(headerRow, static_cast<int>(RuleColumn::TimeoutMs));
            if (timeoutItem != nullptr && actionType != KSWORD_ARK_RULE_ACTION_ASK_USER)
            {
                timeoutItem->setText(QStringLiteral("0"));
            }
            if (timeoutItem != nullptr && actionType == KSWORD_ARK_RULE_ACTION_ASK_USER)
            {
                quint32 timeoutValue = 0U;
                if (!parseUnsignedText(timeoutItem->text(), &timeoutValue) || timeoutValue == 0U)
                {
                    timeoutItem->setText(QStringLiteral("5000"));
                }
            }

            if (actionType != KSWORD_ARK_RULE_ACTION_ASK_USER &&
                matchMode == KSWORD_ARK_MATCH_MODE_REGEX &&
                currentMatchCombo != nullptr)
            {
                const int exactIndex = currentMatchCombo->findData(
                    QVariant::fromValue(static_cast<uint>(KSWORD_ARK_MATCH_MODE_EXACT)));
                if (exactIndex >= 0)
                {
                    m_ignoreUiSignal = true;
                    currentMatchCombo->setCurrentIndex(exactIndex);
                    m_ignoreUiSignal = false;
                }
            }
            setDirtyState(true);
        });
        setRuleHeaderWidget(ruleTable, headerRow, RuleColumn::Action, actionCombo);

        auto* timeoutDecisionCombo = new QComboBox(ruleTable);
        applyRuleComboStyle(timeoutDecisionCombo);
        for (const QPair<QString, quint32>& optionPair : decisionOptionList())
        {
            timeoutDecisionCombo->addItem(optionPair.first, optionPair.second);
        }
        const int timeoutDecisionIndex = timeoutDecisionCombo->findData(ruleModel.timeoutDefaultDecision);
        timeoutDecisionCombo->setCurrentIndex(timeoutDecisionIndex >= 0 ? timeoutDecisionIndex : 0);
        // 超时决策逐项说明：只在“询问用户”超时后使用。
        ksword::callback_intercept::ApplyRuleComboOptionHelp(
            timeoutDecisionCombo,
            &ksword::callback_intercept::CallbackDecisionHelpText,
            ksword::callback_intercept::CallbackRuleFieldToolTip(
                ksword::callback_intercept::CallbackRuleField::TimeoutDefaultDecision));
        connect(timeoutDecisionCombo, &QComboBox::currentIndexChanged, m_hostPage, [this](int) {
            if (!m_ignoreUiSignal)
            {
                setDirtyState(true);
            }
        });
        setRuleHeaderWidget(
            ruleTable,
            headerRow,
            RuleColumn::TimeoutDefaultDecision,
            timeoutDecisionCombo);

        QWidget* detailPanel = createRuleDetailPanel(ruleTable, callbackType, ruleModel);
        setRuleDetailWidget(ruleTable, detailRow, detailPanel);

        refreshRuleGroupComboForCell(groupCombo, ruleModel.groupId);
        auto* source = ruleTable->item(headerRow, static_cast<int>(RuleColumn::RuleId));
        if (source != nullptr && source->data(RuleCustomMaskDraftRole).isValid())
        {
            if (auto* custom = operationPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleCustomMaskEdit")))
                custom->setText(source->data(RuleCustomMaskDraftRole).toString());
            source->setData(RuleCustomMaskDraftRole, {});
        }
        if (source != nullptr)
        {
            const auto cursors = source->data(RuleEditorCursorRole).toList();
            const QList<QLineEdit*> edits{
                operationPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleCustomMaskEdit")),
                detailPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleInitiatorEdit")),
                detailPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleTargetEdit")),
                detailPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleCommentEdit"))};
            for (qsizetype index = 0; index < edits.size() && index < cursors.size(); ++index)
                if (edits[index]) edits[index]->setCursorPosition(cursors[index].toInt());
            source->setData(RuleEditorCursorRole, {});
        }
        m_materializedRuleRows.push_back(ruleAnchor);
        // Clear the frozen seed only after every existing editor was populated.
        // Header items remain canonical for enabled/name/timeout/priority edits.
        if (auto* source = ruleTable->item(headerRow, static_cast<int>(RuleColumn::RuleId))) source->setData(Qt::UserRole, {});
    }

    bool ruleEditorsMayBeReclaimed(const QPersistentModelIndex& anchor) const
    {
        if (!anchor.isValid()) return false;
        auto* table = qobject_cast<QTableWidget*>(anchor.model()->parent());
        if (table == nullptr) return false;
        const int row = anchor.row();
        if (table->isVisible() && table->viewport()->isVisible())
        {
            const int firstAt = table->rowAt(0);
            const int lastAt = table->rowAt(table->viewport()->height() - 1);
            const int first = firstAt < 0 ? -1 : normalizeRuleHeaderRow(firstAt);
            const int last = lastAt < 0 ? table->rowCount() - 1 : lastAt;
            // Keep one neighbouring rule on either side to avoid edge churn.
            if (first >= 0 && row >= first - 2 && row <= last + 2) return false;
        }
        const auto protectedEditor = [](QWidget* widget) {
            if (widget == nullptr) return false;
            auto* focus = QApplication::focusWidget();
            auto* popup = QApplication::activePopupWidget();
            if ((focus != nullptr && (widget == focus || widget->isAncestorOf(focus)))
                || (popup != nullptr && (widget == popup || widget->isAncestorOf(popup)))) return true;
            // QLineEdit has no public undo-stack serialization. Retain edited
            // text controls rather than silently discarding undo or selection.
            for (const auto* edit : widget->findChildren<QLineEdit*>())
                if (edit->isUndoAvailable() || edit->isRedoAvailable() || edit->hasSelectedText()) return true;
            return false;
        };
        for (int column = 0; column < table->columnCount(); ++column)
            if (protectedEditor(table->cellWidget(row, column))
                || protectedEditor(table->cellWidget(row + 1, column))) return false;
        return true;
    }

    bool reclaimRuleEditors(const QPersistentModelIndex& anchor)
    {
        if (!ruleEditorsMayBeReclaimed(anchor)) return false;
        auto* table = qobject_cast<QTableWidget*>(anchor.model()->parent());
        const int row = anchor.row();
        auto* source = table->item(row, static_cast<int>(RuleColumn::RuleId));
        auto* group = qobject_cast<QComboBox*>(table->cellWidget(row, static_cast<int>(RuleColumn::GroupId)));
        auto* operation = table->cellWidget(row, static_cast<int>(RuleColumn::OperationMask));
        auto* match = qobject_cast<QComboBox*>(table->cellWidget(row, static_cast<int>(RuleColumn::MatchMode)));
        auto* action = qobject_cast<QComboBox*>(table->cellWidget(row, static_cast<int>(RuleColumn::Action)));
        auto* decision = qobject_cast<QComboBox*>(table->cellWidget(row, static_cast<int>(RuleColumn::TimeoutDefaultDecision)));
        auto* detail = table->cellWidget(row + 1, static_cast<int>(RuleColumn::GroupId));
        if (!source || !group || !operation || !match || !action || !decision || !detail) return false;
        auto* custom = operation->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleCustomMaskEdit"));
        auto* initiator = detail->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleInitiatorEdit"));
        auto* target = detail->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleTargetEdit"));
        auto* comment = detail->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleCommentEdit"));
        if (!custom || !initiator || !target || !comment) return false;

        CallbackRuleModel draft;
        draft.groupId = group->currentData().toUInt();
        draft.matchMode = match->currentData().toUInt();
        draft.action = action->currentData().toUInt();
        draft.timeoutDefaultDecision = decision->currentData().toUInt();
        // Preserve checkbox bits and the raw custom text independently. OR-ing
        // them here would change checkbox states or lose an invalid draft.
        draft.operationMask = 0U;
        for (const auto* check : operation->findChildren<QCheckBox*>(QString(), Qt::FindDirectChildrenOnly))
            if (check->isChecked()) draft.operationMask |= check->property("operationMaskBit").toUInt();
        draft.initiatorPattern = initiator->text();
        draft.targetPattern = target->text();
        draft.comment = comment->text();
        source->setData(RuleCustomMaskDraftRole, custom->text());
        source->setData(RuleEditorCursorRole, QVariantList{custom->cursorPosition(), initiator->cursorPosition(),
            target->cursorPosition(), comment->cursorPosition()});
        source->setData(Qt::UserRole, QVariant::fromValue(draft));
        const auto setSummary = [table, row](RuleColumn column, const QString& text) {
            if (auto* item = table->item(row, static_cast<int>(column))) item->setText(text);
        };
        setSummary(RuleColumn::GroupId, group->currentText());
        setSummary(RuleColumn::MatchMode, match->currentText());
        setSummary(RuleColumn::Action, action->currentText());
        setSummary(RuleColumn::TimeoutDefaultDecision, decision->currentText());
        setSummary(RuleColumn::OperationMask, operationMaskToText(draft.operationMask)
            + (custom->text().isEmpty() ? QString() : QStringLiteral(" | ") + custom->text()));
        if (auto* item = table->item(row + 1, static_cast<int>(RuleColumn::GroupId)))
            item->setText(QStringList{draft.initiatorPattern, draft.targetPattern, draft.comment}.join(QLatin1Char(' ')));
        for (int column = 0; column < table->columnCount(); ++column)
        {
            if (table->cellWidget(row, column)) table->removeCellWidget(row, column);
            if (table->cellWidget(row + 1, column)) table->removeCellWidget(row + 1, column);
        }
        return true;
    }

    bool hasReclaimableRuleEditors() const
    {
        for (const auto& anchor : m_materializedRuleRows)
            if (ruleEditorsMayBeReclaimed(anchor)) return true;
        return false;
    }

    bool hasVisibleRuleDrafts(QTableWidget* table) const
    {
        if (!table || !table->isVisible() || !table->viewport()->isVisible()
            || table->viewport()->height() <= 0 || table->viewport()->width() <= 0 || table->rowCount() == 0) return false;
        const int firstAt = table->rowAt(0);
        if (firstAt < 0) return false;
        const int first = normalizeRuleHeaderRow(firstAt);
        const int lastAt = table->rowAt(table->viewport()->height() - 1);
        const int last = lastAt < 0 ? table->rowCount() - 1 : lastAt;
        for (int row = first; row <= last; row += 2)
            if (const auto* source = table->item(row, static_cast<int>(RuleColumn::RuleId));
                source && source->data(Qt::UserRole).canConvert<CallbackRuleModel>()) return true;
        return false;
    }

    void materializeVisibleRuleEditors(QTableWidget* table, const quint32 type, QElapsedTimer& budget, int& count)
    {
        if (!table || !table->isVisible() || !table->viewport()->isVisible()
            || table->viewport()->height() <= 0 || table->viewport()->width() <= 0 || table->rowCount() == 0) return;
        const int firstAt = table->rowAt(0);
        if (firstAt < 0) return;
        const int first = normalizeRuleHeaderRow(firstAt);
        const int lastAt = table->rowAt(table->viewport()->height() - 1);
        const int last = lastAt < 0 ? table->rowCount() - 1 : lastAt;
        for (int row = first; row <= last && count < 4 && (count == 0 || budget.elapsed() < 3); row += 2)
        {
            const auto* source = table->item(row, static_cast<int>(RuleColumn::RuleId));
            if (!source || !source->data(Qt::UserRole).canConvert<CallbackRuleModel>()) continue;
            const auto rule = source->data(Qt::UserRole).value<CallbackRuleModel>();
            materializeRuleEditors(table, type, rule, row);
            ++count;
        }
    }

    bool eventFilter(QObject* watched, QEvent* event) override
    {
        if (watched == m_eventLogEditor && event != nullptr && event->type() == QEvent::Show
            && m_eventLogFlushTimer != nullptr && !m_pendingEventLogLines.isEmpty()) m_eventLogFlushTimer->start();
        if (event && (event->type() == QEvent::Show || event->type() == QEvent::Resize))
            for (auto table = m_ruleTableMap.cbegin(); table != m_ruleTableMap.cend(); ++table)
                if (table.value() && watched == table.value()->viewport()) { scheduleRuleProjection(); break; }
        if (watched == m_ruleTabWidget && event != nullptr)
        {
            if (event->type() == QEvent::Show) scheduleRuleProjection();
            else if (event->type() == QEvent::Hide && m_ruleProjectionTimer != nullptr) m_ruleProjectionTimer->stop();
        }
        return QObject::eventFilter(watched, event);
    }

    void scheduleRuleProjection()
    {
        const bool pending = !m_pendingRuleRows.value(currentRuleCallbackType()).isEmpty();
        const bool editors = hasVisibleRuleDrafts(currentRuleTable());
        const bool editable = currentRuleTable() != nullptr && !pending;
        m_addRuleButton->setEnabled(editable);
        m_removeRuleButton->setEnabled(editable);
        m_moveRuleUpButton->setEnabled(editable);
        m_moveRuleDownButton->setEnabled(editable);
        if (m_ruleProjectionTimer == nullptr) return;
        if ((pending || editors || (currentRuleTable() != nullptr && hasReclaimableRuleEditors())) && m_ruleTabWidget->isVisible()) m_ruleProjectionTimer->start();
        else m_ruleProjectionTimer->stop();
    }

    void projectPendingRules()
    {
        if (m_ruleTabWidget == nullptr || !m_ruleTabWidget->isVisible()) { scheduleRuleProjection(); return; }
        const quint32 type = currentRuleCallbackType();
        QTableWidget* table = currentRuleTable();
        if (table == nullptr) { scheduleRuleProjection(); return; }
        auto pending = m_pendingRuleRows.find(type);
        if (ks::ui::IsItemViewUiCommitBlockedByContextMenu({table}))
        {
            m_ruleProjectionTimer->stop();
            const QPointer<CallbackInterceptController> guard(this);
            ks::ui::DeferItemViewUiCommitIfContextMenuOpen(this, QStringLiteral("callback-rule-import-projection"),
                {table}, [guard]() { if (guard) guard->scheduleRuleProjection(); });
            return;
        }
        const QScopedValueRollback<bool> silence(m_ignoreUiSignal, true);
        QElapsedTimer budget; budget.start();
        int count = 0;
        materializeVisibleRuleEditors(table, type, budget, count);
        for (auto it = m_materializedRuleRows.begin(); it != m_materializedRuleRows.end();)
        {
            if (!it->isValid()) { it = m_materializedRuleRows.erase(it); continue; }
            if (count < 4 && (count == 0 || budget.elapsed() < 3) && reclaimRuleEditors(*it))
            {
                it = m_materializedRuleRows.erase(it);
                ++count;
            }
            else ++it;
        }
        while (pending != m_pendingRuleRows.end() && !pending->isEmpty() && count < 4 && (count == 0 || budget.elapsed() < 3))
        {
            const auto rule = pending->takeFirst();
            appendRuleRow(table, type, rule);
            ++count;
        }
        if (pending != m_pendingRuleRows.end() && pending->isEmpty()) { m_pendingRuleRows.erase(pending); updateStatusLabel(); }
        else if (pending != m_pendingRuleRows.end()) m_statusLabel->setText(kernelText("kernel.callback.intercept.rules.loading", QStringLiteral("正在加载规则编辑器，剩余 %1 条")).arg(pending->size()));
        scheduleRuleProjection();
    }

    void refreshRuleGroupComboForCell(QComboBox* groupCombo, const quint32 selectedGroupId)
    {
        if (groupCombo == nullptr) return;
        if (m_groupOptionsModel == nullptr) refreshRuleGroupComboOptions();
        const QSignalBlocker blocker(groupCombo);
        if (groupCombo->model() != m_groupOptionsModel) groupCombo->setModel(m_groupOptionsModel);
        int targetIndex = groupCombo->findData(selectedGroupId);
        groupCombo->setCurrentIndex(targetIndex < 0 ? 0 : targetIndex);
    }

    void refreshRuleGroupComboOptions()
    {
        QVector<QPair<quint32, QString>> options;
        for (int row = 0; row < m_groupTable->rowCount(); ++row)
        {
            const auto* id = m_groupTable->item(row, static_cast<int>(GroupColumn::Id));
            const auto* name = m_groupTable->item(row, static_cast<int>(GroupColumn::Name));
            quint32 value = 0U;
            if (id != nullptr && name != nullptr && parseUnsignedText(id->text(), &value))
                options.push_back({value, QStringLiteral("[%1] %2").arg(value).arg(name->text().trimmed())});
        }
        if (m_groupOptionsModel != nullptr && options == m_groupOptions) return;
        struct Selection { QPointer<QComboBox> combo; quint32 group; bool blocked; };
        QVector<Selection> selections;
        for (auto table = m_ruleTableMap.cbegin(); table != m_ruleTableMap.cend(); ++table)
            if (table.value() != nullptr)
                for (int row = 0; row < table.value()->rowCount(); row += 2)
                    if (auto* combo = qobject_cast<QComboBox*>(table.value()->cellWidget(row, static_cast<int>(RuleColumn::GroupId))))
                        selections.push_back({combo, static_cast<quint32>(combo->currentData().toUInt()), combo->blockSignals(true)});
        if (m_groupOptionsModel == nullptr) m_groupOptionsModel = new QStandardItemModel(this);
        m_groupOptionsModel->clear();
        for (const auto& option : options)
        {
            auto* item = new QStandardItem(option.second);
            item->setData(option.first, Qt::UserRole);
            m_groupOptionsModel->appendRow(item);
        }
        m_groupOptions = std::move(options);
        m_groupOptionLabels.clear();
        for (const auto& option : m_groupOptions) m_groupOptionLabels.insert(option.first, option.second);
        for (auto pending = m_pendingRuleRows.begin(); pending != m_pendingRuleRows.end(); ++pending)
            for (auto& rule : pending.value())
                if (!m_groupOptionLabels.contains(rule.groupId))
                    rule.groupId = m_groupOptions.isEmpty() ? 0U : m_groupOptions.front().first;
        for (auto table = m_ruleTableMap.cbegin(); table != m_ruleTableMap.cend(); ++table)
        {
            if (!table.value()) continue;
            const QSignalBlocker silence(table.value());
            for (int row = 0; row < table.value()->rowCount(); row += 2)
                if (auto* source = table.value()->item(row, static_cast<int>(RuleColumn::RuleId));
                    source && source->data(Qt::UserRole).canConvert<CallbackRuleModel>())
                {
                    auto draft = source->data(Qt::UserRole).value<CallbackRuleModel>();
                    if (!m_groupOptionLabels.contains(draft.groupId)) draft.groupId = m_groupOptions.isEmpty() ? 0U : m_groupOptions.front().first;
                    source->setData(Qt::UserRole, QVariant::fromValue(draft));
                    if (auto* cell = table.value()->item(row, static_cast<int>(RuleColumn::GroupId))) cell->setText(m_groupOptionLabels.value(draft.groupId));
                }
        }
        for (const auto& selection : selections)
            if (selection.combo)
            {
                refreshRuleGroupComboForCell(selection.combo, selection.group);
                selection.combo->blockSignals(selection.blocked);
            }
    }

    quint32 currentRuleCallbackType() const
    {
        return m_tabCallbackTypeMap.value(
            m_ruleTabWidget != nullptr ? m_ruleTabWidget->currentIndex() : -1,
            KSWORD_ARK_CALLBACK_TYPE_NONE);
    }

    QTableWidget* currentRuleTable() const
    {
        const quint32 callbackType = currentRuleCallbackType();
        return m_ruleTableMap.value(callbackType, nullptr);
    }

    bool collectGroupsFromUi(
        QList<CallbackRuleGroupModel>* groupListOut,
        QString* errorTextOut) const
    {
        if (groupListOut == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.validation.group_list_out_null", QStringLiteral("内部错误：groupListOut 为空。"));
            }
            return false;
        }

        groupListOut->clear();
        for (int rowIndex = 0; rowIndex < m_groupTable->rowCount(); ++rowIndex)
        {
            QTableWidgetItem* idItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Id));
            QTableWidgetItem* nameItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Name));
            QTableWidgetItem* enabledItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Enabled));
            QTableWidgetItem* priorityItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Priority));
            QTableWidgetItem* commentItem = m_groupTable->item(rowIndex, static_cast<int>(GroupColumn::Comment));
            if (idItem == nullptr || nameItem == nullptr || enabledItem == nullptr || priorityItem == nullptr || commentItem == nullptr)
            {
                continue;
            }

            CallbackRuleGroupModel groupModel;
            if (!parseUnsignedText(idItem->text(), &groupModel.groupId))
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.validation.group_id_invalid", QStringLiteral("规则组行 %1 的 groupId 非法。")).arg(rowIndex + 1);
                }
                return false;
            }

            bool priorityOk = false;
            groupModel.priority = priorityItem->text().trimmed().toInt(&priorityOk);
            if (!priorityOk)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.validation.group_priority_invalid", QStringLiteral("规则组行 %1 的优先级非法。")).arg(rowIndex + 1);
                }
                return false;
            }

            groupModel.groupName = nameItem->text().trimmed();
            groupModel.enabled = (enabledItem->checkState() == Qt::Checked);
            groupModel.comment = commentItem->text().trimmed();
            groupListOut->push_back(groupModel);
        }

        return true;
    }

    bool collectRuleListFromTable(
        QTableWidget* ruleTable,
        const quint32 callbackType,
        QList<CallbackRuleModel>* ruleListOut,
        QString* errorTextOut) const
    {
        if (ruleTable == nullptr || ruleListOut == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.validation.rule_table_or_list_null", QStringLiteral("内部错误：ruleTable 或 ruleListOut 为空。"));
            }
            return false;
        }

        ruleListOut->clear();
        const int totalRuleCount = ruleCountOfTable(ruleTable);
        for (int logicalRuleIndex = 0; logicalRuleIndex < totalRuleCount; ++logicalRuleIndex)
        {
            const int headerRow = logicalRuleIndex * 2;
            const int detailRow = headerRow + 1;

            QTableWidgetItem* ruleIdItem = ruleTable->item(headerRow, static_cast<int>(RuleColumn::RuleId));
            QTableWidgetItem* ruleNameItem = ruleTable->item(headerRow, static_cast<int>(RuleColumn::RuleName));
            QTableWidgetItem* enabledItem = ruleTable->item(headerRow, static_cast<int>(RuleColumn::Enabled));
            QTableWidgetItem* timeoutItem = ruleTable->item(headerRow, static_cast<int>(RuleColumn::TimeoutMs));
            QTableWidgetItem* priorityItem = ruleTable->item(headerRow, static_cast<int>(RuleColumn::Priority));
            auto* groupCombo = qobject_cast<QComboBox*>(ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::GroupId)));
            auto* operationPanel = ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::OperationMask));
            auto* matchModeCombo = qobject_cast<QComboBox*>(ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::MatchMode)));
            auto* actionCombo = qobject_cast<QComboBox*>(ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::Action)));
            auto* timeoutDecisionCombo = qobject_cast<QComboBox*>(ruleTable->cellWidget(headerRow, static_cast<int>(RuleColumn::TimeoutDefaultDecision)));
            auto* detailPanel = ruleTable->cellWidget(detailRow, static_cast<int>(RuleColumn::GroupId));
            auto* initiatorEdit = detailPanel != nullptr
                ? detailPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleInitiatorEdit"))
                : nullptr;
            auto* targetEdit = detailPanel != nullptr
                ? detailPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleTargetEdit"))
                : nullptr;
            auto* commentEdit = detailPanel != nullptr
                ? detailPanel->findChild<QLineEdit*>(QStringLiteral("ksCallbackRuleCommentEdit"))
                : nullptr;

            const bool lazy = ruleIdItem && ruleIdItem->data(Qt::UserRole).canConvert<CallbackRuleModel>();
            if (ruleIdItem == nullptr || ruleNameItem == nullptr || enabledItem == nullptr ||
                timeoutItem == nullptr || priorityItem == nullptr ||
                (!lazy && (groupCombo == nullptr || operationPanel == nullptr ||
                matchModeCombo == nullptr || actionCombo == nullptr || timeoutDecisionCombo == nullptr ||
                initiatorEdit == nullptr || targetEdit == nullptr || commentEdit == nullptr)))
            {
                continue;
            }

            CallbackRuleModel ruleModel = lazy ? ruleIdItem->data(Qt::UserRole).value<CallbackRuleModel>() : CallbackRuleModel{};
            if (!parseUnsignedText(ruleIdItem->text(), &ruleModel.ruleId))
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.validation.rule_id_invalid", QStringLiteral("规则 %1 的 ruleId 非法。")).arg(logicalRuleIndex + 1);
                }
                return false;
            }

            ruleModel.groupId = lazy ? ruleModel.groupId : static_cast<quint32>(groupCombo->currentData().toUInt());
            if (ruleModel.groupId == 0U)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.validation.rule_group_invalid", QStringLiteral("规则 %1 未选择有效规则组。")).arg(logicalRuleIndex + 1);
                }
                return false;
            }

            bool operationParseOk = lazy;
            if (lazy && ruleIdItem->data(RuleCustomMaskDraftRole).isValid())
            {
                const auto customText = ruleIdItem->data(RuleCustomMaskDraftRole).toString().trimmed();
                quint32 customMask = 0U;
                if (!customText.isEmpty())
                    operationParseOk = parseUnsignedText(normalizeMaskTextForEdit(customText), &customMask);
                if (operationParseOk) ruleModel.operationMask |= customMask;
            }
            if (!lazy) ruleModel.operationMask = currentOperationMaskFromPanel(operationPanel, &operationParseOk);
            if (!operationParseOk || ruleModel.operationMask == 0U)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.validation.operation_mask_invalid", QStringLiteral("规则 %1 的 operationMask 非法。")).arg(logicalRuleIndex + 1);
                }
                return false;
            }

            bool timeoutOk = false;
            const quint32 timeoutMs = static_cast<quint32>(timeoutItem->text().trimmed().toUInt(&timeoutOk));
            if (!timeoutOk)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.validation.timeout_invalid", QStringLiteral("规则 %1 的 timeoutMs 非法。")).arg(logicalRuleIndex + 1);
                }
                return false;
            }

            bool priorityOk = false;
            const qint32 rulePriority = priorityItem->text().trimmed().toInt(&priorityOk);
            if (!priorityOk)
            {
                if (errorTextOut != nullptr)
                {
                    *errorTextOut = kernelText("kernel.callback.intercept.validation.rule_priority_invalid", QStringLiteral("规则 %1 的优先级非法。")).arg(logicalRuleIndex + 1);
                }
                return false;
            }

            ruleModel.ruleName = ruleNameItem->text().trimmed();
            ruleModel.enabled = (enabledItem->checkState() == Qt::Checked);
            ruleModel.callbackType = callbackType;
            ruleModel.initiatorPattern = normalizeMatchAllPattern(lazy ? ruleModel.initiatorPattern : initiatorEdit->text());
            ruleModel.targetPattern = normalizeMatchAllPattern(lazy ? ruleModel.targetPattern : targetEdit->text());
            if (!lazy) ruleModel.matchMode = static_cast<quint32>(matchModeCombo->currentData().toUInt());
            if (!lazy) ruleModel.action = static_cast<quint32>(actionCombo->currentData().toUInt());
            ruleModel.timeoutMs = timeoutMs;
            if (!lazy) ruleModel.timeoutDefaultDecision = static_cast<quint32>(timeoutDecisionCombo->currentData().toUInt());
            ruleModel.priority = rulePriority;
            ruleModel.comment = (lazy ? ruleModel.comment : commentEdit->text()).trimmed();

            if (!ruleModel.initiatorPattern.trimmed().isEmpty())
            {
                // 所有回调类型的 initiator 最终都与内核采集到的进程镜像路径比较，
                // 这里统一把常见用户态路径（如 C:\...）转换到内核可匹配形式。
                ruleModel.initiatorPattern =
                    normalizeUserModeFilePathPatternForKernel(ruleModel.initiatorPattern);
            }

            if (ruleModel.callbackType == KSWORD_ARK_CALLBACK_TYPE_REGISTRY)
            {
                ruleModel.targetPattern = normalizeRegistryTargetPatternForKernel(ruleModel.targetPattern);
            }
            else if (!ruleModel.targetPattern.trimmed().isEmpty())
            {
                ruleModel.targetPattern =
                    normalizeUserModeFilePathPatternForKernel(ruleModel.targetPattern);
            }

            if (ruleModel.action != KSWORD_ARK_RULE_ACTION_ASK_USER)
            {
                ruleModel.timeoutMs = 0U;
            }

            ruleListOut->push_back(ruleModel);
        }

        for (const auto& pending : m_pendingRuleRows.value(callbackType))
            ruleListOut->push_back(ruleWithComboFallbacks(pending, callbackType));
        return true;
    }

    bool collectAllRulesFromUi(
        QList<CallbackRuleModel>* ruleListOut,
        QString* errorTextOut) const
    {
        if (ruleListOut == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.validation.rule_list_out_null", QStringLiteral("内部错误：ruleListOut 为空。"));
            }
            return false;
        }

        ruleListOut->clear();
        for (auto iterator = m_ruleTableMap.begin(); iterator != m_ruleTableMap.end(); ++iterator)
        {
            const quint32 callbackType = iterator.key();
            QTableWidget* ruleTable = iterator.value();
            QList<CallbackRuleModel> typeRuleList;
            if (!collectRuleListFromTable(ruleTable, callbackType, &typeRuleList, errorTextOut))
            {
                return false;
            }
            ruleListOut->append(typeRuleList);
        }

        return true;
    }

    bool collectConfigFromUi(
        CallbackConfigDocument* configOut,
        QString* errorTextOut)
    {
        if (configOut == nullptr)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = kernelText("kernel.callback.intercept.validation.config_out_null", QStringLiteral("内部错误：configOut 为空。"));
            }
            return false;
        }

        CallbackConfigDocument configDocument;
        configDocument.schemaVersion = KSWORD_ARK_CALLBACK_RULE_SCHEMA_VERSION;
        configDocument.exportedAtUtc = QDateTime::currentDateTimeUtc().toString(Qt::ISODateWithMs);
        configDocument.appVersion = QStringLiteral("Ksword5.1");
        configDocument.globalEnabled = (m_globalEnabledCheck != nullptr) ? m_globalEnabledCheck->isChecked() : true;
        configDocument.ruleVersion = m_nextRuleVersion;

        if (!collectGroupsFromUi(&configDocument.groups, errorTextOut))
        {
            return false;
        }
        if (!collectAllRulesFromUi(&configDocument.rules, errorTextOut))
        {
            return false;
        }

        const CallbackValidationResult validationResult = validateCallbackConfig(configDocument);
        if (!validationResult.success)
        {
            if (errorTextOut != nullptr)
            {
                *errorTextOut = validationResult.errorList.join(QStringLiteral("；"));
            }
            return false;
        }

        for (const QString& warningText : validationResult.warningList)
        {
            appendAppLog(kernelText("kernel.callback.intercept.config.warning", QStringLiteral("配置警告：%1")).arg(warningText));
        }

        *configOut = configDocument;
        return true;
    }

    void updateStatusLabel()
    {
        if (m_statusLabel == nullptr)
        {
            return;
        }

        const QString statusText = kernelText("kernel.callback.intercept.status.runtime", QStringLiteral(
            "状态：%1 | 驱动%2 | 规则版本=%3 | 规则数=%4 | 等待接收者=%5 | 待决策=%6 | 生效时间=%7 | 未应用修改=%8"))
            .arg(m_rulesApplied
                ? kernelText("kernel.callback.intercept.status.applied", QStringLiteral("已应用"))
                : kernelText("kernel.callback.intercept.status.not_applied", QStringLiteral("未应用")))
            .arg(m_runtimeState.driverOnline != 0U
                ? kernelText("kernel.callback.intercept.status.online", QStringLiteral("在线"))
                : kernelText("kernel.callback.intercept.status.offline", QStringLiteral("离线")))
            .arg(m_runtimeState.appliedRuleVersion)
            .arg(m_runtimeState.ruleCount)
            .arg(m_runtimeState.waitingReceiverCount)
            .arg(m_runtimeState.pendingDecisionCount)
            .arg(utc100nsToDisplayText(m_runtimeState.appliedAtUtc100ns))
            .arg(m_dirty
                ? kernelText("kernel.callback.intercept.status.yes", QStringLiteral("是"))
                : kernelText("kernel.callback.intercept.status.no", QStringLiteral("否")));
        m_statusLabel->setText(statusText);
        m_statusLabel->setStyleSheet(
            QStringLiteral("color:%1;font-weight:600;")
            .arg(m_runtimeState.driverOnline != 0U
                ? KswordTheme::SuccessHex()
                : KswordTheme::WarningAccentColor().name()));
    }

    // describeDegradedCallbacks 列出本机上注册失败的内核回调。
    // 驱动在这些情况下仍然正常加载，因此界面必须能说明"哪一项能力缺失、
    // 原始 NTSTATUS 是多少"，而不是让用户以为规则失效是软件出错。
    QString describeDegradedCallbacks(const KSWORD_ARK_CALLBACK_RUNTIME_STATE& runtimeState) const
    {
        const auto appendItem = [](QStringList& itemList, const QString& capabilityText, const long statusValue) {
            if (statusValue == 0)
            {
                return;
            }
            itemList.append(
                kernelText("kernel.callback.intercept.runtime.degraded_item", QStringLiteral("%1（status=0x%2）"))
                .arg(capabilityText)
                .arg(static_cast<unsigned long>(statusValue), 8, 16, QLatin1Char('0')));
        };

        QStringList degradedItems;
        appendItem(
            degradedItems,
            kernelText("kernel.callback.intercept.runtime.capability.ask_user", QStringLiteral("用户询问队列")),
            runtimeState.waitQueueStatus);
        appendItem(
            degradedItems,
            kernelText("kernel.callback.intercept.runtime.capability.registry", QStringLiteral("注册表回调")),
            runtimeState.registryCallbackStatus);
        appendItem(
            degradedItems,
            kernelText("kernel.callback.intercept.runtime.capability.process", QStringLiteral("进程回调")),
            runtimeState.processCallbackStatus);
        appendItem(
            degradedItems,
            kernelText("kernel.callback.intercept.runtime.capability.thread", QStringLiteral("线程回调")),
            runtimeState.threadCallbackStatus);
        appendItem(
            degradedItems,
            kernelText("kernel.callback.intercept.runtime.capability.image", QStringLiteral("映像加载回调")),
            runtimeState.imageCallbackStatus);
        appendItem(
            degradedItems,
            kernelText("kernel.callback.intercept.runtime.capability.object", QStringLiteral("对象句柄回调")),
            runtimeState.objectCallbackStatus);

        return degradedItems.join(QStringLiteral("、"));
    }

    void reloadRuntimeState()
    {
        if (m_controlOperation->isBusy()) return;
        m_reloadStateButton->setEnabled(false);
        m_statusLabel->setText(kernelText("kernel.callback.intercept.status.waiting_refresh", QStringLiteral("状态：等待刷新")));
        const auto ticket = m_runtimeQuery->submit<int, ksword::ark::CallbackRuntimeResult>(0,
            [](int, const ks::ui::AsyncOperationToken&) {
                const ksword::ark::DriverClient client;
                return client.queryCallbackRuntimeState();
            },
            [this](const ksword::ark::CallbackRuntimeResult& result, std::uint64_t) {
                m_reloadStateButton->setEnabled(!m_controlOperation->isBusy());
                const QString error = result.io.ok ? QString()
                    : kernelText("kernel.callback.intercept.runtime.query_failed", QStringLiteral("获取驱动状态失败，error=%1，detail=%2"))
                        .arg(result.io.win32Error).arg(callbackRuleIoMessageText(QString::fromStdString(result.io.message)));
                applyRuntimeState(result.state, error);
                return true;
            },
            [this](std::exception_ptr) { runtimeReadFailed(); });
        if (ticket == 0) runtimeReadFailed();
    }

    void runtimeReadFailed()
    {
        m_reloadStateButton->setEnabled(!m_controlOperation->isBusy());
        applyRuntimeState({}, kernelText("kernel.driver_editor.status.background_failed", QStringLiteral("状态：后台查询失败，请刷新后重试。")));
    }

    void applyRuntimeState(const KSWORD_ARK_CALLBACK_RUNTIME_STATE& runtimeState, const QString& errorText)
    {
        if (!errorText.isEmpty())
        {
            RtlZeroMemory(&m_runtimeState, sizeof(m_runtimeState));
            appendAppLog(kernelText("kernel.callback.intercept.runtime.reload_failed", QStringLiteral("重新加载驱动状态失败：%1")).arg(errorText));
            updateStatusLabel();
            return;
        }

        m_runtimeState = runtimeState;
        m_rulesApplied = (m_runtimeState.rulesApplied != 0U);
        if (m_runtimeState.appliedRuleVersion >= m_nextRuleVersion)
        {
            m_nextRuleVersion = m_runtimeState.appliedRuleVersion + 1ULL;
        }

        appendAppLog(
            kernelText("kernel.callback.intercept.runtime.refreshed", QStringLiteral("驱动状态已刷新：online=%1, groups=%2, rules=%3, pending=%4, waiting=%5"))
            .arg(m_runtimeState.driverOnline)
            .arg(m_runtimeState.groupCount)
            .arg(m_runtimeState.ruleCount)
            .arg(m_runtimeState.pendingDecisionCount)
            .arg(m_runtimeState.waitingReceiverCount));

        // 少数机器上会因 altitude 冲突或回调槽位耗尽而缺少某几类回调，
        // 驱动照常加载，这里把缺失项和原始状态明确告知用户。
        const QString degradedText = describeDegradedCallbacks(m_runtimeState);
        if (!degradedText.isEmpty())
        {
            appendAppLog(
                kernelText(
                    "kernel.callback.intercept.runtime.degraded",
                    QStringLiteral("本机以降级模式运行，以下内核回调不可用：%1。KSword 其余功能不受影响。"))
                .arg(degradedText));
        }
        updateStatusLabel();
    }

    struct MinifilterStartReceipt
    {
        bool needed = false;
        bool legacyStarted = false;
        bool unexpectedFailure = false;
        ksword::ark::FileMonitorStatusResult before;
        ksword::ark::IoResult start;
        ksword::ark::FileMonitorStatusResult after;
    };

    static MinifilterStartReceipt startMinifilterRuntimeIfNeeded(const bool needed,
        const ksword::ark::DriverClient& driverClient)
    {
        MinifilterStartReceipt receipt;
        receipt.needed = needed;
        if (!needed) return receipt;
        receipt.before = driverClient.queryFileMonitorStatus();
        if (receipt.before.io.ok && (receipt.before.runtimeFlags & KSWORD_ARK_FILE_MONITOR_RUNTIME_STARTED) != 0U)
            return receipt;
        receipt.start = driverClient.controlFileMonitor(KSWORD_ARK_FILE_MONITOR_ACTION_START,
            KSWORD_ARK_FILE_MONITOR_OPERATION_ALL, 0UL, 0UL);
        if (!receipt.start.ok)
        {
            const auto legacyStart = driverClient.controlFileMonitor(KSWORD_ARK_FILE_MONITOR_ACTION_START,
                KSWORD_ARK_FILE_MONITOR_OPERATION_ALL & ~KSWORD_ARK_FILE_MONITOR_OPERATION_FSCTL, 0UL, 0UL);
            if (legacyStart.ok) { receipt.legacyStarted = true; receipt.start = legacyStart; }
        }
        // The original path rechecks status after both successful and failed starts.
        receipt.after = driverClient.queryFileMonitorStatus();
        return receipt;
    }

    void ensureMinifilterRuntimeStarted(const MinifilterStartReceipt& receipt)
    {
        if (!receipt.needed)
        {
            return;
        }

        if (receipt.unexpectedFailure) { controlOperationFailed(); return; }
        const auto& beforeStatus = receipt.before;
        if (beforeStatus.io.ok &&
            (beforeStatus.runtimeFlags & KSWORD_ARK_FILE_MONITOR_RUNTIME_STARTED) != 0U)
        {
            appendAppLog(
                kernelText("kernel.callback.intercept.runtime.minifilter.already_started", QStringLiteral("文件系统微过滤器已处于启动状态：mask=0x%1, queued=%2, dropped=%3。"))
                .arg(beforeStatus.operationMask, 8, 16, QChar('0')).toUpper()
                .arg(beforeStatus.queuedCount)
                .arg(beforeStatus.droppedCount));
            return;
        }

        if (!beforeStatus.io.ok)
        {
            appendAppLog(
                kernelText("kernel.callback.intercept.runtime.minifilter.query_failed", QStringLiteral("查询文件系统微过滤器状态失败，仍尝试启动：error=%1，detail=%2"))
                .arg(beforeStatus.io.win32Error)
                .arg(callbackRuleIoMessageText(QString::fromStdString(beforeStatus.io.message))));
        }

        const auto& startResult = receipt.start;
        if (receipt.legacyStarted)
        {
            const unsigned long legacyOperationMask =
                KSWORD_ARK_FILE_MONITOR_OPERATION_ALL & ~KSWORD_ARK_FILE_MONITOR_OPERATION_FSCTL;
            appendAppLog(
                kernelText("kernel.callback.intercept.runtime.minifilter.legacy_started", QStringLiteral("文件系统微过滤器以旧掩码启动：mask=0x%1；当前驱动可能尚未支持 FSCTL 事件。"))
                .arg(legacyOperationMask, 8, 16, QChar('0')).toUpper());
        }
        if (!startResult.ok)
        {
            const auto& failStatus = receipt.after;
            const QString statusSuffix = failStatus.io.ok
                ? kernelText("kernel.callback.intercept.runtime.minifilter.status_suffix", QStringLiteral("；status=%1，flags=0x%2，mask=0x%3，register=%4，start=%5，last=%6，queued=%7，dropped=%8"))
                    .arg(callbackRuleIoMessageText(QString::fromStdString(failStatus.io.message)))
                    .arg(failStatus.runtimeFlags, 8, 16, QChar('0')).toUpper()
                    .arg(failStatus.operationMask, 8, 16, QChar('0')).toUpper()
                    .arg(formatCallbackNtStatusHex(failStatus.registerStatus))
                    .arg(formatCallbackNtStatusHex(failStatus.startStatus))
                    .arg(formatCallbackNtStatusHex(failStatus.lastErrorStatus))
                    .arg(failStatus.queuedCount)
                    .arg(failStatus.droppedCount)
                : kernelText("kernel.callback.intercept.runtime.minifilter.status_query_failed", QStringLiteral("；status-query-failed error=%1，detail=%2"))
                    .arg(failStatus.io.win32Error)
                    .arg(callbackRuleIoMessageText(QString::fromStdString(failStatus.io.message)));
            appendAppLog(
                kernelText("kernel.callback.intercept.runtime.minifilter.start_warning", QStringLiteral("警告：文件系统微过滤器启动失败，Minifilter 自定义规则暂时不会收到文件事件：error=%1，detail=%2%3"))
                .arg(startResult.win32Error)
                .arg(callbackRuleIoMessageText(QString::fromStdString(startResult.message)))
                .arg(statusSuffix));
            return;
        }

        const auto& afterStatus = receipt.after;
        if (afterStatus.io.ok)
        {
            appendAppLog(
                kernelText("kernel.callback.intercept.runtime.minifilter.started", QStringLiteral("文件系统微过滤器已启动：flags=0x%1, mask=0x%2, register=%3, start=%4, last=%5。"))
                .arg(afterStatus.runtimeFlags, 8, 16, QChar('0')).toUpper()
                .arg(afterStatus.operationMask, 8, 16, QChar('0')).toUpper()
                .arg(formatCallbackNtStatusHex(afterStatus.registerStatus))
                .arg(formatCallbackNtStatusHex(afterStatus.startStatus))
                .arg(formatCallbackNtStatusHex(afterStatus.lastErrorStatus)));
        }
        else
        {
            appendAppLog(
                kernelText("kernel.callback.intercept.runtime.minifilter.post_check_failed", QStringLiteral("文件系统微过滤器启动命令已下发，但状态复查失败：error=%1，detail=%2"))
                .arg(afterStatus.io.win32Error)
                .arg(callbackRuleIoMessageText(QString::fromStdString(afterStatus.io.message))));
        }
    }

    // ruleNameForPrompt 作用：取规则在确认框里的显示名。
    // 入参 ruleModel：规则内容；返回：规则名称，名称为空时返回“规则 + ID”。
    static QString ruleNameForPrompt(const CallbackRuleModel& ruleModel)
    {
        const QString trimmedRuleName = ruleModel.ruleName.trimmed(); // trimmedRuleName：去掉首尾空白的规则名称。
        if (!trimmedRuleName.isEmpty())
        {
            return trimmedRuleName;
        }
        return kernelText("kernel.callback.intercept.rule.default_name", QStringLiteral("规则%1")).arg(ruleModel.ruleId);
    }

    // confirmMatchAllDenyRules 作用：配置里有会拒绝全部程序的规则时，列出规则与操作并请用户确认。
    // 调用方式：applyRulesToDriver 收集配置后、下发驱动前调用。
    // 入参 configDocument：准备下发的配置。
    // 返回：没有这类规则或用户点了“应用规则”返回 true；取消返回 false。
    bool confirmMatchAllDenyRules(const CallbackConfigDocument& configDocument) const
    {
        const QList<CallbackRuleModel> denyRuleList = collectMatchAllDenyRules(configDocument); // denyRuleList：会拒绝全部程序的规则。
        if (denyRuleList.isEmpty())
        {
            return true;
        }

        // 每条规则占一行：名称、ID、回调类型和被拒绝的操作。
        QStringList ruleLineList;
        for (const CallbackRuleModel& ruleModel : denyRuleList)
        {
            // 用多参数 arg 一次替换，规则名称里即使含有“%2”也不会被二次替换。
            ruleLineList.push_back(
                kernelText("kernel.callback.intercept.apply.match_all_deny.rule_line",
                    QStringLiteral("规则“%1”（ID %2，%3）拒绝：%4"))
                    .arg(
                        ruleNameForPrompt(ruleModel),
                        QString::number(ruleModel.ruleId),
                        callbackTypeToDisplayText(ruleModel.callbackType),
                        operationMaskToNameText(ruleModel.callbackType, ruleModel.operationMask)));
        }

        ks::ui::DestructiveConfirmRequest request; // request：确认框的标题、结论、目标、后果与按钮文字。
        request.windowTitle = kernelText("kernel.callback.intercept.apply.match_all_deny.title",
            QStringLiteral("应用拦截规则"));
        request.actionTitle = kernelText("kernel.callback.intercept.apply.match_all_deny.confirm",
            QStringLiteral("应用规则"));

        // 结论：一条时直接写规则名称，多条时写条数。
        if (denyRuleList.size() == 1)
        {
            request.headline = kernelText("kernel.callback.intercept.apply.match_all_deny.headline",
                QStringLiteral("规则“%1”会拒绝所有程序的此操作，系统可能无法使用。"))
                .arg(ruleNameForPrompt(denyRuleList.front()));
        }
        else
        {
            request.headline = kernelText("kernel.callback.intercept.apply.match_all_deny.headline_multiple",
                QStringLiteral("%1 条规则会拒绝所有程序的操作，系统可能无法使用。"))
                .arg(QString::number(denyRuleList.size()));
        }

        // 目标：正文最多列出 5 条，其余条目放进详细信息。
        constexpr int listedRuleLimit = 5; // listedRuleLimit：正文最多列出的规则条数。
        request.targetDescription = ruleLineList.mid(0, listedRuleLimit).join(QLatin1Char('\n'));
        if (ruleLineList.size() > listedRuleLimit)
        {
            request.targetDescription += QLatin1Char('\n');
            request.targetDescription += kernelText("kernel.callback.intercept.apply.match_all_deny.more",
                QStringLiteral("另有 %1 条，见详细信息。"))
                .arg(QString::number(ruleLineList.size() - listedRuleLimit));
            request.detailedText = ruleLineList.join(QLatin1Char('\n'));
        }

        // 后果：说明命中全部的原因、优先匹配的例外、撤销方法和系统无响应时的处理。
        // 匹配顺序与驱动排序一致：先比规则组优先级，再比规则优先级，第一条命中的规则生效。
        request.riskDescription = kernelText("kernel.callback.intercept.apply.match_all_deny.risk",
            QStringLiteral("发起程序和目标都匹配全部；先被“允许”规则匹配到的操作除外（先比规则组优先级，再比规则优先级，数值小的先匹配）。撤销：取消勾选对应规则后重新应用；系统无响应时需要重启，重启后规则失效。"));
        return ks::ui::confirmDestructiveAction(m_hostPage, request);
    }

    void applyRulesToDriver()
    {
        if (m_controlOperation->isBusy()) return;
        CallbackConfigDocument configDocument;
        QString errorText;
        if (!collectConfigFromUi(&configDocument, &errorText))
        {
            QMessageBox::warning(m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.apply.failed", QStringLiteral("应用失败：%1")).arg(errorText));
            appendAppLog(kernelText("kernel.callback.intercept.apply.failed", QStringLiteral("应用失败：%1")).arg(errorText));
            return;
        }

        // 会拒绝全部程序的规则先请用户确认；确认框打开期间页面可能销毁，或有其它驱动操作开始。
        const QPointer<CallbackInterceptController> controllerGuard(this); // controllerGuard：确认框关闭后判断本对象是否还在。
        if (!confirmMatchAllDenyRules(configDocument))
        {
            return;
        }
        if (controllerGuard.isNull() || m_controlOperation->isBusy())
        {
            return;
        }

        QByteArray blobBytes;
        if (!buildCallbackRuleBlobFromConfig(configDocument, &blobBytes, &errorText))
        {
            QMessageBox::warning(m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.apply.compile_failed", QStringLiteral("规则编译失败：%1")).arg(errorText));
            appendAppLog(kernelText("kernel.callback.intercept.apply.compile_failed", QStringLiteral("规则编译失败：%1")).arg(errorText));
            return;
        }

        struct Request { QByteArray blob; bool needsMinifilter; };
        struct Result
        {
            ksword::ark::IoResult apply;
            MinifilterStartReceipt minifilter;
            ksword::ark::CallbackRuntimeResult runtime;
        };
        const quint64 acceptedEditRevision = m_editRevision;
        m_runtimeQuery->cancel(); // Old read receipts cannot overwrite this write's post-check.

        // 页内进度：写入规则 →（按需）启动 Minifilter → 读取驱动状态，整体是一次后台事务，没有可报告的计数。
        // 控制事务同一时刻只有一个（入口已检查 isBusy），进度行只服务本动作；成功、失败与提交失败都会结束它。
        if (m_applyProgressStrip != nullptr)
        {
            m_applyProgressStrip->start(QStringLiteral("正在应用规则"), 0);
        }
        const auto ticket = m_controlOperation->submitTransaction<Request, Result>(
            Request{blobBytes, hasActiveMinifilterRule(configDocument)},
            [](const Request& value) {
                const ksword::ark::DriverClient driverClient;
                Result result;
                result.apply = driverClient.setCallbackRules(value.blob.constData(),
                    static_cast<unsigned long>(value.blob.size()));
                if (!result.apply.ok) return result;
                result.minifilter.needed = value.needsMinifilter;
                try { result.minifilter = startMinifilterRuntimeIfNeeded(value.needsMinifilter, driverClient); }
                catch (...) { result.minifilter.unexpectedFailure = true; }
                try { result.runtime = driverClient.queryCallbackRuntimeState(); }
                catch (...) { result.runtime.io.ok = false; result.runtime.io.win32Error = ERROR_UNHANDLED_EXCEPTION; }
                return result;
            },
            [this, configDocument, blobBytes, acceptedEditRevision](const Result& result, std::uint64_t) {
                // 事务回执已回到 UI 线程：先结束进度行，避免下面的提示框弹出时进度仍在转动。
                if (m_applyProgressStrip != nullptr)
                {
                    m_applyProgressStrip->finish();
                }
                const auto& applyResult = result.apply;
                if (!applyResult.ok)
                {
                    const QPointer<CallbackInterceptController> owner(this);
                    QMessageBox::warning(
                        m_hostPage,
                        kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                        kernelText("kernel.callback.intercept.apply.error", QStringLiteral("应用到驱动失败，error=%1。")).arg(applyResult.win32Error));
                    if (!owner) return true;
                    appendAppLog(kernelText("kernel.callback.intercept.apply.log_failed", QStringLiteral("应用到驱动失败，error=%1，detail=%2"))
                        .arg(applyResult.win32Error)
                        .arg(callbackRuleIoMessageText(QString::fromStdString(applyResult.message))));
                    return true;
                }

                m_rulesApplied = true;
                m_dirty = m_editRevision != acceptedEditRevision;
                m_nextRuleVersion = std::max<quint64>(m_nextRuleVersion, configDocument.ruleVersion + 1ULL);

                appendAppLog(
                    kernelText("kernel.callback.intercept.apply.success", QStringLiteral("应用成功：ruleVersion=%1, groupCount=%2, ruleCount=%3, blobBytes=%4"))
                    .arg(configDocument.ruleVersion)
                    .arg(configDocument.groups.size())
                    .arg(configDocument.rules.size())
                    .arg(blobBytes.size()));

                ensureMinifilterRuntimeStarted(result.minifilter);
                const QString runtimeError = result.runtime.io.ok ? QString()
                    : kernelText("kernel.callback.intercept.runtime.query_failed", QStringLiteral("获取驱动状态失败，error=%1，detail=%2"))
                        .arg(result.runtime.io.win32Error)
                        .arg(callbackRuleIoMessageText(QString::fromStdString(result.runtime.io.message)));
                applyRuntimeState(result.runtime.state, runtimeError);
                const bool hasAskUserRule = std::any_of(
                    configDocument.rules.cbegin(),
                    configDocument.rules.cend(),
                    [](const CallbackRuleModel& ruleModel) {
                        return ruleModel.enabled &&
                            (ruleModel.callbackType == KSWORD_ARK_CALLBACK_TYPE_REGISTRY ||
                                ruleModel.callbackType == KSWORD_ARK_CALLBACK_TYPE_MINIFILTER) &&
                            ruleModel.action == KSWORD_ARK_RULE_ACTION_ASK_USER;
                    });
                if (hasAskUserRule && m_runtimeState.waitingReceiverCount == 0U)
                {
                    appendAppLog(
                        kernelText("kernel.callback.intercept.apply.ask_user_warning", QStringLiteral("警告：检测到“询问用户”规则，但当前等待接收者为 0。请确认弹窗管理器已启动，否则驱动将按默认决策回退。")));
                }
                updateStatusLabel();
                return true;
            }, [this](std::exception_ptr) {
                // 后台事务异常：结束进度行后沿用原有失败处理。
                if (m_applyProgressStrip != nullptr)
                {
                    m_applyProgressStrip->finish();
                }
                controlOperationFailed();
            });
        if (ticket == 0)
        {
            // 提交失败（忙或已关闭）：事务没有开始，立即结束进度行。
            if (m_applyProgressStrip != nullptr)
            {
                m_applyProgressStrip->finish();
            }
            updateControlActions();
        }
    }

    void importConfigFromFile()
    {
        if (m_importOperation->isBusy() || m_controlOperation->isBusy()) return;
        const QPointer<CallbackInterceptController> owner(this);
        const QString filePath = QFileDialog::getOpenFileName(
            m_hostPage,
            kernelText("kernel.callback.intercept.import.dialog_title", QStringLiteral("导入回调规则")),
            QString(),
            QStringLiteral("Ksword Rule File (*.kswrules);;JSON (*.json);;All Files (*)"));
        if (!owner || filePath.trimmed().isEmpty()) return;
        if (m_importOperation->isBusy() || m_controlOperation->isBusy()) return;

        struct Request
        {
            QString filePath;
            ks::i18n::SourceTextSnapshot language;
        };
        struct Result
        {
            bool parsed = false;
            CallbackConfigDocument document;
            CallbackValidationResult validation;
            QStringList warnings;
            QString error;
        };
        Request request{filePath, ks::i18n::LanguageManager::instance().sourceTextSnapshot()};
        m_importOperation->submit<Request, Result>(std::move(request),
            [](const Request& input, const ks::ui::AsyncOperationToken& token) {
                Result result;
                QFile file(input.filePath);
                if (!file.open(QIODevice::ReadOnly))
                {
                    result.error = input.language.contextText(
                        QStringLiteral("kernel.callback.intercept.import.open_failed"),
                        QStringLiteral("打开文件失败：%1")).arg(file.errorString());
                    return result;
                }
                const QByteArray bytes = file.readAll();
                file.close();
                if (token.isCanceled()) return result;
                result.parsed = importCallbackConfigFromJson(bytes, &result.document,
                    &result.warnings, &result.error, &input.language);
                if (result.parsed && !token.isCanceled())
                    result.validation = validateCallbackConfig(result.document, &input.language);
                return result;
            },
            [owner, filePath](const Result& result, std::uint64_t) {
                if (!owner) return true;
                if (!result.parsed)
                {
                    QMessageBox::warning(owner->m_hostPage,
                        kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")), result.error);
                    if (!owner) return true;
                    owner->appendAppLog(kernelText("kernel.callback.intercept.import.failed", QStringLiteral("导入失败：%1")).arg(result.error));
                    return true;
                }
                if (!result.validation.success)
                {
                    const QString error = result.validation.errorList.join(QStringLiteral("；"));
                    QMessageBox::warning(owner->m_hostPage,
                        kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                        kernelText("kernel.callback.intercept.import.invalid", QStringLiteral("导入配置不合法：%1")).arg(error));
                    if (!owner) return true;
                    owner->appendAppLog(kernelText("kernel.callback.intercept.import.invalid", QStringLiteral("导入配置不合法：%1")).arg(error));
                    return true;
                }
                for (const QString& warning : result.warnings)
                    owner->appendAppLog(kernelText("kernel.callback.intercept.import.warning", QStringLiteral("导入警告：%1")).arg(warning));
                for (const QString& warning : result.validation.warningList)
                    owner->appendAppLog(kernelText("kernel.callback.intercept.config.warning", QStringLiteral("配置警告：%1")).arg(warning));
                owner->populateUiFromConfig(result.document);
                owner->m_nextRuleVersion = std::max(owner->m_nextRuleVersion, result.document.ruleVersion + 1ULL);
                owner->setDirtyState(true);
                owner->appendAppLog(kernelText("kernel.callback.intercept.import.success", QStringLiteral("导入成功：%1")).arg(filePath));
                return true;
            },
            [owner](std::exception_ptr) {
                if (owner) owner->controlOperationFailed();
            });
    }

    void exportConfigToFile()
    {
        CallbackConfigDocument configDocument;
        QString errorText;
        if (!collectConfigFromUi(&configDocument, &errorText))
        {
            QMessageBox::warning(m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.export.failed", QStringLiteral("导出失败：%1")).arg(errorText));
            appendAppLog(kernelText("kernel.callback.intercept.export.failed", QStringLiteral("导出失败：%1")).arg(errorText));
            return;
        }

        const QString filePath = QFileDialog::getSaveFileName(
            m_hostPage,
            kernelText("kernel.callback.intercept.export.dialog_title", QStringLiteral("导出回调规则")),
            QStringLiteral("callback_rules.kswrules"),
            QStringLiteral("Ksword Rule File (*.kswrules);;JSON (*.json);;All Files (*)"));
        if (filePath.trimmed().isEmpty())
        {
            return;
        }

        QByteArray jsonBytes;
        if (!exportCallbackConfigToJson(configDocument, &jsonBytes, &errorText))
        {
            QMessageBox::warning(m_hostPage,
                kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")),
                kernelText("kernel.callback.intercept.export.failed", QStringLiteral("导出失败：%1")).arg(errorText));
            appendAppLog(kernelText("kernel.callback.intercept.export.failed", QStringLiteral("导出失败：%1")).arg(errorText));
            return;
        }

        QFile outputFile(filePath);
        if (!outputFile.open(QIODevice::WriteOnly | QIODevice::Truncate))
        {
            const QString ioError = kernelText("kernel.callback.intercept.export.write_failed", QStringLiteral("写入失败：%1")).arg(outputFile.errorString());
            QMessageBox::warning(m_hostPage, kernelText("kernel.callback.intercept.dialog.title", QStringLiteral("驱动回调")), ioError);
            appendAppLog(kernelText("kernel.callback.intercept.export.failed", QStringLiteral("导出失败：%1")).arg(ioError));
            return;
        }
        outputFile.write(jsonBytes);
        outputFile.close();

        appendAppLog(kernelText("kernel.callback.intercept.export.success", QStringLiteral("导出成功：%1")).arg(filePath));
    }

    void populateUiFromConfig(const CallbackConfigDocument& configDocument)
    {
        m_ignoreUiSignal = true;
        m_pendingRuleRows.clear();
        m_materializedRuleRows.clear();
        if (m_ruleProjectionTimer != nullptr) m_ruleProjectionTimer->stop();

        if (m_globalEnabledCheck != nullptr)
        {
            m_globalEnabledCheck->setChecked(configDocument.globalEnabled);
        }

        m_groupTable->setRowCount(0);
        QList<CallbackRuleGroupModel> sortedGroups = configDocument.groups;
        std::sort(sortedGroups.begin(), sortedGroups.end(), [](const CallbackRuleGroupModel& left, const CallbackRuleGroupModel& right) {
            if (left.priority != right.priority)
            {
                return left.priority < right.priority;
            }
            return left.groupId < right.groupId;
        });
        for (const CallbackRuleGroupModel& groupModel : sortedGroups)
        {
            appendGroupRow(groupModel);
        }
        addDefaultGroupIfNeeded();
        refreshRuleGroupComboOptions();

        for (auto iterator = m_ruleTableMap.begin(); iterator != m_ruleTableMap.end(); ++iterator)
        {
            QTableWidget* ruleTable = iterator.value();
            if (ruleTable != nullptr)
            {
                ruleTable->setRowCount(0);
            }
        }

        QList<CallbackRuleModel> sortedRules = configDocument.rules;
        std::sort(sortedRules.begin(), sortedRules.end(), [](const CallbackRuleModel& left, const CallbackRuleModel& right) {
            if (left.callbackType != right.callbackType)
            {
                return left.callbackType < right.callbackType;
            }
            if (left.priority != right.priority)
            {
                return left.priority < right.priority;
            }
            return left.ruleId < right.ruleId;
        });
        for (const CallbackRuleModel& ruleModel : sortedRules)
        {
            QTableWidget* ruleTable = m_ruleTableMap.value(ruleModel.callbackType, nullptr);
            if (ruleTable == nullptr)
            {
                continue;
            }
            m_pendingRuleRows[ruleModel.callbackType].push_back(ruleModel);
        }

        m_ignoreUiSignal = false;
        refreshRuleGroupComboOptions();
        scheduleRuleProjection();
    }

private:
    QWidget* m_hostPage = nullptr;
    QPointer<CallbackPromptManager> m_promptManager;

    QCheckBox* m_globalEnabledCheck = nullptr;
    QPushButton* m_applyButton = nullptr;
    QPushButton* m_reloadStateButton = nullptr;
    ks::ui::AsyncOperation* m_runtimeQuery = nullptr;
    ks::ui::AsyncOperation* m_controlOperation = nullptr;
    ks::ui::AsyncOperation* m_importOperation = nullptr;
    bool m_importDisabledHost = false;
    QWidget* m_processProtectPage = nullptr;
    QWidget* m_minifilterBypassPage = nullptr;
    QPushButton* m_importButton = nullptr;
    QPushButton* m_exportButton = nullptr;
    QLabel* m_statusLabel = nullptr;
    ks::ui::InlineProgressStrip* m_applyProgressStrip = nullptr; // m_applyProgressStrip：状态行下方的“应用规则”进度行（一次写入事务，忙碌滑块，不可取消）。
    QPushButton* m_addGroupButton = nullptr;
    QPushButton* m_removeGroupButton = nullptr;
    QPushButton* m_renameGroupButton = nullptr;
    QPushButton* m_moveGroupUpButton = nullptr;
    QPushButton* m_moveGroupDownButton = nullptr;
    QTableWidget* m_groupTable = nullptr;
    QHash<quint32, QList<CallbackRuleModel>> m_pendingRuleRows;
    QTimer* m_ruleProjectionTimer = nullptr;
    QVector<QPersistentModelIndex> m_materializedRuleRows;
    QStandardItemModel* m_groupOptionsModel = nullptr;
    QVector<QPair<quint32, QString>> m_groupOptions;
    QHash<quint32, QString> m_groupOptionLabels;

    QPushButton* m_addRuleButton = nullptr;
    QPushButton* m_removeRuleButton = nullptr;
    QPushButton* m_moveRuleUpButton = nullptr;
    QPushButton* m_moveRuleDownButton = nullptr;
    QTabWidget* m_ruleTabWidget = nullptr;
    QHash<quint32, QTableWidget*> m_ruleTableMap;
    QHash<int, quint32> m_tabCallbackTypeMap;

    QLineEdit* m_minifilterBypassPidEdit = nullptr;
    QPushButton* m_minifilterBypassAddButton = nullptr;
    QPushButton* m_minifilterBypassRemoveButton = nullptr;
    QPushButton* m_minifilterBypassApplyButton = nullptr;
    QPushButton* m_minifilterBypassClearButton = nullptr;
    QPushButton* m_minifilterBypassRefreshButton = nullptr;
    QLabel* m_minifilterBypassStatusLabel = nullptr;
    QTableWidget* m_minifilterBypassPidTable = nullptr;
    ks::ui::ProcessSelector* m_minifilterBypassProcessSelector = nullptr; // m_minifilterBypassProcessSelector：白名单第二行的进程选择器，代替手敲单个 PID。
    QPushButton* m_minifilterBypassSelectorAddButton = nullptr;           // m_minifilterBypassSelectorAddButton：把选择器里的 PID 加入白名单表的“+”按钮。

    QCheckBox* m_processProtectEnabledCheck = nullptr;
    QCheckBox* m_processProtectLogCheck = nullptr;
    QCheckBox* m_processProtectTrustSystemCheck = nullptr;
    QCheckBox* m_processProtectTrustPeersCheck = nullptr;
    // m_processProtectParameters：参数区全部控件句柄（由 CallbackInterceptProcessProtectPage 构建），
    // 用于字段显隐刷新；下面的单独成员仍指向同一批控件，供提交与回填路径直接使用。
    ksword::callback_intercept::ProcessProtectParameterWidgets m_processProtectParameters;
    ks::ui::EnumValueCombo* m_processProtectKindCombo = nullptr;          // 保护目标匹配方式（取值即协议 targetKind）。
    QLineEdit* m_processProtectTargetEdit = nullptr;
    ks::ui::ProcessSelector* m_processProtectTargetSelector = nullptr; // m_processProtectTargetSelector：受保护目标下方的进程选择器（由参数区模块创建）。
    QPushButton* m_processProtectTargetFillButton = nullptr;           // m_processProtectTargetFillButton：按当前匹配方式把选中进程的名称、路径或 PID 填入受保护目标的“+”按钮。
    ks::ui::EnumValueCombo* m_processProtectPresetCombo = nullptr;        // 权限预设，只用于快捷改写权限勾选。
    ks::ui::FlagMaskEditor* m_processProtectAccessMaskEditor = nullptr;   // 拦截的权限位，添加/套用规则时读取。
    QCheckBox* m_processProtectThreadsCheck = nullptr;
    QLineEdit* m_processProtectRuleNameEdit = nullptr;
    QPushButton* m_processProtectAddRuleButton = nullptr;
    QPushButton* m_processProtectApplyPresetButton = nullptr;
    QPushButton* m_processProtectRemoveRuleButton = nullptr;
    QTableWidget* m_processProtectRuleTable = nullptr;
    ks::ui::EnumValueCombo* m_processProtectTrustedKindCombo = nullptr;   // 信任发起方匹配方式。
    QLineEdit* m_processProtectTrustedTargetEdit = nullptr;
    ks::ui::ProcessSelector* m_processProtectTrustedSelector = nullptr; // m_processProtectTrustedSelector：信任项下方的进程选择器。
    QPushButton* m_processProtectTrustedFillButton = nullptr;           // m_processProtectTrustedFillButton：按匹配方式把选中进程的名称、路径或 PID 填入信任项的“+”按钮。
    QPushButton* m_processProtectTrustedAddButton = nullptr;
    QPushButton* m_processProtectTrustedRemoveButton = nullptr;
    QTableWidget* m_processProtectTrustedTable = nullptr;
    QPushButton* m_processProtectApplyButton = nullptr;
    QPushButton* m_processProtectRefreshButton = nullptr;
    QPushButton* m_processProtectClearButton = nullptr;
    QLabel* m_processProtectStatusLabel = nullptr;
    QString m_processProtectAutoRuleName; // m_processProtectAutoRuleName：上次从进程页跳转时自动填入的规则名，用来判断规则名框能否被下一次跳转替换。

    QCheckBox* m_processProtectKernelCheck = nullptr;
    QCheckBox* m_processProtectSelfHealCheck = nullptr;
    QSpinBox* m_processProtectScanIntervalSpin = nullptr;
    ks::ui::EnumValueCombo* m_processProtectKernelCombo = nullptr;        // 内核保护档位（PS_PROTECTION 字节）。
    QCheckBox* m_processProtectApplyOnCreateCheck = nullptr;
    QCheckBox* m_processProtectSelfHealRuleCheck = nullptr;
    QCheckBox* m_processProtectClearDebugPortCheck = nullptr;
    QPushButton* m_processProtectApplyKernelButton = nullptr;

    QPlainTextEdit* m_appLogEditor = nullptr;
    QPlainTextEdit* m_eventLogEditor = nullptr;
    QStringList m_eventLogArchive;
    QStringList m_pendingEventLogLines;
    QTimer* m_eventLogFlushTimer = nullptr;

    QPushButton* m_startFileMonitorFsctlButton = nullptr;
    QPushButton* m_drainFileMonitorButton = nullptr;
    QPushButton* m_clearFileMonitorButton = nullptr;
    QPushButton* m_exportFileMonitorButton = nullptr;
    QCheckBox* m_fileMonitorFsctlOnlyCheck = nullptr;
    QLabel* m_fileMonitorStatusLabel = nullptr;
    QTableView* m_fileMonitorTable = nullptr;
    FileMonitorEventModel* m_fileMonitorModel = nullptr;
    FileMonitorEventFilter* m_fileMonitorProxy = nullptr;
    QTimer* m_fileMonitorDrainTimer = nullptr;
    bool m_fileMonitorDrainInFlight = false;    // m_fileMonitorDrainInFlight：后台 drain 任务在途标志，只在 UI 线程读写，防止周期定时器堆积请求。

    KSWORD_ARK_CALLBACK_RUNTIME_STATE m_runtimeState{};
    quint64 m_nextRuleVersion = 1ULL;
    bool m_rulesApplied = false;
    bool m_dirty = false;
    quint64 m_editRevision = 0;
    bool m_ignoreUiSignal = false;
};

void KernelDock::initializeCallbackInterceptTab()
{
    if (m_callbackInterceptPage == nullptr || m_callbackInterceptController != nullptr)
    {
        return;
    }

    m_callbackInterceptController = new CallbackInterceptController(m_callbackInterceptPage, this);
}

void KernelDock::focusProcessProtectTab()
{
    if (m_tabWidget == nullptr ||
        m_kernelAuditInnerTabWidget == nullptr ||
        m_kernelAuditTabIndex < 0 ||
        m_callbackTabIndex < 0)
    {
        return;
    }

    // 先选择二级“驱动回调”，再切入顶层聚合页；这样顶层页首次初始化时
    // ensureTabInitialized 会直接构造驱动回调页面，而不是先落到默认的 Inline Hook。
    m_kernelAuditInnerTabWidget->setCurrentIndex(m_callbackTabIndex);
    m_tabWidget->setCurrentIndex(m_kernelAuditTabIndex);
    ensureTabInitialized(m_kernelAuditTabIndex);

    // 驱动回调页由上面的惰性入口同步建好；再把规则区的二级页切到“进程保护”。
    if (m_callbackInterceptController != nullptr)
    {
        m_callbackInterceptController->showProcessProtectPage();
    }
}

void KernelDock::focusProcessProtectTarget(const quint32 processId, const QString& processName)
{
    // 先复用无参入口切到“驱动回调 -> 进程保护”，惰性页面在这里同步建好。
    focusProcessProtectTab();
    if (processId == 0U)
    {
        return;
    }

    // 只预填草稿：匹配方式、目标 PID、规则名和状态行；添加规则与应用到驱动仍由用户点击。
    kLogEvent prefillEvent; // prefillEvent：本次跳转预填的日志事件，成功与失败共用同一个。
    const bool prefilled = m_callbackInterceptController != nullptr &&
        m_callbackInterceptController->prefillProcessProtectTarget(processId, processName); // prefilled：是否已填入保护页。
    if (prefilled)
    {
        info << prefillEvent
            << "[KernelDock] 已把进程页目标填入进程保护页, pid="
            << processId
            << ", name="
            << processName.toStdString()
            << eol;
    }
    else
    {
        warn << prefillEvent
            << "[KernelDock] 进程保护页不可用，未填入目标, pid="
            << processId
            << eol;
    }
}
