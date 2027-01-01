#include "DesktopDrawingPage.h"
#include "../../Framework/BackgroundTaskRegistry.h" // 登记桌面绘制帧定时器。
#include "../../UI/PrimaryPageStyle.h"
#include "../../UI/ParameterWorkspace.h"
#include "../../UI/ParameterForm.h"     // 绘制设置三个分区的字段行与说明行。

#include "../../Internationalization/LanguageManager.h"
#include "../../UI/ThemeStatusRole.h"

#include <QApplication>
#include <QColorDialog>
#include <QComboBox>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QIcon>
#include <QLabel>
#include <QPixmap>
#include <QPushButton>
#include <QSignalBlocker>
#include <QSpinBox>
#include <QTimer>
#include <QVBoxLayout>

namespace
{
    enum class DesktopDrawingBodyText
    {
        Display, Refresh, Pattern, Cross, Circle, Rectangle, Diamond, Star,
        X, Y, Center, Size, LineWidth, Rate, Color, Start, Stop, Hotkey, Idle, DisplayChanged,
        // 以下为分区标题、分区说明与字段说明行，顺序必须与 desktopDrawingBodyEntry 的表尾一致。
        TargetSection, TargetNote, PositionSection, PositionNote, AppearanceSection, AppearanceNote,
        StatusSection, DisplayHelp, PatternHelp, XHelp, YHelp, CenterHelp, SizeHelp, LineWidthHelp,
        RateHelp, ColorHelp
    };
    struct DesktopDrawingBodyEntry
    {
        const char* target;
        QString key;
        QString source;
        bool mnemonic;
    };
    const DesktopDrawingBodyEntry& desktopDrawingBodyEntry(DesktopDrawingBodyText id)
    {
        static const DesktopDrawingBodyEntry entries[] = {
            {"ks_desktop_drawing_display", QStringLiteral("misc.desktop_drawing.display"), QStringLiteral("绘制显示器"), false},
            {"ks_desktop_drawing_refresh", QStringLiteral("misc.desktop_drawing.refresh"), QStringLiteral("刷新显示器"), true},
            {"ks_desktop_drawing_pattern", QStringLiteral("misc.desktop_drawing.pattern"), QStringLiteral("绘制图案"), false},
            {"ks_desktop_drawing_pattern_combo", QStringLiteral("misc.desktop_drawing.cross"), QStringLiteral("十字准星"), false},
            {"ks_desktop_drawing_pattern_combo", QStringLiteral("misc.desktop_drawing.circle"), QStringLiteral("圆环"), false},
            {"ks_desktop_drawing_pattern_combo", QStringLiteral("misc.desktop_drawing.rectangle"), QStringLiteral("矩形边框"), false},
            {"ks_desktop_drawing_pattern_combo", QStringLiteral("misc.desktop_drawing.diamond"), QStringLiteral("菱形"), false},
            {"ks_desktop_drawing_pattern_combo", QStringLiteral("misc.desktop_drawing.star"), QStringLiteral("五角星"), false},
            {"ks_desktop_drawing_x", QStringLiteral("misc.desktop_drawing.x"), QStringLiteral("中心横坐标（物理像素）"), false},
            {"ks_desktop_drawing_y", QStringLiteral("misc.desktop_drawing.y"), QStringLiteral("中心纵坐标（物理像素）"), false},
            {"ks_desktop_drawing_center", QStringLiteral("misc.desktop_drawing.center"), QStringLiteral("居中到所选显示器"), true},
            {"ks_desktop_drawing_size", QStringLiteral("misc.desktop_drawing.size"), QStringLiteral("图案尺寸（物理像素）"), false},
            {"ks_desktop_drawing_line_width", QStringLiteral("misc.desktop_drawing.line_width"), QStringLiteral("线条宽度（物理像素）"), false},
            {"ks_desktop_drawing_rate", QStringLiteral("misc.desktop_drawing.rate"), QStringLiteral("每秒重绘次数"), false},
            {"ks_desktop_drawing_color", QStringLiteral("misc.desktop_drawing.color"), QStringLiteral("图案颜色"), false},
            {"ks_desktop_drawing_start", QStringLiteral("misc.desktop_drawing.start"), QStringLiteral("开始绘制"), true},
            {"ks_desktop_drawing_stop", QStringLiteral("misc.desktop_drawing.stop"), QStringLiteral("停止并刷新"), true},
            {"ks_desktop_drawing_hotkey", QStringLiteral("misc.desktop_drawing.hotkey"), QStringLiteral("按 Ctrl+Alt+F10 停止绘制。"), false},
            {"ks_desktop_drawing_status", QStringLiteral("misc.desktop_drawing.idle"), QStringLiteral("尚未开始绘制。"), false},
            {"ks_desktop_drawing_status", QStringLiteral("misc.desktop_drawing.display_changed"), QStringLiteral("显示器不可用或布局已变化。请刷新显示器后重新开始。"), false},
            // 分区标题与分区说明：没有语义键，按源文翻译。
            {"ks_desktop_drawing_target_section", QString(), QStringLiteral("绘制目标"), false},
            {"ks_desktop_drawing_target_note", QString(), QStringLiteral("选择画在哪台显示器上，以及画什么图案"), false},
            {"ks_desktop_drawing_position_section", QString(), QStringLiteral("位置与尺寸"), false},
            {"ks_desktop_drawing_position_note", QString(), QStringLiteral("设置图案中心位置与大小，单位均为物理像素"), false},
            {"ks_desktop_drawing_appearance_section", QString(), QStringLiteral("颜色与刷新"), false},
            {"ks_desktop_drawing_appearance_note", QString(), QStringLiteral("设置图案颜色与每秒重画的次数"), false},
            {"ks_desktop_drawing_status_section", QString(), QStringLiteral("绘制状态"), false},
            // 字段说明行：用途、取值范围与默认行为。
            {"ks_desktop_drawing_display_help", QString(), QStringLiteral("接入或拔下显示器后，先刷新再选择"), false},
            {"ks_desktop_drawing_pattern_help", QString(), QStringLiteral("在桌面上叠加绘制的标记形状"), false},
            {"ks_desktop_drawing_x_help", QString(), QStringLiteral("从显示器左边缘起算，切换显示器时重置为中心"), false},
            {"ks_desktop_drawing_y_help", QString(), QStringLiteral("从显示器上边缘起算，切换显示器时重置为中心"), false},
            {"ks_desktop_drawing_center_help", QString(), QStringLiteral("把中心坐标设为所选显示器的正中"), false},
            {"ks_desktop_drawing_size_help", QString(), QStringLiteral("图案外框的宽度，范围 16 到 1024"), false},
            {"ks_desktop_drawing_line_width_help", QString(), QStringLiteral("范围 1 到 32"), false},
            {"ks_desktop_drawing_rate_help", QString(), QStringLiteral("范围 5 到 120，越高越流畅也越占用处理器"), false},
            {"ks_desktop_drawing_color_help", QString(), QStringLiteral("点击按钮选择图案颜色"), false},
        };
        return entries[static_cast<int>(id)];
    }
    // desktopDrawingBodyText：
    // - 作用：返回某条正文的当前语言文本；带语义键的按键翻译，键为空的按源文翻译；
    // - 传入：id 为正文编号；传出：当前语言文本（供冷启动搜索正文使用）。
    QString desktopDrawingBodyText(DesktopDrawingBodyText id)
    {
        const auto& entry = desktopDrawingBodyEntry(id);
        if (entry.key.isEmpty())
        {
            return ks::i18n::sourceText(entry.source);
        }
        return ks::i18n::text(entry.key, entry.source);
    }
    void bindDesktopDrawingBody(ks::i18n::LanguageManager& language, QWidget* widget,
        DesktopDrawingBodyText id)
    {
        const auto& entry = desktopDrawingBodyEntry(id);
        widget->setObjectName(QString::fromLatin1(entry.target));
        language.bindText(widget, entry.key, entry.source);
    }
    // tagDesktopDrawingLabel：
    // - 作用：给分区说明或字段说明行设置稳定 objectName，让全局搜索仍能定位；
    // - 传入：label 为目标标签（可为空，空时跳过）；id 为该标签文字的编号；传出：无。
    void tagDesktopDrawingLabel(QLabel* label, DesktopDrawingBodyText id)
    {
        if (label != nullptr)
        {
            label->setObjectName(QString::fromLatin1(desktopDrawingBodyEntry(id).target));
        }
    }
    QString desktopDrawingDisplayText(const ks::misc::desktop_drawing::Display& display)
    {
        const QString name = QString::fromStdWString(display.name);
        return QStringLiteral("%1  (%2 x %3)").arg(name)
            .arg(display.bounds.right - display.bounds.left)
            .arg(display.bounds.bottom - display.bounds.top);
    }

    constexpr int kStopHotkeyId = 0x4B44;

    QSpinBox* makeSpin(QWidget* parent, int minimum, int maximum, int value)
    {
        auto* spin = new QSpinBox(parent);
        spin->setRange(minimum, maximum);
        spin->setValue(value);
        spin->setKeyboardTracking(false);
        return spin;
    }
}

namespace ks::misc
{
    QColor DesktopDrawingPage::initialDrawingColor()
    {
        return QColor(255, 80, 80);
    }

    QVector<ks::ui::PageSearchBodyText> DesktopDrawingPage::coldSearchBody(
        const std::vector<desktop_drawing::Display>& initialDisplays)
    {
        // The caller must provide the actual fresh enumeration snapshot. An
        // assumed display/default status cannot represent the initial page.
        QVector<ks::ui::PageSearchBodyText> body;
        body.reserve(36 + static_cast<qsizetype>(initialDisplays.size()));
        // append：按正文编号追加一条搜索正文；groups 为所在分区标题。
        const auto append = [&body](DesktopDrawingBodyText id, const QStringList& groups = {})
        {
            const auto& entry = desktopDrawingBodyEntry(id);
            body.append({desktopDrawingBodyText(id),
                QString::fromLatin1(entry.target), groups, entry.mnemonic});
        };
        // 按真实 QObject 创建顺序追加：分区标题与说明 → 字段控件 → ParameterForm 标签与说明行。
        // 数值框的数值不是搜索正文；下拉项超过 60 个时全局搜索会跳过全部下拉项。
        append(DesktopDrawingBodyText::TargetSection);
        const QStringList target{desktopDrawingBodyText(DesktopDrawingBodyText::TargetSection)};
        append(DesktopDrawingBodyText::TargetNote, target);
        if (initialDisplays.size() <= 60)
            for (const auto& display : initialDisplays)
                body.append({ks::i18n::sourceText(desktopDrawingDisplayText(display)),
                    QStringLiteral("ks_desktop_drawing_display_combo"), target, false});
        append(DesktopDrawingBodyText::Refresh, target);
        append(DesktopDrawingBodyText::Display, target);
        append(DesktopDrawingBodyText::DisplayHelp, target);
        for (const auto id : {DesktopDrawingBodyText::Cross, DesktopDrawingBodyText::Circle,
            DesktopDrawingBodyText::Rectangle, DesktopDrawingBodyText::Diamond, DesktopDrawingBodyText::Star}) append(id, target);
        append(DesktopDrawingBodyText::Pattern, target);
        append(DesktopDrawingBodyText::PatternHelp, target);
        append(DesktopDrawingBodyText::PositionSection);
        const QStringList position{desktopDrawingBodyText(DesktopDrawingBodyText::PositionSection)};
        // 位置与尺寸分区：分区说明，随后按创建顺序列出各字段标签与说明行。
        for (const auto id : {DesktopDrawingBodyText::PositionNote, DesktopDrawingBodyText::X,
            DesktopDrawingBodyText::XHelp, DesktopDrawingBodyText::Y, DesktopDrawingBodyText::YHelp,
            DesktopDrawingBodyText::Center, DesktopDrawingBodyText::CenterHelp, DesktopDrawingBodyText::Size,
            DesktopDrawingBodyText::SizeHelp, DesktopDrawingBodyText::LineWidth,
            DesktopDrawingBodyText::LineWidthHelp})
        {
            append(id, position);
        }
        append(DesktopDrawingBodyText::AppearanceSection);
        const QStringList appearance{desktopDrawingBodyText(DesktopDrawingBodyText::AppearanceSection)};
        append(DesktopDrawingBodyText::AppearanceNote, appearance);
        body.append({initialDrawingColor().name(QColor::HexRgb),
            QStringLiteral("ks_desktop_drawing_color_button"), appearance, true});
        // 颜色与刷新分区：颜色按钮之后依次是颜色标签、说明，以及刷新率标签、说明。
        for (const auto id : {DesktopDrawingBodyText::Color, DesktopDrawingBodyText::ColorHelp,
            DesktopDrawingBodyText::Rate, DesktopDrawingBodyText::RateHelp})
        {
            append(id, appearance);
        }
        append(DesktopDrawingBodyText::Start);
        append(DesktopDrawingBodyText::Stop);
        append(DesktopDrawingBodyText::StatusSection);
        const QStringList status{desktopDrawingBodyText(DesktopDrawingBodyText::StatusSection)};
        append(DesktopDrawingBodyText::Hotkey, status);
        append(initialDisplays.empty() ? DesktopDrawingBodyText::DisplayChanged : DesktopDrawingBodyText::Idle, status);
        return body;
    }

    DesktopDrawingPage::DesktopDrawingPage(QWidget* parent) : QWidget(parent)
    {
        initializeUi();
        m_timer = new QTimer(this);
        m_timer->setTimerType(Qt::PreciseTimer);
        // 后台任务登记：开始绘制后按页内帧率持续重绘，切到其他页面也不停，属于常驻任务。
        // 帧率由页面设置，停止走页面按钮或 Ctrl+Alt+F10（同时注销热键），任务中心只显示不控制。
        ks::ui::BackgroundTaskRegistry::Policy drawPolicy; // drawPolicy：桌面绘制帧定时器的控制策略。
        drawPolicy.canPause = false;
        drawPolicy.canChangeInterval = false;
        drawPolicy.allowMultipleInstances = false;
        drawPolicy.minimumIntervalMs = 1;
        drawPolicy.restriction = QStringLiteral("此会话由所属页面管理，不能在这里暂停。");
        ks::ui::BackgroundTaskRegistry::instance().addTimer(QStringLiteral("misc.desktop_drawing"),
            QStringLiteral("桌面绘制"), QStringLiteral("杂项"), m_timer, std::move(drawPolicy));
        connect(m_timer, &QTimer::timeout, this, &DesktopDrawingPage::drawFrame);
        connect(qApp, &QCoreApplication::aboutToQuit, this, &DesktopDrawingPage::stopDrawing);
        qApp->installNativeEventFilter(this);
        refreshDisplays();
    }

    DesktopDrawingPage::~DesktopDrawingPage()
    {
        stopDrawing();
        if (qApp)
        {
            qApp->removeNativeEventFilter(this);
        }
    }

    void DesktopDrawingPage::initializeUi()
    {
        auto& language = ks::i18n::LanguageManager::instance();
        auto* root = new QVBoxLayout(this);
        root->setSpacing(8);
        // 工作区自带内边距，页根不再叠加第二圈留白。
        ks::ui::StyleWorkspacePage(this, 0);

        // 参数独立滚动，开始/停止固定在动作栏，快捷键提示与绘制状态放在结果区。
        auto* workspace = new ks::ui::ParameterWorkspace(this, 480);
        root->addWidget(workspace, 1);

        // m_settings：三个设置分区的共同容器；绘制期间整体禁用（见 setRunning）。
        m_settings = new QWidget(workspace);
        // 逐页引导目标：显示器、图案、位置、尺寸、颜色与刷新率组成的绘制设置面板。
        m_settings->setProperty("ks_tour_target", QStringLiteral("ks_desktop_drawing_settings"));
        auto* settingsLayout = new QVBoxLayout(m_settings); // settingsLayout：分区之间沿用参数区 16px 间距。
        settingsLayout->setContentsMargins(0, 0, 0, 0);
        settingsLayout->setSpacing(16);
        workspace->parameters()->addWidget(m_settings);

        // createSection：
        // - 作用：创建一个参数分区（标题 + 说明行 + 字段表单）并加入设置容器；
        // - 传入：titleId 分区标题编号；noteId 分区说明编号；
        // - 传出：分区内的字段表单。
        const auto createSection = [this, settingsLayout](DesktopDrawingBodyText titleId, DesktopDrawingBodyText noteId)
            {
                const auto& titleEntry = desktopDrawingBodyEntry(titleId); // titleEntry：分区标题的正文条目。
                auto* section = new QGroupBox(titleEntry.source, m_settings); // section：分区外框。
                section->setObjectName(QString::fromLatin1(titleEntry.target));
                auto* sectionLayout = new QVBoxLayout(section); // sectionLayout：说明行与表单的纵向布局。
                ks::ui::StyleParameterSection(section);
                tagDesktopDrawingLabel(
                    ks::ui::SetParameterSectionDescription(section, desktopDrawingBodyEntry(noteId).source),
                    noteId);
                auto* form = new ks::ui::ParameterForm(section); // form：分区内的字段表单。
                sectionLayout->addWidget(form);
                settingsLayout->addWidget(section);
                return form;
            };
        // addRow：
        // - 作用：追加一行“标签 + 字段 + 说明”，标签沿用原语义键与 objectName，说明行设置稳定 objectName；
        // - 传入：form 所在表单；labelId 标签编号；control 字段控件；helpId 说明编号；
        // - 传出：字段行句柄。
        const auto addRow = [&language](ks::ui::ParameterForm* form, DesktopDrawingBodyText labelId,
            QWidget* control, DesktopDrawingBodyText helpId)
            {
                ks::ui::ParameterFieldRow* row = form->addField(
                    desktopDrawingBodyEntry(labelId).source,
                    control,
                    desktopDrawingBodyEntry(helpId).source); // row：新增的字段行。
                bindDesktopDrawingBody(language, row->label(), labelId);
                tagDesktopDrawingLabel(row->helpLabel(), helpId);
                return row;
            };

        // ===== 绘制目标：显示器与图案 =====
        ks::ui::ParameterForm* const targetForm = createSection(
            DesktopDrawingBodyText::TargetSection, DesktopDrawingBodyText::TargetNote);
        m_displayCombo = new QComboBox(targetForm);
        m_displayCombo->setObjectName(QStringLiteral("ks_desktop_drawing_display_combo"));
        ks::ui::StylePrimaryCombo(m_displayCombo);
        m_displayCombo->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_displayCombo->setMinimumContentsLength(20);
        // refresh：重新枚举显示器，与显示器下拉框排在同一行。
        auto* refresh = new QPushButton(QIcon(QStringLiteral(":/Icon/process_refresh.svg")), QString(), targetForm);
        bindDesktopDrawingBody(language, refresh, DesktopDrawingBodyText::Refresh);
        addRow(
            targetForm,
            DesktopDrawingBodyText::Display,
            ks::ui::ParameterForm::combineFields({ m_displayCombo, refresh }, 0, targetForm),
            DesktopDrawingBodyText::DisplayHelp);

        m_patternCombo = new QComboBox(targetForm);
        m_patternCombo->setObjectName(QStringLiteral("ks_desktop_drawing_pattern_combo"));
        ks::ui::StylePrimaryCombo(m_patternCombo);
        auto addPattern = [&](desktop_drawing::Pattern pattern, DesktopDrawingBodyText id)
            {
                const int index = m_patternCombo->count();
                const auto& entry = desktopDrawingBodyEntry(id);
                m_patternCombo->addItem(entry.source, static_cast<int>(pattern));
                language.bindComboBoxItem(m_patternCombo, index, entry.key, entry.source);
            };
        addPattern(desktop_drawing::Pattern::Cross, DesktopDrawingBodyText::Cross);
        addPattern(desktop_drawing::Pattern::Circle, DesktopDrawingBodyText::Circle);
        addPattern(desktop_drawing::Pattern::Rectangle, DesktopDrawingBodyText::Rectangle);
        addPattern(desktop_drawing::Pattern::Diamond, DesktopDrawingBodyText::Diamond);
        addPattern(desktop_drawing::Pattern::Star, DesktopDrawingBodyText::Star);
        m_patternCombo->setCurrentIndex(4);
        addRow(targetForm, DesktopDrawingBodyText::Pattern, m_patternCombo, DesktopDrawingBodyText::PatternHelp);

        // ===== 位置与尺寸：中心坐标、居中按钮、图案尺寸与线宽 =====
        // 取值范围与默认值沿用原设置；横纵坐标的范围在选择显示器后按显示器尺寸更新。
        ks::ui::ParameterForm* const positionForm = createSection(
            DesktopDrawingBodyText::PositionSection, DesktopDrawingBodyText::PositionNote);
        m_xSpin = makeSpin(positionForm, 0, 0, 0);
        addRow(positionForm, DesktopDrawingBodyText::X, m_xSpin, DesktopDrawingBodyText::XHelp);
        m_ySpin = makeSpin(positionForm, 0, 0, 0);
        addRow(positionForm, DesktopDrawingBodyText::Y, m_ySpin, DesktopDrawingBodyText::YHelp);
        // center：把横纵坐标重置为所选显示器中心，按钮保持自然宽度。
        auto* center = new QPushButton(positionForm);
        bindDesktopDrawingBody(language, center, DesktopDrawingBodyText::Center);
        tagDesktopDrawingLabel(
            positionForm->addWideField(
                ks::ui::ParameterForm::combineFields({ center }, -1, positionForm),
                desktopDrawingBodyEntry(DesktopDrawingBodyText::CenterHelp).source)->helpLabel(),
            DesktopDrawingBodyText::CenterHelp);
        m_sizeSpin = makeSpin(positionForm, 16, 1024, 160);
        addRow(positionForm, DesktopDrawingBodyText::Size, m_sizeSpin, DesktopDrawingBodyText::SizeHelp);
        m_lineWidthSpin = makeSpin(positionForm, 1, 32, 3);
        addRow(positionForm, DesktopDrawingBodyText::LineWidth, m_lineWidthSpin, DesktopDrawingBodyText::LineWidthHelp);

        // ===== 颜色与刷新：图案颜色与每秒重画次数 =====
        ks::ui::ParameterForm* const appearanceForm = createSection(
            DesktopDrawingBodyText::AppearanceSection, DesktopDrawingBodyText::AppearanceNote);
        m_colorButton = new QPushButton(appearanceForm);
        m_colorButton->setObjectName(QStringLiteral("ks_desktop_drawing_color_button"));
        updateColorButton();
        addRow(
            appearanceForm,
            DesktopDrawingBodyText::Color,
            ks::ui::ParameterForm::combineFields({ m_colorButton }, -1, appearanceForm),
            DesktopDrawingBodyText::ColorHelp);
        m_rateSpin = makeSpin(appearanceForm, 5, 120, 30);
        addRow(appearanceForm, DesktopDrawingBodyText::Rate, m_rateSpin, DesktopDrawingBodyText::RateHelp);
        // 三个分区共用同一标签列宽。
        ks::ui::ParameterForm::alignLabelColumns({ targetForm, positionForm, appearanceForm });

        // 开始/停止固定在动作栏，不随参数滚动。
        m_startButton = new QPushButton(QIcon(QStringLiteral(":/Icon/process_start.svg")), QString(), this);
        m_stopButton = new QPushButton(this);
        bindDesktopDrawingBody(language, m_startButton, DesktopDrawingBodyText::Start);
        bindDesktopDrawingBody(language, m_stopButton, DesktopDrawingBodyText::Stop);
        m_stopButton->setEnabled(false);
        workspace->actions()->addWidget(m_startButton);
        workspace->actions()->addWidget(m_stopButton);
        workspace->actions()->addStretch(1);

        // ===== 绘制状态：快捷键提示与最近一次结果 =====
        auto* statusGroup = new QGroupBox(
            desktopDrawingBodyEntry(DesktopDrawingBodyText::StatusSection).source, this); // statusGroup：结果区分组。
        statusGroup->setObjectName(
            QString::fromLatin1(desktopDrawingBodyEntry(DesktopDrawingBodyText::StatusSection).target));
        auto* statusLayout = new QVBoxLayout(statusGroup); // statusLayout：快捷键提示与状态的纵向布局。
        ks::ui::StyleParameterSection(statusGroup);
        m_hotkeyLabel = new QLabel(statusGroup);
        m_hotkeyLabel->setWordWrap(true);
        bindDesktopDrawingBody(language, m_hotkeyLabel, DesktopDrawingBodyText::Hotkey);
        statusLayout->addWidget(m_hotkeyLabel);
        m_statusLabel = new QLabel(statusGroup);
        m_statusLabel->setWordWrap(true);
        bindDesktopDrawingBody(language, m_statusLabel, DesktopDrawingBodyText::Idle);
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Idle);
        statusLayout->addWidget(m_statusLabel);
        workspace->results()->addWidget(statusGroup);
        workspace->results()->addStretch(1);
        workspace->finish();

        connect(refresh, &QPushButton::clicked, this, &DesktopDrawingPage::refreshDisplays);
        connect(center, &QPushButton::clicked, this, &DesktopDrawingPage::updateCoordinates);
        connect(m_displayCombo, &QComboBox::currentIndexChanged, this, &DesktopDrawingPage::updateCoordinates);
        connect(m_colorButton, &QPushButton::clicked, this, &DesktopDrawingPage::chooseColor);
        connect(m_startButton, &QPushButton::clicked, this, &DesktopDrawingPage::startDrawing);
        connect(m_stopButton, &QPushButton::clicked, this, &DesktopDrawingPage::stopDrawing);
    }

    void DesktopDrawingPage::refreshDisplays()
    {
        stopDrawing();
        const QString previous = m_displayCombo->currentData().toString();
        const QSignalBlocker blocker(m_displayCombo);
        m_displays = desktop_drawing::enumerateDisplays();
        m_displayCombo->clear();
        for (const auto& display : m_displays)
        {
            const QString name = QString::fromStdWString(display.name);
            m_displayCombo->addItem(desktopDrawingDisplayText(display), name);
        }
        const int previousIndex = m_displayCombo->findData(previous);
        if (previousIndex >= 0)
        {
            m_displayCombo->setCurrentIndex(previousIndex);
        }
        updateCoordinates();
        m_startButton->setEnabled(!m_displays.empty());
        if (m_displays.empty())
        {
            showFailure(desktop_drawing::DrawResult::DisplayChanged);
        }
    }

    void DesktopDrawingPage::updateCoordinates()
    {
        const int index = m_displayCombo->currentIndex();
        if (index < 0 || index >= static_cast<int>(m_displays.size()))
        {
            return;
        }
        const RECT& bounds = m_displays[index].bounds;
        m_xSpin->setRange(0, bounds.right - bounds.left - 1);
        m_ySpin->setRange(0, bounds.bottom - bounds.top - 1);
        m_xSpin->setValue((bounds.right - bounds.left) / 2);
        m_ySpin->setValue((bounds.bottom - bounds.top) / 2);
    }

    void DesktopDrawingPage::chooseColor()
    {
        const QColor color = QColorDialog::getColor(m_color, this,
            ks::i18n::text(QStringLiteral("misc.desktop_drawing.color"), QStringLiteral("图案颜色")));
        if (color.isValid())
        {
            m_color = color;
            updateColorButton();
        }
    }

    void DesktopDrawingPage::updateColorButton()
    {
        QPixmap swatch(20, 20);
        swatch.fill(m_color);
        m_colorButton->setIcon(QIcon(swatch));
        m_colorButton->setText(m_color.name(QColor::HexRgb));
    }

    void DesktopDrawingPage::startDrawing()
    {
        if (m_timer->isActive())
        {
            return;
        }
        const int index = m_displayCombo->currentIndex();
        if (index < 0 || index >= static_cast<int>(m_displays.size()))
        {
            showFailure(desktop_drawing::DrawResult::DisplayChanged);
            return;
        }
        desktop_drawing::Options options;
        options.display = m_displays[index];
        options.pattern = static_cast<desktop_drawing::Pattern>(m_patternCombo->currentData().toInt());
        options.x = m_xSpin->value();
        options.y = m_ySpin->value();
        options.size = m_sizeSpin->value();
        options.lineWidth = m_lineWidthSpin->value();
        options.color = RGB(m_color.red(), m_color.green(), m_color.blue());
        const auto result = m_renderer.start(options);
        if (result != desktop_drawing::DrawResult::Success)
        {
            showFailure(result);
            return;
        }
        // nullptr 将热键关联到当前线程消息队列，不需要为绘制创建窗口。
        m_hotkeyRegistered = ::RegisterHotKey(nullptr, kStopHotkeyId,
            MOD_CONTROL | MOD_ALT | MOD_NOREPEAT, VK_F10) != FALSE;
        auto& language = ks::i18n::LanguageManager::instance();
        if (m_hotkeyRegistered)
        {
            language.bindText(m_hotkeyLabel, QStringLiteral("misc.desktop_drawing.hotkey"),
                QStringLiteral("按 Ctrl+Alt+F10 停止绘制。"));
        }
        else
        {
            language.bindText(m_hotkeyLabel, QStringLiteral("misc.desktop_drawing.hotkey_unavailable"),
                QStringLiteral("快捷键不可用，请使用“停止并刷新”。"));
        }
        ks::ui::ApplyStatusRole(m_hotkeyLabel, m_hotkeyRegistered ? ks::ui::StatusRole::None : ks::ui::StatusRole::Warning);
        m_timer->start((1000 + m_rateSpin->value() - 1) / m_rateSpin->value());
        setRunning(true);
        language.bindText(m_statusLabel, QStringLiteral("misc.desktop_drawing.running"),
            QStringLiteral("正在绘制。"));
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Info);
    }

    void DesktopDrawingPage::stopDrawing()
    {
        const bool wasRunning = m_timer && m_timer->isActive();
        if (m_timer)
        {
            m_timer->stop();
        }
        if (m_hotkeyRegistered)
        {
            ::UnregisterHotKey(nullptr, kStopHotkeyId);
            m_hotkeyRegistered = false;
        }
        m_renderer.stop();
        setRunning(false);
        if (wasRunning)
        {
            ks::i18n::LanguageManager::instance().bindText(m_statusLabel,
                QStringLiteral("misc.desktop_drawing.stopped"), QStringLiteral("已停止绘制。"));
            ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Idle);
        }
    }

    void DesktopDrawingPage::setRunning(bool running)
    {
        m_settings->setEnabled(!running);
        m_startButton->setEnabled(!running && !m_displays.empty());
        m_stopButton->setEnabled(running);
    }

    void DesktopDrawingPage::drawFrame()
    {
        const auto result = m_renderer.drawFrame();
        if (result != desktop_drawing::DrawResult::Success)
        {
            stopDrawing();
            showFailure(result);
        }
    }

    void DesktopDrawingPage::showFailure(desktop_drawing::DrawResult result)
    {
        auto& language = ks::i18n::LanguageManager::instance();
        if (result == desktop_drawing::DrawResult::DesktopUnavailable)
        {
            language.bindText(m_statusLabel, QStringLiteral("misc.desktop_drawing.desktop_unavailable"),
                QStringLiteral("桌面已切换，绘制已停止。"));
        }
        else if (result == desktop_drawing::DrawResult::DisplayChanged)
        {
            bindDesktopDrawingBody(language, m_statusLabel, DesktopDrawingBodyText::DisplayChanged);
        }
        else
        {
            language.bindText(m_statusLabel, QStringLiteral("misc.desktop_drawing.failed"),
                QStringLiteral("绘制失败，请重新开始。"));
        }
        ks::ui::ApplyStatusRole(m_statusLabel, ks::ui::StatusRole::Warning);
    }

    bool DesktopDrawingPage::nativeEventFilter(const QByteArray&, void* message, qintptr* result)
    {
        const auto* native = static_cast<const MSG*>(message);
        if (!native)
        {
            return false;
        }
        if (native->message == WM_HOTKEY && native->wParam == kStopHotkeyId && m_hotkeyRegistered)
        {
            stopDrawing();
            if (result)
            {
                *result = 0;
            }
            return true;
        }
        if (native->message == WM_DISPLAYCHANGE)
        {
            const bool wasRunning = m_timer->isActive();
            stopDrawing();
            if (wasRunning)
            {
                showFailure(desktop_drawing::DrawResult::DisplayChanged);
            }
        }
        return false;
    }
}
