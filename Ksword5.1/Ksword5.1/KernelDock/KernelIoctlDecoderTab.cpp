#include "KernelIoctlDecoderTab.h"

#include "KernelDock.h"
#include "../theme.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/PrimaryPageStyle.h"

#include <QGroupBox>
#include <QHBoxLayout>
#include <QLabel>
#include <QLineEdit>
#include <QPaintEvent>
#include <QPainter>
#include <QRegularExpression>
#include <QScrollArea>
#include <QSignalBlocker>
#include <QVBoxLayout>

#include <array>

using ksword::kernel_dock_internal::kernelText;

namespace
{
    // createDecoderSection：
    // - 作用：创建一个参数分区（标题 + 一行用途说明 + 字段表单），供输入区与字段区共用；
    // - 调用方式：initializeUi 中每个分区调用一次，随后向 formOut 返回的表单 addField；
    // - 输入 owner：分区父控件；title：已取当前语言的分区标题；
    //   description：分区说明，空字符串表示不显示说明；formOut：接收分区内的字段表单；
    // - 返回：分区 QGroupBox，布局为 QVBoxLayout，表单已加入。
    QGroupBox* createDecoderSection(
        QWidget* const owner,
        const QString& title,
        const QString& description,
        ks::ui::ParameterForm** const formOut)
    {
        // 1) 分区与纵向布局：留白交给共享分区样式，布局自身不再加边距。
        auto* const group = new QGroupBox(title, owner);
        auto* const groupLayout = new QVBoxLayout(group);
        groupLayout->setContentsMargins(0, 0, 0, 0);
        groupLayout->setSpacing(8);
        ks::ui::StyleParameterSection(group);

        // 2) 分区说明插在标题下方，写明这个分区用来做什么。
        ks::ui::SetParameterSectionDescription(group, description);

        // 3) 字段表单：宽栏标签在左，窄栏自动改为标签在上。
        auto* const form = new ks::ui::ParameterForm(group);
        groupLayout->addWidget(form);
        if (formOut != nullptr)
        {
            *formOut = form;
        }
        return group;
    }
}

// KernelIoctlBitLayoutWidget：
// - 作用：逐位绘制 31 到 0 标尺，并按 CTL_CODE 的 1/15/2/1/11/2 位分区标记
//   Common、Device、Access、Custom、Function、Method，与 issue 参考图保持一致；
// - 输入输出：setCode 接收解析状态，paintEvent 只负责主题化只读展示。
class KernelIoctlBitLayoutWidget final : public QWidget
{
public:
    explicit KernelIoctlBitLayoutWidget(QWidget* parent = nullptr)
        : QWidget(parent)
    {
        setMinimumSize(560, 190);
        setToolTip(kernelText(
            "kernel.ioctl_decoder.layout.tooltip",
            QStringLiteral("CTL_CODE：Common[31]、Device[30:16]、Access[15:14]、Custom[13]、Function[12:2]、Method[1:0]")));
    }

    // setCode：
    // - 输入 codeValue：32 位控制码，valid：当前输入是否完整合法；
    // - 处理：缓存状态并请求重绘；
    // - 返回：无。
    void setCode(const std::uint32_t codeValue, const bool valid)
    {
        if (m_codeValue == codeValue && m_valid == valid)
        {
            return;
        }
        m_codeValue = codeValue;
        m_valid = valid;
        update();
    }

protected:
    // paintEvent：
    // - 输入 event：Qt 绘制事件，事件本身无需额外读取；
    // - 处理：绘制比例位段、当前值、图例以及 Common/Custom 标志；
    // - 返回：无。
    void paintEvent(QPaintEvent* event) override
    {
        Q_UNUSED(event);

        // painter 负责全部矢量绘制；启用抗锯齿避免缩放后边框发虚。
        QPainter painter(this);
        painter.setRenderHint(QPainter::Antialiasing, true);
        painter.fillRect(rect(), KswordTheme::SurfaceColor());

        // diagramRect 保留顶部逐位编号和底部图例空间，中间固定绘制 32 个 bit cell。
        const QRectF diagramRect = QRectF(rect()).adjusted(18.0, 34.0, -18.0, -86.0);
        if (diagramRect.width() <= 0.0 || diagramRect.height() <= 0.0)
        {
            return;
        }

        struct Segment
        {
            int highBit = 0;              // highBit：当前区段最高位。
            int lowBit = 0;               // lowBit：当前区段最低位。
            QString labelText;            // labelText：主题语言下的区段名称。
            QColor accentColor;           // accentColor：区分六个位段的主题强调色。
        };

        // segments 严格按参考图从 bit 31 排到 bit 0；Common/Custom 单列。左侧
        // Device/Function 仍展示标准 CTL_CODE 的完整 16/12 位参数。
        const std::array<Segment, 6> segments = {{
            { 31, 31,
                kernelText("kernel.ioctl_decoder.flag.common", QStringLiteral("Common")),
                KswordTheme::AccentColor(KswordTheme::AccentRole::Red) },
            { 30, 16,
                kernelText("kernel.ioctl_decoder.field.device", QStringLiteral("Device")),
                KswordTheme::PrimaryAccentColor() },
            { 15, 14,
                kernelText("kernel.ioctl_decoder.field.access", QStringLiteral("Access")),
                KswordTheme::AccentColor(KswordTheme::AccentRole::Green) },
            { 13, 13,
                kernelText("kernel.ioctl_decoder.flag.custom", QStringLiteral("Custom")),
                KswordTheme::AccentColor(KswordTheme::AccentRole::Yellow) },
            { 12, 2,
                kernelText("kernel.ioctl_decoder.field.function", QStringLiteral("Function")),
                KswordTheme::AccentColor(KswordTheme::AccentRole::Orange) },
            { 1, 0,
                kernelText("kernel.ioctl_decoder.field.method", QStringLiteral("Method")),
                KswordTheme::AccentColor(KswordTheme::AccentRole::Purple) }
        }};

        // 位号使用紧凑字体，使窄窗口中 31..0 仍逐位可见。
        const QFont baseFont = painter.font();
        QFont bitNumberFont = baseFont;
        bitNumberFont.setPointSizeF(qMax(6.0, bitNumberFont.pointSizeF() - 3.0));
        painter.setFont(bitNumberFont);

        const qreal bitCellWidth = diagramRect.width() / 32.0;
        for (int displayIndex = 0; displayIndex < 32; ++displayIndex)
        {
            const int bitIndex = 31 - displayIndex;
            const Segment* ownerSegment = nullptr;
            for (const Segment& segment : segments)
            {
                if (bitIndex <= segment.highBit && bitIndex >= segment.lowBit)
                {
                    ownerSegment = &segment;
                    break;
                }
            }
            if (ownerSegment == nullptr)
            {
                continue;
            }

            const qreal cellLeft =
                diagramRect.left() + bitCellWidth * static_cast<qreal>(displayIndex);
            const qreal cellRight = displayIndex == 31
                ? diagramRect.right()
                : diagramRect.left() +
                    bitCellWidth * static_cast<qreal>(displayIndex + 1);
            const QRectF cellRect(
                cellLeft,
                diagramRect.top(),
                cellRight - cellLeft,
                diagramRect.height());
            painter.setPen(QPen(ownerSegment->accentColor, 1.0));
            painter.setBrush(KswordTheme::WithAlpha(
                ownerSegment->accentColor,
                m_valid ? 64 : 24));
            painter.drawRect(cellRect);

            painter.setPen(KswordTheme::TextSecondaryColor());
            painter.drawText(
                QRectF(cellRect.left(), diagramRect.top() - 25.0, cellRect.width(), 20.0),
                Qt::AlignCenter,
                QString::number(bitIndex));

            painter.setPen(KswordTheme::TextPrimaryColor());
            painter.drawText(
                cellRect.adjusted(1.0, 1.0, -1.0, -1.0),
                Qt::AlignCenter,
                m_valid
                    ? QString::number((m_codeValue >> bitIndex) & 0x1U)
                    : QStringLiteral("—"));
        }

        // 图例恢复原字号，给六个字段提供完整名称和位范围。
        painter.setFont(baseFont);

        // 图例使用等宽六列，不受 Common/Custom 只有一位造成的窄区段限制。
        const qreal legendTop = diagramRect.bottom() + 12.0;
        const qreal legendWidth = diagramRect.width() / static_cast<qreal>(segments.size());
        QFont legendFont = painter.font();
        legendFont.setBold(false);
        painter.setFont(legendFont);
        for (std::size_t index = 0U; index < segments.size(); ++index)
        {
            const Segment& segment = segments[index];
            const QRectF legendRect(
                diagramRect.left() + legendWidth * static_cast<qreal>(index),
                legendTop,
                legendWidth,
                22.0);
            painter.fillRect(
                QRectF(legendRect.left() + 4.0, legendRect.top() + 6.0, 10.0, 10.0),
                segment.accentColor);
            painter.setPen(KswordTheme::TextPrimaryColor());
            painter.drawText(
                legendRect.adjusted(18.0, 0.0, -2.0, 0.0),
                Qt::AlignVCenter | Qt::AlignLeft,
                QStringLiteral("%1 [%2:%3]")
                    .arg(segment.labelText)
                    .arg(segment.highBit)
                    .arg(segment.lowBit));
        }

        // Common 是 bit 31，Custom 是 bit 13；二者分别位于 Device 和 Function 字段最高位。
        const QString commonText = kernelText("kernel.ioctl_decoder.flag.common", QStringLiteral("Common"));
        const QString customText = kernelText("kernel.ioctl_decoder.flag.custom", QStringLiteral("Custom"));
        const QString flagText = m_valid
            ? QStringLiteral("%1(bit 31)=%2    %3(bit 13)=%4")
                .arg(commonText)
                .arg((m_codeValue >> 31U) & 0x1U)
                .arg(customText)
                .arg((m_codeValue >> 13U) & 0x1U)
            : QStringLiteral("%1(bit 31)=—    %2(bit 13)=—").arg(commonText, customText);
        painter.setPen(KswordTheme::TextSecondaryColor());
        painter.drawText(
            QRectF(diagramRect.left(), legendTop + 26.0, diagramRect.width(), 22.0),
            Qt::AlignCenter,
            flagText);
    }

private:
    std::uint32_t m_codeValue = 0U; // m_codeValue：最近一次合法或清空后的 32 位控制码。
    bool m_valid = false;           // m_valid：决定是否展示字段值，false 时仅展示结构占位。
};

KernelIoctlDecoderTab::KernelIoctlDecoderTab(QWidget* parent)
    : QWidget(parent)
{
    initializeUi();
}

void KernelIoctlDecoderTab::initializeUi()
{
    // rootLayout 只承载参数工作区（左侧输入与字段、右侧位图），页面本身不执行任何内核调用。
    auto* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(0, 0, 0, 0);
    auto* workspace = new ks::ui::ParameterWorkspace(this, 380); // 输入/字段与位图分开，窄窗自动纵排。
    rootLayout->addWidget(workspace);

    // 1) 输入分区：页面说明作为分区说明，输入框与解析状态放在一起，结论紧跟输入。
    ks::ui::ParameterForm* inputForm = nullptr; // inputForm：输入分区内的字段表单。
    auto* inputGroup = createDecoderSection( // inputGroup：控制码输入分区。
        this,
        QStringLiteral("控制码"),
        kernelText(
            "kernel.ioctl_decoder.description",
            QStringLiteral("输入 32 位 IOCTL 控制码，实时解析 CTL_CODE 字段并显示位布局。")),
        &inputForm);

    m_codeEdit = new QLineEdit(inputGroup);
    // 逐页引导目标：控制码输入框。
    m_codeEdit->setProperty("ks_tour_target", QStringLiteral("ks_kernel_ioctl_code"));
    // 解码输入与四个只读结果均为普通字段，位图的专业绘制与独立横向滚动保留。
    ks::ui::StyleStandaloneInput(m_codeEdit);
    m_codeEdit->setClearButtonEnabled(true);
    m_codeEdit->setPlaceholderText(
        kernelText("kernel.ioctl_decoder.input.placeholder", QStringLiteral("例如：0x222004")));
    m_codeEdit->setToolTip(
        kernelText("kernel.ioctl_decoder.input.tooltip", QStringLiteral("输入 0 到 FFFFFFFF，可选 0x 前缀")));
    inputForm->addField(
        QStringLiteral("IOCTL（十六进制）"),
        m_codeEdit,
        QStringLiteral("按十六进制读取，可带 0x 前缀；范围 0 至 FFFFFFFF，输入即解析"));

    // m_statusLabel：解析状态独占一行，紧跟输入框显示“请输入 / 无效 / 解析完成”。
    m_statusLabel = new QLabel(
        kernelText("kernel.ioctl_decoder.status.empty", QStringLiteral("请输入 32 位 IOCTL 控制码。")),
        inputGroup);
    m_statusLabel->setStyleSheet(
        QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextSecondaryHex()));
    m_statusLabel->setWordWrap(true);
    inputForm->addWideField(m_statusLabel);

    // 2) 字段分区：字段保留实时解析关系；每个值独占一行，长访问权限名称不会撑宽参数栏。
    ks::ui::ParameterForm* fieldForm = nullptr; // fieldForm：四个只读解析字段所在表单。
    auto* decoderGroup = createDecoderSection( // decoderGroup：四个解析字段所在分区。
        this,
        kernelText("kernel.ioctl_decoder.group.fields", QStringLiteral("控制码字段")),
        QStringLiteral("按 CTL_CODE 宏拆出四段，只读；括号内为十进制值"),
        &fieldForm);
    // 逐页引导目标：控制码字段分区。
    decoderGroup->setProperty("ks_tour_target", QStringLiteral("ks_kernel_ioctl_fields"));

    // createOutputEdit 统一生成不可编辑结果框，避免四个字段出现不一致的主题状态。
    const auto createOutputEdit = [decoderGroup]() -> QLineEdit*
    {
        auto* outputEdit = new QLineEdit(decoderGroup);
        ks::ui::StyleStandaloneInput(outputEdit);
        outputEdit->setReadOnly(true);
        outputEdit->setText(QStringLiteral("—"));
        return outputEdit;
    };
    m_deviceEdit = createOutputEdit();
    m_functionEdit = createOutputEdit();
    m_accessEdit = createOutputEdit();
    m_methodEdit = createOutputEdit();

    // 每个字段标签沿用位布局图例中的段名，说明写明含义、位范围与取值约定。
    fieldForm->addField(
        kernelText("kernel.ioctl_decoder.field.device", QStringLiteral("Device")),
        m_deviceEdit,
        QStringLiteral("设备类型，位 [31:16]，含 Common 位；0x8000 起为厂商自定义"));
    fieldForm->addField(
        kernelText("kernel.ioctl_decoder.field.function", QStringLiteral("Function")),
        m_functionEdit,
        QStringLiteral("功能号，位 [13:2]，含 Custom 位；0x800 起为厂商自定义"));
    fieldForm->addField(
        kernelText("kernel.ioctl_decoder.field.access", QStringLiteral("Access")),
        m_accessEdit,
        QStringLiteral("调用方打开设备时必须申请的权限，位 [15:14]"));
    fieldForm->addField(
        kernelText("kernel.ioctl_decoder.field.method", QStringLiteral("Method")),
        m_methodEdit,
        QStringLiteral("系统在调用方与驱动间传递缓冲区的方式，位 [1:0]"));

    // 两个分区的标签列取同一宽度，输入框与四个结果框左边对齐。
    ks::ui::ParameterForm::alignLabelColumns({ inputForm, fieldForm });

    // kMinimumDecoderFieldWidth：字段列最小宽度（逻辑像素）。默认 380 宽的参数栏放不下
    // “标签 + 300”时两表一起改为标签在上，Access 的完整常量名仍整行可读。
    constexpr int kMinimumDecoderFieldWidth = 300;
    inputForm->setMinimumFieldWidth(kMinimumDecoderFieldWidth);
    fieldForm->setMinimumFieldWidth(kMinimumDecoderFieldWidth);

    auto* layoutGroup = new QGroupBox(
        kernelText("kernel.ioctl_decoder.group.layout", QStringLiteral("CTL_CODE 位布局")),
        this);
    auto* bitLayout = new QVBoxLayout(layoutGroup);
    bitLayout->setContentsMargins(8, 8, 8, 8);
    // 位图保留逐位读数的最低宽度，只在结果内滚动，不反向撑宽左侧参数栏。
    auto* bitViewport = new QScrollArea(layoutGroup);
    bitViewport->setWidgetResizable(true);
    bitViewport->setFrameShape(QFrame::NoFrame);
    m_bitLayoutWidget = new KernelIoctlBitLayoutWidget(bitViewport);
    bitViewport->setWidget(m_bitLayoutWidget);
    bitLayout->addWidget(bitViewport, 1);

    // 输入与字段两个分区已在 createDecoderSection 中套用分区样式，这里只补位图分区。
    ks::ui::StyleParameterSection(layoutGroup);
    workspace->parameters()->addWidget(inputGroup);
    workspace->parameters()->addWidget(decoderGroup);
    workspace->results()->addWidget(layoutGroup, 1);
    workspace->finish();

    // textChanged 提供实时解析，editingFinished 只负责规范化显示，不改变字段语义。
    connect(m_codeEdit, &QLineEdit::textChanged, this, [this](const QString& inputText)
    {
        updateDecodedFields(inputText);
    });
    connect(m_codeEdit, &QLineEdit::editingFinished, this, [this]()
    {
        normalizeInput();
    });
    updateDecodedFields(QString());
}

void KernelIoctlDecoderTab::updateDecodedFields(const QString& inputText)
{
    // normalizedText 去除前后空白与可选 0x 前缀，后续只按十六进制读取。
    QString normalizedText = inputText.trimmed();
    if (normalizedText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
    {
        normalizedText.remove(0, 2);
    }

    if (normalizedText.isEmpty())
    {
        m_deviceEdit->setText(QStringLiteral("—"));
        m_functionEdit->setText(QStringLiteral("—"));
        m_accessEdit->setText(QStringLiteral("—"));
        m_methodEdit->setText(QStringLiteral("—"));
        m_statusLabel->setText(
            kernelText("kernel.ioctl_decoder.status.empty", QStringLiteral("请输入 32 位 IOCTL 控制码。")));
        m_statusLabel->setStyleSheet(
            QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::TextSecondaryHex()));
        m_bitLayoutWidget->setCode(0U, false);
        return;
    }

    // parsedValue 使用 64 位临时量检测越界，最终合法值必须完全落在 32 位范围。
    static const QRegularExpression exactHexCodeExpression(
        QStringLiteral("^[0-9A-Fa-f]{1,8}$"));
    const bool inputShapeOk =
        exactHexCodeExpression.match(normalizedText).hasMatch();
    bool parseOk = false;
    const qulonglong parsedValue = inputShapeOk
        ? normalizedText.toULongLong(&parseOk, 16)
        : 0ULL;
    if (!inputShapeOk || !parseOk || parsedValue > 0xFFFFFFFFULL)
    {
        m_deviceEdit->setText(QStringLiteral("—"));
        m_functionEdit->setText(QStringLiteral("—"));
        m_accessEdit->setText(QStringLiteral("—"));
        m_methodEdit->setText(QStringLiteral("—"));
        m_statusLabel->setText(kernelText(
            "kernel.ioctl_decoder.status.invalid",
            QStringLiteral("输入无效：请输入 1 至 8 位十六进制控制码。")));
        m_statusLabel->setStyleSheet(
            QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::ErrorHex()));
        m_bitLayoutWidget->setCode(0U, false);
        return;
    }

    // 四个局部变量严格对应微软 CTL_CODE 宏，避免 UI 与协议位定义发生偏移。
    const std::uint32_t codeValue = static_cast<std::uint32_t>(parsedValue);
    const std::uint32_t deviceValue = (codeValue >> 16U) & 0xFFFFU;
    const std::uint32_t accessValue = (codeValue >> 14U) & 0x3U;
    const std::uint32_t functionValue = (codeValue >> 2U) & 0xFFFU;
    const std::uint32_t methodValue = codeValue & 0x3U;

    m_deviceEdit->setText(formatNumericField(deviceValue, 4));
    m_functionEdit->setText(formatNumericField(functionValue, 3));
    m_accessEdit->setText(
        QStringLiteral("0x%1 · %2").arg(accessValue, 1, 16).arg(accessName(accessValue)).toUpper());
    m_methodEdit->setText(
        QStringLiteral("0x%1 · %2").arg(methodValue, 1, 16).arg(methodName(methodValue)).toUpper());

    const std::uint32_t commonBit = (codeValue >> 31U) & 0x1U;
    const std::uint32_t customBit = (codeValue >> 13U) & 0x1U;
    m_statusLabel->setText(
        kernelText(
            "kernel.ioctl_decoder.status.valid",
            QStringLiteral("解析完成：Common=%1，Custom=%2。"))
            .arg(commonBit)
            .arg(customBit));
    m_statusLabel->setStyleSheet(
        QStringLiteral("color:%1;font-weight:600;").arg(KswordTheme::SuccessHex()));
    m_bitLayoutWidget->setCode(codeValue, true);
}

void KernelIoctlDecoderTab::normalizeInput()
{
    // normalizedText 与实时解析共用相同前缀规则，仅在完整合法时改写输入框。
    QString normalizedText = m_codeEdit->text().trimmed();
    if (normalizedText.startsWith(QStringLiteral("0x"), Qt::CaseInsensitive))
    {
        normalizedText.remove(0, 2);
    }

    static const QRegularExpression exactHexCodeExpression(
        QStringLiteral("^[0-9A-Fa-f]{1,8}$"));
    const bool inputShapeOk =
        exactHexCodeExpression.match(normalizedText).hasMatch();
    bool parseOk = false;
    const qulonglong parsedValue = inputShapeOk
        ? normalizedText.toULongLong(&parseOk, 16)
        : 0ULL;
    if (!inputShapeOk || !parseOk || parsedValue > 0xFFFFFFFFULL)
    {
        return;
    }

    // signalBlocker 防止规范化文本触发两次中间态解析，随后显式刷新一次最终结果。
    const QString formattedText = QStringLiteral("0x%1")
        .arg(parsedValue, 8, 16, QLatin1Char('0'))
        .toUpper();
    const QSignalBlocker signalBlocker(m_codeEdit);
    m_codeEdit->setText(formattedText);
    updateDecodedFields(formattedText);
}

QString KernelIoctlDecoderTab::formatNumericField(
    const std::uint32_t value,
    const int hexWidth)
{
    return QStringLiteral("0x%1 (%2)")
        .arg(value, hexWidth, 16, QLatin1Char('0'))
        .arg(value)
        .toUpper();
}

QString KernelIoctlDecoderTab::accessName(const std::uint32_t accessValue)
{
    switch (accessValue & 0x3U)
    {
    case 0U:
        return QStringLiteral("FILE_ANY_ACCESS");
    case 1U:
        return QStringLiteral("FILE_READ_ACCESS");
    case 2U:
        return QStringLiteral("FILE_WRITE_ACCESS");
    case 3U:
        return QStringLiteral("FILE_READ_ACCESS | FILE_WRITE_ACCESS");
    default:
        return QStringLiteral("FILE_ANY_ACCESS");
    }
}

QString KernelIoctlDecoderTab::methodName(const std::uint32_t methodValue)
{
    switch (methodValue & 0x3U)
    {
    case 0U:
        return QStringLiteral("METHOD_BUFFERED");
    case 1U:
        return QStringLiteral("METHOD_IN_DIRECT");
    case 2U:
        return QStringLiteral("METHOD_OUT_DIRECT");
    case 3U:
        return QStringLiteral("METHOD_NEITHER");
    default:
        return QStringLiteral("METHOD_BUFFERED");
    }
}
