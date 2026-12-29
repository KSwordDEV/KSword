#include "WelcomeDock.h"
#include "HomeHealthPanel.h"
#include "../UI/AdaptivePageScroll.h"
#include "../Framework/ReleaseMetadata.h"
#include "../UI/FlatButtonTheme.h"
#include "../UI/ToolbarMetrics.h"
#include "../UI/PrimaryPageStyle.h"
#include "../UI/PageControlStyle.h"
#include "../UI/ThemeBinding.h"

#include "../HardwareDock/HardwareDock.h"
#include "../Internationalization/LanguageManager.h"
#include "../UI/PerformanceNavCard.h"
#include "../UI/UI.css/UI_css.h"
#include "../theme.h"

#include <QColor>
#include <QDateTime>
#include <QDesktopServices>
#include <QEvent>
#include <QFrame>
#include <QGuiApplication>
#include <QGridLayout>
#include <QGroupBox>
#include <QLabel>
#include <QLocale>
#include <QPainter>
#include <QPainterPath>
#include <QPaintEvent>
#include <QPixmap>
#include <QPushButton>
#include <QPointer>
#include <QApplication>
#include <QScrollArea>
#include <QShowEvent>
#include <QStorageInfo>
#include <QStringList>
#include <QSysInfo>
#include <QTimer>
#include <QToolButton>
#include <QThread>
#include <QUrl>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <array>

namespace
{
    struct ContributorLink
    {
        QString displayName;
        QString targetUrl;
    };

    // contributorEntries 作用：把开发者/贡献者名单集中放在源文件前部，避免名单散落在布局代码中。
    // 每个人最多注册两个链接；链接为空时仍保留数据位，但不显示对应按钮。
    struct ContributorEntry
    {
        QString displayName;
        QString description;
        QString avatarResourcePath;
        ContributorLink firstLink;
        ContributorLink secondLink;
    };

    const std::array<ContributorEntry, 2> contributorEntries = {{
        {QStringLiteral("WangWei_CM"), QStringLiteral("一个臭写C++的"),
         QStringLiteral(":/Image/Resource/Logo/WangWei_CM..jpg"),
         {QStringLiteral("网站 ->"), QString()}, {QStringLiteral("Bilibili ->"), QString("https://space.bilibili.com/1627165457?spm_id_from=333.337.0.0")}},
        {QStringLiteral("OB_BUFF"), QString(),
         QStringLiteral(":/Image/Resource/Logo/OB_BUFF.png"),
         {QStringLiteral("网站 ->"), QString()}, {QStringLiteral("Bilibili ->"), QString("https://b23.tv/IBNf1DA")}},
    }};

    // donorNames 作用：集中维护公开感谢名单；后续补充捐赠者只需修改这一处。
    const std::array<QString, 18> donorNames = {{
        QStringLiteral("长空落日"), QStringLiteral("Estrella_Explore"),
        QStringLiteral("Txt Text"), QStringLiteral("Mapleleaf"),
        QStringLiteral("存钱买油条（云舟API）"), QStringLiteral("Solicom"),
        QStringLiteral("東雪蓮可爱捏"), QStringLiteral("JIAN2486"),
        QStringLiteral("NtKrnl64"), QStringLiteral("一花一树叶"), QStringLiteral("hzh"),
        QStringLiteral("ACH@流星"), QStringLiteral("嗯呢呗"),
        QStringLiteral("AS2O3"), QStringLiteral("buding"),
        QStringLiteral("耀扬"), QStringLiteral("碳硕"), QStringLiteral("文")
    }};

    const QString kReleaseVersionText = QStringLiteral("5.2.1.1Pre"); // RELEASE_META_VERSION_MARKER
    const QString kReleaseBuildTimeText = [] { // RELEASE_META_BUILD_TIME_MARKER
        const QDate buildDate = QLocale(QLocale::English).toDate(
            QString::fromLatin1(__DATE__).simplified(), QStringLiteral("MMM d yyyy"));
        return buildDate.toString(Qt::ISODate) + QLatin1Char(' ') + QString::fromLatin1(__TIME__);
    }();
    const QString kQQGroupInviteUrl = QStringLiteral("https://qm.qq.com/q/5tWNPfIxkk");
    const QString kPplControlRepositoryUrl = QStringLiteral("https://github.com/itm4n/PPLcontrol");
    const QString kSystemInformerRepositoryUrl = QStringLiteral("https://github.com/winsiderss/systeminformer");
    const QString kSkt64RepositoryUrl = QStringLiteral("https://github.com/PspExitThread/SKT64");

    QString welcomeLogoResourcePath()
    {
        const QString languageId = ks::i18n::LanguageManager::instance().currentLanguageId();
        return languageId.startsWith(QStringLiteral("zh"), Qt::CaseInsensitive)
            ? QStringLiteral(":/Image/Resource/Logo/KswordHome-ZH.png")
            : QStringLiteral(":/Image/Resource/Logo/KswordHome-En.png");
    }

    QString welcomeActionButtonStyle()
    {
        // 颜色保持普通实心动作语义，尺寸由页面登记的统一工具行决定。
        return ks::ui::BuildFlatButtonStyle(ks::ui::FlatButtonTone::Neutral)
            + QStringLiteral("QPushButton{font-weight:600;}");

    }

    // 折叠头保留整行点击范围，字号随应用设置，以纯色区分悬停和展开。
    QString welcomeCollapseButtonStyle()
    {
        // 不再另设大号字体和纵向留白，避免折叠按钮与普通动作高度分裂。
        return ks::ui::BuildFlatButtonStyle(ks::ui::FlatButtonTone::Neutral)
            + QStringLiteral("QToolButton{font-weight:600;text-align:left;}");

    }


}

QString ks::app::releaseVersionText()
{
    return kReleaseVersionText;
}

QString ks::app::releaseBuildTimeText()
{
    return kReleaseBuildTimeText;
}

QString ks::app::releaseAuthorsText()
{
    QStringList names;
    for (const ContributorEntry& contributor : contributorEntries)
        names.append(contributor.displayName);
    return names.join(QStringLiteral(" · "));
}

WelcomeDock::WelcomeDock(QWidget* parent)
    : QWidget(parent)
{
    setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    setMinimumSize(0, 0);

    const auto welcomeText = [](const char* key, const QString& sourceText) {
        return ks::i18n::contextText(QString::fromLatin1(key), sourceText);
    };

    m_leftImage = new QLabel(this);
    m_leftImage->setAlignment(Qt::AlignCenter);
    m_leftImage->setMinimumSize(0, 0);
    m_leftImage->setMaximumSize(655, 250);
    m_leftImage->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    m_leftImage->setScaledContents(true);

    m_languageSettingsBtn = new QPushButton(this);
    m_languageSettingsBtn->setObjectName(QStringLiteral("welcomeLanguageSettingsButton"));
    m_languageSettingsBtn->setMinimumSize(0, 48);
    m_languageSettingsBtn->setSizePolicy(QSizePolicy::Preferred, QSizePolicy::Fixed);
    m_languageSettingsBtn->setCursor(Qt::PointingHandCursor);
    initializeLanguageButtonStyle();

    m_copyright = new QLabel(this);
    m_copyright->setWordWrap(true);
    m_copyright->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
    m_copyright->setTextInteractionFlags(Qt::TextSelectableByMouse);

    m_contributors = new QLabel(this);
    m_referenceTitle = new QLabel(this);
    m_donors = new QLabel(this);
    // 兼容旧的公开字段，实际展示由右侧可滚动折叠区承载，避免未入布局的 QLabel 覆盖新界面。
    m_contributors->setVisible(false);
    m_referenceTitle->setVisible(false);
    m_donors->setVisible(false);

    const QString buttonStyle = welcomeActionButtonStyle();
    const auto makeButton = [this, &buttonStyle](QPushButton** buttonOut) {
        QPushButton* button = new QPushButton(this);
        button->setStyleSheet(buttonStyle);
        button->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
        button->setMinimumSize(0, 42);
        if (buttonOut != nullptr)
        {
            *buttonOut = button;
        }
        return button;
    };
    makeButton(&m_githubBtn);
    makeButton(&m_qqBtn);
    makeButton(&m_pplControlBtn);
    makeButton(&m_systemInformerBtn);
    makeButton(&m_skt64Btn);

    m_btnLayout = new QHBoxLayout();
    m_btnLayout->setContentsMargins(0, 0, 0, 0);
    m_btnLayout->setSpacing(8);
    m_btnLayout->addWidget(m_qqBtn, 1);
    m_btnLayout->addWidget(m_githubBtn, 1);
    ks::ui::NormalizeToolbarRow(m_btnLayout);

    m_referenceLayout = new QHBoxLayout();
    m_referenceLayout->setContentsMargins(0, 0, 0, 0);
    m_referenceLayout->setSpacing(8);
    m_referenceLayout->addWidget(m_pplControlBtn, 1);
    m_referenceLayout->addWidget(m_systemInformerBtn, 1);
    m_referenceLayout->addWidget(m_skt64Btn, 1);
    ks::ui::NormalizeToolbarRow(m_referenceLayout);

    m_leftLayout = new QVBoxLayout();
    m_leftLayout->setContentsMargins(0, 0, 0, 0);
    m_leftLayout->addWidget(m_leftImage, 1);

    m_mainLayout = new QHBoxLayout();
    m_mainLayout->setContentsMargins(0, 0, 0, 0);
    m_mainLayout->setSpacing(18);
    m_mainLayout->addLayout(m_leftLayout, 1);
    QVBoxLayout* headerRightLayout = new QVBoxLayout();
    headerRightLayout->setContentsMargins(0, 0, 0, 0);
    headerRightLayout->setSpacing(8);
    headerRightLayout->addWidget(m_copyright, 1);
    headerRightLayout->addWidget(m_languageSettingsBtn, 0, Qt::AlignRight);
    auto* keyboardHint = new QLabel(this);
    keyboardHint->setWordWrap(true);
    ks::i18n::LanguageManager::instance().bindText(keyboardHint, QStringLiteral("keyboard.welcome.hint"),
        QStringLiteral("无鼠标模式：按住 Ctrl 连按两次 Alt，或同时按 Ctrl + 左 Alt + 右 Alt。再次按可退出；模式内按 F1 查看教程。"));
    headerRightLayout->addWidget(keyboardHint);
    auto* keyboardGuide = new QPushButton(this);
    ks::i18n::LanguageManager::instance().bindText(keyboardGuide, QStringLiteral("keyboard.welcome.guide"),
        QStringLiteral("进入无鼠标模式并学习"));
    headerRightLayout->addWidget(keyboardGuide, 0, Qt::AlignRight);
    connect(keyboardGuide, &QPushButton::clicked, this, &WelcomeDock::mouselessTutorialRequested);
    m_mainLayout->addLayout(headerRightLayout, 1);

    QVBoxLayout* rootLayout = new QVBoxLayout(this);
    rootLayout->setContentsMargins(16, 16, 16, 16);
    ks::ui::StyleWorkspaceContentFrame(this, 16); // 欢迎页保留较宽阅读留白，四边与外弧一致。
    rootLayout->setSpacing(0);

    // 首页内容比 Dock 高时在页内滚动，不撑大 Dock；页根外框与留白保持原样。
    QWidget* scrollPage = new QWidget(this);
    QWidget* scrollContent = ks::ui::EnablePageInnerScroll(scrollPage);
    QVBoxLayout* contentLayout = new QVBoxLayout(scrollContent);
    contentLayout->setContentsMargins(0, 0, 0, 0);
    contentLayout->setSpacing(24);
    rootLayout->addWidget(scrollPage, 1);

    // 第一屏：本机体检（结论、分类卡片、需要关注、采集摘要）。
    m_healthPanel = new ks::home::HomeHealthPanel(scrollContent);
    contentLayout->addWidget(m_healthPanel);
    connect(m_healthPanel, &ks::home::HomeHealthPanel::navigationRequested,
        this, &WelcomeDock::navigationRequested);
    connect(m_healthPanel, &ks::home::HomeHealthPanel::driverEnableRequested,
        this, &WelcomeDock::driverEnableRequested);
    connect(m_healthPanel, &ks::home::HomeHealthPanel::adminRestartRequested,
        this, &WelcomeDock::adminRestartRequested);

    // 第二屏：实时性能卡片保留原有采样与点击行为。
    QVBoxLayout* performanceSection = new QVBoxLayout();
    performanceSection->setContentsMargins(0, 0, 0, 0);
    performanceSection->setSpacing(8);
    m_performanceTitle = new QLabel(this);
    ks::ui::StylePrimarySectionTitle(m_performanceTitle);
    performanceSection->addWidget(m_performanceTitle);
    initializePerformanceCards();
    performanceSection->addLayout(m_performanceLayout);
    contentLayout->addLayout(performanceSection);

    // 兼容旧字段但不再用一段换行文本排版；系统摘要改为项目名/内容两列网格。
    m_systemInfoPanel = new QWidget(this);
    m_systemInfoPanel->setAttribute(Qt::WA_TranslucentBackground, true);
    m_systemInfoPanel->setStyleSheet(QStringLiteral("background:transparent;"));
    // 面板本身占满左下区域，网格内容再固定贴到顶部；否则动态添加字段时
    // sizeHint 只按初始化时的少量行计算，后续字段会被裁掉或挤到异常位置。
    m_systemInfoPanel->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
    m_systemInfoLayout = new QGridLayout(m_systemInfoPanel);
    m_systemInfoLayout->setContentsMargins(0, 0, 0, 0);
    m_systemInfoLayout->setHorizontalSpacing(14);
    m_systemInfoLayout->setVerticalSpacing(4);
    m_systemInfoLayout->setAlignment(Qt::AlignTop);
    m_systemInfoLayout->setColumnMinimumWidth(0, 144);
    m_systemInfoLayout->setColumnStretch(0, 0);
    m_systemInfoLayout->setColumnStretch(1, 1);
    // 系统摘要与社区入口分成两个现有内容区，行密度及动态字段回填保持不变。
    // 分组标题移到折叠开关上（沿用原词条），卡片本身不再重复一遍标题。
    auto* systemGroup = new QGroupBox(this);
    auto* systemLayout = new QVBoxLayout(systemGroup);
    systemLayout->addWidget(m_systemInfoPanel, 1);
    ks::ui::StylePrimaryGroup(systemGroup);

    // 第三屏：系统信息默认折叠，点开才显示原系统信息网格；采样回填照常进行。
    m_systemInfoSection = new QWidget(scrollContent);
    QVBoxLayout* systemSectionLayout = new QVBoxLayout(m_systemInfoSection);
    systemSectionLayout->setContentsMargins(0, 0, 0, 0);
    systemSectionLayout->setSpacing(8);
    systemSectionLayout->addWidget(systemGroup);
    m_systemInfoToggle = createSectionToggle(m_systemInfoSection, false);
    ks::i18n::LanguageManager::instance().bindText(m_systemInfoToggle,
        QStringLiteral("welcome.system_info.group"), QStringLiteral("系统信息"));
    contentLayout->addWidget(m_systemInfoToggle);
    contentLayout->addWidget(m_systemInfoSection);

    auto* communityGroup = new QGroupBox(this);
    QVBoxLayout* rightLayout = new QVBoxLayout(communityGroup);
    rightLayout->setSpacing(8);
    rightLayout->addLayout(m_btnLayout);
    rightLayout->addLayout(m_referenceLayout);
    initializeContributorCollapse();
    rightLayout->addWidget(m_contributorsCollapse);
    rightLayout->addWidget(m_contributorsScroll, 1);
    rightLayout->addWidget(m_donorsCollapse);
    rightLayout->addWidget(m_donorsScroll, 1);
    ks::ui::StylePrimaryGroup(communityGroup);
    // 外层已是页内滚动，内嵌名单滚动区给出可读的最小高度，避免被压成一条线。
    m_contributorsScroll->setMinimumHeight(220);
    m_donorsScroll->setMinimumHeight(160);

    // 第四屏：项目与社区默认折叠，包含原 Logo、版本、语言、无鼠标模式说明与社区入口。
    m_aboutSection = new QWidget(scrollContent);
    QVBoxLayout* aboutLayout = new QVBoxLayout(m_aboutSection);
    aboutLayout->setContentsMargins(0, 0, 0, 0);
    aboutLayout->setSpacing(16);
    aboutLayout->addLayout(m_mainLayout);
    aboutLayout->addWidget(communityGroup);
    m_aboutToggle = createSectionToggle(m_aboutSection, false);
    ks::i18n::LanguageManager::instance().bindText(m_aboutToggle,
        QStringLiteral("welcome.community.group"), QStringLiteral("项目与社区"));
    contentLayout->addWidget(m_aboutToggle);
    contentLayout->addWidget(m_aboutSection);
    contentLayout->addStretch(1);

    connect(m_languageSettingsBtn, &QPushButton::clicked, this, &WelcomeDock::languageSettingsRequested);
    connect(m_githubBtn, &QPushButton::clicked, this, []() {
        QDesktopServices::openUrl(QUrl(QStringLiteral("https://github.com/WangWei-CM/KSword")));
    });
    connect(m_qqBtn, &QPushButton::clicked, this, []() {
        QDesktopServices::openUrl(QUrl(kQQGroupInviteUrl));
    });
    connect(m_pplControlBtn, &QPushButton::clicked, this, []() {
        QDesktopServices::openUrl(QUrl(kPplControlRepositoryUrl));
    });
    connect(m_systemInformerBtn, &QPushButton::clicked, this, []() {
        QDesktopServices::openUrl(QUrl(kSystemInformerRepositoryUrl));
    });
    connect(m_skt64Btn, &QPushButton::clicked, this, []() {
        QDesktopServices::openUrl(QUrl(kSkt64RepositoryUrl));
    });

    retranslateUi();
    updateCollapseState(true);
    // 首屏只依赖 Win32/Qt 可立即取得的信息；硬件 Dock 的异步静态采样完成后会补全
    // BIOS、主板、GPU 和物理网卡，避免欢迎页数秒内空白。
    updateSystemInfoFromHardwareFields(ks::ui::FieldDocument{});
}

void WelcomeDock::initializePerformanceCards()
{
    m_performanceLayout = new QHBoxLayout();
    m_performanceLayout->setContentsMargins(0, 0, 0, 0);
    m_performanceLayout->setSpacing(10);

    const std::array<KswordTheme::PerformanceRole, 5> roles = {{
        KswordTheme::PerformanceRole::Cpu,
        KswordTheme::PerformanceRole::Memory,
        KswordTheme::PerformanceRole::Gpu,
        KswordTheme::PerformanceRole::Disk,
        KswordTheme::PerformanceRole::Network
    }};
    for (const auto role : roles)
    {
        PerformanceNavCard* card = new PerformanceNavCard(this);
        card->setMinimumSize(0, 84);
        card->setMaximumHeight(118);
        card->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Preferred);
        card->setAccentColor(KswordTheme::PerformanceColor(role));
        m_performanceCards.push_back(card);
        m_performanceLayout->addWidget(card, 1);
    }
}

void WelcomeDock::initializeContributorCollapse()
{
    // 折叠标题常态不描边，只在 hover/展开时才亮出边框，避免首页一上来就是两个蓝框。
    const QString headerStyle = welcomeCollapseButtonStyle();

    m_contributorsCollapse = new QToolButton(this);
    m_contributorsCollapse->setCheckable(true);
    m_contributorsCollapse->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_contributorsCollapse->setStyleSheet(headerStyle);
    m_contributorsCollapse->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    m_donorsCollapse = new QToolButton(this);
    m_donorsCollapse->setCheckable(true);
    m_donorsCollapse->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    m_donorsCollapse->setStyleSheet(headerStyle);
    m_donorsCollapse->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    // 折叠标题仍保留整行点击范围，几何与页面普通按钮一致。
    ks::ui::NormalizeToolbarControl(m_contributorsCollapse);
    ks::ui::NormalizeToolbarControl(m_donorsCollapse);

    m_contributorsBody = new QWidget(this);
    m_contributorsBody->setAttribute(Qt::WA_TranslucentBackground, true);
    m_contributorsBody->setStyleSheet(QStringLiteral("background:transparent;"));
    QVBoxLayout* contributorsLayout = new QVBoxLayout(m_contributorsBody);
    contributorsLayout->setContentsMargins(4, 4, 4, 4);
    contributorsLayout->setSpacing(6);
    for (const ContributorEntry& entry : contributorEntries)
    {
        QWidget* row = new QWidget(m_contributorsBody);
        row->setAttribute(Qt::WA_TranslucentBackground, true);
        row->setStyleSheet(QStringLiteral("background:transparent;"));
        QHBoxLayout* rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        rowLayout->setSpacing(8);

        QLabel* avatar = new QLabel(row);
        avatar->setText(QStringLiteral("头像"));
        avatar->setAlignment(Qt::AlignCenter);
        constexpr int avatarSize = 64;
        avatar->setFixedSize(avatarSize, avatarSize);
        avatar->setStyleSheet(QStringLiteral(
            "border:2px solid %1;border-radius:32px;color:%2;background:%3;")
            .arg(KswordTheme::BorderHex(), KswordTheme::TextPrimaryHex(), KswordTheme::SurfaceAltHex()));
        const QPixmap sourceAvatar(entry.avatarResourcePath);
        if (!sourceAvatar.isNull())
        {
            QPixmap circularAvatar(avatarSize, avatarSize);
            circularAvatar.fill(Qt::transparent);
            QPainter avatarPainter(&circularAvatar);
            avatarPainter.setRenderHint(QPainter::Antialiasing);
            QPainterPath circularClip;
            circularClip.addEllipse(0, 0, avatarSize, avatarSize);
            avatarPainter.setClipPath(circularClip);
            avatarPainter.drawPixmap(0, 0, sourceAvatar.scaled(
                avatarSize, avatarSize, Qt::KeepAspectRatioByExpanding, Qt::SmoothTransformation));
            avatar->setPixmap(circularAvatar);
            avatar->setText(QString());
        }
        rowLayout->addWidget(avatar, 0, Qt::AlignTop);

        QVBoxLayout* detailLayout = new QVBoxLayout();
        detailLayout->setContentsMargins(0, 0, 0, 0);
        detailLayout->setSpacing(2);
        QLabel* nameLabel = new QLabel(entry.displayName, row);
        nameLabel->setStyleSheet(QStringLiteral("font-weight:600;"));
        detailLayout->addWidget(nameLabel);
        if (!entry.description.isEmpty())
        {
            detailLayout->addWidget(new QLabel(entry.description, row));
        }
        // 链接独立为右侧按钮列，姓名和签名不会再被按钮挤到下一行。
        QVBoxLayout* linksLayout = new QVBoxLayout();
        linksLayout->setContentsMargins(0, 0, 0, 0);
        linksLayout->setSpacing(8);
        const std::array<ContributorLink, 2> links = {{entry.firstLink, entry.secondLink}};
        for (const ContributorLink& link : links)
        {
            QPushButton* linkButton = new QPushButton(link.displayName, row);
            linkButton->setStyleSheet(welcomeActionButtonStyle());
            linkButton->setVisible(!link.targetUrl.trimmed().isEmpty());
            linkButton->setSizePolicy(QSizePolicy::Maximum, QSizePolicy::Fixed);
            ks::ui::NormalizeToolbarControl(linkButton);
            linksLayout->addWidget(linkButton);
            if (!link.targetUrl.trimmed().isEmpty())
            {
                const QUrl targetUrl(link.targetUrl);
                connect(linkButton, &QPushButton::clicked, row, [targetUrl]() {
                    QDesktopServices::openUrl(targetUrl);
                });
            }
        }
        rowLayout->addLayout(detailLayout, 1);
        rowLayout->addLayout(linksLayout, 0);
        contributorsLayout->addWidget(row);
    }
    contributorsLayout->addStretch(1);

    m_donorsBody = new QWidget(this);
    m_donorsBody->setAttribute(Qt::WA_TranslucentBackground, true);
    m_donorsBody->setStyleSheet(QStringLiteral("background:transparent;"));
    QVBoxLayout* donorsLayout = new QVBoxLayout(m_donorsBody);
    donorsLayout->setContentsMargins(8, 6, 8, 6);
    donorsLayout->setSpacing(3);
    for (const QString& donorName : donorNames)
    {
        donorsLayout->addWidget(new QLabel(donorName, m_donorsBody));
    }
    donorsLayout->addStretch(1);

    const auto makeScrollArea = [](QWidget* body, QWidget* parent) {
        QScrollArea* scrollArea = new QScrollArea(parent);
        scrollArea->setAttribute(Qt::WA_TranslucentBackground, true);
        scrollArea->viewport()->setAttribute(Qt::WA_TranslucentBackground, true);
        scrollArea->setWidget(body);
        scrollArea->setWidgetResizable(true);
        scrollArea->setFrameShape(QFrame::NoFrame);
        scrollArea->setStyleSheet(QStringLiteral(
            "QScrollArea{background:transparent;border:none;}"
            "QScrollArea > QWidget{background:transparent;}"));
        scrollArea->setHorizontalScrollBarPolicy(Qt::ScrollBarAlwaysOff);
        scrollArea->setVerticalScrollBarPolicy(Qt::ScrollBarAsNeeded);
        scrollArea->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Expanding);
        return scrollArea;
    };
    m_contributorsScroll = makeScrollArea(m_contributorsBody, this);
    m_donorsScroll = makeScrollArea(m_donorsBody, this);

    connect(m_contributorsCollapse, &QToolButton::clicked, this, [this]() {
        updateCollapseState(true);
    });
    connect(m_donorsCollapse, &QToolButton::clicked, this, [this]() {
        updateCollapseState(false);
    });
}

QToolButton* WelcomeDock::createSectionToggle(QWidget* body, const bool expanded)
{
    // 整行可点的折叠开关：箭头表示展开/收起，样式与贡献者折叠头一致，随主题刷新。
    // 不设为可勾选按钮：共享按钮样式的“已勾选”态是整条强调色底，展开后会变成一条亮色色块。
    QToolButton* toggle = new QToolButton(this);
    toggle->setCheckable(false);
    toggle->setToolButtonStyle(Qt::ToolButtonTextBesideIcon);
    toggle->setArrowType(expanded ? Qt::DownArrow : Qt::RightArrow);
    toggle->setStyleSheet(welcomeCollapseButtonStyle());
    toggle->setSizePolicy(QSizePolicy::Expanding, QSizePolicy::Fixed);
    ks::ui::NormalizeToolbarControl(toggle);
    if (body != nullptr)
    {
        body->setVisible(expanded);
    }
    const QPointer<QWidget> target(body);
    connect(toggle, &QToolButton::clicked, this, [toggle, target]() {
        // 只切换显隐与箭头，不重建内容，也不重新采样；展开状态以内容区是否被隐藏为准（isHidden 不受父窗口显隐影响）。
        const bool expandNow = target != nullptr && target->isHidden();
        toggle->setArrowType(expandNow ? Qt::DownArrow : Qt::RightArrow);
        if (target != nullptr)
        {
            target->setVisible(expandNow);
        }
    });
    return toggle;
}

void WelcomeDock::notifyDriverStarted()
{
    // 转发给首页体检区域，横幅改为“可以开始深度体检”。
    if (m_healthPanel != nullptr)
    {
        m_healthPanel->notifyDriverStarted();
    }
}

void WelcomeDock::updateCollapseState(const bool contributorsExpanded)
{
    if (m_contributorsCollapse == nullptr || m_donorsCollapse == nullptr)
    {
        return;
    }
    m_contributorsCollapse->setChecked(contributorsExpanded);
    m_donorsCollapse->setChecked(!contributorsExpanded);
    m_contributorsCollapse->setArrowType(contributorsExpanded ? Qt::DownArrow : Qt::RightArrow);
    m_donorsCollapse->setArrowType(contributorsExpanded ? Qt::RightArrow : Qt::DownArrow);
    if (m_contributorsScroll != nullptr)
    {
        m_contributorsScroll->setVisible(contributorsExpanded);
    }
    if (m_donorsScroll != nullptr)
    {
        m_donorsScroll->setVisible(!contributorsExpanded);
    }
}

void WelcomeDock::initializeLanguageButtonStyle()
{
    if (m_languageSettingsBtn == nullptr) return;
    // Compare the complete existing color + font + toolbar geometry result.
    // NormalizeToolbarControl must never strip/reappend geometry on every Show.
    const QString style = ks::ui::BuildFlatButtonStyle(ks::ui::FlatButtonTone::Neutral,
        ks::ui::FlatButtonAppearance::Solid)
        + QStringLiteral("QPushButton{font-weight:600;}")
        + ks::ui::ToolbarControlGeometryStyle();
    const int height = std::max(28, QFontMetrics(m_languageSettingsBtn->font()).height() + 12);
    const bool toolbarMissing = !m_languageSettingsBtn->property("ksword_toolbar_control").toBool();
    const bool normalize = m_languageSettingsBtn->styleSheet() != style
        || toolbarMissing
        || m_languageSettingsBtn->minimumHeight() != height || m_languageSettingsBtn->maximumHeight() != height
        || m_languageSettingsBtn->iconSize() != QSize(16, 16);
    const QPointer<QPushButton> button(m_languageSettingsBtn);
    if (toolbarMissing) button->setProperty("ksword_toolbar_control", true);
    if (button && (button->styleSheet() != style || toolbarMissing)) button->setStyleSheet(style);
    if (button && normalize) ks::ui::NormalizeToolbarControl(button.data());
}

void WelcomeDock::refreshThemeColors()
{
    if (m_themeRefreshInProgress) return;
    const auto seedGeneration = KswordTheme::ThemeSeedGeneration;
    const auto paletteKey = QApplication::palette().cacheKey();
    const int languageHeight = m_languageSettingsBtn
        ? std::max(28, QFontMetrics(m_languageSettingsBtn->font()).height() + 12) : 0;
    bool stylesUnchanged = m_languageSettingsBtn
        && m_languageSettingsBtn->styleSheet() == m_appliedLanguageStyle
        && m_languageSettingsBtn->property("ksword_toolbar_control").toBool()
        && m_languageSettingsBtn->minimumHeight() == languageHeight
        && m_languageSettingsBtn->maximumHeight() == languageHeight
        && m_languageSettingsBtn->iconSize() == QSize(16, 16);
    for (const auto* button : {m_githubBtn, m_qqBtn, m_pplControlBtn, m_systemInformerBtn, m_skt64Btn})
        stylesUnchanged = stylesUnchanged && button && button->styleSheet() == m_appliedActionStyle;
    for (const auto* button : {m_contributorsCollapse, m_donorsCollapse, m_systemInfoToggle, m_aboutToggle})
        stylesUnchanged = stylesUnchanged && button && button->styleSheet() == m_appliedCollapseStyle;
    // A redundant palette/language notification is dirty only until its exact
    // color inputs and complete applied QSS/metrics have been checked.
    if (m_appliedThemeSeed == seedGeneration && m_appliedPaletteKey == paletteKey && stylesUnchanged)
    {
        m_themeRefreshDirty = false;
        return;
    }
    m_themeRefreshInProgress = true;
    const QPointer<WelcomeDock> owner(this);
    // 原对象保留，避免主题刷新改变折叠状态、焦点、翻译文本或采样连接。
    if (m_languageSettingsBtn != nullptr)
    {
        initializeLanguageButtonStyle();
        if (!owner) return;
        m_appliedLanguageStyle = m_languageSettingsBtn->styleSheet();
        m_languageSettingsBtn->update();
    }
    const QString outlineStyle = welcomeActionButtonStyle() + ks::ui::ToolbarControlGeometryStyle();
    for (QPushButton* button : {m_githubBtn, m_qqBtn, m_pplControlBtn, m_systemInformerBtn, m_skt64Btn})
    {
        if (button != nullptr && button->styleSheet() != outlineStyle)
        {
            button->setStyleSheet(outlineStyle);
            if (!owner) return;
        }
    }
    m_appliedActionStyle = outlineStyle;
    const QString collapseStyle = welcomeCollapseButtonStyle() + ks::ui::ToolbarControlGeometryStyle();
    for (QToolButton* button : {m_contributorsCollapse, m_donorsCollapse, m_systemInfoToggle, m_aboutToggle})
    {
        if (button != nullptr && button->styleSheet() != collapseStyle)
        {
            button->setStyleSheet(collapseStyle);
            if (!owner) return;
        }
    }
    m_appliedCollapseStyle = collapseStyle;
    // 颜色角色顺序与 initializePerformanceCards 一致，不请求新硬件数据。
    const std::array<KswordTheme::PerformanceRole, 5> roles = {{
        KswordTheme::PerformanceRole::Cpu, KswordTheme::PerformanceRole::Memory,
        KswordTheme::PerformanceRole::Gpu, KswordTheme::PerformanceRole::Disk,
        KswordTheme::PerformanceRole::Network}};
    const int cardCount = std::min(static_cast<int>(m_performanceCards.size()),
        static_cast<int>(roles.size())); // 只处理当前已创建卡片与既有角色的交集。
    for (int index = 0; index < cardCount; ++index)
    {
        m_performanceCards[index]->setAccentColor(
            KswordTheme::PerformanceColor(roles[static_cast<std::size_t>(index)]));
    }
    m_appliedThemeSeed = seedGeneration;
    m_appliedPaletteKey = paletteKey;
    m_themeRefreshDirty = seedGeneration != KswordTheme::ThemeSeedGeneration
        || paletteKey != QApplication::palette().cacheKey();
    m_themeRefreshInProgress = false;
    if (m_themeRefreshDirty) scheduleThemeRefresh();
}

void WelcomeDock::scheduleThemeRefresh()
{
    if (m_themeRefreshInProgress) return;
    m_themeRefreshDirty = true;
    if (!isVisible() || m_themeRefreshScheduled) return;
    m_themeRefreshScheduled = true;
    QTimer::singleShot(0, this, [this]() {
        m_themeRefreshScheduled = false;
        if (isVisible()) refreshThemeColors(); // Hidden keeps dirty until the actual Show.
    });
}

void WelcomeDock::changeEvent(QEvent* event)
{
    QWidget::changeEvent(event);
    if (event != nullptr && event->type() == QEvent::LanguageChange)
    {
        retranslateUi();
        scheduleThemeRefresh();
    }
    if (event != nullptr && (event->type() == QEvent::PaletteChange
        || event->type() == QEvent::ApplicationPaletteChange || event->type() == QEvent::StyleChange
        || event->type() == QEvent::FontChange || event->type() == QEvent::ApplicationFontChange))
    {
        scheduleThemeRefresh();
    }
}

void WelcomeDock::showEvent(QShowEvent* event)
{
    QWidget::showEvent(event);
    const QPointer<WelcomeDock> owner(this);
    ks::ui::PrepareWidgetThemeBindingsForShow(this);
    if (owner) refreshThemeColors(); // Consume the current branch before its first paint.
    // 首次显示后延迟 2 秒再自动做常规检查：先让启动收尾与首帧完成，采集本身在后台低优先级线程。
    // 面板内部保证整个运行期只自动执行一次。
    if (owner && m_healthPanel != nullptr)
    {
        constexpr int kAutomaticCheckDelayMs = 2000;
        const QPointer<ks::home::HomeHealthPanel> panel(m_healthPanel);
        QTimer::singleShot(kAutomaticCheckDelayMs, this, [panel]() {
            if (panel != nullptr) panel->startAutomaticLightCheck();
        });
    }
}

void WelcomeDock::retranslateUi()
{
    const auto welcomeText = [](const char* key, const QString& sourceText) {
        return ks::i18n::contextText(QString::fromLatin1(key), sourceText);
    };
    if (m_leftImage != nullptr)
    {
        const QPixmap logo(welcomeLogoResourcePath());
        if (!logo.isNull())
        {
            m_leftImage->setPixmap(logo);
        }
        else
        {
            m_leftImage->setText(welcomeText("welcome.logo_fallback", QStringLiteral("左侧图片区域")));
        }
    }
    if (m_copyright != nullptr)
    {
        m_copyright->setText(welcomeText(
            "welcome.release_info",
            QStringLiteral(
                "Ksword Dev 卡利剑ARK工具开发团队 保留所有权利。<br>"
                "<span style='font-size:22px;font-weight:700;'>当前版本：%1</span><br>"
                "<span style='font-size:14px;'>编译时间：%2</span>"))
            .arg(kReleaseVersionText, kReleaseBuildTimeText));
    }
    if (m_languageSettingsBtn != nullptr)
    {
        m_languageSettingsBtn->setText(welcomeText("welcome.language_settings", QStringLiteral("Language Settings ->")));
        m_languageSettingsBtn->setToolTip(welcomeText(
            "welcome.language_settings.tooltip", QStringLiteral("打开设置中的语言设置")));
    }
    if (m_githubBtn != nullptr)
    {
        m_githubBtn->setText(welcomeText("welcome.github", QStringLiteral("Github仓库 ->")));
        m_githubBtn->setToolTip(welcomeText(
            "welcome.github.tooltip", QStringLiteral("打开项目 Github 仓库主页")));
    }
    if (m_qqBtn != nullptr)
    {
        m_qqBtn->setText(welcomeText("welcome.qq_group", QStringLiteral("QQ群 ->")));
        m_qqBtn->setToolTip(welcomeText("welcome.qq_group.tooltip", QStringLiteral("加入项目 QQ 交流群")));
    }
    if (m_pplControlBtn != nullptr)
    {
        m_pplControlBtn->setText(QStringLiteral("PPLcontrol"));
        m_pplControlBtn->setToolTip(welcomeText(
            "welcome.pplcontrol.tooltip", QStringLiteral("打开 PPLcontrol 参考项目仓库")));
    }
    if (m_systemInformerBtn != nullptr)
    {
        m_systemInformerBtn->setText(QStringLiteral("System Informer"));
        m_systemInformerBtn->setToolTip(welcomeText(
            "welcome.system_informer.tooltip", QStringLiteral("打开 System Informer 参考项目仓库")));
    }
    if (m_skt64Btn != nullptr)
    {
        m_skt64Btn->setText(QStringLiteral("SKT64"));
        m_skt64Btn->setToolTip(welcomeText(
            "welcome.skt64.tooltip", QStringLiteral("打开 SKT64 参考项目仓库")));
    }
    if (m_contributorsCollapse != nullptr)
    {
        m_contributorsCollapse->setText(welcomeText("welcome.contributors.header", QStringLiteral("贡献者")));
    }
    if (m_donorsCollapse != nullptr)
    {
        m_donorsCollapse->setText(welcomeText("welcome.donors.header", QStringLiteral("捐赠者")));
    }
    if (m_performanceTitle != nullptr)
    {
        m_performanceTitle->setText(welcomeText("welcome.performance.title", QStringLiteral("实时性能")));
    }
    if (m_performanceCards.size() >= 5)
    {
        m_performanceCards[0]->setTitleText(welcomeText("hardware.utilization.card.cpu", QStringLiteral("CPU")));
        m_performanceCards[1]->setTitleText(welcomeText("hardware.utilization.card.memory", QStringLiteral("内存")));
        m_performanceCards[2]->setTitleText(welcomeText("hardware.utilization.card.gpu", QStringLiteral("GPU")));
        m_performanceCards[3]->setTitleText(welcomeText("hardware.utilization.card.disk.prefix", QStringLiteral("磁盘")));
        m_performanceCards[4]->setTitleText(welcomeText("hardware.utilization.card.network.prefix", QStringLiteral("以太网")));
    }
}

ks::ui::PageNavigationCatalog WelcomeDock::navigationCatalog(const WelcomeDock*)
{
    // 欢迎页只有一个正文，不把按钮/外链/性能卡伪装成独立内嵌导航页。
    return {};
}
QWidget* WelcomeDock::activateNavigationDescriptor(const QString&)
{
    return nullptr;
}
namespace { const bool kWelcomeNavigationRegistered =
    ks::ui::RegisterTypedPageNavigationCatalog<WelcomeDock>(QStringLiteral("welcome")); }
