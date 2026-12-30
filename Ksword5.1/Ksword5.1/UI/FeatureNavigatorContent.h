#pragma once

// ============================================================
// FeatureNavigatorContent.h
// 作用：功能目录侧栏的统一本体——窄栏与面板是同一个控件（对象名 ksFeatureNavigatorContent），
//      在停靠宿主、浮层与动画宿主之间移动，靠宿主宽度裁剪成窄栏、中间宽度或完整面板。图标 x 永远不变。
// 结构（手动几何，不用 QLayout；坐标见 FeatureNavigatorMetrics.h）：
// - 第 1 行：开合按钮 (7, 6, 32, 32) ｜ 标题“功能目录”(48, 6) ｜ 固定按钮 (Wc − 38, 8, 28, 28)；
// - 第 2 行：搜索按钮 (7, 42, 32, 32) ｜ 筛选框 ksFeatureNavigatorFilter (44, 42 行内居中，宽 Wc − 54)；
// - 滚动区 (0, scrollTop, Wc, H − scrollTop − 6)：FeatureNavigatorTrack 绝对定位 8 个分组行、
//   参考区分隔线、术语、全部页面（FeatureNavigatorPageTree 按 Dock 分层）。
// 面板专属控件：标题、固定按钮、筛选框；窄栏静止时隐藏，避免 Tab 焦点与无障碍树进入被裁剪区域。
// 数据：精选表 FeatureCatalog 与术语表 TermGlossary；可用/当前页来自主窗口页面快照；本控件不创建任何页面。
// 动画：FeatureNavigator 持有 FeatureNavigatorMotion，过渡开始调 beginBandTransition，每帧调 applyMotionFrame，
//      终点调 endBandTransition；本体只读通道值、不自建定时器。分组展开/收起由本体调 animateGroup。
// 懒构建：构造期只建表头与 10 个分组行（窄栏图标需要）；条目、术语在 ensureBuilt 建；全部页面行在展开时建。
// 实现文件（B 组；为控制单文件长度，部分函数不在下方分节注释所写的文件里，以此处为准）：
// - FeatureNavigatorContent.cpp：构造、数据模型、分区与条目、快照、筛选、折叠、文字刷新、attachMotion；
// - FeatureNavigatorContentInput.cpp：eventFilter（键盘）、分组行点击路由、installRow、全部页面树回调、
//   focusFilter / clearFilter / filterText、revealSection、collapsedSectionKeys / setCollapsedSectionKeys；
// - FeatureNavigatorContentPresentation.cpp：createHeaderControls、表头手动布局、resizeEvent、三个过渡函数、
//   按呈现切换提示、syncTrackSections / refreshChildHeights / sectionOpenness / canAnimateGroups、滚动目标。
// ============================================================

#include "FeatureCatalog.h"

#include <QPointer>
#include <QString>
#include <QStringList>
#include <QVector>
#include <QWidget>
#include <QtGlobal>

#include <memory>

class QAbstractButton;
class QEvent;
class QLabel;
class QLineEdit;
class QResizeEvent;
class QScrollArea;
class QToolButton;

namespace ks::ui
{
    class FeatureNavigatorEntryButton;
    class FeatureNavigatorGroupRow;
    class FeatureNavigatorMotion;
    class FeatureNavigatorPageTree;
    class FeatureNavigatorTrack;
    struct FeatureNavigatorTrackFrame;

    class FeatureNavigatorContent final : public QWidget
    {
        Q_OBJECT

    public:
        // kGlossarySectionKey / kAllPagesSectionKey：术语区与全部页面区的分区编号（数值不可改，保存键兼容）；
        // 0..FeatureGroup::Count-1 为各目录分组。也是对应分区的分组动画通道键。
        static constexpr int kGlossarySectionKey = 100;
        static constexpr int kAllPagesSectionKey = 101;

        // Presentation：本体当前的逻辑呈现，决定开合按钮提示、分组行提示与固定按钮状态。
        enum class Presentation
        {
            Rail,   // Rail：窄栏（停靠宿主，列宽 46）。开合按钮提示“展开功能目录，按用途查找页面”。
            Pinned, // Pinned：固定面板（停靠宿主，列宽 Wc）。开合按钮提示“收起为左侧图标栏”。
            Overlay // Overlay：浮层。开合按钮提示“关闭功能目录（Esc）”。
        };

        // 构造函数作用：建表头（开合、标题、固定、搜索、筛选框）、滚动区与轨道、10 个分组行与 PageTree；
        //      条目与术语延后到 ensureBuilt。初始呈现为 Rail，折叠状态默认“术语、全部页面折叠”。
        // 入参 parent：初始宿主（停靠宿主）。
        explicit FeatureNavigatorContent(QWidget* parent);

        // 析构函数作用：释放 PageTree（行控件随轨道释放）。在 .cpp 定义，保证 unique_ptr 析构时类型完整。
        ~FeatureNavigatorContent() override;

        // isBuilt / ensureBuilt 作用：查询或完成条目、术语的一次性构建（同步完成）。
        // 调用方式：首帧绘制后、或用户第一次展开时调用；重复调用直接返回。
        bool isBuilt() const;
        void ensureBuilt();

        // applyPageRecords 作用：按页面快照更新“当前分组”（窄栏高亮，未构建时也执行），
        //      构建后再更新条目显隐、可用、当前页与全部页面树；最后重排轨道。
        // 入参 records：主窗口生成的页面快照。
        void applyPageRecords(const QVector<FeatureCatalogPageRecord>& records);

        // retranslate 作用：语言切换后刷新全部文字（标题、占位、提示、分组名、条目、术语、空提示）。
        void retranslate();

        // setPresentation 作用：切换逻辑呈现；更新开合按钮提示与无障碍名、分组行窄栏/面板提示、
        //      固定按钮选中态、图标与提示。提示文字只在呈现变化或语言切换时重设。
        // 入参 presentation：Rail / Pinned / Overlay；pinned：用户偏好是否为固定。
        // 调用方式：FeatureNavigator::applyDisplay 在落定状态时调用（替换旧的 setPresentation(bool, bool)）。
        void setPresentation(Presentation presentation, bool pinned);

        // presentation 作用：返回最近一次 setPresentation 的呈现。
        Presentation presentation() const;

        // attachMotion 作用：借用动画引擎（只读通道值、发起分组动画），不拥有。
        // 入参 motion：FeatureNavigator 持有的引擎；可传 nullptr 解除。
        void attachMotion(FeatureNavigatorMotion* motion);

        // beginBandTransition 作用：开始一次展开/收起。
        // 行为：本体 resize 为 (contentWidth, height())，按终态度量排好表头与轨道；显示面板专属控件（此时被宿主裁剪）；
        //      m_expandedLayout = expanding；revealSectionKey ≥ 0 时清除筛选、该分区展开度直接设为 1 并发出
        //      sectionCollapseChanged（p=0 时不可见，随 u(p) 展开）；不定位分区时，窄栏保留的筛选文字从首帧起重新生效；
        //      按 p=1 的终态布局计算两端滚动值
        //      （见 m_railScroll / m_panelScroll）；最后按引擎当前色带值应用一帧（p=0 时外观与窄栏一致）。
        //      同类型中途反向不再调用本函数（只改引擎终点）。
        // 入参 expanding：终点是否为展开；contentWidth：本次过渡的 Wc（固定面板为面板宽 + 6，浮层为浮层宽）；
        //      revealSectionKey：要定位的分区编号，< 0 表示不定位。
        void beginBandTransition(bool expanding, int contentWidth, int revealSectionKey);

        // retargetBandTransition 作用：同类型中途反向时由 FeatureNavigator 调用，只更新终点方向（m_expandedLayout），
        //      不重算滚动两端、不改布局；随后的帧照常按引擎色带值插值。没有过渡在跑时什么都不做。
        // 入参 expanding：新的终点方向。
        void retargetBandTransition(bool expanding);

        // applyMotionFrame 作用：按引擎当前色带与分组通道重排轨道（分组行宽、文字透明度、子项位置与透明度），
        //      过渡中按 s(p) = lerp(m_railScroll, m_panelScroll, u(p)) 先设轨道高度（max(流式高, s + Hv)）再设滚动值。
        // 调用方式：FeatureNavigator::applyTransitionFrame 每帧调用（含仅有分组动画、没有色带过渡的帧）。
        void applyMotionFrame();

        // endBandTransition 作用：落定终态：m_expandedLayout = expanded，清除过渡标记，按 p = expanded ? 1 : 0 应用最后一帧。
        //      滚动：过渡中结束时取对应端（m_panelScroll / m_railScroll）；收起时总是归 0（窄栏贴底位置以视口为准）；
        //      无过渡的展开落定不改滚动值。expanded 为 false 时隐藏面板专属控件，为 true 时显示。
        //      落定为窄栏时筛选暂停生效、文字保留（窄栏总是列出全部分组图标，见 isFilterActive）；
        //      筛选是否生效随落定状态变化时重算可见性与计数。
        //      没有过渡在跑时也可调用（瞬时路径 applyDisplay 用它落定）。
        // 入参 expanded：终态是否为展开。
        void endBandTransition(bool expanded);

        // isBandTransitionActive 作用：是否处于 begin 与 end 之间。
        bool isBandTransitionActive() const;

        // isExpandedLayout 作用：本体是否按展开布局排版（过渡中为终点状态）；分组行点击据此决定“切换分组”或“请求展开”。
        bool isExpandedLayout() const;

        // setContentWidth 作用：设置本体布局宽度（resize 为 (contentWidth, height())），变化时重排表头、
        //      重算子项行高并重排轨道。托管宿主改宽时会直接 setGeometry，本函数供不经宿主的场景使用。
        void setContentWidth(int contentWidth);

        // contentWidth 作用：当前布局宽度（等于 width()）。
        int contentWidth() const;

        // searchButton 作用：返回窄栏搜索按钮，供主窗口登记快捷键提示；本体不设置它的提示。
        QWidget* searchButton() const;

        // toggleButton 作用：返回开合按钮（窄栏与面板中都可见）。
        QWidget* toggleButton() const;

        // releaseFocusForRail 作用：收起前调用；焦点若在窄栏中不可见的控件上（标题、固定按钮、筛选框、条目、页面行），
        //      移到开合按钮。返回：是否移动了焦点。
        bool releaseFocusForRail();

        // focusFilter 作用：把焦点放到筛选框并全选已有文字（Ctrl+K、面板态搜索按钮使用）。
        void focusFilter();

        // clearFilter / filterText 作用：清空或读取筛选文字。
        void clearFilter();
        QString filterText() const;

        // revealSection 作用：瞬时路径（不播动画时）的分区定位：确保已构建、清除筛选、展开分区并滚到该分区顶部。
        // 入参 sectionKey：分组编号、kGlossarySectionKey 或 kAllPagesSectionKey。
        void revealSection(int sectionKey);

        // collapsedSectionKeys / setCollapsedSectionKeys 作用：读写折叠分区的稳定键（group_N / glossary / all_pages）。
        // setCollapsedSectionKeys 构建前只记录，构建后立即应用且不发保存信号；分组通道随之 setGroup。
        QStringList collapsedSectionKeys() const;
        void setCollapsedSectionKeys(const QStringList& keys);

    signals:
        // pageRequested 作用：用户选中页面条目或全部页面里的页面行，请求跳转。
        void pageRequested(const QString& dockKey, const QString& pageId);
        // menuActionRequested 作用：用户选中菜单项条目，请求展开菜单并高亮该项。
        void menuActionRequested(const QString& actionObjectName);
        // pinToggled 作用：用户点击固定按钮；pinned 为点击后的目标状态。
        void pinToggled(bool pinned);
        // toggleRequested 作用：用户点击开合按钮（替换旧的 closeRequested；浮层中即“关闭功能目录”）。
        void toggleRequested();
        // searchRequested 作用：窄栏态点击搜索按钮（= Ctrl+K）；面板态点击只聚焦筛选框，不发此信号。
        void searchRequested();
        // railSectionRequested 作用：窄栏态（isExpandedLayout 为假）点击分组行，请求展开并定位到该分区。
        void railSectionRequested(int sectionKey);
        // escapeRequested 作用：焦点在本体内按下 Esc，由外层决定收起或归还焦点。
        void escapeRequested();
        // sectionCollapseChanged 作用：用户折叠或展开了分区，外层据此保存。
        void sectionCollapseChanged();

    protected:
        // eventFilter 作用：筛选框、行按钮与表头按钮的键盘操作（ContentInput.cpp）。
        bool eventFilter(QObject* watched, QEvent* event) override;
        // changeEvent 作用：LanguageChange 先结束动画再 retranslate；FontChange 先结束动画再重算行高与表头。
        void changeEvent(QEvent* event) override;
        // resizeEvent 作用：重排表头、滚动区与轨道（ContentPresentation.cpp）；过渡中宽度固定为 Wc。
        void resizeEvent(QResizeEvent* event) override;

    private:
        // Section：一个可折叠分区。
        struct Section
        {
            int key = 0;                                 // key：分区编号（也是分组通道键）。
            FeatureNavigatorGroupRow* header = nullptr;  // header：分组行（轨道子控件，构造期创建）。
            QVector<int> entryIndices;                   // entryIndices：子项在 m_entries 中的下标（全部页面区为空）。
            bool collapsed = false;                      // collapsed：用户是否折叠了此分区（逻辑状态）。
            bool containsCurrent = false;                // containsCurrent：分区是否含当前页。
            int visibleCount = 0;                        // visibleCount：本轮筛选后可见的子项数。
            int availableCount = 0;                      // availableCount：已登记且未隐藏的子项数。
        };

        // EntryItem：一条精选条目或术语及其筛选数据（全部页面行由 PageTree 管理）。
        struct EntryItem
        {
            QPointer<FeatureNavigatorEntryButton> button; // button：条目/术语行。
            int sectionIndex = -1;  // sectionIndex：所属分区在 m_sections 中的下标。
            int catalogIndex = -1;  // catalogIndex：精选表下标，术语为 -1。
            int glossaryIndex = -1; // glossaryIndex：术语表下标，精选条目为 -1。
            QString dockKey;        // dockKey：跳转目标 Dock 键。
            QString pageId;         // pageId：跳转目标页 id，菜单项为动作 objectName。
            QString pathText;       // pathText：页面完整路径（来自快照）。
            bool menuEntry = false; // menuEntry：是否为标题栏菜单项。
            bool available = true;  // available：页面是否已登记且可见。
            bool current = false;   // current：是否当前页（引导线强调段）。
            bool visible = false;   // visible：本轮筛选后是否逻辑可见。
            QString haystack;       // haystack：筛选用的小写文本。
        };

        // ======== FeatureNavigatorContent.cpp：构造与数据模型 ========

        // createHeaderControls 作用：构造期建开合、标题、固定、搜索按钮与筛选框、滚动区、轨道、空提示，并连接点击。
        void createHeaderControls();
        // createSection 作用：新建分区与分组行（图标 sectionIconPath，点击 → handleGroupRowClicked），返回下标。
        int createSection(int key);
        // createEntry 作用：在分区里新建条目或术语行（父控件为轨道，安装事件过滤），返回 m_entries 下标。
        // 入参 sectionIndex：分区下标；termEntry：true 建 Kind::Term，false 建 Kind::Entry。
        int createEntry(int sectionIndex, bool termEntry);
        // buildCatalogEntries / buildGlossaryEntries 作用：ensureBuilt 中建精选条目 / 术语条目。
        void buildCatalogEntries();
        void buildGlossaryEntries();
        // refreshEntryTexts 作用：按当前语言与快照刷新一条条目的文字、标签、提示（路径/说明/标签/当前不可用）、
        //      无障碍描述与筛选文本。
        void refreshEntryTexts(EntryItem& item);
        // refreshSectionTexts 作用：刷新分组行名称、面板提示、计数与无障碍描述（“%1 项”）。
        void refreshSectionTexts(Section& section);
        // updateCurrentSections 作用：按 m_records 计算每个分区 containsCurrent 与条目 current（未构建时也执行）。
        void updateCurrentSections();
        // ensurePageTreeReady 作用：全部页面分区展开或参与筛选时，把快照交给 PageTree 并建好 Dock 节点。
        void ensurePageTreeReady();
        // setSectionCollapsed 作用：设置分区折叠状态；p == 1、本体可见、ShouldAnimateUiTransitions() 时
        //      animateGroup(key, collapsed ? 0 : 1, kGroupMs)，否则 setGroup；随后 applyFilter；notify 为真时发保存信号。
        void setSectionCollapsed(int sectionIndex, bool collapsed, bool notify);
        // applyFilter 作用：按筛选文字与折叠状态决定子项、分区与空提示的逻辑可见性和计数，
        //      切换条目说明行，交给 PageTree 筛选，同步轨道数据并重排（筛选变化不播动画）。
        void applyFilter();
        // syncTrackSections 作用：由 m_sections、m_entries 与 PageTree 生成轨道分区数据并 setSections。
        void syncTrackSections();
        // refreshChildHeights 作用：按当前布局宽度重算条目、术语行高（轨道子项 height）。
        void refreshChildHeights();
        // sectionOpenness 作用：轨道 openness 回调：筛选生效时参与筛选的分区为 1（折叠的“全部页面”除外）；
        //      否则取引擎分组通道，回退为逻辑状态（分区：collapsed ? 0 : 1；Dock 节点：PageTree 展开状态）。入参 key：通道键。
        qreal sectionOpenness(int key) const;
        // canAnimateGroups 作用：分组动画条件：引擎存在、当前色带为 1、本体可见、ShouldAnimateUiTransitions()。
        bool canAnimateGroups() const;
        // activateEntry 作用：按按钮反查登记项，菜单项发 menuActionRequested，页面项发 pageRequested（参数先拷贝）。
        void activateEntry(const FeatureNavigatorEntryButton* button);
        // handlePageTreePage 作用：PageTree 页面行回调，发 pageRequested。
        void handlePageTreePage(const QString& dockKey, const QString& pageId);
        // handleDockToggled 作用：Dock 节点展开/收起后：按 canAnimateGroups 播放或直接设定 1000+ 通道，
        //      同步轨道数据并重排。入参 dockIndex：Dock 序号；expanded：新状态。
        void handleDockToggled(int dockIndex, bool expanded);
        // installRow 作用：新行统一处理：安装本体事件过滤，可见时 PrepareWidgetThemeBindingsForShow。
        void installRow(QAbstractButton* row);
        // sectionIndexForKey / sectionIndexForRow 作用：分区编号 / 分组行对应的 m_sections 下标，找不到返回 -1。
        int sectionIndexForKey(int key) const;
        int sectionIndexForRow(const QWidget* row) const;
        // isFiltering 作用：筛选框是否有内容（去空白后）。
        bool isFiltering() const;
        // isFilterActive 作用：筛选是否生效：已构建、筛选框有内容，且不是静止窄栏（展开布局或过渡中）。
        //      静止窄栏总是列出全部分组图标，筛选文字保留，下次展开（含 Ctrl+K 全选）时重新生效。
        bool isFilterActive() const;
        // sectionKeyText / sectionTitleText / sectionIconPath 作用：分区编号对应的稳定保存键 / 标题（当前语言）/ 图标路径。
        static QString sectionKeyText(int key);
        static QString sectionTitleText(int key);
        static QString sectionIconPath(int key);

        // ======== FeatureNavigatorContentInput.cpp：键盘与点击路由 ========

        // handleGroupRowClicked 作用：分组行点击：isExpandedLayout 为真时切换该分区折叠（notify），
        //      否则发 railSectionRequested(key)。
        void handleGroupRowClicked(int sectionKey);
        // handleFilterKey 作用：筛选框按键：Enter 打开第一条可见子项，↓ 进入第一条子项。返回：是否已处理。
        bool handleFilterKey(int key);
        // handleChildRowKey 作用：子项/页面行按键：Enter 打开，↑↓ 在子项间移动（最上方回筛选框），← 到所属上级行。
        bool handleChildRowKey(QAbstractButton* row, int key);
        // handleGroupRowKey 作用：面板态分组行/Dock 节点行按键：←/→ 收起/展开，Enter 切换，↑↓ 按 displayOrder 移动。
        bool handleGroupRowKey(FeatureNavigatorGroupRow* row, int key);
        // handleRailKey 作用：窄栏态按键：↑↓ 在开合、搜索与分组图标间移动，Enter 等同点击。
        bool handleRailKey(QAbstractButton* row, int key);
        // focusRow 作用：把焦点移到行（Qt::TabFocusReason）并滚动到可见（上下留 8）。
        void focusRow(QAbstractButton* row);

        // ======== FeatureNavigatorContentPresentation.cpp：表头、过渡与提示 ========

        // layoutHeader 作用：按当前宽度排表头两行（几何见文件头），筛选框高沿用 StyleSearchField。
        void layoutHeader();
        // scrollAreaTop 作用：scrollTop = 42 + max(32, 筛选框高) + 8（默认字号为 82）。
        int scrollAreaTop() const;
        // layoutScrollArea 作用：滚动区几何 (0, scrollTop, 宽, 高 − scrollTop − 6)。
        void layoutScrollArea();
        // setPanelControlsVisible 作用：显示/隐藏面板专属控件（标题、固定按钮、筛选框）；隐藏前若焦点在其中则交给开合按钮。
        void setPanelControlsVisible(bool visible);
        // applyPresentationHints 作用：按 m_presentation 设置开合按钮提示/无障碍名、分组行 setRailPresentation。
        //      不触碰搜索按钮提示（由快捷键登记拥有）。
        void applyPresentationHints();
        // currentBand 作用：过渡中取引擎色带值，静止时取 m_expandedLayout ? 1 : 0。
        qreal currentBand() const;
        // trackLayoutWidth / trackViewportHeight 作用：轨道布局宽度（视口宽，悬浮滚动条不占宽时等于 Wc）/ 视口高度 Hv。
        int trackLayoutWidth() const;
        int trackViewportHeight() const;
        // trackFrame 作用：构造一份轨道输入。入参 band：色带进度；minimumHeight：轨道最小高度（过渡中 s + Hv）。
        FeatureNavigatorTrackFrame trackFrame(qreal band, int minimumHeight) const;
        // applyBandFrame 作用：按 band 重排轨道，过渡中同时设滚动值 s(p)；applyMotionFrame 与 endBandTransition 共用。
        void applyBandFrame(qreal band);
        // relayoutTrack 作用：静止时（数据、筛选、宽度变化后）按 currentBand 重排轨道，不改滚动值。
        void relayoutTrack();
        // computeScrollTarget 作用：按终态布局求 s_to：展开且有 revealSectionKey → clamp(该组 rowTop − 4, 0, 最大)；
        //      展开无定位 → 当前条目在终态视口外时 clamp(当前条目 top − Hv/3, 0, 最大)，否则 0；收起 → 0。
        int computeScrollTarget(bool expanding, int revealSectionKey) const;

        // ---- 表头与滚动区控件 ----
        QToolButton* m_toggleButton = nullptr;   // m_toggleButton：开合按钮（图标列第 1 行，process_list.svg）。
        QLabel* m_titleLabel = nullptr;          // m_titleLabel：面板标题“功能目录”（面板专属）。
        QToolButton* m_pinButton = nullptr;      // m_pinButton：固定/取消固定开关（面板专属）。
        QToolButton* m_searchButton = nullptr;   // m_searchButton：搜索按钮（图标列第 2 行，codeeditor_find.svg）。
        QLineEdit* m_filterEdit = nullptr;       // m_filterEdit：筛选框（面板专属）。
        QScrollArea* m_scrollArea = nullptr;     // m_scrollArea：唯一的纵向滚动区（透明、无框、widgetResizable=false）。
        FeatureNavigatorTrack* m_track = nullptr; // m_track：绝对定位轨道（滚动区的 widget）。
        QLabel* m_emptyLabel = nullptr;          // m_emptyLabel：筛选无结果提示（轨道子控件）。

        // ---- 数据模型 ----
        QVector<Section> m_sections;                       // m_sections：全部分区（8 组、术语、全部页面，显示顺序）。
        QVector<EntryItem> m_entries;                      // m_entries：全部条目与术语（构建顺序即显示顺序）。
        QVector<FeatureCatalogPageRecord> m_records;       // m_records：最近一次页面快照。
        QStringList m_pendingCollapsedKeys;                // m_pendingCollapsedKeys：构建前收到的折叠状态。
        std::unique_ptr<FeatureNavigatorPageTree> m_pageTree; // m_pageTree：全部页面树（行父控件为轨道）。
        QPointer<FeatureNavigatorMotion> m_motion;         // m_motion：借用的动画引擎（不拥有）。

        // ---- 呈现与过渡状态 ----
        Presentation m_presentation = Presentation::Rail;     // m_presentation：逻辑呈现。
        Presentation m_hintsPresentation = Presentation::Rail; // m_hintsPresentation：上次设置提示时的呈现。
        bool m_hintsApplied = false;          // m_hintsApplied：提示是否已按某个呈现设置过（首次必设）。
        bool m_hasRecords = false;            // m_hasRecords：是否已收到过页面快照（未收到前不隐藏条目）。
        bool m_pageTreeStale = true;          // m_pageTreeStale：最近一次快照是否尚未交给 PageTree（逐键筛选不重复比较签名）。
        bool m_built = false;                 // m_built：条目与术语是否已构建。
        bool m_pinned = false;                // m_pinned：用户偏好是否为固定。
        bool m_expandedLayout = false;        // m_expandedLayout：是否按展开布局排版（过渡中为终点状态）。
        bool m_transitionActive = false;      // m_transitionActive：是否处于 beginBandTransition 与 endBandTransition 之间。
        bool m_panelControlsVisible = false;  // m_panelControlsVisible：面板专属控件当前是否显示。
        bool m_applyingFrame = false;         // m_applyingFrame：正在应用一帧（重入保护）。
        int m_transitionWidth = 0;            // m_transitionWidth：本次过渡的 Wc。
        // 滚动插值 s(p) = lerp(m_railScroll, m_panelScroll, u(p))，对 p 对称，中途反向无需重算：
        // 展开：m_railScroll = 开始时滚动值（s_from），m_panelScroll = computeScrollTarget(true, key)（s_to）；
        // 收起：m_panelScroll = 开始时滚动值，m_railScroll = 0。
        int m_railScroll = 0;                 // m_railScroll：p = 0 端（窄栏）的滚动值。
        int m_panelScroll = 0;                // m_panelScroll：p = 1 端（展开）的滚动值。
        int m_revealSectionKey = -1;          // m_revealSectionKey：本次过渡要定位的分区编号，-1 表示不定位。
        int m_heightsWidth = -1;              // m_heightsWidth：子项行高对应的布局宽度，-1 表示需重算。
    };
}
