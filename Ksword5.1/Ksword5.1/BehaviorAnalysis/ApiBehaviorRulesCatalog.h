#pragma once

// ============================================================
// ApiBehaviorRulesCatalog.h
// 作用：规则管理页的后台文件事务与目录模型。
// - Execute 在线程池执行读取、校验、保存、导出，唯一校验者是正式规则加载器；
// - 目录行 RuleRow 只保存显示与定位所需的值，详情在 UI 线程按当前语言现场组装；
// - CatalogModel 按需返回单元格，支持搜索过滤和表头排序，不复制业务对象。
// 调用方式：ApiBehaviorRulesManager 构造 Request 后交给 AsyncOperation，回执 Result 在 UI 线程发布。
// ============================================================

#include <QAbstractTableModel>
#include <QByteArray>
#include <QSet>
#include <QString>
#include <QStringList>
#include <QVector>

#include <functional>

namespace ks::behavior_analysis::rules_catalog
{
    inline constexpr qsizetype ProfileBytes = 4 * 1024 * 1024; // 与正式加载器一致的规则文件上限。

    // Span：条件字符串在已校验 JSON 原文中的位置（含两侧引号）。
    struct Span
    {
        qsizetype begin = 0; // 原文中字符串起点。
        qsizetype length = 0; // 字符串的 UTF-16 长度，小于 2 表示不可编辑。
    };

    // RuleRow：目录中的一条规则；配置规则与来源规则共用。
    struct RuleRow
    {
        QString key; // 配置规则为 JSON 指针；来源规则为来源规则 ID。
        QString id; // 规则 ID（详情中显示，不进表格列）。
        QString group; // 分组码：grouped / by-category / behaviorRules / sandboxRules / sandboxOriginalRules / sigma / yara-bytes。
        QString title; // 英文或原始名称。
        QString titleZh; // 中文名称，可空。
        QString summary; // 英文或原始说明。
        QString summaryZh; // 中文说明，可空。
        QString evidence; // 证据级别码，仅行为规则有值。
        QString sourceId; // 来源 ID：空为 KSword 自带，ksword-sandbox / sigma / yara-forge 等。
        QString sourceVersion; // 来源版本（commit 或日期）。
        QString author; // 原作者，来源规则才有。
        QString license; // 许可，来源规则才有。
        QString url; // 原规则链接，来源规则才有。
        QString originalTitle; // 原规则标题（来源规则原文标题）。
        QString predicate; // 条件原文：可编辑规则为谓词字符串，只读规则为原规则 JSON。
        QString technical; // 技术信息 JSON（来源元数据、准备诊断等），折叠显示。
        QString jsonPointer; // 配置规则在规则文件中的位置。
        bool editable = false; // 是否可在条件区修改。
        Span span; // 可编辑条件在原文中的精确位置。
    };

    // Action：一次文件事务的类型。
    enum class Action { Reload, Import, Validate, Apply, Export };

    // Request：提交给线程池的冻结请求，全部为值。
    struct Request
    {
        Action action = Action::Reload; // 本次请求类型。
        QString path; // 读取或导出的文件路径。
        QString profile; // 正式规则文件路径。
        QString defaultPath; // 默认规则备份路径（首次保存前自动生成）。
        QString text; // 待校验/保存/导出的完整原文。
        QByteArray baseline; // 上次读取或保存成功的正式文件原字节。
        bool baselineExists = false; // 正式文件在基线时是否存在。
        bool loadSources = false; // 是否同时读取运行时挂载的来源规则（Sigma/YARA）。
    };

    // Result：事务回执，UI 线程据此更新草稿、目录和状态。
    struct Result
    {
        QString error; // 诊断码或文件系统原文，空表示成功。
        QString text; // 处理时的完整原文。
        QByteArray bytes; // 与校验身份一致的 UTF-8 字节。
        bool exists = false; // 正式文件是否存在。
        bool readable = false; // 严格读取是否成功。
        bool valid = false; // 加载器是否校验通过。
        QVector<RuleRow> configured; // 规则文件中的全部规则（含只读的导入原规则）。
        QString presetSet; // 规则集版本。
        QString expressionProfile; // 表达式版本。
        QStringList warnings; // 加载通过但需要提醒的诊断码（例如分类规则重叠，按文件里先出现的一条处理）。
        QString hash; // 规则文件原字节 SHA-256。
        bool sourcesLoaded = false; // 本次是否读取了来源规则。
        QVector<RuleRow> sources; // 运行时挂载的来源规则，只读。
        QString sourcesError; // 来源规则包加载失败的诊断码。
        QString sourcesSha256; // 来源规则包原字节 SHA-256。
        bool defaultExists = false; // 默认规则备份是否存在。
    };

    // Execute：
    // - 作用：在线程池执行一次文件事务；Apply 前若没有默认规则备份，会先把当前正式文件复制为备份；
    // - 入参 request：冻结请求；
    // - 返回：回执值，不访问任何界面对象。
    Result Execute(const Request& request);

    // DisplayName：
    // - 作用：按当前界面语言返回规则名称（中文名称优先，其次说明，最后规则 ID）；
    // - 调用方式：只在 UI 线程调用（读取当前语言）。
    QString DisplayName(const RuleRow& row);
    // DisplaySummary：按当前语言返回说明文字；没有说明时返回空字符串。
    QString DisplaySummary(const RuleRow& row);
    // DisplaySourceName：返回来源名称（不带作者），如“KSword 沙箱规则库”“Sigma”；来源开关与停用提示使用。
    QString DisplaySourceName(const QString& sourceId);
    // DisplaySource：返回“来源”列文字，如“KSword 自带”“Sigma · 作者”。
    QString DisplaySource(const RuleRow& row);
    // DisplaySourceLong：返回详情里的来源全文：名称 · 版本 · 作者 · 许可。
    QString DisplaySourceLong(const RuleRow& row);

    // RuleSelectionState：规则选择器里一条规则的运行状态。
    enum class RuleSelectionState
    {
        Classification, // 分类规则：决定调用归到哪一类，始终运行，不能停用。
        Enabled,        // 启用。
        DisabledByRule, // 按规则 ID 停用，可以单独重新启用。
        DisabledBySource // 整个来源停用，单条不能启用，要在来源开关里启用。
    };

    // IsClassificationGroup：分组码是否属于分类规则（grouped / by-category）。
    bool IsClassificationGroup(const QString& group);

    // SelectionIds：停用这条规则时写进 disabledRules 的 ID；原规则另带统一 ID 空间的前缀写法，
    //               启用时两种写法都要移出。第一个元素是停用时写入的 ID。
    QStringList SelectionIds(const RuleRow& row);

    // SelectionState：
    // - 作用：按草稿里的停用列表判断一条规则的运行状态；
    // - 传入 row：目录行；disabledRules / disabledSources：草稿根对象上的两个停用列表；
    // - 返回：运行状态，来源停用优先于按 ID 停用。
    RuleSelectionState SelectionState(const RuleRow& row, const QSet<QString>& disabledRules, const QSet<QString>& disabledSources);

    // CatalogModel：规则目录表模型；行数据只保存原目录下标，过滤和排序只重排下标。
    class CatalogModel final : public QAbstractTableModel
    {
    public:
        using QAbstractTableModel::QAbstractTableModel;
        QVector<RuleRow> entries; // 当前范围的目录快照（隐式共享）。
        QVector<int> visible; // 过滤并排序后的原目录下标。
        QStringList headings; // 五列标题：启用、名称、分类、来源、可否编辑。
        QStringList stateTips; // 启用列四种状态的悬停释义，顺序同 RuleSelectionState；由页面按当前语言填写。
        QSet<QString> disabledRules; // 草稿里的停用规则 ID，决定启用列的勾选。
        QSet<QString> disabledSources; // 草稿里的停用来源 ID。
        // toggled：用户点了启用列的勾选框；参数为原目录下标与新状态（true 为启用）。由页面改写草稿。
        std::function<void(int entry, bool enabled)> toggled;

        // rowCount/columnCount：平面表，不产生子项。
        int rowCount(const QModelIndex& parent = {}) const override;
        int columnCount(const QModelIndex& parent = {}) const override;
        // data：DisplayRole/ToolTipRole 返回单元格文字，CheckStateRole 返回启用列勾选，UserRole 返回原目录下标。
        QVariant data(const QModelIndex& index, int role) const override;
        // flags：启用列在可切换时带 ItemIsUserCheckable；分类规则和整源停用的规则不能单条切换。
        Qt::ItemFlags flags(const QModelIndex& index) const override;
        // setData：启用列勾选变化时交给 toggled 回调，模型自己不改停用集合（等草稿改写后统一刷新）。
        bool setData(const QModelIndex& index, const QVariant& value, int role) override;
        // setSelection：换成草稿里最新的两个停用列表，只刷新启用列。
        void setSelection(const QSet<QString>& rules, const QSet<QString>& sources);
        // headerData：返回已缓存的当前语言标题。
        QVariant headerData(int section, Qt::Orientation orientation, int role) const override;
        // sort：按列文字重排可见下标，表头点击排序调用。
        void sort(int column, Qt::SortOrder order = Qt::AscendingOrder) override;
        // publish：换目录或过滤词时重建可见下标，并沿用上次排序。
        void publish(const QVector<RuleRow>& source, const QString& filter);

    private:
        // cellText：返回某行某列的显示文字，排序和显示共用。
        QString cellText(const RuleRow& row, int column) const;
        // applySort：按已记录的列和方向排序可见下标，不发重置信号。
        void applySort();
        int m_sortColumn = -1; // 当前排序列，-1 表示保持原文件顺序。
        Qt::SortOrder m_sortOrder = Qt::AscendingOrder; // 当前排序方向。
    };
}
