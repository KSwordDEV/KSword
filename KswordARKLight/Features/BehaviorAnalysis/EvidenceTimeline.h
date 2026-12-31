#pragma once

#include "StoredEvidence.h"
#include "../../Core/Win32Lean.h"

namespace Ksword::Features::BehaviorAnalysis {

class EvidenceTimeline final {
public:
    struct Point {
        std::uint64_t ticks;
        std::size_t record;
        std::size_t lane;
        std::size_t group = 0; // 同一可比较时钟组；未知时间共用归档顺序组。
        int y = 0; // 分组后计算的纵坐标，跨组不使用刻度差。
    };

    bool create(HWND parent, int controlId, std::function<void(std::size_t)> select,
        std::function<void()> filterChanged = {});
    HWND hwnd() const { return hwnd_; }
    void replace(const std::vector<EvidenceRecord>& rows);
    void orderVisible(std::vector<std::size_t>& rows) const; // 只排列当前窗口的原行下标；表与瀑布共用同一时间顺序。
    void setVisible(const std::vector<std::size_t>& rows);
    void select(std::optional<std::size_t> record, bool reveal);
    bool includes(std::size_t record) const; // 原行下标查询已冻结的语义类别，不以来源代替行为。
    bool hasCategories() const { return categoryLaneCount_ != 0; }
    HWND createCategoryBar(HWND parent, int controlId); // 横排图标多选，直接修改原类别掩码。
    bool includesTime(std::size_t record) const; // 原行下标查询缓存；无范围保留全部，有范围严格同组闭区间。
    std::wstring rangeSummary() const; // 提供当前实际应用的时钟、上下限及恢复入口。
    void clearTimeRange(); // 切换结果身份时清除旧范围，不污染新采样。

private:
    static LRESULT CALLBACK WindowProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp);
    static LRESULT CALLBACK CategoryProc(HWND hwnd, UINT message, WPARAM wp, LPARAM lp);
    static LRESULT CALLBACK CategoryKey(HWND hwnd, UINT message, WPARAM wp, LPARAM lp, UINT_PTR id, DWORD_PTR data);
    void updateCategoryBar();
    void layoutCategoryBar();
    int pointY(const Point& point) const;
    int laneX(std::size_t lane, int width) const;
    std::size_t laneFor(std::uint16_t category) const;
    std::wstring laneName(std::size_t lane) const;
    void scrollTo(int offset);
    void paint(HDC dc);
    void click(int x, int y);
    void key(WPARAM keyCode);
    void timeMenu(POINT screenPoint); // 以当前选择设置同组上下限；鼠标与键盘共用。

    struct TimeGroup {
        EvidenceTime clock; // 真实时间域与时钟身份，未知组不补造。
        int top = 0; // 组标题纵坐标。
    };

    HWND hwnd_ = nullptr;
    HWND categoryBar_ = nullptr, categoryTooltip_ = nullptr;
    std::vector<std::uint16_t> buttonCategories_;
    std::vector<HWND> categoryButtons_;
    std::vector<std::wstring> categoryTips_;
    std::function<void(std::size_t)> select_;
    std::function<void()> filterChanged_; // 范围显式提交后更新原表与原瀑布。
    std::optional<std::size_t> selected_;
    std::vector<Point> points_;
    std::vector<EvidenceTime> times_; // 与原始行下标一致的拥有型时间，供选中范围冻结。
    std::vector<std::size_t> timeRanks_; // 原行下标→当前已读窗口内时间名次，不修改归档、规则或详情下标。
    std::vector<TimeGroup> groups_; // FILETIME、各 QPC 身份和不可比较组分别布局。
    std::uint64_t revision_ = 0; // 原生菜单有消息泵；结果刷新后拒绝把旧选中时间提交给新结果。
    std::optional<EvidenceTime> rangeClock_; // 当前范围的原始时钟身份，不随选择隐式变更。
    std::optional<std::uint64_t> rangeFrom_, rangeTo_; // 闭区间边界；缺失表示该端不限。
    std::vector<std::size_t> visible_;
    std::vector<std::uint16_t> categories_;
    std::vector<std::uint16_t> recordCategories_; // 同原行下标的业务类别，刷新时一次准备。
    std::vector<bool> enabled_;
    std::size_t categoryLaneCount_ = 0; // 仅业务类别，不按API／ETW／流量增加来源泳道。
    int offset_ = 0;
    short wheelRemainder_ = 0;
};

} // namespace Ksword::Features::BehaviorAnalysis
