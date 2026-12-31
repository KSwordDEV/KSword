#pragma once

#include "StoredEvidence.h"

#include <commctrl.h> // 根节点使用 Win32 TreeView 的 HTREEITEM，显式声明头文件依赖。
#include <array>
#include <utility>

namespace Ksword::Features::BehaviorAnalysis {

// 关系图节点的类型，决定画布上的颜色与图例。
enum class RelationNodeKind {
    Group,   // 分组（树根、关联对的父项、页面追加的“行为规则”分组）。
    Process, // 进程或线程对象（创建者、新进程、来源进程、回调注册者等）。
    Record,  // 一条记录（API 调用、原生执行、网络记录、落地文件）。
    RuleHit  // 页面追加的行为规则命中。
};

// ClassifyRelationNode 按关系树节点保存的 lParam 判断节点类型。
// 调用方式：ClassifyRelationNode(item.lParam)；只看编码，不读取节点文字或快照。
// 页面追加的“行为规则”分组（负值）与命中叶（-1000000 以下）也能识别。
RelationNodeKind ClassifyRelationNode(LPARAM value);

// 原生底部候选树只消费已核验快照；不读取归档，不访问目标进程。
class ApiTransferCandidateTree final {
public:
    // parent 为现有工作台宿主，id 是 WM_NOTIFY 固定身份；无返回值，调用方用 hwnd 检查创建结果。
    void Create(HWND parent, int id);
    // 输入后台已提交的证据及范围是否相同；同步复制有界双方并更新树，无返回值。
    void Publish(const SegmentEvidence* evidence, bool sameScope);
    // 双击或 Enter 时读取当前叶项并返回只读原包；非叶项返回空，由调用方展开或折叠。
    const EvidenceRecord* Activate() const;
    // 无输入，返回当前原生执行叶的规范来源；API 叶及分类根返回空。
    const Ksword::Evidence::ApiNativeExecutionCandidate<EvidenceRecord>* Execution() const;
    // 无输入；仅独立历史叶返回原观察，API候选和状态根返回空。
    const Ksword::Evidence::NativeExecutionHistoryEntry* History() const;
    // 当前文件叶返回同sample已核验元数据；父项和其它角色保持空。
    const Ksword::BehaviorAnalysis::FileArtifact* File() const;
    // 文件落地下按强进程实例分组的父节点返回PID/创建代次；不把文件叶或未知身份猜成进程。
    std::optional<std::pair<std::uint32_t, std::uint64_t>> FileSourceProcess() const;
    // 普通来源节点的代表原包；无传播请求也可选择，创建代次缺失仍只读。
    const EvidenceRecord* Source() const;
    // 返回父页面拥有的控件句柄，供布局及 WM_NOTIFY 处理使用；调用方不单独销毁。
    HWND hwnd() const noexcept { return hwnd_; }

private:
    struct Candidate {
        EvidenceRecord write; // 当前候选的真实写入原行。
        EvidenceRecord request; // 线程创建、APC、上下文、范围或恢复请求返回原行。
        int kind = 0; // 0..2原来源、3..6原执行、9线程恢复、14 AACR1、15 AACB1；旧根稳定。
        std::wstring title; // 后台已提交的候选身份摘要，只用于展示。
        std::optional<Ksword::Evidence::ApiNativeExecutionCandidate<EvidenceRecord>> execution; // 执行分支的独立来源及原生坐标。
        std::string sourceIdentity; // 双方完整EvidenceRef的无损键；执行分支保留规范引用及真实SHA。
        std::string writeSha256; // 普通候选写入方已核验raw前缀摘要，不借用请求或native摘要。
        std::string requestSha256; // 普通候选请求方独立摘要，缺失时禁止跨读取复用及恢复。
    };
    HWND hwnd_ = nullptr; // 页面拥有的原生 TreeView，随父窗口销毁。
    std::vector<Candidate> candidates_; // 最多512对API来源候选和512个执行候选，自持有来源防止快照更换悬空。
    std::vector<Ksword::Evidence::NativeExecutionHistoryEntry> history_; // 最近512条独立历史，按原来源恢复选择。
    std::vector<EvidenceRecord> networkRecords_; // 最近512条已核验网络行，自持有来源供现有详情路径消费。
    std::uint32_t networkStreamKind_ = 0; // 当前网络树的 raw stream 编号，和来源 lane 一起组成恢复身份。
    std::vector<Ksword::BehaviorAnalysis::FileArtifact> files_; // 文件证据独立角色，不授予进程/线程实时控制资格。
    std::vector<std::pair<std::uint32_t, std::uint64_t>> fileSourceProcesses_; // 文件树强进程父节点，仅用于复用现有对象菜单。
    std::vector<EvidenceRecord> sources_; // 当前已采窗口按PID/创建代次合并的普通来源，不绘传播关系。
    std::vector<EvidenceRecord> processCreates_; // 同包APC1原行独立自持，不进入五类执行候选。
    std::vector<EvidenceRecord> callbackEntries_; // 当前窗口AACB1原观察；无native也保留注册者/entry两套身份。
    std::array<bool, 17> rootPresence_{}; // -16为AACB1候选，-17为原观察；既有根值不变。
    std::vector<HTREEITEM> ownedRoots_; // 仅记录本发布者的根句柄，外部行为组仍由原页面重建。
};

} // namespace Ksword::Features::BehaviorAnalysis
