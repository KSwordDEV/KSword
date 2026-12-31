#pragma once

#include "../../Core/Win32Lean.h"
#include "../../../KswordCLI/ApiMonitorFilterImport.h"

#include <atomic>
#include <map>
#include <memory>
#include <mutex>

namespace Ksword::Features::Monitor {

// 原WinAPIFilterRules的原生投影；实际匹配和导入均复用CLI已有实现。
struct LightApiFilterSnapshot {
    ks::cli::ImportedApiFilters rules; // 前置拒收、后置隐藏及模块中的函数例外。
    std::uint64_t revision = 0; // 阻止另一个配置窗口覆盖旧草稿。
    bool valid = true; // 原配置读失败时禁止采集及静默覆盖。
    std::wstring diagnostic; // 读取或写入失败的原始原因。
};

// 只保留一份进程内筛选快照，采集线程原子回读，磁盘修改在配置worker串行执行。
class LightApiFilterStore final {
public:
    // 首次读取固定config/winapi-filter.cfg；无文件等同旧规则的空集合。
    void Load(bool reload = false);
    // 纯值原子读取，不查询磁盘，可由UI和采集worker调用。
    std::shared_ptr<const LightApiFilterSnapshot> Read() const;
    // 校验并导入原v1/v2文件；成功后原子保存本程序的同格式配置。
    std::wstring Import(const std::wstring& path, std::uint64_t expectedRevision);
    // 保存原格式快照；修订冲突保留既有文件，返回可显示的失败原因。
    std::wstring Save(ks::cli::ImportedApiFilters rules, std::uint64_t expectedRevision, bool replaceInvalid = false);
    // 导出当前快照为原v2格式，不更改运行中的规则身份。
    std::wstring Export(const std::wstring& path) const;

private:
    mutable std::mutex writeMutex_; // 只由磁盘worker持有，UI不等待写入。
    std::atomic<std::shared_ptr<const LightApiFilterSnapshot>> snapshot_{
        std::make_shared<const LightApiFilterSnapshot>()}; // 所有页面与会话共享的不可变规则。
    bool loaded_ = false; // 首次后台读取完成后不因创建另一个配置页重复加载。
};

// 返回本进程唯一配置存储；调用本身不读盘、不创建会话。
std::shared_ptr<LightApiFilterStore> ApiMonitorLightFilters();

// 移植原applyEventRule编辑语义；输入拒收/隐藏意图，函数例外仍由CliEventFilter解释。
void EditLightApiFilterRule(ks::cli::ImportedApiFilters& rules, std::wstring module,
    std::wstring function, bool pre, bool reject);

// 原monitor INI业务选项；只搬运业务键，不导入PID/pipe/session/stop等控制身份。
std::map<std::wstring, std::wstring> LightApiDefaultOptions();
// 与Qt字段约束一致；无效原INI值抛异常，原目标和选项草稿保持不变。
void ValidateLightApiOptions(const std::map<std::wstring, std::wstring>& options);
// 只检查原六/七字段格式、整数及重复身份，不执行或匹配规则。
void ValidateLightApiFakeRules(const std::wstring& text);
std::map<std::wstring, std::wstring> ImportLightApiOptions(const std::wstring& path);
std::wstring ExportLightApiOptions(const std::wstring& path,
    const std::map<std::wstring, std::wstring>& options);

// 原生文件选择器；返回空值表示取消，文件格式保持cfg/json或原monitor INI。
std::wstring ChooseLightApiConfig(HWND owner, bool save, bool filters);

} // namespace Ksword::Features::Monitor
