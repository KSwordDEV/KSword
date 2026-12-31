#pragma once

#include <QElapsedTimer>
#include <QString>
#include <QWidget>
#include <atomic>
#include <memory>

class QLabel;
class QLineEdit;
class QComboBox;
class QPoint;
class QSpinBox;
class QPushButton;
class QTabWidget;
class QTimer;
class CodeEditorWidget;
namespace ks::ui { class AsyncOperation; class InlineProgressStrip; class ProcessSelector; class StructuredFieldView; class TableActionTableView; }
namespace Ksword::BehaviorAnalysis { struct NetworkTrafficRequest; }

namespace ks::behavior_analysis {

struct NetworkTrafficView;
class NetworkTrafficPacketModel;

// 监控 → 行为分析 → 网络流量：抓取一个进程的网络报文并保存到已有项目的某次采样，或读取已保存的网络数据。
// 页面类型：参数执行页（ParameterWorkspace）+ 数据包结果表 + 报文字段详情/十六进制预览 + 采集摘要。
class NetworkTrafficPane final : public QWidget {
public:
    explicit NetworkTrafficPane(QWidget* parent);
    ~NetworkTrafficPane() override;

    // SetProject：
    // - 作用：由行为分析工作台在项目页打开项目后调用，预填项目路径并后台读取采样列表；
    // - 入参 manifestPath：项目文件夹或 project.ksaproj 路径；空字符串清空；
    // - 返回：无；正在监控时只更新输入框，不影响进行中的任务。
    void SetProject(const QString& manifestPath);

protected:
    // 语言事件只更新展示文字；不重做采集、不改参数或已发布结果。
    void changeEvent(QEvent* event) override;

private:
    // 按当前语言重写状态行、表头与动态提示。
    void retranslate();
    // 显示一条中文源文状态（会随语言切换重译）。
    void setStatus(const QString& source, bool warning);
    // 点击时校验并冻结参数，提交单个后台事务；读取不要求目标进程仍存在。
    void execute(bool capture);
    // 提交已校验的请求：启动后台事务、进度行与状态；忙时不提交。
    void submit(const Ksword::BehaviorAnalysis::NetworkTrafficRequest& request);
    // 停止进行中的监控（保存已抓到的报文）。
    void requestStop();
    // 选择已有项目文件（project.ksaproj），然后读取采样列表。
    void chooseProject();
    // 后台读取项目采样列表，保留当前选择。
    void loadSamples();
    // 按真实单任务状态与参数控制按钮资格和悬停原因。
    void updateActions();
    // 发布一次完成的结果：表格、摘要与状态行。
    void publish(const NetworkTrafficView& view);
    // 由结果生成“结论 + 逐条问题”的状态行（界面线程，已翻译）。
    QString statusFromView(const NetworkTrafficView& view, bool* warning) const;
    // 选中报文后更新字段详情与十六进制预览。
    void showSelectedPacket();
    // 数据包表右键菜单。
    void showPacketMenu(const QPoint& position);
    // 双击或菜单：读取该报文保存的全部字节。
    void readFullPacket(int row);
    // 监控进行中刷新进度条。
    void tickProgress();

    QLineEdit* m_project = nullptr;                 // 已有项目路径。
    QPushButton* m_browse = nullptr;                // 选择项目的图标按钮。
    QComboBox* m_sample = nullptr;                  // 采样下拉框（数据为采样 UUID）。
    ks::ui::ProcessSelector* m_selector = nullptr;  // 目标进程（PID + 启动时间自动带出）。
    QComboBox* m_source = nullptr;                  // 抓取方式：抓取原始报文 / 读取防火墙记录。
    QSpinBox* m_duration = nullptr;                 // 监控时长（秒，1..60）。
    QSpinBox* m_ordinal = nullptr;                  // 读取的数据段，0 为最新。
    QSpinBox* m_sequence = nullptr;                 // 读取的记录序号，0 为前 256 条预览。
    QPushButton* m_capture = nullptr;               // 开始监控。
    QPushButton* m_read = nullptr;                  // 读取已保存。
    QPushButton* m_cancel = nullptr;                // 停止监控（图标按钮）。
    QLabel* m_status = nullptr;                     // 结论在前的状态行，不清空旧结果。
    ks::ui::InlineProgressStrip* m_progress = nullptr; // 页内进度：阶段、用时与取消。
    QTimer* m_progressTimer = nullptr;              // 监控进行中刷新进度。
    QElapsedTimer m_captureClock;                   // 本次监控开始以来的用时。
    qint64 m_captureDurationMs = 0;                 // 本次监控设定的时长。
    QTabWidget* m_tabs = nullptr;                   // 数据包与采集摘要两个页签。
    ks::ui::TableActionTableView* m_packets = nullptr; // 数据包表。
    NetworkTrafficPacketModel* m_packetModel = nullptr; // 数据包表模型。
    ks::ui::StructuredFieldView* m_packetFields = nullptr; // 选中报文的字段详情。
    CodeEditorWidget* m_packetBytes = nullptr;      // 选中报文的十六进制预览。
    ks::ui::StructuredFieldView* m_summary = nullptr; // 采集与读取摘要。
    ks::ui::AsyncOperation* m_worker = nullptr;     // 单事务后台执行（监控或读取）。
    ks::ui::AsyncOperation* m_sampleWorker = nullptr; // 采样列表读取。
    std::shared_ptr<std::atomic_bool> m_cancelled;  // 本次监控的取消位，后台独立持有。
    std::shared_ptr<const NetworkTrafficView> m_lastView; // 最近一次结果，语言切换时重算状态行。
    QString m_statusSource;                         // 临时状态的中文源文；为空时状态由结果生成。
    bool m_statusWarning = false;                   // 临时状态是否为警告。
    QString m_samplesProject;                       // 最近一次读取采样列表的项目路径。
};

} // namespace ks::behavior_analysis
