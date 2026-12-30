#pragma once

// ============================================================
// IrpBuilderCatalog.h
// 作用：
// 1) IRP 构造页的静态目录：请求类型、子操作、信息类别、位标志、处理方式、常用操作预设；
// 2) 唯一的“字段适用性表”：同一张表既决定参数行是否显示，也决定提交时读取哪些字段，
//    避免界面隐藏了字段、提交却仍把残留值发下去；
// 3) 与 R0 侧一致的写入/危险请求判定，供确认项显隐与提交前检查共用。
//
// 调用方式：
//   ks::file::irp::IrpFieldContext context{ major, minor, disposition };
//   const bool show = ks::file::irp::fieldApplies(ks::file::irp::IrpField::OutputBytes, context);
//   combo->setOptions(ks::file::irp::minorOptions(major));
//
// 约定：选项名称与说明都是中文源文，由共享控件按当前语言渲染。
// ============================================================

#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"

#include <QList>
#include <QString>
#include <QtGlobal>

namespace ks::file::irp
{
    // ---------- 主功能码数值（与 WDK IRP_MJ_* 一一对应） ----------
    constexpr int kMajorCreate = 0;                 // IRP_MJ_CREATE
    constexpr int kMajorCreateNamedPipe = 1;        // IRP_MJ_CREATE_NAMED_PIPE
    constexpr int kMajorClose = 2;                  // IRP_MJ_CLOSE
    constexpr int kMajorRead = 3;                   // IRP_MJ_READ
    constexpr int kMajorWrite = 4;                  // IRP_MJ_WRITE
    constexpr int kMajorQueryInformation = 5;       // IRP_MJ_QUERY_INFORMATION
    constexpr int kMajorSetInformation = 6;         // IRP_MJ_SET_INFORMATION
    constexpr int kMajorQueryEa = 7;                // IRP_MJ_QUERY_EA
    constexpr int kMajorSetEa = 8;                  // IRP_MJ_SET_EA
    constexpr int kMajorFlushBuffers = 9;           // IRP_MJ_FLUSH_BUFFERS
    constexpr int kMajorQueryVolume = 10;           // IRP_MJ_QUERY_VOLUME_INFORMATION
    constexpr int kMajorSetVolume = 11;             // IRP_MJ_SET_VOLUME_INFORMATION
    constexpr int kMajorDirectoryControl = 12;      // IRP_MJ_DIRECTORY_CONTROL
    constexpr int kMajorFileSystemControl = 13;     // IRP_MJ_FILE_SYSTEM_CONTROL
    constexpr int kMajorDeviceControl = 14;         // IRP_MJ_DEVICE_CONTROL
    constexpr int kMajorInternalDeviceControl = 15; // IRP_MJ_INTERNAL_DEVICE_CONTROL
    constexpr int kMajorShutdown = 16;              // IRP_MJ_SHUTDOWN
    constexpr int kMajorLockControl = 17;           // IRP_MJ_LOCK_CONTROL
    constexpr int kMajorCleanup = 18;               // IRP_MJ_CLEANUP
    constexpr int kMajorCreateMailslot = 19;        // IRP_MJ_CREATE_MAILSLOT
    constexpr int kMajorQuerySecurity = 20;         // IRP_MJ_QUERY_SECURITY
    constexpr int kMajorSetSecurity = 21;           // IRP_MJ_SET_SECURITY
    constexpr int kMajorPower = 22;                 // IRP_MJ_POWER
    constexpr int kMajorSystemControl = 23;         // IRP_MJ_SYSTEM_CONTROL
    constexpr int kMajorDeviceChange = 24;          // IRP_MJ_DEVICE_CHANGE
    constexpr int kMajorQueryQuota = 25;            // IRP_MJ_QUERY_QUOTA
    constexpr int kMajorSetQuota = 26;              // IRP_MJ_SET_QUOTA
    constexpr int kMajorPnp = 27;                   // IRP_MJ_PNP
    constexpr int kMajorCount = 28;                 // 主功能码总数，合法范围 0..27。

    // ---------- 子操作与打开阶段的关键数值 ----------
    constexpr qint64 kMinorQueryDirectory = 1;                    // IRP_MN_QUERY_DIRECTORY。
    constexpr quint32 kCreateOptionDirectoryFile = 0x00000001u;   // FILE_DIRECTORY_FILE。
    constexpr quint32 kCreateOptionNonDirectoryFile = 0x00000040u;// FILE_NON_DIRECTORY_FILE。
    constexpr quint32 kCreateOptionDeleteOnClose = 0x00001000u;   // FILE_DELETE_ON_CLOSE。
    constexpr quint32 kCreateOptionOpenReparsePoint = 0x00200000u;// FILE_OPEN_REPARSE_POINT。
    constexpr qint64 kDispositionOpen = 1;                        // FILE_OPEN：打开已有。
    constexpr quint32 kMaxOutputBytes = 256u * 1024u;             // 输出缓冲上限（与协议头一致）。
    constexpr int kMaxTimeoutMs = 60000;                          // 等待上限（与协议头一致）。
    constexpr int kDefaultTimeoutMs = 10000;                      // R0 默认等待时间。

    // IrpField：页面上随请求类型变化的字段。目标路径、栈层、请求类型、打开参数与超时始终适用，
    // 不在此列；这里只登记“只有部分请求才会读取”的字段。
    enum class IrpField
    {
        MinorFunction,       // 子操作（带 IRP_MN_* 的请求，以及 FSCTL/IOCTL/内部 IOCTL 控制类请求才显示）。
        CreateOnly,          // 只执行打开阶段（打开类请求本身就只有打开阶段）。
        FileAttributes,      // 新建文件属性（只在新建/覆盖时生效）。
        QueryFileClass,      // QUERY_INFORMATION 的 FILE_INFORMATION_CLASS。
        SetFileClass,        // SET_INFORMATION 的可设置信息类别。
        QueryFsClass,        // QUERY_VOLUME_INFORMATION 的 FS_INFORMATION_CLASS。
        SetFsClass,          // SET_VOLUME_INFORMATION 的可设置卷信息类别。
        DirectoryClass,      // DIRECTORY_CONTROL 查询目录时的目录信息类别。
        CompletionFilter,    // DIRECTORY_CONTROL 监视变化时的 CompletionFilter 位。
        PowerState,          // POWER 请求的目标系统电源状态。
        ControlCode,         // FSCTL / IOCTL 控制码。
        SecurityInformation, // QUERY/SET_SECURITY 的 SECURITY_INFORMATION 位。
        ByteOffset,          // READ/WRITE/LOCK_CONTROL 的起始偏移。
        LockLength,          // LOCK_CONTROL 的字节数。
        LockKey,             // READ/WRITE/LOCK_CONTROL 的锁键值。
        Pattern,             // 查询目录的名称筛选。
        RestartScan,         // 查询目录时从第一项重新列举（SL_RESTART_SCAN）。
        SingleEntry,         // 查询目录时每次只返回一项（SL_RETURN_SINGLE_ENTRY）。
        WatchTree,           // 监视变化时同时监视子目录（SL_WATCH_TREE，与 SL_RESTART_SCAN 同一位）。
        OutputBytes,         // 接收返回数据的缓冲大小。
        InputData            // 随请求发送的数据。
    };

    // IrpFieldContext：判断字段是否适用所需的当前选择。
    struct IrpFieldContext
    {
        int major = kMajorCreate;              // major：当前请求类型（IRP_MJ_*）。
        qint64 minor = 0;                      // minor：当前子操作（不适用时为 0）。
        qint64 disposition = kDispositionOpen; // disposition：当前“存在时的处理”取值。
    };

    // fieldApplies：唯一的字段适用性表。
    // 输入：field 字段；context 当前请求类型、子操作与处理方式。
    // 输出：true 表示该字段对当前请求有意义——页面显示它，提交时读取它；false 时隐藏且按 0/空发送。
    bool fieldApplies(IrpField field, const IrpFieldContext& context);

    // majorIsCreateLike：打开类请求（CREATE / NAMED_PIPE / MAILSLOT），只执行打开阶段。
    bool majorIsCreateLike(int major);
    // majorIsWriteLike：与 R0 KswordArkFileIrpMajorIsWriteLike 同一判定，会改变磁盘或设备状态。
    bool majorIsWriteLike(int major);
    // majorIsDangerous：与 R0 KswordArkFileIrpMajorIsDangerous 同一判定，需额外允许电源/PnP 类请求。
    bool majorIsDangerous(int major);
    // createStageMutates：打开阶段本身是否会改动磁盘（新建/覆盖类处理方式或关闭后删除）。
    // 输入：disposition 处理方式；createOptions 打开选项位。与 R0 KswordArkFileIrpRequestHasWriteSemantics 一致。
    bool createStageMutates(qint64 disposition, quint32 createOptions);
    // requiresConfirmation：发送前是否必须勾选“确认修改磁盘或设备”。
    bool requiresConfirmation(int major, qint64 disposition, quint32 createOptions);

    // majorWdkName：返回 IRP_MJ_* 常量名；越界返回空串。
    QString majorWdkName(int major);
    // majorOptionGroups：按“打开 / 读取与查询 / 修改 / 控制 / 收尾 / 系统”分组的请求类型选项，
    // 页面在组与组之间插入分隔线。写入与危险请求带风险标记。
    QList<QList<ks::ui::EnumValueOption>> majorOptionGroups();

    // minorOptions：某个请求类型的子操作选项；没有子操作的请求返回空列表。
    QList<ks::ui::EnumValueOption> minorOptions(int major);
    // defaultMinor：切换到该请求类型时默认选中的子操作（电源/PnP 默认选只查询的子操作）。
    qint64 defaultMinor(int major);
    // defaultOutputBytes：切换到该请求类型、且输出缓冲为 0 时填入的默认大小；0 表示不填。
    quint32 defaultOutputBytes(int major);

    // 信息类别选项：查询/设置文件信息、查询/设置卷信息、目录信息、系统电源状态。
    QList<ks::ui::EnumValueOption> queryFileClassOptions();
    QList<ks::ui::EnumValueOption> setFileClassOptions();
    QList<ks::ui::EnumValueOption> queryFsClassOptions();
    QList<ks::ui::EnumValueOption> setFsClassOptions();
    QList<ks::ui::EnumValueOption> directoryClassOptions();
    QList<ks::ui::EnumValueOption> powerStateOptions();
    // 各信息类别的默认值：设置类默认选可设置的类别（修复原先默认 FileAllInformation 只能查询的问题）。
    constexpr qint64 kDefaultQueryFileClass = 18;   // FileAllInformation。
    constexpr qint64 kDefaultSetFileClass = 4;      // FileBasicInformation。
    constexpr qint64 kDefaultQueryFsClass = 5;      // FileFsAttributeInformation。
    constexpr qint64 kDefaultSetFsClass = 2;        // FileFsLabelInformation。
    constexpr qint64 kDefaultDirectoryClass = 37;   // FileIdBothDirectoryInformation。
    constexpr qint64 kDefaultPowerState = 1;        // PowerSystemWorking。
    constexpr quint32 kDefaultCompletionFilter = 0x13u; // 文件名 | 目录名 | 最后写入时间。

    // dispositionOptions：“存在时的处理”选项；会修改磁盘的取值带风险标记。
    QList<ks::ui::EnumValueOption> dispositionOptions();
    // dispositionShortName：处理方式的简短中文源文，用于折叠摘要；未知取值返回空串。
    QString dispositionShortName(qint64 disposition);
    // layerOptions：目标栈层选项，数值为 KSWORD_ARK_FILE_IRP_LAYER_*。
    QList<ks::ui::EnumValueOption> layerOptions();

    // 位标志选项：申请的权限、共享方式、打开选项、新建属性、安全信息、监视的变化。
    QList<ks::ui::FlagMaskOption> desiredAccessFlags();
    QList<ks::ui::FlagMaskOption> shareAccessFlags();
    QList<ks::ui::FlagMaskOption> createOptionFlags();
    QList<ks::ui::FlagMaskOption> fileAttributeFlags();
    QList<ks::ui::FlagMaskOption> securityInformationFlags();
    QList<ks::ui::FlagMaskOption> completionFilterFlags();

    // IrpPresetId：常用操作预设编号；0 表示自定义（只解除预设，不改参数）。
    enum IrpPresetId
    {
        IrpPresetCustom = 0,
        IrpPresetQueryAllInformation,
        IrpPresetRead,
        IrpPresetWrite,
        IrpPresetFlush,
        IrpPresetCreateFile,
        IrpPresetCreateDirectory,
        IrpPresetEnumerateDirectory,
        IrpPresetDeleteLegacy,
        IrpPresetDeletePosix,
        IrpPresetTruncateZero,
        IrpPresetSetNormalAttributes,
        IrpPresetQueryVolume,
        IrpPresetQuerySecurity
    };

    // IrpPreset：一个预设填入的完整参数（与原页面预设逐项一致）。未列出的字段取页面基线值。
    struct IrpPreset
    {
        int id = IrpPresetCustom;        // id：预设编号。
        QString label;                   // label：下拉框显示名称（中文源文）。
        QString description;             // description：一句说明（中文源文），显示在字段下方。
        bool risky = false;              // risky：会修改磁盘，列表中带风险标记。
        int major = kMajorCreate;        // major：请求类型。
        qint64 minor = 0;                // minor：子操作。
        quint32 desiredAccess = 0x00100080u; // desiredAccess：申请的权限（基线为读属性 | 同步）。
        qint64 disposition = kDispositionOpen; // disposition：存在时的处理。
        quint32 createOptions = kCreateOptionNonDirectoryFile | kCreateOptionOpenReparsePoint; // createOptions：打开选项（含按目录打开/打开链接本身两位）。
        qint64 informationClass = -1;    // informationClass：信息类别，-1 表示沿用该请求的默认类别。
        quint32 securityInformation = 0; // securityInformation：安全信息位。
        quint32 outputBytes = 0;         // outputBytes：输出缓冲大小。
        QString pattern;                 // pattern：目录名称筛选。
        bool restartScan = false;        // restartScan：从第一项重新列举。
        QString inputHex;                // inputHex：输入数据（十六进制文本）。
    };

    // presets：全部预设（第一项为自定义），顺序即下拉框顺序。
    const QList<IrpPreset>& presets();
    // findPreset：按编号查找预设；找不到返回 nullptr。
    const IrpPreset* findPreset(int presetId);
    // presetOptions：把预设转换为下拉框选项（数值为预设编号）。
    QList<ks::ui::EnumValueOption> presetOptions();
}
