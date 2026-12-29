#include "IrpBuilderCatalog.h"

// ============================================================
// IrpBuilderCatalog.cpp
// 作用：IrpBuilderCatalog.h 声明的目录数据与适用性规则的实现。
// - 所有选项文字都是中文源文，界面渲染交给 EnumValueCombo / FlagMaskEditor；
// - 写入/危险判定与 R0 file_irp_request.c 中的同名判定逐项对应，修改时两边必须同步。
// ============================================================

#include "../ArkDriverClient/ArkDriverClient.h"

#include <array>

namespace
{
    using ks::ui::EnumValueOption;
    using ks::ui::FlagMaskOption;

    // kMajorWdkNames：全部 28 个 IRP_MJ_* 常量名，下标即主功能码数值。
    const std::array<const char*, ks::file::irp::kMajorCount> kMajorWdkNames = {
        "IRP_MJ_CREATE",
        "IRP_MJ_CREATE_NAMED_PIPE",
        "IRP_MJ_CLOSE",
        "IRP_MJ_READ",
        "IRP_MJ_WRITE",
        "IRP_MJ_QUERY_INFORMATION",
        "IRP_MJ_SET_INFORMATION",
        "IRP_MJ_QUERY_EA",
        "IRP_MJ_SET_EA",
        "IRP_MJ_FLUSH_BUFFERS",
        "IRP_MJ_QUERY_VOLUME_INFORMATION",
        "IRP_MJ_SET_VOLUME_INFORMATION",
        "IRP_MJ_DIRECTORY_CONTROL",
        "IRP_MJ_FILE_SYSTEM_CONTROL",
        "IRP_MJ_DEVICE_CONTROL",
        "IRP_MJ_INTERNAL_DEVICE_CONTROL",
        "IRP_MJ_SHUTDOWN",
        "IRP_MJ_LOCK_CONTROL",
        "IRP_MJ_CLEANUP",
        "IRP_MJ_CREATE_MAILSLOT",
        "IRP_MJ_QUERY_SECURITY",
        "IRP_MJ_SET_SECURITY",
        "IRP_MJ_POWER",
        "IRP_MJ_SYSTEM_CONTROL",
        "IRP_MJ_DEVICE_CHANGE",
        "IRP_MJ_QUERY_QUOTA",
        "IRP_MJ_SET_QUOTA",
        "IRP_MJ_PNP"
    };

    // riskyMinorDescription：带风险子操作共用的一句说明（中文源文）。
    QString riskyMinorDescription()
    {
        return QStringLiteral("可能让目标驱动进入异常状态");
    }

    // option：构造一个命名取值，减少目录表里的重复样板。
    // 输入：value 数值；label/description 中文源文；risky 风险标记。输出：EnumValueOption。
    EnumValueOption option(const qint64 value, const QString& label,
        const QString& description = QString(), const bool risky = false)
    {
        EnumValueOption result;
        result.value = value;
        result.label = label;
        result.description = description;
        result.risky = risky;
        return result;
    }

    // flag：构造一个位标志选项。输入：mask 位；label 中文源文；toolTip 常写 WDK 常量名。
    FlagMaskOption flag(const quint64 mask, const QString& label, const QString& toolTip)
    {
        FlagMaskOption result;
        result.mask = mask;
        result.label = label;
        result.toolTip = toolTip;
        return result;
    }

    // majorOption：构造请求类型选项，写入与危险请求自动带风险标记。
    // 输入：major 主功能码；labelWithName 通俗名称加 WDK 常量名（中文源文）；description 一句说明。
    // 输出：EnumValueOption，数值即主功能码。
    EnumValueOption majorOption(const int major, const QString& labelWithName, const QString& description)
    {
        const bool risky = ks::file::irp::majorIsWriteLike(major) || ks::file::irp::majorIsDangerous(major);
        return option(major, labelWithName, description, risky);
    }
}

namespace ks::file::irp
{
    bool fieldApplies(const IrpField field, const IrpFieldContext& context)
    {
        // 1) 常用的请求类型判定，下面的适用性表按这些组合书写。
        const int major = context.major;
        const bool isReadWrite = (major == kMajorRead || major == kMajorWrite);
        const bool isLock = (major == kMajorLockControl);
        const bool isDirectory = (major == kMajorDirectoryControl);
        const bool isQueryDirectory = isDirectory && context.minor == kMinorQueryDirectory;
        const bool isNotifyDirectory = isDirectory && context.minor != kMinorQueryDirectory;
        const bool isControlCode = (major == kMajorFileSystemControl ||
            major == kMajorDeviceControl ||
            major == kMajorInternalDeviceControl);

        // 2) 逐字段给出适用范围；与 R0 KswordArkFileIrpFillStackLocation 读取的参数一一对应。
        switch (field)
        {
        case IrpField::MinorFunction:
            // 这些请求定义了 IRP_MN_*，或由目标驱动自行解释子操作：设备控制与内部设备控制
            // （如存储类驱动发往端口驱动的 IRP_MN_SCSI_CLASS）沿用原页面，允许手工指定。
            // 其它请求的子操作按 0 发送。R0 对所有请求都原样写入 IO_STACK_LOCATION.MinorFunction。
            return isReadWrite || major == kMajorFlushBuffers || isDirectory ||
                isControlCode || isLock || major == kMajorPower ||
                major == kMajorSystemControl || major == kMajorPnp;
        case IrpField::CreateOnly:
            // 打开类请求本身只执行打开阶段，“只执行打开”对它们没有意义。
            return !majorIsCreateLike(major);
        case IrpField::FileAttributes:
            // R0 把 0 当作 FILE_OPEN；只有新建或覆盖时属性才会写入新文件。
            return context.disposition != 0 && context.disposition != kDispositionOpen;
        case IrpField::QueryFileClass:
            return major == kMajorQueryInformation;
        case IrpField::SetFileClass:
            return major == kMajorSetInformation;
        case IrpField::QueryFsClass:
            return major == kMajorQueryVolume;
        case IrpField::SetFsClass:
            return major == kMajorSetVolume;
        case IrpField::DirectoryClass:
            return isQueryDirectory;
        case IrpField::CompletionFilter:
            // R0 对非查询目录的子操作一律按监视变化填写 CompletionFilter。
            return isNotifyDirectory;
        case IrpField::PowerState:
            return major == kMajorPower;
        case IrpField::ControlCode:
            return isControlCode;
        case IrpField::SecurityInformation:
            return major == kMajorQuerySecurity || major == kMajorSetSecurity;
        case IrpField::ByteOffset:
        case IrpField::LockKey:
            return isReadWrite || isLock;
        case IrpField::LockLength:
            return isLock;
        case IrpField::Pattern:
        case IrpField::RestartScan:
        case IrpField::SingleEntry:
            return isQueryDirectory;
        case IrpField::WatchTree:
            return isNotifyDirectory;
        case IrpField::OutputBytes:
            // 写入与 SET_* 不接收返回数据：R0 按“输入与输出较大者”定长度，填了输出会把写入补零变长。
            return major == kMajorRead || major == kMajorQueryInformation ||
                major == kMajorQueryEa || major == kMajorQueryVolume || isDirectory ||
                isControlCode || major == kMajorQuerySecurity || major == kMajorQueryQuota;
        case IrpField::InputData:
            // 只有真正发送数据的请求才读取输入；QUERY_EA 的 EaList 与 QUERY_QUOTA 的 SidList R0 未接入。
            return major == kMajorWrite || major == kMajorSetInformation ||
                major == kMajorSetEa || major == kMajorSetVolume || isControlCode ||
                major == kMajorSetSecurity || major == kMajorSetQuota;
        }
        return false;
    }

    bool majorIsCreateLike(const int major)
    {
        return major == kMajorCreate || major == kMajorCreateNamedPipe || major == kMajorCreateMailslot;
    }

    bool majorIsWriteLike(const int major)
    {
        // 与 R0 KswordArkFileIrpMajorIsWriteLike 保持同一集合。
        switch (major)
        {
        case kMajorCreate:
        case kMajorCreateNamedPipe:
        case kMajorWrite:
        case kMajorSetInformation:
        case kMajorSetEa:
        case kMajorSetVolume:
        case kMajorFileSystemControl:
        case kMajorDeviceControl:
        case kMajorInternalDeviceControl:
        case kMajorLockControl:
        case kMajorCreateMailslot:
        case kMajorSetSecurity:
        case kMajorSetQuota:
            return true;
        default:
            return false;
        }
    }

    bool majorIsDangerous(const int major)
    {
        // 与 R0 KswordArkFileIrpMajorIsDangerous 保持同一集合。
        switch (major)
        {
        case kMajorShutdown:
        case kMajorPower:
        case kMajorSystemControl:
        case kMajorDeviceChange:
        case kMajorPnp:
            return true;
        default:
            return false;
        }
    }

    bool createStageMutates(const qint64 disposition, const quint32 createOptions)
    {
        // FILE_CREATE(2) 到 FILE_OVERWRITE_IF(5) 会新建或覆盖目标；关闭后删除同样修改磁盘。
        const bool mutatingDisposition = disposition >= 2 && disposition <= 5;
        const bool deleteOnClose = (createOptions & kCreateOptionDeleteOnClose) != 0u;
        return mutatingDisposition || deleteOnClose;
    }

    bool requiresConfirmation(const int major, const qint64 disposition, const quint32 createOptions)
    {
        return majorIsWriteLike(major) || majorIsDangerous(major) ||
            createStageMutates(disposition, createOptions);
    }

    QString majorWdkName(const int major)
    {
        if (major < 0 || major >= kMajorCount)
        {
            return QString();
        }
        return QString::fromLatin1(kMajorWdkNames[static_cast<std::size_t>(major)]);
    }

    QList<QList<EnumValueOption>> majorOptionGroups()
    {
        QList<QList<EnumValueOption>> groups;

        // 1) 打开类：只执行打开阶段，可能创建对象。
        groups.append(QList<EnumValueOption>{
            majorOption(kMajorCreate, QStringLiteral("打开或创建 · IRP_MJ_CREATE"),
                QStringLiteral("只执行打开阶段，可新建或覆盖目标")),
            majorOption(kMajorCreateNamedPipe, QStringLiteral("创建命名管道 · IRP_MJ_CREATE_NAMED_PIPE"),
                QStringLiteral("按命名管道方式打开，可能创建对象")),
            majorOption(kMajorCreateMailslot, QStringLiteral("创建邮槽 · IRP_MJ_CREATE_MAILSLOT"),
                QStringLiteral("按邮槽方式打开，可能创建对象")) });

        // 2) 读取与查询：不修改目标内容。
        groups.append(QList<EnumValueOption>{
            majorOption(kMajorRead, QStringLiteral("读取数据 · IRP_MJ_READ"),
                QStringLiteral("从文件读取数据，不修改内容")),
            majorOption(kMajorQueryInformation, QStringLiteral("查询文件信息 · IRP_MJ_QUERY_INFORMATION"),
                QStringLiteral("读取时间、大小、名称等文件信息")),
            majorOption(kMajorQueryEa, QStringLiteral("查询扩展属性 · IRP_MJ_QUERY_EA"),
                QStringLiteral("读取文件的扩展属性（EA）")),
            majorOption(kMajorQueryVolume, QStringLiteral("查询卷信息 · IRP_MJ_QUERY_VOLUME_INFORMATION"),
                QStringLiteral("读取所在卷的名称、容量与文件系统")),
            majorOption(kMajorDirectoryControl, QStringLiteral("目录查询与监视 · IRP_MJ_DIRECTORY_CONTROL"),
                QStringLiteral("列出目录内容，或等待目录变化")),
            majorOption(kMajorQuerySecurity, QStringLiteral("查询安全信息 · IRP_MJ_QUERY_SECURITY"),
                QStringLiteral("读取所有者、组和访问控制列表")),
            majorOption(kMajorQueryQuota, QStringLiteral("查询配额 · IRP_MJ_QUERY_QUOTA"),
                QStringLiteral("读取卷的用户配额记录")) });

        // 3) 修改：会改变文件或卷的内容、属性或权限。
        groups.append(QList<EnumValueOption>{
            majorOption(kMajorWrite, QStringLiteral("写入数据 · IRP_MJ_WRITE"),
                QStringLiteral("把输入数据写入文件，会修改磁盘")),
            majorOption(kMajorSetInformation, QStringLiteral("设置文件信息 · IRP_MJ_SET_INFORMATION"),
                QStringLiteral("修改时间、属性、大小，或删除、重命名")),
            majorOption(kMajorSetEa, QStringLiteral("设置扩展属性 · IRP_MJ_SET_EA"),
                QStringLiteral("写入扩展属性，会修改文件")),
            majorOption(kMajorSetVolume, QStringLiteral("设置卷信息 · IRP_MJ_SET_VOLUME_INFORMATION"),
                QStringLiteral("修改卷标等卷信息，会修改磁盘")),
            majorOption(kMajorSetSecurity, QStringLiteral("设置安全信息 · IRP_MJ_SET_SECURITY"),
                QStringLiteral("写入安全描述符，会改变访问权限")),
            majorOption(kMajorSetQuota, QStringLiteral("设置配额 · IRP_MJ_SET_QUOTA"),
                QStringLiteral("修改卷的用户配额")),
            majorOption(kMajorLockControl, QStringLiteral("加锁与解锁 · IRP_MJ_LOCK_CONTROL"),
                QStringLiteral("对文件的字节范围加锁或解锁")) });

        // 4) 控制码：由控制码决定实际动作，可能修改卷或设备。
        groups.append(QList<EnumValueOption>{
            majorOption(kMajorFileSystemControl, QStringLiteral("文件系统控制 · IRP_MJ_FILE_SYSTEM_CONTROL"),
                QStringLiteral("发送 FSCTL 控制码，可能修改卷")),
            majorOption(kMajorDeviceControl, QStringLiteral("设备控制 · IRP_MJ_DEVICE_CONTROL"),
                QStringLiteral("发送 IOCTL 控制码，可能修改设备")),
            majorOption(kMajorInternalDeviceControl, QStringLiteral("内部设备控制 · IRP_MJ_INTERNAL_DEVICE_CONTROL"),
                QStringLiteral("发送内核内部控制码，可能修改设备")) });

        // 5) 收尾类：刷新、清理与关闭；R0 每次请求结束后仍会自动清理并关闭。
        groups.append(QList<EnumValueOption>{
            majorOption(kMajorFlushBuffers, QStringLiteral("刷新缓冲 · IRP_MJ_FLUSH_BUFFERS"),
                QStringLiteral("把缓存中的修改写入磁盘")),
            majorOption(kMajorCleanup, QStringLiteral("清理 · IRP_MJ_CLEANUP"),
                QStringLiteral("手动发送清理请求，随后还会自动清理一次")),
            majorOption(kMajorClose, QStringLiteral("关闭 · IRP_MJ_CLOSE"),
                QStringLiteral("手动关闭文件对象，随后的自动收尾可能异常")) });

        // 6) 系统类：正常由电源/PnP 管理器按状态机下发，需要额外允许。
        groups.append(QList<EnumValueOption>{
            majorOption(kMajorShutdown, QStringLiteral("关机通知 · IRP_MJ_SHUTDOWN"),
                QStringLiteral("通知驱动系统即将关机，可能让其停止工作")),
            majorOption(kMajorPower, QStringLiteral("电源 · IRP_MJ_POWER"),
                QStringLiteral("发送电源请求，可能让驱动异常甚至蓝屏")),
            majorOption(kMajorSystemControl, QStringLiteral("WMI 系统控制 · IRP_MJ_SYSTEM_CONTROL"),
                QStringLiteral("发送 WMI 请求，可能让驱动异常")),
            majorOption(kMajorDeviceChange, QStringLiteral("设备变更 · IRP_MJ_DEVICE_CHANGE"),
                QStringLiteral("发送设备变更通知，可能让驱动异常")),
            majorOption(kMajorPnp, QStringLiteral("即插即用 · IRP_MJ_PNP"),
                QStringLiteral("发送 PnP 请求，可能让驱动异常甚至蓝屏")) });
        return groups;
    }

    QList<EnumValueOption> minorOptions(const int major)
    {
        switch (major)
        {
        case kMajorRead:
        case kMajorWrite:
            // 读写：除普通方式外都需要缓存管理器配套的上下文，单独发送可能导致蓝屏。
            return {
                option(0x00, QStringLiteral("普通读写 · IRP_MN_NORMAL"), QStringLiteral("常规读写")),
                option(0x01, QStringLiteral("DPC 完成 · IRP_MN_DPC"), riskyMinorDescription(), true),
                option(0x02, QStringLiteral("MDL 方式 · IRP_MN_MDL"), riskyMinorDescription(), true),
                option(0x04, QStringLiteral("完成 MDL · IRP_MN_COMPLETE"), riskyMinorDescription(), true),
                option(0x08, QStringLiteral("压缩数据 · IRP_MN_COMPRESSED"), riskyMinorDescription(), true) };
        case kMajorFlushBuffers:
            return {
                option(0x00, QStringLiteral("普通刷新"), QStringLiteral("刷新数据和元数据")),
                option(0x01, QStringLiteral("刷新并清除缓存 · IRP_MN_FLUSH_AND_PURGE")),
                option(0x02, QStringLiteral("只刷新数据 · IRP_MN_FLUSH_DATA_ONLY")),
                option(0x03, QStringLiteral("不等待完成 · IRP_MN_FLUSH_NO_SYNC")),
                option(0x04, QStringLiteral("只同步数据 · IRP_MN_FLUSH_DATA_SYNC_ONLY")) };
        case kMajorDirectoryControl:
            return {
                option(0x01, QStringLiteral("查询目录 · IRP_MN_QUERY_DIRECTORY"),
                    QStringLiteral("列出目录中的文件和子目录")),
                option(0x02, QStringLiteral("监视变化 · IRP_MN_NOTIFY_CHANGE_DIRECTORY"),
                    QStringLiteral("等待目录变化，没有变化时等到超时")) };
        case kMajorFileSystemControl:
            return {
                option(0x00, QStringLiteral("用户请求 · IRP_MN_USER_FS_REQUEST"), QStringLiteral("常规 FSCTL 请求")),
                option(0x01, QStringLiteral("挂载卷 · IRP_MN_MOUNT_VOLUME"), riskyMinorDescription(), true),
                option(0x02, QStringLiteral("校验卷 · IRP_MN_VERIFY_VOLUME"), riskyMinorDescription(), true),
                option(0x03, QStringLiteral("加载文件系统 · IRP_MN_LOAD_FILE_SYSTEM"), riskyMinorDescription(), true),
                option(0x04, QStringLiteral("内核调用 · IRP_MN_KERNEL_CALL")) };
        case kMajorDeviceControl:
            // 设备控制：WDK 没有为它定义 IRP_MN_*，动作由控制码决定；
            // 子操作原样交给目标驱动，个别驱动会自行解释，也可直接输入 0..255 的数值。
            return {
                option(0x00, QStringLiteral("不指定"),
                    QStringLiteral("按控制码区分动作；子操作由目标驱动自行解释，通常为 0")) };
        case kMajorInternalDeviceControl:
            // 内部设备控制（与 IRP_MJ_SCSI 同值）：存储类驱动发往端口驱动的 SCSI 请求带 IRP_MN_SCSI_CLASS，
            // 端口驱动此时把参数区当作 SRB 指针读取；R0 只填写控制码参数，该指针无效，选项标记为风险。
            return {
                option(0x00, QStringLiteral("不指定"),
                    QStringLiteral("按控制码区分动作；子操作由目标驱动自行解释，通常为 0")),
                option(0x01, QStringLiteral("SCSI 请求 · IRP_MN_SCSI_CLASS"),
                    QStringLiteral("标记发往存储端口驱动的 SCSI 请求；参数会被当作 SRB 指针，可能蓝屏"), true) };
        case kMajorLockControl:
            return {
                option(0x01, QStringLiteral("加锁 · IRP_MN_LOCK"), QStringLiteral("锁定指定的字节范围")),
                option(0x02, QStringLiteral("解锁一段 · IRP_MN_UNLOCK_SINGLE"), QStringLiteral("解除指定范围的锁")),
                option(0x03, QStringLiteral("全部解锁 · IRP_MN_UNLOCK_ALL"), QStringLiteral("解除此文件对象的全部锁")),
                option(0x04, QStringLiteral("按键值解锁 · IRP_MN_UNLOCK_ALL_BY_KEY"), QStringLiteral("解除同一键值的全部锁")) };
        case kMajorPower:
            return {
                option(0x00, QStringLiteral("等待唤醒 · IRP_MN_WAIT_WAKE"), riskyMinorDescription(), true),
                option(0x01, QStringLiteral("电源序列 · IRP_MN_POWER_SEQUENCE")),
                option(0x02, QStringLiteral("设置电源 · IRP_MN_SET_POWER"), riskyMinorDescription(), true),
                option(0x03, QStringLiteral("查询电源 · IRP_MN_QUERY_POWER"), QStringLiteral("询问驱动能否切换电源状态")) };
        case kMajorSystemControl:
            return {
                option(0x00, QStringLiteral("查询全部数据 · IRP_MN_QUERY_ALL_DATA")),
                option(0x01, QStringLiteral("查询单个实例 · IRP_MN_QUERY_SINGLE_INSTANCE")),
                option(0x02, QStringLiteral("修改单个实例 · IRP_MN_CHANGE_SINGLE_INSTANCE"), riskyMinorDescription(), true),
                option(0x03, QStringLiteral("修改单项 · IRP_MN_CHANGE_SINGLE_ITEM"), riskyMinorDescription(), true),
                option(0x04, QStringLiteral("启用事件 · IRP_MN_ENABLE_EVENTS")),
                option(0x05, QStringLiteral("停用事件 · IRP_MN_DISABLE_EVENTS")),
                option(0x06, QStringLiteral("启用收集 · IRP_MN_ENABLE_COLLECTION")),
                option(0x07, QStringLiteral("停用收集 · IRP_MN_DISABLE_COLLECTION")),
                option(0x08, QStringLiteral("注册信息 · IRP_MN_REGINFO")),
                option(0x09, QStringLiteral("执行方法 · IRP_MN_EXECUTE_METHOD"), riskyMinorDescription(), true),
                option(0x0B, QStringLiteral("扩展注册信息 · IRP_MN_REGINFO_EX")) };
        case kMajorPnp:
            // PnP 子操作的参数联合体由目标驱动按 minor 解释，R0 不填写，带指针参数的子操作风险更高。
            return {
                option(0x00, QStringLiteral("启动设备 · IRP_MN_START_DEVICE"), riskyMinorDescription(), true),
                option(0x01, QStringLiteral("询问能否移除 · IRP_MN_QUERY_REMOVE_DEVICE")),
                option(0x02, QStringLiteral("移除设备 · IRP_MN_REMOVE_DEVICE"), riskyMinorDescription(), true),
                option(0x03, QStringLiteral("取消移除 · IRP_MN_CANCEL_REMOVE_DEVICE")),
                option(0x04, QStringLiteral("停止设备 · IRP_MN_STOP_DEVICE"), riskyMinorDescription(), true),
                option(0x05, QStringLiteral("询问能否停止 · IRP_MN_QUERY_STOP_DEVICE")),
                option(0x06, QStringLiteral("取消停止 · IRP_MN_CANCEL_STOP_DEVICE")),
                option(0x07, QStringLiteral("查询设备关系 · IRP_MN_QUERY_DEVICE_RELATIONS")),
                option(0x09, QStringLiteral("查询能力 · IRP_MN_QUERY_CAPABILITIES"), riskyMinorDescription(), true),
                option(0x13, QStringLiteral("查询 ID · IRP_MN_QUERY_ID")),
                option(0x14, QStringLiteral("查询设备状态 · IRP_MN_QUERY_PNP_DEVICE_STATE"),
                    QStringLiteral("询问设备当前的 PnP 状态")),
                option(0x17, QStringLiteral("意外移除 · IRP_MN_SURPRISE_REMOVAL"), riskyMinorDescription(), true) };
        default:
            return {};
        }
    }

    qint64 defaultMinor(const int major)
    {
        switch (major)
        {
        case kMajorDirectoryControl:
            return kMinorQueryDirectory; // 查询目录。
        case kMajorLockControl:
            return 0x01;                 // IRP_MN_LOCK。
        case kMajorPower:
            return 0x03;                 // IRP_MN_QUERY_POWER：只询问，不切换。
        case kMajorPnp:
            return 0x14;                 // IRP_MN_QUERY_PNP_DEVICE_STATE：不带指针参数的查询。
        default:
            return 0x00;                 // 普通读写 / 普通刷新 / 用户 FSCTL / WMI 查询全部。
        }
    }

    quint32 defaultOutputBytes(const int major)
    {
        switch (major)
        {
        case kMajorRead:
        case kMajorQueryInformation:
        case kMajorQueryEa:
        case kMajorQuerySecurity:
        case kMajorQueryQuota:
            return 4096u;
        case kMajorQueryVolume:
            return 1024u;
        case kMajorDirectoryControl:
            return 65536u;
        default:
            return 0u;
        }
    }

    QList<EnumValueOption> queryFileClassOptions()
    {
        // FILE_INFORMATION_CLASS 中 QUERY_INFORMATION 常用的取值，名称即 WDK 枚举名。
        return {
            option(4, QStringLiteral("FileBasicInformation"), QStringLiteral("时间戳与属性")),
            option(5, QStringLiteral("FileStandardInformation"), QStringLiteral("大小、链接数、是否目录")),
            option(6, QStringLiteral("FileInternalInformation"), QStringLiteral("文件引用号")),
            option(7, QStringLiteral("FileEaInformation"), QStringLiteral("扩展属性总大小")),
            option(8, QStringLiteral("FileAccessInformation"), QStringLiteral("打开时获得的权限")),
            option(9, QStringLiteral("FileNameInformation"), QStringLiteral("文件名（不含卷）")),
            option(14, QStringLiteral("FilePositionInformation"), QStringLiteral("当前读写位置")),
            option(16, QStringLiteral("FileModeInformation"), QStringLiteral("打开模式")),
            option(17, QStringLiteral("FileAlignmentInformation"), QStringLiteral("缓冲对齐要求")),
            option(18, QStringLiteral("FileAllInformation"), QStringLiteral("基本、大小、名称等全部信息")),
            option(21, QStringLiteral("FileAlternateNameInformation"), QStringLiteral("8.3 短文件名")),
            option(22, QStringLiteral("FileStreamInformation"), QStringLiteral("数据流列表")),
            option(28, QStringLiteral("FileCompressionInformation"), QStringLiteral("压缩信息")),
            option(34, QStringLiteral("FileNetworkOpenInformation"), QStringLiteral("常用时间、大小和属性")),
            option(35, QStringLiteral("FileAttributeTagInformation"), QStringLiteral("属性与重解析标记")),
            option(48, QStringLiteral("FileNormalizedNameInformation"), QStringLiteral("规范化的完整名称")),
            option(59, QStringLiteral("FileIdInformation"), QStringLiteral("卷序列号与 128 位文件 ID")),
            option(68, QStringLiteral("FileStatInformation"), QStringLiteral("常用统计信息")) };
    }

    QList<EnumValueOption> setFileClassOptions()
    {
        // SET_INFORMATION 只接受可设置的信息类别；删除类带风险标记。
        return {
            option(4, QStringLiteral("FileBasicInformation"), QStringLiteral("修改时间戳与属性")),
            option(10, QStringLiteral("FileRenameInformation"), QStringLiteral("重命名或移动")),
            option(11, QStringLiteral("FileLinkInformation"), QStringLiteral("创建硬链接")),
            option(13, QStringLiteral("FileDispositionInformation"), QStringLiteral("标记删除，关闭后删除"), true),
            option(14, QStringLiteral("FilePositionInformation"), QStringLiteral("设置当前读写位置")),
            option(19, QStringLiteral("FileAllocationInformation"), QStringLiteral("设置分配大小")),
            option(20, QStringLiteral("FileEndOfFileInformation"), QStringLiteral("设置文件大小，可截断")),
            option(39, QStringLiteral("FileValidDataLengthInformation"), QStringLiteral("设置有效数据长度")),
            option(40, QStringLiteral("FileShortNameInformation"), QStringLiteral("设置 8.3 短文件名")),
            option(64, QStringLiteral("FileDispositionInformationEx"), QStringLiteral("按标志删除，支持 POSIX 方式"), true),
            option(65, QStringLiteral("FileRenameInformationEx"), QStringLiteral("按标志重命名")) };
    }

    QList<EnumValueOption> queryFsClassOptions()
    {
        return {
            option(1, QStringLiteral("FileFsVolumeInformation"), QStringLiteral("卷标、序列号与创建时间")),
            option(3, QStringLiteral("FileFsSizeInformation"), QStringLiteral("容量与可用空间")),
            option(4, QStringLiteral("FileFsDeviceInformation"), QStringLiteral("设备类型与特性")),
            option(5, QStringLiteral("FileFsAttributeInformation"), QStringLiteral("文件系统名称与特性")),
            option(6, QStringLiteral("FileFsControlInformation"), QStringLiteral("配额与内容索引设置")),
            option(7, QStringLiteral("FileFsFullSizeInformation"), QStringLiteral("容量、可用空间与配额")),
            option(8, QStringLiteral("FileFsObjectIdInformation"), QStringLiteral("卷对象 ID")),
            option(11, QStringLiteral("FileFsSectorSizeInformation"), QStringLiteral("物理与逻辑扇区大小")) };
    }

    QList<EnumValueOption> setFsClassOptions()
    {
        return {
            option(2, QStringLiteral("FileFsLabelInformation"), QStringLiteral("修改卷标")),
            option(6, QStringLiteral("FileFsControlInformation"), QStringLiteral("修改配额与内容索引设置")),
            option(8, QStringLiteral("FileFsObjectIdInformation"), QStringLiteral("修改卷对象 ID")) };
    }

    QList<EnumValueOption> directoryClassOptions()
    {
        return {
            option(1, QStringLiteral("FileDirectoryInformation"), QStringLiteral("名称、时间与大小")),
            option(2, QStringLiteral("FileFullDirectoryInformation"), QStringLiteral("另含扩展属性大小")),
            option(3, QStringLiteral("FileBothDirectoryInformation"), QStringLiteral("另含 8.3 短文件名")),
            option(12, QStringLiteral("FileNamesInformation"), QStringLiteral("只有名称")),
            option(37, QStringLiteral("FileIdBothDirectoryInformation"), QStringLiteral("另含短文件名与文件 ID")),
            option(38, QStringLiteral("FileIdFullDirectoryInformation"), QStringLiteral("另含扩展属性大小与文件 ID")),
            option(60, QStringLiteral("FileIdExtdDirectoryInformation"), QStringLiteral("另含 128 位文件 ID")),
            option(63, QStringLiteral("FileIdExtdBothDirectoryInformation"), QStringLiteral("另含 128 位文件 ID 与短文件名")) };
    }

    QList<EnumValueOption> powerStateOptions()
    {
        // SYSTEM_POWER_STATE；R0 把它写入 Parameters.Power.State.SystemState。
        return {
            option(0, QStringLiteral("PowerSystemUnspecified"), QStringLiteral("未指定")),
            option(1, QStringLiteral("PowerSystemWorking"), QStringLiteral("S0 工作状态")),
            option(2, QStringLiteral("PowerSystemSleeping1"), QStringLiteral("S1 睡眠")),
            option(3, QStringLiteral("PowerSystemSleeping2"), QStringLiteral("S2 睡眠")),
            option(4, QStringLiteral("PowerSystemSleeping3"), QStringLiteral("S3 睡眠")),
            option(5, QStringLiteral("PowerSystemHibernate"), QStringLiteral("S4 休眠")),
            option(6, QStringLiteral("PowerSystemShutdown"), QStringLiteral("S5 关机"), true) };
    }

    QList<EnumValueOption> dispositionOptions()
    {
        // FILE_SUPERSEDE(0) 不列出：R0 把 0 当作 FILE_OPEN。会新建或覆盖的取值带风险标记。
        return {
            option(1, QStringLiteral("打开已有 · FILE_OPEN"), QStringLiteral("目标不存在时失败，不修改磁盘")),
            option(2, QStringLiteral("新建 · FILE_CREATE"), QStringLiteral("目标已存在时失败，会创建对象"), true),
            option(3, QStringLiteral("打开或新建 · FILE_OPEN_IF"), QStringLiteral("目标不存在时新建，会修改磁盘"), true),
            option(4, QStringLiteral("覆盖已有 · FILE_OVERWRITE"), QStringLiteral("清空已有内容，目标不存在时失败"), true),
            option(5, QStringLiteral("覆盖或新建 · FILE_OVERWRITE_IF"), QStringLiteral("清空已有内容或新建"), true) };
    }

    QString dispositionShortName(const qint64 disposition)
    {
        switch (disposition)
        {
        case 0:
        case 1:
            return QStringLiteral("打开已有");
        case 2:
            return QStringLiteral("新建");
        case 3:
            return QStringLiteral("打开或新建");
        case 4:
            return QStringLiteral("覆盖已有");
        case 5:
            return QStringLiteral("覆盖或新建");
        default:
            return QString();
        }
    }

    QList<EnumValueOption> layerOptions()
    {
        // 非栈顶层不可用时 R0 会退回栈顶，并在结果的“实际栈层”里标出。
        return {
            option(static_cast<qint64>(KSWORD_ARK_FILE_IRP_LAYER_RELATED),
                QStringLiteral("设备栈顶（等价 Zw* 路径，作为对照基线）"),
                QStringLiteral("经过全部过滤驱动，结果与普通程序一致")),
            option(static_cast<qint64>(KSWORD_ARK_FILE_IRP_LAYER_BASE_FS),
                QStringLiteral("基础文件系统设备（跳过其上的过滤层）"),
                QStringLiteral("跳过过滤驱动；目录查询可能报参数错误")),
            option(static_cast<qint64>(KSWORD_ARK_FILE_IRP_LAYER_VPB_FS),
                QStringLiteral("VPB 挂载文件系统设备"),
                QStringLiteral("发给卷上挂载的文件系统；不可用时退回栈顶")),
            option(static_cast<qint64>(KSWORD_ARK_FILE_IRP_LAYER_DEVICE),
                QStringLiteral("卷设备本身"),
                QStringLiteral("直接发给卷设备；不可用时退回栈顶")) };
    }

    QList<FlagMaskOption> desiredAccessFlags()
    {
        // ACCESS_MASK：文件特定权限、标准权限与通用权限。
        return {
            flag(0x00000001u, QStringLiteral("读取数据"), QStringLiteral("FILE_READ_DATA / FILE_LIST_DIRECTORY")),
            flag(0x00000002u, QStringLiteral("写入数据"), QStringLiteral("FILE_WRITE_DATA / FILE_ADD_FILE")),
            flag(0x00000004u, QStringLiteral("追加数据"), QStringLiteral("FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY")),
            flag(0x00000008u, QStringLiteral("读扩展属性"), QStringLiteral("FILE_READ_EA")),
            flag(0x00000010u, QStringLiteral("写扩展属性"), QStringLiteral("FILE_WRITE_EA")),
            flag(0x00000020u, QStringLiteral("执行"), QStringLiteral("FILE_EXECUTE / FILE_TRAVERSE")),
            flag(0x00000040u, QStringLiteral("删除子项"), QStringLiteral("FILE_DELETE_CHILD")),
            flag(0x00000080u, QStringLiteral("读属性"), QStringLiteral("FILE_READ_ATTRIBUTES")),
            flag(0x00000100u, QStringLiteral("写属性"), QStringLiteral("FILE_WRITE_ATTRIBUTES")),
            flag(0x00010000u, QStringLiteral("删除"), QStringLiteral("DELETE")),
            flag(0x00020000u, QStringLiteral("读安全信息"), QStringLiteral("READ_CONTROL")),
            flag(0x00040000u, QStringLiteral("修改权限"), QStringLiteral("WRITE_DAC")),
            flag(0x00080000u, QStringLiteral("修改所有者"), QStringLiteral("WRITE_OWNER")),
            flag(0x00100000u, QStringLiteral("同步"), QStringLiteral("SYNCHRONIZE")),
            flag(0x01000000u, QStringLiteral("访问审核列表"), QStringLiteral("ACCESS_SYSTEM_SECURITY")),
            flag(0x02000000u, QStringLiteral("最大允许"), QStringLiteral("MAXIMUM_ALLOWED")),
            flag(0x80000000u, QStringLiteral("通用读"), QStringLiteral("GENERIC_READ")),
            flag(0x40000000u, QStringLiteral("通用写"), QStringLiteral("GENERIC_WRITE")),
            flag(0x20000000u, QStringLiteral("通用执行"), QStringLiteral("GENERIC_EXECUTE")),
            flag(0x10000000u, QStringLiteral("全部权限"), QStringLiteral("GENERIC_ALL")) };
    }

    QList<FlagMaskOption> shareAccessFlags()
    {
        return {
            flag(0x00000001u, QStringLiteral("允许读"), QStringLiteral("FILE_SHARE_READ")),
            flag(0x00000002u, QStringLiteral("允许写"), QStringLiteral("FILE_SHARE_WRITE")),
            flag(0x00000004u, QStringLiteral("允许删除"), QStringLiteral("FILE_SHARE_DELETE")) };
    }

    QList<FlagMaskOption> createOptionFlags()
    {
        // “按目录打开”与“打开链接本身”提交时映射回 R0 的两个标志位，效果与原复选框相同。
        return {
            flag(kCreateOptionDirectoryFile, QStringLiteral("按目录打开"), QStringLiteral("FILE_DIRECTORY_FILE")),
            flag(kCreateOptionNonDirectoryFile, QStringLiteral("必须是文件"), QStringLiteral("FILE_NON_DIRECTORY_FILE")),
            flag(0x00000002u, QStringLiteral("直写磁盘"), QStringLiteral("FILE_WRITE_THROUGH")),
            flag(0x00000004u, QStringLiteral("顺序访问"), QStringLiteral("FILE_SEQUENTIAL_ONLY")),
            flag(0x00000800u, QStringLiteral("随机访问"), QStringLiteral("FILE_RANDOM_ACCESS")),
            flag(0x00000008u, QStringLiteral("不经缓存"), QStringLiteral("FILE_NO_INTERMEDIATE_BUFFERING")),
            flag(kCreateOptionDeleteOnClose, QStringLiteral("关闭后删除"), QStringLiteral("FILE_DELETE_ON_CLOSE")),
            flag(0x00002000u, QStringLiteral("按文件 ID 打开"), QStringLiteral("FILE_OPEN_BY_FILE_ID")),
            flag(kCreateOptionOpenReparsePoint, QStringLiteral("打开链接本身"), QStringLiteral("FILE_OPEN_REPARSE_POINT")),
            flag(0x00400000u, QStringLiteral("不召回离线数据"), QStringLiteral("FILE_OPEN_NO_RECALL")) };
    }

    QList<FlagMaskOption> fileAttributeFlags()
    {
        return {
            flag(0x00000001u, QStringLiteral("只读"), QStringLiteral("FILE_ATTRIBUTE_READONLY")),
            flag(0x00000002u, QStringLiteral("隐藏"), QStringLiteral("FILE_ATTRIBUTE_HIDDEN")),
            flag(0x00000004u, QStringLiteral("系统"), QStringLiteral("FILE_ATTRIBUTE_SYSTEM")),
            flag(0x00000020u, QStringLiteral("存档"), QStringLiteral("FILE_ATTRIBUTE_ARCHIVE")),
            flag(0x00000080u, QStringLiteral("普通"), QStringLiteral("FILE_ATTRIBUTE_NORMAL")),
            flag(0x00000100u, QStringLiteral("临时"), QStringLiteral("FILE_ATTRIBUTE_TEMPORARY")),
            flag(0x00002000u, QStringLiteral("不建索引"), QStringLiteral("FILE_ATTRIBUTE_NOT_CONTENT_INDEXED")) };
    }

    QList<FlagMaskOption> securityInformationFlags()
    {
        return {
            flag(0x00000001u, QStringLiteral("所有者"), QStringLiteral("OWNER_SECURITY_INFORMATION")),
            flag(0x00000002u, QStringLiteral("组"), QStringLiteral("GROUP_SECURITY_INFORMATION")),
            flag(0x00000004u, QStringLiteral("访问控制列表"), QStringLiteral("DACL_SECURITY_INFORMATION")),
            flag(0x00000008u, QStringLiteral("审核列表"), QStringLiteral("SACL_SECURITY_INFORMATION")),
            flag(0x00000010u, QStringLiteral("完整性标签"), QStringLiteral("LABEL_SECURITY_INFORMATION")),
            flag(0x00000020u, QStringLiteral("属性"), QStringLiteral("ATTRIBUTE_SECURITY_INFORMATION")),
            flag(0x00000040u, QStringLiteral("范围策略"), QStringLiteral("SCOPE_SECURITY_INFORMATION")),
            flag(0x00010000u, QStringLiteral("备份"), QStringLiteral("BACKUP_SECURITY_INFORMATION")) };
    }

    QList<FlagMaskOption> completionFilterFlags()
    {
        // FILE_NOTIFY_CHANGE_*：目录中哪些变化会让监视请求完成。
        return {
            flag(0x00000001u, QStringLiteral("文件名"), QStringLiteral("FILE_NOTIFY_CHANGE_FILE_NAME")),
            flag(0x00000002u, QStringLiteral("目录名"), QStringLiteral("FILE_NOTIFY_CHANGE_DIR_NAME")),
            flag(0x00000004u, QStringLiteral("属性"), QStringLiteral("FILE_NOTIFY_CHANGE_ATTRIBUTES")),
            flag(0x00000008u, QStringLiteral("大小"), QStringLiteral("FILE_NOTIFY_CHANGE_SIZE")),
            flag(0x00000010u, QStringLiteral("最后写入时间"), QStringLiteral("FILE_NOTIFY_CHANGE_LAST_WRITE")),
            flag(0x00000020u, QStringLiteral("最后访问时间"), QStringLiteral("FILE_NOTIFY_CHANGE_LAST_ACCESS")),
            flag(0x00000040u, QStringLiteral("创建时间"), QStringLiteral("FILE_NOTIFY_CHANGE_CREATION")),
            flag(0x00000080u, QStringLiteral("扩展属性"), QStringLiteral("FILE_NOTIFY_CHANGE_EA")),
            flag(0x00000100u, QStringLiteral("安全设置"), QStringLiteral("FILE_NOTIFY_CHANGE_SECURITY")),
            flag(0x00000200u, QStringLiteral("流名称"), QStringLiteral("FILE_NOTIFY_CHANGE_STREAM_NAME")),
            flag(0x00000400u, QStringLiteral("流大小"), QStringLiteral("FILE_NOTIFY_CHANGE_STREAM_SIZE")),
            flag(0x00000800u, QStringLiteral("流内容"), QStringLiteral("FILE_NOTIFY_CHANGE_STREAM_WRITE")) };
    }

    const QList<IrpPreset>& presets()
    {
        // 预设参数与原页面逐项一致；未写出的字段沿用 IrpPreset 的基线默认值。
        static const QList<IrpPreset> kPresets = []()
        {
            QList<IrpPreset> list;

            // 自定义：只解除预设标记，不改用户正在编辑的参数。
            IrpPreset custom;
            custom.id = IrpPresetCustom;
            custom.label = QStringLiteral("自定义（手工参数）");
            custom.description = QStringLiteral("手动填写全部参数");
            list.append(custom);

            // 查询文件全部信息：栈顶 QUERY_INFORMATION + FileAllInformation。
            IrpPreset queryAll;
            queryAll.id = IrpPresetQueryAllInformation;
            queryAll.label = QStringLiteral("查询文件全部信息");
            queryAll.description = QStringLiteral("读取文件的时间、大小、名称等全部信息");
            queryAll.major = kMajorQueryInformation;
            queryAll.informationClass = 18;
            queryAll.outputBytes = 4096u;
            list.append(queryAll);

            // 读取文件：从偏移 0 读取 4096 字节。
            IrpPreset read;
            read.id = IrpPresetRead;
            read.label = QStringLiteral("读取文件");
            read.description = QStringLiteral("从偏移 0 读取 4096 字节，可改偏移与长度");
            read.major = kMajorRead;
            read.desiredAccess = 0x00100001u;
            read.outputBytes = 4096u;
            list.append(read);

            // 写入文件：数据由用户在输入数据里填写。
            IrpPreset write;
            write.id = IrpPresetWrite;
            write.label = QStringLiteral("写入文件（填写下方十六进制数据）");
            write.description = QStringLiteral("把输入数据写入文件开头，会修改文件");
            write.risky = true;
            write.major = kMajorWrite;
            write.desiredAccess = 0x00100002u;
            list.append(write);

            // 刷新文件缓冲。
            IrpPreset flush;
            flush.id = IrpPresetFlush;
            flush.label = QStringLiteral("刷新文件缓冲");
            flush.description = QStringLiteral("把缓存中的修改写入磁盘");
            flush.major = kMajorFlushBuffers;
            flush.desiredAccess = 0x00100002u;
            list.append(flush);

            // 创建空文件：FILE_CREATE，目标必须不存在。
            IrpPreset createFile;
            createFile.id = IrpPresetCreateFile;
            createFile.label = QStringLiteral("创建空文件");
            createFile.description = QStringLiteral("新建一个空文件，目标已存在时失败");
            createFile.risky = true;
            createFile.major = kMajorCreate;
            createFile.desiredAccess = 0x00100182u;
            createFile.disposition = 2;
            createFile.createOptions = kCreateOptionNonDirectoryFile;
            list.append(createFile);

            // 创建目录：FILE_CREATE + 按目录打开。
            IrpPreset createDirectory;
            createDirectory.id = IrpPresetCreateDirectory;
            createDirectory.label = QStringLiteral("创建目录");
            createDirectory.description = QStringLiteral("新建一个目录，目标已存在时失败");
            createDirectory.risky = true;
            createDirectory.major = kMajorCreate;
            createDirectory.desiredAccess = 0x00100181u;
            createDirectory.disposition = 2;
            createDirectory.createOptions = kCreateOptionDirectoryFile;
            list.append(createDirectory);

            // 枚举目录：QUERY_DIRECTORY + FileIdBothDirectoryInformation。
            IrpPreset enumerate;
            enumerate.id = IrpPresetEnumerateDirectory;
            enumerate.label = QStringLiteral("枚举目录");
            enumerate.description = QStringLiteral("列出目录中的文件和子目录");
            enumerate.major = kMajorDirectoryControl;
            enumerate.minor = kMinorQueryDirectory;
            enumerate.desiredAccess = 0x00100081u;
            enumerate.createOptions = kCreateOptionDirectoryFile | kCreateOptionOpenReparsePoint;
            enumerate.informationClass = 37;
            enumerate.outputBytes = 65536u;
            enumerate.pattern = QStringLiteral("*");
            enumerate.restartScan = true;
            list.append(enumerate);

            // 传统删除：FileDispositionInformation，BOOLEAN DeleteFile = TRUE。
            IrpPreset deleteLegacy;
            deleteLegacy.id = IrpPresetDeleteLegacy;
            deleteLegacy.label = QStringLiteral("删除（FileDispositionInformation）");
            deleteLegacy.description = QStringLiteral("传统方式删除，不进回收站；目录需改为按目录打开");
            deleteLegacy.risky = true;
            deleteLegacy.major = kMajorSetInformation;
            deleteLegacy.desiredAccess = 0x00110000u;
            deleteLegacy.informationClass = 13;
            deleteLegacy.inputHex = QStringLiteral("01");
            list.append(deleteLegacy);

            // POSIX 删除：DELETE | POSIX_SEMANTICS | IGNORE_READONLY_ATTRIBUTE。
            IrpPreset deletePosix;
            deletePosix.id = IrpPresetDeletePosix;
            deletePosix.label = QStringLiteral("删除（POSIX / FileDispositionInformationEx）");
            deletePosix.description = QStringLiteral("POSIX 方式立即删除，不进回收站");
            deletePosix.risky = true;
            deletePosix.major = kMajorSetInformation;
            deletePosix.desiredAccess = 0x00110000u;
            deletePosix.informationClass = 64;
            deletePosix.inputHex = QStringLiteral("13 00 00 00");
            list.append(deletePosix);

            // 截断为 0 字节：FileEndOfFileInformation = 0。
            IrpPreset truncate;
            truncate.id = IrpPresetTruncateZero;
            truncate.label = QStringLiteral("截断为 0 字节");
            truncate.description = QStringLiteral("清空文件内容，无法撤销");
            truncate.risky = true;
            truncate.major = kMajorSetInformation;
            truncate.desiredAccess = 0x00100002u;
            truncate.informationClass = 20;
            truncate.inputHex = QStringLiteral("00 00 00 00 00 00 00 00");
            list.append(truncate);

            // 设置基本属性为 NORMAL：四个时间戳为 0 表示不修改，属性 = FILE_ATTRIBUTE_NORMAL。
            IrpPreset setNormal;
            setNormal.id = IrpPresetSetNormalAttributes;
            setNormal.label = QStringLiteral("设置基本属性为 NORMAL");
            setNormal.description = QStringLiteral("清除只读、隐藏等属性，时间戳不变");
            setNormal.risky = true;
            setNormal.major = kMajorSetInformation;
            setNormal.desiredAccess = 0x00100100u;
            setNormal.informationClass = 4;
            setNormal.inputHex = QStringLiteral(
                "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00\n"
                "00 00 00 00 00 00 00 00  00 00 00 00 00 00 00 00\n"
                "80 00 00 00 00 00 00 00");
            list.append(setNormal);

            // 查询卷属性：FileFsAttributeInformation。
            IrpPreset queryVolume;
            queryVolume.id = IrpPresetQueryVolume;
            queryVolume.label = QStringLiteral("查询卷属性");
            queryVolume.description = QStringLiteral("读取所在卷的文件系统名称与特性");
            queryVolume.major = kMajorQueryVolume;
            queryVolume.informationClass = 5;
            queryVolume.outputBytes = 1024u;
            list.append(queryVolume);

            // 查询安全描述符：所有者 | 组 | DACL。
            IrpPreset querySecurity;
            querySecurity.id = IrpPresetQuerySecurity;
            querySecurity.label = QStringLiteral("查询安全描述符");
            querySecurity.description = QStringLiteral("读取所有者、组和访问控制列表");
            querySecurity.major = kMajorQuerySecurity;
            querySecurity.desiredAccess = 0x00120080u;
            querySecurity.securityInformation = 0x00000007u;
            querySecurity.outputBytes = 4096u;
            list.append(querySecurity);
            return list;
        }();
        return kPresets;
    }

    const IrpPreset* findPreset(const int presetId)
    {
        for (const IrpPreset& preset : presets())
        {
            if (preset.id == presetId)
            {
                return &preset;
            }
        }
        return nullptr;
    }

    QList<EnumValueOption> presetOptions()
    {
        QList<EnumValueOption> options;
        for (const IrpPreset& preset : presets())
        {
            options.append(option(preset.id, preset.label, preset.description, preset.risky));
        }
        return options;
    }
}
