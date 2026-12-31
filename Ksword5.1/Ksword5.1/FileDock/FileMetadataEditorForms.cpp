// ============================================================
// FileMetadataEditorForms.cpp
// 作用：文件属性窗口几组参数表单的构建实现（基础属性、ADS、EA、权限编辑）。
//       接口说明见 FileMetadataEditorForms.h；本文件只建控件与说明，不读写文件。
// ============================================================

#include "FileMetadataEditorForms.h"

#include "FileMetadataPageContext.h"

#include "../UI/CodeTextEdit.h"
#include "../UI/EnumValueCombo.h"
#include "../UI/FlagMaskEditor.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <AccCtrl.h>

#include <QCheckBox>
#include <QDate>
#include <QDateTime>
#include <QDateTimeEdit>
#include <QGroupBox>
#include <QLineEdit>
#include <QList>
#include <QString>
#include <QTime>

namespace
{
    // kFormatTextValue / kFormatHexValue：内容格式下拉框的两个取值，与旧版下拉框索引一致，
    // 共用的 MetadataEditorBytes 按 currentIndex() == 1 判断十六进制。
    constexpr qint64 kFormatTextValue = 0;
    constexpr qint64 kFormatHexValue = 1;

    // createFormatCombo：
    // - 作用：创建“文本 UTF-8 / 十六进制”两项的内容格式下拉框（只能选列表项，不显示数值）；
    // - 调用方式：ADS / EA 编辑分区各调用一次；
    // - 传入：parent 父控件（字段所在表单）；
    // - 传出：下拉框，默认选中“文本 UTF-8”。
    ks::ui::EnumValueCombo* createFormatCombo(QWidget* parent)
    {
        auto* combo = new ks::ui::EnumValueCombo(parent);
        combo->setRawInputAllowed(false);
        combo->setValueDisplayRadix(0);
        combo->addOption(
            kFormatTextValue,
            QStringLiteral("文本 UTF-8"),
            QStringLiteral("按 UTF-8 编码保存编辑器中的文字"));
        combo->addOption(
            kFormatHexValue,
            QStringLiteral("十六进制"),
            QStringLiteral("按十六进制字节解析，忽略空格和换行"));
        return combo;
    }

    // createDataEditor：
    // - 作用：创建内容编辑器；高度上限与旧版一致，避免把参数区撑得过高；
    // - 传入：parent 父控件；传出：编辑器。
    CodeTextEdit* createDataEditor(QWidget* parent)
    {
        auto* editor = new CodeTextEdit(parent);
        editor->setMaximumHeight(120);
        return editor;
    }
}

namespace ks::fileui
{
    MetadataBinaryEditorForm CreateMetadataBinaryEditorSection(QWidget* parent, const MetadataBinaryEditorKind kind)
    {
        // isEa：是否为 EA 分区；决定标题、说明与是否创建“必需扩展属性”开关。
        const bool isEa = kind == MetadataBinaryEditorKind::ExtendedAttribute;
        const MetadataSection section = CreateMetadataSection(
            parent,
            isEa ? QStringLiteral("扩展属性编辑") : QStringLiteral("数据流编辑"),
            isEa
                ? QStringLiteral("修改或删除 EA，保存时需勾选“创建备份再修改”")
                : QStringLiteral("修改或删除命名数据流，暂存后在窗口底部统一保存"));

        MetadataBinaryEditorForm result;
        result.group = section.group;
        result.form = section.form;

        // 1) 名称：ADS 去掉前导冒号与 :$DATA 后不能为空；EA 名称最长 255 字节。
        result.nameEdit = new QLineEdit(section.form);
        if (isEa)
        {
            result.nameEdit->setPlaceholderText(QStringLiteral("EA 名称，最长 255 字节"));
            section.form->addField(
                QStringLiteral("EA 名称"),
                result.nameEdit,
                QStringLiteral("最长 255 字节，不区分大小写；同名 EA 会被替换"));
        }
        else
        {
            result.nameEdit->setPlaceholderText(QStringLiteral("例如 Zone.Identifier"));
            section.form->addField(
                QStringLiteral("流名称"),
                result.nameEdit,
                QStringLiteral("命名数据流的名称；默认数据流保持只读"));
        }

        // 2) 内容格式：说明行跟随当前选项的说明。
        result.formatCombo = createFormatCombo(section.form);
        ks::ui::ParameterFieldRow* formatRow = section.form->addField(
            isEa ? QStringLiteral("值格式") : QStringLiteral("内容格式"),
            result.formatCombo);

        // 3) EA 专有：FILE_NEED_EA 标志，常量名只放在悬停提示里。
        ks::ui::ParameterFieldRow* needEaRow = nullptr;
        if (isEa)
        {
            result.needEaCheck = new QCheckBox(QStringLiteral("必需扩展属性"), section.form);
            result.needEaCheck->setToolTip(QStringLiteral("FILE_NEED_EA"));
            needEaRow = section.form->addWideField(
                result.needEaCheck,
                QStringLiteral("不理解扩展属性的程序将无法打开此文件"));
        }

        // 4) 删除开关：勾选后暂存为删除操作，下方内容不参与写入。
        result.removeCheck = new QCheckBox(
            isEa ? QStringLiteral("删除该 EA") : QStringLiteral("删除该数据流"),
            section.form);
        section.form->addWideField(
            result.removeCheck,
            isEa
                ? QStringLiteral("暂存为删除操作，下方的值不会写入")
                : QStringLiteral("暂存为删除操作，下方内容不会写入"));

        // 5) 内容编辑器：按上方格式解析为字节，保存时整体替换。
        result.dataEdit = createDataEditor(section.form);
        ks::ui::ParameterFieldRow* dataRow = section.form->addField(
            isEa ? QStringLiteral("值") : QStringLiteral("内容"),
            result.dataEdit,
            isEa
                ? QStringLiteral("最多 65535 字节，保存时整体替换")
                : QStringLiteral("数据流的完整内容，保存时整体替换"));

        // 6) 删除时隐藏与删除无关的行（只隐藏，不清空，取消勾选后原内容仍在）。
        QObject::connect(result.removeCheck, &QCheckBox::toggled, section.form,
            [formatRow, needEaRow, dataRow](const bool removing)
            {
                formatRow->setVisible(!removing);
                if (needEaRow != nullptr)
                {
                    needEaRow->setVisible(!removing);
                }
                dataRow->setVisible(!removing);
            });
        return result;
    }

    quint64 SecurityPresetAccessMask(const qint64 presetIndex)
    {
        // presetMask：预设对应的原始组合，与旧版预设表逐项相同。
        DWORD presetMask = FILE_GENERIC_READ;
        switch (presetIndex)
        {
        case 0:
            presetMask = FILE_GENERIC_READ;
            break;
        case 1:
            presetMask = FILE_GENERIC_WRITE;
            break;
        case 2:
            presetMask = FILE_GENERIC_READ | FILE_GENERIC_WRITE;
            break;
        case 3:
            presetMask = FILE_GENERIC_READ | FILE_GENERIC_EXECUTE;
            break;
        case 4:
            presetMask = FILE_GENERIC_READ | FILE_GENERIC_WRITE | FILE_GENERIC_EXECUTE | DELETE;
            break;
        case 5:
            presetMask = FILE_ALL_ACCESS;
            break;
        default:
            presetMask = FILE_GENERIC_READ;
            break;
        }

        // mask：旧版先用预设同步六个组合复选框，再由复选框合成掩码；这里按同一规则合成，写入值不变。
        DWORD mask = 0;
        if ((presetMask & FILE_GENERIC_READ) == FILE_GENERIC_READ)
        {
            mask |= FILE_GENERIC_READ;
        }
        if ((presetMask & FILE_GENERIC_WRITE) == FILE_GENERIC_WRITE)
        {
            mask |= FILE_GENERIC_WRITE;
        }
        if ((presetMask & FILE_GENERIC_EXECUTE) == FILE_GENERIC_EXECUTE)
        {
            mask |= FILE_GENERIC_EXECUTE;
        }
        if ((presetMask & DELETE) != 0)
        {
            mask |= DELETE;
        }
        if ((presetMask & WRITE_DAC) != 0)
        {
            mask |= WRITE_DAC;
        }
        if ((presetMask & WRITE_OWNER) != 0)
        {
            mask |= WRITE_OWNER;
        }
        return mask;
    }

    SecurityAceEditorForm CreateSecurityAceEditorSection(QWidget* parent, const bool directoryTarget)
    {
        // 分区：一条访问控制规则（ACE）的全部参数；“应用 ACE”只暂存，保存时写入。
        const MetadataSection section = CreateMetadataSection(
            parent,
            QStringLiteral("权限编辑"),
            QStringLiteral("暂存一条访问控制规则，保存全部修改时写入文件"));
        SecurityAceEditorForm result;
        result.group = section.group;
        result.form = section.form;

        // 1) 账户：账户名或 SID（ACE 的主体），去掉首尾空白后不能为空。
        result.accountEdit = new QLineEdit(section.form);
        result.accountEdit->setPlaceholderText(
            QStringLiteral("账户或 SID，例如 BUILTIN\\Administrators / Everyone / S-1-5-32-544"));
        section.form->addField(
            QStringLiteral("账户"),
            result.accountEdit,
            QStringLiteral("账户名或 SID，例如 Everyone 或 S-1-5-32-544"));

        // 2) 动作：取值即 ACCESS_MODE；替换与拒绝会收回已有访问，标为风险选项。
        result.accessModeCombo = new ks::ui::EnumValueCombo(section.form);
        result.accessModeCombo->setRawInputAllowed(false);
        result.accessModeCombo->setValueDisplayRadix(0);
        result.accessModeCombo->addOption(
            static_cast<qint64>(GRANT_ACCESS),
            QStringLiteral("允许：添加/合并"),
            QStringLiteral("在该主体已有权限上追加所选权限"));
        result.accessModeCombo->addOption(
            static_cast<qint64>(SET_ACCESS),
            QStringLiteral("允许：替换该主体权限"),
            QStringLiteral("清除该主体原有条目，只保留所选权限"),
            true);
        result.accessModeCombo->addOption(
            static_cast<qint64>(DENY_ACCESS),
            QStringLiteral("拒绝：添加/合并"),
            QStringLiteral("拒绝优先于允许，拒绝自己可能无法再打开文件"),
            true);
        ks::ui::ParameterFieldRow* modeRow = section.form->addField(QStringLiteral("动作"), result.accessModeCombo);
        modeRow->setToolTip(QStringLiteral("GRANT_ACCESS / SET_ACCESS / DENY_ACCESS"));

        // 3) 预设：取值为预设序号；选择后按旧版规则重写下方权限掩码。
        result.presetCombo = new ks::ui::EnumValueCombo(section.form);
        result.presetCombo->setRawInputAllowed(false);
        result.presetCombo->setValueDisplayRadix(0);
        result.presetCombo->addOption(0, QStringLiteral("读取"), QStringLiteral("读取内容、属性和权限信息"));
        result.presetCombo->addOption(1, QStringLiteral("写入"), QStringLiteral("写入和追加内容，修改属性"));
        result.presetCombo->addOption(2, QStringLiteral("读取 + 写入"), QStringLiteral("同时包含读取和写入"));
        result.presetCombo->addOption(3, QStringLiteral("读取 + 执行"), QStringLiteral("读取并运行程序或进入目录"));
        result.presetCombo->addOption(4, QStringLiteral("修改"), QStringLiteral("读取、写入、执行和删除"));
        result.presetCombo->addOption(
            5,
            QStringLiteral("完全控制"),
            QStringLiteral("另含修改权限和所有者，可改写访问规则"),
            true);
        ks::ui::ParameterFieldRow* presetRow = section.form->addField(QStringLiteral("预设"), result.presetCombo);
        presetRow->setToolTip(QStringLiteral("选择后会覆盖下方的权限勾选"));

        // 4) 权限位：逐位勾选，原始值框接受十六进制掩码（0x 可省略），列表外的位原样保留。
        result.accessMaskEditor = new ks::ui::FlagMaskEditor(section.form);
        result.accessMaskEditor->setFlags({
            { FILE_READ_DATA, QStringLiteral("读取数据"), QStringLiteral("FILE_READ_DATA / FILE_LIST_DIRECTORY") },
            { FILE_WRITE_DATA, QStringLiteral("写入数据"), QStringLiteral("FILE_WRITE_DATA / FILE_ADD_FILE") },
            { FILE_APPEND_DATA, QStringLiteral("追加数据"), QStringLiteral("FILE_APPEND_DATA / FILE_ADD_SUBDIRECTORY") },
            { FILE_READ_EA, QStringLiteral("读扩展属性"), QStringLiteral("FILE_READ_EA") },
            { FILE_WRITE_EA, QStringLiteral("写扩展属性"), QStringLiteral("FILE_WRITE_EA") },
            { FILE_EXECUTE, QStringLiteral("执行"), QStringLiteral("FILE_EXECUTE / FILE_TRAVERSE") },
            { FILE_DELETE_CHILD, QStringLiteral("删除子项"), QStringLiteral("FILE_DELETE_CHILD") },
            { FILE_READ_ATTRIBUTES, QStringLiteral("读属性"), QStringLiteral("FILE_READ_ATTRIBUTES") },
            { FILE_WRITE_ATTRIBUTES, QStringLiteral("写属性"), QStringLiteral("FILE_WRITE_ATTRIBUTES") },
            { DELETE, QStringLiteral("删除"), QStringLiteral("DELETE") },
            { READ_CONTROL, QStringLiteral("读安全信息"), QStringLiteral("READ_CONTROL") },
            { WRITE_DAC, QStringLiteral("修改权限"), QStringLiteral("WRITE_DAC") },
            { WRITE_OWNER, QStringLiteral("修改所有者"), QStringLiteral("WRITE_OWNER") },
            { SYNCHRONIZE, QStringLiteral("同步"), QStringLiteral("SYNCHRONIZE") } });
        result.accessMaskEditor->setValue(SecurityPresetAccessMask(4));
        section.form->addField(
            QStringLiteral("权限位"),
            result.accessMaskEditor,
            QStringLiteral("勾选要允许或拒绝的权限；原始值框可直接填十六进制掩码"));

        // 5) 继承：只对目录有意义；文件目标隐藏整行，取值保持“仅当前对象”。
        result.inheritanceCombo = new ks::ui::EnumValueCombo(section.form);
        result.inheritanceCombo->setRawInputAllowed(false);
        result.inheritanceCombo->setValueDisplayRadix(0);
        result.inheritanceCombo->addOption(0, QStringLiteral("仅当前对象"), QStringLiteral("只作用于目标本身，不向下继承"));
        result.inheritanceCombo->addOption(
            1,
            QStringLiteral("目录和文件继承"),
            QStringLiteral("作用于此目录及其下全部子目录和文件"));
        result.inheritanceCombo->addOption(
            2,
            QStringLiteral("仅文件继承"),
            QStringLiteral("作用于此目录及其下的文件，子目录本身不生效"));
        result.inheritanceCombo->addOption(
            3,
            QStringLiteral("仅目录继承"),
            QStringLiteral("作用于此目录及其下的子目录，文件不生效"));
        ks::ui::ParameterFieldRow* inheritanceRow =
            section.form->addField(QStringLiteral("继承"), result.inheritanceCombo);
        inheritanceRow->setVisible(directoryTarget);

        // 6) 默认预设“修改”（序号 4）；之后每次切换预设都重写权限掩码。
        result.presetCombo->setValue(4);
        ks::ui::FlagMaskEditor* const maskEditor = result.accessMaskEditor;
        QObject::connect(result.presetCombo, &ks::ui::EnumValueCombo::valueChanged, section.form,
            [maskEditor](const qint64 presetIndex)
            {
                maskEditor->setValue(SecurityPresetAccessMask(presetIndex));
            });
        return result;
    }

    MetadataBasicPropertiesForm CreateMetadataBasicPropertiesSections(QWidget* parent, const bool batchMode)
    {
        MetadataBasicPropertiesForm result;

        // 1) 文件时间分区：每行“修改”开关 + 本地时间编辑器，只有勾选的时间才会写入。
        const MetadataSection timeSection = CreateMetadataSection(
            parent,
            QStringLiteral("文件时间"),
            QStringLiteral("时间按本地时区显示，精确到毫秒；只有勾选“修改”的时间字段才会写入。"));
        result.timeGroup = timeSection.group;

        // timeNames / timeHelps：四个时间字段的标签与一行说明，顺序与 FILE_BASIC_INFO 一致。
        const std::array<QString, 4> timeNames{
            QStringLiteral("创建时间"),
            QStringLiteral("最后访问时间"),
            QStringLiteral("最后写入时间"),
            QStringLiteral("元数据变更时间（ChangeTime）")
        };
        const std::array<QString, 4> timeHelps{
            QStringLiteral("文件首次创建的时间"),
            QStringLiteral("最近一次读取文件的时间，系统可能延迟更新"),
            QStringLiteral("最近一次修改文件内容的时间"),
            QStringLiteral("最近一次修改内容、属性或名称的时间")
        };

        // 0 在 FileBasicInformation 的“设置”语义中表示保持不变，故不允许选择恰好为
        // FILETIME 起点的 1601-01-01 00:00:00 UTC；从次日开始可避免时区换算后落到 0。
        const QDateTime minimumDateTime(QDate(1601, 1, 2), QTime(0, 0));
        const QDateTime maximumDateTime(QDate(9999, 12, 31), QTime(23, 59, 59, 999));
        for (std::size_t timeIndex = 0; timeIndex < timeNames.size(); ++timeIndex)
        {
            // modifyCheck：本字段的写入开关；dateTimeEdit：本地时间（含毫秒），勾选前禁用。
            auto* modifyCheck = new QCheckBox(QStringLiteral("修改"), timeSection.form);
            auto* dateTimeEdit = new QDateTimeEdit(timeSection.form);
            dateTimeEdit->setCalendarPopup(true);
            dateTimeEdit->setDisplayFormat(QStringLiteral("yyyy-MM-dd HH:mm:ss.zzz"));
            dateTimeEdit->setMinimumDateTime(minimumDateTime);
            dateTimeEdit->setMaximumDateTime(maximumDateTime);
            dateTimeEdit->setEnabled(false);
            result.timeChecks[timeIndex] = modifyCheck;
            result.timeEdits[timeIndex] = dateTimeEdit;

            // 开关在前、时间编辑器占据剩余宽度，二者作为同一字段排在一行。
            QWidget* timeField = ks::ui::ParameterForm::combineFields(
                { modifyCheck, dateTimeEdit }, 1, timeSection.form);
            timeSection.form->addField(timeNames[timeIndex], timeField, timeHelps[timeIndex]);
        }

        // 2) 可编辑属性分区：只开放六个可直接切换的位，结构性属性始终保留。
        const MetadataSection attributeSection = CreateMetadataSection(
            parent,
            QStringLiteral("可编辑文件属性"),
            QStringLiteral("属性编辑只开放可直接切换的位，目录、重解析点、压缩、加密、稀疏等结构性属性始终保留。"));
        result.attributeGroup = attributeSection.group;

        // attributeNames / attributeConstants / attributeHelps：复选框文字、悬停常量名与一行说明，
        // 顺序与 editableFileAttributeMasks() 一致（只读、隐藏、系统、存档、临时、不建内容索引）。
        const std::array<QString, 6> attributeNames{
            QStringLiteral("只读"),
            QStringLiteral("隐藏"),
            QStringLiteral("系统"),
            QStringLiteral("存档"),
            QStringLiteral("临时"),
            QStringLiteral("不建内容索引")
        };
        const std::array<QString, 6> attributeConstants{
            QStringLiteral("FILE_ATTRIBUTE_READONLY"),
            QStringLiteral("FILE_ATTRIBUTE_HIDDEN"),
            QStringLiteral("FILE_ATTRIBUTE_SYSTEM"),
            QStringLiteral("FILE_ATTRIBUTE_ARCHIVE"),
            QStringLiteral("FILE_ATTRIBUTE_TEMPORARY"),
            QStringLiteral("FILE_ATTRIBUTE_NOT_CONTENT_INDEXED")
        };
        const std::array<QString, 6> attributeHelps{
            QStringLiteral("程序不能修改或删除此文件"),
            QStringLiteral("资源管理器默认不显示此项"),
            QStringLiteral("标记为操作系统使用的文件"),
            QStringLiteral("备份程序据此判断文件是否需要备份"),
            QStringLiteral("提示系统尽量把数据留在内存中"),
            QStringLiteral("Windows 搜索不索引此文件的内容")
        };
        for (std::size_t attributeIndex = 0; attributeIndex < attributeNames.size(); ++attributeIndex)
        {
            // attributeCheck：一个属性位；批量模式下由详情窗口改为三态。
            auto* attributeCheck = new QCheckBox(attributeNames[attributeIndex], attributeSection.form);
            attributeCheck->setToolTip(attributeConstants[attributeIndex]);
            result.attributeChecks[attributeIndex] = attributeCheck;
            attributeSection.form->addWideField(attributeCheck, attributeHelps[attributeIndex]);
        }
        if (batchMode)
        {
            // 批量目标：半选表示各目标取值不同，未点击的属性保持各自原值。
            attributeSection.form->addNote(QStringLiteral("半选表示各目标取值不同，不点击则保持原样"));
        }

        // 两个分区共用同一标签列宽，时间标签与属性行左缘对齐。
        ks::ui::ParameterForm::alignLabelColumns({ timeSection.form, attributeSection.form });
        return result;
    }
}
