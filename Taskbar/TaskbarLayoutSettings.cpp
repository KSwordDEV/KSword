#include "TaskbarLayoutSettings.h"

#include <QCoreApplication>
#include <QDir>
#include <QSettings>
#include <QVariant>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

namespace
{
    namespace layout = ks::taskbar_layout;

    // g_runningMode：本进程实际运行的形态；Taskbar.ini 写不进去时可能与配置不同。
    TaskbarLayoutMode g_runningMode = TaskbarLayoutMode::Docked;

    // parseModeText：输入形态名称文本；有效时写入 mode 并返回 true，否则返回 false。
    bool parseModeText(const QString& text, TaskbarLayoutMode* mode)
    {
        // nameBytes：转换为 ASCII 字节后交给共用解析函数，名称本身只含小写字母。
        const QByteArray nameBytes = text.trimmed().toLatin1();
        return layout::ParseModeName(nameBytes.constData(), mode);
    }
}

QString TaskbarLayoutSettings::settingsFilePath()
{
    // 配置文件与 Taskbar.exe 放在一起，主程序按同一相对位置只读访问。
    return QDir(QCoreApplication::applicationDirPath())
        .filePath(QString::fromLatin1(layout::kSettingsFileName));
}

TaskbarLayoutMode TaskbarLayoutSettings::loadMode()
{
    // 旧版本没有该键：默认常驻条，升级后用户看到的形态与之前一致。
    QSettings settings(settingsFilePath(), QSettings::IniFormat);
    const QString modeText = settings.value(QString::fromLatin1(layout::kModeKey)).toString();
    TaskbarLayoutMode mode = TaskbarLayoutMode::Docked;
    if (!parseModeText(modeText, &mode))
    {
        return TaskbarLayoutMode::Docked;
    }
    return mode;
}

bool TaskbarLayoutSettings::saveMode(const TaskbarLayoutMode mode)
{
    // 只写形态键，不改动同文件中的浮窗位置等其它设置。
    QSettings settings(settingsFilePath(), QSettings::IniFormat);
    settings.setValue(QString::fromLatin1(layout::kModeKey), QString::fromLatin1(layout::ModeName(mode)));
    settings.sync();
    // sync 失败时 status 为 AccessError/FormatError；再按文件内容确认，避免把未落盘的值当成已保存。
    if (settings.status() != QSettings::NoError)
    {
        return false;
    }
    return loadMode() == mode;
}

void TaskbarLayoutSettings::setRunningMode(const TaskbarLayoutMode mode)
{
    // 只在界面线程的 main 中设置一次，之后只读。
    g_runningMode = mode;
}

TaskbarLayoutMode TaskbarLayoutSettings::runningMode()
{
    return g_runningMode;
}

bool TaskbarLayoutSettings::loadFloatingPosition(QPoint* position)
{
    // 两个坐标都存在且能转换为整数时才视为有效位置。
    if (position == nullptr)
    {
        return false;
    }
    QSettings settings(settingsFilePath(), QSettings::IniFormat);
    const QVariant xValue = settings.value(QString::fromLatin1(layout::kFloatingXKey));
    const QVariant yValue = settings.value(QString::fromLatin1(layout::kFloatingYKey));
    bool xValid = false;
    bool yValid = false;
    const int x = xValue.toInt(&xValid);
    const int y = yValue.toInt(&yValid);
    if (!xValue.isValid() || !yValue.isValid() || !xValid || !yValid)
    {
        return false;
    }
    *position = QPoint(x, y);
    return true;
}

void TaskbarLayoutSettings::saveFloatingPosition(const QPoint& position)
{
    // 拖动结束时调用一次，立即落盘，避免进程被结束时丢失位置。
    QSettings settings(settingsFilePath(), QSettings::IniFormat);
    settings.setValue(QString::fromLatin1(layout::kFloatingXKey), position.x());
    settings.setValue(QString::fromLatin1(layout::kFloatingYKey), position.y());
    settings.sync();
}

bool TaskbarLayoutSettings::requestedModeFromArguments(const QStringList& arguments, TaskbarLayoutMode* mode)
{
    // argumentName：命令行参数名；inlinePrefix：等号写法的前缀。
    const QString argumentName = QString::fromLatin1(layout::kLayoutArgument);
    const QString inlinePrefix = argumentName + QLatin1Char('=');
    for (qsizetype index = 1; index < arguments.size(); ++index)
    {
        const QString& argument = arguments.at(index);
        if (argument == argumentName)
        {
            // 分开写法：下一个参数才是形态名称。
            if (index + 1 >= arguments.size())
            {
                return false;
            }
            return parseModeText(arguments.at(index + 1), mode);
        }
        if (argument.startsWith(inlinePrefix))
        {
            return parseModeText(argument.mid(inlinePrefix.size()), mode);
        }
    }
    return false;
}

QStringList TaskbarLayoutSettings::stripLayoutArguments(const QStringList& arguments)
{
    // 逐个复制参数，遇到 --layout 时连同其取值一起跳过。
    const QString argumentName = QString::fromLatin1(layout::kLayoutArgument);
    const QString inlinePrefix = argumentName + QLatin1Char('=');
    QStringList strippedArguments;
    for (qsizetype index = 0; index < arguments.size(); ++index)
    {
        const QString& argument = arguments.at(index);
        if (argument == argumentName)
        {
            if (index + 1 < arguments.size())
            {
                ++index;
            }
            continue;
        }
        if (argument.startsWith(inlinePrefix))
        {
            continue;
        }
        strippedArguments.append(argument);
    }
    return strippedArguments;
}

unsigned int TaskbarLayoutSettings::applyLayoutMessageId()
{
    // 消息号在进程内只登记一次；同名登记在全系统返回同一个值。
    static const UINT messageId = ::RegisterWindowMessageW(layout::kApplyLayoutMessageName);
    return messageId;
}

bool TaskbarLayoutSettings::forwardModeToRunningInstance(const TaskbarLayoutMode mode)
{
    // 广播只投递给顶层窗口；其它程序不认识这个登记消息会直接忽略。
    const UINT messageId = applyLayoutMessageId();
    if (messageId == 0)
    {
        return false;
    }
    return ::PostMessageW(
        HWND_BROADCAST,
        messageId,
        static_cast<WPARAM>(static_cast<int>(mode)),
        static_cast<LPARAM>(layout::kApplyLayoutMagic)) != FALSE;
}
