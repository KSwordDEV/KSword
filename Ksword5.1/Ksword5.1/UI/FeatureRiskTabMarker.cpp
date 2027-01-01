// ============================================================
// FeatureRiskTabMarker.cpp
// 作用：FeatureRiskTabMarker.h 的实现：按功能目录标签换页签图标、写后果说明。
// 约定：标签来源只有 FeatureCatalogEntries()，与侧栏功能目录显示的“高危 / 实验”保持一致。
// ============================================================

#include "FeatureRiskTabMarker.h"

#include "FeatureCatalog.h"
#include "../Internationalization/LanguageManager.h"

#include <QString>
#include <QTabWidget>
#include <QWidget>

#include <cstring> // std::strcmp：比较目录里的 Dock 键与页 id（静态 C 字符串）。

namespace ks::ui
{
    namespace
    {
        // kHighRiskTabIconPath：高危页签的统一标识图标（警告三角，qrc 已登记）。
        constexpr char kHighRiskTabIconPath[] = ":/Icon/rxpf_keep_modified.svg";

        // catalogFlagsForPage 作用：在功能目录里查找页签对应条目的标签位。
        // 调用方式：const unsigned flags = catalogFlagsForPage("misc", "misc.dse");
        // 传入：dockKey / pageId 为 Dock 键与页 id。传出：FeatureFlag 组合；找不到或参数为空时返回 0。
        unsigned catalogFlagsForPage(const char* dockKey, const char* pageId)
        {
            if (dockKey == nullptr || pageId == nullptr || dockKey[0] == '\0' || pageId[0] == '\0')
            {
                return 0;
            }
            // 目录是静态表，条目不多，逐条比较即可；菜单项条目的 Dock 键为空，自然不会匹配。
            for (const FeatureEntry& entry : FeatureCatalogEntries())
            {
                if (entry.dockKey == nullptr || entry.pageId == nullptr)
                {
                    continue;
                }
                if (std::strcmp(entry.dockKey, dockKey) == 0 && std::strcmp(entry.pageId, pageId) == 0)
                {
                    return entry.flags;
                }
            }
            return 0;
        }
    }

    QIcon FeatureRiskTabIcon(const char* dockKey, const char* pageId, const QIcon& fallbackIcon)
    {
        // flags：目录标签；高危优先于实验，同时带两种标签的页签按高危标识。
        const unsigned flags = catalogFlagsForPage(dockKey, pageId);
        if ((flags & FeatureHighRisk) != 0)
        {
            return QIcon(QString::fromLatin1(kHighRiskTabIconPath));
        }
        if ((flags & FeatureExperimental) != 0)
        {
            // 只标实验：用侧栏“实验室”分组的同一个图标，两处看到的标识一致。
            return QIcon(FeatureGroupIconPath(FeatureGroup::Lab));
        }
        return fallbackIcon;
    }

    void ApplyFeatureRiskTabToolTip(QTabWidget* tabs, QWidget* page, const char* dockKey, const char* pageId)
    {
        if (tabs == nullptr || page == nullptr)
        {
            return;
        }
        // tabIndex：页面在页签控件里的位置；不在其中时不写。
        const int tabIndex = tabs->indexOf(page);
        if (tabIndex < 0)
        {
            return;
        }

        // highRisk / experimental：目录里的两种标签；需驱动不属于风险，不写进说明。
        const unsigned flags = catalogFlagsForPage(dockKey, pageId);
        const bool highRisk = (flags & FeatureHighRisk) != 0;
        const bool experimental = (flags & FeatureExperimental) != 0;

        // 每种组合一整句源文，便于整句翻译；目录没标的页签不加说明。
        if (highRisk && experimental)
        {
            tabs->setTabToolTip(tabIndex, ks::i18n::sourceText(QStringLiteral(
                "高危 · 实验：功能仍在验证，可能导致蓝屏或系统无法启动，建议先在虚拟机中试用")));
        }
        else if (highRisk)
        {
            tabs->setTabToolTip(tabIndex, ks::i18n::sourceText(QStringLiteral(
                "高危：会改动系统关键设置或磁盘数据，操作不当可能导致蓝屏、无法开机或数据丢失")));
        }
        else if (experimental)
        {
            tabs->setTabToolTip(tabIndex, ks::i18n::sourceText(QStringLiteral(
                "实验：功能仍在验证，结果可能不准确")));
        }
    }
}
