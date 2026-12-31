#include "MonitorTextViewer.h"
#include "../UI/PageControlStyle.h"
#include "../theme.h"
#include "../UI/CodeEditorWidget.h"
#include "../UI/DetailDialogChrome.h"
#include "../UI/PageTour.h"
#include "../UI/UI_All.h"

// ============================================================
// MonitorTextViewer.cpp
// 作用：
// 1) 统一创建原生字段详情窗口；
// 2) 事件属性使用字段模型，原始 provider payload 独立只读展示；
// 3) 非模态显示，方便用户边看事件列表边对照原始详情。
// ============================================================

#include <QDialog>
#include <QDialogButtonBox>
#include <QPointer>
#include <QVBoxLayout>
#include <QTabWidget>
#include <QVector>
#include "../Internationalization/LanguageManager.h"

namespace monitor_text_viewer
{
    QString MonitorDocument::toPlainText(const bool localize) const
    {
        const QString fieldsText = fields.toPlainText(localize);
        if (rawPayload.isEmpty()) return fieldsText;
        const QString label = localize ? ks::i18n::sourceText(QStringLiteral("返回详情")) : QStringLiteral("返回详情");
        return fieldsText + QLatin1Char('\n') + label + QStringLiteral(":\n") + rawPayload;
    }
    void showReadOnlyDocumentWindow(QWidget* parentWidget, const QString& titleText,
        const MonitorDocument& document, const QString& virtualPathText)
    {
        auto* dialog = new QDialog(parentWidget);
        dialog->setAttribute(Qt::WA_DeleteOnClose, true);
        dialog->setObjectName(QStringLiteral("monitor_native_document"));
        dialog->setWindowTitle(titleText.trimmed().isEmpty() ? ks::i18n::sourceText(QStringLiteral("详情查看")) : titleText);
        ks::ui::applyResponsiveWindowGeometry(dialog, parentWidget, QSize(980, 720), QSize(480, 360));
        dialog->setModal(false);
        dialog->setStyleSheet(KswordTheme::OpaqueDialogStyle(dialog->objectName()));
        auto* layout = new QVBoxLayout(dialog);
        // 对象摘要保持在导航上方；属性卡片和原始数据分别负责自己的滚动。
        layout->addWidget(ks::ui::CreateDetailSummaryHeader(dialog,
            dialog->windowTitle(), virtualPathText, QIcon(QStringLiteral(":/Icon/process_details.svg"))));
        auto* fields = new ks::ui::StructuredFieldView(dialog);
        fields->setDocument(document.fields);
        fields->setToolTip(virtualPathText);
        auto* fieldPage = ks::ui::CreateDetailFieldProjection(fields, dialog);
        if (fieldPage != nullptr)
        {
            // 逐页引导目标：字段区
            fieldPage->setProperty("ks_tour_target", QStringLiteral("ks_monitor_event_fields"));
            // 逐页引导页 id：字段页（只有字段页时也按这个 id 显示引导）
            fieldPage->setProperty("ks_page_tour_id", QStringLiteral("fields"));
        }
        // tabs：有原始数据时的“属性 / 原始数据”页签；没有原始数据时为空，字段页直接放进窗口。
        QTabWidget* tabs = nullptr;
        if (document.rawPayload.isEmpty()) layout->addWidget(fieldPage, 1);
        else {
            tabs = new QTabWidget(dialog);
            ks::ui::StylePageTabs(tabs);
            tabs->addTab(fieldPage, ks::i18n::sourceText(QStringLiteral("属性")));
            auto* raw = new CodeEditorWidget(tabs);
            // 逐页引导页 id：原始数据页
            raw->setProperty("ks_page_tour_id", QStringLiteral("raw"));
            raw->setReadOnly(true);
            raw->setRawText(document.rawPayload);
            tabs->addTab(raw, ks::i18n::sourceText(QStringLiteral("原始数据")));
            ks::ui::SetDetailTabGroups(tabs, {{ks::ui::DetailNavigationKind::General, {0}},
                {ks::ui::DetailNavigationKind::Content, {1}}});
            layout->addWidget(ks::ui::CreateDetailTabShell(tabs, dialog), 1);
        }
        auto* buttons = new QDialogButtonBox(QDialogButtonBox::Close, dialog);
        QObject::connect(buttons, &QDialogButtonBox::rejected, dialog, &QDialog::reject);
        QObject::connect(buttons, &QDialogButtonBox::accepted, dialog, &QDialog::accept);
        layout->addWidget(buttons);
        ks::ui::ApplyDetailDialogChrome(dialog);

        // 逐页引导：窗口首次显示或切换“属性 / 原始数据”时检查一次，宿主键为 monitor_event_detail。
        // tourTabs：页签的弱引用，供当前页 id 函数读取；没有页签时固定返回字段页 id。
        const QPointer<QTabWidget> tourTabs(tabs);
        QVector<QTabWidget*> tourTabList; // tourTabList：切页时触发检查的页签控件，没有原始数据时为空。
        if (tabs != nullptr)
        {
            tourTabList.append(tabs);
        }
        ks::ui::InstallPageTourHost(dialog, QStringLiteral("monitor_event_detail"), tourTabList,
            [tourTabs]() -> QString
            {
                // 有页签时取当前页登记的页 id；只有字段页时返回 fields。
                if (!tourTabs.isNull())
                {
                    return ks::ui::PageTourIdOfTabPage(tourTabs->currentWidget());
                }
                return QStringLiteral("fields");
            });
        dialog->show();
        dialog->raise();
        dialog->activateWindow();
    }
    void showReadOnlyDocumentWindow(QWidget* parentWidget, const QString& titleText,
        const ks::ui::FieldDocument& document, const QString& virtualPathText)
    {
        showReadOnlyDocumentWindow(parentWidget, titleText, MonitorDocument{document, {}}, virtualPathText);
    }


}
