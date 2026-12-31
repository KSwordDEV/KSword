#pragma once

#include <QByteArray>
#include <QString>
#include <QWidget>
#include "../UI/PageNavigationTabCatalog.h"

namespace ks::ui
{
    class HexView;
    class AsyncOperation;
}
class QComboBox;
class QLabel;
class QLineEdit;
class QPlainTextEdit;
class QPushButton;
class QStackedWidget;
class QTabWidget;
class QTimer;

struct RegistryValueDraft
{
    QString name;
    quint32 type = 0;
    QByteArray data;
};

// Backend-independent registry draft editor. setValue establishes an immutable
// baseline; the owning Dock validates target identity, writes and reads back.
// value() returns complete bytes, never a list/display preview or truncated data.
class RegistryValueEditorWidget final : public QWidget
{
    Q_OBJECT

public:
    static ks::ui::PageNavigationCatalog navigationCatalog(const RegistryValueEditorWidget* existing = nullptr);
    QWidget* activateNavigationDescriptor(const QString& id);

    explicit RegistryValueEditorWidget(QWidget* parent = nullptr);
    ~RegistryValueEditorWidget() override;
    void setValue(const QString& keyPath, const QString& name, quint32 type,
        const QByteArray& raw, bool createMode = false);
    bool value(RegistryValueDraft* out, QString* errorOut = nullptr) const;
    bool isModified() const;
    void discardChanges();
    // installPageTourHost：
    // - 作用：在承载本编辑器的独立弹窗上启用逐页首次引导（宿主键 registry_value_editor，页 id 为 data/raw/compare）；
    // - 调用：弹窗创建并放入本编辑器后调用一次：editor->installPageTourHost(dialog)；
    // - 传入 window：承载本编辑器的弹窗（顶层窗口）；为空时什么都不做；传出：无。
    // - 注意：内嵌在注册表 Dock 里时不要调用，主窗口已按页面目录处理逐页引导。
    void installPageTourHost(QWidget* window);

signals:
    void draftChanged();

protected:
    void changeEvent(QEvent* event) override;

private:
    ks::ui::PageNavigationTabCatalog m_navigationTabs;

    quint32 currentType() const;
    void loadTypedEditor();
    void loadHexEditor();
    void updateComparison();
    void updateState();
    void editText();
    void prepareTextDraft();
    void invalidateDraftPreparation();
    void editNumber(bool hexadecimal);
    void stageBytes(const QByteArray& bytes);
    void changeType();
    void changeTab(int index);
    void importBytes();
    void exportBytes();
    void resizeBytes();
    void chooseConsoleColor();
    void updateExpandPreview();
    void updateConsoleColor();
    bool isConsoleColor() const;
    void applyControlStyles();

    QLabel* m_path = nullptr;
    QLineEdit* m_name = nullptr;
    QComboBox* m_type = nullptr;
    QLabel* m_metadata = nullptr;
    QLabel* m_state = nullptr;
    QPushButton* m_discard = nullptr;
    QTabWidget* m_tabs = nullptr;
    QStackedWidget* m_typedPages = nullptr;
    QPlainTextEdit* m_text = nullptr;
    QLabel* m_expandedTitle = nullptr;
    QPlainTextEdit* m_expanded = nullptr;
    QPlainTextEdit* m_multi = nullptr;
    QLineEdit* m_hexNumber = nullptr;
    QLineEdit* m_decimalNumber = nullptr;
    QLabel* m_range = nullptr;
    QPushButton* m_consoleColor = nullptr;
    ks::ui::HexView* m_hex = nullptr;
    QLineEdit* m_resizeSize = nullptr;
    ks::ui::HexView* m_before = nullptr;
    ks::ui::HexView* m_after = nullptr;

    QTimer* m_textPreparationTimer = nullptr;
    ks::ui::AsyncOperation* m_textOperation = nullptr;
    ks::ui::AsyncOperation* m_importOperation = nullptr;
    ks::ui::AsyncOperation* m_exportOperation = nullptr;
    bool m_textPreparationPending = false;
    bool m_importPending = false;

    QString m_keyPath;
    QString m_originalName;
    quint32 m_originalType = 0;
    QByteArray m_original;
    QByteArray m_working;
    QString m_originalTypedText;
    QString m_dataError;
    QString m_operationError;
    QString m_formatWarning;
    bool m_originalTypedValid = false;
    bool m_createMode = false;
    bool m_syncing = false;
    bool m_typedNeedsRefresh = false;
    bool m_hexNeedsRefresh = false;
    bool m_comparisonNeedsRefresh = true;
    bool m_comparisonBaselineNeedsRefresh = true;
    quint64 m_revision = 0;
};
