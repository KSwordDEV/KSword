#include "../Framework.h"
#include "DetachableSplitterPane.h"
#include "SecondaryPageLayout.h"
#include "UI_All.h"
#include "../Internationalization/LanguageManager.h"

#include <QAbstractButton>
#include <QDialog>
#include <QEvent>
#include <QPointer>
#include <QPushButton>
#include <QSplitter>
#include <QVBoxLayout>

namespace ks::ui
{
namespace
{
    // 只管理一个明确splitter槽的借出与归还，不创建数据副本、采集任务或第二业务owner。
    class DetachedPane final : public QObject
    {
    public:
        // 输入原宿主、正文和触发按钮；文本为调用方提供的静态源文案，随语言事件刷新。
        DetachedPane(QSplitter* host, QWidget* content, QAbstractButton* button,
            const char* titleSource, const char* detachSource, const char* restoreSource)
            : QObject(host), m_host(host), m_content(content), m_button(button),
              m_title(titleSource), m_detach(detachSource), m_restore(restoreSource)
        {
            m_window = new QDialog(host, Qt::Window | Qt::WindowTitleHint | Qt::WindowSystemMenuHint |
                Qt::WindowMinMaxButtonsHint | Qt::WindowCloseButtonHint); // 正常独立工具窗保留最大化。
            m_window->setObjectName(content->objectName() + QStringLiteral("_window"));
            m_window->setAttribute(Qt::WA_QuitOnClose, false);
            StyleSecondaryManagerWindow(m_window); // 共享不透明表面及专业控件布局保护。
            m_window->installEventFilter(this);
            connect(m_window, &QDialog::rejected, this, [this]() { restore(); }); // Esc回嵌；最小化只改变窗口状态。
            m_windowLayout = new QVBoxLayout(m_window);
            m_windowLayout->setContentsMargins(0, 0, 0, 0); // 内容自身拥有6px页根留白。
            applyResponsiveWindowGeometry(m_window, host, QSize(1100, 760), QSize(640, 420));

            m_placeholder = new QWidget(m_window); // 未借出前停放在窗内，不能被splitter自动插入第二槽。
            m_placeholder->hide();
            auto* layout = new QVBoxLayout(m_placeholder); // 空态自然高度，不占满参数或数据区。
            layout->setContentsMargins(6, 6, 6, 6);
            m_return = new QPushButton(m_placeholder);
            layout->addWidget(m_return, 0, Qt::AlignCenter);
            connect(m_return, &QPushButton::clicked, this, [this]() { restore(); });
            connect(button, &QAbstractButton::clicked, this, [this]()
            {
                if (m_detached)
                {
                    restore();
                }
                else
                {
                    detach();
                }
            });
            updateText();
        }

    protected:
        // 原生关闭和Esc经同一个归还入口，窗口隐藏后继续复用，不销毁业务正文。
        bool eventFilter(QObject* watched, QEvent* event) override
        {
            if (watched == m_window && event->type() == QEvent::Close)
            {
                restore();
                event->accept();
                return true;
            }
            if (event->type() == QEvent::LanguageChange)
            {
                updateText();
            }
            return QObject::eventFilter(watched, event);
        }

    private:
        // 显示文字取共享翻译源；源标签由业务声明，控制器不持有业务对象身份。
        void updateText()
        {
            using ks::i18n::sourceText;
            const auto action = sourceText(QString::fromUtf8(m_detached ? m_restore : m_detach)); // 当前真实下一步动作。
            m_button->setToolTip(action);
            m_button->setAccessibleName(action);
            m_window->setWindowTitle(sourceText(QString::fromUtf8(m_title)));
            m_return->setText(sourceText(QString::fromUtf8(m_restore)));
            m_return->setToolTip(m_return->text());
        }

        // 冻结原槽尺寸后才移走正文；图控件及其相机、选择、回调保持原对象。
        void detach()
        {
            if (!m_host || !m_content || m_detached)
            {
                return;
            }
            m_index = m_host->indexOf(m_content);
            if (m_index < 0)
            {
                return;
            }
            m_sizes = m_host->sizes();
            m_host->replaceWidget(m_index, m_placeholder);
            m_windowLayout->addWidget(m_content);
            m_detached = true;
            m_placeholder->show();
            m_content->show();
            updateText();
            // 从最小化状态回嵌后再次分离应立即可见，同时保留用户选择的最大化状态。
            if (m_window->isMinimized())
            {
                m_window->setWindowState(m_window->windowState() & ~Qt::WindowMinimized);
            }
            m_window->show();
        }

        // 关闭或按钮归还只修改宿主关系；原splitter比例恢复，采样始终由原会话推进。
        void restore()
        {
            if (!m_host || !m_content || !m_detached)
            {
                return;
            }
            m_detached = false; // Hide事件可能重入，先提交状态再移动控件。
            m_windowLayout->removeWidget(m_content);
            m_host->replaceWidget(m_host->indexOf(m_placeholder), m_content);
            m_placeholder->hide();
            m_placeholder->setParent(m_window); // replaceWidget归还旧控件所有权，回停放窗避免泄漏或重复插槽。
            m_content->show();
            m_host->setSizes(m_sizes);
            m_window->hide();
            updateText();
        }

        QPointer<QSplitter> m_host; // 原槽拥有者，销毁后不执行回嵌。
        QPointer<QWidget> m_content; // 唯一专业正文，不保留第二模型。
        QAbstractButton* m_button; // 正文内原触发按钮。
        QDialog* m_window; // 原宿主拥有的独立窗，不借内容作为父对象。
        QVBoxLayout* m_windowLayout; // 借出期间唯一正文布局。
        QWidget* m_placeholder; // 原槽占位，回嵌后隐藏。
        QPushButton* m_return; // 空槽中的回嵌入口。
        QList<int> m_sizes; // 分离前原splitter各槽尺寸。
        int m_index = -1; // 分离前的槽位，首次点击才确定。
        bool m_detached = false; // 与实际宿主关系同步的状态。
        const char* m_title; // 静态窗口标题源。
        const char* m_detach; // 静态分离动作源。
        const char* m_restore; // 静态回嵌动作源。
    };
}

    void InstallDetachableSplitterPane(QSplitter* splitter, QWidget* content, QAbstractButton* button,
        const char* titleSource, const char* detachSource, const char* restoreSource)
    {
        if (splitter && content && button && splitter->indexOf(content) >= 0)
        {
            new DetachedPane(splitter, content, button, titleSource, detachSource, restoreSource);
        }
    }
}
