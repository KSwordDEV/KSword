#pragma once

#include "../Framework.h"
#include "../UI/PrimaryPageStyle.h"
#include <QBoxLayout>
#include <QDialog>
#include <QPointer>
#include <QScrollArea>
#include <QScrollBar>
#include <QSplitter>
#include <QTimer>
#include <vector>

namespace ks::monitor
{
    // 只借控件，不持有筛选业务；弹窗结束或宿主销毁时按原布局槽位归还。
    class FilterPanelLease final : public QWidget
    {
    public:
        // owner为原业务页，dialog为一次弹窗，parent为其Tab正文；均只能在GUI线程调用。
        FilterPanelLease(QWidget* owner, QDialog* dialog, QWidget* parent, bool scrollBody = false)
            : QWidget(parent)
        {
            ks::ui::StyleWorkspacePage(this, 0); // 页根主题交给共享入口，弹窗外框由调用方SecondaryPageLayout拥有。
            auto* root = new QVBoxLayout(this); // 筛选正文沿用一处滚动责任。
            root->setContentsMargins(0, 0, 0, 0);
            root->setSpacing(6);
            auto* body = new QWidget(this); // 容纳原筛选控件，不复制任何草稿。
            m_body = new QVBoxLayout(body);
            m_body->setContentsMargins(0, 0, 0, 0);
            m_body->setSpacing(6);
            if (scrollBody)
            {
                auto* scroll = new QScrollArea(this); // ETW原正文没有滚动，借用时由此承载。
                scroll->setWidgetResizable(true);
                scroll->setFrameShape(QFrame::NoFrame);
                scroll->setWidget(body);
                root->addWidget(scroll, 1);
            }
            else
            {
                root->addWidget(body, 1);
            }
            m_actions = new QHBoxLayout(); // 原“应用”按钮可留在固定底栏。
            root->addLayout(m_actions);
            connect(dialog, &QDialog::finished, this, [this]() { restore(); });
            connect(owner, &QObject::destroyed, this, [this]() { delete this; });
        }

        // 析构先归位业务控件，再让Qt删除空借用外壳，支持弹窗未发finished的销毁路径。
        ~FilterPanelLease() override { restore(); }

        // 输入原控件，返回是否取得唯一借用权；fixedAction仅用于原应用按钮。
        bool borrow(QWidget* widget, bool fixedAction = false)
        {
            if (!widget || widget->property("ksword_filter_borrowed").toBool())
            {
                return false;
            }
            Slot slot; // 原父对象、槽位、显隐和分割比例均属于本次借用记录。
            slot.widget = widget;
            slot.parent = widget->parentWidget();
            slot.hidden = widget->isHidden();
            for (auto* bar : widget->findChildren<QScrollBar*>())
            {
                slot.scrolls.push_back({bar, bar->value()}); // 布局借出不改变原列表/规则的滚动草稿。
            }
            slot.placeholder = new QWidget(slot.parent);
            slot.splitter = qobject_cast<QSplitter*>(slot.parent.data());
            if (slot.splitter)
            {
                slot.sizes = slot.splitter->sizes();
                slot.splitter->replaceWidget(slot.splitter->indexOf(widget), slot.placeholder);
            }
            else
            {
                slot.layout = slot.parent ? slot.parent->layout() : nullptr;
                QLayoutItem* old = slot.layout ? slot.layout->replaceWidget(widget, slot.placeholder) : nullptr;
                if (!old)
                {
                    delete slot.placeholder;
                    return false;
                }
                delete old;
            }
            widget->setProperty("ksword_filter_borrowed", true);
            slot.placeholder->hide();
            if (fixedAction)
            {
                m_actions->addWidget(widget);
            }
            else
            {
                m_body->addWidget(widget, 1);
            }
            widget->show();
            m_slots.push_back(std::move(slot));
            return true;
        }

        // 关闭后只归位，不应用或撤销草稿；控件内部选择、展开与滚动对象保持原身份。
        void restore()
        {
            for (auto& slot : m_slots)
            {
                if (!slot.widget || !slot.parent || !slot.placeholder)
                {
                    continue;
                }
                if (slot.splitter)
                {
                    slot.splitter->replaceWidget(slot.splitter->indexOf(slot.placeholder), slot.widget);
                    slot.splitter->setSizes(slot.sizes);
                }
                else if (slot.layout)
                {
                    delete slot.layout->replaceWidget(slot.placeholder, slot.widget);
                }
                slot.widget->setProperty("ksword_filter_borrowed", false);
                slot.widget->setVisible(!slot.hidden);
                const auto scrolls = slot.scrolls; // 等归位布局计算范围后再恢复借出前的滚动值。
                const QPointer<QWidget> restored = slot.widget; // 延迟回调不能延长业务控件寿命。
                QTimer::singleShot(0, slot.widget, [restored, scrolls]()
                {
                    if (!restored || restored->property("ksword_filter_borrowed").toBool())
                    {
                        return;
                    }
                    for (const auto& scroll : scrolls)
                    {
                        if (scroll.first)
                        {
                            scroll.first->setValue(scroll.second);
                        }
                    }
                });
                delete slot.placeholder;
            }
            m_slots.clear();
        }

    private:
        struct Slot
        {
            QPointer<QWidget> widget; // 借出的原控件。
            QPointer<QWidget> parent; // 归位时仍存活的原父对象。
            QPointer<QWidget> placeholder; // 保留原索引的空槽。
            QPointer<QLayout> layout; // 普通布局的真实拥有者。
            QPointer<QSplitter> splitter; // 分割器具有独立索引及比例语义。
            QList<int> sizes; // 借出前的分割比例。
            std::vector<std::pair<QPointer<QScrollBar>, int>> scrolls; // 原控件全部内置滚动位置。
            bool hidden = false; // 原显隐草稿不随弹窗改变。
        };
        QVBoxLayout* m_body = nullptr; // 借用正文外壳，不拥有业务模型。
        QHBoxLayout* m_actions = nullptr; // 固定原动作。
        std::vector<Slot> m_slots; // 本次借用的逐控件归位账。
    };
}
