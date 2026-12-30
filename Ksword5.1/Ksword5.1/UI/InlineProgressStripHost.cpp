#include "InlineProgressStripHost.h"

// ============================================================
// InlineProgressStripHost.cpp
// 作用：实现进度行的登记、取回与“插在某控件所在行之后”的插入方式。
// 登记对象是 owner 的直接子对象，不进入任何布局，也不可见；
// 它只持有一个 QPointer，进度行随所在布局的父控件销毁后自动变为空。
// ============================================================

#include "InlineProgressStrip.h"

#include <QBoxLayout>
#include <QLayout>
#include <QLayoutItem>
#include <QObject>
#include <QPointer>
#include <QWidget>

namespace ks::ui
{
    namespace
    {
        // InlineProgressStripHolder：挂在 owner 名下的登记对象。
        // 不声明 Q_OBJECT：只需要 QObject 的父子生命周期与对象名，不需要信号槽或元对象。
        class InlineProgressStripHolder final : public QObject
        {
        public:
            // 构造函数作用：以 owner 为父创建登记对象。
            // 传入：parent 为页面根控件。
            explicit InlineProgressStripHolder(QObject* parent)
                : QObject(parent)
            {
            }

            QPointer<InlineProgressStrip> strip; // strip：登记的进度行；随宿主销毁自动置空。
        };

        // findHolder 作用：在 owner 的直接子对象里按登记名找登记对象。
        // 传入：owner 为页面根控件；key 为登记名。
        // 传出：登记对象；未找到返回 nullptr。
        InlineProgressStripHolder* findHolder(const QObject* owner, const QString& key)
        {
            if (owner == nullptr || key.isEmpty())
            {
                return nullptr;
            }
            // 只查直接子对象：登记对象永远挂在 owner 下，不需要递归整棵树。
            QObject* const candidate = owner->findChild<QObject*>(key, Qt::FindDirectChildrenOnly);
            return dynamic_cast<InlineProgressStripHolder*>(candidate);
        }

        // registerStrip 作用：把进度行登记到 owner 名下；已有登记对象时只替换指针。
        // 传入：owner 为页面根控件；key 为登记名；strip 为进度行。
        void registerStrip(QWidget* owner, const QString& key, InlineProgressStrip* strip)
        {
            InlineProgressStripHolder* holder = findHolder(owner, key);
            if (holder == nullptr)
            {
                // 首次登记：创建不可见的登记对象，对象名即登记名。
                holder = new InlineProgressStripHolder(owner);
                holder->setObjectName(key);
            }
            holder->strip = strip;
        }

        // itemContainsWidget 作用：判断布局项是否就是 target 或包含 target。
        // 传入：item 为布局项；target 为要找的控件。
        // 传出：控件项等于 target 或是其祖先、子布局递归包含 target 时返回 true。
        bool itemContainsWidget(QLayoutItem* item, QWidget* target)
        {
            if (item == nullptr || target == nullptr)
            {
                return false;
            }
            // 控件项：本身就是 target，或是 target 的祖先容器（如工具条外壳）。
            if (QWidget* const widget = item->widget())
            {
                return widget == target || widget->isAncestorOf(target);
            }
            // 子布局项：逐项递归，覆盖“工具行是一层嵌套 QHBoxLayout”的常见结构。
            if (QLayout* const layout = item->layout())
            {
                for (int index = 0; index < layout->count(); ++index)
                {
                    if (itemContainsWidget(layout->itemAt(index), target))
                    {
                        return true;
                    }
                }
            }
            return false;
        }

        // asVerticalBox 作用：判断布局是否为纵向 QBoxLayout。
        // 传入：layout 为任意布局；传出：纵向盒布局返回对应指针，否则返回 nullptr。
        QBoxLayout* asVerticalBox(QLayout* layout)
        {
            auto* const box = qobject_cast<QBoxLayout*>(layout);
            if (box == nullptr)
            {
                return nullptr;
            }
            const QBoxLayout::Direction direction = box->direction();
            const bool vertical = direction == QBoxLayout::TopToBottom || direction == QBoxLayout::BottomToTop;
            return vertical ? box : nullptr;
        }
    }

    InlineProgressStrip* InstallInlineProgressStrip(QWidget* owner, const QString& key,
        QBoxLayout* layout, const int index)
    {
        if (owner == nullptr || key.isEmpty())
        {
            return nullptr;
        }
        // 同名已登记：直接复用，保证每个区域只有一条进度行。
        if (InlineProgressStrip* const existing = FindInlineProgressStrip(owner, key))
        {
            return existing;
        }

        // 新建进度行：默认隐藏，start() 后延迟显示，不占位。
        auto* const strip = new InlineProgressStrip(owner);
        if (layout != nullptr)
        {
            // position：越界位置一律追加到末尾，QBoxLayout 不接受超出项数的插入位置。
            const int count = layout->count();
            const int position = (index < 0 || index > count) ? count : index;
            layout->insertWidget(position, strip);
        }
        registerStrip(owner, key, strip);
        return strip;
    }

    InlineProgressStrip* InsertInlineProgressStripAfter(QWidget* owner, const QString& key, QWidget* anchor)
    {
        if (owner == nullptr || key.isEmpty() || anchor == nullptr)
        {
            return nullptr;
        }
        if (InlineProgressStrip* const existing = FindInlineProgressStrip(owner, key))
        {
            return existing;
        }

        // 沿父控件链向上：每一层检查其布局是否为纵向盒布局且包含 anchor 所在的一项。
        QWidget* current = anchor;
        while (current != nullptr)
        {
            QWidget* const parent = current->parentWidget();
            if (parent == nullptr)
            {
                break;
            }
            if (QBoxLayout* const box = asVerticalBox(parent->layout()))
            {
                for (int itemIndex = 0; itemIndex < box->count(); ++itemIndex)
                {
                    if (itemContainsWidget(box->itemAt(itemIndex), anchor))
                    {
                        // 找到所在项：紧随其后插入并登记。
                        return InstallInlineProgressStrip(owner, key, box, itemIndex + 1);
                    }
                }
            }
            // 到达 owner 仍未找到时停止，不越过页面根去改外部布局。
            if (parent == owner)
            {
                break;
            }
            current = parent;
        }
        return nullptr;
    }

    InlineProgressStrip* FindInlineProgressStrip(const QObject* owner, const QString& key)
    {
        InlineProgressStripHolder* const holder = findHolder(owner, key);
        return holder != nullptr ? holder->strip.data() : nullptr;
    }
}
