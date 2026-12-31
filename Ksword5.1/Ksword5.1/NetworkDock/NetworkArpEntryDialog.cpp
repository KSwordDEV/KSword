#include "../Framework.h"
#include "NetworkArpEntryDialog.h"

// ============================================================
// NetworkArpEntryDialog.cpp
// 作用：
// 1) 实现“新增ARP”参数对话框：一个“静态 ARP 项”分区，IPv4、MAC、接口索引三行字段；
// 2) 对话框使用 SecondaryPageLayout 的窗口/分区/底栏，字段由 ParameterForm 排列并带说明行；
// 3) 确认时用 ks::network 的解析函数校验 IPv4 与 MAC，不合法的字段下方显示原因并保持窗口打开。
// ============================================================

#include "../UI/NumericValueEdit.h"
#include "../UI/ParameterForm.h"
#include "../UI/ParameterWorkspace.h"
#include "../UI/SecondaryPageLayout.h"

#include <QDialog>
#include <QDialogButtonBox>
#include <QGroupBox>
#include <QLineEdit>
#include <QPushButton>
#include <QVBoxLayout>

#include <climits>
#include <string>

namespace network_arp_dialog
{
    bool ExecAddArpEntryDialog(QWidget* parent, ArpEntryRequest* requestOut)
    {
        if (requestOut == nullptr)
        {
            return false;
        }

        // 1) 对话框外壳：二级窗口主题 + 内容布局，背景由共享入口显式填充。
        QDialog dialog(parent);
        dialog.setWindowTitle(QStringLiteral("新增ARP"));
        ks::ui::StyleSecondaryWindow(&dialog);
        dialog.resize(560, 360);
        auto* rootLayout = new QVBoxLayout(&dialog);
        ks::ui::StyleSecondaryContentLayout(rootLayout);

        // 2) “静态 ARP 项”分区：标题 + 一行用途说明 + 字段表单。
        auto* entrySection = new QGroupBox(QStringLiteral("静态 ARP 项"), &dialog);
        auto* sectionLayout = new QVBoxLayout(entrySection);
        ks::ui::StyleSecondarySection(entrySection);
        ks::ui::SetParameterSectionDescription(entrySection,
            QStringLiteral("写入后该 IPv4 地址固定解析到填写的 MAC 地址"));
        auto* entryForm = new ks::ui::ParameterForm(entrySection);
        sectionLayout->addWidget(entryForm);

        // ipEdit / ipRow：IPv4 地址输入框及其字段行（校验说明写在字段下方）。
        auto* ipEdit = new QLineEdit(entryForm);
        ipEdit->setPlaceholderText(QStringLiteral("192.168.1.10"));
        ks::ui::ParameterFieldRow* ipRow = entryForm->addField(QStringLiteral("IPv4地址"), ipEdit,
            QStringLiteral("要固定解析的 IPv4 地址，点分十进制"));

        // macEdit / macRow：MAC 地址输入框及其字段行；解析函数同时接受 - 与 : 分隔。
        auto* macEdit = new QLineEdit(entryForm);
        macEdit->setPlaceholderText(QStringLiteral("AA-BB-CC-DD-EE-FF"));
        ks::ui::ParameterFieldRow* macRow = entryForm->addField(QStringLiteral("MAC地址"), macEdit,
            QStringLiteral("六组两位十六进制，用 - 或 : 分隔"));

        // interfaceEdit：接口索引，十进制整数，范围与默认值沿用原输入框（1 ~ INT_MAX，默认 1）。
        auto* interfaceEdit = new ks::ui::NumericValueEdit(entryForm, 10);
        interfaceEdit->setRange(1, static_cast<quint64>(INT_MAX));
        interfaceEdit->setValue(1);
        entryForm->addField(QStringLiteral("接口索引"), interfaceEdit,
            QStringLiteral("网卡的接口编号，可在列表“接口索引”列查看"));

        rootLayout->addWidget(entrySection);
        rootLayout->addStretch(1);

        // 3) 固定底栏：“新增”先校验再关闭，“取消”直接关闭。
        auto* buttonBox = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel, &dialog);
        buttonBox->button(QDialogButtonBox::Ok)->setText(QStringLiteral("新增"));
        buttonBox->button(QDialogButtonBox::Cancel)->setText(QStringLiteral("取消"));
        ks::ui::StyleSecondaryButtonBox(buttonBox);
        ks::ui::StyleSecondaryFooter(buttonBox);
        QObject::connect(buttonBox, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        rootLayout->addWidget(buttonBox);

        // 4) 确认校验：IPv4 与 MAC 用原解析函数，接口索引由输入框自身校验；全部合法才关闭窗口。
        ArpEntryRequest parsed; // parsed：最近一次确认时解析出的参数，只有校验通过时才输出。
        QObject::connect(buttonBox, &QDialogButtonBox::accepted, &dialog, [&]()
        {
            parsed = ArpEntryRequest{};
            parsed.ipText = ipEdit->text().trimmed();
            parsed.macText = macEdit->text().trimmed();

            // ipValid / macValid / interfaceValid：三项输入各自是否合法。
            const bool ipValid = ks::network::TryParseIpv4Text(parsed.ipText.toStdString(), &parsed.ipv4HostOrder);
            std::string macErrorText; // macErrorText：解析函数给出的英文原因，只用于调试，不显示给用户。
            const bool macValid = ks::network::TryParseMacAddressText(
                parsed.macText.toStdString(), &parsed.macBytes, &macErrorText);
            bool interfaceValid = false;
            const quint64 interfaceIndex = interfaceEdit->value(&interfaceValid);

            ipRow->setValidationMessage(ipValid ? QString() : QStringLiteral("IPv4 地址格式不正确。"));
            macRow->setValidationMessage(macValid ? QString() : QStringLiteral("MAC 地址格式不正确。"));
            if (!ipValid)
            {
                ipEdit->setFocus();
                return;
            }
            if (!macValid)
            {
                macEdit->setFocus();
                return;
            }
            if (!interfaceValid)
            {
                interfaceEdit->setFocus();
                return;
            }
            parsed.interfaceIndex = static_cast<std::uint32_t>(interfaceIndex);
            dialog.accept();
        });

        // 修改输入后清除对应字段的校验说明，恢复显示说明行。
        QObject::connect(ipEdit, &QLineEdit::textChanged, &dialog, [ipRow]()
        {
            ipRow->setValidationMessage(QString());
        });
        QObject::connect(macEdit, &QLineEdit::textChanged, &dialog, [macRow]()
        {
            macRow->setValidationMessage(QString());
        });

        // 5) 模态执行；结束后先断开引用局部变量的连接，避免对话框析构期间回调已销毁的局部对象。
        const int dialogResult = dialog.exec();
        QObject::disconnect(buttonBox, nullptr, &dialog, nullptr);
        QObject::disconnect(ipEdit, nullptr, &dialog, nullptr);
        QObject::disconnect(macEdit, nullptr, &dialog, nullptr);
        if (dialogResult != QDialog::Accepted)
        {
            return false;
        }
        *requestOut = parsed;
        return true;
    }
}
