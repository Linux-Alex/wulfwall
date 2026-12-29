// Wulfwall — GUI dialogs.
// SPDX-License-Identifier: MIT
#include "dialogs/Dialogs.h"
#include "RemoteDeploy.h"
#include "gui/ComboIndicator.h"

#include "core/Paths.h"
#include "database/DeploymentRepository.h"
#include "deployment/DeploymentEngine.h"
#include "deployment/MockNftablesBackend.h"
#include "deployment/NftablesBackend.h"
#include "domain/BuiltinObjects.h"
#include "domain/ObjectType.h"

#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QSpinBox>
#include <QTabBar>
#include <QTabWidget>
#include <QTableWidget>
#include <QTextBrowser>
#include <QVBoxLayout>

#include <memory>

namespace ww::gui {
namespace {


QString joinNames(const application::Workspace &workspace, const QList<core::Uuid> &ids)
{
    if (ids.isEmpty())
        return QStringLiteral("Any");
    return workspace.objectNames(ids).join(QStringLiteral(", "));
}


namespace {

/// What each object type is for, how its value is written, and where it can be
/// used. Shown in the object editor so nobody has to guess.
struct TypeGuidance {
    const char *what;
    const char *value;
    const char *example;
    const char *usage;
};

TypeGuidance guidanceFor(domain::ObjectType type)
{
    using domain::ObjectType;
    switch (type) {
    case ObjectType::Ipv4Host:
        return {"A single IPv4 address.", "Dotted quad, no mask.",
                "10.20.30.40", "Source, Destination"};
    case ObjectType::Ipv6Host:
        return {"A single IPv6 address.", "Any RFC 4291 form; zone ids are ignored.",
                "2001:db8:20::40", "Source, Destination"};
    case ObjectType::Ipv4Subnet:
        return {"An IPv4 network. Use it for whole offices or Docker bridges.",
                "CIDR: address/prefix (0-32).", "10.20.30.0/24", "Source, Destination"};
    case ObjectType::Ipv6Subnet:
        return {"An IPv6 network.", "CIDR: address/prefix (0-128).", "2001:db8:20::/64",
                "Source, Destination"};
    case ObjectType::IpRange:
        return {"A contiguous span of addresses, when a subnet would be too wide.",
                "start-end, inclusive, same family.", "10.0.0.10-10.0.0.20",
                "Source, Destination"};
    case ObjectType::Fqdn:
        return {"A DNS name resolved to addresses. Resolution is explicit: a running "
                "policy is never rewritten when DNS changes.",
                "A host name.", "intranet.example.com",
                "Source, Destination (after resolution)"};
    case ObjectType::MacAddress:
        return {"A hardware address, for example a gateway that changes IPv6 privacy "
                "addresses.", "Six hex octets, ':' or '-'.", "02:42:ac:11:00:02",
                "Source, Destination"};
    case ObjectType::Interface:
        return {"A local network interface. Bind rules to it instead of to an address "
                "when the address is dynamic.",
                "Kernel interface name (max 15 chars).", "wg0", "Interface / Zone column"};
    case ObjectType::SecurityZone:
        return {"A named group of interfaces or networks; use it to keep policies "
                "readable across hosts.",
                "A label you choose.", "Internet-facing", "Interface / Zone column"};
    case ObjectType::DockerContainer:
        return {"A container discovered on a Docker host.",
                "Container name as Docker reports it.", "poseidon-web-1",
                "Source, Destination (resolved by discovery)"};
    case ObjectType::DockerNetwork:
        return {"A Docker network; matches its subnet as seen by the host.",
                "CIDR of the network.", "172.20.0.0/16", "Source, Destination, Zone"};
    case ObjectType::DockerLabelSelector:
        return {"Containers carrying a label, so a compose project can be matched "
                "without listing containers.",
                "key or key=value.", "com.example.role=web",
                "Source, Destination (resolved by discovery)"};
    case ObjectType::VpnPeer:
        return {"A WireGuard peer.", "Peer public key or its alias.", "peer-laptop",
                "Source, Destination (resolved by discovery)"};
    case ObjectType::VpnNetwork:
        return {"The address space handed to VPN clients. Remember that masquerading "
                "can hide the original client address.",
                "CIDR with a prefix.", "10.90.0.0/24", "Source, Destination, Zone"};
    case ObjectType::TcpService:
        return {"A single TCP port.", "Port number 1-65535.", "443", "Service"};
    case ObjectType::UdpService:
        return {"A single UDP port.", "Port number 1-65535.", "51820", "Service"};
    case ObjectType::IcmpService:
        return {"An ICMP type, or all of ICMP.", "Empty means all; or type, type/code, or a "
                "name such as echo-request.",
                "echo-request", "Service"};
    case ObjectType::PortRange:
        return {"A span of ports, applied to both TCP and UDP.",
                "start-end.", "32768-60999", "Service"};
    case ObjectType::Protocol:
        return {"A bare IP protocol, for rules that are not port based.",
                "Protocol name or number 0-255.", "gre", "Service"};
    case ObjectType::Schedule:
        return {"When a rule is active. Rules with a schedule are validated but the "
                "compiler does not emit time matches yet.",
                "JSON: always, or days plus a time window.",
                "{\"days\":[1,2,3,4,5],\"start\":\"08:00\",\"end\":\"18:00\"}",
                "Rule schedule"};
    case ObjectType::GroupStatic:
        return {"A hand-picked group. Members are references, so editing a member "
                "updates every rule and group that uses it.",
                "Manage the group on the Members tab.", "", "Every column"};
    case ObjectType::GroupDynamic:
        return {"A group resolved from DNS or Docker labels at discovery time.",
                "Selector for the resolution mode.", "com.example.role=web", "Every column"};
    case ObjectType::Any:
        return {"Built-in wildcard that matches everything.", "No value.", "",
                "Every column"};
    case ObjectType::GeoCountry:
    case ObjectType::GeoContinent:
        return {"A saved snapshot of geographic IPv4 and IPv6 prefixes.",
                "Refresh from Settings → Updates.", "", "Source and Destination in nftables access policies"};
    }
    return {"", "", "", ""};
}

} // namespace

} // namespace

ObjectPickerDialog::ObjectPickerDialog(application::Workspace &workspace, const ThemeManager &theme,
                                       const IconProvider &icons,
                                       QList<domain::ObjectType> allowedTypes, QWidget *parent,
                                       std::optional<core::Uuid> nodeScope)
    : QDialog(parent), m_workspace(workspace), m_allowed(std::move(allowedTypes))
{
    setWindowTitle(QStringLiteral("Select network objects"));
    resize(660, 580);

    auto *layout = new QVBoxLayout(this);
    auto *search = new QLineEdit;
    search->setPlaceholderText(QStringLiteral("Search by name, address or tag"));
    layout->addWidget(search);

    auto *table = new QTableWidget(0, 2);
    table->setHorizontalHeaderLabels({QStringLiteral("Object"), QStringLiteral("Value")});
    table->horizontalHeader()->setSectionResizeMode(QHeaderView::Interactive);
    table->setColumnWidth(0, 285);
    table->setColumnWidth(1, 260);
    table->verticalHeader()->hide();
    table->setShowGrid(false);
    table->setSelectionBehavior(QAbstractItemView::SelectRows);
    table->setSelectionMode(QAbstractItemView::ExtendedSelection);
    table->setEditTriggers(QAbstractItemView::NoEditTriggers);
    layout->addWidget(table, 1);

    const auto populate = [this, table, icons, tint = theme.tokens().text, search, nodeScope] {
        const QString needle = search->text().trimmed();
        table->setRowCount(0);
        for (const domain::NetworkObject &object : m_workspace.objectList()) {
            if ((nodeScope && !object.isAvailableOn(*nodeScope))
                || (!m_allowed.isEmpty() && !m_allowed.contains(object.type)))
                continue;
            if (!needle.isEmpty()
                && !object.name.contains(needle, Qt::CaseInsensitive)
                && !object.displayValue().contains(needle, Qt::CaseInsensitive)
                && !object.tags.join(QLatin1Char(' ')).contains(needle, Qt::CaseInsensitive)) {
                continue;
            }
            const int row = table->rowCount();
            table->insertRow(row);
            auto *nameItem = new QTableWidgetItem(object.name);
            nameItem->setIcon(icons.icon(domain::objectTypeIconName(object.type),
                                        tint, 14));
            nameItem->setData(Qt::UserRole, core::uuidToString(object.id));
            table->setItem(row, 0, nameItem);
            table->setItem(row, 1, new QTableWidgetItem(object.displayValue()));
        }
    };
    connect(search, &QLineEdit::textChanged, this, populate);
    populate();

    auto *hint = new QLabel(QStringLiteral("Selected objects are referenced by identifier, so "
                                          "editing an object updates every rule that uses it."));
    hint->setProperty("role", "dim");
    hint->setWordWrap(true);
    layout->addWidget(hint);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(QStringLiteral("Add selection"));
    buttons->button(QDialogButtonBox::Ok)->setProperty("accent", true);
    layout->addWidget(buttons);

    const auto collect = [this, table] {
        m_selected.clear();
        const auto rows = table->selectionModel() != nullptr
            ? table->selectionModel()->selectedRows()
            : QModelIndexList{};
        for (const QModelIndex &index : rows) {
            const QTableWidgetItem *item = table->item(index.row(), 0);
            if (item == nullptr)
                continue;
            if (const auto id = core::uuidFromString(item->data(Qt::UserRole).toString()))
                m_selected.append(*id);
        }
        if (m_selected.isEmpty() && table->currentRow() >= 0) {
            const QTableWidgetItem *item = table->item(table->currentRow(), 0);
            if (item != nullptr) {
                if (const auto id = core::uuidFromString(item->data(Qt::UserRole).toString()))
                    m_selected.append(*id);
            }
        }
    };
    connect(buttons, &QDialogButtonBox::accepted, this, [this, collect] {
        collect();
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(table, &QTableWidget::cellDoubleClicked, this, [this, collect] {
        collect();
        accept();
    });
}

QList<core::Uuid> ObjectPickerDialog::selectedObjects() const
{
    return m_selected;
}


// ---------------------------------------------------------- object editor ---

ObjectEditorDialog::ObjectEditorDialog(application::Workspace &workspace,
                                       const ThemeManager &theme, const IconProvider &icons,
                                       Mode mode, domain::NetworkObject initialObject,
                                       QWidget *parent)
    : QDialog(parent), m_workspace(workspace), m_mode(mode), m_object(std::move(initialObject))
{
    setWindowTitle(m_mode == Mode::Create ? tr("New network object") : tr("Edit “%1”").arg(m_object.name));
    resize(m_object.isGroup() ? QSize(790, 550) : QSize(610, 500));

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(18, 14, 18, 14);
    layout->setSpacing(10);
    auto *heading = new QLabel(m_mode == Mode::Create ? tr("New network object") : m_object.name);
    heading->setTextFormat(Qt::PlainText);
    heading->setProperty("role", "pageTitle");
    layout->addWidget(heading);
    auto *tabs = new QTabWidget;
    layout->addWidget(tabs, 1);
    auto *details = new QWidget;
    auto *detailsLayout = new QVBoxLayout(details);
    detailsLayout->setContentsMargins(12, 12, 12, 12);
    tabs->addTab(details, tr("Details"));
    auto *form = new QFormLayout;
    form->setLabelAlignment(Qt::AlignLeft | Qt::AlignVCenter);
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    auto *typeCombo = new QComboBox;
    for (const domain::ObjectType type : domain::allObjectTypes()) {
        if (domain::isGeographicType(type) && type != m_object.type)
            continue;
        typeCombo->addItem(domain::objectTypeLabel(type), static_cast<int>(type));
    }
    typeCombo->setCurrentIndex(typeCombo->findData(static_cast<int>(m_object.type)));
    typeCombo->setEnabled(m_mode == Mode::Create);
    form->addRow(QStringLiteral("Type"), typeCombo);

    auto *nameEdit = new QLineEdit(m_object.name);
    nameEdit->setPlaceholderText(QStringLiteral("Trusted management sources"));
    form->addRow(QStringLiteral("Name"), nameEdit);

    const bool geographic = domain::isGeographicType(m_object.type);
    auto *valueEdit = new QLineEdit(geographic ? m_object.displayValue() : m_object.value);
    valueEdit->setReadOnly(geographic);
    valueEdit->setPlaceholderText(domain::objectValuePlaceholder(m_object.type));
    form->addRow(QStringLiteral("Value"), valueEdit);

    // Live feedback: the value is validated as it is typed, with the exact reason
    // shown, so a rejected value never appears only at save time.
    auto *validity = new QLabel;
    validity->setWordWrap(true);
    validity->setObjectName(QStringLiteral("ObjectValidity"));
    form->addRow(QString(), validity);

    // Guidance for the selected type: what it is, how to write the value, an
    // example, and which rule columns accept it.
    auto *guidance = new QLabel;
    guidance->setWordWrap(true);
    guidance->setTextFormat(Qt::RichText);
    guidance->setObjectName(QStringLiteral("ObjectGuidance"));
    guidance->setContentsMargins(0, 4, 0, 4);
    form->addRow(guidance);

    auto *descriptionEdit = new QPlainTextEdit(m_object.description);
    descriptionEdit->setFixedHeight(64);
    form->addRow(QStringLiteral("Description"), descriptionEdit);

    auto *tagsEdit = new QLineEdit(m_object.tags.join(QStringLiteral(", ")));
    tagsEdit->setPlaceholderText(QStringLiteral("management, ssh, dmz"));
    form->addRow(QStringLiteral("Tags"), tagsEdit);

    auto *scopeCombo = new QComboBox;
    scopeCombo->addItem(QStringLiteral("Global"), static_cast<int>(domain::ObjectScope::Global));
    scopeCombo->addItem(QStringLiteral("Node specific"), static_cast<int>(domain::ObjectScope::Node));
    scopeCombo->setCurrentIndex(scopeCombo->findData(static_cast<int>(m_object.scope)));
    form->addRow(QStringLiteral("Scope"), scopeCombo);

    auto *nodeCombo = new QComboBox;
    nodeCombo->addItem(QStringLiteral("(none)"), QString());
    for (const domain::Node &node : m_workspace.nodeList())
        nodeCombo->addItem(node.displayName, core::uuidToString(node.id));
    if (!m_object.nodeId.isNull())
        nodeCombo->setCurrentIndex(
            std::max(0, nodeCombo->findData(core::uuidToString(m_object.nodeId))));
    form->addRow(QStringLiteral("Node"), nodeCombo);

    auto *dynamicCombo = new QComboBox;
    for (const int value : domain::dynamicModeTable.values()) {
        dynamicCombo->addItem(domain::dynamicModeTable.labelOf(value), value);
    }
    dynamicCombo->setCurrentIndex(dynamicCombo->findData(static_cast<int>(m_object.dynamicMode)));
    form->addRow(QStringLiteral("Resolution"), dynamicCombo);

    auto *refreshSpin = new QSpinBox;
    refreshSpin->setRange(60, 86400);
    refreshSpin->setSingleStep(300);
    refreshSpin->setValue(m_object.refreshSeconds);
    refreshSpin->setSuffix(QStringLiteral(" s"));
    form->addRow(QStringLiteral("Refresh interval"), refreshSpin);

    detailsLayout->addLayout(form);
    detailsLayout->addStretch();

    auto *membersPage = new QWidget;
    auto *membersLayout = new QVBoxLayout(membersPage);
    membersLayout->setContentsMargins(12, 12, 12, 12);
    const int membersTab = tabs->addTab(membersPage, tr("Members"));
    if (geographic) {
        auto *prefixes = new QPlainTextEdit(m_object.value.section(QLatin1Char('\n'), 1));
        prefixes->setReadOnly(true);
        prefixes->setLineWrapMode(QPlainTextEdit::NoWrap);
        tabs->addTab(prefixes, tr("IP ranges"));
    }
    auto *search = new QLineEdit;
    search->setObjectName(QStringLiteral("GroupMemberSearch"));
    search->setPlaceholderText(tr("Search available objects by name, type, value or tag"));
    search->setClearButtonEnabled(true);
    membersLayout->addWidget(search);
    auto *columns = new QHBoxLayout;
    membersLayout->addLayout(columns, 1);
    const auto memberColumn = [columns](const QString &title, const QString &name) {
        auto *column = new QVBoxLayout;
        auto *label = new QLabel(title);
        label->setProperty("role", "pageSubtitle");
        column->addWidget(label);
        auto *list = new QListWidget;
        list->setObjectName(name);
        list->setAccessibleName(title);
        list->setSelectionMode(QAbstractItemView::ExtendedSelection);
        list->setTextElideMode(Qt::ElideRight);
        column->addWidget(list, 1);
        columns->addLayout(column, 1);
        return list;
    };
    auto *available = memberColumn(tr("Available objects"), QStringLiteral("AvailableGroupMembers"));
    auto *transfer = new QVBoxLayout;
    auto *addMember = new QPushButton(tr("Add →"));
    auto *removeMember = new QPushButton(tr("← Remove"));
    addMember->setObjectName(QStringLiteral("AddGroupMembers"));
    removeMember->setObjectName(QStringLiteral("RemoveGroupMembers"));
    transfer->addStretch();
    transfer->addWidget(addMember);
    transfer->addWidget(removeMember);
    transfer->addStretch();
    columns->addLayout(transfer);
    auto *memberList = memberColumn(tr("Group members"), QStringLiteral("CurrentGroupMembers"));
    auto *memberStatus = new QLabel;
    memberStatus->setProperty("role", "dim");
    memberStatus->setTextFormat(Qt::PlainText);
    memberStatus->setWordWrap(true);
    membersLayout->addWidget(memberStatus);

    const auto groupNode = [this, nodeCombo] {
        return m_object.isNodeSpecific()
            ? core::uuidFromStringOrNil(nodeCombo->currentData().toString()) : core::Uuid{};
    };
    const auto addItem = [&icons, color = theme.tokens().text](QListWidget *list,
                                                            const domain::NetworkObject &object) {
        const auto iconName = IconProvider::objectIconName(static_cast<int>(object.type));
        auto *item = new QListWidgetItem(icons.icon(iconName, color, 16), object.displayLabel(), list);
        item->setData(Qt::UserRole, core::uuidToString(object.id));
        item->setToolTip(QObject::tr("%1 · %2").arg(object.displayLabel(), domain::objectTypeLabel(object.type)));
        return item;
    };
    const auto updateMemberButtons = [=] {
        addMember->setEnabled(!available->selectedItems().isEmpty());
        removeMember->setEnabled(!memberList->selectedItems().isEmpty());
    };
    const auto reloadAvailable = [this, available, search, groupNode, addItem, updateMemberButtons] {
        available->clear();
        const auto node = groupNode();
        if (m_object.isNodeSpecific() && node.isNull()) {
            updateMemberButtons();
            return;
        }
        const auto needle = search->text().trimmed();
        for (const auto &object : m_workspace.objectList()) {
            if (!object.isAvailableOn(node) || m_object.members.contains(object.id)
                || m_workspace.objectIndex().wouldCreateCycle(m_object.id, object.id))
                continue;
            const auto haystack = object.displayLabel() + QLatin1Char(' ')
                + domain::objectTypeLabel(object.type) + QLatin1Char(' ') + object.tags.join(QLatin1Char(' '));
            if (haystack.contains(needle, Qt::CaseInsensitive))
                addItem(available, object);
        }
        available->sortItems();
        updateMemberButtons();
    };
    const auto reloadMembers = [this, memberList, memberStatus, groupNode, addItem, reloadAvailable] {
        memberList->clear();
        const auto node = groupNode();
        bool incompatible = false;
        for (const auto &id : m_object.members) {
            if (const auto *member = m_workspace.findObject(id)) {
                auto *item = addItem(memberList, *member);
                if (!member->isAvailableOn(node)) {
                    incompatible = true;
                    item->setText(item->text() + tr(" · Outside scope"));
                }
            } else {
                auto *item = new QListWidgetItem(tr("Missing object"), memberList);
                item->setData(Qt::UserRole, core::uuidToString(id));
                incompatible = true;
            }
        }
        if (m_object.isNodeSpecific() && node.isNull())
            memberStatus->setText(tr("Choose a firewall in Details to find eligible members."));
        else if (incompatible)
            memberStatus->setText(tr("Remove the unavailable members or change the firewall in Details."));
        else
            memberStatus->setText(tr("Members · %1").arg(memberList->count()));
        reloadAvailable();
    };
    const auto moveSelected = [this, reloadMembers](QListWidget *list, bool add) {
        for (const auto *item : list->selectedItems()) {
            const auto id = core::uuidFromStringOrNil(item->data(Qt::UserRole).toString());
            if (add)
                m_object.members.append(id);
            else
                m_object.members.removeAll(id);
        }
        reloadMembers();
    };
    connect(search, &QLineEdit::textChanged, this, reloadAvailable);
    connect(available, &QListWidget::itemSelectionChanged, this, updateMemberButtons);
    connect(memberList, &QListWidget::itemSelectionChanged, this, updateMemberButtons);
    connect(addMember, &QPushButton::clicked, this, [=] { moveSelected(available, true); });
    connect(removeMember, &QPushButton::clicked, this, [=] { moveSelected(memberList, false); });
    connect(available, &QListWidget::itemDoubleClicked, this, [=] { moveSelected(available, true); });

    const auto refreshGuidance = [this, guidance, valueEdit] {
        const TypeGuidance info = guidanceFor(m_object.type);
        QStringList lines;
        lines.append(QStringLiteral("<b>%1</b>").arg(domain::objectTypeLabel(m_object.type)
                                                        .toHtmlEscaped()));
        lines.append(QString::fromUtf8(info.what));
        if (*info.value != '\0')
            lines.append(QStringLiteral("<br><b>Value:</b> ") + QString::fromUtf8(info.value));
        if (*info.example != '\0') {
            lines.append(QStringLiteral("<br><b>Example:</b> <code>%1</code>")
                             .arg(QString::fromUtf8(info.example).toHtmlEscaped()));
        }
        if (*info.usage != '\0')
            lines.append(QStringLiteral("<br><b>Used in:</b> ") + QString::fromUtf8(info.usage));
        guidance->setText(lines.join(QStringLiteral("<br>")));
        valueEdit->setPlaceholderText(
            *info.example != '\0' ? QString::fromUtf8(info.example)
                                   : domain::objectValuePlaceholder(m_object.type));
    };

    const auto refreshValidity = [this, validity, valueEdit] {
        const domain::ObjectType type = m_object.type;
        if (domain::objectTypeValueKind(type) == domain::ValueKind::None || domain::isGeographicType(type)) {
            validity->setText(QString());
            return;
        }
        const auto status =
            domain::validateObjectValue(type, domain::normaliseObjectValue(type, valueEdit->text()));
        if (status) {
            validity->setText(valueEdit->text().trimmed().isEmpty()
                                  ? QString()
                                  : QStringLiteral("Value accepted"));
            validity->setStyleSheet(QStringLiteral("color:#49b487;"));
        } else {
            validity->setText(status.error().message());
            validity->setStyleSheet(QStringLiteral("color:#e0625e;"));
        }
    };

    connect(valueEdit, &QLineEdit::textChanged, this, refreshValidity);
    const auto refreshDetails = [this, form, tabs, membersTab, nodeCombo, valueEdit, validity,
                                 dynamicCombo, refreshSpin, refreshGuidance, refreshValidity,
                                 reloadMembers] {
        const auto type = m_object.type;
        const bool hasValue = domain::objectTypeValueKind(type) != domain::ValueKind::None;
        const bool supportsResolution = m_object.isGroup() || type == domain::ObjectType::Fqdn
            || type == domain::ObjectType::DockerLabelSelector || type == domain::ObjectType::DockerNetwork;
        form->setRowVisible(valueEdit, hasValue);
        form->setRowVisible(validity, hasValue);
        form->setRowVisible(nodeCombo, m_object.isNodeSpecific());
        form->setRowVisible(dynamicCombo, supportsResolution);
        form->setRowVisible(refreshSpin, supportsResolution && m_object.isDynamic());
        tabs->setTabVisible(membersTab, m_object.isGroup());
        tabs->tabBar()->setVisible(m_object.isGroup() || domain::isGeographicType(type));
        refreshGuidance();
        refreshValidity();
        if (m_object.isGroup())
            reloadMembers();
    };
    connect(typeCombo, &QComboBox::currentIndexChanged, this, [=, this] {
        m_object.type = static_cast<domain::ObjectType>(typeCombo->currentData().toInt());
        valueEdit->clear();
        refreshDetails();
    });
    connect(scopeCombo, &QComboBox::currentIndexChanged, this, [=, this] {
        m_object.scope = static_cast<domain::ObjectScope>(scopeCombo->currentData().toInt());
        refreshDetails();
    });
    connect(dynamicCombo, &QComboBox::currentIndexChanged, this, [=, this] {
        m_object.dynamicMode = static_cast<domain::DynamicMode>(dynamicCombo->currentData().toInt());
        refreshDetails();
    });
    connect(nodeCombo, &QComboBox::currentIndexChanged, this, [this, reloadMembers] {
        if (m_object.isGroup())
            reloadMembers();
    });
    refreshDetails();
    if (m_mode == Mode::Edit && m_object.isGroup())
        tabs->setCurrentIndex(membersTab);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(m_mode == Mode::Create
                                                       ? QStringLiteral("Create")
                                                       : QStringLiteral("Save"));
    buttons->button(QDialogButtonBox::Ok)->setProperty("accent", true);
    if (m_mode == Mode::Edit) {
        auto *membership = buttons->addButton(tr("Member of…"), QDialogButtonBox::ActionRole);
        membership->setObjectName(QStringLiteral("InspectObjectMemberships"));
        connect(membership, &QPushButton::clicked, this, [this] {
            QDialog inspector(this);
            inspector.setWindowTitle(tr("Groups containing “%1”").arg(m_object.name));
            inspector.resize(480, 330);
            auto *panel = new QVBoxLayout(&inspector);
            auto *list = new QListWidget;
            list->setObjectName(QStringLiteral("ContainingObjectGroups"));
            for (const auto &object : m_workspace.objectList()) {
                if (object.isGroup() && object.members.contains(m_object.id)) {
                    const auto *node = m_workspace.findNode(object.nodeId);
                    list->addItem(tr("%1 · %2").arg(object.name, node ? node->displayName : tr("Shared")));
                }
            }
            list->sortItems();
            if (list->count() == 0) {
                delete list;
                auto *empty = new QLabel(tr("This object is not a direct member of any group."));
                empty->setProperty("role", "dim");
                panel->addWidget(empty, 1, Qt::AlignCenter);
            } else {
                panel->addWidget(list, 1);
            }
            auto *actions = new QDialogButtonBox(QDialogButtonBox::Close);
            connect(actions, &QDialogButtonBox::rejected, &inspector, &QDialog::reject);
            panel->addWidget(actions);
            inspector.exec();
        });
    }
    layout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this, [this, nameEdit, valueEdit,
                                                        descriptionEdit, tagsEdit, nodeCombo,
                                                        dynamicCombo, refreshSpin] {
        m_object.name = nameEdit->text().trimmed();
        if (!domain::isGeographicType(m_object.type))
            m_object.value = domain::normaliseObjectValue(m_object.type, valueEdit->text());
        m_object.description = descriptionEdit->toPlainText().trimmed();
        QStringList tags;
        for (const QString &tag : tagsEdit->text().split(QLatin1Char(','), Qt::SkipEmptyParts)) {
            const QString trimmed = tag.trimmed();
            if (!trimmed.isEmpty())
                tags.append(trimmed);
        }
        m_object.tags = tags;
        m_object.nodeId = m_object.isNodeSpecific()
            ? core::uuidFromStringOrNil(nodeCombo->currentData().toString()) : core::Uuid{};
        m_object.dynamicMode = static_cast<domain::DynamicMode>(dynamicCombo->currentData().toInt());
        m_object.refreshSeconds = refreshSpin->value();
        if (!m_object.isGroup())
            m_object.members.clear();

        if (const auto status = m_object.validate(); !status) {
            QMessageBox::warning(this, QStringLiteral("Invalid object"), status.error().toString());
            return;
        }
        if (m_object.isGroup()) {
            for (const core::Uuid &id : m_object.members) {
                const auto *member = m_workspace.findObject(id);
                if (member && !member->isAvailableOn(m_object.nodeId)) {
                    QMessageBox::warning(this, QStringLiteral("Invalid group scope"),
                                         QStringLiteral("Remove \"%1\" or select its firewall for this group.")
                                             .arg(member->name));
                    return;
                }
            }
        }
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}


// ------------------------------------------------------------ rule editor ---

RulePropertiesDialog::RulePropertiesDialog(application::Workspace &workspace,
                                          const ThemeManager &theme, const IconProvider &icons,
                                          domain::Rule rule, QWidget *parent)
    : QDialog(parent), m_workspace(workspace), m_rule(std::move(rule))
{
    setWindowTitle(tr("Rule properties"));
    resize(740, 560);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(18, 14, 18, 14);
    auto *heading = new QLabel(m_rule.name.isEmpty() ? tr("Rule properties") : m_rule.name);
    heading->setTextFormat(Qt::PlainText);
    heading->setProperty("role", "pageTitle");
    layout->addWidget(heading);
    auto *tabs = new QTabWidget;
    layout->addWidget(tabs, 1);
    auto *details = new QWidget;
    auto *detailsLayout = new QVBoxLayout(details);
    auto *form = new QFormLayout;
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    auto *nameEdit = new QLineEdit(m_rule.name);
    form->addRow(QStringLiteral("Name"), nameEdit);

    auto *actionCombo = new QComboBox;
    for (const int value : domain::ruleActionTable.values())
        actionCombo->addItem(domain::ruleActionTable.labelOf(value), value);
    actionCombo->setCurrentIndex(actionCombo->findData(static_cast<int>(m_rule.action)));
    form->addRow(QStringLiteral("Action"), actionCombo);

    auto *logCombo = new QComboBox;
    for (const int value : domain::logModeTable.values())
        logCombo->addItem(domain::logModeTable.labelOf(value), value);
    logCombo->setCurrentIndex(logCombo->findData(static_cast<int>(m_rule.logging)));
    form->addRow(QStringLiteral("Logging"), logCombo);

    auto *scheduleCombo = new QComboBox;
    scheduleCombo->addItem(QStringLiteral("Always active"), QString());
    for (const domain::NetworkObject &object : m_workspace.objectList()) {
        if (domain::isScheduleType(object.type)
            && (object.isAvailableOn(m_workspace.policy().nodeId) || object.id == m_rule.scheduleId))
            scheduleCombo->addItem(object.name, core::uuidToString(object.id));
    }
    scheduleCombo->setCurrentIndex(std::max(
        0, scheduleCombo->findData(m_rule.scheduleId.isNull() ? QString()
                                                              : core::uuidToString(m_rule.scheduleId))));
    form->addRow(QStringLiteral("Schedule"), scheduleCombo);

    auto *tagsEdit = new QLineEdit(m_rule.tags.join(QStringLiteral(", ")));
    form->addRow(QStringLiteral("Tags"), tagsEdit);

    const bool usesDescription = m_rule.comment.isEmpty() && !m_rule.description.isEmpty();
    auto *commentEdit = new QPlainTextEdit(usesDescription ? m_rule.description : m_rule.comment);
    commentEdit->setObjectName(QStringLiteral("RuleComment"));
    commentEdit->setFixedHeight(80);
    form->addRow(QStringLiteral("Comment"), commentEdit);
    auto *descriptionEdit = new QPlainTextEdit(m_rule.description);
    descriptionEdit->setFixedHeight(64);
    form->addRow(tr("Description"), descriptionEdit);
    form->setRowVisible(descriptionEdit, !usesDescription && !m_rule.description.isEmpty());

    detailsLayout->addLayout(form);
    detailsLayout->addStretch();
    tabs->addTab(details, tr("Details"));

    auto *trafficPage = new QWidget;
    auto *trafficLayout = new QVBoxLayout(trafficPage);
    auto *columnsLayout = new QFormLayout;
    columnsLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    m_columns = {{0, m_rule.sources}, {1, m_rule.destinations}, {2, m_rule.services},
                 {3, m_rule.zones}};
    for (int index = 0; index < m_columns.size(); ++index) {
        auto *row = new QWidget;
        auto *rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        auto *valueLabel = new QLabel;
        valueLabel->setWordWrap(true);
        valueLabel->setTextFormat(Qt::PlainText);
        auto *pick = new QPushButton(tr("Choose…"));
        auto *clear = new QPushButton(tr("Set Any"));
        rowLayout->addWidget(valueLabel, 1);
        rowLayout->addWidget(pick);
        rowLayout->addWidget(clear);
        columnsLayout->addRow(domain::ruleFieldLabel(static_cast<domain::RuleField>(index)), row);

        connect(pick, &QPushButton::clicked, this, [this, index, valueLabel, &theme, &icons] {
            QList<domain::ObjectType> allowed;
            if (index == 3) {
                allowed = {domain::ObjectType::Interface, domain::ObjectType::SecurityZone,
                           domain::ObjectType::VpnNetwork, domain::ObjectType::DockerNetwork,
                           domain::ObjectType::GroupStatic, domain::ObjectType::GroupDynamic};
            }
            ObjectPickerDialog picker(m_workspace, theme, icons, allowed, this,
                                      m_workspace.policy().nodeId);
            if (picker.exec() != QDialog::Accepted)
                return;
            const QList<core::Uuid> selected = picker.selectedObjects();
            if (selected.isEmpty())
                return;
            m_columns[index].second = selected;
            valueLabel->setText(joinNames(m_workspace, selected));
        });
        connect(clear, &QPushButton::clicked, this, [this, index, valueLabel] {
            m_columns[index].second = {domain::anyObjectId()};
            valueLabel->setText(QStringLiteral("Any"));
        });
        valueLabel->setText(joinNames(m_workspace, m_columns.at(index).second));
    }
    trafficLayout->addLayout(columnsLayout);
    trafficLayout->addStretch();
    tabs->addTab(trafficPage, tr("Traffic match"));

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setText(tr("Save rule"));
    buttons->button(QDialogButtonBox::Ok)->setProperty("accent", true);
    layout->addWidget(buttons);

    connect(buttons, &QDialogButtonBox::accepted, this,
            [this, nameEdit, actionCombo, logCombo, scheduleCombo, tagsEdit, commentEdit, descriptionEdit, usesDescription] {
                m_rule.name = nameEdit->text().trimmed();
                m_rule.action = static_cast<domain::RuleAction>(actionCombo->currentData().toInt());
                m_rule.logging = static_cast<domain::LogMode>(logCombo->currentData().toInt());
                m_rule.scheduleId =
                    core::uuidFromStringOrNil(scheduleCombo->currentData().toString());
                QStringList tags;
                for (const QString &tag : tagsEdit->text().split(QLatin1Char(','), Qt::SkipEmptyParts)) {
                    if (!tag.trimmed().isEmpty())
                        tags.append(tag.trimmed());
                }
                m_rule.tags = tags;
                auto &note = usesDescription ? m_rule.description : m_rule.comment;
                note = commentEdit->toPlainText().trimmed();
                if (!usesDescription)
                    m_rule.description = descriptionEdit->toPlainText().trimmed();
                m_rule.sources = m_columns.at(0).second;
                m_rule.destinations = m_columns.at(1).second;
                m_rule.services = m_columns.at(2).second;
                m_rule.zones = m_columns.at(3).second;
                if (const auto status = m_rule.validate(); !status) {
                    QMessageBox::warning(this, QStringLiteral("Invalid rule"),
                                        status.error().toString());
                    return;
                }
                accept();
            });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

void RulePropertiesDialog::reloadColumnLabels() {}


// --------------------------------------------------------------- NAT rule ---

NatRuleDialog::NatRuleDialog(application::Workspace &workspace, const ThemeManager &theme,
                             const IconProvider &icons, domain::Rule rule, QWidget *parent,
                             core::Uuid nodeId)
    : QDialog(parent), m_workspace(workspace), m_nodeId(nodeId), m_rule(std::move(rule))
{
    Q_UNUSED(theme);
    Q_UNUSED(icons);
    setWindowTitle(m_rule.name.isEmpty() ? QStringLiteral("New NAT rule")
                                        : QStringLiteral("Edit \"%1\"").arg(m_rule.name));
    resize(600, 560);

    auto *layout = new QVBoxLayout(this);
    auto *form = new QFormLayout;
    form->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);

    auto *nameEdit = new QLineEdit(m_rule.name);
    form->addRow(QStringLiteral("Name"), nameEdit);

    auto *kindCombo = new QComboBox;
    for (const domain::NatKind kind : {domain::NatKind::DestinationNat, domain::NatKind::SourceNat,
                                       domain::NatKind::Masquerade}) {
        kindCombo->addItem(domain::natKindTable.labelOf(static_cast<int>(kind)),
                           static_cast<int>(kind));
    }
    kindCombo->setCurrentIndex(kindCombo->findData(static_cast<int>(m_rule.nat.kind)));
    form->addRow(QStringLiteral("Translation"), kindCombo);

    auto *commentEdit = new QPlainTextEdit(m_rule.comment);
    commentEdit->setFixedHeight(64);
    form->addRow(QStringLiteral("Comment"), commentEdit);
    layout->addLayout(form);

    auto *matchGroup = new QGroupBox(QStringLiteral("Match"));
    auto *matchLayout = new QFormLayout(matchGroup);
    matchLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    QList<QLabel *> labels;
    QStringList names{QStringLiteral("Source"), QStringLiteral("Destination"),
                      QStringLiteral("Service"), QStringLiteral("Interface")};
    for (int index = 0; index < names.size(); ++index) {
        auto *row = new QWidget;
        auto *rowLayout = new QHBoxLayout(row);
        rowLayout->setContentsMargins(0, 0, 0, 0);
        auto *label = new QLabel;
        label->setWordWrap(true);
        labels.append(label);
        auto *pick = new QPushButton(QStringLiteral("Change..."));
        auto *clear = new QPushButton(QStringLiteral("Any"));
        rowLayout->addWidget(label, 1);
        rowLayout->addWidget(pick);
        rowLayout->addWidget(clear);
        matchLayout->addRow(names.at(index), row);

        connect(pick, &QPushButton::clicked, this, [this, index, labels] {
            QList<domain::ObjectType> allowed;
            if (index == 2) {
                allowed = {domain::ObjectType::TcpService, domain::ObjectType::UdpService,
                           domain::ObjectType::PortRange, domain::ObjectType::IcmpService,
                           domain::ObjectType::GroupStatic};
            } else if (index == 3) {
                allowed = {domain::ObjectType::Interface, domain::ObjectType::SecurityZone,
                           domain::ObjectType::GroupStatic};
            }
            ObjectPickerDialog picker(m_workspace, ThemeManager{}, IconProvider{}, allowed, this, m_nodeId);
            if (picker.exec() != QDialog::Accepted)
                return;
            const QList<core::Uuid> selected = picker.selectedObjects();
            if (selected.isEmpty())
                return;
            switch (index) {
            case 0: m_rule.sources = selected; break;
            case 1: m_rule.destinations = selected; break;
            case 2: m_rule.services = selected; break;
            default: m_rule.zones = selected; break;
            }
            refreshLabels();
        });
        connect(clear, &QPushButton::clicked, this, [this, index, labels] {
            const QList<core::Uuid> any{domain::anyObjectId()};
            switch (index) {
            case 0: m_rule.sources = any; break;
            case 1: m_rule.destinations = any; break;
            case 2: m_rule.services = any; break;
            default: m_rule.zones.clear(); break;
            }
            refreshLabels();
        });
    }
    layout->addWidget(matchGroup);

    auto *translationGroup = new QGroupBox(QStringLiteral("Translate to"));
    auto *translationLayout = new QFormLayout(translationGroup);
    translationLayout->setFieldGrowthPolicy(QFormLayout::AllNonFixedFieldsGrow);
    auto *targetRow = new QWidget;
    auto *targetLayout = new QHBoxLayout(targetRow);
    targetLayout->setContentsMargins(0, 0, 0, 0);
    auto *targetLabel = new QLabel;
    targetLabel->setWordWrap(true);
    m_targetLabel = targetLabel;
    m_columnLabels = labels;
    auto *pickTarget = new QPushButton(QStringLiteral("Change..."));
    targetLayout->addWidget(targetLabel, 1);
    targetLayout->addWidget(pickTarget);
    translationLayout->addRow(QStringLiteral("Address"), targetRow);
    connect(pickTarget, &QPushButton::clicked, this, [this, targetLabel] {
        ObjectPickerDialog picker(m_workspace, ThemeManager{}, IconProvider{},
                                  {domain::ObjectType::Ipv4Host, domain::ObjectType::Ipv6Host,
                                   domain::ObjectType::Ipv4Subnet, domain::ObjectType::IpRange,
                                   domain::ObjectType::GroupStatic},
                                  this, m_nodeId);
        if (picker.exec() != QDialog::Accepted)
            return;
        const QList<core::Uuid> selected = picker.selectedObjects();
        if (selected.isEmpty())
            return;
        if (m_rule.nat.kind == domain::NatKind::SourceNat)
            m_rule.nat.translatedSources = selected;
        else
            m_rule.nat.translatedDestinations = selected;
        refreshLabels();
    });

    auto *portCombo = new QComboBox;
    portCombo->addItem(QStringLiteral("keep the original port"), QString());
    for (const domain::NetworkObject &object : m_workspace.objectList()) {
        if (domain::isServiceType(object.type))
            portCombo->addItem(object.name, core::uuidToString(object.id));
    }
    if (!m_rule.nat.translatedServices.isEmpty()) {
        portCombo->setCurrentIndex(std::max(
            0, portCombo->findData(core::uuidToString(m_rule.nat.translatedServices.first()))));
    }
    translationLayout->addRow(QStringLiteral("Port"), portCombo);
    layout->addWidget(translationGroup);
    layout->addStretch(1);

    auto *hint = new QLabel(QStringLiteral(
        "Destination NAT rewrites the destination (prerouting); source NAT and masquerade "
        "rewrite the source (postrouting). A destination-NAT target must be a single host."));
    hint->setWordWrap(true);
    hint->setProperty("role", "dim");
    layout->addWidget(hint);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel);
    buttons->button(QDialogButtonBox::Ok)->setProperty("accent", true);
    layout->addWidget(buttons);

    refreshLabels();

    connect(kindCombo, &QComboBox::currentIndexChanged, this, [this, kindCombo, targetLabel] {
        m_rule.nat.kind = static_cast<domain::NatKind>(kindCombo->currentData().toInt());
        // Masquerade translates nothing explicitly.
        const bool needsTarget = m_rule.nat.kind != domain::NatKind::Masquerade;
        targetLabel->setEnabled(needsTarget);
        refreshLabels();
    });
    connect(buttons, &QDialogButtonBox::accepted, this, [this, nameEdit, commentEdit, portCombo] {
        m_rule.name = nameEdit->text().trimmed();
        m_rule.comment = commentEdit->toPlainText().trimmed();
        const QString portId = portCombo->currentData().toString();
        m_rule.nat.translatedServices = portId.isEmpty()
            ? QList<core::Uuid>{}
            : QList<core::Uuid>{core::uuidFromStringOrNil(portId)};
        if (const auto status = m_rule.validate(); !status) {
            QMessageBox::warning(this, QStringLiteral("Invalid NAT rule"),
                                 status.error().toString());
            return;
        }
        accept();
    });
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
}

void NatRuleDialog::refreshLabels()
{
    const auto text = [this](const QList<core::Uuid> &refs) {
        if (refs.isEmpty())
            return QStringLiteral("Any");
        return m_workspace.objectNames(refs).join(QStringLiteral(", "));
    };
    if (m_columnLabels.size() == 4) {
        m_columnLabels.at(0)->setText(text(m_rule.sources));
        m_columnLabels.at(1)->setText(text(m_rule.destinations));
        m_columnLabels.at(2)->setText(text(m_rule.services));
        m_columnLabels.at(3)->setText(text(m_rule.zones));
    }
    if (m_targetLabel != nullptr) {
        if (m_rule.nat.kind == domain::NatKind::Masquerade) {
            m_targetLabel->setText(QStringLiteral("implicit: the outgoing interface address"));
        } else if (m_rule.nat.kind == domain::NatKind::SourceNat) {
            m_targetLabel->setText(text(m_rule.nat.translatedSources));
        } else {
            m_targetLabel->setText(text(m_rule.nat.translatedDestinations));
        }
    }
}

// --------------------------------------------------------- deploy preview ---


DeployPreviewDialog::DeployPreviewDialog(application::Workspace &workspace,
                                        const ThemeManager &theme, const IconProvider &icons,
                                        core::Uuid nodeId, QWidget *parent)
    : QDialog(parent), m_workspace(workspace), m_nodeId(std::move(nodeId))
{
    Q_UNUSED(theme);
    Q_UNUSED(icons);
    const domain::Node *node = m_workspace.findNode(m_nodeId);
    const bool localTarget = node && node->isLocal;
    const auto targetName = node ? node->displayName : tr("Firewall");
    setWindowTitle(tr("Deployment review — %1").arg(targetName));
    resize(850, 610);

    auto *layout = new QVBoxLayout(this);
    layout->setContentsMargins(22, 18, 22, 16);
    layout->setSpacing(12);
    auto *heading = new QLabel(tr("Deployment review"));
    heading->setProperty("role", "pageTitle");
    layout->addWidget(heading);

    auto *targetLabel = new QLabel(tr("%1 · %2").arg(targetName, m_workspace.policy().name));
    targetLabel->setTextFormat(Qt::PlainText);
    targetLabel->setProperty("role", "pageSubtitle");
    layout->addWidget(targetLabel);

    auto *summary = new QLabel;
    summary->setTextFormat(Qt::PlainText);
    summary->setProperty("role", "dim");
    summary->setWordWrap(true);
    layout->addWidget(summary);

    auto *tabs = new QTabWidget;
    auto *rules = new QPlainTextEdit;
    auto *diffView = new QPlainTextEdit;
    for (auto *pane : {rules, diffView}) {
        pane->setReadOnly(true);
        pane->setLineWrapMode(QPlainTextEdit::NoWrap);
        pane->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    }
    tabs->addTab(rules, tr("Generated rules"));
    const int diffTab = tabs->addTab(diffView, tr("Diff"));
    tabs->setTabVisible(diffTab, false);
    auto *stages = new QListWidget;
    const int logTab = tabs->addTab(stages, tr("Run log"));
    tabs->setTabEnabled(logTab, false);
    layout->addWidget(tabs, 1);

    auto *confirmGroup = new QGroupBox(QStringLiteral("Confirmation"));
    auto *confirmLayout = new QHBoxLayout(confirmGroup);
    auto *confirmLabel = new QLabel;
    auto *confirmEdit = new QLineEdit;
    confirmLayout->addWidget(confirmLabel, 1);
    confirmLayout->addWidget(confirmEdit);
    layout->addWidget(confirmGroup);

    // Where the ruleset actually goes. The simulated backend is the default; the live
    // one also requires the operator to tick that this machine is the target, which is
    // the only way the backend's host-namespace guard is lifted.
    auto *backendGroup = new QWidget;
    auto *backendLayout = new QVBoxLayout(backendGroup);
    backendLayout->setContentsMargins(0, 0, 0, 0);
    auto *modeRow = new QHBoxLayout;
    auto *modeLabel = new QLabel(tr("Backend"));
    modeLabel->setProperty("role", "dim");
    auto *backendCombo = new QComboBox;
    backendCombo->addItem(QStringLiteral("Simulated — rehearse in a private sandbox"),
                          QStringLiteral("mock"));
    if (localTarget)
        backendCombo->addItem(QStringLiteral("Live nftables — this machine's kernel"),
                              QStringLiteral("nftables"));
    addComboIndicator(backendCombo);
    modeLabel->setBuddy(backendCombo);
    modeRow->addWidget(modeLabel);
    modeRow->addWidget(backendCombo, 1);
    backendLayout->addLayout(modeRow);
    backendGroup->setVisible(localTarget);

    auto *persistRow = new QWidget;
    auto *persistLayout = new QHBoxLayout(persistRow);
    persistLayout->setContentsMargins(0, 0, 0, 0);
    auto *persistLabel = new QLabel(QStringLiteral("Persist to"));
    auto *persistEdit = new QLineEdit(QStringLiteral("/etc/nftables.d/wulfwall.nft"));
    backendCombo->setObjectName(QStringLiteral("DeployBackendCombo"));
    persistEdit->setObjectName(QStringLiteral("DeployPersistPath"));
    persistLayout->addWidget(persistLabel);
    persistLayout->addWidget(persistEdit, 1);
    backendLayout->addWidget(persistRow);

    auto *liveNote = new QLabel;
    liveNote->setWordWrap(true);
    liveNote->setProperty("role", "dim");
    liveNote->setText(
        QStringLiteral("Only the tables inet ww_wulfwall, ip ww_nat and ip6 ww_nat6 are ever "
                       "created, replaced or deleted — the rest of the ruleset is left alone. The "
                       "candidate is validated with \"nft -c\" before anything is applied and an "
                       "independent rollback restores the previous configuration if this "
                       "application disappears. Rules become active immediately on this machine."));
    backendLayout->addWidget(liveNote);
    auto *consentBox = new QCheckBox(
        QStringLiteral("I understand that the deployed rules take effect on this machine now"));
    consentBox->setObjectName(QStringLiteral("DeployHostConsent"));
    backendLayout->addWidget(consentBox);
    layout->addWidget(backendGroup);

    auto *buttons = new QDialogButtonBox;
    auto *dryRunButton = buttons->addButton(tr("Run rehearsal"),
                                           QDialogButtonBox::ActionRole);
    dryRunButton->setDefault(true);
    if (!localTarget)
        dryRunButton->setProperty("accent", true);
    auto *deployButton = buttons->addButton(QStringLiteral("Deploy"),
                                           QDialogButtonBox::AcceptRole);
    deployButton->setProperty("accent", true);
    deployButton->setObjectName(QStringLiteral("DeployButton"));
    deployButton->setVisible(localTarget);
    auto *closeButton = buttons->addButton(QDialogButtonBox::Close);
    if (node && !localTarget && !node->hostKeyFingerprint.isEmpty()) {
        auto *remote = buttons->addButton(tr("Review live remote deploy…"), QDialogButtonBox::ActionRole);
        connect(remote, &QPushButton::clicked, this, [this, target = *node] {
            if (reviewRemoteDeployment(m_workspace, target, this)) {
                (void)m_workspace.reloadAll();
                m_succeeded = true;
                accept();
            }
        });
    }
    layout->addWidget(buttons);

    const bool production = localTarget && node->isProduction();
    QString approvalHint;
    // Approval gate: a production target only accepts an approved revision, so the
    // dialog states that up front instead of failing inside the engine.
    if (production) {
        const auto latest = m_workspace.policies().latestRevision(m_workspace.policyId());
        if (latest) {
            QString hint = QStringLiteral("Latest revision %1 is %2. ")
                               .arg(latest->number)
                               .arg(domain::revisionStateTable.labelOf(
                                   static_cast<int>(latest->state)));
            if (latest->state != domain::RevisionState::Approved
                && latest->state != domain::RevisionState::Deployed) {
                hint += QStringLiteral(
                    "Approve it on the Revisions page (or 'wulfwall revisions approve %1') "
                    "before deploying.")
                            .arg(latest->number);
            }
            approvalHint = hint.trimmed();
        } else {
            approvalHint = tr("Capture and approve a revision on the Revisions page before deployment.");
        }
    }
    confirmGroup->setVisible(production);
    confirmLabel->setText(
        production ? QStringLiteral("This node is production. Type its name to enable Deploy:")
                   : QString());
    confirmLabel->setProperty("role", "dim");

    const auto liveSelected = [backendCombo] {
        return backendCombo->currentData().toString() == QStringLiteral("nftables");
    };
    const auto refreshBackendView = [persistRow, liveNote, consentBox, liveSelected] {
        const bool live = liveSelected();
        persistRow->setVisible(live);
        liveNote->setVisible(live);
        consentBox->setVisible(live);
    };
    const auto refreshDeployEnabled = [deployButton, production, node, confirmEdit, consentBox,
                                       liveSelected] {
        bool enabled = !production
            || (node != nullptr && confirmEdit->text().trimmed() == node->displayName);
        // The live backend only acts on this machine once the operator says so.
        if (liveSelected() && !consentBox->isChecked())
            enabled = false;
        deployButton->setEnabled(enabled);
    };
    refreshBackendView();
    refreshDeployEnabled();
    connect(confirmEdit, &QLineEdit::textChanged, this,
            [refreshDeployEnabled](const QString &) { refreshDeployEnabled(); });
    connect(consentBox, &QCheckBox::toggled, this,
            [refreshDeployEnabled](bool) { refreshDeployEnabled(); });
    connect(backendCombo, &QComboBox::currentIndexChanged, this,
            [refreshBackendView, refreshDeployEnabled](int) {
                refreshBackendView();
                refreshDeployEnabled();
            });

    const auto validation = validation::PolicyValidator::validate(
        m_workspace.policy(), m_workspace.objectIndex(), m_workspace.validatorOptions());
    const auto policySummary = tr("%1 generated rules · %2")
        .arg(m_workspace.compiled().emittedRuleCount).arg(validation.summaryLine());
    const auto updateSummary = [summary, liveSelected, policySummary, approvalHint] {
        const auto mode = liveSelected() ? QObject::tr("Local nftables") : QObject::tr("Local simulation");
        const auto detail = approvalHint.isEmpty() ? QString() : QLatin1Char('\n') + approvalHint;
        summary->setText(QObject::tr("%1 · %2").arg(mode, policySummary) + detail);
    };
    updateSummary();
    connect(backendCombo, &QComboBox::currentIndexChanged, this, updateSummary);
    rules->setPlainText(m_workspace.compiled().content);

    // A deployment always names an immutable revision, so what was reviewed is
    // exactly what runs. The checkbox lets an operator deploy the previous
    // revision instead of capturing a new one.
    auto *captureBox = new QCheckBox(QStringLiteral("Capture the current draft as a new revision"));
    captureBox->setChecked(true);
    captureBox->setVisible(localTarget);
    layout->insertWidget(layout->count() - 2, captureBox);

    const auto runDeployment = [this, stages, diffView, tabs, logTab, diffTab, buttons,
                                deployButton, captureBox, backendCombo, persistEdit, consentBox,
                                refreshDeployEnabled](bool dryRun) {
        deployButton->setEnabled(false);
        buttons->setEnabled(false);
        stages->clear();
        tabs->setTabEnabled(logTab, true);
        tabs->setCurrentIndex(logTab);
        tabs->setTabVisible(diffTab, false);
        QString confirmPhrase;
        const domain::Node *target = m_workspace.findNode(m_nodeId);
        if (!dryRun && target != nullptr) {
            // The engine enforces confirmation for production nodes; this dialog
            // only forwards the phrase the operator typed.
            if (target->isProduction())
                confirmPhrase = target->displayName;
        }
        const QString workDir = core::Paths::artifactsDir() + QStringLiteral("/deployments/")
            + core::uuidToString(m_nodeId);
        std::unique_ptr<deployment::FirewallBackend> backend;
        if (backendCombo->currentData().toString() == QStringLiteral("nftables")) {
            deployment::NftablesBackend::Options options;
            options.workDir = workDir;
            options.persistPath = persistEdit->text().trimmed();
            options.declaredNamespaceId = qEnvironmentVariable("WULFWALL_NFT_NS_ID");
            options.requireIsolatedNetns = !consentBox->isChecked();
            backend = std::make_unique<deployment::NftablesBackend>(std::move(options));
            stages->addItem(QStringLiteral("Backend: %1").arg(backend->displayName()));
        } else {
            backend = std::make_unique<deployment::MockNftablesBackend>(workDir);
        }
        deployment::DeploymentEngine engine(m_workspace, *backend);
        deployment::DeploymentRequest request;
        request.nodeId = m_nodeId;
        request.policyId = m_workspace.policyId();
        request.dryRun = dryRun;
        request.confirmationPhrase = confirmPhrase;
        const domain::Node *targetNode = m_workspace.findNode(m_nodeId);
        request.requireApproval = !dryRun && targetNode != nullptr
            && application::Workspace::approvalRequired(*targetNode);
        if (!dryRun && captureBox->isChecked()) {
            const auto captured =
                m_workspace.captureRevision(QStringLiteral("captured for deployment"));
            if (!captured) {
                stages->addItem(QStringLiteral("Cannot capture a revision: ")
                                + captured.error().toString());
                buttons->setEnabled(true);
                refreshDeployEnabled();
                return;
            }
            request.revisionId = captured->id;
            stages->addItem(QStringLiteral("Revision %1 captured").arg(captured->number));
        } else if (!dryRun) {
            const auto latest = m_workspace.policies().latestRevision(m_workspace.policyId());
            if (latest)
                request.revisionId = latest->id;
        }
        const auto report = engine.run(request, [stages](deployment::DeploymentStage stage,
                                                         const QString &description, bool ok) {
            Q_UNUSED(stage);
            auto *item = new QListWidgetItem(
                QStringLiteral("%1  %2").arg(ok ? QStringLiteral("✔") : QStringLiteral("✕"),
                                             description));
            stages->addItem(item);
            stages->scrollToBottom();
        });
        m_succeeded = report.outcome == domain::DeploymentOutcome::Succeeded;
        diffView->setPlainText(report.diff);
        tabs->setTabVisible(diffTab, !report.diff.isEmpty());
        auto *outcome = new QListWidgetItem(
            QStringLiteral("Outcome: %1 (stage %2)")
                .arg(domain::deploymentOutcomeTable.labelOf(static_cast<int>(report.outcome)),
                     deployment::stageName(report.finalStage)));
        stages->addItem(outcome);
        buttons->setEnabled(true);
        refreshDeployEnabled();
    };

    connect(dryRunButton, &QPushButton::clicked, this,
            [runDeployment] { runDeployment(true); });
    connect(deployButton, &QPushButton::clicked, this,
            [runDeployment] { runDeployment(false); });
    connect(closeButton, &QPushButton::clicked, this, &QDialog::accept);
}

void DeployPreviewDialog::startDeployment(bool dryRun) { Q_UNUSED(dryRun); }

// ----------------------------------------------------------- where used ----

ObjectUsageDialog::ObjectUsageDialog(application::Workspace &workspace, const ThemeManager &theme,
                                    const IconProvider &icons, core::Uuid objectId, QWidget *parent)
    : QDialog(parent)
{
    Q_UNUSED(theme);
    Q_UNUSED(icons);
    const domain::NetworkObject *object = workspace.findObject(objectId);
    setWindowTitle(QStringLiteral("Where used — %1")
                       .arg(object != nullptr ? object->name : QStringLiteral("object")));
    resize(640, 420);

    auto *layout = new QVBoxLayout(this);
    auto *list = new QListWidget;
    layout->addWidget(list, 1);

    const auto usages = workspace.objects().usages(objectId);
    if (!usages) {
        list->addItem(QStringLiteral("Cannot inspect usage: %1").arg(usages.error().toString()));
    } else if (usages->isEmpty()) {
        list->addItem(QStringLiteral("This object is not referenced by any rule or group."));
    } else {
        for (const db::ObjectUsage &usage : *usages)
            list->addItem(usage.describe());
    }

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
    layout->addWidget(buttons);
    connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::accept);
    connect(buttons->button(QDialogButtonBox::Close), &QPushButton::clicked, this, &QDialog::accept);
}

} // namespace ww::gui
