// SPDX-License-Identifier: MIT
#include "pages/GeographicObjects.h"

#include "application/Workspace.h"
#include "core/Paths.h"

#include <archive.h>
#include <archive_entry.h>

#include <QComboBox>
#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFutureWatcher>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QListWidget>
#include <QLocale>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSplitter>
#include <QVBoxLayout>
#include <QtConcurrentRun>

#include <functional>
#include <memory>

namespace ww::gui {
namespace {

constexpr qint64 maxArchiveBytes = 4 * 1024 * 1024;
constexpr qint64 maxCatalogBytes = 24 * 1024 * 1024;

struct Continent {
    QString code;
    const char *name;
    QString countries;
};

// Unicode CLDR territory containment (UN M49), with Central America and the
// Caribbean in North America and Antarctica listed separately from Oceania.
const QList<Continent> continents{
    {QStringLiteral("AF"), QT_TRANSLATE_NOOP("GeographicObjects", "Africa"), QStringLiteral("AO BF BI BJ BW CD CF CG CI CM CV DJ DZ EA EG EH ER ET GA GH GM GN GQ GW IC IO KE KM LR LS LY MA MG ML MR MU MW MZ NA NE NG RE RW SC SD SH SL SN SO SS ST SZ TD TF TG TN TZ UG YT ZA ZM ZW")},
    {QStringLiteral("AN"), QT_TRANSLATE_NOOP("GeographicObjects", "Antarctica"), QStringLiteral("AQ")},
    {QStringLiteral("AS"), QT_TRANSLATE_NOOP("GeographicObjects", "Asia"), QStringLiteral("AE AF AM AZ BD BH BN BT CN CY GE HK ID IL IN IQ IR JO JP KG KH KP KR KW KZ LA LB LK MM MN MO MV MY NP OM PH PK PS QA SA SG SY TH TJ TL TM TR TW UZ VN YE")},
    {QStringLiteral("EU"), QT_TRANSLATE_NOOP("GeographicObjects", "Europe"), QStringLiteral("AD AL AT AX BA BE BG BY CH CQ CZ DE DK EE ES FI FO FR GB GG GI GR HR HU IE IM IS IT JE LI LT LU LV MC MD ME MK MT NL NO PL PT RO RS RU SE SI SJ SK SM UA VA XK")},
    {QStringLiteral("NA"), QT_TRANSLATE_NOOP("GeographicObjects", "North America"), QStringLiteral("AG AI AW BB BL BM BQ BS BZ CA CR CU CW DM DO GD GL GP GT HN HT JM KN KY LC MF MQ MS MX NI PA PM PR SV SX TC TT US VC VG VI")},
    {QStringLiteral("OC"), QT_TRANSLATE_NOOP("GeographicObjects", "Oceania"), QStringLiteral("AC AS AU CC CK CP CX DG FJ FM GU HM KI MH MP NC NF NR NU NZ PF PG PN PW SB TA TK TO TV UM VU WF WS")},
    {QStringLiteral("SA"), QT_TRANSLATE_NOOP("GeographicObjects", "South America"), QStringLiteral("AR BO BR BV CL CO EC FK GF GS GY PE PY SR UY VE")},
};

struct Catalog {
    QHash<QString, QStringList> countries;
    QDateTime refreshedAt;

    [[nodiscard]] QStringList ranges(bool byContinent, const QString &code) const
    {
        if (!byContinent)
            return countries.value(code);
        for (const auto &continent : continents) {
            if (continent.code != code)
                continue;
            QStringList result;
            for (const auto &country : continent.countries.split(QLatin1Char(' ')))
                result.append(countries.value(country));
            return result;
        }
        return {};
    }
};

QString cachePath()
{
    return QDir(core::Paths::dataDir()).filePath(QStringLiteral("geographic-prefixes.json"));
}

Catalog loadCatalog()
{
    QFile file(cachePath());
    if (!file.open(QIODevice::ReadOnly) || file.size() > maxCatalogBytes)
        return {};
    const auto json = QJsonDocument::fromJson(file.readAll()).object();
    Catalog result;
    result.refreshedAt = QDateTime::fromString(json.value(QStringLiteral("refreshedAt")).toString(), Qt::ISODate);
    const auto countries = json.value(QStringLiteral("countries")).toObject();
    for (auto it = countries.constBegin(); it != countries.constEnd(); ++it) {
        QStringList prefixes;
        const auto array = it.value().toArray();
        prefixes.reserve(array.size());
        for (const auto &prefix : array)
            prefixes.append(prefix.toString());
        result.countries.insert(it.key(), std::move(prefixes));
    }
    return result;
}

core::Status readArchive(Catalog &catalog, const QByteArray &bytes, core::IpFamily family)
{
    const auto invalid = [] {
        return core::fail(core::ErrorCode::ParseFailure, QObject::tr("The IPdeny archive is incomplete or invalid."));
    };
    const std::unique_ptr<archive, decltype(&archive_read_free)> reader(archive_read_new(), &archive_read_free);
    if (!reader || archive_read_support_filter_gzip(reader.get()) != ARCHIVE_OK
        || archive_read_support_format_tar(reader.get()) != ARCHIVE_OK
        || archive_read_open_memory(reader.get(), bytes.constData(), static_cast<size_t>(bytes.size())) != ARCHIVE_OK)
        return invalid();

    static const QRegularExpression zone(QStringLiteral(R"(^[a-z]{2}-aggregated\.zone$)"));
    QSet<QString> decoded;
    qint64 remaining = maxCatalogBytes;
    archive_entry *entry = nullptr;
    int status;
    while ((status = archive_read_next_header(reader.get(), &entry)) == ARCHIVE_OK) {
        const auto filename = QString::fromUtf8(archive_entry_pathname(entry));
        if (!zone.match(filename).hasMatch()) {
            if (archive_read_data_skip(reader.get()) != ARCHIVE_OK)
                return invalid();
            continue;
        }
        const auto code = filename.left(2).toUpper();
        const auto size = archive_entry_size(entry);
        if (archive_entry_filetype(entry) != AE_IFREG || decoded.contains(code) || size <= 0 || size > remaining)
            return invalid();
        remaining -= size;
        QByteArray payload(size, Qt::Uninitialized);
        qsizetype offset = 0;
        while (offset < payload.size()) {
            const auto count = archive_read_data(reader.get(), payload.data() + offset,
                                                 static_cast<size_t>(payload.size() - offset));
            if (count <= 0)
                return invalid();
            offset += count;
        }
        const auto text = QString::fromLatin1(payload).trimmed();
        auto &prefixes = catalog.countries[code];
        const auto lines = QStringView(text).split(QLatin1Char('\n'));
        prefixes.reserve(prefixes.size() + lines.size());
        for (const auto line : lines) {
            const auto cidr = core::Cidr::parse(line.trimmed());
            if (!line.contains(QLatin1Char('/')) || !cidr || cidr->family() != family || cidr->prefixLength() == 0)
                return invalid();
            prefixes.append(cidr->toString());
        }
        decoded.insert(code);
    }
    // A partial archive should never replace a complete snapshot.
    return status == ARCHIVE_EOF && decoded.size() >= 150 ? core::okStatus() : invalid();
}

core::Result<Catalog> cacheArchives(const QByteArray &v4, const QByteArray &v6)
{
    Catalog catalog;
    if (const auto status = readArchive(catalog, v4, core::IpFamily::V4); !status)
        return std::unexpected(status.error());
    if (const auto status = readArchive(catalog, v6, core::IpFamily::V6); !status)
        return std::unexpected(status.error());
    catalog.refreshedAt = QDateTime::currentDateTimeUtc();
    QJsonObject countries;
    for (auto it = catalog.countries.cbegin(); it != catalog.countries.cend(); ++it)
        countries.insert(it.key(), QJsonArray::fromStringList(it.value()));
    const auto data = QJsonDocument(QJsonObject{{QStringLiteral("refreshedAt"), catalog.refreshedAt.toString(Qt::ISODate)},
                                               {QStringLiteral("countries"), countries}}).toJson(QJsonDocument::Compact);
    QSaveFile cache(cachePath());
    if (data.size() > maxCatalogBytes || !QDir().mkpath(core::Paths::dataDir())
        || !cache.open(QIODevice::WriteOnly) || cache.write(data) != data.size() || !cache.commit()) {
        return core::fail(core::ErrorCode::IoFailure, QObject::tr("Could not save the geographic data cache."));
    }
    return catalog;
}

QString snapshot(const QString &code, const QStringList &prefixes)
{
    return code + QLatin1Char('\n') + prefixes.join(QLatin1Char('\n'));
}

class GeographicDialog final : public QDialog {
public:
    GeographicDialog(QWidget *parent, application::Workspace &workspace)
        : QDialog(parent), m_workspace(workspace), m_catalog(loadCatalog())
    {
        setWindowTitle(tr("Geographic network objects"));
        resize(820, 560);
        auto *layout = new QVBoxLayout(this);
        auto *controls = new QHBoxLayout;
        m_kind = new QComboBox;
        m_kind->addItems({tr("Countries"), tr("Continents")});
        m_kind->setAccessibleName(tr("Geographic category"));
        controls->addWidget(m_kind);
        m_search = new QLineEdit;
        m_search->setPlaceholderText(tr("Search by name or code"));
        m_search->setClearButtonEnabled(true);
        controls->addWidget(m_search, 1);
        m_refresh = new QPushButton(tr("Refresh IP ranges"));
        controls->addWidget(m_refresh);
        layout->addLayout(controls);
        auto *split = new QSplitter;
        m_regions = new QListWidget;
        m_prefixes = new QPlainTextEdit;
        m_prefixes->setReadOnly(true);
        m_prefixes->setLineWrapMode(QPlainTextEdit::NoWrap);
        m_prefixes->setPlaceholderText(tr("Select a country or continent to see its IPv4 and IPv6 prefixes."));
        split->addWidget(m_regions);
        split->addWidget(m_prefixes);
        split->setStretchFactor(1, 1);
        split->setSizes({290, 490});
        layout->addWidget(split, 1);
        m_status = new QLabel;
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        layout->addWidget(m_status);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        m_add = buttons->addButton(tr("Add to network objects"), QDialogButtonBox::ActionRole);
        layout->addWidget(buttons);
        connect(m_search, &QLineEdit::textChanged, this, [this] { filterRegions(); });
        connect(m_kind, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
        connect(m_regions, &QListWidget::currentItemChanged, this, [this] { showRanges(); });
        connect(m_refresh, &QPushButton::clicked, this, [this] { refreshCatalog(); });
        connect(m_add, &QPushButton::clicked, this, [this] { addObject(); });
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        rebuild();
        m_status->setText(m_catalog.refreshedAt.isValid()
            ? tr("IPdeny data refreshed %1").arg(QLocale().toString(m_catalog.refreshedAt.toLocalTime(), QLocale::ShortFormat))
            : tr("Refresh IP ranges to download the free IPv4 and IPv6 lists from IPdeny."));
    }

    void refreshOnOpen(bool force)
    {
        if (force || m_catalog.countries.isEmpty())
            refreshCatalog();
    }

private:
    void refreshCatalog()
    {
        m_refresh->setEnabled(false);
        m_status->setText(tr("Downloading IPv4 and IPv6 ranges from IPdeny…"));
        download(QStringLiteral("https://www.ipdeny.com/ipblocks/data/aggregated/all-zones-aggregated.tar.gz"),
                 [this](const QByteArray &v4) {
            download(QStringLiteral("https://www.ipdeny.com/ipv6/ipaddresses/aggregated/ipv6-all-zones-aggregated.tar.gz"),
                     [this, v4](const QByteArray &v6) {
                auto *watcher = new QFutureWatcher<core::Result<Catalog>>(this);
                connect(watcher, &QFutureWatcher<core::Result<Catalog>>::finished, this, [this, watcher] {
                    const auto result = watcher->result();
                    watcher->deleteLater();
                    m_refresh->setEnabled(true);
                    if (!result) {
                        m_status->setText(result.error().toString());
                        return;
                    }
                    m_catalog = *result;
                    refreshSavedObjects();
                    rebuild();
                });
                watcher->setFuture(QtConcurrent::run([v4, v6] { return cacheArchives(v4, v6); }));
            });
        });
    }

    void download(const QString &url, const std::function<void(const QByteArray &)> &done)
    {
        QNetworkRequest request{QUrl(url)};
        request.setTransferTimeout(25000);
        request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::SameOriginRedirectPolicy);
        request.setRawHeader("User-Agent", QByteArrayLiteral("Wulfwall/") + WULFWALL_VERSION);
        auto *reply = m_network.get(request);
        connect(reply, &QIODevice::readyRead, this, [reply] {
            if (reply->bytesAvailable() > maxArchiveBytes)
                reply->abort();
        });
        connect(reply, &QNetworkReply::finished, this, [this, reply, done] {
            const auto bytes = reply->readAll();
            reply->deleteLater();
            if (reply->error() != QNetworkReply::NoError || bytes.isEmpty() || bytes.size() > maxArchiveBytes) {
                m_status->setText(tr("Could not refresh IPdeny data. %1").arg(reply->errorString()));
                m_refresh->setEnabled(true);
                return;
            }
            done(bytes);
        });
    }

    bool byContinent() const { return m_kind->currentIndex() == 1; }
    domain::ObjectType type() const { return byContinent() ? domain::ObjectType::GeoContinent : domain::ObjectType::GeoCountry; }

    void rebuild()
    {
        const auto code = m_regions->currentItem() ? m_regions->currentItem()->data(Qt::UserRole).toString() : QString();
        m_regions->clear();
        const auto add = [this](const QString &name, const QString &regionCode) {
            auto *item = new QListWidgetItem(tr("%1 (%2)").arg(name, regionCode), m_regions);
            item->setData(Qt::UserRole, regionCode);
            item->setData(Qt::UserRole + 1, name);
        };
        if (byContinent()) {
            for (const auto &continent : continents)
                add(QCoreApplication::translate("GeographicObjects", continent.name), continent.code);
        } else {
            for (auto it = m_catalog.countries.cbegin(); it != m_catalog.countries.cend(); ++it) {
                const auto territory = QLocale::codeToTerritory(it.key());
                add(territory == QLocale::AnyTerritory ? it.key() : QLocale::territoryToString(territory), it.key());
            }
        }
        m_regions->sortItems();
        filterRegions();
        for (int row = 0; row < m_regions->count(); ++row) {
            if (!m_regions->item(row)->isHidden() && m_regions->item(row)->data(Qt::UserRole).toString() == code) {
                m_regions->setCurrentRow(row);
                break;
            }
        }
        showRanges();
    }

    void filterRegions()
    {
        const auto query = m_search->text().trimmed();
        for (int row = 0; row < m_regions->count(); ++row) {
            auto *item = m_regions->item(row);
            item->setHidden(!item->text().contains(query, Qt::CaseInsensitive));
            if (item->isHidden() && item == m_regions->currentItem())
                m_regions->setCurrentRow(-1);
        }
    }

    void showRanges()
    {
        const auto *item = m_regions->currentItem();
        m_current = item ? m_catalog.ranges(byContinent(), item->data(Qt::UserRole).toString()) : QStringList{};
        m_prefixes->setPlainText(m_current.join(QLatin1Char('\n')));
        m_add->setEnabled(!m_current.isEmpty());
    }

    void addObject()
    {
        const auto *item = m_regions->currentItem();
        if (!item || m_current.isEmpty())
            return;
        const auto code = item->data(Qt::UserRole).toString();
        const auto objectType = type();
        for (const auto &object : m_workspace.objectList()) {
            if (object.type == objectType && !object.isNodeSpecific()
                && object.value.section(QLatin1Char('\n'), 0, 0) == code) {
                m_status->setText(tr("%1 is already in your network objects.").arg(object.name));
                return;
            }
        }
        domain::NetworkObject object;
        object.id = core::newUuid();
        object.type = objectType;
        object.name = item->data(Qt::UserRole + 1).toString() + QStringLiteral(" (") + code + QLatin1Char(')');
        object.value = snapshot(code, m_current);
        const auto status = m_workspace.mutate(QStringLiteral("geo.object.add"), object.name,
            [&] { return m_workspace.objects().insert(object); }, application::WorkspaceChange::Objects);
        m_status->setText(status ? tr("Added %1 to network objects.").arg(object.name) : status.error().toString());
    }

    void refreshSavedObjects()
    {
        QList<domain::NetworkObject> changed;
        for (const auto &object : m_workspace.objectList()) {
            if (!domain::isGeographicType(object.type))
                continue;
            const auto code = object.value.section(QLatin1Char('\n'), 0, 0);
            const auto prefixes = m_catalog.ranges(object.type == domain::ObjectType::GeoContinent, code);
            if (prefixes.isEmpty())
                continue;
            const auto value = snapshot(code, prefixes);
            if (value != object.value) {
                auto copy = object;
                copy.value = value;
                changed.append(std::move(copy));
            }
        }
        if (!changed.isEmpty()) {
            const auto status = m_workspace.mutate(QStringLiteral("geo.objects.refresh"), QStringLiteral("IPdeny"), [&] {
                for (const auto &object : changed) {
                    if (const auto result = m_workspace.objects().update(object); !result)
                        return result;
                }
                return core::okStatus();
            }, application::WorkspaceChange::Objects);
            if (!status) {
                m_status->setText(tr("The IPdeny cache was refreshed. Draft objects could not be updated. %1").arg(status.error().toString()));
                return;
            }
        }
        m_status->setText(tr("Refreshed IPdeny data for %1 countries and territories. Updated %2 draft objects.")
                              .arg(m_catalog.countries.size()).arg(changed.size()));
    }

    application::Workspace &m_workspace;
    Catalog m_catalog;
    QNetworkAccessManager m_network;
    QComboBox *m_kind;
    QLineEdit *m_search;
    QListWidget *m_regions;
    QPlainTextEdit *m_prefixes;
    QPushButton *m_refresh;
    QPushButton *m_add;
    QLabel *m_status;
    QStringList m_current;
};

} // namespace

void showGeographicObjects(QWidget *parent, application::Workspace &workspace, bool refreshOnOpen)
{
    GeographicDialog dialog(parent, workspace);
    dialog.refreshOnOpen(refreshOnOpen);
    dialog.exec();
}

} // namespace ww::gui
