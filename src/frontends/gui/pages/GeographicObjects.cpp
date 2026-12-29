// SPDX-License-Identifier: MIT
#include "pages/GeographicObjects.h"

#include "application/Workspace.h"
#include "core/Paths.h"
#include "gui/ComboIndicator.h"

#include <archive.h>
#include <archive_entry.h>

#include <QComboBox>
#include <QCheckBox>
#include <QCoreApplication>
#include <QDialog>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFontDatabase>
#include <QFutureWatcher>
#include <QHeaderView>
#include <QHBoxLayout>
#include <QJsonArray>
#include <QJsonDocument>
#include <QLabel>
#include <QLineEdit>
#include <QLocale>
#include <QMap>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRegularExpression>
#include <QSaveFile>
#include <QSignalBlocker>
#include <QSplitter>
#include <QTableWidget>
#include <QVBoxLayout>
#include <QtConcurrentRun>

#include <algorithm>
#include <functional>
#include <memory>
#include <optional>

namespace ww::gui {
namespace {

constexpr qint64 maxArchiveBytes = 4 * 1024 * 1024;
constexpr qint64 maxCatalogBytes = 24 * 1024 * 1024;
const QUrl ipv4Archive(QStringLiteral("https://www.ipdeny.com/ipblocks/data/aggregated/all-zones-aggregated.tar.gz"));
const QUrl ipv6Archive(QStringLiteral("https://www.ipdeny.com/ipv6/ipaddresses/aggregated/ipv6-all-zones-aggregated.tar.gz"));

struct ArchiveVersion {
    QString etag;
    QDateTime modifiedAt;

    [[nodiscard]] bool available() const { return !etag.isEmpty() || modifiedAt.isValid(); }

    // Both tags and timestamps describe the last published representation.
    [[nodiscard]] std::optional<bool> matches(const ArchiveVersion &remote) const
    {
        if (!etag.isEmpty() && !remote.etag.isEmpty())
            return etag == remote.etag;
        if (modifiedAt.isValid() && remote.modifiedAt.isValid())
            return modifiedAt == remote.modifiedAt;
        return std::nullopt;
    }

    [[nodiscard]] QJsonObject toJson() const
    {
        return {{QStringLiteral("etag"), etag}, {QStringLiteral("modifiedAt"), modifiedAt.toString(Qt::ISODate)}};
    }

    static ArchiveVersion fromJson(const QJsonObject &json)
    {
        return {json.value(QStringLiteral("etag")).toString(),
                QDateTime::fromString(json.value(QStringLiteral("modifiedAt")).toString(), Qt::ISODate)};
    }

    static ArchiveVersion fromReply(const QNetworkReply &reply)
    {
        return {QString::fromLatin1(reply.rawHeader("ETag")),
                reply.header(QNetworkRequest::LastModifiedHeader).toDateTime()};
    }
};

struct DownloadedArchive {
    QByteArray bytes;
    ArchiveVersion version;
};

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

const Continent *findContinent(const QString &code)
{
    const auto found = std::ranges::find(continents, code, &Continent::code);
    return found == continents.end() ? nullptr : &*found;
}

QString territoryName(const QString &code)
{
    if (code == QStringLiteral("EU"))
        return QCoreApplication::translate("GeographicObjects", "Europe-wide registry allocations");
    if (code == QStringLiteral("AP"))
        return QCoreApplication::translate("GeographicObjects", "Asia-Pacific registry allocations");
    const auto territory = QLocale::codeToTerritory(code);
    return territory == QLocale::AnyTerritory ? code : QLocale::territoryToString(territory);
}

struct Catalog {
    QHash<QString, QStringList> countries;
    QDateTime refreshedAt;
    ArchiveVersion ipv4Version;
    ArchiveVersion ipv6Version;

    [[nodiscard]] QStringList ranges(bool byContinent, const QString &code) const
    {
        if (!byContinent)
            return countries.value(code);
        QStringList result;
        if (const auto *continent = findContinent(code)) {
            for (const auto &country : continent->countries.split(QLatin1Char(' ')))
                result.append(countries.value(country));
        }
        return result;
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
    result.ipv4Version = ArchiveVersion::fromJson(json.value(QStringLiteral("ipv4Version")).toObject());
    result.ipv6Version = ArchiveVersion::fromJson(json.value(QStringLiteral("ipv6Version")).toObject());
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

core::Result<Catalog> cacheArchives(const DownloadedArchive &v4, const DownloadedArchive &v6)
{
    Catalog catalog;
    if (const auto status = readArchive(catalog, v4.bytes, core::IpFamily::V4); !status)
        return std::unexpected(status.error());
    if (const auto status = readArchive(catalog, v6.bytes, core::IpFamily::V6); !status)
        return std::unexpected(status.error());
    catalog.refreshedAt = QDateTime::currentDateTimeUtc();
    catalog.ipv4Version = v4.version;
    catalog.ipv6Version = v6.version;
    QJsonObject countries;
    for (auto it = catalog.countries.cbegin(); it != catalog.countries.cend(); ++it)
        countries.insert(it.key(), QJsonArray::fromStringList(it.value()));
    const auto data = QJsonDocument(QJsonObject{{QStringLiteral("refreshedAt"), catalog.refreshedAt.toString(Qt::ISODate)},
                                               {QStringLiteral("ipv4Version"), catalog.ipv4Version.toJson()},
                                               {QStringLiteral("ipv6Version"), catalog.ipv6Version.toJson()},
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
        setWindowTitle(tr("Countries and continents"));
        resize(1020, 620);
        auto *layout = new QVBoxLayout(this);
        layout->setContentsMargins(16, 14, 16, 14);
        layout->setSpacing(12);

        auto *sourceRow = new QHBoxLayout;
        auto *sourceText = new QVBoxLayout;
        sourceText->setSpacing(3);
        m_freshness = new QLabel;
        QFont titleFont = m_freshness->font();
        titleFont.setBold(true);
        m_freshness->setFont(titleFont);
        m_freshness->setWordWrap(true);
        m_dates = new QLabel;
        m_dates->setProperty("role", "dim");
        m_dates->setWordWrap(true);
        sourceText->addWidget(m_freshness);
        sourceText->addWidget(m_dates);
        sourceRow->addLayout(sourceText, 1);
        m_check = new QPushButton(tr("Check for updates"));
        m_refresh = new QPushButton(tr("Refresh ranges"));
        m_check->setAutoDefault(false);
        m_refresh->setAutoDefault(false);
        m_refresh->setProperty("accent", true);
        sourceRow->addWidget(m_check);
        sourceRow->addWidget(m_refresh);
        layout->addLayout(sourceRow);

        auto *controls = new QHBoxLayout;
        m_kind = new QComboBox;
        m_kind->addItems({tr("Countries"), tr("Continents")});
        m_kind->setAccessibleName(tr("Geographic category"));
        addComboIndicator(m_kind);
        controls->addWidget(m_kind);
        m_search = new QLineEdit;
        m_search->setPlaceholderText(tr("Search by name or code"));
        m_search->setClearButtonEnabled(true);
        controls->addWidget(m_search, 1);
        m_savedOnly = new QCheckBox(tr("Saved only"));
        controls->addWidget(m_savedOnly);
        layout->addLayout(controls);

        auto *split = new QSplitter;
        m_regions = new QTableWidget(0, ColumnCount);
        m_regions->setObjectName(QStringLiteral("GeographicRegions"));
        m_regions->setHorizontalHeaderLabels({tr("Region"), tr("Code"), tr("Workspace")});
        m_regions->verticalHeader()->hide();
        m_regions->setEditTriggers(QAbstractItemView::NoEditTriggers);
        m_regions->setSelectionBehavior(QAbstractItemView::SelectRows);
        m_regions->setSelectionMode(QAbstractItemView::ExtendedSelection);
        m_regions->setToolTip(tr("Hold Ctrl to select several regions."));
        m_regions->setAlternatingRowColors(true);
        m_regions->horizontalHeader()->setSectionResizeMode(Name, QHeaderView::Stretch);
        m_regions->horizontalHeader()->setSectionResizeMode(Code, QHeaderView::ResizeToContents);
        m_regions->horizontalHeader()->setSectionResizeMode(WorkspaceStatus, QHeaderView::ResizeToContents);
        split->addWidget(m_regions);

        auto *detailPane = new QWidget;
        auto *detailLayout = new QVBoxLayout(detailPane);
        detailLayout->setContentsMargins(5, 0, 0, 0);
        m_regionName = new QLabel;
        m_regionName->setProperty("role", "pageTitle");
        m_regionName->setTextFormat(Qt::PlainText);
        detailLayout->addWidget(m_regionName);
        m_savedDetails = new QLabel;
        m_savedDetails->setWordWrap(true);
        m_savedDetails->setTextFormat(Qt::PlainText);
        detailLayout->addWidget(m_savedDetails);
        m_members = new QPushButton(tr("Countries and territories…"));
        m_members->setAutoDefault(false);
        detailLayout->addWidget(m_members, 0, Qt::AlignLeft);
        auto *rangeControls = new QHBoxLayout;
        m_rangeCounts = new QLabel;
        m_rangeCounts->setProperty("role", "dim");
        rangeControls->addWidget(m_rangeCounts, 1);
        m_memberFilter = new QComboBox;
        m_memberFilter->setObjectName(QStringLiteral("GeographicMemberFilter"));
        m_memberFilter->setAccessibleName(tr("Filter ranges by country"));
        m_memberFilter->setSizeAdjustPolicy(QComboBox::AdjustToMinimumContentsLengthWithIcon);
        m_memberFilter->setMinimumContentsLength(14);
        addComboIndicator(m_memberFilter);
        rangeControls->addWidget(m_memberFilter);
        m_family = new QComboBox;
        m_family->addItems({tr("All prefixes"), tr("IPv4"), tr("IPv6")});
        m_family->setAccessibleName(tr("Displayed IP family"));
        addComboIndicator(m_family);
        rangeControls->addWidget(m_family);
        detailLayout->addLayout(rangeControls);
        m_prefixes = new QPlainTextEdit;
        m_prefixes->setReadOnly(true);
        m_prefixes->setLineWrapMode(QPlainTextEdit::NoWrap);
        m_prefixes->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
        detailLayout->addWidget(m_prefixes, 1);
        m_add = new QPushButton(tr("Add to workspace"));
        m_add->setAutoDefault(false);
        m_add->setProperty("accent", true);
        detailLayout->addWidget(m_add, 0, Qt::AlignLeft);
        split->addWidget(detailPane);
        split->setStretchFactor(1, 1);
        split->setSizes({430, 550});
        layout->addWidget(split, 1);

        auto *bottom = new QHBoxLayout;
        m_status = new QLabel;
        m_status->setWordWrap(true);
        m_status->setTextFormat(Qt::PlainText);
        bottom->addWidget(m_status, 1);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        buttons->button(QDialogButtonBox::Close)->setAutoDefault(false);
        bottom->addWidget(buttons);
        layout->addLayout(bottom);

        connect(m_search, &QLineEdit::textChanged, this, [this] { filterRegions(); });
        connect(m_savedOnly, &QCheckBox::toggled, this, [this] { filterRegions(); });
        connect(m_kind, &QComboBox::currentIndexChanged, this, [this] { rebuild(); });
        connect(m_regions, &QTableWidget::currentCellChanged, this, [this] { showRegion(); });
        connect(m_regions, &QTableWidget::itemSelectionChanged, this, [this] { updateAddButton(); });
        connect(m_family, &QComboBox::currentIndexChanged, this, [this] { showRanges(); });
        connect(m_memberFilter, &QComboBox::currentIndexChanged, this, [this] { showRanges(); });
        connect(m_check, &QPushButton::clicked, this, [this] { checkFreshness(); });
        connect(m_refresh, &QPushButton::clicked, this, [this] { refreshCatalog(true); });
        connect(m_add, &QPushButton::clicked, this, [this] { addObjects(); });
        connect(m_members, &QPushButton::clicked, this, [this] { showContinentMembers(); });
        connect(buttons, &QDialogButtonBox::rejected, this, &QDialog::reject);
        connect(&m_workspace, &application::Workspace::changed, this, [this](application::WorkspaceChange change) {
            if (change == application::WorkspaceChange::Objects)
                rebuild();
        });
        rebuild();
        setBusy(false);
        if (m_catalog.countries.isEmpty())
            m_freshness->setText(tr("IPdeny ranges have not been downloaded yet"));
        else if (canCheckFreshness())
            m_freshness->setText(tr("Check IPdeny for newer ranges"));
        else
            m_freshness->setText(tr("Refresh once to enable update checks for this saved download"));
        showDates();
    }

    void refreshOnOpen(bool force)
    {
        if (force || m_catalog.countries.isEmpty())
            refreshCatalog(force);
    }

private:
    enum RegionColumn { Name, Code, WorkspaceStatus, ColumnCount };
    enum RegionRole { SavedRole = Qt::UserRole + 1, AddableRole, StaleRole };

    bool canCheckFreshness() const
    {
        return !m_catalog.countries.isEmpty() && m_catalog.ipv4Version.available() && m_catalog.ipv6Version.available();
    }

    void setBusy(bool busy)
    {
        m_check->setEnabled(!busy && canCheckFreshness());
        m_refresh->setEnabled(!busy);
    }

    void showDates()
    {
        const auto format = [](const QDateTime &date) {
            return QLocale().toString(date.toLocalTime(), QLocale::ShortFormat);
        };
        QStringList dates;
        if (m_catalog.refreshedAt.isValid())
            dates.append(tr("Downloaded %1").arg(format(m_catalog.refreshedAt)));
        if (m_checkedAt.isValid())
            dates.append(tr("Checked %1").arg(format(m_checkedAt)));
        m_dates->setText(dates.join(QStringLiteral(" · ")));
        m_dates->setVisible(!dates.isEmpty());
    }

    static QNetworkRequest archiveRequest(const QUrl &url)
    {
        QNetworkRequest request(url);
        request.setTransferTimeout(25000);
        request.setAttribute(QNetworkRequest::RedirectPolicyAttribute, QNetworkRequest::SameOriginRedirectPolicy);
        request.setRawHeader("User-Agent", QByteArrayLiteral("Wulfwall/") + WULFWALL_VERSION);
        return request;
    }

    void checkFreshness()
    {
        if (!canCheckFreshness())
            return;
        setBusy(true);
        m_freshness->setText(tr("Checking IPdeny for newer ranges…"));
        checkArchive(ipv4Archive, [this](const ArchiveVersion &v4) {
            checkArchive(ipv6Archive, [this, v4](const ArchiveVersion &v6) {
                const auto sameV4 = m_catalog.ipv4Version.matches(v4);
                const auto sameV6 = m_catalog.ipv6Version.matches(v6);
                if (sameV4 == false || sameV6 == false) {
                    m_freshness->setText(tr("New IPdeny ranges available"));
                } else if (sameV4 == true && sameV6 == true) {
                    m_freshness->setText(tr("IPdeny ranges are up to date"));
                } else {
                    m_freshness->setText(tr("IPdeny did not report enough information to check both archives"));
                }
                m_checkedAt = QDateTime::currentDateTimeUtc();
                showDates();
                setBusy(false);
            });
        });
    }

    void checkArchive(const QUrl &url, const std::function<void(const ArchiveVersion &)> &done)
    {
        auto *reply = m_network.head(archiveRequest(url));
        connect(reply, &QNetworkReply::finished, this, [this, reply, done] {
            reply->deleteLater();
            if (reply->error() != QNetworkReply::NoError) {
                m_freshness->setText(tr("Could not check for newer IPdeny ranges"));
                m_status->setText(reply->errorString());
                setBusy(false);
                return;
            }
            m_status->clear();
            done(ArchiveVersion::fromReply(*reply));
        });
    }

    void refreshCatalog(bool updateSaved)
    {
        setBusy(true);
        m_freshness->setText(tr("Downloading IPv4 and IPv6 ranges from IPdeny…"));
        m_status->clear();
        download(ipv4Archive, [this, updateSaved](const DownloadedArchive &v4) {
            download(ipv6Archive, [this, v4, updateSaved](const DownloadedArchive &v6) {
                auto *watcher = new QFutureWatcher<core::Result<Catalog>>(this);
                connect(watcher, &QFutureWatcher<core::Result<Catalog>>::finished, this, [this, watcher, updateSaved] {
                    const auto result = watcher->result();
                    watcher->deleteLater();
                    if (!result) {
                        m_freshness->setText(tr("Could not refresh IPdeny ranges"));
                        m_status->setText(result.error().toString());
                        setBusy(false);
                        return;
                    }
                    m_catalog = *result;
                    m_checkedAt = m_catalog.refreshedAt;
                    showDates();
                    m_freshness->setText(tr("IPdeny ranges are up to date"));
                    setBusy(false);
                    if (updateSaved)
                        refreshSavedObjects();
                    rebuild();
                });
                watcher->setFuture(QtConcurrent::run([v4, v6] { return cacheArchives(v4, v6); }));
            });
        });
    }

    void download(const QUrl &url, const std::function<void(const DownloadedArchive &)> &done)
    {
        auto *reply = m_network.get(archiveRequest(url));
        connect(reply, &QIODevice::readyRead, this, [reply] {
            if (reply->bytesAvailable() > maxArchiveBytes)
                reply->abort();
        });
        connect(reply, &QNetworkReply::finished, this, [this, reply, done] {
            const auto bytes = reply->readAll();
            reply->deleteLater();
            if (reply->error() != QNetworkReply::NoError || bytes.isEmpty() || bytes.size() > maxArchiveBytes) {
                m_freshness->setText(tr("Could not refresh IPdeny ranges"));
                m_status->setText(reply->errorString());
                setBusy(false);
                return;
            }
            done({bytes, ArchiveVersion::fromReply(*reply)});
        });
    }

    bool byContinent() const { return m_kind->currentIndex() == 1; }
    domain::ObjectType type() const { return byContinent() ? domain::ObjectType::GeoContinent : domain::ObjectType::GeoCountry; }

    QString rowCode(int row) const
    {
        const auto *cell = m_regions->item(row, Code);
        return cell ? cell->text() : QString{};
    }

    void rebuild()
    {
        const auto selectedCode = rowCode(m_regions->currentRow());
        m_saved.clear();
        for (const auto &object : m_workspace.objectList()) {
            if (object.type == type())
                m_saved[object.value.section(QLatin1Char('\n'), 0, 0)].append(object);
        }
        {
            const QSignalBlocker blocker(m_regions);
            m_regions->setRowCount(0);
            const auto add = [this](const QString &name, const QString &code, bool haveRanges) {
                const auto saved = m_saved.value(code);
                const bool shared = std::ranges::any_of(saved, [](const auto &object) { return !object.isNodeSpecific(); });
                bool stale = false;
                if (haveRanges && !saved.isEmpty()) {
                    const auto latest = snapshot(code, m_catalog.ranges(byContinent(), code));
                    stale = std::ranges::any_of(saved, [&latest](const auto &object) { return object.value != latest; });
                }
                const int row = m_regions->rowCount();
                m_regions->insertRow(row);
                auto *cell = new QTableWidgetItem(name);
                cell->setData(SavedRole, !saved.isEmpty());
                cell->setData(AddableRole, haveRanges && !shared);
                cell->setData(StaleRole, stale);
                m_regions->setItem(row, Name, cell);
                m_regions->setItem(row, Code, new QTableWidgetItem(code));
                const auto text = stale ? tr("Saved · refresh needed") : shared ? tr("Saved") : !saved.isEmpty() ? tr("Saved on node")
                    : haveRanges ? tr("Available") : tr("Ranges unavailable");
                auto *status = new QTableWidgetItem(text);
                auto font = status->font();
                font.setBold(!saved.isEmpty());
                status->setFont(font);
                m_regions->setItem(row, WorkspaceStatus, status);
            };
            if (byContinent()) {
                for (const auto &continent : continents) {
                    const auto codes = continent.countries.split(QLatin1Char(' '));
                    const bool haveRanges = std::ranges::any_of(codes, [this](const auto &country) {
                        return m_catalog.countries.contains(country);
                    });
                    add(QCoreApplication::translate("GeographicObjects", continent.name), continent.code, haveRanges);
                }
            } else {
                QSet<QString> codes;
                for (const auto &code : m_catalog.countries.keys())
                    codes.insert(code);
                for (const auto &code : m_saved.keys())
                    codes.insert(code);
                for (const auto &code : codes)
                    add(territoryName(code), code, m_catalog.countries.contains(code));
            }
            m_regions->sortItems(Name);
            filterRegions();
            for (int row = 0; row < m_regions->rowCount(); ++row) {
                if (!m_regions->isRowHidden(row) && rowCode(row) == selectedCode) {
                    m_regions->setCurrentCell(row, Name);
                    m_regions->scrollToItem(m_regions->item(row, Name));
                    break;
                }
            }
        }
        showRegion();
    }

    void filterRegions()
    {
        const auto query = m_search->text().trimmed();
        for (int row = 0; row < m_regions->rowCount(); ++row) {
            const auto *name = m_regions->item(row, Name);
            const bool matches = (name->text().contains(query, Qt::CaseInsensitive)
                                   || rowCode(row).contains(query, Qt::CaseInsensitive))
                && (!m_savedOnly->isChecked() || name->data(SavedRole).toBool());
            m_regions->setRowHidden(row, !matches);
        }
        if (m_regions->currentRow() >= 0 && m_regions->isRowHidden(m_regions->currentRow())) {
            m_regions->clearSelection();
            m_regions->setCurrentCell(-1, -1);
        } else if (const auto *current = m_regions->currentItem()) {
            m_regions->scrollToItem(current);
        }
        updateAddButton();
    }

    void showRegion()
    {
        const int row = m_regions->currentRow();
        const auto *region = m_regions->item(row, Name);
        const auto code = rowCode(row);
        const auto *continent = byContinent() ? findContinent(code) : nullptr;
        m_members->setVisible(continent != nullptr);
        const auto previousMember = m_memberFilter->currentData().toString();
        {
            const QSignalBlocker blocker(m_memberFilter);
            m_memberFilter->clear();
            m_memberFilter->addItem(tr("All members"), QString());
            if (continent) {
                QMap<QString, QString> members;
                for (const auto &member : continent->countries.split(QLatin1Char(' '))) {
                    if (m_catalog.countries.contains(member))
                        members.insert(tr("%1 (%2)").arg(territoryName(member), member), member);
                }
                for (auto it = members.cbegin(); it != members.cend(); ++it)
                    m_memberFilter->addItem(it.key(), it.value());
            }
            m_memberFilter->setCurrentIndex(std::max(0, m_memberFilter->findData(previousMember)));
        }
        m_memberFilter->setVisible(m_memberFilter->count() > 1);
        const auto saved = m_saved.value(code);
        m_current = region ? m_catalog.ranges(byContinent(), code) : QStringList{};
        if (m_current.isEmpty() && !saved.isEmpty())
            m_current = saved.first().value.section(QLatin1Char('\n'), 1).split(QLatin1Char('\n'));
        m_regionName->setText(region ? tr("%1 (%2)").arg(region->text(), code) : tr("Select a region"));
        QStringList savedNames;
        for (const auto &object : saved) {
            const auto *node = m_workspace.findNode(object.nodeId);
            const auto scope = node ? node->displayName : object.isNodeSpecific() ? tr("Node-specific") : tr("Shared");
            savedNames.append(tr("%1 · %2").arg(object.name, scope));
        }
        if (!savedNames.isEmpty()) {
            auto description = tr("Saved in workspace\n%1").arg(savedNames.join(QLatin1Char('\n')));
            if (region->data(StaleRole).toBool())
                description += QLatin1Char('\n') + tr("Saved ranges differ from the downloaded list. Use Refresh ranges to update them.");
            m_savedDetails->setText(description);
        } else if (region) {
            m_savedDetails->setText(m_current.isEmpty() ? tr("Ranges are unavailable for this region.")
                                                       : tr("Available as a shared object for access policies"));
        } else {
            m_savedDetails->setText(tr("Select rows to view or add their ranges."));
        }
        m_prefixes->setPlaceholderText(region ? tr("No prefixes available for this region.") : QString());
        m_family->setEnabled(!m_current.isEmpty());
        showRanges();
        updateAddButton();
    }

    void showContinentMembers()
    {
        const auto *continent = findContinent(rowCode(m_regions->currentRow()));
        if (!byContinent() || !continent)
            return;
        QDialog dialog(this);
        const auto title = QCoreApplication::translate("GeographicObjects", continent->name);
        dialog.setWindowTitle(tr("Countries and territories in %1").arg(title));
        dialog.resize(540, 450);
        auto *layout = new QVBoxLayout(&dialog);
        const auto codes = continent->countries.split(QLatin1Char(' '));
        auto *table = new QTableWidget(static_cast<int>(codes.size()), 4);
        table->setObjectName(QStringLiteral("GeographicContinentMembers"));
        table->setHorizontalHeaderLabels({tr("Country or territory"), tr("Code"), tr("IPv4 prefixes"), tr("IPv6 prefixes")});
        table->verticalHeader()->hide();
        table->setAlternatingRowColors(true);
        table->setEditTriggers(QAbstractItemView::NoEditTriggers);
        table->setSelectionBehavior(QAbstractItemView::SelectRows);
        table->horizontalHeader()->setSectionResizeMode(QHeaderView::ResizeToContents);
        table->horizontalHeader()->setSectionResizeMode(0, QHeaderView::Stretch);
        int row = 0;
        for (const auto &code : codes) {
            table->setItem(row, 0, new QTableWidgetItem(territoryName(code)));
            table->setItem(row, 1, new QTableWidgetItem(code));
            const auto prefixes = m_catalog.countries.value(code);
            const auto ipv6 = std::ranges::count_if(prefixes, [](const auto &prefix) { return prefix.contains(QLatin1Char(':')); });
            table->setItem(row, 2, new QTableWidgetItem(prefixes.isEmpty() ? QStringLiteral("—") : QLocale().toString(prefixes.size() - ipv6)));
            table->setItem(row, 3, new QTableWidgetItem(prefixes.isEmpty() ? QStringLiteral("—") : QLocale().toString(ipv6)));
            ++row;
        }
        table->sortItems(0);
        layout->addWidget(table);
        auto *buttons = new QDialogButtonBox(QDialogButtonBox::Close);
        connect(buttons, &QDialogButtonBox::rejected, &dialog, &QDialog::reject);
        layout->addWidget(buttons);
        dialog.exec();
    }

    void showRanges()
    {
        const auto member = m_memberFilter->currentData().toString();
        const auto prefixes = member.isEmpty() ? m_current : m_catalog.countries.value(member);
        const auto v6 = std::ranges::count_if(prefixes, [](const auto &prefix) { return prefix.contains(QLatin1Char(':')); });
        m_rangeCounts->setText(m_regions->currentRow() >= 0
            ? tr("%1 IPv4 · %2 IPv6").arg(QLocale().toString(prefixes.size() - v6), QLocale().toString(v6)) : QString());
        const int family = m_family->currentIndex();
        if (family == 0) {
            m_prefixes->setPlainText(prefixes.join(QLatin1Char('\n')));
            return;
        }
        QStringList list;
        for (const auto &prefix : prefixes) {
            if (prefix.contains(QLatin1Char(':')) == (family == 2))
                list.append(prefix);
        }
        m_prefixes->setPlainText(list.join(QLatin1Char('\n')));
    }

    QList<int> rowsToAdd() const
    {
        QList<int> rows;
        for (const auto &index : m_regions->selectionModel()->selectedRows(Name)) {
            if (!m_regions->isRowHidden(index.row()) && index.data(AddableRole).toBool())
                rows.append(index.row());
        }
        return rows;
    }

    void updateAddButton()
    {
        const auto count = rowsToAdd().size();
        m_add->setEnabled(count > 0);
        m_add->setText(count > 1 ? tr("Add %1 to workspace").arg(count) : tr("Add to workspace"));
    }

    void addObjects()
    {
        QList<domain::NetworkObject> objects;
        for (const auto row : rowsToAdd()) {
            const auto code = rowCode(row);
            const auto prefixes = m_catalog.ranges(byContinent(), code);
            if (prefixes.isEmpty())
                continue;
            domain::NetworkObject object;
            object.id = core::newUuid();
            object.type = type();
            const auto name = m_regions->item(row, Name)->text();
            object.name = byContinent() ? tr("%1 (continent)").arg(name) : tr("%1 (%2)").arg(name, code);
            object.value = snapshot(code, prefixes);
            objects.append(std::move(object));
        }
        if (objects.isEmpty())
            return;
        const auto result = m_workspace.mutate(QStringLiteral("geo.object.add"), QStringLiteral("IPdeny"), [&] {
            for (const auto &object : objects) {
                if (const auto status = m_workspace.objects().insert(object); !status)
                    return status;
            }
            return core::okStatus();
        }, application::WorkspaceChange::Objects);
        if (!result)
            m_status->setText(result.error().toString());
        else if (objects.size() == 1)
            m_status->setText(tr("Added %1 to the workspace.").arg(objects.first().name));
        else
            m_status->setText(tr("Added %1 geographic objects to the workspace.").arg(objects.size()));
    }

    void refreshSavedObjects()
    {
        QList<domain::NetworkObject> changed;
        qsizetype missing = 0;
        for (const auto &object : m_workspace.objectList()) {
            if (!domain::isGeographicType(object.type))
                continue;
            const auto code = object.value.section(QLatin1Char('\n'), 0, 0);
            const auto prefixes = m_catalog.ranges(object.type == domain::ObjectType::GeoContinent, code);
            if (prefixes.isEmpty()) {
                ++missing;
                continue;
            }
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
        auto summary = changed.isEmpty() ? tr("Saved objects are unchanged.")
            : changed.size() == 1 ? tr("Updated %1.").arg(changed.first().name)
                                  : tr("Updated %1 saved geographic objects.").arg(changed.size());
        if (missing == 1)
            summary += QLatin1Char(' ') + tr("Kept the saved ranges for one object missing from IPdeny.");
        else if (missing > 1)
            summary += QLatin1Char(' ') + tr("Kept the saved ranges for %1 objects missing from IPdeny.").arg(missing);
        m_status->setText(summary);
    }

    application::Workspace &m_workspace;
    Catalog m_catalog;
    QHash<QString, QList<domain::NetworkObject>> m_saved;
    QDateTime m_checkedAt;
    QNetworkAccessManager m_network;
    QComboBox *m_kind;
    QLineEdit *m_search;
    QCheckBox *m_savedOnly;
    QTableWidget *m_regions;
    QLabel *m_regionName;
    QLabel *m_savedDetails;
    QLabel *m_rangeCounts;
    QComboBox *m_memberFilter;
    QComboBox *m_family;
    QPlainTextEdit *m_prefixes;
    QPushButton *m_check;
    QPushButton *m_refresh;
    QPushButton *m_add;
    QPushButton *m_members;
    QLabel *m_freshness;
    QLabel *m_dates;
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
