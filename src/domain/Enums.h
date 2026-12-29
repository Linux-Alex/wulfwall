// Wulfwall — strongly typed domain enumerations with stable textual keys.
//
// Every enum is stored in SQLite as its lower-case key (never as a raw integer)
// so that an accidental reordering of enumerators cannot corrupt a database, and
// so that JSON exports stay readable. Each entry also carries a display label for
// combo boxes and reports.
// SPDX-License-Identifier: MIT
#pragma once

#include <QList>
#include <QString>

#include <array>
#include <cstddef>

namespace ww::domain {

/// One enumerator: storage key, numeric value, human label.
struct EnumEntry {
    const char *key;
    int value;
    const char *label;
};

/// A compile-time table mapping an enum onto keys and labels.
template <std::size_t N>
class EnumTable {
public:
    constexpr explicit EnumTable(std::array<EnumEntry, N> entries) : m_entries(entries) {}

    [[nodiscard]] QString keyOf(int value) const
    {
        for (const EnumEntry &entry : m_entries) {
            if (entry.value == value)
                return QString::fromUtf8(entry.key);
        }
        return QString::fromUtf8(m_entries.front().key);
    }

    [[nodiscard]] QString labelOf(int value) const
    {
        for (const EnumEntry &entry : m_entries) {
            if (entry.value == value)
                return QString::fromUtf8(entry.label);
        }
        return QString::fromUtf8(m_entries.front().label);
    }

    [[nodiscard]] int valueOf(const QString &key, int fallback) const
    {
        const QString needle = key.trimmed().toLower();
        for (const EnumEntry &entry : m_entries) {
            if (needle == QString::fromUtf8(entry.key))
                return entry.value;
        }
        return fallback;
    }

    [[nodiscard]] bool contains(int value) const
    {
        for (const EnumEntry &entry : m_entries) {
            if (entry.value == value)
                return true;
        }
        return false;
    }

    [[nodiscard]] QList<int> values() const
    {
        QList<int> out;
        out.reserve(static_cast<qsizetype>(m_entries.size()));
        for (const EnumEntry &entry : m_entries)
            out.append(entry.value);
        return out;
    }

private:
    std::array<EnumEntry, N> m_entries;
};

// --------------------------------------------------------------- objects ----
enum class ObjectScope : int { Global = 0, Node = 1 };
inline constexpr EnumTable objectScopeTable(std::array<EnumEntry, 2>{{
    {"global", 0, QT_TRANSLATE_NOOP("Wulfwall", "Global")},
    {"node", 1, QT_TRANSLATE_NOOP("Wulfwall", "Node specific")},
}});

enum class ObjectCategory : int { Address = 0, Service = 1, Schedule = 2, Group = 3, Geography = 4 };
inline constexpr EnumTable objectCategoryTable(std::array<EnumEntry, 5>{{
    {"address", 0, QT_TRANSLATE_NOOP("Wulfwall", "Address")},
    {"service", 1, QT_TRANSLATE_NOOP("Wulfwall", "Service")},
    {"schedule", 2, QT_TRANSLATE_NOOP("Wulfwall", "Schedule")},
    {"group", 3, QT_TRANSLATE_NOOP("Wulfwall", "Group")},
    {"geography", 4, QT_TRANSLATE_NOOP("Wulfwall", "Geography")},
}});

/// How a dynamic object re-resolves its content, and what deployment does when
/// the resolved content changes. Wulfwall never rewrites a running policy on its
/// own: a changed resolution marks the revision stale and requires an explicit
/// re-deploy ($7 of the specification).
enum class DynamicMode : int {
    None = 0,        ///< Static object.
    Dns = 1,         ///< Resolve an FQDN to addresses.
    DockerLabel = 2, ///< Expand a Docker label selector to container IPs.
    DockerNetwork = 3,///< Expand a Docker network to its subnet.
};

inline constexpr EnumTable dynamicModeTable(std::array<EnumEntry, 4>{{
    {"none", 0, QT_TRANSLATE_NOOP("Wulfwall", "Static")},
    {"dns", 1, QT_TRANSLATE_NOOP("Wulfwall", "DNS resolution")},
    {"docker_label", 2, QT_TRANSLATE_NOOP("Wulfwall", "Docker labels")},
    {"docker_network", 3, QT_TRANSLATE_NOOP("Wulfwall", "Docker network")},
}});

// ----------------------------------------------------------------- nodes ----
enum class NodeEnvironment : int { Development = 0, Testing = 1, Staging = 2, Production = 3 };
inline constexpr EnumTable nodeEnvironmentTable(std::array<EnumEntry, 4>{{
    {"development", 0, QT_TRANSLATE_NOOP("Wulfwall", "Development")},
    {"testing", 1, QT_TRANSLATE_NOOP("Wulfwall", "Testing")},
    {"staging", 2, QT_TRANSLATE_NOOP("Wulfwall", "Staging")},
    {"production", 3, QT_TRANSLATE_NOOP("Wulfwall", "Production")},
}});

enum class ConnectionState : int { Unknown = 0, Reachable = 1, Degraded = 2, Unreachable = 3 };
inline constexpr EnumTable connectionStateTable(std::array<EnumEntry, 4>{{
    {"unknown", 0, QT_TRANSLATE_NOOP("Wulfwall", "Unknown")},
    {"reachable", 1, QT_TRANSLATE_NOOP("Wulfwall", "Reachable")},
    {"degraded", 2, QT_TRANSLATE_NOOP("Wulfwall", "Degraded")},
    {"unreachable", 3, QT_TRANSLATE_NOOP("Wulfwall", "Unreachable")},
}});

enum class AuthMethod : int { Agent = 0, KeyFile = 1, Password = 2, KeyboardInteractive = 3 };
inline constexpr EnumTable authMethodTable(std::array<EnumEntry, 4>{{
    {"agent", 0, QT_TRANSLATE_NOOP("Wulfwall", "SSH agent")},
    {"keyfile", 1, QT_TRANSLATE_NOOP("Wulfwall", "Private key file")},
    {"password", 2, QT_TRANSLATE_NOOP("Wulfwall", "Password")},
    {"keyboard_interactive", 3, QT_TRANSLATE_NOOP("Wulfwall", "Keyboard-interactive / MFA")},
}});

enum class FirewallBackendKind : int {
    Unknown = 0,
    Nftables = 1,
    IptablesNft = 2,
    IptablesLegacy = 3,
    Ufw = 4,
    Firewalld = 5,
};
inline constexpr EnumTable firewallBackendTable(std::array<EnumEntry, 6>{{
    {"unknown", 0, QT_TRANSLATE_NOOP("Wulfwall", "Unknown")},
    {"nftables", 1, QT_TRANSLATE_NOOP("Wulfwall", "nftables")},
    {"iptables_nft", 2, QT_TRANSLATE_NOOP("Wulfwall", "iptables-nft")},
    {"iptables_legacy", 3, QT_TRANSLATE_NOOP("Wulfwall", "iptables-legacy")},
    {"ufw", 4, QT_TRANSLATE_NOOP("Wulfwall", "UFW")},
    {"firewalld", 5, QT_TRANSLATE_NOOP("Wulfwall", "firewalld")},
}});

/// Who owns a piece of the running firewall configuration. Wulfwall never claims
/// or rewrites rules it does not own ($11).
enum class RuleOwnership : int {
    Wulfwall = 0,
    Docker = 1,
    System = 2,
    ThirdParty = 3,
    Unmanaged = 4,
};
inline constexpr EnumTable ruleOwnershipTable(std::array<EnumEntry, 5>{{
    {"wulfwall", 0, QT_TRANSLATE_NOOP("Wulfwall", "Wulfwall managed")},
    {"docker", 1, QT_TRANSLATE_NOOP("Wulfwall", "Docker managed")},
    {"system", 2, QT_TRANSLATE_NOOP("Wulfwall", "Operating system")},
    {"third_party", 3, QT_TRANSLATE_NOOP("Wulfwall", "Third party")},
    {"unmanaged", 4, QT_TRANSLATE_NOOP("Wulfwall", "Unmanaged")},
}});

// ----------------------------------------------------------------- rules ----
enum class RuleAction : int { Allow = 0, Deny = 1, Reject = 2 };
inline constexpr EnumTable ruleActionTable(std::array<EnumEntry, 3>{{
    {"allow", 0, QT_TRANSLATE_NOOP("Wulfwall", "Allow")},
    {"deny", 1, QT_TRANSLATE_NOOP("Wulfwall", "Deny")},
    {"reject", 2, QT_TRANSLATE_NOOP("Wulfwall", "Reject")},
}});

enum class LogMode : int { None = 0, Connections = 1, Packets = 2, Both = 3 };
inline constexpr EnumTable logModeTable(std::array<EnumEntry, 4>{{
    {"none", 0, QT_TRANSLATE_NOOP("Wulfwall", "No logging")},
    {"connections", 1, QT_TRANSLATE_NOOP("Wulfwall", "Connection log")},
    {"packets", 2, QT_TRANSLATE_NOOP("Wulfwall", "Packet log")},
    {"both", 3, QT_TRANSLATE_NOOP("Wulfwall", "Connection + packet log")},
}});

enum class PolicyKind : int { Access = 0, Nat = 1 };
inline constexpr EnumTable policyKindTable(std::array<EnumEntry, 2>{{
    {"access", 0, QT_TRANSLATE_NOOP("Wulfwall", "Access policy")},
    {"nat", 1, QT_TRANSLATE_NOOP("Wulfwall", "NAT policy")},
}});

enum class NatKind : int { None = 0, SourceNat = 1, DestinationNat = 2, Masquerade = 3 };
inline constexpr EnumTable natKindTable(std::array<EnumEntry, 4>{{
    {"none", 0, QT_TRANSLATE_NOOP("Wulfwall", "No translation")},
    {"snat", 1, QT_TRANSLATE_NOOP("Wulfwall", "Source NAT")},
    {"dnat", 2, QT_TRANSLATE_NOOP("Wulfwall", "Destination NAT")},
    {"masquerade", 3, QT_TRANSLATE_NOOP("Wulfwall", "Masquerade")},
}});

// ------------------------------------------------------------- lifecycle ----
enum class RevisionState : int {
    Draft = 0,
    Validated = 1,
    Approved = 2,
    Deployed = 3,
    Superseded = 4,
    Rejected = 5,
};
inline constexpr EnumTable revisionStateTable(std::array<EnumEntry, 6>{{
    {"draft", 0, QT_TRANSLATE_NOOP("Wulfwall", "Draft")},
    {"validated", 1, QT_TRANSLATE_NOOP("Wulfwall", "Validated")},
    {"approved", 2, QT_TRANSLATE_NOOP("Wulfwall", "Approved")},
    {"deployed", 3, QT_TRANSLATE_NOOP("Wulfwall", "Deployed")},
    {"superseded", 4, QT_TRANSLATE_NOOP("Wulfwall", "Superseded")},
    {"rejected", 5, QT_TRANSLATE_NOOP("Wulfwall", "Rejected")},
}});

enum class DeploymentOutcome : int {
    Pending = 0,
    Running = 1,
    Succeeded = 2,
    Failed = 3,
    RolledBack = 4,
    Aborted = 5,
};
inline constexpr EnumTable deploymentOutcomeTable(std::array<EnumEntry, 6>{{
    {"pending", 0, QT_TRANSLATE_NOOP("Wulfwall", "Pending")},
    {"running", 1, QT_TRANSLATE_NOOP("Wulfwall", "Running")},
    {"succeeded", 2, QT_TRANSLATE_NOOP("Wulfwall", "Succeeded")},
    {"failed", 3, QT_TRANSLATE_NOOP("Wulfwall", "Failed")},
    {"rolled_back", 4, QT_TRANSLATE_NOOP("Wulfwall", "Rolled back")},
    {"aborted", 5, QT_TRANSLATE_NOOP("Wulfwall", "Aborted")},
}});

enum class Severity : int { Info = 0, Warning = 1, Error = 2, Critical = 3 };
inline constexpr EnumTable severityTable(std::array<EnumEntry, 4>{{
    {"info", 0, QT_TRANSLATE_NOOP("Wulfwall", "Information")},
    {"warning", 1, QT_TRANSLATE_NOOP("Wulfwall", "Warning")},
    {"error", 2, QT_TRANSLATE_NOOP("Wulfwall", "Error")},
    {"critical", 3, QT_TRANSLATE_NOOP("Wulfwall", "Critical")},
}});

} // namespace ww::domain
