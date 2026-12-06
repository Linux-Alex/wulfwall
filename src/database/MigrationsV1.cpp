// Wulfwall — baseline schema (version 1).
//
// Design notes:
//  * Every entity is keyed by UUID text, never by a row id, so exports and
//    imports keep referential integrity.
//  * Enum columns store the stable lower-case keys from domain/Enums.h.
//  * List-valued columns hold compact JSON arrays, always written by helpers so
//    the format cannot drift between writers.
//  * Rule -> object references live in rule_object_refs with an explicit field
//    column, which is what makes "Where used" a single indexed query.
// SPDX-License-Identifier: MIT
#include "database/Migrations.h"

namespace ww::db::migrations {

QStringList v1SchemaStatements()
{
    return QStringList{
        // ------------------------------------------------------- settings --
        QStringLiteral(
            "CREATE TABLE settings ("
            " key TEXT PRIMARY KEY NOT NULL,"
            " value TEXT NOT NULL,"
            " modified_at TEXT NOT NULL)"),

        // ---------------------------------------------------------- nodes --
        QStringLiteral(
            "CREATE TABLE nodes ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " display_name TEXT NOT NULL,"
            " hostname TEXT DEFAULT '',"
            " address TEXT DEFAULT '',"
            " ssh_port INTEGER NOT NULL DEFAULT 22,"
            " ssh_user TEXT DEFAULT '',"
            " ssh_alias TEXT DEFAULT '',"
            " proxy_jump TEXT DEFAULT '',"
            " auth_method TEXT NOT NULL DEFAULT 'agent',"
            " identity_file TEXT DEFAULT '',"
            " host_key_fingerprint TEXT DEFAULT '',"
            " environment TEXT NOT NULL DEFAULT 'development',"
            " tags TEXT NOT NULL DEFAULT '[]',"
            " distribution TEXT DEFAULT '',"
            " os_version TEXT DEFAULT '',"
            " kernel_version TEXT DEFAULT '',"
            " architecture TEXT DEFAULT '',"
            " backend TEXT NOT NULL DEFAULT 'unknown',"
            " capabilities TEXT NOT NULL DEFAULT '{}',"
            " is_local INTEGER NOT NULL DEFAULT 0 CHECK (is_local IN (0, 1)),"
            " enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),"
            " connection_state TEXT NOT NULL DEFAULT 'unknown',"
            " notes TEXT DEFAULT '',"
            " deployed_revision_id TEXT REFERENCES revisions(id) ON DELETE SET NULL,"
            " deployed_revision_number INTEGER NOT NULL DEFAULT 0,"
            " created_at TEXT NOT NULL,"
            " modified_at TEXT NOT NULL,"
            " last_discovery_at TEXT,"
            " last_deployment_at TEXT,"
            " last_seen_at TEXT)"),
        QStringLiteral(
            "CREATE UNIQUE INDEX ux_nodes_display_name ON nodes(display_name COLLATE NOCASE)"),
        QStringLiteral("CREATE INDEX ix_nodes_environment ON nodes(environment)"),

        QStringLiteral(
            "CREATE TABLE node_groups ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " name TEXT NOT NULL,"
            " description TEXT DEFAULT '',"
            " tags TEXT NOT NULL DEFAULT '[]',"
            " created_at TEXT NOT NULL,"
            " modified_at TEXT NOT NULL)"),
        QStringLiteral(
            "CREATE UNIQUE INDEX ux_node_groups_name ON node_groups(name COLLATE NOCASE)"),
        QStringLiteral(
            "CREATE TABLE node_group_members ("
            " group_id TEXT NOT NULL REFERENCES node_groups(id) ON DELETE CASCADE,"
            " node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,"
            " position INTEGER NOT NULL,"
            " PRIMARY KEY (group_id, node_id))"),

        // -------------------------------------------------------- objects --
        QStringLiteral(
            "CREATE TABLE network_objects ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " type TEXT NOT NULL,"
            " name TEXT NOT NULL,"
            " description TEXT DEFAULT '',"
            " value TEXT DEFAULT '',"
            " tags TEXT NOT NULL DEFAULT '[]',"
            " color TEXT DEFAULT '',"
            " scope TEXT NOT NULL DEFAULT 'global',"
            " node_id TEXT REFERENCES nodes(id) ON DELETE CASCADE,"
            " dynamic_mode TEXT NOT NULL DEFAULT 'none',"
            " refresh_seconds INTEGER NOT NULL DEFAULT 3600,"
            " allow_unresolved INTEGER NOT NULL DEFAULT 1 CHECK (allow_unresolved IN (0, 1)),"
            " resolution_resolved INTEGER NOT NULL DEFAULT 0,"
            " resolution_at TEXT,"
            " resolution_values TEXT NOT NULL DEFAULT '[]',"
            " resolution_error TEXT DEFAULT '',"
            " created_at TEXT NOT NULL,"
            " modified_at TEXT NOT NULL)"),
        QStringLiteral(
            "CREATE UNIQUE INDEX ux_objects_name ON network_objects("
            " scope, IFNULL(node_id, ''), name COLLATE NOCASE)"),
        QStringLiteral("CREATE INDEX ix_objects_type ON network_objects(type)"),
        QStringLiteral(
            "CREATE TABLE group_members ("
            " group_id TEXT NOT NULL REFERENCES network_objects(id) ON DELETE CASCADE,"
            " member_id TEXT NOT NULL REFERENCES network_objects(id) ON DELETE RESTRICT,"
            " position INTEGER NOT NULL,"
            " PRIMARY KEY (group_id, member_id))"),
        QStringLiteral("CREATE INDEX ix_group_members_member ON group_members(member_id)"),
        // ------------------------------------------------------- policies --
        QStringLiteral(
            "CREATE TABLE policies ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " name TEXT NOT NULL,"
            " description TEXT DEFAULT '',"
            " kind TEXT NOT NULL DEFAULT 'access',"
            " node_id TEXT REFERENCES nodes(id) ON DELETE SET NULL,"
            " state TEXT NOT NULL DEFAULT 'draft',"
            " revision_number INTEGER NOT NULL DEFAULT 0,"
            " created_by TEXT DEFAULT '',"
            " modified_by TEXT DEFAULT '',"
            " created_at TEXT NOT NULL,"
            " modified_at TEXT NOT NULL)"),
        QStringLiteral("CREATE UNIQUE INDEX ux_policies_name ON policies(name COLLATE NOCASE)"),
        QStringLiteral(
            "CREATE TABLE policy_sections ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,"
            " name TEXT NOT NULL,"
            " description TEXT DEFAULT '',"
            " position INTEGER NOT NULL,"
            " collapsed INTEGER NOT NULL DEFAULT 0 CHECK (collapsed IN (0, 1)))"),
        QStringLiteral("CREATE INDEX ix_sections_policy ON policy_sections(policy_id, position)"),
        QStringLiteral(
            "CREATE TABLE rules ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " section_id TEXT NOT NULL REFERENCES policy_sections(id) ON DELETE CASCADE,"
            " position INTEGER NOT NULL,"
            " enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),"
            " name TEXT DEFAULT '',"
            " description TEXT DEFAULT '',"
            " comment TEXT DEFAULT '',"
            " tags TEXT NOT NULL DEFAULT '[]',"
            " action TEXT NOT NULL DEFAULT 'allow',"
            " logging TEXT NOT NULL DEFAULT 'none',"
            " schedule_id TEXT REFERENCES network_objects(id) ON DELETE SET NULL,"
            " nat_kind TEXT NOT NULL DEFAULT 'none',"
            " hit_count INTEGER NOT NULL DEFAULT 0,"
            " created_at TEXT NOT NULL,"
            " modified_at TEXT NOT NULL)"),
        QStringLiteral("CREATE INDEX ix_rules_section ON rules(section_id, position)"),
        QStringLiteral(
            "CREATE TABLE rule_object_refs ("
            " rule_id TEXT NOT NULL REFERENCES rules(id) ON DELETE CASCADE,"
            " field TEXT NOT NULL CHECK (field IN ('source', 'destination', 'service', 'zone',"
            "   'nat_source', 'nat_destination', 'nat_service')),"
            " position INTEGER NOT NULL,"
            " object_id TEXT NOT NULL REFERENCES network_objects(id) ON DELETE RESTRICT,"
            " PRIMARY KEY (rule_id, field, object_id))"),
        QStringLiteral("CREATE INDEX ix_refs_object ON rule_object_refs(object_id)"),

        // ------------------------------------------------------ lifecycle --
        QStringLiteral(
            "CREATE TABLE revisions ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " policy_id TEXT NOT NULL REFERENCES policies(id) ON DELETE CASCADE,"
            " number INTEGER NOT NULL,"
            " state TEXT NOT NULL DEFAULT 'draft',"
            " summary TEXT DEFAULT '',"
            " content TEXT NOT NULL DEFAULT '{}',"
            " created_by TEXT DEFAULT '',"
            " created_at TEXT NOT NULL,"
            " note TEXT DEFAULT '')"),
        QStringLiteral("CREATE UNIQUE INDEX ux_revisions_number ON revisions(policy_id, number)"),
        QStringLiteral(
            "CREATE TABLE deployments ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,"
            " revision_id TEXT REFERENCES revisions(id) ON DELETE SET NULL,"
            " revision_number INTEGER NOT NULL DEFAULT 0,"
            " outcome TEXT NOT NULL DEFAULT 'pending',"
            " stage TEXT DEFAULT '',"
            " dry_run INTEGER NOT NULL DEFAULT 0 CHECK (dry_run IN (0, 1)),"
            " rollback_armed INTEGER NOT NULL DEFAULT 0 CHECK (rollback_armed IN (0, 1)),"
            " rollback_timeout_seconds INTEGER NOT NULL DEFAULT 120,"
            " diff TEXT DEFAULT '',"
            " message TEXT DEFAULT '',"
            " artifact_path TEXT DEFAULT '',"
            " actor TEXT DEFAULT '',"
            " started_at TEXT NOT NULL,"
            " finished_at TEXT)"),
        QStringLiteral("CREATE INDEX ix_deployments_node ON deployments(node_id, started_at)"),

        // ------------------------------------------------------- discovery --
        QStringLiteral(
            "CREATE TABLE discovery_runs ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,"
            " started_at TEXT NOT NULL,"
            " finished_at TEXT,"
            " success INTEGER NOT NULL DEFAULT 0 CHECK (success IN (0, 1)),"
            " error TEXT DEFAULT '',"
            " summary TEXT NOT NULL DEFAULT '{}',"
            " payload TEXT NOT NULL DEFAULT '{}')"),
        QStringLiteral("CREATE INDEX ix_discovery_node ON discovery_runs(node_id, started_at)"),
        QStringLiteral(
            "CREATE TABLE discovered_interfaces ("
            " node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,"
            " name TEXT NOT NULL,"
            " kind TEXT DEFAULT '',"
            " mac TEXT DEFAULT '',"
            " mtu INTEGER NOT NULL DEFAULT 0,"
            " admin_state TEXT DEFAULT '',"
            " addresses TEXT NOT NULL DEFAULT '[]',"
            " master TEXT DEFAULT '',"
            " is_docker INTEGER NOT NULL DEFAULT 0,"
            " is_vpn INTEGER NOT NULL DEFAULT 0,"
            " PRIMARY KEY (node_id, name))"),
        QStringLiteral(
            "CREATE TABLE discovered_containers ("
            " node_id TEXT NOT NULL REFERENCES nodes(id) ON DELETE CASCADE,"
            " container_id TEXT NOT NULL,"
            " name TEXT DEFAULT '',"
            " image TEXT DEFAULT '',"
            " state TEXT DEFAULT '',"
            " published_ports TEXT NOT NULL DEFAULT '[]',"
            " addresses TEXT NOT NULL DEFAULT '[]',"
            " labels TEXT NOT NULL DEFAULT '{}',"
            " compose_project TEXT DEFAULT '',"
            " PRIMARY KEY (node_id, container_id))"),

        // ----------------------------------------------------------- audit --
        QStringLiteral(
            "CREATE TABLE audit_events ("
            " id INTEGER PRIMARY KEY AUTOINCREMENT,"
            " timestamp TEXT NOT NULL,"
            " actor TEXT DEFAULT '',"
            " category TEXT DEFAULT '',"
            " action TEXT NOT NULL,"
            " target TEXT DEFAULT '',"
            " outcome TEXT NOT NULL DEFAULT 'ok',"
            " detail TEXT DEFAULT '')"),
        QStringLiteral("CREATE INDEX ix_audit_timestamp ON audit_events(timestamp)"),
        QStringLiteral("CREATE INDEX ix_audit_action ON audit_events(action)"),
        QStringLiteral(
            "CREATE TABLE snapshots ("
            " id TEXT PRIMARY KEY NOT NULL,"
            " created_at TEXT NOT NULL,"
            " path TEXT NOT NULL,"
            " kind TEXT NOT NULL DEFAULT 'database',"
            " note TEXT DEFAULT '',"
            " size_bytes INTEGER NOT NULL DEFAULT 0)"),
    };
}

} // namespace ww::db::migrations
