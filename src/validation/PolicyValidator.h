// Wulfwall — policy analysis.
//
// The validator answers one question: "would deploying this draft be a mistake?"
// It never touches a live system, it never rewrites the policy, and every finding
// is explainable to an operator.
// SPDX-License-Identifier: MIT
#pragma once

#include "domain/Node.h"
#include "domain/ObjectIndex.h"
#include "domain/Policy.h"
#include "validation/ValidationReport.h"

namespace ww::validation {

class PolicyValidator {
public:
    struct Options {
        /// Capabilities of the node the policy targets, when known.
        domain::NodeCapabilities capabilities;
        /// Known firewall backend of the target, when known.
        domain::FirewallBackendKind backend{domain::FirewallBackendKind::Unknown};
        /// Ports considered "management" ports for lockout analysis.
        QList<int> managementPorts{22};
        /// Objects considered trusted management sources. When empty, the
        /// lockout analysis falls back to structural checks only.
        QList<core::Uuid> trustedManagementSources;
        /// Addresses the operator currently connects from, when known.
        QStringList operatorAddresses;
        /// Docker is present on the target and published ports may bypass INPUT.
        bool dockerPresent{false};
        /// Ports that must not be exposed to the internet without explicit intent.
        QList<int> sensitivePorts{22, 3306, 5432, 6379, 27017, 9200, 11211};
    };

    /// Validate object-level integrity (used for the object library panel).
    ///
    /// a only limits the report to objects the policy actually references (and their group
    /// members). Without it every object in the library is checked, which is what the object
    /// panel wants; with it, warnings about unrelated demo objects stay out of a policy review.
    [[nodiscard]] static ValidationReport validateObjects(const domain::ObjectIndex &index,
                                                          const QSet<core::Uuid> &only = {});

    /// Validate a whole policy with explicit target context.
    [[nodiscard]] static ValidationReport validate(const domain::Policy &policy,
                                                   const domain::ObjectIndex &index,
                                                   const Options &options);

    /// Convenience overload with default options (no target context).
    [[nodiscard]] static ValidationReport validate(const domain::Policy &policy,
                                                   const domain::ObjectIndex &index);
};

} // namespace ww::validation
