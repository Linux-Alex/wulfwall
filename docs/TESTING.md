# Testing

Wulfwall has no manual test procedure: every claim in these documents that can be
checked mechanically is checked by a Qt Test executable registered with CTest.

## Running the suite

```bash
cmake --preset debug
cmake --build --preset debug
ctest --preset debug
```

Equivalent, from inside the build directory:

```bash
cd build/debug
ctest --output-on-failure
ctest -R tst_compiler -V          # one suite, verbose
./tests/tst_deployment            # one binary directly
```

A manual run of a test binary needs the offscreen platform plugin, which `ctest`
sets for you:

```bash
QT_QPA_PLATFORM=offscreen ./build/debug/tests/tst_policy_database
```

Expected result on a healthy tree:

```text
100% tests passed, 0 tests failed out of 8
Total Test time (real) =   1.35 sec
```

Sanitizer runs use the same commands through the `asan` preset; the suite is fast
enough that there is no reason to skip it:

```bash
cmake --preset asan && cmake --build --preset asan && ctest --preset asan
```

`tests/CMakeLists.txt` also registers a GUI-model test (`tst_gui_model`) when
`WULFWALL_BUILD_GUI` is `ON`; it links the model sources together with
`Qt6::Widgets`. The `headless` preset therefore runs the eight core suites, while
a GUI-enabled build adds that ninth executable.

## The eight core suites

Every test binary links the same `wulfwall_core` the frontends use, so a test
cannot pass against a private copy of the logic.

### `tst_network_object` — value types and object payloads

| Case | Proves |
| --- | --- |
| `ipv4Parsing`, `ipv6Parsing` | Canonical parsing and rendering of both families |
| `rejectsInvalidAddresses` | Malformed input is refused rather than coerced |
| `cidrContainment`, `cidrOverlap`, `rangeContainment` | Containment and overlap arithmetic |
| `mappedAddressesAreNormalised` | IPv4-mapped IPv6 addresses normalise to one form |
| `objectValueValidation` (data-driven) | Per-`ValueKind` validation for the whole object taxonomy |
| `normalisation` | MAC case, FQDN case, CIDR and schedule canonicalisation |
| `objectRoundTripJson` | `NetworkObject` survives JSON export/import |
| `buildInAnyObject` | The built-in `Any` object is constructed with its stable identifier |

### `tst_object_index` — group expansion

| Case | Proves |
| --- | --- |
| `flattensNestedGroups` | Depth-first expansion in declaration order |
| `detectsSelfReference`, `detectsIndirectCycle` | Cycles are reported, not looped over |
| `wouldCreateCycle` | The pre-flight check used before a membership edit |
| `resolvesAddressesThroughGroups`, `resolvesServicesThroughGroups` | Leaf content is reached through nesting |
| `dynamicObjectUsesResolvedValues` | Dynamic objects contribute only their stored resolution |
| `missingMemberIsReported` | A dangling member is a `NotFound` error |
| `depthLimitProtectsTheStack` | Depth 32 limit fires instead of overflowing the stack |
| `anyObjectContributesNothing` | `Any` yields no addresses, services or zones |

### `tst_policy_database` — persistence

| Case | Proves |
| --- | --- |
| `migrationsAreIdempotent`, `schemaVersionIsRecorded` | Migration machinery and `schema_meta` |
| `foreignKeysAreEnforced` | `PRAGMA foreign_keys=ON` is effective |
| `seededEnvironmentIsComplete` | Commit-anchored seeding yields a usable workspace |
| `rulesSurviveRoundTrip` | Sections, rules and object references reload identically |
| `ruleOrderIsDense`, `deleteClosesGap` | Positions stay 1..n after insertion and deletion |
| `objectReferencesAreUuids` | References are identifiers, never copies of values |
| `deleteReferencedObjectIsRejected` | `ON DELETE RESTRICT` protects referenced objects |
| `revisionCaptureRoundTrip` | `Revision::capture()` and reload reproduce the policy |
| `auditTrailRecordsChanges` | Mutations append audit events |
| `usagesFindRulesAndGroups` | "Where used" finds rule columns and containing groups |
| `databaseBackupIsReadable`, `integrityCheckPasses` | `VACUUM INTO` backup and `PRAGMA integrity_check` |

### `tst_compiler` — nftables output and diff

| Case | Proves |
| --- | --- |
| `compilesSeededPolicy` | The demonstration policy compiles to a non-empty ruleset |
| `neverFlushesTheGlobalRuleset` | The output never contains `flush ruleset` |
| `scopesItsOwnTable` | Only `table inet ww_wulfwall` is declared |
| `emitsOnlyManagedRules` | One emitted rule per enabled policy rule, no extras |
| `ipv4OnlyRuleIsNotEmittedForIpv6` | Family inference avoids over-broad IPv6 rules |
| `disabledRuleIsOmitted` | Disabled rules produce no output |
| `logsWithTraceablePrefix` | Log prefixes follow `WULFWALL:wulfwall:<n>` |
| `diffDetectsChanges`, `diffIsEmptyForIdenticalText` | LCS unified diff behaviour |

### `tst_discovery_parsers` — untrusted tool output

| Case | Proves |
| --- | --- |
| `parsesIpAddresses`, `parsesRoutes` | `ip -j addr` and `ip -j route` parsing, including Docker-managed interfaces |
| `rejectsMalformedJson` | Broken JSON is a `ParseFailure`, not a guess |
| `parsesSsOutput` | `ss -tulpn` endpoint and process extraction |
| `parsesDockerPs`, `skipsMalformedDockerLines` | Line-oriented container parsing that survives one bad record |
| `parsesWgShowWithoutPrivateKeys` | `wg show` parsing that never retains secret material |
| `mergesPeerMetrics` | Handshake and byte counters merged from the machine-readable selectors |
| `summarisesNftables`, `summarisesIptablesOwnership` | Table/chain inventory and Docker ownership detection |
| `parsesOsRelease`, `summarisesUfw` | `/etc/os-release` and `ufw status` summaries |

### `tst_deployment` — the safety state machine

| Case | Proves |
| --- | --- |
| `dryRunLeavesTargetUntouched` | A dry run does not reach the target |
| `applyArmsAndDisarmsRollback` | Rollback marker lifecycle around apply |
| `verificationFailureRollsBack` | A failing verify restores the previous state and reports `RolledBack` |
| `applyRefusesWithoutArmedRollback` | The backend refuses to apply without an armed rollback |
| `productionRequiresConfirmation` | A production node needs the typed name |
| `deploymentIsRecorded`, `stagesAreReportedInOrder` | History rows and stage ordering |

### `tst_commands` — reversibility

| Case | Proves |
| --- | --- |
| `insertAndUndoRule` | Insert then undo leaves the document unchanged |
| `deleteAndUndoRuleRestoresPosition` | A deleted rule returns to its original index |
| `duplicateRuleKeepsReferences` | Duplication copies references, not object content |
| `updateRuleIsReversible`, `objectUpdateIsReversible` | Field-level edits round trip |
| `objectCreateAndUndo` | Creation is undone without leaving an orphan |
| `groupMembershipIsReversible` | Member list edits round trip |
| `moveRuleIsReversible` | Cross-section moves restore both positions |
| `undoLimitIsRespected` | The bounded stack discards the oldest entry |
| `rejectedCommandDoesNotPolluteHistory` | A failed `validate()` never enters the history |

### `tst_validation` — the analysis engine

| Case | Proves |
| --- | --- |
| `seededPolicyHasNoErrors` | The demonstration policy is deployable (warnings only) |
| `emptyGroupIsReported`, `duplicateRuleIsReported`, `shadowedRuleIsReported` | Object and structural findings |
| `addressFamilyMismatchIsReported` | Mixed-family rules are errors |
| `sshLockoutIsCritical` | A lockout ordering is critical and blocks deployment |
| `dockerPresenceWarns` | The published-port bypass warning is produced |
| `reportJsonIsWellFormed` | `ValidationReport::toJson()` has a stable shape |

## Fixtures policy

- **No test touches the real database or the real artefact directory.**
  `tests/unit/TestSupport.h` provides `TempWorkspace`, which creates a
  `QTemporaryDir`, points `WULFWALL_DATA_DIR` at it, and opens a workspace whose
  database lives inside it. The fixture is destroyed with the test.
- **Fixtures are inline.** Where a test needs recorded tool output it embeds it as
  a raw string literal in the test source (see `tst_discovery_parsers.cpp`),
  including deliberately truncated and malformed documents. This keeps the
  expected value and the assertion in one place and reviewable in a diff.
- `tests/CMakeLists.txt` exports `WULFWALL_TEST_FIXTURES=<source>/tests/fixtures`
  into the test environment. No `tests/fixtures` directory exists in this build;
  the variable is reserved for fixtures that are too large to inline.
- **No test requires root, a network namespace, a Docker daemon, a WireGuard
  interface or an SSH server.** The deployment tests use `MockNftablesBackend`,
  which writes JSON under a temporary directory.
- **No test executes a firewall command.** Nothing in the suite invokes `nft`,
  `iptables`, `ufw` or `docker`; the only process execution in the product code
  lives in `ProcessRunner`, and the suites exercise the parsers rather than the
  tools.

## Adding a test

1. Create `tests/unit/tst_<topic>.cpp`:

```cpp
// Wulfwall — <what this suite proves>.
// SPDX-License-Identifier: MIT
#include "<header under test>"

#include <QTest>

using namespace ww;

class TestTopic : public QObject {
    Q_OBJECT

private slots:
    void describesOneBehaviour();
};

void TestTopic::describesOneBehaviour()
{
    QCOMPARE(1 + 1, 2);
}

QTEST_MAIN(TestTopic)
#include "tst_<topic>.moc"
```

2. Register it in `tests/CMakeLists.txt` — one line:

```cmake
wulfwall_add_test(tst_topic unit/tst_topic.cpp)
```

`wulfwall_add_test` links `wulfwall_core`, `Qt6::Test`, the warning and
sanitizer modules, adds the source and test include directories, enables
`AUTOMOC` and registers the executable with CTest together with the offscreen
platform and fixtures environment.

3. If the test needs a workspace, use `ww::test::TempWorkspace` rather than
   opening the default database. If it needs privileges, a network namespace or a
   real daemon, do not add it — describe the scenario in
   `KNOWN_LIMITATIONS.md` instead.

## Deliberately not tested

| Area | Why | Where it is acknowledged |
| --- | --- | --- |
| Real nftables application | Needs root, a kernel and a disposable netns; the shipped backend is simulated | `KNOWN_LIMITATIONS.md` |
| Remote discovery and deployment | The SSH transport does not exist | `SSH_TRANSPORT.md` |
| `iptables-nft` behaviour | No such emitter exists yet | `FIREWALL_BACKENDS.md` |
| Docker, WireGuard and proxy discovery end to end | Requires those daemons and privileges; only the parsers are covered | `DOCKER_INTEGRATION.md` |
| Widget painting, drag and drop gestures, menu wiring | Needs an interactive session; the models are covered instead | `GUI_DESIGN.md` |
| The TUI | Not built in this configuration | `TUI_DESIGN.md` |
| Packaging and installation | No package output exists yet | `ROADMAP.md` |

## Related reading

- `BUILD.md` — presets, sanitizers and the warning set the tests are built with.
- `ARCHITECTURE.md` — what the suites link and why it is the shipping code.
- `DEPLOYMENT_SAFETY.md` — the workflow behind `tst_deployment`.
