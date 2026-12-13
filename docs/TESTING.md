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
100% tests passed, 0 tests failed out of 16
Total Test time (real) =  31.08 sec
```

Sanitizer runs use the same commands through the `asan` preset; the suite is fast
enough that there is no reason to skip it:

```bash
cmake --preset asan && cmake --build --preset asan && ctest --preset asan
```

With `WULFWALL_BUILD_GUI` on, `tests/CMakeLists.txt` also registers
`tst_gui_model` (the real models and the undo bridge, linked against
`Qt6::Widgets`) and `tst_gui_shell` (the whole GUI except `main.cpp`, so navigation
colours, the start page, dock buttons and the real drag-and-drop path are tested
against the shipping widgets). The `headless` preset runs only the core suites.

### The network-namespace integration test

`integration_nftables_namespace` is the one test that touches a real kernel. It is
a wrapper script, not a Qt Test executable:

```bash
./tests/integration/nftables_namespace.sh ./build/debug/tests/tst_nftables_backend
```

The script creates a throw-away user+network namespace with `unshare -rn`, gives it
two veth pairs and a bridge, exports a namespace identity, and runs the same
`tst_nftables_backend` binary inside it. The binary refuses the live paths unless
`WULFWALL_NFT_TESTS` is set *and* the declared identity matches
`/proc/self/ns/net`, so the lifecycle cannot run on the host even by mistake.

| Case | Proves |
| --- | --- |
| `liveProbeReportsOwnedTables` | `probe()` finds only Wulfwall's own tables and reports their presence |
| `liveApplyVerifiesAndRollsBack` | arm → syntax check → apply → verify → rollback on a real kernel, twice, with the marker gone afterwards |
| `liveForeignTablesSurvive` | A table Wulfwall does not own is byte-identical before and after apply and rollback |
| `liveVerifyDetectsMissingRules` | `verify()` fails when the kernel does not hold a comment the artefact claims |
| `liveSyntaxCheckRejectsBrokenInput` | `nft -c` rejects a malformed candidate and nothing is applied |
| `liveRollbackRefusesWithoutScript` | After disarming, `rollback()` refuses with `RollbackFailure` |
| `livePersistWritesPrivateFile` | `persist()` writes the exact ruleset with 0600, and refuses with no path configured |


Exit code 77 (`SKIP_RETURN_CODE`) means the platform has no unprivileged user
namespaces, and CTest reports the test as skipped instead of failed.

### The SSH integration test

`integration_ssh_remote` drives the **real CLI** against a **real sshd**:

```bash
./tests/integration/ssh_remote.sh ./build/debug/src/frontends/cli/wulfwall
```

It builds and starts `tests/remote/Dockerfile` — Ubuntu 26.04 with OpenSSH, sudo and the
firewall tooling, plus an ordinary `lab` account in sudo — publishes it on
`127.0.0.1:2222` only, and then checks, in order:

| Check | What it proves |
| --- | --- |
| first contact refused with exit 6 and the fingerprint printed | host keys are never trusted on first use |
| a wrong fingerprint fails | the confirmation is really compared |
| password bootstrap succeeds | the agent account, helper and sudoers entry are installed and verified |
| node row and files | the node uses `wulfwall-agent`, the pin exists, the key is 0600 |
| remote discovery | the container's own host name, distribution, interfaces and nftables backend are read over SSH |
| an unpinned node is refused | the transport never falls back to trusting anything |
| script bootstrap | the generated script runs on the target, prints the fingerprint, and the pasted-back value completes it |
| helper boundary | `/etc/shadow` cannot be read and the agent cannot sudo an arbitrary command |
| remote deployment | the artefact reaches the target's kernel, the table exists, the `WULFWALL:` markers are in `nft list ruleset`, the ruleset was persisted, and a second deployment reports no drift |
| the iptables emitter | the generated `iptables-restore` file passes `iptables-restore --test` on the target and touches no built-in chain |

Two lessons this script taught, both now encoded in it. It asserted the phrase
`deployment complete`, which the CLI never prints — the real success line is
`outcome: Succeeded` — so the check only passed because a fallback clause accepted any
exit code of zero; an assertion that cannot fail is worse than none. And it matched
kernel state with `nft list ruleset | grep -q …` under `pipefail`, where the writer can be
killed by SIGPIPE after grep has already matched, turning a successful match into a red
test. It now captures the output first and matches second.

Docker unavailable means exit code 77 and a skipped test; the container is removed on exit
unless `WULFWALL_LAB_KEEP=1`. Nothing touches the host firewall or the host's SSH
configuration: the container has its own network namespace.

`tst_ssh_transport` covers the offline half: shell quoting, host-key parsing and
fingerprinting, the exact ssh option set (including the absence of `accept-new`), settings
validation (a world-readable key is refused), the helper's roots and refusals, and the
generated bootstrap script, which is validated with `sh -n`.

## The core suites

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


### `tst_revisions` — the revision lifecycle

| Case | Proves |
| --- | --- |
| capture/compare/restore cases | A revision is an immutable snapshot: capture, diff against the draft, restore reproduces it exactly |
| approve/reject cases | Only a `draft`/`validated` revision can be approved or rejected; the actor and reason are recorded |
| approval gate cases | A production target refuses a revision that is not approved |

### `tst_nat` — translation compilation

| Case | Proves |
| --- | --- |
| masquerade/source NAT cases | `postrouting` `srcnat` output, with and without a translated address |
| destination NAT cases | `prerouting` `dstnat` output and the per-family split |
| validation cases | Missing target, port translation on masquerade, destination NAT to a subnet and conflicting translations are all refused |

### `tst_nftables_backend` — the live backend's guards

| Case | Proves |
| --- | --- |
| `ownedTablesAreScoped` | Exactly three tables are owned, and the removal script never contains `flush` or `ruleset` |
| `workDirectoryIsRequired` | A missing work directory is an `InvalidArgument` failure and no command runs |
| `unsafeTimeoutsAreRejected` | A rollback timeout outside 10..3600 s is refused before anything is written |
| `applyRefusesWithoutArmedRollback` | `Locked`, with an empty journal |
| `namespaceIdentityIsReadable` | `/proc/self/ns/net` is readable and has the expected shape |
| `isolationMustBeProven` | On a host where isolation cannot be proven, every live entry point refuses with `PermissionDenied` and runs nothing |
| `declaredNamespaceMismatchIsRefused` | A declared identity that does not describe this process is not an authorisation |

### `tst_gui_model` and `tst_gui_shell` — the frontend

| Case | Proves |
| --- | --- |
| model cases | Chips carry the right object references per column, a disabled rule reports `DisabledRole`, the object filter keeps section headers, drag payloads name the right rule |
| shell cases | Navigation labels and icons are set before the first paint, the start page is Access policies, dock close buttons are sized to be clickable, and the object drop path targets the row and column under the cursor |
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
- **No test requires root, a Docker daemon, a WireGuard interface or an SSH
  server.** The deployment tests use `MockNftablesBackend`, which writes JSON under
  a temporary directory. The one test that needs privileges to *do* something gets
  them from an unprivileged user namespace, not from the host.
- **No test touches the host firewall.** Nine of the suites never spawn a process
  at all. `tst_nftables_backend` runs `nft` only after the namespace guard allowed
  it, and asserts that the journal is empty whenever the guard refused. The
  integration test creates its own namespace, and its `nft` calls are visible in
  the test log. `iptables`, `ufw` and `docker` are never executed.
- **A refusal counts as a result.** The guard cases assert that nothing ran
  (`journal().isEmpty()`), not merely that an error was returned.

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
   opening the default database. If it needs root or a real daemon, do not add it —
   describe the scenario in `KNOWN_LIMITATIONS.md` instead. If it needs a kernel
   object, follow `nftables_namespace.sh`: an unprivileged `unshare -rn` namespace,
   a declared identity in `WULFWALL_NFT_NS_ID`, and exit code 77 when the platform
   cannot provide one.

## Deliberately not tested

| Area | Why | Where it is acknowledged |
| --- | --- | --- |
| Live deployment to a remote host | The SSH transport does not exist; the live backend only acts on this machine | `SSH_TRANSPORT.md` |
| Rebooting a target to prove persistence works | Needs a disposable machine; `persist()` is verified by reading the file back | `KNOWN_LIMITATIONS.md` |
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
