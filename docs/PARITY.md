# Parity map: Python and Rust modules to the C#/.NET port

This file maps the Python reference (`algovoi-bubble-production` 0.1.2) and the
Rust sibling (`algovoi-bubble-production-rust` 0.1.2) module by module to the
C#/.NET port in this repository, names the C# types and test classes that cover
each module, and discloses every known difference in behaviour. It is a
disclosure document, not a validation claim.

Measured on Windows and Linux: the library builds with
`dotnet build --no-restore -warnaserror` (0 warnings, 0 errors) and
`dotnet test --no-build` passes 366 tests (0 failed, 0 skipped). The Linux
clean-room validation gate passed with a pinned SDK 10.0.403 container, no
network access and a locked offline restore, running the suite twice with 366
passed each time. The independent red-team review passed on the gated archive:
the initial run covered 16 probe groups, 388 of 388 checks and 15 of 15
mutations killed; retest 1 passed 17 probe facts, 400 checks and 18 mutations;
retest 2 found an expired test CRL fixture, fixed by pinning those tests to the
fixture clock without changing any fixture; retest 3 on the fixed tree passed
18 probe facts, 413 checks and 20 mutations, all restores byte-identical.
Nothing has been published on NuGet. Where this map says a behaviour is
"exercised" it means the Linux clean-room gate ran the Unix branch.

## Snapshot

| Namespace | C# source files | Test facts |
| --- | --- | --- |
| `AlgoVoi.BubbleProduction.Core` | 11 | 87 |
| `AlgoVoi.BubbleProduction.Production` | 13 | 76 |
| `AlgoVoi.BubbleProduction.Services` | 9 | 104 |
| `AlgoVoi.BubbleProduction.Broker` | 4 | 51 |
| `AlgoVoi.BubbleProduction.Transport` | 4 | 47 |
| `ProductionInfo` (root namespace) | 1 | 1 |
| Total | 42 | 366 |

Test totals per namespace:

- `Core` tests: `BubbleLifeTests` (3), `BytesTests` (7), `CanonTests` (8),
  `ChainContextTests` (4), `EpochStoreTests` (10), `EraCustodyTests` (3),
  `EraDestroyTests` (31), `EraKdfTests` (3), `EraVerifyTests` (3),
  `ShamirTests` (5), `SignBindingTests` (7), `StoreConcurrencyTests` (3).
- `Production` tests: `AmphibiousQuorumTests` (4), `CompositeSignerTests` (2),
  `EraProductionFlowTests` (5), `EraVaultTests` (14), `GermlineSomaTests` (5),
  `KeyStoreTests` (9), `MetricsHttpTests` (6), `ProductionCommonTests` (6),
  `ProductionMetricsTests` (6), `ProductionProfileTests` (7),
  `SignerAdapterTests` (2), `SurfacingTests` (4), `WriteAllTests` (6).
- `Services` tests: `AuditLogTests` (15), `CeremonyLauncherTests` (13),
  `CeremonyTests` (20), `RotationTests` (15), `WitnessLauncherTests` (7),
  `WitnessTests` (11), `WitnessTlsRevocationTests` (5),
  `WitnessTransportTests` (18).
- `Broker` tests: `BrokerClientTests` (9), `BrokerLauncherTests` (10),
  `BrokerServiceTests` (17), `BrokerUnixServerTests` (9),
  `Pkcs11BackendTests` (6).
- `Transport` tests: `TlsDerTests` (6), `TlsRevocationTests` (23),
  `TransportTlsTests` (18).
- Root test: `ScaffoldTests` (1).

A test file shared by two modules (`WitnessTransportTests`,
`WitnessTlsRevocationTests`, `TransportTlsTests`, `CeremonyTests`) is counted
once in the namespace totals and appears in each row it covers.

## Provenance and pins

| Item | Value | Recorded in |
| --- | --- | --- |
| Overlay version | `0.1.2` | `ProductionInfo.OverlayVersion`, `AlgoVoi.BubbleProduction.csproj` |
| Core version | `1.0.1` | `ProductionInfo.CoreVersion` |
| Core source commit | `da3bfef5aa67e67dfbf50ac3f0cd66c77f6cc530` | `ProductionInfo.CoreCommit` |
| Core tag point | `c6ee5bac64cd466317650e0c80614005a11085db` | `ProductionInfo.CoreTagPoint` |
| Core `src` digest | `b20ffb376701d8adc9f1547c6830799993163932a6dc975dd81231679140c4fc` | `ProductionInfo.CoreSourceDigest` |
| Core wheel sha256 | `c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147` | README binding section, Rust sibling |

`ScaffoldTests.MetadataMatchesFrozenCorePin` asserts the version, commit, tag
point and source digest constants. `scripts/make_fixtures.py` regenerates the
cross-language fixtures from the pinned core and the Python reference;
`scripts/core_pin_probe.py` checks the Python reference's conftest pin against
a core source tree. Neither script runs as part of `dotnet test`.

## How to read the map

The Python reference has 27 modules in `src/` and reaches the Bubble core
through the pinned v1.0.1 source tree. The Rust sibling has the same 27 root
modules plus `helpers.rs`, `write_all.rs`, `tls_channel.rs` and `tls_der.rs`,
a `core/` directory of 11 modules, and two binary targets. This port has one
library assembly with the same module names (PascalCase file names) split
across five namespaces, and no executable targets.

In the tables, "Reference module" is the Python module name; the Rust file has
the same name unless marked. `Core` modules match the Rust `src/core/`
directory and the pinned Bubble Python core. Test counts are the `[Fact]`
count in the named test class.

## Core module map (pinned Bubble v1.0.1)

Rust paths are under `src/core/`; the Python originals come from the pinned
core source, not from the Python overlay's `src/`.

| Core module | C# source | Key C# types | Tests (facts) |
| --- | --- | --- | --- |
| `bubble_life` | `Core/BubbleLife.cs` | `BubbleLife`, `LifeException` | `BubbleLifeTests` (3) |
| `bytes` | `Core/Bytes.cs` | `Bytes`, `BytesException` | `BytesTests` (7) |
| `canon` | `Core/Canon.cs` | `Canon`, `CanonValue`, `CanonKind` | `CanonTests` (8) |
| `chain_context` | `Core/ChainContext.cs` | `ChainContext` | `ChainContextTests` (4) |
| `epoch_store` | `Core/EpochStore.cs` | `EpochStore`, `OpenRegularFileException` | `EpochStoreTests` (10), `StoreConcurrencyTests` (3) |
| `era_custody` | `Core/EraCustody.cs` | `EraCustody`, `RootCustody`, `SplitRootResult` | `EraCustodyTests` (3) |
| `era_destroy` | `Core/EraDestroy.cs` | `EraDestroy`, `EraDestroyCustodian`, `ReferenceCustodian`, `DestroyableEraStore` | `EraDestroyTests` (31) |
| `era_kdf` | `Core/EraKdf.cs` | `EraKdf` | `EraKdfTests` (3) |
| `era_verify` | `Core/EraVerify.cs` | `EraVerify`, `VerifyResult`, `ParsedRecord` | `EraVerifyTests` (3) |
| `shamir_split` | `Core/ShamirSplit.cs` | `ShamirSplit`, `ShamirSplitResult` | `ShamirTests` (5) |
| `sign_binding` | `Core/SignBinding.cs` | `SignBinding`, `Ed25519PublicKey`, `Ed25519PrivateKey`, `MLDSA65PublicKey`, `MLDSA65PrivateKey`, `SignatureBundle` | `SignBindingTests` (7) |

`Core` tests also consume `test/fixtures/core_vectors.json` and the epoch,
era-vault and era-verify store fixtures through `Core/Fixtures.cs`.

## Production overlays

| Reference module | C# source | Key C# types | Tests (facts) |
| --- | --- | --- | --- |
| `amphibious_quorum` | `Production/AmphibiousQuorum.cs` | `Amphibious`, `Approver`, `QuorumOptions`, `QuorumDecision`, `FoamOptions`, `FoamReport` | `AmphibiousQuorumTests` (4) |
| `composite_signer` | `Production/CompositeSigner.cs` | `CompositeHybridSigner`, `SigningHalf`, `BackendSigningHalf`, `PKCS11SigningHalf`, `KmsSigningHalf`, `ISigningBackend` | `CompositeSignerTests` (2) |
| `era_production_flow` | `Production/EraProductionFlow.cs` | `EraProductionFlow`, `EraFlowOptions`, `EraFlowReport`, `EraFlowCheck` | `EraProductionFlowTests` (5) |
| `era_vault` | `Production/EraVault.cs` | `EraVault` (share-derived), `TerminalEraVault` (custodian-bound) | `EraVaultTests` (14) |
| `germline_soma` | `Production/GermlineSoma.cs` | `GermlineSoma`, `SomaState`, `GermlineAuthority` | `GermlineSomaTests` (5) |
| `key_store` | `Production/KeyStore.cs` | `KeyStore`, `KeyStoreException` | `KeyStoreTests` (9) |
| `metrics_http` | `Production/MetricsHttp.cs` | `MetricsHTTPServer`, `MetricsHTTPServerOptions` | `MetricsHttpTests` (6) |
| `production_common` | `Production/ProductionCommon.cs` | `ProductionCommon`, `HybridPublicKey`, `HybridKeyPair`, internal `ProductionValues` | `ProductionCommonTests` (6) |
| `production_metrics` | `Production/ProductionMetrics.cs` | `ProductionMetrics` | `ProductionMetricsTests` (6) |
| `production_profile` | `Production/ProductionProfile.cs` | `ProductionProfileValidator`, `ProductionProfileCli`, profile and topology records, `ProductionReport` | `ProductionProfileTests` (7) |
| `signer_adapter` | `Production/SignerAdapter.cs` | `SignerProvider`, `KeyRef`, `SoftwareSigner`, `SignerAdapter` | `SignerAdapterTests` (2) |
| `surfacing` | `Production/Surfacing.cs` | `Surfacing`, `Custodian`, `SurfacingMonitor`, `SurfacingReport` | `SurfacingTests` (4) |
| Rust only: `write_all` | `Production/WriteAll.cs` | `WriteAll`, `WriteAllErrorKind` | `WriteAllTests` (6) |
| Rust only: `helpers` | `Production/ProductionCommon.cs` | internal `ProductionValues` (coercion, token, hex and comparison rules) | covered through `ProductionCommonTests` and the profile, broker and rotation suites |
| none: port metadata | `ProductionInfo.cs` | `ProductionInfo` | `ScaffoldTests` (1) |

Notes:

- `ProductionValues` mirrors the Python `_is_int`, `_is_number`, `_token` and
  `_hex64` helpers and is internal to the assembly (`InternalsVisibleTo` the
  test project). It is the only home of the Rust `helpers` module's rules.
- `write_all` has no Python `src/` module; the Rust sibling ports it from the
  TypeScript and Go siblings. It is used for the fsynced file and directory
  writes in the audit log and rotation paths.
- `ProductionProfileCli` is the C# equivalent of the Python
  `bubble-production-check = "production_profile:main"` console script, but no
  console script is packaged; a host calls `ProductionProfileCli.Run(argv)`.

## Services

| Reference module | C# source | Key C# types | Tests (facts) |
| --- | --- | --- | --- |
| `audit_log` | `Services/AuditLog.cs` | `AuditLog`, `AuditLogOptions`, `AuditEntry`, `IAuditHeadOwner` | `AuditLogTests` (15) |
| `ceremony` | `Services/Ceremony.cs` | `Ceremony`, `CeremonyCoordinator`, `CeremonyPolicy`, `CeremonyCoordinatorOptions` | `CeremonyTests` (20, including worker cases) |
| `ceremony_launcher` | `Services/CeremonyLauncher.cs` | `CeremonyLauncher`, `CeremonyRunParams`, `CeremonyMainReport` | `CeremonyLauncherTests` (13) |
| `ceremony_worker` | `Services/CeremonyWorker.cs` | `CeremonyWorker` (`RunWorkerRequest`, `CeremonyWorkerMain`, `RunCeremonyWorkerCli`) | `CeremonyTests` (worker case subset), `CeremonyLauncherTests` (worker refusal case) |
| `rotation` | `Services/Rotation.cs` | `Rotation`, `RotationManager`, `RotationPlan`, `RevocationPolicy` | `RotationTests` (15) |
| `witness` | `Services/Witness.cs` | `Witness`, `WitnessOptions` | `WitnessTests` (11) |
| `witness_client` | `Services/WitnessClient.cs` | `WitnessClient`, `WitnessClientOptions` | `WitnessTransportTests` (18) |
| `witness_launcher` | `Services/WitnessLauncher.cs` | `WitnessLauncher`, `WitnessConfig` | `WitnessLauncherTests` (7) |
| `witness_service` | `Services/WitnessService.cs` | `WitnessTlsServer`, `WitnessTlsServerOptions`, `DecodedWitnessRequest` | `WitnessTransportTests` (18), `WitnessTlsRevocationTests` (5) |

`WitnessTransportTests` exercises the client and the TLS service together, so
its 18 facts are shared between `witness_client` and `witness_service`.
`WitnessTlsRevocationTests` covers the revocation policy as applied by the
witness service and is shared with the `tls_revocation` row below.

## Broker

| Reference module | C# source | Key C# types | Tests (facts) |
| --- | --- | --- | --- |
| `broker_client` | `Broker/BrokerClient.cs` | `BrokerClient`, `BrokerClientCodec`, `IBrokerTransport`, `DirectTransport`, `UnixTransport`, `BrokerClientLimits` | `BrokerClientTests` (9) |
| `broker_launcher` | `Broker/BrokerLauncher.cs` | `BrokerLauncher`, `BrokerConfig`, `IBrokerAuditRuntime` | `BrokerLauncherTests` (10) |
| `broker_service` | `Broker/BrokerService.cs` | `BrokerEngine`, `BrokerService`, `BrokerState`, `CallerPolicy`, `BrokerUnixServer`, `BrokerPlatform` | `BrokerServiceTests` (17), `BrokerUnixServerTests` (9) |
| `pkcs11_backend` | `Broker/Pkcs11Backend.cs` | `Pkcs11TokenBackend`, `Pkcs11Api`, `Pkcs11Value`, `Pkcs11Mechanism`, `Pkcs11KeySpec`, `IPkcs11Lib` and session, token, slot and object interfaces | `Pkcs11BackendTests` (6) |

## Transport

| Reference module | C# source | Key C# types | Tests (facts) |
| --- | --- | --- | --- |
| `tls_revocation` | `Transport/TlsRevocation.cs` | `TlsRevocationPolicy`, `TlsRevocation`, `ITlsRevocationChecker` | `TlsRevocationTests` (23), `WitnessTlsRevocationTests` (5) |
| `transport_tls` | `Transport/TransportTls.cs` | `BrokerTls`, `BrokerTlsClientTransport`, `BrokerTlsServer`, `BrokerTlsException` | `TransportTlsTests` (18) |
| Rust only: `tls_channel` | `Transport/TlsChannel.cs` | `TlsChannel`, `TlsMaterial`, `TlsClientChannelConfig` | `TransportTlsTests` (18) |
| Rust only: `tls_der` | `Transport/TlsDer.cs` | `TlsDer`, `TlsCertificateInfo`, `TlsPublicKey`, `TlsPrivateKey`, `TlsDeadline` | `TlsDerTests` (6) |

`TransportTlsTests` covers both the broker TLS transport and the client TLS
channel, so its 18 facts are shared between `transport_tls` and `tls_channel`.
Unlike the Rust sibling, which has its own DER codec with a small key support
matrix that excludes P-224, `TlsDer` uses `BouncyCastle.Cryptography` 2.6.2 for
PEM and PKCS key loading and for ECDSA curve parameters, while certificate, CRL
and OCSP structure parsing remains the port's own reader.

## Coverage of the reference surface

- All 27 Python `src/` modules have a C# counterpart with the same module
  name.
- All 11 core modules of the pinned v1.0.1 core are ported under `Core`, as in
  the Rust sibling.
- `helpers`, `write_all`, `tls_channel` and `tls_der` follow the Rust sibling
  and have no Python `src/` module.
- Not ported because there is nothing to port: the Rust binary targets
  `algovoi-ceremony-launcher` and `algovoi-ceremony-worker`, and the Python
  package console script. The entry points are static methods (see D9).
- Documentation: the Python reference ships fourteen files under `docs/`; this
  port ships `README.md` and this file only, and does not restate the Python
  design, threat-model, runbook or non-claims documents.
- Fixtures: `test/fixtures/` holds the core vectors, the epoch and era vault
  stores, the key store, audit, witness, rotation and TLS fixtures. They are
  copied from the reference pipeline and are not regenerated by `dotnet test`.

## Validation status

| Gate | State | Evidence |
| --- | --- | --- |
| Windows build with warnings as errors | clean | `dotnet build --no-restore -warnaserror`: 0 warnings, 0 errors (SDK 10.0.403) |
| Windows test suite | 366 passed, 0 failed, 0 skipped | `dotnet test --no-build` on Windows 11 |
| Restore against lock files | clean | `dotnet restore --locked-mode` |
| Linux clean-room validation | passed | SDK 10.0.403 container, no network, `dotnet restore --locked-mode -p:NuGetAudit=false`, build `-warnaserror`, 366 passed in each of two consecutive runs |
| Unix-only assertions | exercised | 23 tests contain platform branches; 6 return early on Windows and 1 on Linux; all 366 tests passed on Linux twice |
| Red-team review | passed | initial: 16 groups, 388/388 checks, 15/15 mutations; retest 1: 17 facts, 400/400, 18/18; retest 2 found expired-CRL fixture (fixed); retest 3: 18 facts, 413/413, 20/20; all restores byte-identical |
| NuGet package | none | `IsPackable` is `false`; nothing built or pushed |
| Release tag | `v0.1.2` | created on the gated commit after validation; the repository had no commits before validation |

The 23 tests with platform-conditional branches (21 direct `OperatingSystem`
checks plus 2 via `BrokerPlatform.PeerCredentialsSupported()`) are in
`BrokerLauncherTests` (3), `BrokerServiceTests` (1), `BrokerUnixServerTests`
(4), `KeyStoreTests` (5), `CeremonyTests` (4), `StoreConcurrencyTests` (1),
`AuditLogTests` (1), `WitnessLauncherTests` (1),
`WitnessTests` (1) and `WitnessTransportTests` (1), plus `TransportTlsTests` (1). The six that return early
on Windows cover POSIX owner-only key-file modes, key-file and project-root
symlink refusal, long-basename lock probe behaviour and Linux peer
credentials; `BrokerUnixServerTests.AllowedUidsRefusedWithoutPeerCredentials`
returns early on Linux instead. The other sixteen take a platform branch in
the body: four assert different platform outcomes, seven add Unix-only
assertions, four select a per-platform child command, and one exercises a
different failure mechanism. All of them pass on Windows because each takes
its Windows branch there, or returns before the Unix assertions; the Linux
clean-room gate ran the Unix and Linux branches, where the full suite passed
366 tests twice with 0 skipped. On Unix the audit write-failure test routes the append through
`/dev/full` because the gate runs as root and a read-only log file would still
be writable; on Windows it uses the read-only attribute.

## Disclosed gaps and deviations

Each row names the C# location and compares the port with the Python reference
and the Rust sibling. Where a cell says "same" the behaviour matches; the text
names any difference.

| ID | Area | C# location | Disclosed behaviour | Python reference | Rust sibling |
| --- | --- | --- | --- | --- | --- |
| D1 | Unsafe code and P/Invoke | `AlgoVoi.BubbleProduction.csproj`, all sources | `AllowUnsafeBlocks` is `false`; no `DllImport`, `LibraryImport` or `unsafe` block exists | Python uses OS modules and ctypes-style bindings | same as C# (`#[forbid(unsafe_code)]`) |
| D2 | Key store hard links | `Production/KeyStore.cs` | Unix hard-link refusal is not enforced: the managed API has no portable `nlink`, so a key file with a second hard link is not detected | Python refuses with `st_nlink != 1` | Rust refuses via `nlink` |
| D3 | Key store symlink handling | `Production/KeyStore.cs` | Symlinks are refused with pre-checks (`LinkTarget`, `ReparsePoint`, `ResolveLinkTarget`) before the exclusive create, not with an `O_NOFOLLOW`/`O_NONBLOCK` open; a swap between check and create is not closed by the open | Python uses `O_NOFOLLOW`, `O_NONBLOCK` and an `S_ISREG` check | Rust uses pre-checks and an exclusive create (same approach as C#) |
| D4 | Epoch store open identity | `Core/EpochStore.cs` | `Directory` and `ReparsePoint` attributes are checked before and after opening a regular file instead of comparing device and inode of the opened handle | Pinned core uses an `fstat` device and inode identity check on Unix | Rust compares the opened handle's device and inode |
| D5 | Socket path ownership | `Broker/BrokerService.cs` (`BrokerPlatform.PathOwnedByCurrentUser`, `BrokerUnixServer.CreateListener`) | Returns `true` on Windows and `false` on every other platform, so on Linux a leftover socket at the configured path is refused as `broker socket path is owned by another account` instead of being reclaimed; `CurrentUid` reads `/proc/self/status` on Linux and returns null elsewhere | Python compares `st_uid` with the effective UID and reclaims a stale socket | Rust compares `st_uid` with `geteuid` on Linux and fails closed on other POSIX hosts |
| D6 | Peer credentials | `Broker/BrokerService.cs` (`BrokerPlatform.PeerAllowed`, `BrokerUnixServer`) | `AllowedUids` is enforced with `SO_PEERCRED` (`GetRawSocketOption(1, 17, ...)`) only on Linux; a non-empty allowlist is refused at start on every other platform with `allowed_uids requires SO_PEERCRED, which is unavailable on this platform; refusing to start`; a missing or short peer credential fails closed | Python enforces on Linux and fails closed elsewhere | Rust enforces with `SO_PEERCRED` on Linux and refuses non-empty allowlists on other Unix platforms fail-closed |
| D7 | AF_UNIX on Windows | `Broker/BrokerService.cs` (`BrokerPlatform.SocketPlatformError`) | AF_UNIX is permitted on Windows, Linux and macOS; managed `Socket` with `UnixDomainSocketEndPoint` binds and serves on Windows, and socket names are outside the filesystem namespace there | Python requires `AF_UNIX` and the Windows test run skips the Unix transport | Rust refuses AF_UNIX on Windows |
| D8 | PKCS#11 backend | `Broker/Pkcs11Backend.cs` | Defined over injected interfaces (`IPkcs11Lib`, `Pkcs11LibLoader`, token, session, slot and object); no native module loader is bundled, a null loader fails closed with `PKCS#11 native binding is not installed`, and tests use injected fakes only | Python falls back to the `pkcs11.lib` binding when no loader is injected | Rust also requires an injected loader and fails closed |
| D9 | Launcher and worker entry points | `Services/CeremonyLauncher.cs`, `Services/CeremonyWorker.cs`, `Broker/BrokerLauncher.cs`, `Services/WitnessLauncher.cs` | No standalone executables are built. `CeremonyMain`, `CeremonyWorkerMain`, `RunCeremonyWorkerCli`, `BrokerMain`, `RunBrokerCli`, `WitnessMain`, `RunWitnessCli` and `ProductionProfileCli.Run` are static methods an embedding host dispatches. The coordinator spawns `Environment.ProcessPath` with `--algovoi-ceremony-worker` by default. `CeremonyLauncher.DefaultWorkerTransport` is an additive in-process worker seam used by tests | Python ships `ceremony_launcher.py`, `ceremony_worker.py` modules and a `bubble-production-check` console script | Rust builds `algovoi-ceremony-launcher` and `algovoi-ceremony-worker` binaries |
| D10 | TLS implementation | `Transport/TlsChannel.cs`, `Transport/TransportTls.cs` | .NET `SslStream` pinned to TLS 1.3 with mTLS, `AllowTlsResume = false`, `AllowRenegotiation = false`, custom root trust and EKU checks, .NET chain revocation set to `NoCheck` because the port's own policy enforces CRL and OCSP. Resumption kind and `close_notify` visibility are not exposed by `SslStream`, so the port cannot report them | Python uses the `ssl` module pinned to TLS 1.3 with `CERT_REQUIRED` and session tickets disabled (`num_tickets = 0`) | Rust uses rustls with session tickets disabled |
| D11 | OCSP and HTTPS deadline | `Transport/TlsRevocation.cs`, `Transport/TlsDer.cs` (`TlsDeadline`) | Raw `TcpClient` with one absolute deadline (`TlsDeadline.After`) recomputed as `deadline.Remaining()` before each operation, so a trickled peer cannot extend the budget | Python uses absolute deadlines | Rust uses absolute deadlines |
| D12 | OCSP failure handling | `Transport/TlsRevocation.cs` (`TlsRevocationPolicy.CheckPeerCertificateDer`) | The mandatory CRL check runs first; when an OCSP URL is configured, a failing OCSP check throws and fails verification. There is no fall-through to a CRL-only result | same | same |
| D13 | Timeout bounds | `Transport/TlsDer.cs` (`MaxTimeoutSeconds`), `Broker/BrokerClient.cs` (`BrokerClientLimits`), server option validators | Every configured timeout is capped at 31536000 seconds; larger finite values are refused at configuration time | No equivalent cap in the Python overlay sources; Python passes the timeout to socket deadlines | Rust caps at 31536000 seconds |
| D14 | Metrics HTTP | `Production/MetricsHttp.cs` | One request per connection, response always sends `Connection: close`, absolute header read deadline and a 5 second socket write timeout; each connection runs on a dedicated thread | Python uses `ThreadingHTTPServer` with HTTP/1.1 and does not send an explicit `Connection: close` header | Rust serves one request per connection and always sends `Connection: close`, as in C# |
| D15 | Launcher memory locking | `Broker/BrokerLauncher.cs`, `Services/WitnessLauncher.cs` (`LockMemory`) | No-op on Windows; throws `memory locking failed; refusing to start` on every other platform; the port never calls `mlockall`. `BUBBLE_BROKER_MEMLOCK` and `BUBBLE_WITNESS_MEMLOCK` set to `0`, `false` or `False` skip the call | Python attempts `mlockall` and fails closed when required | Rust fails closed the same way without calling `mlockall` |
| D16 | Rotation state MAC | `Services/Rotation.cs` (`Rotation.ExpectedMac`, `RotationManager`) | The MAC binds `plan_id`, the sorted `expected_items` list and every item record keyed by id (`habitat`, `new_blob`, `old_blob`). A Python 0.1.0, 0.1.1 or 0.1.2 state, whose MAC covers only `plan_id` and `expected_items`, is refused as `rotation expected item set is unauthenticated` with no automatic migration, and Python refuses this port's states | Python MAC covers `plan_id` and `expected_items` only | Rust binds item records the same way as C#; `scripts/make_fixtures.py` writes the bound MAC into the rotation fixture |
| D17 | Integer metadata coercion | `Production/ProductionCommon.cs` (`ProductionValues.TryIntFromValue`, `TryStrictIntFromValue`), `Core/Canon.cs` | Both forms are exposed: `TryIntFromValue` accepts a finite integral float (`3.0`) as an integer and never a boolean; `TryStrictIntFromValue` accepts only true integers. Where Python and Rust differ, the port uses the Python rule at the matching check; for example the amphibious request `era` is read with `TryStrictIntFromValue` and refuses `3.0`, where the Rust sibling's `int_from_value` accepts it. Canonical JSON keeps `Int`, `BigInt` and `Float` separate, serialises integers as Python integers and floats through Python float repr rules | Python `_is_int` refuses `3.0` and booleans at that check | Rust has a permissive `int_from_value` (integral floats accepted) and a strict `strict_int_from_value`; the permissive helper is used at the amphibious request check |
| D18 | Locks | `Services/Witness.cs`, `Services/Ceremony.cs` | Witness: exclusive link-published sidecar `<state>.lock.go` with owner pid and per-process token, reclaim of a crashed writer's lock. Ceremony: `<state>.lock` held with `FileShare.None` plus an in-process per-path mutex. `Ceremony.WithCeremonyFileLock` is not reentrant at one state path | Python uses `fcntl.flock` (or `msvcrt.locking` on Windows) on a `<state>.lock` sidecar for both the witness and the ceremony, with no pid reclaim | Rust uses `<state>.lock.go` and a `<state>.lock` marker with an OS file lock |
| D19 | Witness liveness probe | `Services/Witness.cs` (`Witness.ProcessAlivePlatform`) | Managed `Process.GetProcessById` on every platform; a probe failure other than "not found" is treated as alive (fail closed) | Not applicable: Python holds `flock` or `msvcrt` locks that the OS releases when the process exits, so there is no pid probe | Rust uses `tasklist` on Windows and `kill(pid, 0)` semantics on Unix |
| D20 | Concurrency model | servers in `Broker/`, `Services/`, `Production/MetricsHttp.cs`; `Transport/TlsChannel.cs` | Dedicated threads with blocking managed sockets; `TcpClient.ConnectAsync` is used only to bound the connect with a deadline before blocking on the stream | Python uses threads | Rust uses `std::thread` and blocking sockets |

## Open items before a portability or parity claim

1. Publication: no NuGet package. `IsPackable` is `false`; a future release
   must decide the packaging shape (the port currently ships as a library
   only) and whether the static entry points stay host-dispatched.
2. If a native-free port must recover a stale socket on Linux or refuse hard
   links (D2, D5), that is a future change and would need either a native call
   or a different design; neither is present in 0.1.2.
