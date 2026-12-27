# AlgoVoi Bubble production overlays (C#/.NET port)

[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
[![.NET 10.0](https://img.shields.io/badge/.NET-10.0-512BD4?logo=dotnet&logoColor=white)](https://dotnet.microsoft.com/)
[![Bubble core v1.0.1](https://img.shields.io/badge/Bubble%20core-v1.0.1-238636)](https://github.com/chopmob-cloud/algovoi-bubble/releases/tag/v1.0.1)
[![Tag v0.1.2](https://img.shields.io/github/v/tag/chopmob-cloud/algovoi-bubble-production-dotnet?label=tag)](https://github.com/chopmob-cloud/algovoi-bubble-production-dotnet/releases/tag/v0.1.2)

C#/.NET port of the `algovoi-bubble-production` 0.1.2 control overlay. It consumes
the pinned AlgoVoi Bubble v1.0.1 core without changing the ERA KDF, the seal
format, the independent destruction path or the frozen conformance vectors.
Source files carry the same module names as the Python reference and are
grouped into the `Core`, `Production`, `Services`, `Broker` and `Transport`
namespaces. The `Core` namespace ports the ten v1.0.0 core modules and the
v1.0.1 `era_destroy` module; `EraVault` exports both the legacy share-derived
functions and the custodian-bound `TerminalEraVault`, and
`EraProductionFlow.RunEraFlow` accepts an optional `TerminalCustodian` for the
custodian-bound checks.

**Status:** 0.1.2. Source-only and not published on NuGet; the project sets
`IsPackable` to `false`.

Validation state: `dotnet build --no-restore -warnaserror` is clean and
`dotnet test --no-build` passes 366 tests on Windows and in the Linux
clean-room gate (pinned SDK 10.0.403 image, no network access, locked offline
restore; two consecutive runs of 366 passed, 0 failed, 0 skipped on Linux).
The independent red-team review passed on the gated archive: the initial run
covered 16 probe groups, 388 of 388 checks and 15 of 15 targeted mutations
killed; retest 1 passed 17 probe facts, 400 checks and 18 mutations; retest 2
found an expired test CRL fixture (fixed by pinning those tests to the fixture
clock without changing any fixture); retest 3 on the fixed tree passed 18 probe
facts, 413 checks and 20 mutations, all restores byte-identical. No NuGet
publication is claimed.
The module map and the disclosed gaps are in [`docs/PARITY.md`](docs/PARITY.md).

## Terminal era path

`TerminalEraVault` keeps per-era keys only inside an injected
`EraDestroyCustodian` (`Destroy` is terminal only with a real non-exportable
custodian and no restorable key backup). The store directory holds a random
store id, the era numbers and pending/destroyed tombstones, never key
material. `ReferenceCustodian` is an in-process test double and must be
constructed with `AllowInsecureSandbox = true`.

## Binding

The port binds to Bubble v1.0.1, the frozen protocol release:

- Core source commit `da3bfef5aa67e67dfbf50ac3f0cd66c77f6cc530`
- Core tag point `c6ee5bac64cd466317650e0c80614005a11085db` (v1.0.1)
- Core wheel sha256 `c946526a2059ad481806e6a0a938bc60236a2c6ba74536f9b3dde627b6f24147`
- Core `src` digest `b20ffb376701d8adc9f1547c6830799993163932a6dc975dd81231679140c4fc`

The commit, tag point and source digest are constants in `ProductionInfo`, and
`ScaffoldTests.MetadataMatchesFrozenCorePin` fails if any of them drifts.

## Layout

| Path | Contents |
| --- | --- |
| `src/AlgoVoi.BubbleProduction/` | the library: `Core/`, `Production/`, `Services/`, `Broker/`, `Transport/` and `ProductionInfo.cs` |
| `tests/AlgoVoi.BubbleProduction.Tests/` | the xUnit suite, mirroring the source namespaces |
| `test/fixtures/` | frozen fixtures generated from the Python reference and the pinned core |
| `scripts/` | `make_fixtures.py`, `make_tls_fixtures.py` and `core_pin_probe.py` |
| `deploy/` | broker and witness environment examples (non-secret names only) |

The library targets `net10.0` with nullable reference types enabled, warnings as
errors, deterministic builds and `AllowUnsafeBlocks` set to `false`. Its only
package reference is `BouncyCastle.Cryptography` 2.6.2, used for ML-DSA-65
signing in `SignBinding`, PEM and PKCS key loading in `TlsDer`, and ECDSA and
big-integer verification helpers in `TlsRevocation`; certificates, CRLs and
OCSP responses are parsed by the port's own `TlsDer` reader. The test project
adds `xunit` 2.9.3, `xunit.runner.visualstudio` 3.1.5 and
`Microsoft.NET.Test.Sdk` 18.13.0. No standalone executable is built: the
launchers, the ceremony worker and the profile validator are static entry
points for an embedding host (see below).

## Build and test

Requires the .NET SDK 10.0; the recorded build used SDK 10.0.403.

```sh
dotnet restore --locked-mode
dotnet build --no-restore -warnaserror
dotnet test --no-build
```

Measured on Windows: 366 passed, 0 failed, 0 skipped. Every test is an xUnit
`[Fact]`, so the test count is also the number of facts in the suite. Twenty-three
tests contain platform-conditional branches (21 direct `OperatingSystem` checks
plus 2 via `BrokerPlatform.PeerCredentialsSupported()`): on Windows six of them
return before their Unix-only assertions (POSIX owner-only key-file modes,
symlink refusal, Linux peer credentials and a long-basename lock probe), and on
Linux one returns before its Windows-only assertion; the other sixteen take a
platform branch in the body: four assert different platform outcomes, seven add
Unix-only assertions, four select a per-platform child command, and one
exercises a different failure mechanism. Those Unix paths were exercised by the
Linux clean-room gate, which passed 366 tests twice (0 failed, 0 skipped).

## Usage

```csharp
using AlgoVoi.BubbleProduction.Core;
using AlgoVoi.BubbleProduction.Production;

var value = Canon.Loads("{\"b\": 1, \"a\": \"x\"}");
Console.WriteLine(Canon.Dumps(value)); // {"a": "x", "b": 1}
Console.WriteLine(ProductionCommon.ProductionSuite); // bubble-production-v1
```

## Modules

- `Core`: `BubbleLife`, `Bytes`, `Canon`, `ChainContext`, `EpochStore`,
  `EraCustody`, `EraDestroy`, `EraKdf`, `EraVerify`, `ShamirSplit`,
  `SignBinding`.
- `Production`: `Amphibious`, `CompositeHybridSigner`, `EraProductionFlow`,
  `EraVault`, `TerminalEraVault`, `GermlineSoma`, `KeyStore`,
  `MetricsHTTPServer`, `ProductionCommon`, `ProductionMetrics`,
  `ProductionProfileValidator`, `ProductionProfileCli`, `SignerProvider`,
  `SoftwareSigner`, `Surfacing`, `SurfacingMonitor`, `WriteAll`.
- `Services`: `AuditLog`, `Ceremony`, `CeremonyCoordinator`,
  `CeremonyLauncher`, `CeremonyWorker`, `Rotation`, `RotationManager`,
  `Witness`, `WitnessClient`, `WitnessLauncher`, `WitnessTlsServer`.
- `Broker`: `BrokerClient`, `BrokerLauncher`, `BrokerEngine`, `BrokerService`,
  `BrokerState`, `BrokerUnixServer`, `BrokerPlatform`, `Pkcs11TokenBackend`.
- `Transport`: `TlsChannel`, `TlsDer`, `TlsRevocation`, `TlsRevocationPolicy`,
  `BrokerTls`, `BrokerTlsClientTransport`, `BrokerTlsServer`.

## Scope

The port covers the eleven reference slices and the pinned core primitives.

1. **Germline/soma split** (`GermlineSoma`, `SomaState`, `GermlineAuthority`):
   a governance hybrid key (Ed25519 + ML-DSA-65) signs soma rotation approvals
   and action vetoes. The operational soma is a separate 32-byte root consumed
   by the unchanged core `BubbleLife` derivation, and the governance object
   exposes no root, era key or derivation method. A rotation needs a matching
   old/new commitment, next generation, next era and valid hybrid signature
   before the new root becomes active.
2. **Amphibious quorum and foam margin** (`Amphibious`, `Approver`,
   `QuorumOptions`, `FoamOptions`): approvals must verify against registered
   hybrid keys, carry matching request, domain and phase fields, and cover
   every required phase (water and air) across distinct domains. Foam-margin
   assessment calculates the minimum number of domains needed to reach the
   threshold and refuses coarsened or thin-margin distributions.
3. **Surfacing and burst receipts** (`Surfacing`, `Custodian`,
   `SurfacingMonitor`): custodians sign surfacing records bound to domain,
   share commitment, era and a strictly increasing counter. Acceptance requires
   a caller-supplied anchor receipt that binds the record digest. Missing
   domains are quarantined and raise a rotation alarm only; `SurfacingMonitor`
   always reports `shares_destroyed` false and destruction as independent.
   Burst receipts sign the end of an authority.
4. **Production profile and CLI** (`ProductionProfileValidator`,
   `ProductionProfileCli`): a strict, fail-closed validator for the deployment
   profile and topology around the overlays, and a command-line runner that
   returns JSON and exit 0 only when every check passes. The Python console
   script `bubble-production-check` corresponds to `ProductionProfileCli.Run`;
   the .NET package ships no console script.
5. **Complete ERA production flow** (`EraProductionFlow`, `EraVault`,
   `TerminalEraVault`): `RunEraFlow` wires the overlays through the pinned ERA
   primitives end to end (profile gate, k-of-n root split, custodians and
   anchored surfacing, amphibious quorum, custody reconstruction and the era
   vault, era KDF field binding, germline-approved rotation, new split and
   re-seal, old/new root separation, and store shred refusal) and returns a
   named check report; `AssertEraFlow` fails closed on any false check. Passing
   `EraFlowOptions.TerminalCustodian` adds the custodian-bound
   `TerminalEraVault` checks: seal/open, terminal destroy, refusal after
   destroy, and refusal after restoring a pre-destroy index backup. The legacy
   share-derived `EraVault` functions remain the `EpochStore` path and retain
   the E1 limits.
6. **Phase 2 broker and audit** (`BrokerEngine`, `BrokerUnixServer`,
   `BrokerClient`, `AuditLog`, `BrokerLauncher`): an out-of-process broker
   engine with hybrid-signed caller requests, per-caller operation and
   algorithm policy, persistent nonce and rate state, request body bounds,
   replay refusal, and a pinned-key client that checks response signatures and
   request binding. `AuditLog` writes fsynced hybrid-signed hash-chained
   records, authenticates the anchor receipt under the witness verification
   key, requires the validated receipt before `Append` returns, and rolls a
   record back by truncation when the anchor fails. Audit and anchor happen
   before authority is returned. Signing is a software signer fixture, not an
   HSM claim.
7. **Phase 3 separate-host witness** (`Witness`): a durable monotonic head
   witness with its own key and store. It refuses same-host construction
   (case-insensitive and trailing-dot host normalisation), rollback, sequence
   gaps and same-sequence digest conflicts, reloads persisted head state under
   a cross-process lock before every read or write, returns signed receipts
   and treats an identical retry as idempotent. Host separation is enforced on
   declared host names; this is an in-process reference seam, not remote
   attestation.
8. **Phase 3 ceremony and rotation** (`Ceremony`, `CeremonyCoordinator`,
   `CeremonyWorker`, `CeremonyLauncher`, `Rotation`, `RotationManager`): a
   short-lived ceremony request bound to signed distinct domain approvals,
   one-time certificate and nonce replay state; a separate worker subprocess
   reconstructs the root only transiently through the pinned `EraCustody` and
   returns scoped era-key, era-vault seal or open results, refusing
   root-return actions and wrong root commitments. Rotation re-seals items in
   resumable persisted batches, verifies old/new plaintext equality before
   finalise and retirement, enforces routine vetoes, and requires signed owner
   authorisation plus threshold distinct signed quorum authorisations for
   revocations. Retirement is logical: old shares are not physically destroyed.
9. **Signer adapter contract** (`SignerProvider`, `KeyRef`, `SoftwareSigner`,
   `CompositeHybridSigner`, `PKCS11SigningHalf`, `KmsSigningHalf`,
   `Pkcs11TokenBackend`): a minimal signer boundary with an opaque key
   reference, strict health check and pinned identity, message-bound statement
   verification in the broker, and an injected-interface PKCS#11 backend. The
   software signer stays a fixture.
10. **TLS mutual-authentication transport** (`TlsChannel`, `BrokerTls`,
    `BrokerTlsClientTransport`, `BrokerTlsServer`, `TlsRevocationPolicy`): a
    TLS 1.3-only broker channel with server and client certificate
    verification, custom root trust, EKU and expiry, server name and SAN checks,
    exact client Common Name matching the signed caller id, disabled session
    tickets, total exchange and request deadlines, bounded framing, serialised
    engine calls, owner-only private key files on POSIX, mandatory fresh CRL
    checks and optional fail-closed OCSP checks.
11. **Remote witness client and TLS service** (`WitnessClient`,
    `WitnessTlsServer`): a TLS 1.3 mutual-authentication witness channel that
    wraps the durable `Witness` store, pins the witness public key,
    authenticates the client Common Name against an allowlist and the request
    caller id, enforces total deadlines and bounded framing, and verifies every
    receipt and its stream, sequence and digest binding before returning it. It
    exposes `anchor` and `checkpoint` only; the witness retains the latest head
    per stream and does not offer history.

## Honest limits

- Software custody, not hardware non-exportability: a host holding a threshold
  of shares, or a compromised quorum or ceremony host, can still reconstruct
  what it is authorised to use. The ceremony worker is a separate subprocess
  on the same host by default; it is not a separate security domain or HSM.
- The governance key is a single in-memory key pair in these fixtures. A
  production germline needs threshold custody; otherwise its compromise is a
  denial-of-service or malicious-rotation risk.
- Phase and domain identities are registered metadata, not remote attestation.
  A missing surfacing record proves only that nothing was submitted.
- The witness and audit anchor are reference implementations on declared host
  names. The remote witness service adds a TLS 1.3 mutual-authentication
  channel and pinned-key receipt verification. A production deployment must
  operate the witness on a separately controlled host, account and key; it is
  operationally separate, not independent or remotely attested, and retains
  only the latest receipt per stream, not a history.
- The production profile validates declarations. Reachability booleans,
  topology, provider kind and file modes are not live probes; deployment
  preflight must observe them.
- Rotation retirement does not erase old shares. Old ciphertext remains
  readable with the old root until re-sealed and the old shares are destroyed
  through the existing independent destruction path.
- No physical-entropy, AI-proof, quantum-proof or hardware-equivalence claim is
  made. The hybrid signatures use library CSPRNG keys and fail closed when
  ML-DSA-65 is unavailable.
- This is same-author work; it is not a third-party audit or an independent
  security review.
- Stage 4 live issuance remains outside scope and adopter-owned.

## Deviations from the Python reference

- **No unsafe code or P/Invoke.** `AllowUnsafeBlocks` is `false` and the
  library contains no `DllImport`, `LibraryImport` or `unsafe` block. Checks
  that would need a native call (file link counts, owner UIDs, `SO_PEERCRED`,
  `mlockall`, no-follow opens) are done with managed APIs where one exists and
  otherwise fail closed; the bullets below record where that changes
  behaviour.
- **Key files: no hard-link check, symlink pre-checks only.** The managed
  key-store API has no portable `nlink` check, so the reference's Unix
  hard-link refusal is not enforced: a key file with a second hard link is not
  detected. Symlink refusal uses `FileInfo.LinkTarget`,
  `FileAttributes.ReparsePoint` and `ResolveLinkTarget` before the exclusive
  create rather than an `O_NOFOLLOW`/`O_NONBLOCK` open, so a component swapped
  between the check and the create is not closed the way a no-follow open
  closes it. On POSIX the file is created with a user-only `UnixCreateMode` and
  the owner-only 0600 mode is re-checked through `File.GetUnixFileMode`; both
  steps are skipped on Windows.
- **Epoch store: attribute checks instead of handle identity.** `EpochStore`
  checks `FileAttributes.Directory` and `FileAttributes.ReparsePoint` before
  and after opening a regular file instead of comparing the OS device and
  inode of the opened handle. A replacement between the attribute read and the
  open is not detected the way an `fstat` identity comparison would detect it.
- **Unix socket ownership and peer credentials.** `BrokerPlatform.CurrentUid`
  reads `/proc/self/status` on Linux and returns null elsewhere.
  `BrokerPlatform.PathOwnedByCurrentUser` returns true on Windows (AF_UNIX
  paths are not filesystem entries there) and false on every other platform
  because the managed runtime exposes no owner UID without P/Invoke. The
  ownership gate is only consulted when a socket already exists at the
  configured path, so on Linux a leftover socket is refused with `broker socket
  path is owned by another account` rather than reclaimed; an operator must
  remove it. `BrokerPlatform.PeerAllowed` enforces `AllowedUids` with
  `SO_PEERCRED` (`GetRawSocketOption(1, 17, ...)`) only on Linux, and
  `BrokerUnixServer` refuses a non-empty `allowed_uids` at start on every other
  platform with `allowed_uids requires SO_PEERCRED, which is unavailable on
  this platform; refusing to start`.
- **AF_UNIX on Windows.** `BrokerPlatform.SocketPlatformError` permits the Unix
  socket transport on Windows, Linux and macOS and refuses other platforms.
  Managed `Socket` with `UnixDomainSocketEndPoint` works on Windows, so the
  broker can bind and serve an AF_UNIX socket there, unlike the Rust sibling,
  which refuses AF_UNIX on Windows. Windows keeps socket names out of the
  filesystem namespace, so the ownership gate returns true and the
  stale-socket cleanup branch does not apply.
- **PKCS#11.** `Pkcs11TokenBackend` is defined over injected interfaces
  (`IPkcs11Lib`, `IPkcs11Token`, `IPkcs11Session`, `IPkcs11Object`,
  `Pkcs11LibLoader`). No native PKCS#11 module loader is bundled: a null
  loader fails closed with `PKCS#11 native binding is not installed`, and the
  tests use injected fakes only. The user PIN is held in a managed `string`, so
  zeroisation is not possible and no memory-wiping guarantee is made; the
  backend hides the PIN and token objects from `ToString()` and keeps sessions
  inside the object.
- **Ceremony launcher and worker.** No standalone launcher or worker
  executable is built, where the Rust sibling builds
  `algovoi-ceremony-launcher` and `algovoi-ceremony-worker` binaries. The entry
  points are static methods an embedding host must dispatch: `CeremonyMain`,
  `CeremonyWorkerMain` and `RunCeremonyWorkerCli` for the ceremony,
  `BrokerMain` and `RunBrokerCli` for the broker, `WitnessMain` and
  `RunWitnessCli` for the witness, and `ProductionProfileCli.Run` for the
  profile validator. The coordinator spawns `Environment.ProcessPath` with the
  `--algovoi-ceremony-worker` marker by default, so a host that embeds the
  library must dispatch `CeremonyWorker.RunCeremonyWorkerCli` before its own
  startup or supply an explicit `WorkerCommand`.
  `CeremonyLauncher.DefaultWorkerTransport` is an additive in-process worker
  seam used by the tests: when set, the worker payload JSON goes to that
  delegate instead of a subprocess, and the coordinator still applies the same
  output checks.
- **TLS.** The channel uses .NET `SslStream` pinned to TLS 1.3 with client
  certificates, `AllowTlsResume = false` (session resumption and tickets
  disabled), `AllowRenegotiation = false`, custom root trust with EKU checks in
  `TlsMaterial.Validate`, and `X509RevocationMode.NoCheck` on the .NET chain
  because revocation is enforced by the port's own `TlsRevocationPolicy`.
  `SslStream` does not expose the resumption kind or whether the peer sent
  `close_notify`, so the port cannot report either; framing, deadlines and EOF
  handling are its own. Revocation is checked on the handshake's peer
  certificate before any request is read: the server calls
  `TlsRevocationPolicy.CheckPeerCertificate` after `AuthenticateAsServer`, and
  the client after `AuthenticateAsClient`.
- **OCSP and HTTPS reads.** The OCSP POST (and any HTTPS read) runs over a raw
  `TcpClient` with an absolute deadline computed once (`TlsDeadline.After`) and
  recomputed as `deadline.Remaining()` before each socket operation, so a slow
  or trickled peer cannot extend the budget.
- **OCSP failure never falls back to CRL.** `TlsRevocationPolicy` always runs
  the mandatory CRL check and then, when an OCSP URL is configured, the OCSP
  check; an OCSP failure throws and fails the verification. It never downgrades
  to a CRL-only result.
- **Timeout bounds.** Every configured timeout (client, request, OCSP, TLS
  exchange, broker connection, witness) is capped at 31536000 seconds in
  `TlsDer.MaxTimeoutSeconds`, `BrokerClientLimits.MaxTimeoutSeconds` and the
  server option validators; larger finite values are refused at configuration
  time.
- **Metrics HTTP.** Each connection serves one request and the response always
  sends `Connection: close`. The header read deadline is absolute and the
  response is written under a socket timeout (`MetricsHTTPServer` uses 5
  seconds for both).
- **Launcher memory locking.** `BrokerLauncher.LockMemory` and
  `WitnessLauncher.LockMemory` return immediately on Windows and throw
  `memory locking failed; refusing to start` on every other platform; the port
  never calls `mlockall`. Setting `BUBBLE_BROKER_MEMLOCK=0` or
  `BUBBLE_WITNESS_MEMLOCK=0` (`false` and `False` are also accepted) skips the
  call. A default Linux start therefore refuses to run, as in the Rust
  sibling, but through a managed stub rather than a real lock.
- **Rotation state MAC binds item records.** `Rotation.ExpectedMac`
  authenticates `plan_id`, the sorted `expected_items` list and every item
  record keyed by its id (`habitat`, `new_blob`, `old_blob`). A rotation state
  written by Python 0.1.0, 0.1.1 or 0.1.2, whose MAC covers only `plan_id` and
  `expected_items`, is refused as `rotation expected item set is
  unauthenticated` and cannot be resumed in this port; there is no automatic
  migration. Python 0.1.0, 0.1.1 and 0.1.2 likewise refuse a state written by
  this port. `scripts/make_fixtures.py` writes the bound MAC into the rotation
  fixture so the fixtures stay loadable.
- **Integer metadata coercion follows the Python reference.** Where Python's
  integer coercion and the Rust sibling differ, the port applies the Python
  rule at the matching check: `ProductionValues.TryStrictIntFromValue` accepts
  only true integers, and the amphibious request `era` uses it and refuses
  `3.0`, where the Rust sibling's permissive `int_from_value` accepts an
  integral float. `ProductionValues.TryIntFromValue` is the permissive form
  (finite integral floats accepted, booleans never) used elsewhere. Canonical
  JSON keeps `Int`, `BigInt` and `Float` separate; integers serialise as Python
  integers and float tokens serialise through Python float repr rules.
- **Locks.** The witness holds an exclusive link-published sidecar
  `<state>.lock.go` carrying the owner pid and a per-process token, with crashed
  writer reclaim. The ceremony `<state>.lock` marker is held with an exclusive
  `FileStream` (`FileShare.None`) plus an in-process per-path mutex;
  `Ceremony.WithCeremonyFileLock` is not reentrant, so callers must not nest it
  on the same state path.
- **Witness liveness probe.** `Witness.ProcessAlivePlatform` uses the managed
  `Process.GetProcessById` probe on every platform and treats an unexpected
  probe failure as alive (fail closed); unlike the Rust sibling it does not
  shell out to `tasklist` on Windows or use `kill(pid, 0)` on Unix.
- **Concurrency.** Servers run on dedicated threads with blocking managed
  sockets and `System.Security.Cryptography` primitives rather than
  JavaScript promises or Node helper processes. `TlsChannel` and the OCSP
  client use `TcpClient.ConnectAsync` only to enforce a connect deadline and
  then block on the stream.
- **Unix-only tests on Windows.** Twenty-three tests contain platform-conditional
  branches (21 direct `OperatingSystem` checks plus 2 via
  `BrokerPlatform.PeerCredentialsSupported()`): six return early on Windows and
  one returns early on Linux, so the Unix behaviour of key-file modes, symlink
  refusal, Linux peer credentials and socket cleanup was not exercised by the
  Windows run. Those checks are exercised by the Linux clean-room gate (366
  passed, 0 failed, 0 skipped in two runs). See
  [`docs/PARITY.md`](docs/PARITY.md).

## Related

<!-- related:begin -->
Part of the AlgoVoi **security** category: [browse the security category](https://github.com/chopmob-cloud?tab=repositories&q=topic%3Asecurity).

- [`algovoi-bubble`](https://github.com/chopmob-cloud/algovoi-bubble): the Bubble v1.0.1 protocol reference release
- [`algovoi-bubble-production`](https://github.com/chopmob-cloud/algovoi-bubble-production): the Python reference this port is bound to
- [`algovoi-bubble-production-ts`](https://github.com/chopmob-cloud/algovoi-bubble-production-ts): the completed TypeScript sibling port
- [`algovoi-bubble-production-go`](https://github.com/chopmob-cloud/algovoi-bubble-production-go): the completed Go sibling port
- [`algovoi-bubble-production-rust`](https://github.com/chopmob-cloud/algovoi-bubble-production-rust): the completed Rust sibling port
- [`algovoi-agent-trust-bench`](https://github.com/chopmob-cloud/algovoi-agent-trust-bench): the open adversarial x402 security test suite
- [`algovoi-secure-hub`](https://github.com/chopmob-cloud/algovoi-secure-hub): the self-hosted security and trust hub
- [`algovoi-advisories`](https://github.com/chopmob-cloud/algovoi-advisories): public security advisories for AlgoVoi software and services
- [`algovoi-fabric`](https://github.com/chopmob-cloud/algovoi-fabric): security composition core for agentic commerce
- [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone): the Keystone L2 SDK
- [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate): the JCS (RFC 8785) canonicalisation substrate underneath

_Foundation: [`algovoi-keystone`](https://github.com/chopmob-cloud/algovoi-keystone) (Keystone L2 SDK), [`algovoi-substrate`](https://github.com/chopmob-cloud/algovoi-substrate) (JCS substrate)._
<!-- related:end -->

## License

Apache-2.0. See `LICENSE`.
