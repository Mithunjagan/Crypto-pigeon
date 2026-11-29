<p align="center"><img src="apps/desktop/assets/pigeon.png" width="96" alt="Crypto Pigeon logo"></p>
<h1 align="center">Crypto Pigeon</h1>
<p align="center"><strong>Encrypted messages. Local vaults. Direct Tor connections.</strong></p>
<p align="center">Standalone Android · Windows desktop · Signal protocol · SQLCipher · Tor v3</p>

Crypto Pigeon keeps vault keys, Signal sessions and message history on your devices. Android runs its own native engine and embedded Tor process; Windows bundles a local Node daemon and Tor. Peers exchange signed invitations and communicate over public Tor v3 onion services without an application-owned cloud server in direct mode.

**Private beta.** The current standalone ARM64 build passed signing, alignment and JVM checks and installed in place on the Vivo V2422 and V2152. End-to-end physical acceptance is still open. Crypto Pigeon is an independent, unaudited application built with libsignal.

[Android quick start](#android) · [Build the ARM64 APK](#signed-arm64-release-build) · [Verification matrix](#verification) · [Threat model](THREAT_MODEL.md) · [Security reporting](SECURITY.md)

## Contents

- [Capabilities](#capabilities)
- [Architecture](#architecture)
- [Platforms and artifacts](#platforms-and-artifacts)
- [Get started](#get-started)
- [Build from source](#build-from-source)
- [Transport and recovery](#transport-and-recovery)
- [Vaults, backups and updates](#vaults-backups-and-updates)
- [Security model](#security-model)
- [Verification](#verification)
- [Troubleshooting](#troubleshooting)
- [Repository map](#repository-map)
- [Contributing and licensing](#contributing-and-licensing)

## Capabilities

| Capability | Implementation |
| --- | --- |
| Direct messaging | App-owned Tor v3 onion services on Android and Node; no application relay required in direct mode |
| End-to-end encryption | libsignal **0.96.4**, local sessions, pinned identity/prekeys and encrypted receipts |
| Offline pairing | Compressed, signed v2 `pigeon://invite` QR codes and URIs |
| Durable delivery | SQLCipher outbox, original-ciphertext retries, receiver deduplication and peer-specific retry wakeups |
| Android chat UI | Immediate local message bubbles, one-tap Retry, isolated draft state and a blur-free WebView rendering path |
| Files and voice | AES-256-GCM attachments, authenticated **64 KiB** chunks and a **25 MiB** configured file limit |
| Android background delivery | Shared native runtime, foreground service, private generic notifications and bounded packet wake locks |
| Network recovery | Default-network/validation callbacks, debounced Tor renewal and readiness-driven queue wakeups |
| Vault isolation | Separate databases, fragments, attachments, Signal state and onion identities per vault |
| Android onboarding | Device-Sealed Standard Vault by default, with an optional external recovery segment |
| Optional relay compatibility | Explicit hybrid/relay modes for compatible registered accounts |
| Desktop isolation | Sandboxed Electron renderer; native cryptography runs in a separate bundled Node process |

Direct mode still needs internet access to the **public Tor network**. Android does not require Orbot, Firebase, Google Play Services, a laptop or a home relay. There is no third-party offline mailbox in direct mode: the sender keeps encrypted data queued until delivery is possible. Attachment retrieval also needs the sender's encrypted spool to remain available.

## Architecture

```mermaid
flowchart LR
  subgraph Android[Standalone Android]
    AU[React WebView UI] <--> AA[Authenticated loopback API]
    AA <--> AN[Native vault and Signal engine]
    AN <--> AV[(SQLCipher vault)]
    AN <--> AT[Embedded Tor]
    AS[Foreground service] --- AN
  end
  subgraph Desktop[Windows desktop]
    DU[Sandboxed Electron UI] <--> DN[Local Node daemon]
    DN <--> DV[(SQLCipher vault)]
    DN <--> DT[Bundled Tor]
  end
  AT <-->|Authenticated onion HTTP carrying Signal ciphertext| DT
  AN -. Explicit hybrid or relay mode .-> R[Optional application relay]
  DN -. Explicit hybrid or relay mode .-> R
```

Each unlocked vault restores its own onion identity from SQLCipher. Tor maps an ephemeral onion service to a separate loopback peer listener; that service does not expose the vault/settings API. Outbound onion names use SOCKS domain forwarding rather than system DNS.

### From Send to Delivered

1. The Android UI shows **Sending…** as it submits a message ID and draft to the authenticated loopback API.
2. Signal state and outgoing ciphertext commit together in the local vault. The UI shows **Waiting for peer** while it has no delivery receipt.
3. Direct Tor requests authenticate the sender, timestamp, nonce, method, path and exact body with a pinned device key. The receiver deduplicates envelopes and acknowledges durable processing.
4. A valid incoming Tor envelope or Tor ACK wakes that peer's queue. **Retry** requests an immediate flush for the same peer. Retries reuse the queued ciphertext and envelope ID.
5. An encrypted receipt advances the UI to **Delivered**. Read receipts and typing indicators are off by default.

Attachments and voice notes use separately authenticated encrypted chunks. The receiver can keep verified chunks across a retry and checks the cache's size and digest before exposing the completed file.

## Platforms and artifacts

| Target | Current scope |
| --- | --- |
| Android | Standalone `0.4.0-standalone`, version code **2**. API 26+ and target API 36. This signed candidate is ARM64. The source also supports x86_64. |
| Windows | Electron `0.1.0` and the bundled local Node/Tor runtime. The last recorded x64 installer verification was on 6 November 2026. |
| macOS / Linux | Packaging targets exist in source. Platform packaging and signing remain unverified in this project record. |

The local installer is `release/CryptoPigeon-arm64-v8a-release.apk` (**33,541,628 bytes**). Use the [SHA-256 sidecar](release/CryptoPigeon-arm64-v8a-release.apk.sha256) to check an APK you receive. Git tracks source and the checksum. The installer itself is a local build output.

| SHA-256 | Value |
| --- | --- |
| 29 November 2026 ARM64 APK | `ba2fb42973774e6927f96870bf85254087fd58a973582115c40c896ee293af6f` |
| Release signer certificate | `4b8b04abc0121685caad1aed95bfb59ee762b5e72617ee84ff2ce4400107b678` |

The APK uses one RSA-4096 v2 signer and passed `zipalign -c -P 16 4`. It contains zero source maps. It bundles ARM64 Lyrebird and has no embedded fallback bridge endpoints.

## Get started

### Android

1. Install a trusted signed APK. For an existing production installation, keep the vault and any recovery files in place and use the same signing identity. See [update constraints](#vaults-backups-and-updates).
2. Open **Crypto Pigeon**. Enter your username, Vault ID and master passphrase, then choose **Create vault**. The default **Device-Sealed Standard Vault** opens on the same phone without a recovery-file picker.
3. To create a vault that requires a recovery file at cold unlock, select **Advanced: External recovery file** during creation and save `segment-07.cp7` to a location you control.
4. Wait for Tor to be ready. Open **My QR** and exchange the full signed QR code or `pigeon://invite` URI. Import the other person's invitation on each device, then compare the 60-digit Safety Number through a trusted channel.
5. Allow notifications for background delivery. Grant microphone access when recording and use the battery settings guidance if the phone suspends background delivery.

A public UID identifies a profile. Direct Tor pairing requires the full signed invite with its onion route and pinned keys.

### Windows

Install the Windows package from your trusted build, then choose **Start with Tor** on a fresh profile. Create/unlock a vault and exchange invitations as above. Existing relay accounts can retain their relay onboarding workflow.

Desktop state lives under Electron's user-data directory, normally `%APPDATA%/Crypto Pigeon`. Its `vault` directory and persistent Chromium storage belong to the same profile: preserve the complete profile when backing up. The authenticated daemon binds to `127.0.0.1:17421`; keep that API on loopback.

## Build from source

### Requirements

| Tool | Requirement |
| --- | --- |
| Node.js | **22+**, with npm; use the committed lockfile |
| Android Java | **JDK 17** |
| Android SDK | Platform **36**, platform tools and suitable build tools; recorded signature verification used **35.0.0** |
| Gradle | Included wrapper; configure `JAVA_HOME` and `ANDROID_HOME` or `ANDROID_SDK_ROOT` |
| Desktop packaging | Windows x64 for the verified installer workflow |

Commands below use Windows PowerShell and `npm.cmd`.

```powershell
git clone https://github.com/Mithunjagan/Crypto-pigeon.git
Set-Location Crypto-pigeon
npm.cmd ci
npm.cmd run build
npm.cmd test
```

Direct Tor messaging does not require provisioning the optional relay database or operator credentials. For local relay development, `npm.cmd run setup:dev` creates an ignored `.env` and preserves an existing one. Do not print or commit it. See [deployment](docs/deployment.md) and the legacy sections of [desktop release](docs/desktop-release.md) for relay setup.

### Android debug and instrumentation builds

```powershell
npm.cmd run android:native:build -- --tests --jvm-tests
```

Outputs include the debug standalone APK and `artifacts/native-android/build.log`. **`--jvm-tests` executes JVM tests; `--tests` builds device instrumentation without running it on a phone.** Generate native interoperability fixtures with `npm.cmd run android:native:fixtures` before running the corresponding device tests.

### Signed ARM64 release build

Install Android SDK platform 36 and build tools 35.0.0, then configure `JAVA_HOME` and `ANDROID_HOME`. Run the following from the repository root:

```powershell
npm.cmd run build --workspace @crypto-pigeon/local-ui
if ($LASTEXITCODE -ne 0) { throw 'UI build failed' }
node scripts/android-build.mjs --native-assets-only
if ($LASTEXITCODE -ne 0) { throw 'Asset copy failed' }
node scripts/prepare-release-signing.mjs
if ($LASTEXITCODE -ne 0) { throw 'Signing setup failed' }

# Use the SHA-256 certificate digest of the local release signing key.
$env:PIGEON_RELEASE_CERT_SHA256 = '<signer certificate SHA-256>'
Push-Location apps/mobile-android
try {
    .\gradlew.bat -PpigeonAbi=arm64-v8a :native:testReleaseUnitTest
    if ($LASTEXITCODE -ne 0) { throw 'JVM tests failed' }
    .\gradlew.bat -PpigeonAbi=arm64-v8a :native:assembleRelease
    if ($LASTEXITCODE -ne 0) { throw 'ARM64 release build failed' }
} finally {
    Pop-Location
}
```

The signing helper creates or reuses the local keystore under ignored `artifacts/keys/`. Obtain the certificate digest with `keytool -list -v` against that keystore. Back up the signing files privately. A locally signed build has its own certificate pin and can upgrade only installations signed by the same key.

```powershell
$apk = 'apps/mobile-android/native/build/outputs/apk/release/native-arm64-v8a-release.apk'
& "$env:ANDROID_HOME/build-tools/35.0.0/apksigner.bat" verify --print-certs $apk
& "$env:ANDROID_HOME/build-tools/35.0.0/zipalign.exe" -c -P 16 4 $apk
Get-FileHash -Algorithm SHA256 $apk
```

Compare the signer against the pinned certificate and the APK digest against your build record. Release enables R8 and uses keep rules for the WebView and native interfaces. First-time builds download the pinned Tor dependencies. The optional `PIGEON_TOR_FALLBACK_BRIDGES` environment variable accepts locally supplied obfs4 bridge lines. Keep those endpoints out of public source.

See the [historical packaging guide](docs/release-packaging.md) for the desktop workflow.

### Windows development and packaging

```powershell
node scripts/prepare-tor.mjs
npm.cmd run desktop:dev
```

Tor preparation verifies the pinned official Windows expert bundle before extracting its executable/notices. To run only the Node daemon, use `npm.cmd run dev:daemon` and keep its dynamically selected endpoint private. On other platforms, the daemon can use a suitable executable through `TOR_BINARY`; this does not establish desktop packaging support there.

```powershell
npm.cmd run desktop:installer
npm.cmd run desktop:smoke
```

Packaging stages the daemon, UI, Tor/notices and locked production dependencies, then loads native modules in bundled Node, outside Electron's ABI. Staging refuses to overwrite a nonempty `artifacts/desktop-runtime`; archive that generated directory inside the workspace before rebuilding. Do not move or delete user vault/profile directories.

## Transport and recovery

| Mode | Delivery policy |
| --- | --- |
| `DIRECT_TOR_P2P` | Default. Only authenticated onion transport; unavailable peers leave ciphertext queued |
| `HYBRID_TOR_RELAY` | Prefer Tor; permit configured fallback for compatible registered relay accounts |
| `RELAY_ONLY` | Existing activated relay-account workflow |

Local activation does not register a standalone identity with an arbitrary legacy relay. Selecting hybrid mode cannot make that relay support the account.

Android watches default-network replacement and validation recovery while the unlocked foreground service is active. It cancels obsolete outbound requests, clears reconnect backoff and requests `DisableNetwork=0`/`NEWNYM`, coalescing renewals with a ten-second cooldown. Tor circuit/publication readiness wakes the durable queue. Lock/service shutdown unregisters the callback and stops transport.

The desktop daemon also wakes its serialized queue on bootstrap, first publication or circuit/liveness recovery. Event bursts coalesce and periodic retries remain available. Neither recovery path replaces onion keys or re-encrypts queued Signal payloads.

**No new physical Wi-Fi/mobile handover latency has been measured.** Scheduling regressions pass, but do not establish a reduction from the earlier approximately 235-second offline recovery observation. Tor construction, descriptor propagation and remote-peer outages can still dominate delivery time.

## Vaults, backups and updates

Vaults use Argon2id at **64 MiB / 3 iterations / parallelism 1**, HKDF domain separation, AES-256-GCM VMK wrapping and **7-of-7 XOR fragments**. Reconstruction requires all seven fragments and the correct credentials.

| Vault workflow | Cold unlock | Backup |
| --- | --- | --- |
| Device-Sealed Standard Vault | Vault ID and master passphrase on the original device. Android Keystore protects the local fragment material. | Export encrypted `.cpvault` storage and its matching recovery segment under **Settings → Backup → Storage and recovery files**. |
| External recovery file | Vault ID, master passphrase and the matching `segment-07.cp7`. | Keep the external segment and exported storage together in your recovery plan. Save replacements after rotation when prompted. |
| Existing relay-backed workflow | Existing credentials and the configured relay workflow. | Follow the vault's existing relay recovery process. |

**Quick Lock** uses a session PIN after the vault is open. Direct Tor can keep receiving while the screen is locked. **Full Lock** clears the active keys and stops transport. Cold unlock still requires the master passphrase.

Android's multi-vault catalog separates roots, fragments, device-key aliases, databases, contacts, attachments and onion identities. Cold process restart or reboot requires explicit unlock; the passphrase is not saved for automatic reconstruction. Optional cloud backup does not remove device-bound key constraints. Never share credentials, fragments or backup files as contact invitations.

| Android package | Purpose |
| --- | --- |
| `app.cryptopigeon.nativeclient` | Production release |
| `app.cryptopigeon.nativeclient.debug` | Debug/testing build |

These packages have separate sandboxes and Keystore identities. Production can coexist with debug, but **does not migrate its vaults or update that package in place**. Do not uninstall, clear data or copy device-bound key material to force an upgrade. Subsequent production updates must retain the package ID and signing identity and advance the version code as appropriate.

## Security model

- Signal encrypts message/control payloads; SQLCipher protects persisted vault state. Attachment chunks have separate authenticated encryption.
- Signed invitations pin device-auth keys, Signal identity/prekeys and onion routes. Reimport preserves established sessions; identity-change guards remain enforced.
- UIs use authenticated loopback APIs. Electron disables renderer Node integration, enables context isolation/sandboxing and restricts navigation/networking to its local application origin.
- Android notifications use **New encrypted message**, without sender names or plaintext. Packet CPU/Wi-Fi leases are bounded.
- Full Vault Lock stops direct transport. Force-stop, denied permissions, OEM process killing and unavailable networks can interrupt background delivery.

Tor does not protect an unlocked/compromised endpoint from malware, screenshots, copied text, denial of service or all traffic analysis. Disappearing messages are best-effort retention controls. Optional relay infrastructure can observe connection/routing metadata and requires its own authentication, TLS, deployment and backup protections.

See the [current threat model](THREAT_MODEL.md), [protocol flow](docs/protocol-flow.md) and [architecture](docs/architecture.md). Some older documents describe the relay-first design; use the current dated verification reports for tested scope.

## Verification

| Evidence | Result | Scope |
| --- | --- | --- |
| 29 November 2026 ARM64 candidate | **Build and package pass** | Production UI build, **31/31** Android release JVM tests, signer pin, 16 KiB ZIP alignment and zero source maps |
| Same ARM64 candidate on Vivo V2422 and V2152 | **Install pass** | `adb install -r` succeeded on both devices. In-app behavior, frame rate and onboarding latency remain unmeasured for this hash. |
| Current workspace checks | **44/44 Node tests passed** | Workspace build, 29 core tests, 3 desktop policy tests and 12 navigation, vault, Tor and QR regressions |
| Previous ARM64 candidate | **Partial** | The [two-phone acceptance report](test-artifacts/RC_TWO_PHONE_ACCEPTANCE_REPORT.md) records the earlier APK hash, vault results, Tor timings and outstanding peer-dependent checks. |
| Historical Windows and live network results | **Earlier builds** | [Release evidence](artifacts/serverless-p2p/RELEASE-READINESS-REPORT.md) and the [phone-to-laptop run](artifacts/serverless-p2p/ONE-PHONE-LIVE-REPORT.md) document their exact scopes. |

### Repository gates

```powershell
npm.cmd run build
npm.cmd test
node --import tsx --test scripts/back-navigation.test.mjs scripts/vault-fragments.test.mjs
node --test scripts/tor-bootstrap.test.mjs scripts/tor-http-regression.test.mjs scripts/peer-qr-image.test.mjs
npm.cmd run android:native:build -- --tests --jvm-tests
```

### Real network checks

```powershell
node scripts/tor-live-check.mjs
# Requires one authorized Android phone, SDK tools and microphone permissions:
node scripts/one-phone-laptop-tor-live.mjs
```

These use isolated runtimes/vaults and public Tor. The phone runner performs installation and device actions; inspect its scope before using your phone. Do not clear app data or substitute USB forwarding for public Tor proof. A passing isolated run is not broad device, network or security certification.

Reports are tracked; raw logs, generated fixtures, binaries, hardware-run state and signing credentials stay local and ignored. Some evidence links within reports therefore resolve only in the original verified workspace.

## Troubleshooting

| Symptom | Check |
| --- | --- |
| Tor connects slowly or first delivery stalls | Internet/Tor reachability, bootstrap/publication status, descriptor propagation and peer availability |
| Message shows Waiting for peer | Use Retry, check Tor readiness on both devices and confirm both peers imported the signed invite |
| Attachment remains pending | Keep the sender online/unlocked for encrypted chunk retrieval; inspect sanitized transport status |
| No background notification | Notification permission, unrestricted battery settings, foreground service and OEM restrictions |
| Cold unlock fails | Check the Vault ID, passphrase and selected vault. For an external vault, select its matching segment. Preserve device data while diagnosing. |
| Production cannot see debug vaults | Separate package sandboxes; installation is not migration |
| Desktop cannot start | Bundled runtime and port `17421`; preserve the profile while investigating |
| Installer staging is nonempty | Archive only the generated runtime before rebuilding; see the packaging guide |

## Repository map

```text
apps/
  desktop/                 Electron shell, onboarding and installer configuration
  local-daemon/            Node vault/Signal engine, Tor and optional relay adapter
  local-ui/                Shared React UI, QR pairing, messages, media and settings
  mobile-android/native/   Standalone Android, Tor, Keystore and foreground service
  mobile-android/app/      Legacy wrapper; not the standalone native engine
  relay-server/            Optional PostgreSQL relay, accounts and prekeys
  admin-cli/               Optional relay administration
packages/
  protocol/                Wire validation, crypto helpers and invitation encoding
  shared-types/            Shared payload/manifest definitions
  tests/                   Core and protocol regression suites
scripts/                   Build, packaging, signing, audit and live verification
docs/                      Architecture, deployment, platform and release guides
artifacts/serverless-p2p/  Historical release reports
test-artifacts/            Hash-tied Markdown acceptance reports
release/                   Signed APK checksum and local package output
```

## Contributing and licensing

Start with the release report and platform guide. Keep changes incremental and run checks appropriate to affected behavior. Preserve vault formats, the libsignal pin, identity checks and original retry bytes. Reports must distinguish repository fixtures from real external-system tests.

Never commit `.env` files, signing material, vaults, external fragments or raw device data. `node scripts/audit-git-baseline.mjs` scans staged blobs before a commit. Local source checkpoints and signed artifacts belong outside tracked source.

Crypto Pigeon is distributed under [GNU AGPL version 3](LICENSE). See [Third-party notices](THIRD_PARTY_NOTICES.md) for dependency licenses and [Security](SECURITY.md) for private vulnerability reporting.
