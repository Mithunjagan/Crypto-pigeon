# Crypto Pigeon threat model

## Message and transport boundaries

Signal sessions use libsignal and signed PQXDH bundles. Contacts should compare the 60-digit safety number through a trusted channel. A changed identity blocks sending until the identity issue is resolved. A signed invite proves control of its signing key. The channel used to exchange it determines whether the invite belongs to the intended person.

Direct Tor P2P is the default. It uses v3 onion services, loopback SOCKS and control sockets, cookie-authenticated Tor control, and SOCKS5 domain addressing for onion names. The receiving app authenticates signed HTTP requests using the peer's pinned key, limits traffic, and tracks nonces in SQLCipher. Both devices need a usable Tor connection at the same time. The sender retains encrypted queued messages while the recipient is offline.

Hybrid mode can send queued ciphertext through a configured relay. The relay cannot decrypt Signal payloads. The relay and its infrastructure may observe connection times, packet sizes, source addresses at their ingress and routing or delivery metadata. A local network can observe connection to Tor. Correlation, blocking, endpoint compromise and traffic analysis remain possible in both modes. Optional typing indicators and read receipts disclose activity to the contact who receives them.

## Local vault and recovery

SQLCipher protects local messages, identity records and ratchet state at rest. The wrapped vault key uses seven fragments. Android binds a fragment to Android Keystore and can mirror the browser fragment in a hardware-sealed app-private slot on supported devices. External-mode vaults require the matching Vault ID, passphrase and segment-07.cp7. Keep the recovery key and encrypted .cpvault backup available independently of the phone. Loss or invalidation of the device key can require a full restore.

Android Full Vault Lock closes the vault, clears application-held key buffers and stops the Tor service. Managed runtimes and system components can retain copies beyond the app's direct control. Quick Lock protects the interface behind a four-digit PIN. In Android Direct Tor mode, keys stay in memory and Tor keeps receiving. Android relay modes and the desktop client can suspend transport during Quick Lock. Quick Lock is for a momentarily unattended device.

The Android UI uses secure-window protection and withholds the WebView autofill structure. An unlocked endpoint, a rooted or compromised OS, an untrusted keyboard, copied content, and a recipient's device are outside this protection. Disappearing timers coordinate retention with cooperating clients.

Duress is an experimental alternate unlock into an isolated decoy. A person who knows about the feature, observes current network behavior or has forensic access can still infer or discover the real vault. Duress cannot eliminate coercion or hide all evidence of application use.

## Verification scope

Crypto Pigeon has no independent cryptographic audit. See the release QA report for the scope and results of application testing.
