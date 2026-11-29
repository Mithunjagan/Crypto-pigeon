# Crypto Pigeon v0.4.0-rc1 physical acceptance

29 November 2026

**NO-GO.** V2152 passed the targeted recovery retest. V2422 timed out locating its exported segment in DocumentsUI, so no mutual pairing or peer-dependent check ran. V2152 also recorded one QA helper error marker.

Canonical ARM64 APK SHA-256 c360efd830f0f756e257fbad9a0e302fb642451c6a40b2ba51b315e9d6f7855c

Signer SHA-256 4b8b04abc0121685caad1aed95bfb59ee762b5e72617ee84ff2ce4400107b678

The APK stayed byte-for-byte identical to the candidate in the previous run. QA used isolated vaults and preserved existing vault data.

The previous run had no saved V2152 failure capture. The retained screen was the vault unlock form, with DocumentsUI closed and both recovery buttons enabled. The runner had a single 35-second window for cold-start rendering, polling, and scrolling. `scripts/commercial-release-qa.mjs` now waits for the unlock form and takes a fresh snapshot after each of up to four swipes within the WebView. Four selector fixtures and the one full device run exercised the change.

| Check | V2422 | V2152 |
|---|---|---|
| 3.1 Install and cold launch | PASS · Installed SHA-256 matched. Cold launch 779 ms. | PASS · Installed SHA-256 matched. Cold launch 857 ms. |
| 3.2 Vault lifecycle and external segment recovery | FAIL · Segment export passed. The runner timed out finding the exported file in DocumentsUI during reopen. | PASS · Isolated vault created. Wrong passphrase rejected. Correct passphrase and external segment reopened the vault. |
| 3.3 Tor bootstrap and signed mutual pairing | BLOCKED · Tor milestones and Safety Number match unmeasured in this run. | PARTIAL · 100% bootstrap in 4,494 ms. Onion descriptor published in 13,652 ms. Mutual pairing and Safety Number match blocked. |
| 3.4 Messaging, privacy and timer sync | BLOCKED | BLOCKED |
| 3.5 Streaming media and interrupted chunk resume | BLOCKED · Media SHA-256, `resumedFromChunk`, and peak PSS/RSS unmeasured. | BLOCKED · Same measurements pending. |
| 3.6 Quick Lock, Full Lock and Doze | BLOCKED · Doze notification privacy unmeasured. | BLOCKED · Same checks pending. |
| 3.7 Network handover | BLOCKED · No handover mode exercised. | BLOCKED · Same check pending. |
| 3.8 Logcat crash and secret audit | PASS · 11,195 lines, 0 app errors, 0 QA helper errors, 0 synthetic secret matches. | FAIL · 11,994 lines, 0 app errors, 1 QA helper error marker, 0 synthetic secret matches. |

Both continuous log captures contain their start and end markers. Local captures are `artifacts/native-android/A-rcqa-687b02b6e4db.log` and `artifacts/native-android/B-rcqa-81d048db92a4.log`.
