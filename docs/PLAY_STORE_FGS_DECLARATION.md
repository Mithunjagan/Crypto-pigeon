# Android foreground service declaration

Use this draft for the App content declaration. Both service types require Play review. Describe the behavior of the exact build submitted.

| Manifest service type | Proposed explanation |
| --- | --- |
| `remoteMessaging` | After the user opens an unlocked vault, the app maintains its encrypted messaging endpoint and retries local queues so a message can arrive while the other phone is in use. The core use case is cross-device peer messaging. Android describes this type in terms of continuity of a user's messaging tasks across devices. Request Play review of whether this use qualifies. |
| `specialUse` | An unlocked user vault hosts an app-owned Tor v3 onion endpoint. The foreground service lets users stay reachable during a background or screen-off session and shows a persistent Android notification. Full Vault Lock closes the endpoint. The manifest subtype describes encrypted Tor peer messaging while a vault is unlocked. |

If approval for either type is declined, revise the manifest and runtime service start flags together and revalidate background delivery before submission.

## Demo recording

1. Open Crypto Pigeon and grant notification permission on an Android 14 or later test device. Unlock a disposable vault and show the app's Tor readiness.
2. Return to Home and show the foreground service notification in the shade.
3. Send a synthetic encrypted message from the second device while the recipient is backgrounded. Show the generic new-message alert and open the app to confirm delivery.
4. Demonstrate the difference between Quick Lock and Full Vault Lock. In Direct Tor mode, Quick Lock keeps the live endpoint. Full Vault Lock stops Tor and removes the service notification.
5. Keep recovery keys, credentials, invite links and safety numbers outside the recording.

[Android foreground service types](https://developer.android.com/develop/background-work/services/fgs/service-types) · [Play Console declaration requirements](https://support.google.com/googleplay/android-developer/answer/13392821)
