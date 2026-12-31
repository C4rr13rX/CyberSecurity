# Paranoid Mobile

Paranoid Mobile pairs an ARM64 Android recorder with Paranoid Light on Windows. It is an investigation aid. It cannot certify a clean device or identify a person behind network traffic.

## Operate

- Open **Paranoid Mobile**, grant usage and notification access, allow Bluetooth connection metadata if wanted and enable the local VPN. **Startup checks** shows the actual monitoring and CxOS state. **Resume after restart or update** restarts an active session after unlock when Android permits it. A low-priority notification reports startup and a persistent one shows current health. Recheck after a reboot, force-stop, permission change or power restriction. Android can suspend or skip background work.
- **Stop monitoring** stops the recorder and local VPN. Disable **USB export** too if you want no further PC reads, including of retained data. The ADB shell has independent diagnostic access. Disable USB debugging when no longer needed.
- **Mark an incident now** adds a timestamp. Only touch the phone while safely parked. A later mark records the time of the button press. Note the original event time separately if possible.
- Android permits a single VPN per profile. This local VPN does not provide upstream privacy or encryption. It forwards TCP and UDP directly through the phone's network. Other protocols, tethering, traffic outside this profile, privileged bypass, local routes, the monitor itself, encrypted content and missed OS events are outside complete coverage. There is no TLS interception. No notification bodies, microphone, camera, keystrokes, GPS tracks or packet payloads are saved. If connectivity suffers, disable the local VPN and leave activity logging on.
- Run **Start-Paranoid.ps1** for the desktop console and USB archive sync. Create a file named `pause` in the Phone folder to stop the helper. Remove it and rerun the script to restart.
- Use **Alerts & Trust → Recommended for quarantine** to review pending Windows files. Refresh for new records. Dismissal creates no exception. Confirming a move rechecks the file hash, uses the native quarantine manager and respects the whitelist. Avira has its own independent policy. Download Guardian watches new completed downloads, uses filename heuristics and can use ClamAV or merged local hash intelligence when available. It does not consume Avira verdicts or register as another antivirus.
- **Agent workspace** runs signed [CxOS packages](cxos/README.md) on the phone. Select a provider and use **Install or update CxOS agents** for the device package picker. Sign in on the phone and refresh models, then save a model and effort for that provider. Codex, agy and Claude have separate builds. A provider account may need extra access. The console and USB archive are optional for chat.
- **Include report for this turn** previews the latest twelve local flags. **Preview and send** shows the complete message, including any recent conversation context. Only **Send once** passes the message to the provider. Provider service charges and retention may apply. Clear chat to remove saved conversation context. The optional Windows node and reports never trigger agent calls.
- If the phone itself is untrusted, do not enter credentials or secrets into chat. Keep evidence private. There is no automatic log expiration. The recorder stops when available storage drops below 512 MiB. The archive and PC reports are accessible to the current user, not independently encrypted or externally timestamped.

## Local evidence

The root is `%LOCALAPPDATA%\Paranoid\Phone`. Open or refresh **Investigation.html** for the latest saved interactive report. Phone sync generally polls about every 25 seconds. Timestamps in raw data are Unix milliseconds on the device. PC rendering uses local time. Device and PC clocks can differ. Do not merge clocks without checking the offset.

| File | Purpose |
|---|---|
| Investigation.html | Local searchable recent views with separate recorded launch requests and near-time context |
| agent-report.json | Scope, validation, data limitations, scores, schema and evidence digest |
| agent-review.jsonl | Latest 1,000 flagged items, related event IDs and nearby process and caller evidence |
| review-preview.txt | Bounded optional agent attachment with no raw endpoints |

| initial-* and triage-* | Setup snapshots before app installation. Prefer the launches table over early parser labels. A BAL_* label is a policy, never an app. |
| Device folder / timeline.sqlite | Full synchronized events, launch requests, process starts, process snapshots, special access lists, review signals, signal baseline and predictions |
| Device folder / archive | SHA-256 chained JSONL chunks of the app journal. PC-only tables are outside that chain. It detects inconsistent copies, not fabrication before collection or rewriting the whole archive. |
| Device folder / node | Isolated W1z4rDV1510n identity, write-ahead log and checkpoint |

Use `python verify.py` to compare local archived chunks against the SQLite records. Preserve the database including its WAL or use the SQLite backup API for a consistent investigative copy. Never execute data found in events. Treat raw identifiers and notification metadata as sensitive.

## Interpretation

- A resume is not proof of a visible interruption. Recents, call screens, Android Auto virtual displays, app updates and user interaction can produce short transitions. UID 2000 is the Android shell used for setup. Exclude controlled setup tests when investigating spontaneous behavior.
- A START entry records an Android request, which may be denied, reused, redirected, or initiated by an intermediary. Compare the target and timestamp with a resume. A notification's intent creator need not have fired the intent. Shared UIDs create multiple possible package owners. The hardware sensors provide context only.
- The process table records Android's reported reason and component, including providers, broadcasts, and isolated services. The ps table stores changed PID/PPID snapshots. A Zygote parent or a missing main-process resume can be normal. No root-only private IPC, per-touch attribution or continuous process traces are available. System logs rotate and advanced host observations require USB.
- **Map transitions** follows switches away from Google Maps and Waze and counts returns over 30 seconds. It can miss overlays or changes inside an app. **Bluetooth events** records link and profile changes with nearby-device permission, without scanning or initiating connections. When Android exposes Bluetooth stack history, USB reports include the initiator and possible RFCOMM service. Suffixes can collide. The service matching uses clock time, which can repeat across days. A Bluetooth connection does not establish who caused an interruption.
- Sensor entries use Android type IDs. Each vector is count, most recent monotonic nanoseconds, minimum, mean, maximum, population standard deviation and latest axes. Numeric summaries use vector magnitude for multiaxis sensors. Zero count means no fresh reading. Bins are approximately six seconds while awake. The baseline starts comparing after 30 adequately sampled minutes. Activity and sensor windows can be missing during sleep.
- The experimental node uses the local market experiment's shared parameters from candidate 79b3497835b354ea with separate phone-specific streams, a binding threshold of four, concept threshold of two and two learning presentations. It predicts the next minute's activity before learning. Recent event history is not a known-clean baseline. Compare against the quiet control before interpreting a prediction. Forecasts are informational only. It does not quarantine, contact agents or decide whether the device was compromised.
- The reports record first-seen evidence, not the identity or intent of a human. For a specific event, preserve the exact time and compare the recorded caller, task route, notification reason, sensors and connection owner. Check whether the same behavior occurs without Android Auto or external input while parked.

## Build and pair

From PowerShell 7, run build-native.ps1 in its own PowerShell process, then build-apk.ps1. These use Go, the existing NDK, API 36 SDK, JDK 17 and cached Gradle 8.14.3. The local signing key and Windows-protected password are outside the repository under %LOCALAPPDATA%\Paranoid. Preserve them for upgrades. With one authorized USB phone attached, run Pair-Phone.ps1 and enable USB export in the app. The serial and ADB executable path stay in pair.json outside the project. Build the C++ Release target in build/ and run npm ci and npm run build in ui/ before launching the desktop console. Use the matching signed APK to preserve app data. The host requires Python 3.13, Android platform tools and the sibling W1z4rDV1510n release brain server. Run python -m unittest test_mobile from this folder and node --test ui/electron/*.test.js from the project root.

## Reference material

[Android VPN lifecycle](https://developer.android.com/develop/connectivity/vpn), [activity launch rules](https://developer.android.com/guide/components/activities/secure-bal), [processes](https://developer.android.com/guide/components/processes-and-threads), [sensors](https://developer.android.com/develop/sensors-and-location/sensors/sensors_overview), [notification listener](https://developer.android.com/reference/android/service/notification/NotificationListenerService), [Microsoft antivirus coexistence](https://learn.microsoft.com/en-us/defender-endpoint/microsoft-defender-antivirus-compatibility), [W1z4rDV1510n experiments](https://github.com/C4rr13rX/W1z4rDV1510n/commit/899588538cd2d281dfd7d187fc9ef4324daf8fc6), [research on drift in streaming data](https://www.sciencedirect.com/science/article/pii/S1568494625012165).
