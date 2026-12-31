# CxOS for Android · Agent packages

This ARM64 extension uses the CxOS request ID and operation convention. Android hosts the package page in an offline WebView and runs each CLI under a separate application UID. The existing CxOS i486 browser guest cannot execute these ARM64 programs. This extension does not use its serial console or network relay. The browser document has no JavaScript, storage or network access and cannot read credentials, reports or messages.

## Local builds

Use the same local signing key as Paranoid Mobile. Build the mobile app first to create the local keystore. Run each build in its own PowerShell 7 process from this directory with the Android SDK, JDK 17, npm and cached Gradle 8.14.3 installed.

```powershell
pwsh -File build.ps1 -Provider codex
pwsh -File build.ps1 -Provider agy
pwsh -File build.ps1 -Provider claude
```

Each output is under `build/<provider>/outputs/apk/release/CxOS-release.apk`. Keep APKs private. Source control excludes vendor executables and signing material. The script verifies a pinned executable hash before packaging. Updates require a new verified build, incremented version code and matching signing key. Use an approved local copy of a pinned binary via -Binary, and -Loader for Claude, if a distribution URL has moved. Use the vendors' terms for each local installation. This is experimental integration, with no claim of vendor support.

In Paranoid open **Agent workspace → Install or update CxOS agents**, choose a package and select its signed APK using the Android file picker. Android controls installation and may require temporary permission for this source. Revoke the installation permission afterwards. No root or desktop bridge is needed to install the APK or talk to its provider. Copilot is a reserved adapter slot only.

## Sign in on Android

Choose Codex and tap **Sign in on this phone**. The in-app browser tab shares the browser’s sign-in session. Choose your account and approve access on OpenAI’s page. Codex receives the result on a loopback address on the phone. Paranoid refreshes the catalog after successful authorization. No account identity is stored as a default by the installer.

Enable **Use main browser for sign-in** before starting to open the default browser instead. The choice is saved on the phone. Return to Paranoid after approving. If the browser was closed early, tap **Reopen** or switch browsers in the waiting dialog. **More sign-in options** also offers device codes if enabled by the account. Never share the code.

## Local API

The authority and package are both `dev.cxos.agents.<provider>`. Android ContentResolver.call uses the operation as method, a unique ID as arg, and Bundle fields as parameters. The provider checks the client package and signature. The client checks the provider package, authority and signature. All calls run on workers. Each CLI has one active operation. Sign-in material stays in the provider's private storage.

| Operation | Input | Result |
| --- | --- | --- |
| status | none | CLI version and local sign-in check |
| catalog | none | Status, model names, supported efforts and provider default where available |
| browserLogin | progress receiver | Codex browser authorization with PKCE and a phone-local callback |
| login | progress receiver | Optional Codex device code or another provider’s browser flow |
| loginCode | pending login ID and one-time authorization code | Completes a supported manual browser return |
| logout | none | Provider sign-out |
| run | confirmed text, model, effort, progress receiver | Answer, selected model or reduced error |
| cancel | active ID | Requests termination of the active CLI process |

Replies echo the ID and contain ok and output. Progress 1 is a Codex device code, 2 is a model change 3 is an allowlisted browser authorization URL and 4 starts the Codex browser flow. The Android client never accepts arbitrary commands from web content. The CLI operates in an empty directory. Codex uses read-only, ephemeral, no-approval, no-shell, no-subagent and disabled search settings. Claude uses plan mode with tools disabled. agy uses plan mode and the vendor sandbox. Provider policies and retention still apply. No prompt is sent at startup. The desktop USB export has no agent command endpoint.

Codex uses app-server model/list. Claude requests the stream initialization catalog. agy reads models after login. A catalog can include models that the account cannot use. A recognized CLI model rejection before output permits up to two attempts with distinct alternatives, provider default first and then catalog order. Unsupported effort falls back to the new model's default. No provider switching. Quota, safety, network, authentication and partial-answer cases stop. The app displays a toast for each rejection. Network access for static Linux binaries uses a per-run loopback CONNECT relay restricted to provider hosts. It delegates DNS to Android and leaves TLS intact. The agy Android build uses native networking.

## Offline test

```powershell
javac -encoding UTF-8 -d build/tests src/main/java/dev/cxos/agents/ModelFallback.java test/FallbackTest.java
java -ea -cp build/tests FallbackTest
```

An offline test verifies model selection logic. It does not establish entitlement, authentication, network access, or acceptance of a prompt. For sign-in see the [Codex device code instructions](https://developers.openai.com/codex/auth). Use a trusted device to approve authorization and never share a code with another person.
