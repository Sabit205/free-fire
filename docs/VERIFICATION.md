# Verification record

## Environment used for the local source check

| Item | Value |
| --- | --- |
| OS | Windows 10/11 (x64) |
| JDK | Temurin 17.0.21.1+2 |
| Gradle | 8.7 (wrapper) |
| Android Gradle Plugin | 8.5.2 |
| Kotlin | 1.9.24 |
| Android SDK | platforms;android-34, build-tools;34.0.0 |
| Compose BOM | 2024.06.00 |

These tools were used only to catch source and packaging errors before handing the project to
the cloud pipeline. The project does not require a local SDK for normal use. A local debug APK
was assembled for the v1.1.0 packaging check; CI remains authoritative for distribution.

## Commands run

```powershell
$env:JAVA_HOME = "<jdk17>"
$env:ANDROID_HOME = "<android-sdk>"
.\gradlew.bat :app:compileDebugKotlin :app:testDebugUnitTest --stacktrace --no-daemon
.\gradlew.bat :app:assembleDebug --no-daemon
```

Result: **BUILD SUCCESSFUL** for compilation, all 36 tests and the debug assembly.

Local APK metadata:

| Field | Value |
| --- | --- |
| Package | `com.ffni.inspector` |
| versionName / versionCode | `1.1.0` / `2` |
| minSdk / targetSdk | 29 / 34 |
| SHA-256 (local debug build) | `1A8151A45DFD0E9FBD6EE0482C6602F2F951FDE7CDC822EC9957392F63E3AC5C` |

The local APK is a packaging check only; install the APK from the GitHub Actions artifact for
the authoritative build.

## Test result

| Suite | Tests | Failures | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: |
| `DnsMessageTest` | 4 | 0 | 0 | 0 |
| `PacketCodecTest` | 4 | 0 | 0 | 0 |
| `PacketDecoderTest` | 6 | 0 | 0 | 0 |
| `TlsClientHelloTest` | 2 | 0 | 0 | 0 |
| `PcapFormatTest` | 2 | 0 | 0 | 0 |
| `JsonParserTest` | 5 | 0 | 0 | 0 |
| `SessionImporterTest` | 5 | 0 | 0 | 0 |
| `SessionAnalyzerTest` | 5 | 0 | 0 | 0 |
| `AnalysisExportWriterTest` | 3 | 0 | 0 | 0 |
| **Total** | **36** | **0** | **0** | **0** |

The tests exercise the pure-Kotlin packet/DNS/TLS/decoder/PCAP code plus the new JSON parser,
session importer, connection/DNS/TLS correlation, evidence levels, pattern detection, timeline
generation and analysis report writers. Room migrations, Compose, the VPN service and the relay
are covered by compilation only. That is why the on-device checklist below matters.

## v1.1.0 GitHub Actions result

| Item | Value |
| --- | --- |
| Commit | `80fd539bdd0b63b03f774b20d2732bb67afce87e` |
| Workflow run | [`47293040171`](https://github.com/Sabit205/free-fire/actions/runs/47293040171) |
| Result | **success** (unit tests, debug APK build, APK check, artifact upload) |
| Artifact | `free-fire-network-inspector-debug-apk` (this run predates the `FreeFireNetworkInspector` rename) |
| APK package / version | `com.ffni.inspector` / `1.1.0` (code 2) |
| APK file name after the rename | `FreeFireNetworkInspector-v1.1.0.apk` |
| APK SHA-256 from the CI artifact | `2790B83414836B8B46514F06FBD2A62B428D250348C75C66FA651E2145B6F4D1` |

The artifact from that exact run was downloaded and inspected with `aapt2`; the package name,
minSdk 29, targetSdk 34 and version 1.1.0 (code 2) match the source. The CI hash differs from the
local debug hash because the runner signs with its own debug key.

## Not verified yet

- **v1.1.0 APK packaging:** the local debug assembly completed and its package/version metadata
  was verified, and the GitHub Actions run for commit `80fd539` succeeded with an uploaded APK.
  Install the artifact, not the local build, for the authoritative package.
- **Analysis on a real capture:** the analyser/import/export logic is unit-tested, but a full
  on-device capture has not been attached in this environment. The UI loads analysis
  asynchronously and the Room 2→3 migration is compile-checked only.
- **On-device VPN relay:** no Android device/emulator was attached. A successful handshake with
  a real game session still has to be observed on a phone.
- **OEM/Android-version behaviour:** foreground-service, notification and battery behaviour
  vary by vendor.

## On-device acceptance checklist

1. Install the debug APK from the GitHub Actions artifact.
2. Install/open Free Fire or Free Fire MAX; Settings should list the installed package.
3. Start capture, approve VPN consent, confirm the VPN notification appears.
4. Launch the game and confirm it still connects/logs in while capture runs.
5. Dashboard should show a non-zero packet rate and active TCP/UDP flows.
6. DNS screen should show lookups and the dashboard/explorer should label some IPs with
   hostnames.
7. Open the lobby and start a match; mark those events in Timeline and confirm the ±30 s
   analysis shows traffic.
8. Stop capture; open Sessions and export JSON/CSV/PCAP; verify the share sheet opens.
9. Tap the popup icon in the top bar, grant "Display over other apps", and confirm the
   resizable live panel stays above the game. Drag its title bar and the ◢ corner; close it.
10. Stop capture via the app, then swipe the app out of recents; confirm the Android VPN key icon
    and the foreground notification both disappear.
11. Open a stored packet, press DECODE, and confirm the IPv4/TCP/UDP/DNS/TLS fields and hex/ASCII
    dump render. Paste a packet hex manually and decode it.
12. Open **Analysis** from the dashboard/top bar. Confirm session totals, protocol distribution,
    traffic timeline, top connections and pattern observations render with evidence badges.
13. Open a connection, confirm its packet/event timeline, then use the protocol timeline filters
    (DNS/connection/TLS/failure/close/burst and first/last time ranges).
14. Export the analysis summary, connections CSV, DNS CSV and timeline JSON; confirm the files
    open in a text editor and contain the same values shown on screen.
15. Export a live session as JSON, import it with **Sessions → IMPORT JSON**, and confirm the new
    session is marked `IMPORTED`, keeps its timestamps and produces the same connection counts.
16. Restart the app and confirm the session history and exports persist (Room 2→3 migration).
17. If the game cannot connect, stop capture and inspect `adb logcat` / the session report;
    the userspace TCP relay is the most likely source of a compatibility bug.

## GitHub Actions

Workflow: `.github/workflows/android-build.yml`.

It must show a green run and upload `FreeFireNetworkInspector` before the APK can
be described as available. The contained APK is `FreeFireNetworkInspector-v<version>.apk`.
If the run fails, inspect the `build-logs` artifact and fix the
first reported error rather than guessing.
