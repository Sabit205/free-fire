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

These tools were used only to catch source errors before handing the project to the cloud
pipeline. The project does not require a local SDK, and no local APK was assembled.

## Commands run

```powershell
$env:JAVA_HOME = "<jdk17>"
$env:ANDROID_HOME = "<android-sdk>"
.\gradlew.bat :app:compileDebugKotlin :app:testDebugUnitTest --stacktrace --no-daemon
```

Result: **BUILD SUCCESSFUL**.

## Test result

| Suite | Tests | Failures | Errors | Skipped |
| --- | ---: | ---: | ---: | ---: |
| `DnsMessageTest` | 4 | 0 | 0 | 0 |
| `PacketCodecTest` | 4 | 0 | 0 | 0 |
| `PacketDecoderTest` | 6 | 0 | 0 | 0 |
| `TlsClientHelloTest` | 2 | 0 | 0 | 0 |
| `PcapFormatTest` | 2 | 0 | 0 | 0 |
| **Total** | **18** | **0** | **0** | **0** |

The tests exercise the pure-Kotlin packet/DNS/TLS/decoder/PCAP code. Room, Compose, the VPN
service and the relay are covered by compilation only. That is why the on-device checklist below
matters.

## Not verified yet

- **APK packaging:** `:app:assembleDebug` is intentionally not run locally. GitHub Actions is
  the authoritative APK build.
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
12. Restart the app and confirm the session history and exports persist.
13. If the game cannot connect, stop capture and inspect `adb logcat` / the session report;
    the userspace TCP relay is the most likely source of a compatibility bug.

## GitHub Actions

Workflow: `.github/workflows/android-build.yml`.

It must show a green run and upload `free-fire-network-inspector-debug-apk` before the APK can
be described as available. If the run fails, inspect the `build-logs` artifact and fix the
first reported error rather than guessing.
