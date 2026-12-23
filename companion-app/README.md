# Safe-Connect Companion App (`Safe-Connect-Companion.vpk`)

A dedicated PlayStation Vita homebrew installer that downloads the official firmware update package from Sony's servers and extracts the required modern TLS, WebCore, and PSN modules strictly using the PS Vita's on-chip **F00D Security Processor** (`update_service_sm`) via `SceSblSsUpdateMgr`, completely avoiding software AES keys.

---

## Targeted Files (Strict 13-File Filter)

The companion installer selectively extracts ONLY the following 13 critical files into the selected redirection folder (`uma0:/data/safeconnect`, `ux0:/data/safeconnect`, or `ur0:/data/safeconnect`):

| # | Original System Path | Extracted Filename on Card | Functionality |
|---|----------------------|----------------------------|---------------|
| 1 | `vs0:sys/external/libssl.suprx` | `libssl.suprx` | Core SSL/TLS 1.2 protocol engine |
| 2 | `vs0:sys/external/libhttp.suprx` | `libhttp.suprx` | HTTP client with SNI and modern cipher suites |
| 3 | `vs0:data/external/cert/CA_LIST.cer` | `CA_LIST.cer` | Updated official root certificate authority store |
| 4 | `vs0:sys/external/np_auth.suprx` | `np_auth.suprx` | PSN Sign-In, ticket validation & core auth |
| 5 | `vs0:sys/external/np_common.suprx` | `np_common.suprx` | Shared PSN utilities and core routines |
| 6 | `vs0:sys/external/np_basic.suprx` | `np_basic.suprx` | PSN basic presence & friends core |
| 7 | `vs0:sys/external/np_commerce2.suprx` | `np_commerce2.suprx` | PlayStation Store and commerce TLS layer |
| 8 | `vs0:sys/external/np_webapi.suprx` | `np_webapi.suprx` | PSN WebAPI, LiveArea updates & Friends |
| 9 | `vs0:sys/external/np_trophy.suprx` | `np_trophy.suprx` | PSN Trophy synchronization service |
| 10 | `vs0:sys/external/np_matching2.suprx` | `np_matching2.suprx` | Party, Messages & multiplayer matchmaking |
| 11 | `vs0:sys/external/np_signaling.suprx` | `np_signaling.suprx` | Peer-to-peer multiplayer & Party signaling |
| 12 | `vs0:sys/external/np_tus.suprx` | `np_tus.suprx` | PSN Title User Storage for Messages & games |
| 13 | `vs0:data/external/webcore/ScePsp2Compat.suprx` | `ScePsp2Compat.suprx` | WebKit browser & in-app PSN web view layer |

**ALL OTHER FILES from the update package are skipped.** Once extraction finishes, temporary `vs0.img` and the downloaded `PSVUPDAT.PUP` are immediately deleted to save storage space.

---

## Hardware-Assisted Decryption (Zero Software AES Keys)

- **F00D `update_service_sm`:** Hardware SPKG decryption via `SceSblSsUpdateMgr` (`sceSblUsExtractSpackage`).
- **Zero Key Exposure:** Plaintext keys are never stored or held in userland or kernel RAM. Decryption occurs inside the security processor silicon.
- **PID-Scoped Temporary Helper:** `safeconnect_ushelper.skprx` runs strictly while extracting and is immediately stopped and unloaded afterward.

---

## Firmware Download URL

The companion downloads the official PUP from Sony's content delivery network:
```
http://deu01.psv.update.playstation.net/update/psv/image/2022_0209/rel_f2c7b12fe85496ec88a0391b514d6e3b/PSVUPDAT.PUP
```

---

## Build with VitaSDK

```bash
cd companion-app
make
```
Produces `Safe-Connect-Companion.vpk`.
