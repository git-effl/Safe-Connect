# Safe-Connect

A brick-safe PlayStation Vita homebrew suite that redirects outdated system TLS 1.0/1.1 calls to modern TLS 1.2/1.3 modules located on `uma0:`, `ux0:`, or `ur0:`, making **zero modifications** to the console's read-only `vs0:` OS partition.

---

## The 13 Redirected Targets

Both the Companion Extractor and the Kernel Plugin strictly target ONLY these 13 files:

| # | System Path on `vs0:` | Partition Target (`uma0:` / `ux0:` / `ur0:`) | Purpose |
|---|-----------------------|-----------------------------------------------|---------|
| 1 | `vs0:sys/external/libssl.suprx` | `data/safeconnect/libssl.suprx` | Core SSL/TLS 1.2 stack (All Online Apps) |
| 2 | `vs0:sys/external/libhttp.suprx` | `data/safeconnect/libhttp.suprx` | HTTP client with SNI support (All Online Apps) |
| 3 | `vs0:data/external/cert/CA_LIST.cer` | `data/safeconnect/CA_LIST.cer` | Official root certificate authority bundle |
| 4 | `vs0:sys/external/np_auth.suprx` | `data/safeconnect/np_auth.suprx` | PSN Sign-In & core auth (Settings, SceShell, PS Store) |
| 5 | `vs0:sys/external/np_common.suprx` | `data/safeconnect/np_common.suprx` | Shared PSN networking utilities |
| 6 | `vs0:sys/external/np_basic.suprx` | `data/safeconnect/np_basic.suprx` | PSN basic presence & friends core |
| 7 | `vs0:sys/external/np_commerce2.suprx` | `data/safeconnect/np_commerce2.suprx` | PlayStation Store commerce authentication |
| 8 | `vs0:sys/external/np_webapi.suprx` | `data/safeconnect/np_webapi.suprx` | PSN WebAPI & LiveArea updates/friends |
| 9 | `vs0:sys/external/np_trophy.suprx` | `data/safeconnect/np_trophy.suprx` | PSN Trophy sync & system trophy service |
| 10 | `vs0:sys/external/np_matching2.suprx` | `data/safeconnect/np_matching2.suprx` | Party, Messages & multiplayer matchmaking |
| 11 | `vs0:sys/external/np_signaling.suprx` | `data/safeconnect/np_signaling.suprx` | Party/P2P signaling traversal |
| 12 | `vs0:sys/external/np_tus.suprx` | `data/safeconnect/np_tus.suprx` | PSN Title User Storage (Messages/games) |
| 13 | `vs0:data/external/webcore/ScePsp2Compat.suprx` | `data/safeconnect/ScePsp2Compat.suprx` | WebKit browser & in-app PSN web views |

**No other system files are touched or redirected.**

---

## Hardware Decryption (Zero Software AES Keys)

The companion installer fetches Sony's official firmware update package:
`http://deu01.psv.update.playstation.net/update/psv/image/2022_0209/rel_f2c7b12fe85496ec88a0391b514d6e3b/PSVUPDAT.PUP`

It decrypts `vs0` SPKG segments (`pkg_type == 0xA`) directly in the PS Vita's **F00D Security Processor** (`update_service_sm`) via `SceSblSsUpdateMgr` (`sceSblUsExtractSpackage`), assisted only during the extraction window by a PID-scoped temporary kernel helper (`safeconnect_ushelper.skprx` embedded inside the VPK and immediately stopped/unloaded afterward). Once `vs0.img` is assembled, a clean-room FAT16/FAT32/exFAT reader extracts strictly the 13 target files and deletes `vs0.img` and `PSVUPDAT.PUP`. No software AES keys are ever stored or used.

---

## Building from Source (VitaSDK)

Ensure `$VITASDK` is installed and `$VITASDK/bin` is in your `PATH`:

### Using Make
```bash
make                   # Builds plugin/safeconnect.skprx, helper, and companion-app/Safe-Connect-Companion.vpk
make -C plugin         # Builds plugin/safeconnect.skprx only
make -C companion-app  # Builds helper/safeconnect_ushelper.skprx + Safe-Connect-Companion.vpk
```

### Using CMake
```bash
cmake -S plugin -B build/plugin && cmake --build build/plugin
cmake -S companion-app -B build/companion-app && cmake --build build/companion-app
```

---

## Quick Start & Installation

1. **Prerequisites:**
   - Enable **HENkaku Unsafe Homebrew** in Settings (needed to load `safeconnect_ushelper.skprx` during extraction).
   - On firmware **3.60–3.73**, ensure **`0syscall6.skprx`** is enabled under `*KERNEL` in `ur0:tai/config.txt` so F00D permits loading the FW 3.74 `.suprx` system modules.
2. **Install and run `Safe-Connect-Companion.vpk`:**
   Use **UP / DOWN** to choose which partition to use (`uma0:/data/safeconnect`, `ux0:/data/safeconnect`, or `ur0:/data/safeconnect`), then press **(X)** to download the update from Sony's servers and hardware-extract the 13 files to that partition.
3. **Install `safeconnect.skprx`:**
   Copy `safeconnect.skprx` to `ur0:tai/safeconnect.skprx`.
4. **Add to `ur0:tai/config.txt`:**
   ```ini
   *KERNEL
   ur0:tai/0syscall6.skprx
   ur0:tai/safeconnect.skprx
   ```
5. **Reboot PS Vita.**


# 
- GPL3-or-later
- Official open-source VitaSDK headers (<psp2/*>, <psp2kern/*>) and taiHEN (<taihen.h>).
- Public VitaDevWiki / TeamMolecule / Vita3K container specifications and a public-domain 8×8 bitmap font.
- Zero Sony SDK headers, zero proprietary/leaked code, and zero software AES keys.
