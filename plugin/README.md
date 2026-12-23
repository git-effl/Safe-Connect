# Safe-Connect Kernel Plugin (`safeconnect.skprx`)

A taiHEN kernel plugin that intercepts PlayStation Vita TLS and HTTP module loading and dynamically redirects calls from outdated `vs0:` system files to modern modules extracted on your storage (`uma0:/data/safeconnect`, `ux0:/data/safeconnect`, or `ur0:/data/safeconnect`).

---

## Strict 13-Target Redirection Filter

The kernel plugin strictly intercepts and redirects ONLY these 13 system targets:

1. `vs0:sys/external/libssl.suprx` -> `<card>/data/safeconnect/libssl.suprx`
2. `vs0:sys/external/libhttp.suprx` -> `<card>/data/safeconnect/libhttp.suprx`
3. `vs0:data/external/cert/CA_LIST.cer` -> `<card>/data/safeconnect/CA_LIST.cer`
4. `vs0:sys/external/np_auth.suprx` -> `<card>/data/safeconnect/np_auth.suprx`
5. `vs0:sys/external/np_common.suprx` -> `<card>/data/safeconnect/np_common.suprx`
6. `vs0:sys/external/np_basic.suprx` -> `<card>/data/safeconnect/np_basic.suprx`
7. `vs0:sys/external/np_commerce2.suprx` -> `<card>/data/safeconnect/np_commerce2.suprx`
8. `vs0:sys/external/np_webapi.suprx` -> `<card>/data/safeconnect/np_webapi.suprx`
9. `vs0:sys/external/np_trophy.suprx` -> `<card>/data/safeconnect/np_trophy.suprx`
10. `vs0:sys/external/np_matching2.suprx` -> `<card>/data/safeconnect/np_matching2.suprx`
11. `vs0:sys/external/np_signaling.suprx` -> `<card>/data/safeconnect/np_signaling.suprx`
12. `vs0:sys/external/np_tus.suprx` -> `<card>/data/safeconnect/np_tus.suprx`
13. `vs0:data/external/webcore/ScePsp2Compat.suprx` -> `<card>/data/safeconnect/ScePsp2Compat.suprx`

**Zero other files are affected.**

---

## Zero `vs0:` Modifications Guarantee

- **No OS partition writes:** `vs0:` remains 100% factory read-only.
- **Safety Fallback:** If the SD card is removed or unmounted, the plugin automatically falls back to standard system files without crashing or bootlooping.

---

## Installation

1. Copy `safeconnect.skprx` to `ur0:tai/safeconnect.skprx`.
2. Add the path to `ur0:tai/config.txt` under `*KERNEL`:
   ```ini
   *KERNEL
   ur0:tai/safeconnect.skprx
   ```
3. Run **Safe-Connect Companion App** to download and hardware-decrypt the 13 target files.
4. Reboot the PS Vita.
