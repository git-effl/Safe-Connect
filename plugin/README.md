# Safe-Connect Kernel Plugin (`safeconnect.skprx`)

A taiHEN kernel plugin that intercepts PlayStation Vita TLS and HTTP module loading and dynamically redirects calls from outdated `vs0:` system files to modern modules extracted on your storage (`uma0:/data/safeconnect`, `ux0:/data/safeconnect`, or `ur0:/data/safeconnect`).

---

## Strict 5-Target Redirection Filter

The kernel plugin strictly intercepts and redirects ONLY these 5 system targets:

1. `vs0:sys/external/libssl.suprx` -> `<card>/data/safeconnect/libssl.suprx`
2. `vs0:sys/external/libhttp.suprx` -> `<card>/data/safeconnect/libhttp.suprx`
3. `vs0:data/external/cert/CA_LIST.cer` -> `<card>/data/safeconnect/CA_LIST.cer`
4. `vs0:sys/external/np_commerce2.suprx` -> `<card>/data/safeconnect/np_commerce2.suprx`
5. `vs0:data/external/webcore/ScePsp2Compat.suprx` -> `<card>/data/safeconnect/ScePsp2Compat.suprx`

**Zero other files are affected.** `vs0:sys/external/np_manager.suprx` stays stock on `vs0:`.

---

## PSN Auth Endpoint Redirection

The plugin also redirects PSN authentication requests from `native.np.ac.playstation.net` to `native-vita.np.ac.playstation.net` at the HTTP/TLS connection and resolver layers so stock `np_manager` connects cleanly to Sony's Vita endpoint.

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
3. Run **Safe-Connect Companion App** to download and hardware-decrypt the 5 target files.
4. Reboot the PS Vita.
