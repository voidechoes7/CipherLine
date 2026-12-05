# CipherLine v1.2.1-pq Release (Screenshot Toggle, Shizuku Fix & Recorder Audio Filter)

- **Package**: `com.voidechoes7.cipherline` (`versionCode = 4`, `versionName = "1.2.1-pq"`)
- **Signing (Android v2/v3)**: RSA-4096 (`SHA-256: a49602a6e865543175c26cba083ad5d97a4039ef3e7a8f85dc09e4cf9afcd13a` — seamless upgrade over v1.2.0-pq)
- **Post-Quantum Detached Signature**: NIST FIPS 204 `ML-DSA-87` (`Cipherline-v1.2.1-pq-release.apk.mldsa87.sig` verified with `cipherline-mldsa87.pub`)
- **Permissions**: ZERO `INTERNET`, `ACCESS_NETWORK_STATE`, `ACCESS_WIFI_STATE`, `REQUEST_INSTALL_PACKAGES`, or `QUERY_ALL_PACKAGES`
- **Fixes & Improvements**:
  - Live toggle for **Block Screenshots (`FLAG_SECURE`)** in Settings → Authentication & Privacy (default ON; instant toggle without restart)
  - Fixed Shizuku **Grant Access** button: added least-privilege `moe.shizuku.privileged.api` `<queries>`, ProGuard keep rules, live Shizuku binder/permission result listeners, clickable permission rows, rationale fallback, and IO-thread `MANAGE_ONGOING_CALLS` grant with clear Toast feedback
  - Fixed phantom unplayable "2020" recordings in SAF folders: strict audio-only & non-empty file filter, thread-safe strict date validation with `lastModified` fallback, `ExoPlayer` error handling, and Private In-App Storage highlighted as Recommended / Most Secure
  - Refined tapjacking touch filter so legitimate system sidebars / floating bubbles do not swallow UI taps while maintaining full obscured-touch protection
