# Q-Veil Package Manager Distribution Manifests

Verified distribution manifests generated from live GitHub Release SHA-256 digests (`v1.6.9`):

| Ecosystem | Manifest | Install Command (once published to tap/repo) |
|---|---|---|
| **Homebrew Cask (macOS Apple Silicon)** | `homebrew/qveil-vpn.rb`, `homebrew/qveil-whisper.rb` | `brew install --cask tsotchke-corporation/tap/qveil-vpn qveil-whisper` |
| **Windows Winget** | `winget/Tsotchke.QVeilVPN.yaml` | `winget install Tsotchke.QVeilVPN` |
| **F-Droid / Obtainium (Android)** | `fdroid/net.tsotchke.qveil.yml` | Import `https://github.com/Tsotchke-Corporation/tsotchke-workbench` in Obtainium or submit to `fdroiddata` |

## Code Signing Checklist
- **macOS:** Sign `.app` bundles with `Developer ID Application` and notarize via `xcrun notarytool submit` before pushing tap updates.
- **Windows:** Sign `Q-Veil-v*-windows-amd64-setup.exe` with Azure Trusted Signing (`signtool sign`) before submitting PR to `microsoft/winget-pkgs`.
