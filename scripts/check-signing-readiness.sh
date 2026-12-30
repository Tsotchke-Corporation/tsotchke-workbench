#!/usr/bin/env bash
# Audits local and GitHub Actions code-signing readiness for Q-Veil cross-platform releases:
#   - macOS Developer ID Application signing + Apple notarytool notarization
#   - Windows Authenticode PFX signing (signtool.exe)
#   - Android Release Keystore signing (assembleRelease + apksigner verify)
#
# Usage:
#   ./scripts/check-signing-readiness.sh           # Informative readiness report (exits 0)
#   ./scripts/check-signing-readiness.sh --strict  # Exits 1 if any platform lacks signing config
set -euo pipefail

STRICT=0
for arg in "$@"; do
  case "$arg" in
    --strict) STRICT=1 ;;
    -h|--help)
      echo "Usage: $0 [--strict]"
      exit 0
      ;;
    *)
      echo "Unknown option: $arg" >&2
      exit 2
      ;;
  esac
done

if [[ -t 1 ]]; then
  C_GREEN='\033[0;32m'
  C_YELLOW='\033[1;33m'
  C_CYAN='\033[0;36m'
  C_BOLD='\033[1m'
  C_RESET='\033[0m'
else
  C_GREEN=''
  C_YELLOW=''
  C_CYAN=''
  C_BOLD=''
  C_RESET=''
fi

ok() { printf "  %b[READY]%b   %s\n" "$C_GREEN" "$C_RESET" "$1"; }
warn() { printf "  %b[PENDING]%b %s\n" "$C_YELLOW" "$C_RESET" "$1"; }
section() { printf "\n%b%b=== %s ===%b\n" "$C_BOLD" "$C_CYAN" "$1" "$C_RESET"; }

missing_platforms=0
gh_secrets_available=0
gh_secret_names=""

printf "%bQ-Veil Cross-Platform Code-Signing Readiness Audit%b\n" "$C_BOLD" "$C_RESET"

# ---------------------------------------------------------------------------
# 1. Local macOS Keychain & Notarization Tooling
# ---------------------------------------------------------------------------
section "1. Local macOS Developer ID & Notarization"
macos_local_ok=0
if command -v security >/dev/null 2>&1; then
  identities="$(security find-identity -v -p codesigning 2>/dev/null || true)"
  dev_id_lines="$(printf '%s\n' "$identities" | grep -F "Developer ID Application:" || true)"
  if [[ -n "$dev_id_lines" ]]; then
    ok "Developer ID Application certificate found in local keychain:"
    while IFS= read -r line; do
      [[ -n "$line" ]] && printf "            %s\n" "$line"
    done <<< "$dev_id_lines"
    macos_local_ok=1
  else
    warn "No 'Developer ID Application' certificate in local keychain (ad-hoc fallback active)"
  fi
else
  warn "'security' CLI unavailable (not running on macOS)"
fi

if command -v xcrun >/dev/null 2>&1 && xcrun notarytool --version >/dev/null 2>&1; then
  notary_ver="$(xcrun notarytool --version 2>/dev/null | head -n 1)"
  ok "xcrun notarytool available ($notary_ver)"
else
  warn "xcrun notarytool unavailable (install Xcode Command Line Tools on macOS)"
fi

if [[ -n "${APPLE_SIGNING_IDENTITY:-${APPLE_DEVELOPER_ID:-${APPLE_SIGN_IDENTITY:-}}}" ]]; then
  ok "Local macOS signing identity env set (APPLE_SIGNING_IDENTITY / APPLE_DEVELOPER_ID)"
else
  warn "Local env APPLE_SIGNING_IDENTITY / APPLE_DEVELOPER_ID not set"
fi

if [[ -n "${NOTARY_PROFILE:-}" ]]; then
  ok "Local env NOTARY_PROFILE is set"
else
  warn "Local env NOTARY_PROFILE not set (optional for local notarized builds)"
fi

# ---------------------------------------------------------------------------
# 2. Local Android Release Keystore
# ---------------------------------------------------------------------------
section "2. Local Android Release Keystore"
android_ks_path="${ANDROID_KEYSTORE_PATH:-${QVEIL_ANDROID_KEYSTORE:-}}"
android_local_ok=0
if [[ -n "$android_ks_path" && -f "$android_ks_path" ]]; then
  ok "Android release keystore file exists at: $android_ks_path"
  if [[ -n "${ANDROID_KEYSTORE_PASSWORD:-${QVEIL_ANDROID_STORE_PASS:-}}" ]] && \
     [[ -n "${ANDROID_KEY_ALIAS:-${QVEIL_ANDROID_KEY_ALIAS:-}}" ]] && \
     [[ -n "${ANDROID_KEY_PASSWORD:-${QVEIL_ANDROID_KEY_PASS:-}}" ]]; then
    ok "Android keystore password, alias, and key password env vars are configured"
    android_local_ok=1
  else
    warn "Android keystore file found, but password/alias env vars are incomplete"
  fi
else
  warn "No local Android release keystore configured (set ANDROID_KEYSTORE_PATH or QVEIL_ANDROID_KEYSTORE)"
fi

apksigner_bin=""
if command -v apksigner >/dev/null 2>&1; then
  apksigner_bin="$(command -v apksigner)"
else
  for candidate in \
    "${ANDROID_SDK_ROOT:-}/build-tools"/*/apksigner \
    "${ANDROID_HOME:-}/build-tools"/*/apksigner \
    /opt/homebrew/share/android-commandlinetools/build-tools/*/apksigner; do
    if [[ -x "$candidate" ]]; then
      apksigner_bin="$candidate"
    fi
  done
fi
if [[ -n "$apksigner_bin" ]]; then
  ok "apksigner available: $apksigner_bin"
else
  warn "apksigner not found in PATH or Android SDK build-tools"
fi

# ---------------------------------------------------------------------------
# 3. Local Windows Authenticode Certificate
# ---------------------------------------------------------------------------
section "3. Local Windows Authenticode"
win_local_ok=0
if [[ -n "${WINDOWS_CERT_PFX_B64:-}" || ( -n "${WINDOWS_CERT_PFX_PATH:-}" && -f "${WINDOWS_CERT_PFX_PATH:-}" ) ]]; then
  if [[ -n "${WINDOWS_CERT_PASSWORD:-}" ]]; then
    ok "Windows Authenticode PFX and password env vars are set"
    win_local_ok=1
  else
    warn "Windows PFX configured, but WINDOWS_CERT_PASSWORD is not set"
  fi
else
  warn "Local Windows Authenticode env vars (WINDOWS_CERT_PFX_B64 / WINDOWS_CERT_PASSWORD) not set"
fi

# ---------------------------------------------------------------------------
# 4. GitHub Actions Repository Secrets Audit
# ---------------------------------------------------------------------------
section "4. GitHub Actions CI Secrets (.github/workflows/release-qveil.yml)"
if command -v gh >/dev/null 2>&1; then
  if gh auth status >/dev/null 2>&1; then
    if raw_list="$(gh secret list 2>/dev/null)"; then
      gh_secrets_available=1
      gh_secret_names="$(printf '%s\n' "$raw_list" | awk '{print $1}')"
      ok "Authenticated with GitHub CLI; audited repository secrets"
    else
      warn "gh secret list failed (check repository permissions or run inside git repo)"
    fi
  else
    warn "GitHub CLI installed but not authenticated (run: gh auth login)"
  fi
else
  warn "GitHub CLI ('gh') not installed; skipping remote repo secret check"
fi

has_gh_secret() {
  local name="$1"
  [[ "$gh_secrets_available" -eq 1 ]] && printf '%s\n' "$gh_secret_names" | grep -qx "$name"
}

check_secret_status() {
  local primary="$1"
  local alt="${2:-}"
  if has_gh_secret "$primary"; then
    ok "GitHub Secret: $primary"
    return 0
  elif [[ -n "$alt" ]] && has_gh_secret "$alt"; then
    ok "GitHub Secret: $alt (legacy alias for $primary)"
    return 0
  else
    if [[ -n "$alt" ]]; then
      warn "GitHub Secret missing: $primary (or $alt)"
    else
      warn "GitHub Secret missing: $primary"
    fi
    return 1
  fi
}

printf "\n  -- macOS CI Signing & Notarization --\n"
macos_ci_ok=1
check_secret_status "APPLE_DEVELOPER_ID_CERT_P12_B64" || macos_ci_ok=0
check_secret_status "APPLE_DEVELOPER_ID_CERT_PASSWORD" || macos_ci_ok=0
check_secret_status "APPLE_SIGNING_IDENTITY" || macos_ci_ok=0

if has_gh_secret "APPLE_NOTARY_KEY_B64" && has_gh_secret "APPLE_NOTARY_KEY_ID" && has_gh_secret "APPLE_NOTARY_ISSUER_ID"; then
  ok "GitHub Secrets: Apple App Store Connect API notarization key set"
elif has_gh_secret "APPLE_ID" && has_gh_secret "APPLE_TEAM_ID" && has_gh_secret "APPLE_APP_SPECIFIC_PASSWORD"; then
  ok "GitHub Secrets: Apple ID + Team ID + App-Specific Password notarization set"
else
  warn "GitHub Secrets missing for notarization: set (APPLE_NOTARY_KEY_B64 + APPLE_NOTARY_KEY_ID + APPLE_NOTARY_ISSUER_ID) OR (APPLE_ID + APPLE_TEAM_ID + APPLE_APP_SPECIFIC_PASSWORD)"
  macos_ci_ok=0
fi

printf "\n  -- Windows CI Authenticode --\n"
win_ci_ok=1
check_secret_status "WINDOWS_CERT_PFX_B64" || win_ci_ok=0
check_secret_status "WINDOWS_CERT_PASSWORD" || win_ci_ok=0

printf "\n  -- Android CI Release Keystore --\n"
android_ci_ok=1
check_secret_status "ANDROID_KEYSTORE_B64" "QVEIL_ANDROID_KEYSTORE_B64" || android_ci_ok=0
check_secret_status "ANDROID_KEYSTORE_PASSWORD" "QVEIL_ANDROID_STORE_PASS" || android_ci_ok=0
check_secret_status "ANDROID_KEY_ALIAS" "QVEIL_ANDROID_KEY_ALIAS" || android_ci_ok=0
check_secret_status "ANDROID_KEY_PASSWORD" "QVEIL_ANDROID_KEY_PASS" || android_ci_ok=0

# ---------------------------------------------------------------------------
# 5. Summary & Next Steps Checklist
# ---------------------------------------------------------------------------
section "5. Release Distribution Readiness Summary"
if [[ "$macos_ci_ok" -eq 1 || "$macos_local_ok" -eq 1 ]]; then
  macos_scope=""
  [[ "$macos_ci_ok" -eq 1 ]] && macos_scope="CI"
  if [[ "$macos_local_ok" -eq 1 ]]; then
    macos_scope="${macos_scope:+$macos_scope + }local"
  fi
  ok "macOS Gatekeeper signing: READY ($macos_scope)"
else
  warn "macOS Gatekeeper signing: ad-hoc fallback (add Apple Developer ID secrets for notarized .app.zip)"
  missing_platforms=$((missing_platforms + 1))
fi

if [[ "$win_ci_ok" -eq 1 || "$win_local_ok" -eq 1 ]]; then
  ok "Windows SmartScreen Authenticode: READY"
else
  warn "Windows SmartScreen Authenticode: unsigned fallback (add WINDOWS_CERT_PFX_B64 + WINDOWS_CERT_PASSWORD)"
  missing_platforms=$((missing_platforms + 1))
fi

if [[ "$android_ci_ok" -eq 1 || "$android_local_ok" -eq 1 ]]; then
  ok "Android Play/Release APK signing: READY"
else
  warn "Android Play/Release APK signing: debug-signed fallback (add ANDROID_KEYSTORE_B64 + passwords/alias)"
  missing_platforms=$((missing_platforms + 1))
fi

if [[ "$missing_platforms" -gt 0 ]]; then
  cat <<'EOF'

Quick setup commands when you are ready to enable signed store/SmartScreen/Gatekeeper releases:
  # macOS (export Developer ID Application cert as .p12 from Keychain Access):
  base64 -i DeveloperID.p12 | tr -d '\n' | gh secret set APPLE_DEVELOPER_ID_CERT_P12_B64
  gh secret set APPLE_DEVELOPER_ID_CERT_PASSWORD
  gh secret set APPLE_SIGNING_IDENTITY    # e.g. "Developer ID Application: Tsotchke Corporation (TEAMID)"
  gh secret set APPLE_ID                  # or set APPLE_NOTARY_KEY_B64 + APPLE_NOTARY_KEY_ID + APPLE_NOTARY_ISSUER_ID
  gh secret set APPLE_TEAM_ID
  gh secret set APPLE_APP_SPECIFIC_PASSWORD

  # Windows (EV or OV Authenticode code-signing PFX):
  base64 -i codesign.pfx | tr -d '\n' | gh secret set WINDOWS_CERT_PFX_B64
  gh secret set WINDOWS_CERT_PASSWORD

  # Android (generate once: keytool -genkeypair -v -keystore qveil-release.jks -keyalg RSA -keysize 4096 -validity 10000 -alias qveil-release):
  base64 -i qveil-release.jks | tr -d '\n' | gh secret set ANDROID_KEYSTORE_B64
  gh secret set ANDROID_KEYSTORE_PASSWORD
  gh secret set ANDROID_KEY_ALIAS
  gh secret set ANDROID_KEY_PASSWORD
EOF
fi

if [[ "$STRICT" -eq 1 && "$missing_platforms" -gt 0 ]]; then
  exit 1
fi
exit 0
