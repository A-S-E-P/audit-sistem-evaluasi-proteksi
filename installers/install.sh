#!/usr/bin/env bash
# Installer Global A.S.E.P. untuk macOS & Linux — One-Line Installer!
#
# Penggunaan (One-Line):
#   curl -fsSL https://raw.githubusercontent.com/A-S-E-P/Audit-Sistem-Evaluasi-Proteksi/main/installers/install.sh | bash
#
# Opsi environment variable:
#   ASEP_VERSION="v1.0.0"      -> Unduh versi release tertentu
#   ASEP_DOWNLOAD_URL="..."    -> Unduh dari URL kustom
#   ASEP_BINARY_PATH="..."     -> Pasang dari file binary lokal
#   ASEP_USER_LOCAL="1"        -> Paksa instalasi ke ~/.local/bin tanpa sudo

set -euo pipefail

REPO_OWNER="A-S-E-P"
REPO_NAME="Audit-Sistem-Evaluasi-Proteksi"

echo ""
echo "=========================================================="
echo "  A.S.E.P. — Installer Global macOS & Linux"
echo "=========================================================="

OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"
echo "[info] Terdeteksi sistem: ${OS_NAME} (${ARCH_NAME})"

# Deteksi nama asset release berdasarkan OS & arsitektur
case "${OS_NAME}" in
    Linux)
        case "${ARCH_NAME}" in
            x86_64|amd64) ASSET_NAME="asep-linux-amd64" ;;
            *)
                echo "[ERROR] Arsitektur Linux belum didukung binary prebuilt: ${ARCH_NAME}"
                echo "        Alternatif via Python: pip install git+https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
                exit 1
                ;;
        esac
        ;;
    Darwin)
        case "${ARCH_NAME}" in
            arm64|aarch64) ASSET_NAME="asep-macos-arm64" ;;
            x86_64|amd64)  ASSET_NAME="asep-macos-amd64" ;;
            *)
                echo "[ERROR] Arsitektur macOS belum didukung binary prebuilt: ${ARCH_NAME}"
                exit 1
                ;;
        esac
        ;;
    *)
        echo "[ERROR] Sistem operasi '${OS_NAME}' tidak didukung oleh install.sh."
        echo "        Untuk Windows, gunakan PowerShell:"
        echo "        irm https://raw.githubusercontent.com/${REPO_OWNER}/${REPO_NAME}/main/installers/install.ps1 | iex"
        exit 1
        ;;
esac

# Deteksi binary lokal jika script dijalankan langsung dari folder repo (aman saat piped via curl | bash)
SCRIPT_PATH="${BASH_SOURCE[0]:-}"
LOCAL_BIN=""
if [ -n "${SCRIPT_PATH}" ] && [ -f "${SCRIPT_PATH}" ]; then
    SCRIPT_DIR="$(cd "$(dirname "${SCRIPT_PATH}")" && pwd)"
    LOCAL_BIN="${SCRIPT_DIR}/../dist/asep"
fi

# Pilih lokasi instalasi global: /usr/local/bin jika writable/sudo tersedia, fallback ~/.local/bin
if [ "${ASEP_USER_LOCAL:-0}" != "1" ] && [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
    USE_SUDO=""
elif [ "${ASEP_USER_LOCAL:-0}" != "1" ] && command -v sudo >/dev/null 2>&1; then
    INSTALL_DIR="/usr/local/bin"
    USE_SUDO="sudo"
else
    INSTALL_DIR="${HOME}/.local/bin"
    USE_SUDO=""
    mkdir -p "${INSTALL_DIR}"
fi

TARGET_BIN="${INSTALL_DIR}/asep"
TMP_BIN="$(mktemp)"
trap 'rm -f "${TMP_BIN}"' EXIT

# 1. Ambil binary standalone
if [ -n "${ASEP_BINARY_PATH:-}" ] && [ -f "${ASEP_BINARY_PATH}" ]; then
    echo "[1/3] Menyalin binary standalone dari: ${ASEP_BINARY_PATH}"
    cp "${ASEP_BINARY_PATH}" "${TMP_BIN}"
elif [ -n "${LOCAL_BIN}" ] && [ -f "${LOCAL_BIN}" ]; then
    echo "[1/3] Menyalin binary standalone lokal dari: ${LOCAL_BIN}"
    cp "${LOCAL_BIN}" "${TMP_BIN}"
else
    if [ -n "${ASEP_DOWNLOAD_URL:-}" ]; then
        DOWNLOAD_URL="${ASEP_DOWNLOAD_URL}"
    elif [ -n "${ASEP_VERSION:-}" ]; then
        DOWNLOAD_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/download/${ASEP_VERSION}/${ASSET_NAME}"
    else
        DOWNLOAD_URL="https://github.com/${REPO_OWNER}/${REPO_NAME}/releases/latest/download/${ASSET_NAME}"
    fi

    echo "[1/3] Mengunduh binary standalone (${ASSET_NAME}) dari:"
    echo "      ${DOWNLOAD_URL}"

    DOWNLOAD_OK=0
    if command -v curl >/dev/null 2>&1; then
        if curl -fsSL "${DOWNLOAD_URL}" -o "${TMP_BIN}"; then
            DOWNLOAD_OK=1
        fi
    elif command -v wget >/dev/null 2>&1; then
        if wget -qO "${TMP_BIN}" "${DOWNLOAD_URL}"; then
            DOWNLOAD_OK=1
        fi
    else
        echo "[ERROR] curl atau wget tidak ditemukan."
        exit 1
    fi

    if [ "${DOWNLOAD_OK}" -ne 1 ] || [ ! -s "${TMP_BIN}" ]; then
        echo ""
        echo "[ERROR] Gagal mengunduh binary prebuilt untuk ${OS_NAME} (${ARCH_NAME})."
        echo "        Pastikan GitHub Release sudah dipublikasikan di:"
        echo "        https://github.com/${REPO_OWNER}/${REPO_NAME}/releases"
        echo ""
        echo "        Alternatif instalasi cepat via Python 3.10+:"
        echo "        pip install git+https://github.com/${REPO_OWNER}/${REPO_NAME}.git"
        exit 1
    fi
fi

# 2. Pasang ke direktori global
echo "[2/3] Memasang ke ${TARGET_BIN}..."
chmod +x "${TMP_BIN}"
${USE_SUDO} mv "${TMP_BIN}" "${TARGET_BIN}"

# Pada macOS, hapus atribut quarantine jika diunduh dari internet
if [ "${OS_NAME}" = "Darwin" ] && command -v xattr >/dev/null 2>&1; then
    ${USE_SUDO} xattr -d com.apple.quarantine "${TARGET_BIN}" 2>/dev/null || true
fi

# 3. Pastikan ~/.local/bin ada di PATH jika memakai instalasi user-local
echo "[3/3] Memeriksa konfigurasi PATH..."
if [ "${INSTALL_DIR}" = "${HOME}/.local/bin" ]; then
    EXPORT_LINE='export PATH="$HOME/.local/bin:$PATH"'
    for RC_FILE in "${HOME}/.zshrc" "${HOME}/.bashrc" "${HOME}/.profile"; do
        if [ -f "${RC_FILE}" ] && ! grep -q '.local/bin' "${RC_FILE}"; then
            echo "" >> "${RC_FILE}"
            echo "# A.S.E.P. CLI" >> "${RC_FILE}"
            echo "${EXPORT_LINE}" >> "${RC_FILE}"
            echo "      Menambahkan ~/.local/bin ke ${RC_FILE}"
        fi
    done

    FISH_CONFIG="${HOME}/.config/fish/config.fish"
    if [ -f "${FISH_CONFIG}" ] && ! grep -q '.local/bin' "${FISH_CONFIG}"; then
        echo "" >> "${FISH_CONFIG}"
        echo "# A.S.E.P. CLI" >> "${FISH_CONFIG}"
        echo 'fish_add_path $HOME/.local/bin' >> "${FISH_CONFIG}"
        echo "      Menambahkan ~/.local/bin ke ${FISH_CONFIG}"
    fi
fi

echo ""
echo "SUKSES! A.S.E.P. berhasil diinstal secara global di: ${TARGET_BIN}"
echo "Buka terminal baru (atau jalankan source ~/.bashrc / source ~/.zshrc), lalu ketik:"
echo "  asep"
echo "  asep run -u http://localhost:3000"
echo "  asep rules"
echo ""
