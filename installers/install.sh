#!/usr/bin/env bash
# Installer Global A.S.E.P. untuk macOS & Linux — Tanpa Python!
#
# Penggunaan:
#   ./install.sh
#   ASEP_DOWNLOAD_URL="https://github.com/<user>/<repo>/releases/latest/download/asep-linux-amd64" ./install.sh

set -euo pipefail

echo ""
echo "=========================================================="
echo "  A.S.E.P. — Installer Global macOS & Linux"
echo "=========================================================="

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
LOCAL_BIN="${SCRIPT_DIR}/../dist/asep"
OS_NAME="$(uname -s)"
ARCH_NAME="$(uname -m)"

echo "[info] Terdeteksi sistem: ${OS_NAME} (${ARCH_NAME})"

# Pilih lokasi instalasi global: /usr/local/bin jika writable/sudo tersedia, fallback ~/.local/bin
if [ -w "/usr/local/bin" ]; then
    INSTALL_DIR="/usr/local/bin"
    USE_SUDO=""
elif command -v sudo >/dev/null 2>&1 && [ "${ASEP_USER_LOCAL:-0}" != "1" ]; then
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
elif [ -f "${LOCAL_BIN}" ]; then
    echo "[1/3] Menyalin binary standalone lokal dari: ${LOCAL_BIN}"
    cp "${LOCAL_BIN}" "${TMP_BIN}"
elif [ -n "${ASEP_DOWNLOAD_URL:-}" ]; then
    echo "[1/3] Mengunduh binary standalone dari: ${ASEP_DOWNLOAD_URL}"
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "${ASEP_DOWNLOAD_URL}" -o "${TMP_BIN}"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "${TMP_BIN}" "${ASEP_DOWNLOAD_URL}"
    else
        echo "[ERROR] curl atau wget tidak ditemukan."
        exit 1
    fi
else
    echo "[ERROR] Binary dist/asep tidak ditemukan dan ASEP_DOWNLOAD_URL belum diset."
    echo "        Jika Anda di folder source, bangun dulu dengan: python3 build.py"
    exit 1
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
fi

echo ""
echo "SUKSES! A.S.E.P. berhasil diinstal secara global di: ${TARGET_BIN}"
echo "Jalankan di terminal:"
echo "  asep"
echo "  asep run -u http://localhost:3000"
echo "  asep rules"
echo ""
