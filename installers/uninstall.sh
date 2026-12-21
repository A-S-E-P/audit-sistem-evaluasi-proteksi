#!/usr/bin/env bash
set -euo pipefail

for TARGET in "/usr/local/bin/asep" "${HOME}/.local/bin/asep"; do
    if [ -f "${TARGET}" ]; then
        if [ -w "$(dirname "${TARGET}")" ]; then
            rm -f "${TARGET}"
        else
            sudo rm -f "${TARGET}"
        fi
        echo "Menghapus ${TARGET}"
    fi
done

echo "A.S.E.P. berhasil dihapus dari sistem."
