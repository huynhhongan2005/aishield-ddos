#!/usr/bin/env bash
# Cross-environment LaTeX PDF builder for AIShield DDoS Academic Report.
# Automatically detects native Linux pdflatex or Windows MiKTeX pdflatex.exe via WSL2 interop.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
REPORT_DIR="${REPO_ROOT}/docs/report"
BUILD_DIR="${REPORT_DIR}/build"

mkdir -p "${BUILD_DIR}"

compile_with_linux_pdflatex() {
    cd "${REPORT_DIR}"
    pdflatex -interaction=nonstopmode -halt-on-error -output-directory="${BUILD_DIR}" main.tex
    if command -v bibtex >/dev/null 2>&1; then
        BIBINPUTS="${REPORT_DIR}:" bibtex "${BUILD_DIR}/main" || true
    fi
    pdflatex -interaction=nonstopmode -halt-on-error -output-directory="${BUILD_DIR}" main.tex
    pdflatex -interaction=nonstopmode -halt-on-error -output-directory="${BUILD_DIR}" main.tex
}

compile_with_wsl_miktex() {
    local win_pdflatex=""
    if command -v pdflatex.exe >/dev/null 2>&1; then
        win_pdflatex="$(command -v pdflatex.exe)"
    else
        # Common Windows MiKTeX user install paths via /mnt/c
        for candidate in /mnt/c/Users/*/AppData/Local/Programs/MiKTeX/miktex/bin/x64/pdflatex.exe \
                         "/mnt/c/Program Files/MiKTeX/miktex/bin/x64/pdflatex.exe"; do
            if [ -x "${candidate}" ]; then
                win_pdflatex="${candidate}"
                break
            fi
        done
    fi

    if [ -z "${win_pdflatex}" ]; then
        return 1
    fi

    local win_bibtex="${win_pdflatex%pdflatex.exe}bibtex.exe"
    # Stage to a temporary Windows-friendly directory because MiKTeX rejects UNC \\wsl.localhost CWD
    local tmp_win_dir="/mnt/c/Windows/Temp/aishield_latex_build"
    rm -rf "${tmp_win_dir}"
    mkdir -p "${tmp_win_dir}"
    cp -r "${REPORT_DIR}/." "${tmp_win_dir}/"

    pushd "${tmp_win_dir}" >/dev/null
    "${win_pdflatex}" -interaction=nonstopmode -halt-on-error main.tex >/dev/null
    if [ -x "${win_bibtex}" ]; then
        "${win_bibtex}" main >/dev/null || true
    fi
    "${win_pdflatex}" -interaction=nonstopmode -halt-on-error main.tex >/dev/null
    "${win_pdflatex}" -interaction=nonstopmode -halt-on-error main.tex >/dev/null
    popd >/dev/null

    cp "${tmp_win_dir}/main.pdf" "${BUILD_DIR}/main.pdf"
    rm -rf "${tmp_win_dir}"
    return 0
}

if command -v pdflatex >/dev/null 2>&1; then
    echo "[INFO] Compiling LaTeX report using native Linux pdflatex..."
    compile_with_linux_pdflatex
elif compile_with_wsl_miktex; then
    echo "[INFO] Compiled LaTeX report using Windows MiKTeX via WSL2 interop."
else
    echo "[ERROR] Neither Linux pdflatex nor Windows MiKTeX pdflatex.exe was found." >&2
    echo "        Install TeX Live (sudo apt install texlive-latex-extra) or MiKTeX." >&2
    exit 1
fi

echo "[OK] Report PDF generated at: ${BUILD_DIR}/main.pdf"
