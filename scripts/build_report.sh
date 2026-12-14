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

find_wsl_miktex() {
    if command -v pdflatex.exe >/dev/null 2>&1; then
        command -v pdflatex.exe
        return 0
    fi
    for candidate in /mnt/c/Users/*/AppData/Local/Programs/MiKTeX/miktex/bin/x64/pdflatex.exe \
                     "/mnt/c/Program Files/MiKTeX/miktex/bin/x64/pdflatex.exe"; do
        if [ -x "${candidate}" ]; then
            echo "${candidate}"
            return 0
        fi
    done
    return 1
}

compile_with_wsl_miktex() {
    local win_pdflatex="$1"
    local win_bibtex="${win_pdflatex%pdflatex.exe}bibtex.exe"
    # Stage to a temporary Windows-friendly directory because MiKTeX rejects UNC \\wsl.localhost CWD
    local tmp_win_dir="/mnt/c/Windows/Temp/aishield_latex_build"
    rm -rf "${tmp_win_dir}"
    mkdir -p "${tmp_win_dir}"
    cp -r "${REPORT_DIR}/." "${tmp_win_dir}/"

    pushd "${tmp_win_dir}" >/dev/null
    if ! "${win_pdflatex}" -interaction=nonstopmode -halt-on-error main.tex >/tmp/aishield_latex.log 2>&1; then
        tail -n 35 /tmp/aishield_latex.log >&2
        popd >/dev/null
        rm -rf "${tmp_win_dir}"
        return 1
    fi
    if [ -x "${win_bibtex}" ]; then
        "${win_bibtex}" main >>/tmp/aishield_latex.log 2>&1 || true
    fi
    "${win_pdflatex}" -interaction=nonstopmode -halt-on-error main.tex >>/tmp/aishield_latex.log 2>&1
    "${win_pdflatex}" -interaction=nonstopmode -halt-on-error main.tex >>/tmp/aishield_latex.log 2>&1
    popd >/dev/null

    cp "${tmp_win_dir}/main.pdf" "${BUILD_DIR}/main.pdf"
    rm -rf "${tmp_win_dir}" /tmp/aishield_latex.log
}

if command -v pdflatex >/dev/null 2>&1; then
    echo "[INFO] Compiling LaTeX report using native Linux pdflatex..."
    compile_with_linux_pdflatex
elif WIN_PDFLATEX="$(find_wsl_miktex)"; then
    echo "[INFO] Compiling LaTeX report using Windows MiKTeX via WSL2 interop..."
    compile_with_wsl_miktex "${WIN_PDFLATEX}"
else
    echo "[ERROR] Neither Linux pdflatex nor Windows MiKTeX pdflatex.exe was found." >&2
    echo "        Install TeX Live (sudo apt install texlive-latex-extra) or MiKTeX." >&2
    exit 1
fi

echo "[OK] Report PDF generated at: ${BUILD_DIR}/main.pdf"
