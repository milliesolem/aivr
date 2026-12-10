#!/usr/bin/env bash
# GHSA-vwcw-r26r-22cc -- django CMS delegated-admin -> superuser takeover.
# Vulnerable run: real django-cms 5.0.9 through the real Django admin HTTP views.
set -u
cd "$(dirname "$0")"

VENV="$PWD/.venv"

ensure_venv() {
    if [ ! -x "$VENV/bin/python" ]; then
        echo "[*] creating $VENV"
        python3 -m venv "$VENV" || return 1
    fi
    if ! "$VENV/bin/python" -c "import django, cms; assert cms.__version__ == '5.0.9'" >/dev/null 2>&1; then
        echo "[*] installing django-cms==5.0.9 (Django>=5.2,<6) into $VENV"
        "$VENV/bin/pip" install --quiet --upgrade pip || return 1
        "$VENV/bin/pip" install --quiet "django-cms==5.0.9" "Django>=5.2,<6" || return 1
    fi
}

ensure_venv || { echo "failed to prepare $VENV"; exit 2; }

echo "##############################################################"
echo "##  VULNERABLE  django-cms 5.0.9"
echo "##############################################################"
"$VENV/bin/python" exploit.py
vuln_rc=$?

# Optional differential: only when the fixed venv has already been prepared by
# setup_fixed.sh. A fresh checkout can still run the vulnerable gate offline.
if [ -x "$PWD/.venv-fixed/bin/python" ]; then
    echo
    echo "##############################################################"
    echo "##  FIXED  django-cms 5.0.10"
    echo "##############################################################"
    "$PWD/.venv-fixed/bin/python" exploit.py --expect-fixed
    fixed_rc=$?
else
    echo
    echo "[i] .venv-fixed not present; run 'bash setup_fixed.sh' for the fixed differential"
    fixed_rc=0
fi

echo
if [ "$vuln_rc" -eq 0 ] && [ "$fixed_rc" -eq 0 ]; then
    echo "RESULT: CONFIRMED vulnerable behaviour reproduced"
    exit 0
fi
echo "RESULT: PoC failed (vulnerable rc=$vuln_rc, fixed rc=$fixed_rc)"
exit 1
