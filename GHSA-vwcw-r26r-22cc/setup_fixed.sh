#!/usr/bin/env bash
# Build the fixed-version venv (django-cms 5.0.10) and run the same exploit.
set -u
cd "$(dirname "$0")"

VENV="$PWD/.venv-fixed"

if [ ! -x "$VENV/bin/python" ]; then
    echo "[*] creating $VENV"
    python3 -m venv "$VENV" || exit 2
fi
if ! "$VENV/bin/python" -c "import django, cms; assert cms.__version__ == '5.0.10'" >/dev/null 2>&1; then
    echo "[*] installing django-cms==5.0.10 (Django>=5.2,<6) into $VENV"
    "$VENV/bin/pip" install --quiet --upgrade pip || exit 2
    "$VENV/bin/pip" install --quiet "django-cms==5.0.10" "Django>=5.2,<6" || exit 2
fi

echo "##############################################################"
echo "##  FIXED  django-cms 5.0.10"
echo "##############################################################"
exec "$VENV/bin/python" exploit.py --expect-fixed
