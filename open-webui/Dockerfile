# Open WebUI derived image: the pinned upstream image plus current Debian
# packages and same-line PyPI security patches.
# OPENWEBUI_BASE comes from docker-compose.yml (steward P1 bumps the pin there).
# SECURITY_REFRESH is a stamp: a new value rebuilds the apt layer below (and
# every layer after it), which installs whatever Debian (incl. trixie-security)
# has released since upstream built its image. Entrypoint, command, user,
# workdir and healthcheck are inherited.
ARG OPENWEBUI_BASE
FROM ${OPENWEBUI_BASE}
ARG SECURITY_REFRESH=0
RUN set -eux; \
    export DEBIAN_FRONTEND=noninteractive; \
    apt-get update; \
    apt-get -y -o Dpkg::Options::=--force-confold upgrade; \
    rm -rf /var/lib/apt/lists/*
# pip-security.txt holds `name==X.Y.Z` pins (security-watch writes them). A pin
# is installed only when the base ships that package at a lower version on the
# same major.minor line; anything else (absent, already newer, other line) is
# skipped, so a newer base never gets downgraded or crosses a minor line.
# A `# allow-cross-line: <name>` line (Carter's explicit approval) lifts the
# same-line rule for that package only; it is still never downgraded.
# `pip check` must pass or the build fails.
COPY pip-security.txt /tmp/pip-security.txt
RUN <<'EOF'
set -eu
python - <<'PY'
import importlib.metadata as md
import re
import subprocess
import sys
from pip._vendor.packaging.version import Version

pins = []
lines = open("/tmp/pip-security.txt").read().splitlines()
cross = set()
for raw in lines:
    m = re.fullmatch(r"\s*#\s*allow-cross-line:\s*([A-Za-z0-9][A-Za-z0-9._-]*)\b.*", raw)
    if m:
        cross.add(re.sub(r"[-_.]+", "-", m.group(1)).lower())
for raw in lines:
    line = raw.split("#", 1)[0].strip()
    if not line:
        continue
    m = re.fullmatch(r"([A-Za-z0-9][A-Za-z0-9._-]*)==(\d+\.\d+\.\d+)", line)
    if not m:
        sys.exit(f"pip-security.txt: bad line {raw.strip()!r} (want name==X.Y.Z)")
    name, want = m.group(1), Version(m.group(2))
    try:
        have = Version(md.version(name))
    except md.PackageNotFoundError:
        print(f"pip-security: skip {name}: not installed")
        continue
    if have >= want:
        print(f"pip-security: skip {name}: base ships {have} >= {want}")
    elif have.release[:2] != want.release[:2] and re.sub(r"[-_.]+", "-", name).lower() not in cross:
        print(f"pip-security: skip {name}: {have} -> {want} crosses a minor line")
    else:
        print(f"pip-security: {name} {have} -> {want}")
        pins.append(f"{name}=={want}")
if pins:
    subprocess.run([sys.executable, "-m", "pip", "install", "--no-cache-dir", "--root-user-action=ignore",
                    "--disable-pip-version-check", *pins], check=True)
subprocess.run([sys.executable, "-m", "pip", "check"], check=True)
PY
rm -f /tmp/pip-security.txt
EOF
