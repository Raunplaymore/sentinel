"""Ship the exact local reader with the preview; use the pipx venv for dependencies."""

import sys
import zipfile
from pathlib import Path

with zipfile.ZipFile(sys.argv[1], "w", compression=zipfile.ZIP_DEFLATED) as bundle:
    for source in sorted(Path("sentinel_mac").rglob("*.py")):
        bundle.write(source)
    bundle.writestr(
        "__main__.py",
        "import sys\nfrom sentinel_mac.commands.snapshot import dispatch\nraise SystemExit(dispatch(sys.argv[1:]))\n",
    )
