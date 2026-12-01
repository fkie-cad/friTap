"""``python -m friTap.symbols``: learn TLS offsets from a library's MiniDebugInfo (see minidebuginfo.main)."""

import sys

from .minidebuginfo import main

sys.exit(main())
