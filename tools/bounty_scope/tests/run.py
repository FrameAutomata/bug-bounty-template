#!/usr/bin/env python3
"""Runs the tests beside it.

  python3 -I tools/bounty_scope/tests/run.py            all of them
  python3 -I tools/bounty_scope/tests/run.py assets     only test_assets.py
"""

import sys
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Appended, so that no file here can stand in for a module of the standard library.
sys.path += [str(HERE.parent.parent), str(HERE)]
sys.dont_write_bytecode = True


def main(names):
    found = sorted(p.stem for p in HERE.glob("test_*.py"))
    wanted = ["test_" + Path(n).stem.removeprefix("test_") for n in names] or found
    missing = [n for n in wanted if n not in found]
    if missing:
        sys.exit(f"no such test: {', '.join(missing)}. There are: {', '.join(found)}")
    suite = unittest.defaultTestLoader.loadTestsFromNames(wanted)
    result = unittest.TextTestRunner(verbosity=1).run(suite)
    # A run without a single test proves nothing.
    return 0 if result.wasSuccessful() and result.testsRun else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
