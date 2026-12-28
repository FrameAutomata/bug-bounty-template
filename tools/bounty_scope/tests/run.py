#!/usr/bin/env python3
"""Runs the tests beside it, each class in a process of its own and up to 8 at a time.

  python3 -I tools/bounty_scope/tests/run.py            all of them
  python3 -I tools/bounty_scope/tests/run.py assets     only test_assets.py
"""

import os
import subprocess
import sys
import time
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
# Appended, so that no file here can stand in for a module of the standard library.
sys.path += [str(HERE.parent.parent), str(HERE)]
sys.dont_write_bytecode = True


def cases(suite):
    for item in suite:
        if isinstance(item, unittest.TestSuite):
            yield from cases(item)
        else:
            yield item


def run_one(name):
    """In the child: one class. The last line of its output is for the parent."""
    suite = unittest.defaultTestLoader.loadTestsFromName(name)
    result = unittest.TextTestRunner(stream=sys.stdout, verbosity=0).run(suite)
    print(f"\n{result.testsRun} {len(result.skipped)} {int(result.wasSuccessful())}")


def start(name):
    child = subprocess.run([sys.executable, "-I", __file__, "--class", name],
                           capture_output=True, text=True, stdin=subprocess.DEVNULL)
    text = f"{name}\n{child.stdout}{child.stderr}"
    try:
        ran, skipped, good = map(int, child.stdout.splitlines()[-1].split())
    except (IndexError, ValueError):  # it died
        ran, skipped, good = 0, 0, 0
    return ran, skipped, good and child.returncode == 0, text


def main(names):
    if names[:1] == ["--class"]:
        return run_one(names[1])
    found = sorted(p.stem for p in HERE.glob("test_*.py"))
    wanted = ["test_" + Path(n).stem.removeprefix("test_") for n in names] or found
    missing = [n for n in wanted if n not in found]
    if missing:
        sys.exit(f"no such test: {', '.join(missing)}. There are: {', '.join(found)}")
    loader = unittest.TestLoader()
    tests = list(cases(loader.loadTestsFromNames(wanted)))
    classes = sorted({f"{type(t).__module__}.{type(t).__qualname__}" for t in tests
                      if type(t).__module__ in found})
    began = time.monotonic()
    with ThreadPoolExecutor(min(8, os.cpu_count() or 1)) as pool:
        results = list(pool.map(start, classes))
    failures = loader.errors + [text for _, _, good, text in results if not good]
    print(*failures, sep="\n")
    ran, skipped = sum(r[0] for r in results), sum(r[1] for r in results)
    good = not failures and ran == len(tests) > 0
    print(f"Ran {ran} of {len(tests)} tests in {time.monotonic() - began:.0f}s, "
          f"{skipped} skipped: {'OK' if good else 'FAILED'}")
    return 0 if good else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
