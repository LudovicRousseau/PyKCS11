"""
Build the fake PKCS#11 module used by the test suite.

use:
    from test.fake_pkcs11.build import build_fake_module
    path = build_fake_module("default")  # or "only_240", "interface_fails"

The module is compiled once per variant and per test run into a temporary
directory that is removed when the interpreter exits. A C compiler (``cc``
or ``$CC``) is needed; :func:`build_fake_module` returns ``None`` when the
module cannot be built (for example on Windows), so tests can skip.
"""

import atexit
import os
import shutil
import subprocess
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
SOURCE = os.path.join(HERE, "fake_pkcs11.c")
INCLUDE = os.path.join(HERE, "..", "..", "src", "opensc")

VARIANTS = {
    "default": [],
    "only_240": ["-DFAKE_ONLY_240"],
    "interface_fails": ["-DFAKE_INTERFACE_FAILS"],
}

_build_dir = None
_built = {}


def _cleanup():
    if _build_dir is not None:
        shutil.rmtree(_build_dir, ignore_errors=True)


def build_fake_module(variant="default"):
    """
    compile the fake module

    :param variant: one of ``default``, ``only_240``, ``interface_fails``
    :type variant: string
    :return: absolute path of the shared library, or None if it cannot be
      built on this platform
    :rtype: string or None
    """
    global _build_dir  # pylint: disable=global-statement

    if variant in _built:
        return _built[variant]

    if sys.platform.startswith("win"):
        _built[variant] = None
        return None

    compiler = os.environ.get("CC", "cc")
    if shutil.which(compiler) is None:
        _built[variant] = None
        return None

    if _build_dir is None:
        _build_dir = tempfile.mkdtemp(prefix="pykcs11-fake-")
        atexit.register(_cleanup)

    output = os.path.join(_build_dir, f"fake_pkcs11_{variant}.so")
    cmd = [
        compiler,
        "-shared",
        "-fPIC",
        "-Wall",
        "-I",
        INCLUDE,
        *VARIANTS[variant],
        "-o",
        output,
        SOURCE,
    ]
    subprocess.run(cmd, check=True)
    _built[variant] = output
    return output
