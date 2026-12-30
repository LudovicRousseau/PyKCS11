"""
The tests import their helpers (cases, ck_structs, api_snapshot,
fake_pkcs11) by plain module name. That works when the tests run from inside
this directory, as debian/tests/unittest does::

    cd test && python3 -m unittest discover

When the tests run from the top directory, with unittest or pytest, this
package is imported first: put its directory on the module path so that the
same import names work there too.
"""

import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

if HERE not in sys.path:
    sys.path.append(HERE)
