"""
Snapshot of the public Python API of PyKCS11, used by test_api_compat.py.

The snapshot (test/api_snapshot.json) records every public name of the
PyKCS11 package: classes and their methods with signatures, module-level
functions, module-level objects (``Mechanism*`` defaults), integer
constants and the name keys of the constant dicts (``CKA``, ``CKM``, ...).
It is taken once from a released state and is not regenerated as part of
a change: the point is to detect changes that break existing callers.

use (only to record a new baseline, deliberately):
    python -m test.api_snapshot > test/api_snapshot.json
"""

import inspect
import json
import sys

import PyKCS11

REQUIRED = "<required>"
SIMPLE_TYPES = (type(None), bool, int, float, str, bytes)


def _module_objects():
    """id -> name of module-level objects, to name default values"""
    return {
        id(value): name
        for name, value in vars(PyKCS11).items()
        if not name.startswith("_")
        and not inspect.isclass(value)
        and not inspect.ismodule(value)
        and not isinstance(value, SIMPLE_TYPES)
    }


def _default(value, objects):
    if value is inspect.Parameter.empty:
        return REQUIRED
    if id(value) in objects:
        return "PyKCS11." + objects[id(value)]
    if isinstance(value, SIMPLE_TYPES):
        return repr(value)
    return "<" + type(value).__name__ + ">"


def describe_signature(func, objects):
    """list of [name, kind, default] for each parameter of func"""
    try:
        signature = inspect.signature(func)
    except (TypeError, ValueError):
        return None
    return [
        [param.name, param.kind.name, _default(param.default, objects)]
        for param in signature.parameters.values()
    ]


def _public(name):
    return not name.startswith("_") or name == "__init__"


def take_snapshot():  # pylint: disable=too-many-branches
    """
    describe the public API of the PyKCS11 package

    :rtype: dict
    """
    objects = _module_objects()
    snapshot = {
        "classes": {},
        "functions": {},
        "objects": {},
        "constants": {},
        "dicts": {},
        "error_codes": {},
    }

    for name, value in sorted(vars(PyKCS11).items()):
        if name.startswith("_"):
            continue
        if inspect.isclass(value):
            if value.__module__ != PyKCS11.__name__:
                continue
            members = {}
            for member_name, member in sorted(vars(value).items()):
                if not _public(member_name):
                    continue
                if isinstance(member, property):
                    members[member_name] = "property"
                elif isinstance(member, (staticmethod, classmethod)):
                    members[member_name] = describe_signature(member.__func__, objects)
                elif inspect.isfunction(member):
                    members[member_name] = describe_signature(member, objects)
            snapshot["classes"][name] = {
                "bases": [base.__name__ for base in value.__bases__],
                "members": members,
            }
        elif inspect.isfunction(value):
            if value.__module__ == PyKCS11.__name__:
                snapshot["functions"][name] = describe_signature(value, objects)
        elif inspect.ismodule(value):
            continue
        elif isinstance(value, dict):
            snapshot["dicts"][name] = sorted(k for k in value if isinstance(k, str))
        elif isinstance(value, int) and not isinstance(value, bool):
            snapshot["constants"][name] = value
        elif not isinstance(value, SIMPLE_TYPES):
            snapshot["objects"][name] = type(value).__name__

    # negative CKR values are PyKCS11's own error codes
    snapshot["error_codes"] = {
        str(code): text
        for code, text in PyKCS11.CKR.items()
        if isinstance(code, int) and code < 0
    }
    return snapshot


if __name__ == "__main__":
    json.dump(take_snapshot(), sys.stdout, indent=1, sort_keys=True)
    sys.stdout.write("\n")
