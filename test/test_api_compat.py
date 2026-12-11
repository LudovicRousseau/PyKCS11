# pylint: disable=missing-module-docstring
# pylint: disable=missing-class-docstring
# pylint: disable=missing-function-docstring

"""
Backward-compatibility guard for the public Python API.

Compares the current PyKCS11 package with the snapshot in
test/api_snapshot.json. New names and new optional parameters are allowed;
removing or renaming a name, removing, renaming or reordering a parameter,
changing a default, adding a required parameter, or changing a constant
value fails the test.
"""

import ctypes
import json
import os
import unittest

from .api_snapshot import REQUIRED, take_snapshot

SNAPSHOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "api_snapshot.json")


def signature_problems(where, old, new):
    """list the incompatible differences between two signatures"""
    if old is None:
        return []
    if new is None:
        return [f"{where}: signature no longer inspectable"]
    if new == "property" or old == "property":
        return [] if new == old else [f"{where}: changed between method and property"]

    problems = []
    for index, old_param in enumerate(old):
        if index >= len(new):
            problems.append(f"{where}: parameter {old_param[0]!r} removed")
            continue
        if new[index] != old_param:
            problems.append(
                f"{where}: parameter {index} was {old_param}, now {new[index]}"
            )
    for new_param in new[len(old) :]:
        name, kind, default = new_param
        if default == REQUIRED and kind not in ("VAR_POSITIONAL", "VAR_KEYWORD"):
            problems.append(f"{where}: new parameter {name!r} has no default")
    return problems


class TestApiCompat(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        with open(SNAPSHOT, encoding="utf-8") as f:
            cls.old = json.load(f)
        cls.new = take_snapshot()

    def test_classes(self):
        problems = []
        for name, old_class in self.old["classes"].items():
            new_class = self.new["classes"].get(name)
            if new_class is None:
                problems.append(f"class {name} removed")
                continue
            for base in old_class["bases"]:
                if base not in new_class["bases"]:
                    problems.append(f"class {name}: base {base} removed")
            for member, old_sig in old_class["members"].items():
                if member not in new_class["members"]:
                    problems.append(f"{name}.{member} removed")
                    continue
                problems += signature_problems(
                    f"{name}.{member}", old_sig, new_class["members"][member]
                )
        self.assertEqual(problems, [])

    def test_functions(self):
        problems = []
        for name, old_sig in self.old["functions"].items():
            if name not in self.new["functions"]:
                problems.append(f"function {name} removed")
                continue
            problems += signature_problems(name, old_sig, self.new["functions"][name])
        self.assertEqual(problems, [])

    def test_objects(self):
        problems = []
        for name, old_type in self.old["objects"].items():
            new_type = self.new["objects"].get(name)
            if new_type != old_type:
                problems.append(f"{name}: was {old_type}, now {new_type}")
        self.assertEqual(problems, [])

    def test_constants(self):
        # the snapshot was taken where CK_ULONG has 64 bits: a value such
        # as CK_UNAVAILABLE_INFORMATION (~0UL) has fewer bits where
        # CK_ULONG has 32 bits (Windows), so compare values as CK_ULONG
        mask = (1 << (8 * ctypes.sizeof(ctypes.c_ulong))) - 1
        problems = []
        for name, old_value in self.old["constants"].items():
            new_value = self.new["constants"].get(name)
            if new_value is None or new_value & mask != old_value & mask:
                problems.append(f"{name}: was {old_value}, now {new_value}")
        self.assertEqual(problems, [])

    def test_dicts(self):
        problems = []
        for name, old_keys in self.old["dicts"].items():
            new_keys = set(self.new["dicts"].get(name, []))
            missing = [k for k in old_keys if k not in new_keys]
            if name not in self.new["dicts"]:
                problems.append(f"dict {name} removed")
            elif missing:
                problems.append(f"dict {name}: keys removed {missing}")
        self.assertEqual(problems, [])

    def test_error_codes(self):
        for code, text in self.old["error_codes"].items():
            self.assertEqual(self.new["error_codes"].get(code), text, code)

    def test_signature_problems_detects_breaks(self):
        old = [
            ["self", "POSITIONAL_OR_KEYWORD", REQUIRED],
            ["a", "POSITIONAL_OR_KEYWORD", "1"],
        ]
        self.assertEqual(signature_problems("f", old, old), [])
        added_optional = old + [["b", "POSITIONAL_OR_KEYWORD", "None"]]
        self.assertEqual(signature_problems("f", old, added_optional), [])
        added_required = old + [["b", "POSITIONAL_OR_KEYWORD", REQUIRED]]
        self.assertEqual(len(signature_problems("f", old, added_required)), 1)
        changed_default = [old[0], ["a", "POSITIONAL_OR_KEYWORD", "2"]]
        self.assertEqual(len(signature_problems("f", old, changed_default)), 1)
        removed = [old[0]]
        self.assertEqual(len(signature_problems("f", old, removed)), 1)


if __name__ == "__main__":
    unittest.main()
