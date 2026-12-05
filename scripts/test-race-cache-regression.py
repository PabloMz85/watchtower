"""Behavioral regressions for the local race-cache checker, including Python -O."""

import argparse
import copy
import io
import os
import runpy
import tempfile
import unittest
from contextlib import redirect_stdout
from pathlib import Path
from unittest import mock

OPTIONS = argparse.Namespace()


class RaceCacheRegression(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.module = runpy.run_path(str(OPTIONS.script), run_name="race_cache_checker")
        cls.workflow = cls.module["load"](OPTIONS.workflow)
        cls.baseline = cls.module["load"](OPTIONS.baseline)
        cls.metadata = cls.module["load"](OPTIONS.action_metadata)

    def test_disabled_tests_are_rejected_even_with_python_optimization(self):
        changed = copy.deepcopy(self.workflow)
        tests = next(step for step in changed["jobs"]["test"]["steps"] if step.get("name") == "Run tests")
        tests["if"] = "false"
        with self.assertRaises((AssertionError, ValueError)):
            self.module["check"](changed, self.baseline, self.metadata)

    def load_text(self, text):
        with tempfile.TemporaryDirectory(prefix="race-yaml-", dir=os.environ.get("TMPDIR")) as temporary:
            path = Path(temporary) / "input.yml"
            path.write_text(text, encoding="utf-8")
            return self.module["load"](path)

    def test_github_keys_and_plain_scalars_remain_strings(self):
        result = self.load_text("on: workflow_dispatch\nflag: false\nversion: 1.27\nvalues: [yes, null, 42]\n")
        self.assertEqual(result, {"on": "workflow_dispatch", "flag": "false", "version": "1.27", "values": ["yes", "null", "42"]})

    def test_python_object_tags_are_rejected(self):
        with self.assertRaises((ValueError, self.module["yaml"].YAMLError)):
            self.load_text("value: !!python/object/apply:builtins.str [sentinel]\n")

    def test_unreviewed_shell_never_reaches_a_subprocess(self):
        process = self.module["subprocess"].CompletedProcess([], 0, stdout="", stderr="")
        with mock.patch.object(self.module["subprocess"], "run", return_value=process) as launch:
            with self.assertRaises(ValueError):
                self.module["bash_probes"]("printf unreviewed\\n")
            self.assertEqual(launch.call_count, 0)

    def test_real_discovery_shell_and_original_mutations_are_preserved(self):
        script = self.module["check"](self.workflow, self.baseline, self.metadata)
        expected = next(step["run"] for step in self.workflow["jobs"]["test"]["steps"] if step.get("id") == "race-cache-paths")
        self.assertEqual(script, expected)
        output = io.StringIO()
        with redirect_stdout(output):
            self.module["negative_probes"](self.workflow, self.baseline, self.metadata)
        self.assertEqual(sum(line.startswith("REJECT ") for line in output.getvalue().splitlines()), 8)

    def test_yaml_rejects_invalid_roots_and_explicit_typed_tags(self):
        for text in ("- value\n", "", "flag: !!bool false\n", "value: !!int 42\n", "on: push\n---\non: pull_request\n"):
            with self.subTest(text=text), self.assertRaises((ValueError, self.module["yaml"].YAMLError)):
                self.load_text(text)

    def test_explicit_merge_is_not_an_allowed_basic_tag(self):
        with self.assertRaises((ValueError, self.module["yaml"].YAMLError)):
            self.load_text("!!merge '<<': {flag: true}\n")

    def test_explicit_value_key_is_not_an_allowed_basic_tag(self):
        with self.assertRaises((ValueError, self.module["yaml"].YAMLError)):
            self.load_text("!!value foo: bar\n")

    def test_unknown_tagged_merged_mapping_is_rejected(self):
        with self.assertRaises((ValueError, self.module["yaml"].YAMLError)):
            self.load_text("!!merge '<<': !owned-canary {flag: true}\n")

    def test_basic_explicit_tags_aliases_and_literal_merge_keys_are_preserved(self):
        result = self.load_text(
            "!!map {on: !!str false, values: &values !!seq [yes, !!str 1.27], "
            "alias: *values, literal: {<<: {flag: true}}}\n"
        )
        self.assertEqual(result, {"on": "false", "values": ["yes", "1.27"],
                                  "alias": ["yes", "1.27"], "literal": {"<<": {"flag": "true"}}})
        self.assertIs(result["values"], result["alias"])

    def test_workflow_loader_does_not_change_global_safe_loader(self):
        yaml = self.module["yaml"]
        constructors = yaml.SafeLoader.yaml_constructors.copy()
        multi_constructors = yaml.SafeLoader.yaml_multi_constructors.copy()
        resolvers = copy.deepcopy(yaml.SafeLoader.yaml_implicit_resolvers)
        runpy.run_path(str(OPTIONS.script), run_name="race_cache_loader_isolation")
        self.load_text("on: false\n")
        self.assertEqual(yaml.SafeLoader.yaml_constructors, constructors)
        self.assertEqual(yaml.SafeLoader.yaml_multi_constructors, multi_constructors)
        self.assertEqual(yaml.SafeLoader.yaml_implicit_resolvers, resolvers)
        self.assertEqual(yaml.safe_load("flag: false\n"), {"flag": False})

    def test_workflow_loader_configuration_is_isolated_per_instance(self):
        loader_type = self.module["WorkflowLoader"]
        first, second = loader_type("on: false\n"), loader_type("on: false\n")
        try:
            for name in ("yaml_constructors", "yaml_multi_constructors", "yaml_implicit_resolvers"):
                self.assertIsNot(getattr(first, name), getattr(second, name))
        finally:
            first.dispose()
            second.dispose()

    def test_yaml_input_size_is_bounded(self):
        with self.assertRaisesRegex(ValueError, "exceeds"):
            self.load_text("value: " + "x" * (1024 * 1024))

    def test_bad_toolchain_is_rejected_even_with_python_optimization(self):
        with tempfile.TemporaryDirectory(prefix="race-toolchain-", dir=os.environ.get("TMPDIR")) as temporary:
            root = Path(temporary)
            (root / "go.mod").write_text("module fixture\ngo 1.0\n", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "fixed toolchain"):
                self.module["toolchain_probes"](root)

    def test_bash_uses_an_absolute_interpreter_and_a_clean_bounded_environment(self):
        process = self.module["subprocess"]
        script = self.module["check"](self.workflow, self.baseline, self.metadata)
        with tempfile.TemporaryDirectory(prefix="race-hostile-path-", dir=os.environ.get("TMPDIR")) as temporary:
            decoy = Path(temporary) / "bash"
            decoy.write_text("#!/bin/sh\nexit 99\n", encoding="utf-8")
            decoy.chmod(0o755)
            with (
                mock.patch.dict(os.environ, {"PATH": temporary, "BASH_ENV": "/untrusted/startup", "RACE_ENV_CANARY": "not inherited"}),
                mock.patch.object(process, "run", wraps=process.run) as launch,
                redirect_stdout(io.StringIO()),
            ):
                self.module["bash_probes"](script)
        self.assertEqual(launch.call_count, 11)
        for call in launch.call_args_list:
            self.assertTrue(Path(call.args[0][0]).is_absolute())
            self.assertEqual(call.kwargs["timeout"], 5)
            self.assertNotIn("BASH_ENV", call.kwargs["env"])
            self.assertNotIn("RACE_ENV_CANARY", call.kwargs["env"])
            self.assertFalse(call.kwargs.get("shell", False))

    def test_wrong_shell_output_is_rejected_even_with_python_optimization(self):
        process = self.module["subprocess"]
        script = self.module["check"](self.workflow, self.baseline, self.metadata)
        with (
            mock.patch.object(process, "run", return_value=process.CompletedProcess([], 0, stdout="", stderr="")),
            self.assertRaises(ValueError),
        ):
            self.module["bash_probes"](script)


def main():
    global OPTIONS
    root = Path(__file__).resolve().parents[1]
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--script", type=Path, default=root / "scripts/test-race-cache.py")
    parser.add_argument("--workflow", type=Path, default=root / ".github/workflows/pull-request.yml")
    parser.add_argument("--baseline", type=Path, required=True)
    parser.add_argument("--action-metadata", type=Path, required=True)
    OPTIONS, remaining = parser.parse_known_args()
    unittest.main(argv=[__file__, *remaining])


if __name__ == "__main__":
    main()
