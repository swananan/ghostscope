"""Check the generator and comparison protocol without eBPF privileges."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import generate
import soak

matrix = soak.matrix


class GeneratorTests(unittest.TestCase):
    def test_external_output_preserves_toolchain_context(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            # Model rustup selecting a different compiler outside the checkout.
            compiler = root / "rustc"
            compiler.write_text("""#!/usr/bin/env python3
from pathlib import Path
import sys
if sys.argv[1] == "--version":
    print(Path.cwd())
else:
    Path(sys.argv[sys.argv.index("-o") + 1]).write_text(str(Path.cwd()))
""")
            compiler.chmod(0o755)
            out = root / "build"
            with patch.dict(os.environ, PATH=f"{root}:{os.environ['PATH']}"):
                row, = generate.build(out, ["rustc"], [1], ["2"], ["5"])
            self.assertEqual(row["compiler"], str(Path.cwd()))
            self.assertEqual((out / row["name"]).read_text().strip(), row["compiler"])

    def test_seed_changes_the_layout_reproducibly(self):
        for language in ("c", "cpp", "rs"):
            source = generate.generate(1, language)
            self.assertEqual(source, generate.generate(1, language))
            self.assertNotEqual(source.split("probe_scalars")[0],
                                generate.generate(2, language).split("probe_scalars")[0])

    def test_optimized_targets_agree_and_keep_distinct_probes(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = generate.build(root, ["gcc", "g++", "rustc"], [0, 1, 2, 3], ["2"], ["5"])
            expected = {}
            for row in rows:
                self.assertEqual(row["build"], 0, row["diagnostics"])
                binary = root / row["name"]
                with matrix.fixture(binary) as (cwd, target, checks):
                    self.assertEqual(len(checks), 24)
                    self.assertEqual(expected.setdefault(row["seed"], checks), checks)
                    self.assertEqual(matrix.script_for(checks).count("trace "), 4)
                    for _ in range(2):
                        matrix.trigger(cwd, target)
                    self.assertTrue((cwd / "oracle").read_text().endswith("DONE\nDONE\n"))
                symbols = subprocess.check_output(["nm", binary], text=True)
                names = {probe for probe, _, _ in checks.values()}
                addresses = {line.split()[0] for line in symbols.splitlines()
                             if line.split() and line.split()[-1] in names}
                self.assertEqual(len(addresses), len(names), row["name"])
            values = {expr: value for _, expr, value in expected[0].values()}
            self.assertEqual(values["p->i64"], "-9223372036854775808")
            self.assertEqual(values["p->u64"], "18446744073709551615")
            self.assertEqual(values["p->i16 % 17"], "-9")
            values = {expr: value for _, expr, value in expected[2].values()}
            self.assertEqual(values["p->i64"], "9223372036854775807")
            self.assertEqual(values["p->u64"], "0")

    def test_oracle_rejects_missing_barrier_empty_and_malformed_records(self):
        for text in ("", "p\tx\t0\n", "READY\n", "bad\nREADY\n"):
            with self.assertRaises(ValueError):
                matrix.parse_oracle(text)

    def test_release_checks_are_scoped_to_observed_ids(self):
        with patch.object(subprocess, "check_output", return_value=b'[{"id":7}]'):
            soak.check_released({"prog": {8}})
            with patch.object(soak.time, "monotonic", side_effect=[0, 6]):
                with self.assertRaisesRegex(RuntimeError, "still present"):
                    soak.check_released({"prog": {7}})


if __name__ == "__main__":
    unittest.main()
