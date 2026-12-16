#!/usr/bin/env python3
"""Tests for password_generator.py (stdlib unittest, no third-party deps).

Run:  python3 -m unittest test_password_generator -v
"""

import io
import json
import math
import os
import re
import stat
import string
import subprocess
import sys
import tempfile
import unittest
from contextlib import redirect_stdout, redirect_stderr

import password_generator as pg


def _write_wordlist(content: str) -> str:
    fd, path = tempfile.mkstemp(suffix=".txt")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(content)
    return path


class TestCustomWordlist(unittest.TestCase):
    def test_load_skips_blanks_and_comments_and_dedupes(self):
        path = _write_wordlist(
            "# a comment\n\n  apple  \nbanana\n# another\napple\ncherry\n"
        )
        try:
            self.assertEqual(pg.load_wordlist(path),
                             ["apple", "banana", "cherry"])
        finally:
            os.unlink(path)

    def test_load_missing_file(self):
        with self.assertRaisesRegex(ValueError, "not found"):
            pg.load_wordlist("/nonexistent/no-such-wordlist.txt")

    def test_load_directory(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, "directory"):
                pg.load_wordlist(d)

    def test_load_empty_file(self):
        path = _write_wordlist("")
        try:
            with self.assertRaisesRegex(ValueError, "no usable words"):
                pg.load_wordlist(path)
        finally:
            os.unlink(path)

    def test_load_only_comments(self):
        path = _write_wordlist("# nothing here\n\n   \n# nope\n")
        try:
            with self.assertRaisesRegex(ValueError, "no usable words"):
                pg.load_wordlist(path)
        finally:
            os.unlink(path)

    def test_load_line_with_whitespace_rejected(self):
        path = _write_wordlist("apple\ntwo words\nbanana\n")
        try:
            with self.assertRaisesRegex(ValueError, "line 2"):
                pg.load_wordlist(path)
        finally:
            os.unlink(path)

    def test_load_non_utf8_rejected(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(b"apple\n\xff\xfe\nbanana\n")
            with self.assertRaisesRegex(ValueError, "not valid UTF-8"):
                pg.load_wordlist(path)
        finally:
            os.unlink(path)

    def test_passphrase_uses_only_custom_words(self):
        words = ["red", "green", "blue"]
        for _ in range(50):
            phrase = pg.generate_passphrase(4, "-", words)
            self.assertEqual(len(phrase.split("-")), 4)
            for w in phrase.split("-"):
                self.assertIn(w, words)

    def test_passphrase_entropy_uses_custom_list_size(self):
        # 8 words -> 3 bits/word; 4 words -> 12 bits total.
        self.assertAlmostEqual(
            pg.entropy_bits(8, 4), 4 * 3.0, places=9)

    def test_example_wordlist_loads(self):
        here = os.path.dirname(os.path.abspath(__file__))
        words = pg.load_wordlist(os.path.join(here, "example-wordlist.txt"))
        self.assertEqual(len(words), 24)
        self.assertEqual(len(set(words)), 24)


class TestCliWordlist(unittest.TestCase):
    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_cli_custom_wordlist(self):
        path = _write_wordlist("alpha\nbeta\ngamma\ndelta\n")
        try:
            code, out, err = self._run_cli(
                ["--passphrase", "--words", "3", "--wordlist", path])
            self.assertEqual(code, 0)
            words = out.strip().split("-")
            self.assertEqual(len(words), 3)
            for w in words:
                self.assertIn(w, ["alpha", "beta", "gamma", "delta"])
            self.assertIn("custom wordlist", err)
            self.assertIn("4 words", err)
        finally:
            os.unlink(path)

    def test_cli_wordlist_requires_passphrase(self):
        code, _, err = self._run_cli(["--wordlist", "example-wordlist.txt"])
        self.assertEqual(code, 2)
        self.assertIn("--wordlist requires --passphrase", err)

    def test_cli_wordlist_missing_file(self):
        code, _, err = self._run_cli(
            ["--passphrase", "--wordlist", "no-such-file.txt"])
        self.assertEqual(code, 2)
        self.assertIn("wordlist file not found", err)

    def test_cli_wordlist_empty_file(self):
        path = _write_wordlist("\n# only comments\n")
        try:
            code, _, err = self._run_cli(
                ["--passphrase", "--wordlist", path])
            self.assertEqual(code, 2)
            self.assertIn("no usable words", err)
        finally:
            os.unlink(path)


class TestPronounceableFix(unittest.TestCase):
    """Regression: --pronounceable must honour --no-lowercase/--no-uppercase.

    Bug (v1.1.0): with both letter cases disabled, generate_pronounceable()
    still emitted capitalized syllables — the flags were silently ignored.
    """

    def test_both_cases_disabled_raises(self):
        with self.assertRaisesRegex(ValueError, "need lowercase or uppercase"):
            pg.generate_pronounceable(16, lowercase=False, uppercase=False)

    def test_cli_both_cases_disabled_clean_error(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(["--pronounceable", "--no-lowercase",
                                "--no-uppercase", "--length", "16"])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, 2)
        self.assertIn("--pronounceable needs letters", err.getvalue())
        self.assertEqual(out.getvalue(), "")  # no password printed

    def test_uppercase_only_has_no_lowercase(self):
        for _ in range(20):
            pw, _ = pg.generate_pronounceable(
                16, lowercase=False, uppercase=True,
                digits=False, symbols=False)
            self.assertEqual(len(pw), 16)
            self.assertFalse(any(c.islower() for c in pw))

    def test_lowercase_only_has_no_uppercase(self):
        for _ in range(20):
            pw, _ = pg.generate_pronounceable(
                16, lowercase=True, uppercase=False,
                digits=False, symbols=False)
            self.assertEqual(len(pw), 16)
            self.assertFalse(any(c.isupper() for c in pw))


class TestCountBatch(unittest.TestCase):
    """--count batch mode (v1.3.0): N passwords/passphrases at once.

    The flag itself landed earlier, but batch output was only covered by
    a bounds test (0/101 rejected); nothing verified N lines actually
    come out. These tests pin the batch behaviour down.
    """

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_count_prints_n_passwords(self):
        code, out, _ = self._run_cli(
            ["--length", "12", "--count", "5", "--quiet"])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 5)
        for line in lines:
            self.assertEqual(len(line), 12)
        self.assertEqual(len(set(lines)), 5)  # all distinct

    def test_count_default_is_one(self):
        code, out, _ = self._run_cli(["--length", "12", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 1)

    def test_count_passphrase(self):
        code, out, _ = self._run_cli(
            ["--passphrase", "--words", "3", "--count", "3", "--quiet"])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertEqual(len(line.split("-")), 3)

    def test_count_pronounceable(self):
        code, out, err = self._run_cli(
            ["--pronounceable", "--length", "16", "--count", "3",
             "--no-symbols", "--no-digits"])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertEqual(len(line), 16)
        # Batch meter describes the whole batch, not one password.
        self.assertIn("weakest", err)

    def test_count_meter_on_stderr(self):
        code, out, err = self._run_cli(["--length", "16", "--count", "3"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 3)
        self.assertIn("bits of entropy", err)

    def test_pronounceable_batch_meter_reports_weakest(self):
        """Regression: the meter used to print only the LAST password's
        bits. With stubbed entropies 50/30/40 it must report ~30."""
        real = pg.generate_pronounceable
        bits_iter = iter([50.0, 30.0, 40.0])
        try:
            pg.generate_pronounceable = lambda *a, **k: ("x" * 16, next(bits_iter))
            code, out, err = self._run_cli(
                ["--pronounceable", "--length", "16", "--count", "3"])
        finally:
            pg.generate_pronounceable = real
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 3)
        self.assertIn("~30 bits", err)


class TestStrengthLabel(unittest.TestCase):
    """Strength label (v1.4.0): WEAK / OK / STRONG next to the meter."""

    def test_label_thresholds(self):
        self.assertEqual(pg.strength_label(0), "WEAK")
        self.assertEqual(pg.strength_label(35.9), "WEAK")
        self.assertEqual(pg.strength_label(36), "OK")
        self.assertEqual(pg.strength_label(79.9), "OK")
        self.assertEqual(pg.strength_label(80), "STRONG")
        self.assertEqual(pg.strength_label(200), "STRONG")

    def test_label_matches_rating_tiers(self):
        # Very weak (20) -> WEAK; Fair (50) and Strong (70) -> OK;
        # Very strong (100) -> STRONG.
        self.assertEqual(pg.strength_label(20), "WEAK")
        self.assertEqual(pg.strength_label(50), "OK")
        self.assertEqual(pg.strength_label(70), "OK")
        self.assertEqual(pg.strength_label(100), "STRONG")

    def test_meter_line_carries_label(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            code = pg.main(["--length", "16"])
        self.assertEqual(code, 0)
        self.assertRegex(err.getvalue(), r"\[(WEAK|OK|STRONG)\]")

    def test_meter_follows_passwords_in_merged_output(self):
        # Regression: with stdout+stderr merged (2>&1 / one log file),
        # the meter used to print BEFORE the passwords because stdout
        # is block-buffered when piped. It must come after them.
        proc = subprocess.run(
            [sys.executable, "password_generator.py",
             "--length", "16", "--count", "3"],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True,
            cwd=os.path.dirname(os.path.abspath(__file__)))
        self.assertEqual(proc.returncode, 0)
        lines = proc.stdout.splitlines()
        self.assertEqual(len(lines), 4)
        self.assertTrue(lines[-1].startswith("#"))
        for line in lines[:-1]:
            self.assertEqual(len(line), 16)


class TestRegression(unittest.TestCase):
    def test_default_password_has_all_classes(self):
        pool, groups = pg.build_charset(lowercase=True, uppercase=True,
                                        digits=True, symbols=True)
        for _ in range(50):
            pw = pg.generate_password(16, pool, groups)
            self.assertEqual(len(pw), 16)
            self.assertTrue(any(c in string.ascii_lowercase for c in pw))
            self.assertTrue(any(c in string.ascii_uppercase for c in pw))
            self.assertTrue(any(c in string.digits for c in pw))
            self.assertTrue(any(c in string.punctuation for c in pw))

    def test_passphrase_rejects_length(self):
        # --passphrase --length 0 used to be silently ignored (the
        # passphrase branch returned before --length was validated);
        # since v1.7.0 it is rejected like --length with --pattern.
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(["--passphrase", "--length", "0", "--quiet"])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, 2)
        self.assertIn("--length does not apply with --passphrase",
                      err.getvalue())
        self.assertEqual(out.getvalue(), "")

    def test_empty_pool_rejected(self):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(["--no-lowercase", "--no-uppercase",
                                "--no-digits", "--no-symbols"])
            except SystemExit as exc:
                code = exc.code
        self.assertEqual(code, 2)
        self.assertIn("no character sets enabled", err.getvalue())

    def test_count_bounds(self):
        for bad in ("0", "101"):
            out, err = io.StringIO(), io.StringIO()
            with redirect_stdout(out), redirect_stderr(err):
                try:
                    code = pg.main(["--count", bad])
                except SystemExit as exc:
                    code = exc.code
            self.assertEqual(code, 2)

    def test_entropy_basics(self):
        self.assertEqual(pg.entropy_bits(94, 16), 16 * pg.entropy_bits(94, 1))
        self.assertEqual(pg.entropy_bits(1, 10), 0.0)
        self.assertEqual(pg.entropy_bits(0, 10), 0.0)
        self.assertEqual(pg.entropy_bits(94, 0), 0.0)

    def test_wordlist_deduped_size_used_for_entropy(self):
        # Built-in list is deduplicated at import; entropy must use the
        # deduplicated size, never the raw count.
        self.assertEqual(len(pg.WORDLIST), len(set(pg.WORDLIST)))


class TestNoAmbiguous(unittest.TestCase):
    """--no-ambiguous (v1.5.0): drop look-alike chars from passwords."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_charset_excludes_lookalikes(self):
        pool, groups = pg.build_charset(
            lowercase=True, uppercase=True, digits=True, symbols=True,
            exclude_ambiguous=True)
        self.assertEqual(len(pool), 25 + 24 + 8 + 31)  # 88
        for ch in pg.AMBIGUOUS_CHARS:
            self.assertNotIn(ch, pool)
            for group in groups:
                self.assertNotIn(ch, group)

    def test_generated_passwords_have_no_lookalikes(self):
        pool, groups = pg.build_charset(
            lowercase=True, uppercase=True, digits=True, symbols=True,
            exclude_ambiguous=True)
        for _ in range(200):
            pw = pg.generate_password(16, pool, groups)
            self.assertFalse(any(c in pg.AMBIGUOUS_CHARS for c in pw))

    def test_cli_flag_and_meter(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--no-ambiguous"])
        self.assertEqual(code, 0)
        pw = out.strip()
        self.assertEqual(len(pw), 16)
        self.assertFalse(any(c in pg.AMBIGUOUS_CHARS for c in pw))
        self.assertIn("88-char pool", err)
        self.assertIn("ambiguous characters excluded", err)

    def test_rejected_with_passphrase_and_pronounceable(self):
        for mode in (["--passphrase"], ["--pronounceable"]):
            code, out, err = self._run_cli(mode + ["--no-ambiguous"])
            self.assertEqual(code, 2)
            self.assertIn("--no-ambiguous only applies to random passwords",
                          err)
            self.assertEqual(out, "")


class TestIgnoredFlagsRejected(unittest.TestCase):
    """--words/--separator outside --passphrase used to be silently
    ignored (v1.5.0 fix): the flag is now rejected with a clean error."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_separator_rejected_without_passphrase(self):
        code, out, err = self._run_cli(["--separator", "_", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("--separator only apply with --passphrase", err)
        self.assertEqual(out, "")

    def test_words_rejected_without_passphrase(self):
        code, out, err = self._run_cli(["--words", "5", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("--words only apply with --passphrase", err)
        self.assertEqual(out, "")

    def test_passphrase_defaults_unchanged(self):
        # Defaults survive the change: 4 words joined by '-'.
        code, out, err = self._run_cli(["--passphrase", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().split("-")), 4)


class TestPattern(unittest.TestCase):
    """--pattern custom templates (v1.6.0)."""

    VOWELS_LOWER = set("aeiou")
    VOWELS_UPPER = set("AEIOU")

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_each_placeholder_draws_from_its_set(self):
        for _ in range(200):
            pw, _ = pg.generate_pattern("CcvVnsx*")
            self.assertTrue(pw[0] in string.ascii_uppercase)
            self.assertTrue(pw[1] in string.ascii_lowercase)
            self.assertTrue(pw[2] in self.VOWELS_LOWER)
            self.assertTrue(pw[3] in self.VOWELS_UPPER)
            self.assertTrue(pw[4] in string.digits)
            self.assertTrue(pw[5] in string.punctuation)
            self.assertTrue(pw[6] in string.ascii_letters)
            self.assertTrue(pw[7] in string.printable.strip())

    def test_literals_pass_through(self):
        pw, bits = pg.generate_pattern("ab-12_!")
        self.assertEqual(pw, "ab-12_!")
        self.assertEqual(bits, 0.0)

    def test_shape_of_typical_template(self):
        for _ in range(50):
            pw, _ = pg.generate_pattern("Cvcv-nnnn")
            self.assertRegex(pw, r"^[A-Z][aeiou][a-z][aeiou]-\d{4}$")

    def test_backslash_escapes_placeholder(self):
        for _ in range(20):
            pw, _ = pg.generate_pattern(r"C\C-n")
            self.assertEqual(pw[1], "C")  # literal C, not a placeholder
            self.assertTrue(pw[0] in string.ascii_uppercase)
            self.assertEqual(pw[2], "-")
            self.assertTrue(pw[3] in string.digits)
        pw, _ = pg.generate_pattern(r"a\\b")
        self.assertEqual(pw, r"a\b")

    def test_disabled_set_rejected(self):
        with self.assertRaisesRegex(ValueError, "needs digits"):
            pg.generate_pattern("nnn", digits=False)
        with self.assertRaisesRegex(ValueError, "needs uppercase"):
            pg.generate_pattern("CCC", uppercase=False)
        with self.assertRaisesRegex(ValueError, "needs symbols"):
            pg.generate_pattern("sss", symbols=False)
        with self.assertRaisesRegex(ValueError, "needs lowercase"):
            pg.generate_pattern("v", lowercase=False)
        with self.assertRaisesRegex(ValueError, "needs letters"):
            pg.generate_pattern("xxx", lowercase=False, uppercase=False)
        with self.assertRaisesRegex(ValueError, "all character sets"):
            pg.generate_pattern("*", lowercase=False, uppercase=False,
                                digits=False, symbols=False)

    def test_no_ambiguous_strips_placeholder_sets(self):
        for _ in range(200):
            pw, _ = pg.generate_pattern("CcVvnsx*", exclude_ambiguous=True)
            self.assertFalse(any(c in pg.AMBIGUOUS_CHARS for c in pw))
        # Uppercase vowels lose I and O, leaving only A, E, U.
        seen = {pg.generate_pattern("V", exclude_ambiguous=True)[0]
                for _ in range(100)}
        self.assertTrue(seen <= set("AEU"))
        self.assertEqual(seen, set("AEU"))

    def test_entropy_sums_placeholder_bits(self):
        _, bits = pg.generate_pattern("nn")
        self.assertAlmostEqual(bits, 2 * math.log2(10), places=9)
        _, bits = pg.generate_pattern("C")
        self.assertAlmostEqual(bits, math.log2(26), places=9)
        _, bits = pg.generate_pattern("x")
        self.assertAlmostEqual(bits, math.log2(52), places=9)
        _, bits = pg.generate_pattern("ab")
        self.assertEqual(bits, 0.0)

    def test_empty_and_too_long_rejected(self):
        with self.assertRaisesRegex(ValueError, "must not be empty"):
            pg.generate_pattern("")
        with self.assertRaisesRegex(ValueError, "too long"):
            pg.generate_pattern("n" * 257)

    def test_cli_pattern_and_meter(self):
        code, out, err = self._run_cli(["--pattern", "Cvcv-nnnn"])
        self.assertEqual(code, 0)
        self.assertRegex(out.strip(), r"^[A-Z][aeiou][a-z][aeiou]-\d{4}$")
        self.assertIn("pattern password", err)
        self.assertIn("template 'Cvcv-nnnn'", err)
        self.assertIn("(length 9)", err)

    def test_cli_pattern_count(self):
        code, out, _ = self._run_cli(
            ["--pattern", "nn", "--count", "3", "--quiet"])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 3)
        for line in lines:
            self.assertRegex(line, r"^\d\d$")

    def test_cli_pattern_rejects_length(self):
        code, out, err = self._run_cli(
            ["--pattern", "Cvcv", "--length", "12"])
        self.assertEqual(code, 2)
        self.assertIn("--length does not apply with --pattern", err)
        self.assertEqual(out, "")

    def test_cli_pattern_rejects_disabled_placeholder(self):
        code, out, err = self._run_cli(
            ["--pattern", "nnn", "--no-digits"])
        self.assertEqual(code, 2)
        self.assertIn("needs digits", err)
        self.assertEqual(out, "")  # no partial output

    def test_cli_pattern_mutually_exclusive_with_other_modes(self):
        for mode in (["--passphrase"], ["--pronounceable"]):
            with self.assertRaises(SystemExit) as ctx:
                pg.parse_args(mode + ["--pattern", "Cvcv"])
            self.assertEqual(ctx.exception.code, 2)


class TestPronounceableEntropyCap(unittest.TestCase):
    """Regression (v1.6.0): the pronounceable entropy cap counted
    digits/symbols even when no digit/symbol was inserted.

    Bug: for tiny lengths the digit/symbol extras are dropped (at least
    one syllable character is always kept), so a 1-char password is
    just one letter — but the cap was length * log2(94) and the meter
    claimed ~6.55 bits instead of the true max log2(52) ~5.70. Same
    overstatement at length 2 (only the digit is inserted: cap must be
    2 * log2(62), not 2 * log2(94)).
    """

    def test_length_1_bits_capped_at_one_letter(self):
        for _ in range(50):
            pw, bits = pg.generate_pronounceable(1)
            self.assertEqual(len(pw), 1)
            self.assertTrue(pw in string.ascii_letters)
            self.assertLessEqual(bits, math.log2(52) + 1e-9)

    def test_length_2_bits_capped_at_letters_plus_digit(self):
        for _ in range(50):
            pw, bits = pg.generate_pronounceable(2)
            self.assertEqual(len(pw), 2)
            self.assertLessEqual(bits, 2 * math.log2(62) + 1e-9)

    def test_length_3_bits_capped_at_full_alphabet(self):
        for _ in range(50):
            pw, bits = pg.generate_pronounceable(3)
            self.assertEqual(len(pw), 3)
            self.assertLessEqual(bits, 3 * math.log2(94) + 1e-9)

    def test_letters_only_cap_is_letters_only(self):
        for _ in range(50):
            _, bits = pg.generate_pronounceable(
                5, digits=False, symbols=False)
            self.assertLessEqual(bits, 5 * math.log2(52) + 1e-9)


class TestExcludeChars(unittest.TestCase):
    """--exclude-chars (v1.7.0): exclude exactly the given characters
    from random passwords and --pattern placeholder sets."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_charset_excludes_given_chars(self):
        pool, _ = pg.build_charset(
            lowercase=True, uppercase=True, digits=True, symbols=True,
            exclude_chars="{}[]()")
        self.assertFalse(set(pool) & set("{}[]()"))
        self.assertEqual(len(pool), 94 - 6)

    def test_charset_combines_with_no_ambiguous(self):
        pool, _ = pg.build_charset(
            lowercase=True, uppercase=True, digits=True, symbols=True,
            exclude_ambiguous=True, exclude_chars="{}")
        self.assertFalse(set(pool) & set(pg.AMBIGUOUS_CHARS + "{}"))

    def test_charset_empty_group_raises(self):
        with self.assertRaisesRegex(ValueError, "leaves a character set empty"):
            pg.build_charset(lowercase=False, uppercase=False,
                             digits=True, symbols=False,
                             exclude_chars="0123456789")

    def test_generated_passwords_have_no_excluded_chars(self):
        for _ in range(200):
            pool, groups = pg.build_charset(
                lowercase=True, uppercase=True, digits=True, symbols=True,
                exclude_chars="aZ9!")
            pw = pg.generate_password(24, pool, groups)
            self.assertFalse(set(pw) & set("aZ9!"))

    def test_pattern_placeholders_exclude_chars(self):
        for _ in range(200):
            pw, _ = pg.generate_pattern("CcVvnsx*", exclude_chars="aA1!")
            self.assertFalse(set(pw) & set("aA1!"))
        _, bits = pg.generate_pattern("nn", exclude_chars="01234567")
        self.assertAlmostEqual(bits, 2 * math.log2(2), places=9)

    def test_cli_exclude_chars(self):
        code, out, err = self._run_cli(
            ["--length", "32", "--exclude-chars", "xyz", "--quiet"])
        self.assertEqual(code, 0)
        self.assertFalse(set(out.strip()) & set("xyz"))
        code, out, err = self._run_cli(
            ["--length", "16", "--exclude-chars", "{}"])
        self.assertEqual(code, 0)
        self.assertIn("excluded '{}'", err)

    def test_cli_exclude_chars_empty_set_is_clean_error(self):
        code, out, err = self._run_cli(
            ["--no-lowercase", "--no-uppercase", "--no-symbols",
             "--exclude-chars", "0123456789"])
        self.assertEqual(code, 2)
        self.assertIn("leaves a character set empty", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_cli_exclude_chars_rejected_with_passphrase_and_pronounceable(self):
        for mode in (["--passphrase"], ["--pronounceable"]):
            code, out, err = self._run_cli(
                mode + ["--exclude-chars", "x"])
            self.assertEqual(code, 2)
            self.assertIn("--exclude-chars only applies to random passwords",
                          err)
            self.assertEqual(out, "")

    def test_cli_pattern_with_exclude_chars(self):
        code, out, err = self._run_cli(
            ["--pattern", "nnnn", "--exclude-chars", "012345678",
             "--quiet"])
        self.assertEqual(code, 0)
        # Only "9" survives in the digit set, so all four draws are 9.
        self.assertEqual(out.strip(), "9999")


class TestLengthWithPassphraseRejected(unittest.TestCase):
    """--length with --passphrase used to be silently ignored: the
    passphrase branch returned before --length was ever validated, so
    `--passphrase --length 24` printed a 4-word passphrase and the user
    never learned the flag did nothing (v1.7.0 fix)."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_length_rejected_with_passphrase(self):
        for length in ("0", "16", "24", "257"):
            code, out, err = self._run_cli(
                ["--passphrase", "--length", length])
            self.assertEqual(code, 2, msg=length)
            self.assertIn("--length does not apply with --passphrase", err)
            self.assertEqual(out, "")

    def test_passphrase_without_length_still_works(self):
        code, out, err = self._run_cli(["--passphrase", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().split("-")), 4)


class TestNoRepeat(unittest.TestCase):
    """--no-repeat (v1.8.0): no character appears twice in a random password."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def _pool_groups(self):
        return pg.build_charset(lowercase=True, uppercase=True,
                                digits=True, symbols=True)

    def test_no_repeat_passwords_have_unique_chars(self):
        for _ in range(200):
            pool, groups = self._pool_groups()
            pw = pg.generate_password(32, pool, groups, no_repeat=True)
            self.assertEqual(len(pw), 32)
            self.assertEqual(len(set(pw)), 32)

    def test_no_repeat_keeps_one_per_group(self):
        # The one-per-group guarantee still holds with sampling.
        for _ in range(200):
            pool, groups = self._pool_groups()
            pw = pg.generate_password(16, pool, groups, no_repeat=True)
            for group in groups:
                self.assertTrue(any(c in group for c in pw),
                                f"no char from group in {pw!r}")

    def test_no_repeat_shorter_than_group_count(self):
        # Too short to cover every group: a pure sample, still unique.
        for _ in range(100):
            pool, groups = self._pool_groups()
            pw = pg.generate_password(2, pool, groups, no_repeat=True)
            self.assertEqual(len(pw), 2)
            self.assertEqual(len(set(pw)), 2)

    def test_no_repeat_full_pool_uses_every_char_once(self):
        pool, groups = pg.build_charset(
            lowercase=False, uppercase=False, digits=True, symbols=False)
        pw = pg.generate_password(10, pool, groups, no_repeat=True)
        self.assertEqual(sorted(pw), sorted(pool))

    def test_no_repeat_entropy_is_permutation_sum(self):
        self.assertAlmostEqual(
            pg.entropy_bits_no_repeat(10, 3), math.log2(10 * 9 * 8),
            places=9)
        self.assertAlmostEqual(
            pg.entropy_bits_no_repeat(94, 1), math.log2(94), places=9)
        self.assertLess(pg.entropy_bits_no_repeat(94, 16),
                        pg.entropy_bits(94, 16))

    def test_cli_no_repeat(self):
        code, out, err = self._run_cli(
            ["--length", "24", "--no-repeat", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip()), 24)
        self.assertEqual(len(set(out.strip())), 24)
        code, out, err = self._run_cli(["--length", "16", "--no-repeat"])
        self.assertEqual(code, 0)
        self.assertIn("no repeated characters", err)

    def test_cli_no_repeat_too_long_is_clean_error(self):
        # Lowercase-only pool is 26 chars; 27 draws cannot be unique.
        code, out, err = self._run_cli(
            ["--no-uppercase", "--no-digits", "--no-symbols",
             "--length", "27", "--no-repeat"])
        self.assertEqual(code, 2)
        self.assertIn("--no-repeat needs --length no larger than the "
                      "character pool (26 characters", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_cli_no_repeat_rejected_with_other_modes(self):
        for mode in (["--passphrase"], ["--pronounceable"],
                     ["--pattern", "Cvcv"]):
            code, out, err = self._run_cli(mode + ["--no-repeat"])
            self.assertEqual(code, 2)
            self.assertIn("--no-repeat only applies to random passwords",
                          err)
            self.assertEqual(out, "")


class TestPatternExcludedGroup(unittest.TestCase):
    """generate_pattern with an excluded group (v1.8.0 fix): a pattern
    that never draws from a group must not fail because that group was
    excluded, and a placeholder whose set was emptied by exclusion
    must say so instead of blaming the --no-* flag."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_pattern_ignores_excluded_unused_group(self):
        # Letters-only pattern with all digits excluded: used to fail
        # in build_charset before a single character was drawn.
        for _ in range(50):
            pw, _ = pg.generate_pattern("Cccc",
                                        exclude_chars="0123456789")
            self.assertEqual(len(pw), 4)
            self.assertTrue(pw[0].isupper() and pw[1:].islower())
        code, out, err = self._run_cli(
            ["--pattern", "Cccc", "--exclude-chars", "0123456789",
             "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip()), 4)

    def test_star_pool_ignores_excluded_group(self):
        # "*" draws from the surviving groups only.
        for _ in range(100):
            pw, _ = pg.generate_pattern("****",
                                        exclude_chars="0123456789")
            self.assertEqual(len(pw), 4)
            self.assertFalse(set(pw) & set("0123456789"))

    def test_pattern_placeholder_emptied_by_exclusion_names_it(self):
        with self.assertRaisesRegex(
                ValueError, "every character in that set was excluded"):
            pg.generate_pattern("nnnn", exclude_chars="0123456789")
        code, out, err = self._run_cli(
            ["--pattern", "nnnn", "--exclude-chars", "0123456789"])
        self.assertEqual(code, 2)
        self.assertIn("every character in that set was excluded", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_pattern_disabled_placeholder_message_unchanged(self):
        with self.assertRaisesRegex(ValueError, "needs digits"):
            pg.generate_pattern("nnnn", digits=False)


class TestSave(unittest.TestCase):
    """--save FILE (v1.9.0): append each generated password to a file,
    one per line; a new file is created with mode 0600."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def _tmp_path(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        os.unlink(path)  # must not exist yet, so --save creates it
        return path

    def _read_lines(self, path):
        with open(path, encoding="utf-8") as f:
            return f.read().splitlines()

    def test_save_creates_file_mode_0600(self):
        path = self._tmp_path()
        try:
            code, out, err = self._run_cli(
                ["--length", "16", "--save", path, "--quiet"])
            self.assertEqual(code, 0)
            self.assertEqual(self._read_lines(path), [out.strip()])
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_save_note_on_stderr_not_stdout(self):
        path = self._tmp_path()
        try:
            code, out, err = self._run_cli(
                ["--length", "16", "--count", "3", "--save", path])
            self.assertEqual(code, 0)
            self.assertEqual(len(out.splitlines()), 3)
            self.assertIn(f"Saved 3 password(s) to {path}", err)
            self.assertNotIn("Saved", out)
            self.assertIn("bits of entropy", err)  # meter still printed
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_save_note_printed_with_quiet(self):
        # --quiet suppresses the meter, not the save confirmation.
        path = self._tmp_path()
        try:
            code, out, err = self._run_cli(
                ["--length", "16", "--save", path, "--quiet"])
            self.assertEqual(code, 0)
            self.assertIn(f"Saved 1 password(s) to {path}", err)
            self.assertNotIn("bits of entropy", err)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_save_appends_and_preserves_existing_content(self):
        path = self._tmp_path()
        try:
            with open(path, "w", encoding="utf-8") as f:
                f.write("old-password-1\nold-password-2\n")
            os.chmod(path, 0o644)
            code, out, err = self._run_cli(
                ["--length", "12", "--count", "2", "--save", path,
                 "--quiet"])
            self.assertEqual(code, 0)
            lines = self._read_lines(path)
            self.assertEqual(lines[:2], ["old-password-1", "old-password-2"])
            self.assertEqual(lines[2:], out.splitlines())
            self.assertEqual(len(lines), 4)
            # An existing file keeps its own mode (only new files get 0600).
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_save_composes_with_count_passphrase_pronounceable_pattern(self):
        cases = [
            ["--length", "12", "--count", "3"],
            ["--passphrase", "--words", "3", "--count", "2"],
            ["--pronounceable", "--length", "16", "--count", "2",
             "--no-symbols", "--no-digits"],
            ["--pattern", "Cvcv-nnnn", "--count", "2"],
        ]
        for extra in cases:
            path = self._tmp_path()
            try:
                code, out, err = self._run_cli(
                    extra + ["--save", path, "--quiet"])
                self.assertEqual(code, 0, msg=extra)
                self.assertEqual(self._read_lines(path),
                                 out.splitlines(), msg=extra)
                self.assertIn("Saved", err, msg=extra)
            finally:
                if os.path.exists(path):
                    os.unlink(path)

    def test_save_to_directory_is_clean_error(self):
        with tempfile.TemporaryDirectory() as d:
            code, out, err = self._run_cli(
                ["--length", "16", "--save", d, "--quiet"])
            self.assertEqual(code, 2)
            self.assertIn("directory", err)
            self.assertNotIn("Traceback", err)
            self.assertEqual(out, "")  # nothing generated or printed
            # No file was created inside the directory.
            self.assertEqual(os.listdir(d), [])

    def test_save_missing_parent_is_clean_error(self):
        bad = os.path.join(tempfile.gettempdir(),
                           "no-such-dir-xyz", "pw.txt")
        code, out, err = self._run_cli(
            ["--length", "16", "--save", bad, "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("cannot open --save file", err)
        self.assertNotIn("Traceback", err)

    def test_save_passwords_helper_rejects_directory(self):
        with tempfile.TemporaryDirectory() as d:
            with self.assertRaisesRegex(ValueError, "directory"):
                pg.save_passwords(["secret"], d)


class TestLineBreaksRejected(unittest.TestCase):
    """Regression (v1.9.0): line breaks in user-supplied literal text
    broke the one-password-per-line contract — a pattern literal
    newline printed one password as two lines, and a newline
    separator split one passphrase across several lines, so a reader
    (or --save) saw phantom extra passwords."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_pattern_with_newline_rejected(self):
        with self.assertRaisesRegex(ValueError, "line breaks"):
            pg.generate_pattern("nn\nnn")
        code, out, err = self._run_cli(
            ["--pattern", "nn\nnn", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("line breaks", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_pattern_with_carriage_return_rejected(self):
        with self.assertRaisesRegex(ValueError, "line breaks"):
            pg.generate_pattern("nn\rnn")
        code, out, err = self._run_cli(
            ["--pattern", "nn\rnn", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("line breaks", err)
        self.assertEqual(out, "")

    def test_separator_with_newline_rejected(self):
        code, out, err = self._run_cli(
            ["--passphrase", "--words", "3", "--separator", "a\nb",
             "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("--separator must not contain line breaks", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_separator_with_carriage_return_rejected(self):
        code, out, err = self._run_cli(
            ["--passphrase", "--words", "3", "--separator", "a\rb",
             "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("--separator must not contain line breaks", err)
        self.assertEqual(out, "")

    def test_pattern_without_line_breaks_still_works(self):
        code, out, err = self._run_cli(
            ["--pattern", "Cvcv-nnnn", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 1)

    def test_separator_without_line_breaks_still_works(self):
        code, out, err = self._run_cli(
            ["--passphrase", "--words", "3", "--separator", "_", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 1)
        self.assertEqual(len(out.strip().split("_")), 3)


class TestExcludePattern(unittest.TestCase):
    """--exclude-pattern REGEX (v1.10.0): reject generated passwords
    the regex matches and regenerate, up to --max-tries attempts."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_compile_none_returns_none(self):
        self.assertIsNone(pg.compile_exclude_pattern(None))

    def test_compile_valid_regex_searches_anywhere(self):
        pat = pg.compile_exclude_pattern(r"admin|\d{4}")
        self.assertTrue(pat.search("xxadminxx"))
        self.assertTrue(pat.search("a1234b"))
        self.assertFalse(pat.search("clean"))

    def test_compile_invalid_regex_raises(self):
        with self.assertRaisesRegex(ValueError,
                                    "not a valid regular expression"):
            pg.compile_exclude_pattern("[")

    def test_generate_excluding_returns_first_non_match(self):
        draws = iter(["bad1", "bad2", "good"])
        got = pg.generate_excluding(lambda: next(draws),
                                    re.compile("bad"), 10)
        self.assertEqual(got, "good")

    def test_generate_excluding_no_pattern_is_single_draw(self):
        calls = []
        got = pg.generate_excluding(
            lambda: calls.append(1) or "x", None, 5)
        self.assertEqual(got, "x")
        self.assertEqual(len(calls), 1)

    def test_generate_excluding_uses_text_of_for_tuples(self):
        draws = iter([("bad", 1.0), ("good", 2.0)])
        got = pg.generate_excluding(
            lambda: next(draws), re.compile("bad"), 10,
            text_of=lambda pair: pair[0])
        self.assertEqual(got, ("good", 2.0))

    def test_generate_excluding_exhaustion_raises(self):
        with self.assertRaisesRegex(ValueError, "after 3 tries"):
            pg.generate_excluding(lambda: "always-bad",
                                  re.compile("bad"), 3)

    def test_cli_random_passwords_avoid_pattern(self):
        code, out, _ = self._run_cli(
            ["--length", "16", "--count", "20", "--exclude-pattern", "0",
             "--quiet"])
        self.assertEqual(code, 0)
        lines = out.splitlines()
        self.assertEqual(len(lines), 20)
        for line in lines:
            self.assertNotIn("0", line)

    def test_cli_pattern_avoids_pattern(self):
        code, out, _ = self._run_cli(
            ["--pattern", "nnnn", "--exclude-pattern", "0",
             "--count", "10", "--quiet"])
        self.assertEqual(code, 0)
        for line in out.splitlines():
            self.assertRegex(line, r"^[1-9]{4}$")

    def test_cli_passphrase_avoids_pattern(self):
        code, out, _ = self._run_cli(
            ["--passphrase", "--words", "4", "--count", "5",
             "--exclude-pattern", "a", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 5)
        for line in out.splitlines():
            self.assertNotIn("a", line)

    def test_cli_pronounceable_avoids_pattern(self):
        code, out, _ = self._run_cli(
            ["--pronounceable", "--length", "16", "--count", "5",
             "--no-digits", "--no-symbols", "--exclude-pattern", "a",
             "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 5)
        for line in out.splitlines():
            self.assertNotIn("a", line)

    def test_cli_meter_notes_excluded_pattern(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--exclude-pattern", "admin"])
        self.assertEqual(code, 0)
        self.assertIn("excluded pattern 'admin'", err)

    def test_cli_invalid_regex_is_clean_error(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--exclude-pattern", "["])
        self.assertEqual(code, 2)
        self.assertIn("not a valid regular expression", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_cli_max_tries_without_pattern_rejected(self):
        code, out, err = self._run_cli(["--max-tries", "5", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("--max-tries only applies with --exclude-pattern",
                      err)
        self.assertEqual(out, "")

    def test_cli_max_tries_bounds(self):
        for bad in ("0", "10001"):
            code, out, err = self._run_cli(
                ["--length", "16", "--exclude-pattern", "x",
                 "--max-tries", bad])
            self.assertEqual(code, 2, msg=bad)
            self.assertIn("--max-tries must be", err)
            self.assertEqual(out, "")

    def test_cli_exhaustion_is_clean_error_with_no_partial_output(self):
        code, out, err = self._run_cli(
            ["--pattern", "n", "--exclude-pattern", ".",
             "--max-tries", "3", "--count", "5", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("after 3 tries", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_cli_exclude_pattern_composes_with_save(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        os.unlink(path)  # must not exist yet, so --save creates it
        try:
            code, out, err = self._run_cli(
                ["--pattern", "nn", "--exclude-pattern", "0",
                 "--count", "3", "--save", path, "--quiet"])
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as f:
                saved = f.read().splitlines()
            self.assertEqual(saved, out.splitlines())
            for line in saved:
                self.assertNotIn("0", line)
        finally:
            if os.path.exists(path):
                os.unlink(path)


class TestSaveBeforePrint(unittest.TestCase):
    """Regression (v1.10.0): --save used to print the password first
    and fail afterwards, so a --save target that could not be opened
    (e.g. a missing parent directory) still leaked the password on
    stdout while exiting 2 — the user saw a password they believed
    was saved, but it was not. Passwords are now saved before they
    are printed, so a save failure prints nothing."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def _bad_path(self):
        return os.path.join(tempfile.gettempdir(),
                            "no-such-dir-xyz", "pw.txt")

    def test_random_save_failure_prints_nothing(self):
        bad = self._bad_path()
        code, out, err = self._run_cli(
            ["--length", "16", "--count", "3", "--save", bad, "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("cannot open --save file", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")
        self.assertFalse(os.path.exists(bad))

    def test_passphrase_save_failure_prints_nothing(self):
        bad = self._bad_path()
        code, out, err = self._run_cli(
            ["--passphrase", "--words", "3", "--count", "2",
             "--save", bad, "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("cannot open --save file", err)
        self.assertEqual(out, "")
        self.assertFalse(os.path.exists(bad))

    def test_pattern_save_failure_prints_nothing(self):
        bad = self._bad_path()
        code, out, err = self._run_cli(
            ["--pattern", "Cvcv-nnnn", "--count", "2",
             "--save", bad, "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("cannot open --save file", err)
        self.assertEqual(out, "")
        self.assertFalse(os.path.exists(bad))

    def test_pronounceable_save_failure_prints_nothing(self):
        bad = self._bad_path()
        code, out, err = self._run_cli(
            ["--pronounceable", "--length", "16", "--count", "2",
             "--save", bad, "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("cannot open --save file", err)
        self.assertEqual(out, "")
        self.assertFalse(os.path.exists(bad))

    def test_save_success_still_prints_what_was_saved(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        os.unlink(path)  # must not exist yet, so --save creates it
        try:
            code, out, err = self._run_cli(
                ["--length", "16", "--count", "2", "--save", path,
                 "--quiet"])
            self.assertEqual(code, 0)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(f.read().splitlines(), out.splitlines())
        finally:
            if os.path.exists(path):
                os.unlink(path)


class TestJsonOutput(unittest.TestCase):
    """--json (v1.11.0): one machine-readable JSON object on stdout
    for scripting, in every mode."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_random_password_json(self):
        code, out, err = self._run_cli(["--length", "16", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["mode"], "password")
        self.assertEqual(data["count"], 1)
        (item,) = data["passwords"]
        self.assertEqual(len(item["password"]), 16)
        self.assertEqual(item["length"], 16)
        # Exact figure (v1.13.0): the one-per-class guarantee shrinks
        # the outcome space below 94**16, so this is 104.59, not the
        # 104.87 the meter used to claim.
        self.assertAlmostEqual(item["entropy_bits"], 104.59, places=9)
        self.assertEqual(item["rating"], "Very strong")
        self.assertEqual(item["strength"], "STRONG")
        # The meter is in the JSON, not repeated on stderr.
        self.assertNotIn("bits of entropy", err)

    def test_json_count_and_exclude_pattern(self):
        code, out, _ = self._run_cli(
            ["--length", "16", "--count", "5",
             "--exclude-pattern", "0", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["count"], 5)
        self.assertEqual(len(data["passwords"]), 5)
        for item in data["passwords"]:
            self.assertNotIn("0", item["password"])

    def test_json_passphrase_and_pattern(self):
        code, out, _ = self._run_cli(
            ["--passphrase", "--words", "3", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["mode"], "passphrase")
        self.assertEqual(len(data["passwords"][0]["password"]
                             .split("-")), 3)
        self.assertAlmostEqual(
            data["passwords"][0]["entropy_bits"],
            round(pg.entropy_bits(len(pg.WORDLIST), 3), 2), places=9)

        code, out, _ = self._run_cli(
            ["--pattern", "Cvcv-nnnn", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["mode"], "pattern")
        item = data["passwords"][0]
        self.assertRegex(item["password"],
                         r"^[A-Z][aeiou][a-z][aeiou]-\d{4}$")
        expected = (2 * math.log2(26) + 2 * math.log2(5)
                    + 4 * math.log2(10))
        self.assertAlmostEqual(item["entropy_bits"],
                               round(expected, 2), places=9)
        self.assertEqual(item["rating"], "Very weak")
        self.assertEqual(item["strength"], "WEAK")

    def test_json_pronounceable_bits_are_per_item(self):
        # Pronounceable draws differ, so each item carries its own
        # bits (the plain meter reports only the weakest).
        real = pg.generate_pronounceable
        bits_iter = iter([50.0, 30.0])
        try:
            pg.generate_pronounceable = \
                lambda *a, **k: ("x" * 16, next(bits_iter))
            code, out, err = self._run_cli(
                ["--pronounceable", "--length", "16", "--count", "2",
                 "--json"])
        finally:
            pg.generate_pronounceable = real
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["mode"], "pronounceable")
        self.assertEqual([i["entropy_bits"] for i in data["passwords"]],
                         [50.0, 30.0])
        self.assertEqual([i["strength"] for i in data["passwords"]],
                         ["OK", "WEAK"])
        self.assertNotIn("bits of entropy", err)

    def test_json_escapes_special_characters(self):
        # A literal quote (escaped placeholder) must survive the
        # round trip through a real JSON parser.
        code, out, _ = self._run_cli(
            ["--pattern", '\\"nn', "--json"])
        self.assertEqual(code, 0)
        password = json.loads(out)["passwords"][0]["password"]
        self.assertTrue(password.startswith('"'))
        self.assertRegex(password, r'^"\d\d$')

    def test_json_save_writes_plain_passwords(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        os.close(fd)
        os.unlink(path)  # must not exist yet, so --save creates it
        try:
            code, out, err = self._run_cli(
                ["--length", "12", "--count", "3",
                 "--save", path, "--json"])
            self.assertEqual(code, 0)
            data = json.loads(out)  # stdout still pure JSON
            with open(path, encoding="utf-8") as f:
                saved = f.read().splitlines()
            self.assertEqual(
                saved, [i["password"] for i in data["passwords"]])
            self.assertIn(f"Saved 3 password(s) to {path}", err)
        finally:
            if os.path.exists(path):
                os.unlink(path)

    def test_json_save_failure_prints_no_json(self):
        bad = os.path.join(tempfile.gettempdir(),
                           "no-such-dir-xyz", "pw.txt")
        code, out, err = self._run_cli(
            ["--length", "16", "--save", bad, "--json"])
        self.assertEqual(code, 2)
        self.assertIn("cannot open --save file", err)
        self.assertEqual(out, "")

    def test_json_quiet_conflict_is_clean_error(self):
        code, out, err = self._run_cli(["--json", "--quiet"])
        self.assertEqual(code, 2)
        self.assertIn("--json and --quiet do not combine", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_json_error_leaves_stdout_empty(self):
        # Errors stay plain text on stderr, exit 2, no partial JSON.
        code, out, err = self._run_cli(
            ["--length", "16", "--exclude-pattern", "[", "--json"])
        self.assertEqual(code, 2)
        self.assertIn("not a valid regular expression", err)
        self.assertEqual(out, "")


class TestPassphraseCharsetFlagsRejected(unittest.TestCase):
    """Regression (v1.11.0): the character-set flags were silently
    ignored with --passphrase, so `--passphrase --no-lowercase
    --no-uppercase --no-digits --no-symbols` still printed a lowercase
    passphrase — the exact opposite of --no-lowercase, with no hint
    the flags did nothing."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_each_charset_flag_rejected_with_passphrase(self):
        for flag in ("--no-lowercase", "--no-uppercase",
                     "--no-digits", "--no-symbols"):
            code, out, err = self._run_cli(
                ["--passphrase", flag, "--quiet"])
            self.assertEqual(code, 2, msg=flag)
            self.assertIn(f"{flag} does not apply with --passphrase",
                          err, msg=flag)
            self.assertNotIn("Traceback", err, msg=flag)
            self.assertEqual(out, "", msg=flag)

    def test_all_charset_flags_named_together(self):
        code, out, err = self._run_cli(
            ["--passphrase", "--no-lowercase", "--no-uppercase",
             "--no-digits", "--no-symbols"])
        self.assertEqual(code, 2)
        self.assertIn("do not apply with --passphrase", err)
        for flag in ("--no-lowercase", "--no-uppercase",
                     "--no-digits", "--no-symbols"):
            self.assertIn(flag, err)
        self.assertEqual(out, "")

    def test_passphrase_without_charset_flags_still_works(self):
        code, out, _ = self._run_cli(["--passphrase", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().split("-")), 4)

    def test_charset_flags_still_work_in_other_modes(self):
        for argv in (["--length", "12", "--no-symbols", "--quiet"],
                     ["--pronounceable", "--no-digits", "--quiet"],
                     ["--pattern", "Cccc", "--no-digits", "--quiet"]):
            code, out, _ = self._run_cli(argv)
            self.assertEqual(code, 0, msg=argv)
            self.assertEqual(len(out.splitlines()), 1, msg=argv)




class TestMinEntropy(unittest.TestCase):
    """--min-entropy BITS (v1.12.0): entropy floor for every mode.

    Fixed-entropy modes (random/passphrase/pattern) fail at once when
    the floor is above their figure; --pronounceable draws vary, so it
    regenerates up to --max-tries.
    """

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_random_meeting_floor_passes(self):
        code, out, err = self._run_cli(
            ["--length", "24", "--min-entropy", "128", "--count", "3"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 3)
        self.assertIn("min entropy 128 bits", err)

    def test_random_below_floor_fails_cleanly(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--min-entropy", "128"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("cannot be met", err)
        self.assertIn("104.6", err)  # exact, see v1.13.0

    def test_passphrase_and_pattern_below_floor_fail_cleanly(self):
        for argv in (["--passphrase", "--words", "4",
                      "--min-entropy", "80"],
                     ["--pattern", "Cvcv-nnnn", "--min-entropy", "80"]):
            code, out, err = self._run_cli(argv)
            self.assertEqual(code, 2, msg=argv)
            self.assertEqual(out, "", msg=argv)
            self.assertIn("cannot be met", err, msg=argv)

    def test_passphrase_and_pattern_meeting_floor_pass(self):
        code, out, _ = self._run_cli(
            ["--passphrase", "--words", "8", "--min-entropy", "80",
             "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip().split("-")), 8)
        code, out, _ = self._run_cli(
            ["--pattern", "CCCCccccnnnnssssssss", "--min-entropy", "80",
             "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.strip()), 20)

    def test_pronounceable_retries_until_floor_met(self):
        code, out, err = self._run_cli(
            ["--pronounceable", "--length", "20", "--min-entropy", "80",
             "--count", "5", "--json"])
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(len(data["passwords"]), 5)
        for item in data["passwords"]:
            self.assertGreaterEqual(item["entropy_bits"], 80)

    def test_pronounceable_unreachable_floor_exhausts_cleanly(self):
        code, out, err = self._run_cli(
            ["--pronounceable", "--length", "8", "--min-entropy", "200",
             "--max-tries", "5"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("at least 200 bits", err)
        self.assertIn("after 5 tries", err)

    def test_composes_with_exclude_pattern(self):
        code, out, _ = self._run_cli(
            ["--length", "24", "--min-entropy", "128",
             "--exclude-pattern", "admin|1234", "--count", "3",
             "--quiet"])
        self.assertEqual(code, 0)
        for pw in out.splitlines():
            self.assertNotRegex(pw, "admin|1234")

    def test_max_tries_applies_with_min_entropy_alone(self):
        code, out, _ = self._run_cli(
            ["--pronounceable", "--length", "20", "--min-entropy", "60",
             "--max-tries", "50", "--quiet"])
        self.assertEqual(code, 0)
        self.assertEqual(len(out.splitlines()), 1)

    def test_invalid_floor_rejected(self):
        for bad in ("0", "-5", "nan", "inf", "10001"):
            code, out, err = self._run_cli(
                ["--length", "24", "--min-entropy", bad])
            self.assertEqual(code, 2, msg=bad)
            self.assertEqual(out, "", msg=bad)
            self.assertIn("--min-entropy must be", err, msg=bad)

    def test_fractional_floor(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--min-entropy", "104.5"])
        self.assertEqual(code, 0)
        self.assertIn("min entropy 104.5 bits", err)

    def test_generate_excluding_entropy_filter(self):
        draws = iter([("weak", 10.0), ("strong", 90.0)])
        got = pg.generate_excluding(
            lambda: next(draws), None, 5,
            min_entropy=80, bits_of=lambda pair: pair[1])
        self.assertEqual(got, ("strong", 90.0))
        with self.assertRaisesRegex(ValueError, "at least 80 bits"):
            pg.generate_excluding(
                lambda: ("weak", 10.0), None, 3,
                min_entropy=80, bits_of=lambda pair: pair[1])


class TestWordlistBom(unittest.TestCase):
    """Regression (v1.12.0): a UTF-8 BOM in a wordlist file used to
    smuggle U+FEFF into the first word, and from there into every
    passphrase using it (invisible, so the passphrase never matched
    what the user typed back)."""

    def test_bom_stripped_from_first_word(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "wb") as f:
            f.write(b"\xef\xbb\xbfhello\nworld\n")
        try:
            self.assertEqual(pg.load_wordlist(path), ["hello", "world"])
        finally:
            os.unlink(path)

    def test_bom_wordlist_passphrase_has_no_bom(self):
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "wb") as f:
            f.write(b"\xef\xbb\xbfhello\n")
        out = io.StringIO()
        try:
            with redirect_stdout(out), redirect_stderr(io.StringIO()):
                code = pg.main(["--passphrase", "--words", "2",
                                "--wordlist", path, "--quiet"])
            self.assertEqual(code, 0)
            self.assertEqual(out.getvalue().strip(), "hello-hello")
            self.assertNotIn("\ufeff", out.getvalue())
        finally:
            os.unlink(path)


class TestExactEntropy(unittest.TestCase):
    """Regression (v1.13.0): the meter claimed length*log2(pool) even
    though the one-per-class guarantee shrinks the outcome space —
    a 4-char default password claimed ~26.2 bits (and passed
    --min-entropy 25) when only 26*26*10*32*4! outcomes exist."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_length4_exact_bits(self):
        self.assertAlmostEqual(
            pg.password_entropy_bits(94, [26, 26, 10, 32], 4),
            math.log2(26 * 26 * 10 * 32 * 24), places=9)

    def test_shorter_than_groups_is_plain_pool(self):
        self.assertAlmostEqual(
            pg.password_entropy_bits(94, [26, 26, 10, 32], 2),
            2 * math.log2(94), places=9)

    def test_no_repeat_exact_bits(self):
        # Digits only, no repeat: P(10, 3) outcomes.
        self.assertAlmostEqual(
            pg.password_entropy_bits(10, [10], 3, no_repeat=True),
            math.log2(10 * 9 * 8), places=9)
        # All classes, length 4, no repeat: same support as with
        # replacement (every class exactly once, all chars distinct).
        self.assertAlmostEqual(
            pg.password_entropy_bits(94, [26, 26, 10, 32], 4,
                                     no_repeat=True),
            math.log2(26 * 26 * 10 * 32 * 24), places=9)

    def test_min_entropy_25_now_refuses_length4(self):
        code, out, err = self._run_cli(
            ["--length", "4", "--min-entropy", "25"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("22.3", err)


class TestMinDigits(unittest.TestCase):
    """--min-digits N (v1.13.0): at least N digits in every mode."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    @staticmethod
    def _digits(text):
        return sum(c.isdigit() for c in text)

    def test_random_guarantees_digits_and_classes(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--min-digits", "6", "--count", "20"])
        self.assertEqual(code, 0, msg=err)
        self.assertIn("at least 6 digits", err)
        for pw in out.splitlines():
            self.assertEqual(len(pw), 16)
            self.assertGreaterEqual(self._digits(pw), 6)
            self.assertTrue(any(c.islower() for c in pw))
            self.assertTrue(any(c.isupper() for c in pw))
            self.assertTrue(any(c in string.punctuation for c in pw))

    def test_random_extreme_count_still_fast_and_exact(self):
        # 13 digits in 16 (the max with 3 other classes guaranteed):
        # rejection sampling would effectively hang; construction
        # must not, and the count must be exact.
        pool, groups = pg.build_charset(
            lowercase=True, uppercase=True, digits=True, symbols=True)
        for _ in range(50):
            pw, bits = pg.generate_password_min_digits(
                16, pool, groups, 13)
            self.assertEqual(self._digits(pw), 13)
        self.assertGreater(bits, 0)

    def test_random_entropy_is_exact_count(self):
        # Digits-only length 4, >= 4 digits: 10**4 outcomes.
        pool, groups = pg.build_charset(
            lowercase=False, uppercase=False, digits=True,
            symbols=False)
        self.assertAlmostEqual(
            pg.min_digits_entropy_bits(4, pool, groups, 4),
            4 * math.log2(10), places=9)
        # Constrained entropy is below the unconstrained exact figure.
        pool, groups = pg.build_charset(
            lowercase=True, uppercase=True, digits=True, symbols=True)
        self.assertLess(
            pg.min_digits_entropy_bits(16, pool, groups, 8),
            pg.password_entropy_bits(94, [26, 26, 10, 32], 16))

    def test_random_impossible_counts_exit_2_no_output(self):
        for argv in (
                ["--length", "8", "--min-digits", "9"],   # over length
                ["--length", "8", "--min-digits", "6"],   # classes cap
                ["--length", "16", "--min-digits", "-1"],
                ["--length", "16", "--min-digits", "257"],
                ["--length", "16", "--min-digits", "2", "--no-digits"],
                ["--length", "16", "--min-digits", "2",
                 "--exclude-chars", "0123456789"]):
            code, out, err = self._run_cli(argv)
            self.assertEqual(code, 2, msg=argv)
            self.assertEqual(out, "", msg=argv)
            self.assertIn("--min-digits", err, msg=argv)

    def test_random_no_repeat_composes(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--min-digits", "5", "--no-repeat",
             "--count", "10", "--quiet"])
        self.assertEqual(code, 0, msg=err)
        for pw in out.splitlines():
            self.assertEqual(len(set(pw)), 16)
            self.assertGreaterEqual(self._digits(pw), 5)
        # 11 distinct digits cannot come from a 10-digit pool.
        code, out, err = self._run_cli(
            ["--length", "20", "--min-digits", "11", "--no-repeat",
             "--no-lowercase", "--no-uppercase", "--no-symbols"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")

    def test_random_exclude_chars_and_no_ambiguous_compose(self):
        # Digits left after both exclusions: 2-7 (0/1 ambiguous, 8/9
        # excluded); the guarantee must draw only from those.
        code, out, err = self._run_cli(
            ["--length", "16", "--min-digits", "4", "--no-ambiguous",
             "--exclude-chars", "89", "--count", "10", "--quiet"])
        self.assertEqual(code, 0, msg=err)
        for pw in out.splitlines():
            self.assertGreaterEqual(self._digits(pw), 4)
            self.assertTrue(all(c in "234567" for c in pw if c.isdigit()))

    def test_pattern_forces_stars_to_digits(self):
        code, out, err = self._run_cli(
            ["--pattern", "Cvcv-****", "--min-digits", "4",
             "--count", "20", "--quiet"])
        self.assertEqual(code, 0, msg=err)
        for pw in out.splitlines():
            self.assertRegex(pw, r"^[A-Z][aeiou][a-z][aeiou]-\d{4}$")

    def test_pattern_literal_digits_count(self):
        # Literal digits satisfy the minimum even with --no-digits.
        code, out, err = self._run_cli(
            ["--pattern", "cc-123", "--min-digits", "3", "--no-digits",
             "--quiet"])
        self.assertEqual(code, 0, msg=err)
        self.assertRegex(out.strip(), r"^[a-z]{2}-123$")
        code, out, err = self._run_cli(
            ["--pattern", "cc-123", "--min-digits", "4", "--quiet"])
        self.assertEqual(code, 2)
        self.assertEqual(out, "")
        self.assertIn("at most 3", err)

    def test_pattern_entropy_exact_under_constraint(self):
        # "**" with >= 2 digits over the 94-pool: 10*10 outcomes.
        _, bits = pg.generate_pattern("**", min_digits=2)
        self.assertAlmostEqual(bits, 2 * math.log2(10), places=9)
        # Already satisfied by 'n': entropy unchanged.
        _, bits = pg.generate_pattern("nn", min_digits=1)
        self.assertAlmostEqual(bits, 2 * math.log2(10), places=9)

    def test_pronounceable_exact_digit_count(self):
        code, out, err = self._run_cli(
            ["--pronounceable", "--length", "16", "--min-digits", "4",
             "--count", "20", "--quiet"])
        self.assertEqual(code, 0, msg=err)
        for pw in out.splitlines():
            self.assertEqual(len(pw), 16)
            self.assertEqual(self._digits(pw), 4)
            self.assertTrue(any(c in string.punctuation for c in pw))

    def test_pronounceable_impossible_exit_2(self):
        for argv in (
                ["--pronounceable", "--length", "8", "--min-digits", "8"],
                ["--pronounceable", "--length", "16", "--min-digits", "2",
                 "--no-digits"]):
            code, out, err = self._run_cli(argv)
            self.assertEqual(code, 2, msg=argv)
            self.assertEqual(out, "", msg=argv)
            self.assertIn("--min-digits", err, msg=argv)

    def test_passphrase_appends_digit_token(self):
        code, out, err = self._run_cli(
            ["--passphrase", "--words", "3", "--min-digits", "3",
             "--json"])
        self.assertEqual(code, 0, msg=err)
        item = json.loads(out)["passwords"][0]
        parts = item["password"].split("-")
        self.assertEqual(len(parts), 4)
        self.assertRegex(parts[-1], r"^\d{3}$")
        expected = pg.entropy_bits(len(pg.WORDLIST), 3) \
            + 3 * math.log2(10)
        self.assertAlmostEqual(item["entropy_bits"], round(expected, 2),
                               places=9)

    def test_composes_with_json_save_exclude_and_floor(self):
        with tempfile.TemporaryDirectory() as d:
            save = os.path.join(d, "pw.txt")
            code, out, err = self._run_cli(
                ["--length", "16", "--min-digits", "4", "--count", "3",
                 "--json", "--save", save,
                 "--exclude-pattern", "admin", "--min-entropy", "90"])
            self.assertEqual(code, 0, msg=err)
            data = json.loads(out)
            self.assertEqual(len(data["passwords"]), 3)
            for item in data["passwords"]:
                self.assertGreaterEqual(self._digits(item["password"]), 4)
                self.assertGreaterEqual(item["entropy_bits"], 90)
            with open(save, encoding="utf-8") as f:
                saved = f.read().splitlines()
            self.assertEqual(
                saved, [i["password"] for i in data["passwords"]])

    def test_zero_is_no_minimum(self):
        code, out, err = self._run_cli(
            ["--length", "16", "--min-digits", "0", "--quiet"])
        self.assertEqual(code, 0, msg=err)
        self.assertEqual(len(out.strip()), 16)
        code, out, err = self._run_cli(
            ["--passphrase", "--words", "2", "--min-digits", "0",
             "--quiet"])
        self.assertEqual(code, 0, msg=err)
        self.assertEqual(len(out.strip().split("-")), 2)


class TestExcludeCharsFromPattern(unittest.TestCase):
    """--exclude-chars-from-pattern CHARS (v1.14.0): the excluded
    characters appear nowhere in a --pattern password — removed from
    every placeholder set, and a template literal in the exclusion is
    an error (unlike --exclude-chars, which is placeholder-only and
    leaves literals alone)."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def test_placeholders_never_draw_excluded_chars(self):
        for _ in range(200):
            pw, _ = pg.generate_pattern(
                "CcVvnsx*-nn",
                exclude_chars_from_pattern="aA1!")
            self.assertFalse(set(pw) & set("aA1!"))

    def test_entropy_reflects_shrunken_sets(self):
        # Digits 8/9 survive: 2 bits. Star pool 94 - 4 = 90.
        _, bits = pg.generate_pattern(
            "nn", exclude_chars_from_pattern="01234567")
        self.assertAlmostEqual(bits, 2 * math.log2(2), places=9)
        _, bits = pg.generate_pattern(
            "**", exclude_chars_from_pattern="aA1!")
        self.assertAlmostEqual(bits, 2 * math.log2(90), places=9)

    def test_combines_with_exclude_chars_as_union(self):
        # --exclude-chars drops 0, the new flag drops 1: 8 digits left.
        for _ in range(100):
            pw, bits = pg.generate_pattern(
                "nn", exclude_chars="0",
                exclude_chars_from_pattern="1")
            self.assertFalse(set(pw) & set("01"))
        self.assertAlmostEqual(bits, 2 * math.log2(8), places=9)

    def test_literal_in_exclusion_is_an_error(self):
        with self.assertRaisesRegex(ValueError, "conflicts with the pattern"):
            pg.generate_pattern("a-nn", exclude_chars_from_pattern="a")
        # Escaped literals count too: \C always prints a literal C.
        with self.assertRaisesRegex(ValueError, "literal 'C'"):
            pg.generate_pattern(r"\Cnn", exclude_chars_from_pattern="C")
        # A trailing backslash is a literal backslash.
        with self.assertRaisesRegex(ValueError, "conflicts with the pattern"):
            pg.generate_pattern("nn\\", exclude_chars_from_pattern="\\")

    def test_exclude_chars_alone_still_leaves_literals(self):
        # Backward compatibility: --exclude-chars is placeholder-only,
        # so the literal 'a' survives it (but not the new flag above).
        pw, _ = pg.generate_pattern("a-nn", exclude_chars="a")
        self.assertTrue(pw.startswith("a-"))

    def test_emptied_placeholder_set_names_the_exclusion(self):
        with self.assertRaisesRegex(
                ValueError, "every character in that set was excluded"):
            pg.generate_pattern(
                "nnnn", exclude_chars_from_pattern="0123456789")
        # A group the template never draws from may be emptied freely.
        pw, _ = pg.generate_pattern(
            "Cccc", exclude_chars_from_pattern="0123456789")
        self.assertEqual(len(pw), 4)

    def test_line_breaks_in_exclusion_rejected(self):
        for bad in ("a\nb", "a\rb"):
            with self.assertRaisesRegex(ValueError, "line breaks"):
                pg.generate_pattern(
                    "nn", exclude_chars_from_pattern=bad)

    def test_composes_with_min_digits_exactly(self):
        # Only digit 9 survives and both stars must be digits: "99",
        # exactly one outcome, 0 bits.
        pw, bits = pg.generate_pattern(
            "**", exclude_chars_from_pattern="012345678",
            min_digits=2)
        self.assertEqual(pw, "99")
        self.assertEqual(bits, 0.0)

    def test_cli_success_and_meter_note(self):
        code, out, err = self._run_cli(
            ["--pattern", "Cvcv-nnnn",
             "--exclude-chars-from-pattern", "0O", "--count", "5"])
        self.assertEqual(code, 0, msg=err)
        self.assertEqual(len(out.splitlines()), 5)
        for pw in out.splitlines():
            self.assertFalse(set(pw) & set("0O"))
        self.assertIn("excluded from pattern '0O'", err)

    def test_cli_json_entropy_is_exact(self):
        code, out, err = self._run_cli(
            ["--pattern", "nn",
             "--exclude-chars-from-pattern", "01234567", "--json"])
        self.assertEqual(code, 0, msg=err)
        item = json.loads(out)["passwords"][0]
        self.assertTrue(set(item["password"]) <= set("89"))
        self.assertEqual(item["entropy_bits"], 2.0)

    def test_cli_requires_pattern(self):
        for argv in (["--length", "16"],
                     ["--passphrase"],
                     ["--pronounceable"]):
            code, out, err = self._run_cli(
                argv + ["--exclude-chars-from-pattern", "x"])
            self.assertEqual(code, 2, msg=argv)
            self.assertIn("only applies with --pattern", err, msg=argv)
            self.assertEqual(out, "", msg=argv)

    def test_cli_empty_and_line_break_exclusions_exit_2(self):
        for bad in ("", "a\nb"):
            code, out, err = self._run_cli(
                ["--pattern", "nn",
                 "--exclude-chars-from-pattern", bad])
            self.assertEqual(code, 2, msg=repr(bad))
            self.assertIn("--exclude-chars-from-pattern", err)
            self.assertNotIn("Traceback", err)
            self.assertEqual(out, "")

    def test_cli_literal_conflict_exit_2_no_output(self):
        code, out, err = self._run_cli(
            ["--pattern", "a-nn",
             "--exclude-chars-from-pattern", "a", "--count", "3"])
        self.assertEqual(code, 2)
        self.assertIn("conflicts with the pattern", err)
        self.assertNotIn("Traceback", err)
        self.assertEqual(out, "")

    def test_cli_combines_with_exclude_chars_and_no_ambiguous(self):
        code, out, err = self._run_cli(
            ["--pattern", "****", "--count", "20", "--quiet",
             "--exclude-chars", "{}",
             "--exclude-chars-from-pattern", "0",
             "--no-ambiguous"])
        self.assertEqual(code, 0, msg=err)
        for pw in out.splitlines():
            self.assertFalse(set(pw) & set("{}0" + pg.AMBIGUOUS_CHARS))


class TestSaveAppendNewline(unittest.TestCase):
    """Regression (v1.14.0): --save appended blindly, so saving to an
    existing file whose last line had no trailing newline glued the
    first saved password onto that line ("old-password" + "9003"
    became one line matching neither password)."""

    def _run_cli(self, argv):
        out, err = io.StringIO(), io.StringIO()
        code = 0
        with redirect_stdout(out), redirect_stderr(err):
            try:
                code = pg.main(argv)
            except SystemExit as exc:
                code = exc.code
        return code, out.getvalue(), err.getvalue()

    def _tmp_path(self, content):
        fd, path = tempfile.mkstemp(suffix=".txt")
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(content)
        return path

    def test_append_to_file_without_trailing_newline(self):
        path = self._tmp_path("old-password")  # no trailing newline
        try:
            code, out, err = self._run_cli(
                ["--pattern", "nnnn", "--count", "2",
                 "--save", path, "--quiet"])
            self.assertEqual(code, 0, msg=err)
            with open(path, encoding="utf-8") as f:
                lines = f.read().splitlines()
            self.assertEqual(lines, ["old-password"] + out.splitlines())
        finally:
            os.unlink(path)

    def test_save_passwords_helper_inserts_separator(self):
        path = self._tmp_path("old-password")
        try:
            pg.save_passwords(["new-one", "new-two"], path)
            with open(path, encoding="utf-8") as f:
                self.assertEqual(
                    f.read(), "old-password\nnew-one\nnew-two\n")
        finally:
            os.unlink(path)

    def test_no_blank_line_when_file_already_ends_with_newline(self):
        for content in ("old-password\n", ""):
            path = self._tmp_path(content)
            try:
                pg.save_passwords(["new-one"], path)
                with open(path, encoding="utf-8") as f:
                    self.assertEqual(f.read(), content + "new-one\n")
            finally:
                os.unlink(path)


if __name__ == "__main__":
    unittest.main()
