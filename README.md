# password-generator

A small, dependency-free CLI that generates strong passwords and
memorable passphrases, with an honest strength meter. Python 3.10+,
standard library only, fully offline.

## Features

- Random passwords from `secrets` (a cryptographically secure RNG) —
  lowercase, uppercase, digits and symbols, each excludable.
- Word-based passphrases from a built-in word list (no network fetch),
  or from your own wordlist file with `--wordlist FILE` (one word per
  line; blank lines and `#` comments ignored).
- Pronounceable passwords built from random syllables
  (`--pronounceable`) — easier to remember and type than random
  characters, with one digit and one symbol mixed in by default.
- Custom templates with `--pattern TEMPLATE` — fix the shape of the
  password (`Cvcv-nnnn` → e.g. `Boru-4821`) while every placeholder
  still draws randomly; see Custom patterns below.
- Strength meter: entropy estimate in bits plus a plain-language rating.
- `--no-ambiguous` drops look-alike characters (`l`, `I`, `1`, `O`, `0`,
  `|`) from random passwords, so a password read off a screen or a
  printout cannot be mistyped as its look-alike. It does not apply to
  `--passphrase` or `--pronounceable`, whose words and syllables contain
  those letters by design.
- `--exclude-chars CHARS` drops exactly the characters given (e.g.
  `--exclude-chars '{}'` for a site that forbids braces) from random
  passwords and `--pattern` placeholder sets; it combines with
  `--no-ambiguous`, and likewise does not apply to `--passphrase` or
  `--pronounceable`.
- `--no-repeat` draws every character at most once (sampling without
  replacement) — for sites that reject repeated characters. `--length`
  must not exceed the pool size after exclusions (a digits-only pool
  holds 10 characters, so `--length 11 --no-repeat` is an error); it
  does not apply to `--passphrase`, `--pronounceable` or `--pattern`,
  whose words, syllables and templates repeat characters by design.
  The meter reports the sampling entropy
  (`log2(pool) + log2(pool-1) + …`), which is slightly lower than the
  with-replacement figure.
- `--exclude-pattern REGEX` (new in v1.10.0) rejects any generated
  password the regex matches (searched anywhere in the password) and
  regenerates instead, up to `--max-tries` attempts (default 100) —
  for sites that forbid a substring or a shape, e.g.
  `--exclude-pattern 'admin|1234'`. It composes with `--count`,
  `--save`, `--passphrase`, `--pattern` and `--pronounceable`; an
  invalid regex, `--max-tries` without `--exclude-pattern`, and a
  pattern no candidate can avoid are all clean errors with exit
  code 2 and no partial output.
- `--json` (new in v1.11.0) prints one machine-readable JSON object
  instead of plain lines — mode, count, and per-password entropy,
  rating and strength label — for scripting; see JSON output below.
- `--save FILE` appends each generated password/passphrase to a file,
  one per line (new in v1.9.0) — the file is created with mode 0600 if
  it does not exist, an existing file is appended to, and a short
  confirmation goes to stderr so stdout stays machine-parseable.
- When the length allows it, every generated password contains at least
  one character from each enabled character class.

## Requirements

- Python 3.10 or newer. No third-party packages.

## Installation

```bash
git clone https://github.com/shrullxander/password-generator.git
cd password-generator
python3 password_generator.py
```

No install step, no `pip install` — just run the script.

## Usage

```bash
# One 16-character password (the default)
python3 password_generator.py

# Five 24-character passwords
python3 password_generator.py --length 24 --count 5

# Letters and digits only (no symbols)
python3 password_generator.py --no-symbols

# No look-alike characters (l, I, 1, O, 0, |) — for passwords read off a screen
python3 password_generator.py --length 24 --no-ambiguous

# Exclude exactly the characters a site forbids (here: braces)
python3 password_generator.py --length 24 --exclude-chars '{}'

# No character twice (some sites reject repeated characters)
python3 password_generator.py --length 24 --no-repeat

# Never contain a forbidden substring or shape — regenerate until
# the password avoids it (up to 100 tries by default)
python3 password_generator.py --length 24 --exclude-pattern 'admin|1234'

# Four-digit PINs that never contain a zero
python3 password_generator.py --pattern "nnnn" --exclude-pattern 0

# Digits only, 8 characters (e.g. a PIN — see Honest limits)
python3 password_generator.py --no-lowercase --no-uppercase --no-symbols --length 8

# A 5-word passphrase, words joined by underscores
python3 password_generator.py --passphrase --words 5 --separator _

# A passphrase from your own wordlist file (see Custom wordlists)
python3 password_generator.py --passphrase --words 6 --wordlist my-words.txt

# A pronounceable 16-character password (syllables + digit + symbol)
python3 password_generator.py --pronounceable

# A pronounceable password, letters only, 20 characters
python3 password_generator.py --pronounceable --length 20 --no-digits --no-symbols

# A password from a custom template: uppercase, vowel, lowercase,
# vowel, then a dash and four digits (e.g. Boru-4821)
python3 password_generator.py --pattern "Cvcv-nnnn"

# Three template passwords, symbols only in the template's fixed spots
python3 password_generator.py --pattern "ss-nn" --count 3

# Passphrases only, no strength meter on stderr
python3 password_generator.py --passphrase --words 6 --quiet

# Append the password to a file (created with mode 0600 if new),
# one per line; the confirmation goes to stderr
python3 password_generator.py --length 24 --save passwords.txt

# Save three passwords at once, or a passphrase, the same way
python3 password_generator.py --length 24 --count 3 --save passwords.txt
python3 password_generator.py --passphrase --words 6 --save passwords.txt

# Machine-readable JSON for scripting (one object, every mode)
python3 password_generator.py --length 24 --count 3 --json
python3 password_generator.py --passphrase --words 6 --json
```

Passwords are printed to **stdout** (one per line, so output pipes
cleanly into other tools); the strength meter goes to **stderr**.

With `--count N`, N passwords are printed (one per line). The meter on
stderr describes the whole batch: for random passwords and passphrases
every item has the same entropy, so one figure covers them all; for
`--pronounceable` each password's entropy differs slightly, so the
meter reports the weakest of the batch.

### Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--length N` | 16 | Password length (1–256); does not apply with `--passphrase` (passphrases are sized by `--words`) or `--pattern` (the template sets the length) |
| `--count N` | 1 | How many passwords to generate (1–100) |
| `--no-lowercase` | off | Exclude lowercase letters |
| `--no-uppercase` | off | Exclude uppercase letters |
| `--no-digits` | off | Exclude digits |
| `--no-symbols` | off | Exclude symbols/punctuation |
| `--no-ambiguous` | off | Exclude look-alike characters (`l`, `I`, `1`, `O`, `0`, `\|`) from random passwords; not valid with `--passphrase`/`--pronounceable` |
| `--exclude-chars CHARS` | — | Exclude exactly these characters from random passwords and `--pattern` placeholder sets; combines with `--no-ambiguous`; not valid with `--passphrase`/`--pronounceable` |
| `--no-repeat` | off | No character appears twice in a random password (draws without replacement); `--length` must not exceed the pool size; not valid with `--passphrase`/`--pronounceable`/`--pattern` |
| `--exclude-pattern REGEX` | — | Reject generated passwords matching this regex (searched anywhere in the password) and regenerate instead, up to `--max-tries` attempts; composes with `--count`, `--save`, `--passphrase`, `--pattern` and `--pronounceable` |
| `--max-tries N` | 100 | How many times to retry generating a password that matches `--exclude-pattern` before giving up (1–10000); only applies with `--exclude-pattern` |
| `--passphrase` | off | Generate a word passphrase instead |
| `--pronounceable` | off | Generate a syllable-based pronounceable password |
| `--pattern TEMPLATE` | — | Generate a password from a custom template (see Custom patterns); mutually exclusive with `--passphrase`/`--pronounceable`, and `--length` does not apply with it |
| `--words N` | 4 | Words per passphrase (1–32) |
| `--separator S` | `-` | Word separator for passphrases |
| `--wordlist FILE` | — | Custom wordlist file for passphrases (requires `--passphrase`) |
| `--save FILE` | — | Append each generated password/passphrase to FILE, one per line (created with mode 0600 if new; an existing file is appended to, never truncated); a directory is an error; the confirmation (`Saved N password(s) to FILE`) goes to stderr |
| `--json` | off | Print one JSON object (`mode`, `count`, per-password `password`/`length`/`entropy_bits`/`rating`/`strength`) instead of plain lines; composes with `--count`, `--save`, `--exclude-pattern` and every mode; the meter is not printed, so `--quiet` does not combine with it |
| `--quiet` | off | Suppress the strength meter; not valid with `--json`, which already suppresses it |
| `--version` | — | Print version and exit |

## JSON output (`--json`)

`--json` (new in v1.11.0) replaces the plain one-per-line output with
exactly one JSON object on stdout, for scripts that need the entropy
figures as well as the passwords:

```bash
$ python3 password_generator.py --length 16 --count 2 --json
{"mode": "password", "count": 2, "passwords": [{"password": "...", "length": 16, "entropy_bits": 104.87, "rating": "Very strong", "strength": "STRONG"}, {"password": "...", "length": 16, "entropy_bits": 104.87, "rating": "Very strong", "strength": "STRONG"}]}
```

`mode` is `password`, `passphrase`, `pronounceable` or `pattern`;
`entropy_bits` is rounded to two decimals, `rating` is the meter's
plain-language rating and `strength` its `WEAK`/`OK`/`STRONG` label.
Entropy is per password: every item in a random, passphrase or
pattern batch shares one figure, while `--pronounceable` draws differ
slightly, so each item carries its own (the plain meter reports only
the weakest of the batch). The strength meter is not printed at all
in JSON mode — its figures are in the JSON — so `--json --quiet` is a
clean error with exit code 2 rather than a silently ignored flag.

`--json` composes with `--count`, `--exclude-pattern` and every mode.
With `--save`, the file still gets the plain passwords one per line
(the file format does not change with the stdout format) and the
`Saved N password(s) to FILE` confirmation still goes to stderr, so
stdout stays parseable as-is; a `--save` failure prints no JSON at
all. Errors in general stay plain text on stderr with exit code 2 and
nothing on stdout, JSON mode included — check the exit code before
parsing.

Fixed in v1.11.0: the character-set flags (`--no-lowercase`,
`--no-uppercase`, `--no-digits`, `--no-symbols`) used to be silently
ignored with `--passphrase`, so `--passphrase --no-lowercase
--no-uppercase --no-digits --no-symbols` still printed a lowercase
passphrase. They are now rejected with exit code 2, like
`--no-ambiguous` and `--exclude-chars` already were for passphrases:
passphrase words are lowercase letters from the word list, so there
is nothing for those flags to exclude.

## Saving generated passwords (`--save`)

`--save FILE` appends every generated password or passphrase to a
file, one per line, in the same order they are printed — so it composes
with `--count`, `--passphrase`, `--pronounceable` and `--pattern`. A
new file is created with mode 0600 (owner read/write only, never
world-readable); an existing file keeps its own permissions and is
appended to, never truncated. After saving, a short confirmation such
as `Saved 3 password(s) to passwords.txt` is printed to stderr, so
stdout stays one password per line for piping. The confirmation is
printed even with `--quiet` — `--quiet` suppresses the strength meter,
not the record that passwords were written to a file. Pointing
`--save` at a directory (or at an unwritable path) is a clean error
with exit code 2, before anything is generated.

This tool still does not store, sync, or check anything by itself:
`--save` only writes where you tell it to. Keep the file somewhere
safe (ideally encrypted), and prefer a password manager for anything
important.

Fixed in v1.10.0: passwords are now saved *before* they are printed,
so a `--save` failure (e.g. a missing parent directory) exits 2
without printing anything. Previously the password was printed to
stdout and the save failed afterwards — the user saw a password they
believed was saved, but it was not.

## Excluding patterns (`--exclude-pattern`)

`--exclude-pattern REGEX` rejects any generated password the regex
matches and draws again, up to `--max-tries` attempts (default 100,
1–10000). The regex is searched anywhere in the candidate
(`re.search`), so `'admin'` forbids the substring anywhere and
`'^\\d'` forbids a leading digit. It applies to every mode — random
passwords, `--pattern`, `--pronounceable` and `--passphrase` (where
it matches against the joined words) — and composes with `--count`
and `--save`: a batch that cannot avoid the pattern fails with exit
code 2 and no partial output, not a half-printed batch.

```bash
python3 password_generator.py --length 24 --exclude-pattern 'admin|1234'
python3 password_generator.py --pattern "nnnn" --exclude-pattern 0
python3 password_generator.py --passphrase --words 5 --exclude-pattern 'love|qwerty'
python3 password_generator.py --length 24 --exclude-pattern '^a' --max-tries 500
```

Two things to know. First, the pattern is a filter on the output,
not a change to the pool: excluding `0` from a 4-digit PIN still
draws digits uniformly from 0–9 and retries, so the result is
uniform over the allowed set — but if the pattern matches almost
everything a mode can produce (excluding digits from a digits-only
password, or `.` from anything), every attempt fails and the tool
exits 2 after `--max-tries` tries instead of hanging. Second, the
meter is unchanged by the filter: it reports the entropy of the
generation method, and rejecting a few candidates does not make the
survivors weaker — it makes the *set* smaller, which the meter does
not try to price in.

## Strength meter

Entropy is estimated as `length × log2(pool size)` for passwords and
`words × log2(word-list size)` for passphrases, assuming a uniform
random choice from the pool — which is what `secrets` gives you.

| Bits | Rating | Label |
| --- | --- | --- |
| < 28 | Very weak | WEAK |
| 28–35 | Weak | WEAK |
| 36–59 | Fair | OK |
| 60–79 | Strong | OK |
| 80–127 | Very strong | STRONG |
| ≥ 128 | Excellent | STRONG |

The meter line also carries the short label in brackets, e.g.
`~105 bits of entropy — Very strong [STRONG]`, so a quick glance (or
a script grepping stderr) can tell a usable password from a weak one.
The label is part of the meter only; `--quiet` suppresses the whole
meter, label included.

A default 16-character password from the full 94-character pool is
about 105 bits ("Very strong"). A 4-word passphrase from the built-in
~2,050-word list is about 44 bits ("Fair") — use 6+ words for anything
important (see below).

## Custom wordlists

`--passphrase --wordlist FILE` builds the passphrase from your own
words instead of the built-in list — useful for Diceware-grade
entropy with the full EFF large word list (7,776 words), or for a
wordlist in your own language.

Format: one word per line, UTF-8 text. Blank lines and comment lines
(a `#` as the first non-whitespace character) are ignored, and
duplicate words are removed — the strength meter uses the deduplicated
list size, so the reported entropy is honest.

```bash
python3 password_generator.py --passphrase --words 5 --wordlist eff-large.txt
```

The file must exist and be readable; a missing, unreadable, non-UTF-8,
or empty (no usable words) file fails with a clear error and exit code
2, and a line containing whitespace is rejected with its line number.
`--wordlist` without `--passphrase` is also an error — custom wordlists
only apply to passphrases. A small sample file is included:
[`example-wordlist.txt`](example-wordlist.txt).

Entropy scales with list size: 5 words from a 7,776-word list is
~65 bits ("Strong"), while 5 words from the 24-word sample file is
only ~23 bits — fine for a demo, useless for a real account. Use a
large list for anything important.

## Pronounceable passwords

`--pronounceable` builds the password from random syllables — an onset
consonant (or cluster) + a vowel + an optional coda, e.g. `bra`, `ken`,
`stou`, `flim` — with each syllable randomly capitalized, so the result
reads like a nonsense word instead of alphabet soup. That makes it
easier to remember and to type correctly, which is the whole point: a
password you can actually recall is one you won't reuse or write on a
sticky note.

By default one digit and one symbol are inserted at random positions so
the result still passes typical site requirements. The usual flags
apply: `--no-digits` / `--no-symbols` leave them out,
`--no-uppercase` / `--no-lowercase` control capitalization, and
`--length N` is the total length including the digit and symbol.

The trade-off is entropy per character: a 16-character pronounceable
password is typically around 70 bits ("Strong", usually 60–90), versus
~105 bits for a random 16-character password from the full pool. Use a
longer length (20+ characters, typically ~85–90 bits, "Very strong")
for anything important — the strength meter reports the estimate for
exactly what was generated.

Fixed in v1.6.0: the entropy cap used to count digits and symbols even
when no digit or symbol was actually inserted, so very short
pronounceable passwords overstated their bits (a 1-character password
claimed ~6.55 bits; the true maximum for one letter is ~5.70). The cap
now counts only the character sets present in the generated password.

## Custom patterns

`--pattern TEMPLATE` generates a password with a fixed shape: each
placeholder in the template draws one random character from its set,
and every other character passes through literally. Useful when a site
demands a specific format — a capital letter first, a digit at the
end, a dash in the middle — without giving up randomness.

| Placeholder | Draws from |
| --- | --- |
| `C` | Uppercase letter (A–Z) |
| `c` | Lowercase letter (a–z) |
| `v` | Lowercase vowel (a, e, i, o, u) |
| `V` | Uppercase vowel (A, E, I, O, U) |
| `n` | Digit (0–9) |
| `s` | Symbol/punctuation |
| `x` | Any letter (upper- or lowercase) |
| `*` | Any character from the enabled pool |

```bash
python3 password_generator.py --pattern "Cvcv-nnnn"   # e.g. Boru-4821
python3 password_generator.py --pattern "xx-nnnn-ss"   # e.g. Qw-7319-@#
python3 password_generator.py --pattern "CvcvCvcv"     # e.g. BoruKendo
```

A backslash escapes a placeholder (or a backslash), so `\C` is a
literal `C` and `\\` is a literal backslash. The usual flags apply:
`--no-digits` makes `n` an error instead of silently drawing from
another set, `--no-ambiguous` strips look-alikes from the placeholder
sets too, and `--count N` prints N passwords from the same template.
`--length` does not apply — the template sets the length — and
`--pattern` cannot be combined with `--passphrase` or
`--pronounceable`.

Fixed in v1.9.0: a pattern containing a line break (`\n` or `\r`) is
rejected with exit code 2 — a password is printed (and `--save`'d)
one per line, so a literal line break would split one password
across two lines and a reader would see a phantom extra password.
The same rule applies to `--separator` for passphrases.

Entropy is the sum of `log2` of each placeholder's set size; literal
characters add nothing, so a template of mostly literals is weak by
construction and the meter will say so — `Cvcv-nnnn` is only ~27 bits
("Very weak"). Use longer templates with more placeholders for
anything important.

## Honest limits

- **The pronounceable entropy figure is an estimate.** It is the sum of
  `log2` of the choices actually drawn (syllable parts, capitalization
  coin flips, digit/symbol picks and insertion positions). It is
  slightly generous: the last syllable may be truncated to hit the
  exact length, and a consonant run between two vowels can occasionally
  be split two ways. Treat it as an estimate, as with the other modes.
- **The passphrase word list is small.** It is a built-in list of
  roughly 2,050 common words so the tool works offline with no
  download. A 4-word passphrase from it (~44 bits) is *not* as strong
  as the classic 4-word Diceware passphrase (~52 bits from a 7,776-word
  list). For real accounts, use `--words 6` or more (~66 bits) — or
  pass a bigger list with `--wordlist` (see Custom wordlists) if you
  want Diceware-grade entropy.
- **Entropy is an estimate, not a guarantee.** It assumes the attacker
  knows the generation method and the pool, and guesses uniformly at
  random. It says nothing about how the password is stored, whether a
  site truncates it, or whether it leaks in a breach.
- **A generated password is only as safe as where you put it.** This
  tool does not store, sync, or check anything. Use a password manager;
  never reuse a password across sites, and never paste one into a
  phishing page.
- **Short passwords are weak by construction.** `--length 4` exists
  because it is a useful edge case to test, not because a 4-character
  password protects anything — the meter will say "Very weak", and it
  means it.
- **This tool cannot detect a compromised password.** It does not check
  breach databases (that would need the network). Check important
  passwords separately, e.g. with Have I Been Pwned.
- **Randomness depends on your OS.** `secrets` draws from the operating
  system's CSPRNG (`/dev/urandom` / `CryptGenRandom`). On a broken or
  compromised OS, no generator can save you.

## License

MIT — see [LICENSE](LICENSE).
