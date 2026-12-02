# password-generator

A small, dependency-free CLI that generates strong passwords and
memorable passphrases, with an honest strength meter. Python 3.10+,
standard library only, fully offline.

## Features

- Random passwords from `secrets` (a cryptographically secure RNG) —
  lowercase, uppercase, digits and symbols, each excludable.
- Word-based passphrases from a built-in word list (no network fetch).
- Strength meter: entropy estimate in bits plus a plain-language rating.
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

# Digits only, 8 characters (e.g. a PIN — see Honest limits)
python3 password_generator.py --no-lowercase --no-uppercase --no-symbols --length 8

# A 5-word passphrase, words joined by underscores
python3 password_generator.py --passphrase --words 5 --separator _

# Passphrases only, no strength meter on stderr
python3 password_generator.py --passphrase --words 6 --quiet
```

Passwords are printed to **stdout** (one per line, so output pipes
cleanly into other tools); the strength meter goes to **stderr**.

### Options

| Flag | Default | Meaning |
| --- | --- | --- |
| `--length N` | 16 | Password length (1–256) |
| `--count N` | 1 | How many passwords to generate (1–100) |
| `--no-lowercase` | off | Exclude lowercase letters |
| `--no-uppercase` | off | Exclude uppercase letters |
| `--no-digits` | off | Exclude digits |
| `--no-symbols` | off | Exclude symbols/punctuation |
| `--passphrase` | off | Generate a word passphrase instead |
| `--words N` | 4 | Words per passphrase (1–32) |
| `--separator S` | `-` | Word separator for passphrases |
| `--quiet` | off | Suppress the strength meter |
| `--version` | — | Print version and exit |

## Strength meter

Entropy is estimated as `length × log2(pool size)` for passwords and
`words × log2(word-list size)` for passphrases, assuming a uniform
random choice from the pool — which is what `secrets` gives you.

| Bits | Rating |
| --- | --- |
| < 28 | Very weak |
| 28–35 | Weak |
| 36–59 | Fair |
| 60–79 | Strong |
| 80–127 | Very strong |
| ≥ 128 | Excellent |

A default 16-character password from the full 94-character pool is
about 105 bits ("Very strong"). A 4-word passphrase from the built-in
~2,050-word list is about 44 bits ("Fair") — use 6+ words for anything
important (see below).

## Honest limits

- **The passphrase word list is small.** It is a built-in list of
  roughly 2,050 common words so the tool works offline with no
  download. A 4-word passphrase from it (~44 bits) is *not* as strong
  as the classic 4-word Diceware passphrase (~52 bits from a 7,776-word
  list). For real accounts, use `--words 6` or more (~66 bits) — or
  swap in the full EFF large word list if you want Diceware-grade
  entropy.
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
