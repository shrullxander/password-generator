#!/usr/bin/env python3
"""password-generator — generate strong passwords and passphrases.

Stdlib only, offline, no network. Uses :mod:`secrets` (CSPRNG).

Usage:
    python password_generator.py                  # one 16-char password
    python password_generator.py --length 24 --count 5
    python password_generator.py --no-symbols --no-digits
    python password_generator.py --length 24 --no-ambiguous
    python password_generator.py --length 24 --exclude-chars '{}'
    python password_generator.py --length 24 --no-repeat
    python password_generator.py --passphrase --words 5 --separator _
    python password_generator.py --passphrase --wordlist my-words.txt
    python password_generator.py --pronounceable --length 16
    python password_generator.py --pattern "Cvcv-nnnn"
    python password_generator.py --length 24 --exclude-pattern 'admin|1234'
    python password_generator.py --pattern "nnnn" --exclude-pattern 0
    python password_generator.py --length 24 --count 3 --json
"""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import secrets
import string
import sys

__version__ = "1.11.0"

#: Characters that look alike in many fonts (lowercase L, capital i,
#: digit one, capital O, digit zero, vertical bar). --no-ambiguous
#: removes them from random passwords so a password read off a screen
#: or a printout cannot be mistyped as its look-alike.
AMBIGUOUS_CHARS = "lI1O0|"

# ---------------------------------------------------------------------------
# Built-in word list (EFF-style, small).
#
# A deliberately small, memorable word list shipped with the tool so it
# works fully offline. Duplicates are removed at import time and the
# entropy calculation uses the *deduplicated* size, so the reported
# strength is never overstated by a duplicated entry.
# ---------------------------------------------------------------------------
_WORDS = """
able acid acorn actor acute adapt addle admire admit adopt adore adult advice advise affair affect afford afraid after again agent agree ahead alarm album alert alike alive allow alone aloud alpha alter amber amend amount amuse anchor ancient anger angle angry animal ankle answer antique anxiety apart apex apple apply april apron arcade arch area arena argue arise armor army around arrive arrow art ash ask asleep aspect assess asset assign assist assume assure athlete atlas attach attack attempt attend attract august aunt author autumn average avoid awake award aware awful axis baby bacon badge bag bake balance ball bamboo banana band bank bar bare bark barn base basic basket bath battle bay beach beam bean bear beard beast beat beauty become bed bee beef beer before begin behave behind being belief bell belong below belt bench bend benefit berry beside best bet better beyond bicycle bid big bike bill bird birth birthday bit bite black blade blame blank blanket blast blaze blend bless blind block blood bloom blossom blue board boat body boil bold bolt bond bone bonus book boost boot border borrow boss both bottle bottom bounce bound bowl box brain branch brave bread break breath breeze brick bridge brief bright bring broad broken brook broom brother brown brush bubble bucket budget build bulb bulk bullet bunch burden burn burst bury bus bush business busy butter button buy buyer buzz cabin cable cage cake calm camel camera camp canal cancel cancer candle canvas cap capital captain capture car carbon card care career careful carpet carry cart case cash cast castle cat catch cattle cause ceiling celebrate cell cent center century certain chain chair chalk chance change chaos chapter charge charity chart chase cheap check cheese chef cherry chess chest chicken chief child chill chip choice choose chop church circle citizen city civil claim class clay clean clear clerk clever click client cliff climb clock close cloth cloud club coach coast coat code coffee coin cold collapse collar collect college color column combine come comfort comic command comment common company compare compete complete complex compose concert condition conduct confirm congress connect consider consist constant consult contact contain content contest context control cook cool copper copy core corn correct cost cotton couch cough could count county couple courage course court cousin cover crack craft crash crazy cream create credit creek crew cricket crime crisis crisp critic crop cross crowd crucial cruel cruise crush cry crystal culture cup cure curious current curtain curve custom cute cycle dad daily dairy damage dance danger dare dark data date daughter dawn day dead deal dear death debate debt decade decide decision declare decline deep deer defeat defend define degree delay deliver demand demo dentist deny depart depend deposit depth deputy derive describe desert design desk despite detail detect develop device devote diagram dial diamond diary dice differ difficult dig digital dinner direct dirt dirty disagree discover discuss disease dish dismiss display distance distant distinct ditch dive divide doctor dog doll domain donate door double doubt dove down dozen draft drag dragon drain drama draw dream dress drift drink drive drop drum dry duck due dull dump dust duty dwarf dwell dynamic each eagle ear early earn earth easily east easy eat echo edge edit educate effort egg eight either elbow elder elect elegant element elephant elevator elite else email embark emerge emotion employ empty enable end enemy energy engage engine enjoy enough ensure enter entire entry envelope episode equal equip era erase error escape essay essential estate estimate ethics even evening event every evidence evil exact examine example exceed except exchange excite excuse exercise exhaust exhibit exist exit expand expect expense expert explain explode explore export expose express extend extra eye face fact factor fail fair faith fall false family famous fancy far farm fashion fast fat fate father fault favor fear feather feature february federal fee feed feel fellow fence festival fetch fever few fiber fiction field fierce figure file fill film final finance find fine finger finish fire firm first fish fit fitness fix flag flame flash flat flavor flee fleet flesh flight float flood floor flour flow flower fluent fly focus fog fold folk follow food fool foot for force forest forget fork form formal former fortune forward found four frame free freeze fresh friend frog from front frost frozen fruit fuel full fun fund funny future gain galaxy gallery game gap garden garlic gas gate gather gaze gear gem gender general genius gentle genuine gesture get ghost giant gift girl give glad glass glide global glory glove goal goat gold golf good govern grab grace grade grain grand grant grape graph grasp grass grateful grave gray great green greet grid grief grin grip grocery ground group grow growth guard guess guest guide guilt guitar gun habit hair half hall hand handle happy harbor hard harm harvest hat hate have hawk hazard head health hear heart heat heavy height hello help hen her herb here hero hidden high hill hint hip hire history hit hobby hold hole holiday hollow home honest honor hope horizon horse hospital host hotel hour house huge human humor hunt hurry hurt husband ice icon idea ideal idle ignore ill image imagine impact imply import improve inch income indeed index indoor infant info initial injury inner input insect inside insight insist inspire install instance instead instrument insult intact intake integer intend intense interact interest internal international internet interpret interview into invent invest invite involve iron island issue item jacket january jazz jeans jet jewel job join joke journal journey joy judge juice july jump june junior jury just keen keep key kick kid kind king kiss kitchen knee knife knock know lab label labor ladder lady lake lamp land lane language lap large laser last late laugh launch law lawn layer lazy lead leaf league lean learn least leather leave lecture left leg legal lemon lend length lens less lesson let level liar liberty library license life lift light like limb limit line link lion liquid list listen little live load loan local locate lock log long look loose lord lose loss lost lot loud love low loyal luck luggage lunch machine mad magic magnet maid mail main major make male mammal manage manner manual many map march margin marine mark market marriage married marry mask mass master match mate math matter may mayor meal mean measure meat media medical meet melody member memory mention menu mercy merge merit merry mess metal method middle might mild milk mill mind mine minor minute miracle mirror miss mission mistake mix mode model modern modest moment money monitor monkey month moon moral more morning most mother motion motor mountain mouse mouth move movie much mud multiple muscle museum music must mutual myself mystery myth nail naked name narrow nation native nature near neat neck need needle negative neighbor neither nerve nest net network neutral never new news next nice night noble nobody noise none noon nor normal north nose note nothing notice notion novel now nuclear number nurse nut oak object oblige obtain obvious occasion occupy ocean odd of off offer office officer official often oil old olympic on once one onion only open opera opinion oppose option orange orbit order organ origin other ought our out outcome outer output outside oval oven over own owner pace pack page pain paint pair palace pale palm panel panic paper parade parent park part party pass past patch path patient pattern pause pay peace peach peak peanut pearl peasant pen pencil people pepper perfect perform perhaps period permanent permit person pet phase phone photo phrase physical piano pick picnic picture piece pig pigeon pile pilot pin pink pioneer pipe pirate pit pitch pity place plain plan plane planet plant plastic plate play plaza please pledge plenty plot plug plus pocket poem poet point polar pole police policy polish polite pool poor pop popular pork port pose position positive possess possible post pot potato pound pour powder power praise pray precise predict prefer prepare present press pretty prevent price pride priest prime prince print prior prison private prize probably problem proceed process produce product profile profit program progress project promise prompt proof proper property propose protect proud prove provide public pull pulse pump punch pupil purchase pure purpose push put puzzle quality quantum quarter queen question quick quiet quit quite quote rabbit race radio rail rain raise rally ram range rapid rare rate rather raw reach react read ready real realm reason recall receive recent recipe record recover red reduce refer reflect reform refuse regard region regret regular relate relax release relevant relief rely remain remark remind remote remove rent repair repeat replace reply report represent require rescue research reserve resident resist resolve resort resource respect respond rest result resume retail retain retire return reveal review reward rhythm rice rich ride right ring riot rise risk river road roast rock rocket role roll roof room root rope rose rough round route royal rub rude rug rule run rural rush sad safe sail salad sale salt same sample sand satisfy sauce save say scale scan scare scatter scene scent scheme school science scope score scrap screen screw script sea search season seat second secret section sector secure see seed seek seem segment select self sell send sense sentence series serious serve session set settle seven several severe shade shadow shake shall shame shape share sharp sheep sheet shelf shell shift shine ship shirt shock shoe shoot shop shore short shot should shoulder shout show shower shut shy sick side sigh sight sign signal silent silk silver similar simple since sing single sink sir sister sit site six size skate sketch ski skill skin skirt sky slave sleep slice slide slight slim slip slope slow small smart smell smile smoke smooth snake snap snow so soap soccer social sock soda soft soil solar soldier solid solve some son song soon sorry sort soul sound soup source south space spare spark speak special speed spell spend sphere spill spin spirit split spoke sponsor spoon sport spot spray spread spring square squeeze stable stadium staff stage stair stand star start state station stay steady steak steal steam steel steep steer stem step stick still sting stock stomach stone stop store storm story stove straight strange strap straw stream street stress stretch strict strike string strip stroke strong struggle student studio study stuff stupid style subject submit success such sudden suffer sugar suggest suit summer sun super supply support sure surface surge surprise surround survey survive suspect sustain swallow swan swap swear sweat sweep sweet swim swing switch symbol symptom system table tackle tail take tale talk tall tank tape target task taste tax tea teach team tear tech tell ten tend tennis tent term test text than thank that the their them theme then theory there these they thick thief thin thing think third this thorough those though thought thousand threat three throat through throw thumb thursday thus ticket tide tie tiger tight time tin tiny tip tire title to toast tobacco today toe together toilet token told tomato tomorrow tone tongue tonight too tool tooth top topic torch total touch tough tour toward tower town toy trace track trade traffic trail train transfer trap travel tray tread treasure treat tree trend trial tribe trick trip troop trouble truck true trust truth try tube tuna tune turn twelve twenty twice twin two type ugly ultimate unable uncle under union unit universe unknown unless until unusual update upon upper upset urban urge use used useful user usual utility vacant vacuum vague valid valley value van vapor various vast vehicle velvet vendor venture venue verb verify version very vessel veteran via victim victory video view village vine vintage violin virtual virus visa vision visit visual vital vivid vocal voice volcano volume vote voyage wage waist wait wake walk wall want war warm warn wash waste watch water wave way wealth weapon wear weather web wedding week weird welcome well west wet whale what wheat wheel when where which while whisper white whole why wide wife wild will win wind window wine wing winter wipe wire wise wish with within without witness wolf woman wonder wood wool word work world worry worth would wound wrap wrist write wrong yard year yellow yes yet yield you young your youth zone zoo
""".split()

# Deduplicate, preserving first occurrence (entropy uses the real size).
WORDLIST: list[str] = list(dict.fromkeys(_WORDS))


def load_wordlist(path: str) -> list[str]:
    """Load a custom wordlist file for passphrases.

    Format: one word per line. Blank lines and comment lines (a ``#``
    as the first non-whitespace character) are ignored. Words are
    deduplicated, preserving first occurrence, so the entropy estimate
    uses the real list size.

    Raises ValueError with a plain-language message when the file is
    missing, unreadable, not UTF-8, empty of usable words, or a line
    holds more than one word.
    """
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except FileNotFoundError:
        raise ValueError(f"wordlist file not found: {path}")
    except IsADirectoryError:
        raise ValueError(f"wordlist path is a directory, not a file: {path}")
    except PermissionError:
        raise ValueError(f"wordlist file is not readable: {path}")
    except UnicodeDecodeError:
        raise ValueError(f"wordlist file is not valid UTF-8 text: {path}")
    except OSError as exc:
        raise ValueError(f"cannot read wordlist file {path}: {exc.strerror or exc}")

    words: list[str] = []
    for lineno, raw in enumerate(lines, start=1):
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if any(ch.isspace() for ch in line):
            raise ValueError(
                f"wordlist file {path}: line {lineno} contains whitespace "
                f"— one word per line (got: {line!r})"
            )
        words.append(line)
    words = list(dict.fromkeys(words))
    if not words:
        raise ValueError(
            f"wordlist file {path} contains no usable words "
            f"(empty, or only blank lines and comments)"
        )
    return words


# ---------------------------------------------------------------------------
# Strength meter
# ---------------------------------------------------------------------------
def entropy_bits(pool_size: int, length: int) -> float:
    """Shannon entropy in bits for `length` uniform picks from `pool_size`."""
    if pool_size <= 1 or length <= 0:
        return 0.0
    return length * math.log2(pool_size)


def entropy_bits_no_repeat(pool_size: int, length: int) -> float:
    """Entropy in bits for `length` draws *without replacement* from
    `pool_size` characters (--no-repeat): the first draw has pool_size
    choices, the second pool_size - 1, and so on, so the bits are the
    sum of log2(pool_size - i). Requires length <= pool_size."""
    if pool_size <= 1 or length <= 0:
        return 0.0
    return sum(math.log2(pool_size - i) for i in range(length))


def rating(bits: float) -> str:
    """Human-readable rating for an entropy estimate."""
    if bits < 28:
        return "Very weak"
    if bits < 36:
        return "Weak"
    if bits < 60:
        return "Fair"
    if bits < 80:
        return "Strong"
    if bits < 128:
        return "Very strong"
    return "Excellent"


def strength_label(bits: float) -> str:
    """Short 3-tier label for the entropy meter: WEAK / OK / STRONG.

    Aligned with rating(): Very weak and Weak -> WEAK, Fair and
    Strong -> OK, Very strong and Excellent -> STRONG. The label is
    printed in brackets next to the meter so a quick glance (or a
    script grepping stderr) can tell a usable password from a weak
    one without parsing the full rating text.
    """
    if bits < 36:
        return "WEAK"
    if bits < 80:
        return "OK"
    return "STRONG"


def strength_line(bits: float) -> str:
    return (f"~{bits:.0f} bits of entropy — {rating(bits)} "
            f"[{strength_label(bits)}]")


def _print_meter(text: str) -> None:
    """Print a meter line to stderr, after the passwords on stdout.

    stdout is block-buffered when redirected, so without an explicit
    flush the stderr meter could appear *before* the passwords in
    merged output (``2>&1`` or a log file). Flushing first keeps the
    printed order: passwords, then meter.
    """
    sys.stdout.flush()
    print(text, file=sys.stderr)


def save_passwords(passwords: list[str], path: str) -> None:
    """Append `passwords` to `path`, one per line.

    The file is created with mode 0600 when it does not exist yet —
    passwords are sensitive, so the file must never be created
    world-readable (the 0600 mode is passed to ``os.open`` directly,
    so no umask can widen it). An existing file keeps its own mode
    and is appended to, never truncated.

    Raises ValueError with a plain-language message when the path is
    a directory or the file cannot be opened or written.
    """
    if os.path.isdir(path):
        raise ValueError(f"--save path is a directory, not a file: {path}")
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    except OSError as exc:
        raise ValueError(
            f"cannot open --save file {path}: {exc.strerror or exc}")
    try:
        with os.fdopen(fd, "a", encoding="utf-8") as f:
            for pw in passwords:
                f.write(pw + "\n")
    except OSError as exc:
        raise ValueError(
            f"cannot write --save file {path}: {exc.strerror or exc}")


def _save(passwords: list[str], path: str) -> None:
    """Append `passwords` to `path` (see save_passwords) and confirm
    on stderr — or exit 2 with a clean error when saving fails.

    The note goes to stderr, never stdout, so stdout stays
    machine-parseable (one password per line). It is printed even
    with --quiet: --quiet suppresses the strength meter, not the
    confirmation that passwords were written to a file.
    """
    try:
        save_passwords(passwords, path)
    except ValueError as exc:
        raise fail(str(exc))
    print(f"Saved {len(passwords)} password(s) to {path}", file=sys.stderr)


def _emit(items: list[tuple[str, float]], mode: str, *,
          as_json: bool, quiet: bool, save_path: str | None,
          meter: str) -> None:
    """Print a generated batch in plain or --json form.

    ``items`` is (password, entropy_bits) per password — the bits are
    per item because --pronounceable draws differ slightly, while the
    other modes share one figure. Saving happens before anything is
    printed (a --save failure must not leak a password the user
    believes was saved), and --save always writes the plain passwords
    one per line, even with --json: the file format does not change
    with the stdout format.

    With ``as_json`` stdout is exactly one JSON object —
    ``{"mode": ..., "count": N, "passwords": [{"password": ...,
    "length": ..., "entropy_bits": ..., "rating": ...,
    "strength": ...}, ...]}`` — and the strength meter is not printed
    at all (its figures are in the JSON), so stdout stays parseable
    as-is. Errors never reach here: they stay plain text on stderr
    with exit code 2 and nothing on stdout, JSON mode included.
    """
    passwords = [password for password, _ in items]
    if save_path is not None:
        _save(passwords, save_path)
    if as_json:
        print(json.dumps({
            "mode": mode,
            "count": len(items),
            "passwords": [
                {
                    "password": password,
                    "length": len(password),
                    "entropy_bits": round(bits, 2),
                    "rating": rating(bits),
                    "strength": strength_label(bits),
                }
                for password, bits in items
            ],
        }))
        return
    for password in passwords:
        print(password)
    if not quiet:
        _print_meter(meter)


# ---------------------------------------------------------------------------
# Generation
# ---------------------------------------------------------------------------
def build_charset(
    *,
    lowercase: bool,
    uppercase: bool,
    digits: bool,
    symbols: bool,
    exclude_ambiguous: bool = False,
    exclude_chars: str = "",
) -> tuple[str, list[str]]:
    """Return (pool, required_groups). Each required group contributes
    at least one character to the password when length allows.

    With ``exclude_ambiguous=True`` the look-alike characters
    ``l I 1 O 0 |`` are removed from every group, so a generated
    password can never contain a character that is easily confused
    with another. ``exclude_chars`` removes exactly those characters
    instead (e.g. a site that forbids ``{}``); both removals combine.
    No group becomes empty from --no-ambiguous alone: lowercase keeps
    25 letters, uppercase 24, digits 8, symbols 31. But --exclude-chars
    can empty a group (excluding all ten digits from a digits-only
    password), which raises ValueError instead of generating from an
    empty pool.
    """
    groups: list[str] = []
    if lowercase:
        groups.append(string.ascii_lowercase)
    if uppercase:
        groups.append(string.ascii_uppercase)
    if digits:
        groups.append(string.digits)
    if symbols:
        groups.append(string.punctuation)
    if exclude_ambiguous:
        groups = [g.translate(str.maketrans("", "", AMBIGUOUS_CHARS))
                  for g in groups]
    if exclude_chars:
        groups = [g.translate(str.maketrans("", "", exclude_chars))
                  for g in groups]
    for group in groups:
        if not group:
            raise ValueError(
                "excluding characters leaves a character set empty; "
                "enable another character set or exclude fewer characters"
            )
    return "".join(groups), groups


def generate_password(length: int, pool: str, groups: list[str],
                      *, no_repeat: bool = False) -> str:
    """One password of `length` chars drawn from `pool`.

    When the length allows it, guarantees at least one character from
    every enabled group (so --no-symbols really means "no symbols", and
    a default password always contains all four classes).

    With ``no_repeat=True`` no character appears twice: draws are
    sampled without replacement (``secrets.SystemRandom().sample``),
    which needs ``length <= len(pool)`` — the caller checks that and
    fails cleanly first. The groups are disjoint character sets, so
    the one-per-group picks are already distinct from each other and
    the remaining draws just avoid them.
    """
    if no_repeat:
        rng = secrets.SystemRandom()
        if length < len(groups):
            # Too short to cover every group: just sample uniformly.
            return "".join(rng.sample(pool, length))
        chars = [rng.choice(g) for g in groups]
        rest_pool = [c for c in pool if c not in chars]
        chars += rng.sample(rest_pool, length - len(groups))
        rng.shuffle(chars)
        return "".join(chars)
    if length < len(groups):
        # Too short to cover every group: just draw uniformly.
        return "".join(secrets.choice(pool) for _ in range(length))
    chars = [secrets.choice(g) for g in groups]
    chars += [secrets.choice(pool) for _ in range(length - len(groups))]
    secrets.SystemRandom().shuffle(chars)
    return "".join(chars)


def generate_passphrase(words: int, separator: str,
                        wordlist: list[str] | None = None) -> str:
    pool = WORDLIST if wordlist is None else wordlist
    return separator.join(secrets.choice(pool) for _ in range(words))


# ---------------------------------------------------------------------------
# Custom patterns (--pattern)
#
# A template string where each placeholder draws one random character
# from its set and every other character passes through literally, so
# the shape of the password is fixed while its content stays random:
# "Cvcv-nnnn" gives e.g. "Boru-4821", "ss-nn" gives e.g. "@#-73".
# A backslash escapes a placeholder (or a backslash), so "\C" is a
# literal "C" and "\\" is a literal backslash.
# ---------------------------------------------------------------------------
_VOWELS_LOWER = "aeiou"
_VOWELS_UPPER = "AEIOU"
_PATTERN_PLACEHOLDERS = "CcVvnsx*"

# Placeholder -> what it needs, for the error when its set is disabled.
_PATTERN_NEEDS = {
    "C": "uppercase letters (--no-uppercase disables them)",
    "c": "lowercase letters (--no-lowercase disables them)",
    "V": "uppercase vowels (--no-uppercase disables them)",
    "v": "lowercase vowels (--no-lowercase disables them)",
    "n": "digits (--no-digits disables them)",
    "s": "symbols (--no-symbols disables them)",
    "x": "letters (--no-lowercase and --no-uppercase together disable them)",
    "*": "characters (all character sets are disabled)",
}


def generate_pattern(pattern: str, *, lowercase: bool = True,
                     uppercase: bool = True, digits: bool = True,
                     symbols: bool = True,
                     exclude_ambiguous: bool = False,
                     exclude_chars: str = "") -> tuple[str, float]:
    """A password from a custom template plus its entropy in bits.

    Placeholders: ``C`` uppercase letter, ``c`` lowercase letter,
    ``v`` lowercase vowel, ``V`` uppercase vowel, ``n`` digit,
    ``s`` symbol, ``x`` any letter, ``*`` any character from the
    enabled pool. Any other character is copied literally; a backslash
    escapes a placeholder (``\\C`` is a literal ``C``). Literal
    characters contribute 0 bits; each placeholder contributes
    log2(the size of its set).

    A placeholder whose character set is disabled raises ValueError
    with a plain-language message instead of silently drawing from
    another set, and --no-ambiguous strips the look-alikes from the
    placeholder sets too (as does --exclude-chars, for exactly the
    characters given). A placeholder whose set is enabled but was
    emptied entirely by exclusion raises its own error naming the
    exclusion, not the --no-* flag that never disabled it. The ``*``
    pool is the union of the cleaned groups and is only needed when
    the pattern actually uses ``*``: a pattern that never draws from
    a group must not fail because that group was excluded (a
    letters-only pattern with all digits excluded used to fail in
    build_charset before a single character was drawn). Empty patterns
    and patterns longer than 256 characters are rejected.
    """
    if not pattern:
        raise ValueError("pattern must not be empty")
    if "\n" in pattern or "\r" in pattern:
        # A password is printed (and --save'd) one per line: a literal
        # line break in the template would split one password across
        # two lines, so a downstream reader would see a phantom extra
        # password (and a corrupt --save file). Reject it instead.
        raise ValueError(
            "pattern must not contain line breaks (\\n or \\r): "
            "passwords are printed one per line")

    def clean(chars: str) -> str:
        if exclude_ambiguous:
            chars = chars.translate(str.maketrans("", "", AMBIGUOUS_CHARS))
        if exclude_chars:
            chars = chars.translate(str.maketrans("", "", exclude_chars))
        return chars

    # (placeholder, enabled, raw set) for every placeholder except "*".
    specs: list[tuple[str, bool, str]] = [
        ("C", uppercase, string.ascii_uppercase),
        ("V", uppercase, _VOWELS_UPPER),
        ("c", lowercase, string.ascii_lowercase),
        ("v", lowercase, _VOWELS_LOWER),
        ("x", lowercase or uppercase,
         (string.ascii_lowercase if lowercase else "")
         + (string.ascii_uppercase if uppercase else "")),
        ("n", digits, string.digits),
        ("s", symbols, string.punctuation),
    ]
    pools: dict[str, str] = {}
    # Placeholders whose set is enabled but exclusion emptied it.
    excluded_empty: set[str] = set()
    for placeholder, enabled, raw in specs:
        if not enabled:
            continue
        cleaned = clean(raw)
        if cleaned:
            pools[placeholder] = cleaned
        else:
            excluded_empty.add(placeholder)
    # The "*" pool is the union of the cleaned letter/digit/symbol
    # groups (V/v/x are subsets of those, so they add nothing); a
    # group emptied by exclusion simply contributes nothing, and the
    # pool is only an error when it is totally empty and "*" is used.
    star_pool = "".join(pools.get(p, "") for p in ("C", "c", "n", "s"))

    chars: list[str] = []
    bits = 0.0
    i = 0
    while i < len(pattern):
        ch = pattern[i]
        if ch == "\\" and i + 1 < len(pattern):
            chars.append(pattern[i + 1])
            i += 2
            continue
        if ch in _PATTERN_PLACEHOLDERS:
            if ch == "*":
                choices = star_pool
                if not choices:
                    raise ValueError(
                        "pattern placeholder '*' needs characters "
                        "(all character sets are disabled or excluded)")
            else:
                choices = pools.get(ch)
                if not choices:
                    if ch in excluded_empty:
                        raise ValueError(
                            f"pattern placeholder {ch!r} needs "
                            f"{_PATTERN_NEEDS[ch]}, but every character "
                            f"in that set was excluded (--exclude-chars / "
                            f"--no-ambiguous removed them all)")
                    raise ValueError(
                        f"pattern placeholder {ch!r} needs "
                        f"{_PATTERN_NEEDS[ch]}")
            chars.append(secrets.choice(choices))
            bits += math.log2(len(choices))
        else:
            chars.append(ch)
        i += 1
    if len(chars) > 256:
        raise ValueError(
            f"pattern is too long: {len(chars)} characters (max 256)")
    return "".join(chars), bits


# ---------------------------------------------------------------------------
# Pronounceable passwords (syllable-based)
#
# Passwords are built from random syllables (onset + vowel + optional
# coda), so they read like nonsense words — "bravo-kendo" style — and are
# far easier to remember and type than a random character string, at the
# cost of less entropy per character. Each random choice contributes
# log2(len(table)) bits, so generate_pronounceable() returns the password
# together with an honest entropy estimate for what was actually drawn.
# (The estimate is slightly generous: the final syllable may be truncated
# to hit the exact length, and a consonant run between two vowels can
# occasionally be split two ways. Treat it as an estimate, as usual.)
# ---------------------------------------------------------------------------
_SINGLE_ONSETS = [
    "b", "c", "d", "f", "g", "h", "j", "k", "l", "m", "n", "p",
    "qu", "r", "s", "t", "v", "w", "y", "z",
    "ch", "sh", "th", "ph", "wh",
]
_CLUSTER_ONSETS = [
    "bl", "br", "cl", "cr", "dr", "fl", "fr", "gl", "gr", "kl", "kr",
    "pl", "pr", "sc", "sk", "sl", "sm", "sn", "sp", "st", "str",
    "sw", "tr", "tw",
]
_VOWELS = [
    "a", "e", "i", "o", "u",
    "ai", "au", "ea", "ee", "ei", "ia", "ie", "io", "oa", "oi", "oo",
    "ou", "ue",
]
_CODAS = [
    "b", "d", "f", "g", "k", "l", "m", "n", "p", "r", "s", "t", "x", "z",
    "ch", "ck", "ll", "ng", "nk", "sh", "ss", "st", "th",
]
# C = single onset, K = cluster onset, V = vowel, D = coda.
_SYLLABLE_PATTERNS = ("CV", "CVD", "VD", "KV", "KVD")


def _random_syllable() -> tuple[str, float]:
    """One random syllable plus the entropy (bits) of the choices behind it."""
    pattern = secrets.choice(_SYLLABLE_PATTERNS)
    bits = math.log2(len(_SYLLABLE_PATTERNS))
    tables = {"C": _SINGLE_ONSETS, "K": _CLUSTER_ONSETS,
              "V": _VOWELS, "D": _CODAS}
    parts: list[str] = []
    for slot in pattern:
        table = tables[slot]
        parts.append(secrets.choice(table))
        bits += math.log2(len(table))
    return "".join(parts), bits


def _maybe_capitalize(syllable: str, *, uppercase: bool,
                      lowercase: bool) -> tuple[str, float]:
    """Capitalize a syllable per the enabled cases.

    Both cases enabled: a fair coin flip per syllable (1 bit). Only one
    case enabled: deterministic (0 bits) — and all-uppercase really
    means all-uppercase, so .upper(), not .capitalize()."""
    if uppercase and not lowercase:
        return syllable.upper(), 0.0
    if lowercase and not uppercase:
        return syllable, 0.0
    if secrets.randbelow(2):
        return syllable.capitalize(), 1.0
    return syllable, 1.0


def generate_pronounceable(length: int, *, lowercase: bool = True,
                           uppercase: bool = True, digits: bool = True,
                           symbols: bool = True) -> tuple[str, float]:
    """A pronounceable password of exactly `length` characters.

    Syllables are joined until the target length is reached (the last
    syllable is truncated if it overshoots). When digits/symbols are
    enabled, one of each is inserted at a random position so the result
    still satisfies typical site requirements; the --no-digits and
    --no-symbols flags omit them, and --no-uppercase / --no-lowercase
    control capitalization. At least one syllable character is always
    kept, so very short lengths simply get fewer (or no) extras.

    Returns (password, entropy_bits).
    """
    if not (lowercase or uppercase or digits or symbols):
        raise ValueError("no character sets enabled")
    if not (lowercase or uppercase):
        # Syllables are letters: with both letter cases disabled there is
        # nothing pronounceable to build from. (Previously the code fell
        # through and emitted capitalized syllables anyway, silently
        # ignoring --no-lowercase --no-uppercase.)
        raise ValueError(
            "pronounceable passwords need lowercase or uppercase enabled: "
            "syllables are letters, and both letter cases are disabled"
        )
    extra_sets: list[tuple[str, str]] = []
    if digits:
        extra_sets.append(("digits", string.digits))
    if symbols:
        extra_sets.append(("symbols", string.punctuation))
    # Keep at least one syllable character even for tiny lengths.
    n_extras = min(len(extra_sets), max(0, length - 1))
    base_len = length - n_extras

    syllables: list[str] = []
    bits = 0.0
    total = 0
    any_capitalized = False
    while total < base_len:
        syllable, syl_bits = _random_syllable()
        syllable, cap_bits = _maybe_capitalize(
            syllable, uppercase=uppercase, lowercase=lowercase)
        any_capitalized |= syllable[:1].isupper()
        syllables.append(syllable)
        bits += syl_bits + cap_bits
        total += len(syllable)
    if lowercase and uppercase and not any_capitalized:
        # A coin flip per syllable can leave everything lowercase (~1 in
        # 2**n). Like generate_password() guaranteeing one char per group,
        # guarantee at least one capitalized syllable when both cases are
        # enabled — pick one at random (log2(n) bits).
        idx = secrets.randbelow(len(syllables))
        syllables[idx] = syllables[idx].capitalize()
        bits += math.log2(len(syllables))
    chars = list("".join(syllables)[:base_len])

    inserted: set[str] = set()
    for name, charset in extra_sets[:n_extras]:
        chars.insert(secrets.randbelow(len(chars) + 1),
                     secrets.choice(charset))
        inserted.add(name)
        bits += math.log2(len(charset)) + math.log2(len(chars))
    # The password is a string over the alphabet actually present in
    # it, so its entropy cannot exceed length * log2(that alphabet).
    # Only sets that were really inserted count: for tiny lengths the
    # digit/symbol extras are dropped (at least one syllable character
    # is always kept), so e.g. a 1-char password is just one letter and
    # its cap is log2(52), not log2(94). (Before this fix the cap
    # counted digits and symbols even when none was inserted, and the
    # meter overstated the bits for lengths 1–2.)
    alphabet = (26 if lowercase else 0) + (26 if uppercase else 0) \
        + (10 if "digits" in inserted else 0) \
        + (len(string.punctuation) if "symbols" in inserted else 0)
    bits = min(bits, length * math.log2(alphabet))
    return "".join(chars), bits


# ---------------------------------------------------------------------------
# Excluding patterns (--exclude-pattern)
#
# Some sites forbid a substring (a username, "admin", a year, a
# repeated run) or a shape (no digit at the start, no "123"). Rather
# than shrinking the pool for every password, generate normally and
# reject any candidate the regex matches, drawing again — up to
# --max-tries attempts per password. The check is re.search, so the
# pattern matches anywhere in the candidate, and it applies to every
# mode: random passwords, --pattern, --pronounceable and
# --passphrase (where it matches against the joined words).
# ---------------------------------------------------------------------------
def compile_exclude_pattern(pattern: str | None) -> re.Pattern[str] | None:
    """Compile --exclude-pattern, or None when the flag was not given.

    Raises ValueError with a plain-language message for an invalid
    regular expression, so the CLI can fail cleanly before anything
    is generated. Note an empty pattern is valid regex and matches
    everything, so every candidate is rejected until --max-tries
    runs out — that is the regex's honest meaning, not a special case.
    """
    if pattern is None:
        return None
    try:
        return re.compile(pattern)
    except re.error as exc:
        raise ValueError(
            f"--exclude-pattern is not a valid regular expression: {exc}")


def generate_excluding(make_one, exclude_pattern: re.Pattern[str] | None,
                       max_tries: int, *, what: str = "password",
                       text_of=None):
    """Draw from ``make_one()`` until one avoids ``exclude_pattern``.

    ``make_one`` returns one candidate (a plain string, or a tuple
    such as ``(password, bits)`` — then ``text_of`` picks the string
    to test, defaulting to the candidate itself). With no pattern
    this is a single draw, so existing behaviour is unchanged. When
    every draw matches, raises ValueError after ``max_tries``
    attempts instead of looping forever: a pattern that matches
    almost everything the generator can produce (e.g. excluding
    digits from a digits-only password) must fail loudly, not hang.
    """
    text_of = text_of or (lambda candidate: candidate)
    for _ in range(max_tries):
        candidate = make_one()
        if exclude_pattern is None \
                or not exclude_pattern.search(text_of(candidate)):
            return candidate
    raise ValueError(
        f"could not generate a {what} avoiding the excluded pattern "
        f"{exclude_pattern.pattern!r} after {max_tries} "
        f"{'try' if max_tries == 1 else 'tries'} — the pattern may "
        f"match almost everything this mode can generate; loosen the "
        f"pattern or raise --max-tries")


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------
def parse_args(argv: list[str] | None) -> argparse.Namespace:
    p = argparse.ArgumentParser(
        prog="password_generator.py",
        description="Generate strong passwords and passphrases (stdlib only, offline).",
    )
    p.add_argument("--length", type=int, default=None,
                   help="password length (default: 16)")
    p.add_argument("--count", type=int, default=1,
                   help="how many passwords to generate (default: 1)")
    p.add_argument("--no-lowercase", action="store_true",
                   help="exclude lowercase letters")
    p.add_argument("--no-uppercase", action="store_true",
                   help="exclude uppercase letters")
    p.add_argument("--no-digits", action="store_true",
                   help="exclude digits")
    p.add_argument("--no-symbols", action="store_true",
                   help="exclude symbols/punctuation")
    p.add_argument("--no-ambiguous", action="store_true",
                   help="exclude look-alike characters (l, I, 1, O, 0, |) "
                   "from random passwords and --pattern output; not valid "
                   "with --passphrase or --pronounceable, whose words and "
                   "syllables contain those letters by design")
    p.add_argument("--exclude-chars", metavar="CHARS", default=None,
                   help="exclude exactly these characters from random "
                   "passwords and --pattern placeholder sets (e.g. "
                   "--exclude-chars '{}' for a site that forbids braces; "
                   "combines with --no-ambiguous); not valid with "
                   "--passphrase or --pronounceable, whose words and "
                   "syllables contain letters by design")
    p.add_argument("--no-repeat", action="store_true",
                   help="no character appears twice in a random password "
                   "(draws without replacement; some sites reject "
                   "repeated characters); --length must not exceed the "
                   "pool size after exclusions; not valid with "
                   "--passphrase, --pronounceable or --pattern, whose "
                   "words, syllables and templates repeat characters "
                   "by design")
    p.add_argument("--exclude-pattern", metavar="REGEX", default=None,
                   help="reject generated passwords matching this regular "
                   "expression (searched anywhere in the password) and "
                   "regenerate instead, up to --max-tries attempts "
                   "(e.g. --exclude-pattern 'admin|1234' for passwords "
                   "that must not contain a substring); composes with "
                   "--count, --save, --passphrase, --pattern and "
                   "--pronounceable")
    p.add_argument("--max-tries", type=int, default=None,
                   help="how many times to retry generating a password "
                   "that matches --exclude-pattern before giving up "
                   "(default: 100, 1–10000); only applies with "
                   "--exclude-pattern")
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--passphrase", action="store_true",
                      help="generate a word-based passphrase instead of a password")
    mode.add_argument("--pronounceable", action="store_true",
                      help="generate a syllable-based pronounceable password")
    mode.add_argument("--pattern", metavar="TEMPLATE", default=None,
                      help="generate a password from a custom template: "
                      "C=uppercase letter, c=lowercase letter, "
                      "v=lowercase vowel, V=uppercase vowel, n=digit, "
                      "s=symbol, x=any letter, *=any character; other "
                      "characters are literal, backslash escapes a "
                      "placeholder (e.g. Cvcv-nnnn)")
    p.add_argument("--words", type=int, default=None,
                   help="number of words in a passphrase (default: 4); "
                   "only applies with --passphrase")
    p.add_argument("--separator", default=None,
                   help="word separator for passphrases (default: '-'); "
                   "only applies with --passphrase")
    p.add_argument("--wordlist", metavar="FILE", default=None,
                   help="custom wordlist file for passphrases (one word per "
                   "line; blank lines and #-comments ignored). "
                   "Requires --passphrase.")
    p.add_argument("--save", metavar="FILE", default=None,
                   help="append each generated password/passphrase to FILE, "
                   "one per line (created with mode 0600 if it does not "
                   "exist; an existing file is appended to, never "
                   "truncated); composes with --count, --passphrase, "
                   "--pronounceable and --pattern")
    p.add_argument("--json", action="store_true",
                   help="print one JSON object instead of plain lines: "
                   "{mode, count, passwords: [{password, length, "
                   "entropy_bits, rating, strength}]} for scripting; "
                   "composes with --count, --save, --exclude-pattern "
                   "and every mode; the strength meter is not printed "
                   "(its figures are in the JSON), so --quiet does "
                   "not combine with --json")
    p.add_argument("--quiet", action="store_true",
                   help="print only the password(s), no strength meter; "
                   "not valid with --json, which already suppresses "
                   "the meter")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return p.parse_args(argv)


def _plural(n: int, singular: str, plural: str | None = None) -> str:
    return singular if n == 1 else (plural or singular + "s")


def fail(message: str) -> "SystemExit":
    """Clean, user-facing error: message on stderr, exit code 2, no traceback."""
    print(f"error: {message}", file=sys.stderr)
    return SystemExit(2)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)

    if args.count < 1:
        raise fail("--count must be at least 1")
    if args.count > 100:
        raise fail("--count must be at most 100")

    if args.save is not None and os.path.isdir(args.save):
        # Fail before anything is generated or printed, so a bad
        # --save target never produces partial output.
        raise fail(f"--save path is a directory, not a file: {args.save}")

    if args.json and args.quiet:
        # --quiet suppresses the strength meter; --json already does
        # that (the figures are in the JSON), so combining them would
        # silently ignore --quiet — the same silent-ignore this tool
        # rejects for --words/--separator outside --passphrase.
        raise fail("--json and --quiet do not combine: --json already "
                   "suppresses the strength meter (entropy and rating "
                   "are in the JSON), so there is nothing for --quiet "
                   "to suppress")

    if args.passphrase:
        # Passphrase words are lowercase letters from the word list;
        # the character-set flags used to be silently ignored here,
        # so `--passphrase --no-lowercase --no-uppercase --no-digits
        # --no-symbols` still printed a lowercase passphrase — the
        # exact opposite of --no-lowercase, with no hint the flags
        # did nothing. Reject them instead, like --no-ambiguous and
        # --exclude-chars already are for passphrases.
        charset_flags = [flag for flag, given in (
            ("--no-lowercase", args.no_lowercase),
            ("--no-uppercase", args.no_uppercase),
            ("--no-digits", args.no_digits),
            ("--no-symbols", args.no_symbols),
        ) if given]
        if charset_flags:
            verb = "does" if len(charset_flags) == 1 else "do"
            raise fail(f"{' and '.join(charset_flags)} {verb} not apply "
                       f"with --passphrase: passphrase words are "
                       f"lowercase letters from the word list, so "
                       f"character-set flags have nothing to exclude "
                       f"there")

    if args.wordlist is not None and not args.passphrase:
        raise fail("--wordlist requires --passphrase: custom wordlists "
                   "only apply to passphrases")

    # --words/--separator only apply to passphrases. They used to be
    # silently ignored in password modes, so `--separator _` printed a
    # random password and the user never learned the flag did nothing.
    if not args.passphrase:
        ignored = []
        if args.words is not None:
            ignored.append("--words")
        if args.separator is not None:
            ignored.append("--separator")
        if ignored:
            raise fail(f"{' and '.join(ignored)} only apply with "
                       f"--passphrase: random and pronounceable passwords "
                       f"have no words to count or separate")

    if args.no_ambiguous and (args.passphrase or args.pronounceable):
        raise fail("--no-ambiguous only applies to random passwords: "
                   "passphrase words and pronounceable syllables contain "
                   "look-alike letters (l, o, i, ...) by design, so there "
                   "is nothing to exclude there")

    if args.exclude_chars is not None and (args.passphrase
                                           or args.pronounceable):
        raise fail("--exclude-chars only applies to random passwords: "
                   "passphrase words and pronounceable syllables contain "
                   "letters by design, so there is nothing to exclude there")

    if args.no_repeat and (args.passphrase or args.pronounceable
                           or args.pattern is not None):
        raise fail("--no-repeat only applies to random passwords: "
                   "passphrase words, pronounceable syllables and pattern "
                   "templates repeat characters by design, so there is "
                   "nothing to de-duplicate there")

    # --max-tries is meaningless without a pattern to retry against:
    # silently ignoring it would hide the mistake, the same rule this
    # tool already applies to --words/--separator outside --passphrase.
    if args.max_tries is not None and args.exclude_pattern is None:
        raise fail("--max-tries only applies with --exclude-pattern: "
                   "there is nothing to retry without a pattern to avoid")
    max_tries = 100 if args.max_tries is None else args.max_tries
    if max_tries < 1:
        raise fail("--max-tries must be at least 1")
    if max_tries > 10000:
        raise fail("--max-tries must be at most 10000")
    try:
        exclude_pattern = compile_exclude_pattern(args.exclude_pattern)
    except ValueError as exc:
        raise fail(str(exc))

    if args.passphrase and args.length is not None:
        # --length sets the length of a random password; a passphrase
        # is sized by --words instead. It used to be silently ignored
        # here (the passphrase branch returns before --length is ever
        # validated), so `--passphrase --length 24` printed a 4-word
        # passphrase and the user never learned the flag did nothing —
        # the same silent-ignore this tool already rejects for
        # --words/--separator outside --passphrase and for --length
        # with --pattern. Reject it instead.
        raise fail("--length does not apply with --passphrase: passphrases "
                   "are sized by --words, so use --words to change the "
                   "length")

    if args.passphrase:
        words = args.words if args.words is not None else 4
        separator = args.separator if args.separator is not None else "-"
        if "\n" in separator or "\r" in separator:
            # A passphrase is printed (and --save'd) one per line: a
            # line break in the separator would split one passphrase
            # across several lines, so a reader would see phantom
            # extra passphrases. Reject it instead.
            raise fail("--separator must not contain line breaks (\\n or "
                       "\\r): passphrases are printed one per line")
        if words < 1:
            raise fail("--words must be at least 1")
        if words > 32:
            raise fail("--words must be at most 32")
        if args.wordlist is not None:
            try:
                wordlist = load_wordlist(args.wordlist)
            except ValueError as exc:
                raise fail(str(exc))
            list_desc = (f"custom wordlist {args.wordlist} "
                         f"({len(wordlist)} words)")
        else:
            wordlist = WORDLIST
            list_desc = f"built-in {len(WORDLIST)}-word list"
        bits = entropy_bits(len(wordlist), words)
        try:
            passwords = [generate_excluding(
                lambda: generate_passphrase(words, separator, wordlist),
                exclude_pattern, max_tries, what="passphrase")
                for _ in range(args.count)]
        except ValueError as exc:
            raise fail(str(exc))
        excl_note = (f" (excluded pattern "
                     f"{args.exclude_pattern!r})"
                     if exclude_pattern is not None else "")
        _emit([(password, bits) for password in passwords],
              "passphrase", as_json=args.json, quiet=args.quiet,
              save_path=args.save,
              meter=(f"# passphrase: {words} "
                     f"{_plural(words, 'word')} from the {list_desc}"
                     f"{excl_note} — {strength_line(bits)}"))
        return 0

    # --length is only meaningful for password modes. It used to be
    # validated before the mode branch, so `--passphrase --length 0`
    # failed even though passphrases never use --length; now an explicit
    # --length with --passphrase is rejected above (it was silently
    # ignored, which hid the mistake), and only password modes reach
    # this validation.
    #
    # --pattern sets its own length from the template, so an explicit
    # --length with it is rejected rather than silently ignored (the
    # same rule as --words/--separator outside --passphrase). The
    # default is None so an explicit --length can be told apart from
    # the default 16.
    if args.pattern is not None and args.length is not None:
        raise fail("--length does not apply with --pattern: the pattern "
                   "sets the length")
    length = 16 if args.length is None else args.length
    if length < 1:
        raise fail("--length must be at least 1")
    if length > 256:
        raise fail("--length must be at most 256")

    if args.pattern is not None:
        # A placeholder whose set is disabled raises ValueError; the
        # check runs before any password is printed, so a bad template
        # fails cleanly with no partial output. The charset pool is
        # NOT built here: generate_pattern builds its own placeholder
        # pools, and building the random-password pool first would
        # reject a pattern whose unused group was excluded (a
        # letters-only pattern with all digits excluded must work).
        try:
            passwords = [generate_excluding(
                lambda: generate_pattern(
                    args.pattern,
                    lowercase=not args.no_lowercase,
                    uppercase=not args.no_uppercase,
                    digits=not args.no_digits,
                    symbols=not args.no_symbols,
                    exclude_ambiguous=args.no_ambiguous,
                    exclude_chars=args.exclude_chars or "",
                ),
                exclude_pattern, max_tries, what="pattern password",
                text_of=lambda pair: pair[0])
                for _ in range(args.count)]
        except ValueError as exc:
            raise fail(str(exc))
        # Every draw from one template has the same entropy (same
        # placeholder sets), so one figure covers the whole batch.
        password, bits = passwords[0]
        excl_note = (f" (excluded pattern "
                     f"{args.exclude_pattern!r})"
                     if exclude_pattern is not None else "")
        if args.count == 1:
            meter = (f"# pattern password: template "
                     f"{args.pattern!r} (length {len(password)})"
                     f"{excl_note} — {strength_line(bits)}")
        else:
            meter = (f"# pattern passwords: {args.count} x template "
                     f"{args.pattern!r} (length {len(password)})"
                     f"{excl_note} — {strength_line(bits)}")
        _emit(passwords, "pattern", as_json=args.json,
              quiet=args.quiet, save_path=args.save, meter=meter)
        return 0

    if args.pronounceable:
        if args.no_lowercase and args.no_uppercase:
            raise fail("--pronounceable needs letters: --no-lowercase and "
                       "--no-uppercase together leave no letters for "
                       "syllables (use --no-digits/--no-symbols instead, "
                       "or drop --pronounceable for a digits/symbols-only "
                       "password)")
        # Each password draws a different number of syllables, so their
        # entropy differs. The meter must describe the whole batch, not
        # just the last password drawn: report the weakest one. (Before
        # this fix the loop overwrote `bits` each iteration and the meter
        # printed only the last password's entropy.)
        min_bits: float | None = None
        passwords: list[tuple[str, float]] = []
        try:
            for _ in range(args.count):
                password, pw_bits = generate_excluding(
                    lambda: generate_pronounceable(
                        length,
                        lowercase=not args.no_lowercase,
                        uppercase=not args.no_uppercase,
                        digits=not args.no_digits,
                        symbols=not args.no_symbols,
                    ),
                    exclude_pattern, max_tries,
                    what="pronounceable password",
                    text_of=lambda pair: pair[0])
                passwords.append((password, pw_bits))
                min_bits = pw_bits if min_bits is None else min(min_bits, pw_bits)
        except ValueError as exc:
            raise fail(str(exc))
        assert min_bits is not None  # count >= 1, loop always runs
        excl_note = (f" (excluded pattern "
                     f"{args.exclude_pattern!r})"
                     if exclude_pattern is not None else "")
        if args.count == 1:
            meter = (f"# pronounceable password: length {length}, "
                     f"syllable-based{excl_note} — "
                     f"{strength_line(min_bits)}")
        else:
            meter = (f"# pronounceable passwords: {args.count} x length "
                     f"{length}, syllable-based{excl_note} — weakest "
                     f"{strength_line(min_bits)}")
        _emit(passwords, "pronounceable", as_json=args.json,
              quiet=args.quiet, save_path=args.save, meter=meter)
        return 0

    # The charset pool is built here, not earlier: only the random
    # password branch uses it. --pattern builds its own placeholder
    # pools (a letters-only pattern with all digits excluded must
    # work), and --pronounceable never draws from a pool.
    try:
        pool, groups = build_charset(
            lowercase=not args.no_lowercase,
            uppercase=not args.no_uppercase,
            digits=not args.no_digits,
            symbols=not args.no_symbols,
            exclude_ambiguous=args.no_ambiguous,
            exclude_chars=args.exclude_chars or "",
        )
    except ValueError as exc:
        # --exclude-chars can empty a character set (excluding all ten
        # digits from a digits-only password); that used to be
        # impossible with --no-ambiguous alone, so the call was never
        # wrapped — now it fails cleanly instead of a traceback.
        raise fail(str(exc))
    if not pool:
        raise fail("no character sets enabled: "
                   "you disabled lowercase, uppercase, digits and symbols")

    if args.no_repeat and length > len(pool):
        # Sampling without replacement cannot draw more characters
        # than the pool holds (e.g. --length 20 from a digits-only
        # pool of 10); fail cleanly instead of a ValueError from
        # random.sample deep in the generation loop.
        raise fail(f"--no-repeat needs --length no larger than the "
                   f"character pool ({len(pool)} characters after "
                   f"exclusions); got --length {length}")

    bits = (entropy_bits_no_repeat(len(pool), length) if args.no_repeat
            else entropy_bits(len(pool), length))
    try:
        passwords = [generate_excluding(
            lambda: generate_password(length, pool, groups,
                                      no_repeat=args.no_repeat),
            exclude_pattern, max_tries)
            for _ in range(args.count)]
    except ValueError as exc:
        raise fail(str(exc))
    notes = []
    if args.no_ambiguous:
        notes.append("ambiguous characters excluded")
    if args.exclude_chars:
        notes.append(f"excluded {args.exclude_chars!r}")
    if args.no_repeat:
        notes.append("no repeated characters")
    if exclude_pattern is not None:
        notes.append(f"excluded pattern {args.exclude_pattern!r}")
    exclusion_note = f" ({'; '.join(notes)})" if notes else ""
    _emit([(password, bits) for password in passwords],
          "password", as_json=args.json, quiet=args.quiet,
          save_path=args.save,
          meter=(f"# password: length {length}, {len(pool)}-char pool"
                 f"{exclusion_note} — {strength_line(bits)}"))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
