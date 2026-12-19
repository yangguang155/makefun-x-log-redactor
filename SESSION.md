# Session note — Fastest Log Secret Redactor: Mask PII & Keys

- Contest: "Fastest Log Secret Redactor: Mask PII & Keys"
- Slug: `u-bryanphan-fastest-log-secret-redactor-mask-pii-keys-6f4a7b4f`
- Repo: `yangguang155/makefun-x-log-redactor`
- Contract (kit competition.yaml / RULES.txt): `main.ts` at repo root run as
  `node main.ts` on Node 22, stdlib only (a one-line `main.ts` importing
  `main.mjs` is explicitly allowed); reads the only `/input/<id>.in`, writes
  `/output/<id>.out` (`MAKEFUN_INPUT_DIR` / `MAKEFUN_OUTPUT_DIR` for local
  grading; stdin/stdout not used); input valid UTF-8, at most 4 MiB, no BOM,
  no NUL; 10 hidden logs of about 1.1-2.0 MB, 1.5s cap each; least CPU net
  of the null control among entries passing every test wins. Entry fee
  verified null (free), can_submit true, entries_made 0 via kit status
  before building.

## Process

Quality gate v2 (code): correctness first, at least two optimization rounds
benchmarked on large synthetic logs, percentile estimate; only-correct not
accepted. Reference shape per kit: the brief's three replace calls on UTF-8
text, 0.26s max per hidden run including Node start (do-nothing 0.08-0.12s)
on a grader-like machine; exec-collect 0.27s, line-by-line gated 0.32s,
hand byte scanner 0.49s.

Round 1 (structure, practice log 1.8 MB, this VM Node 24, medians): UTF-8
three replaces 116ms; latin1 three replaces 74ms (key pass 3.2ms, email
pass ~93ms of the first measurement set / ~90% share, card pass 4.3ms);
latin1 decode/encode ~0.1-0.2ms vs UTF-8 2.8/6.2ms. Replacing the email
regex with an indexOf('@')-driven scan (local run scan-back, domain run,
rightmost qualifying dot) and the key regex with an indexOf('_')-driven
scan took the total to about 9ms. A manual card scanner (15ms), exec
/\d{4}/ candidate loops (5.2ms just to count) and unrolled card patterns
all lost to the card regex replace (4.2ms), which also preserves the
sequential \b semantics for free.

Round 2 (fusion + micro): key and email ranges are disjoint (key ranges as
barriers reproduce the [KEY] text of the sequential first pass), so both
scans merge into one concatenation instead of two joins (join ~1.3ms each
at this size); rope concatenation beat parts.join (8.4 -> 7.9ms); sticky
regex run scans tied the charCode table loops; three indexOf searches for
sk_/pk_/mfk_ lost to one '_' scan (4.7 vs 2.4ms); readFileSync latin1 was
slower than Buffer + toString('latin1'). Final practice-log median about
8ms in-process. Self-made 1.5 MB logs (dense / sparse near-miss-heavy /
tricky overlaps / one-line JSON / email-heavy support): about
10 / 5 / 15 / 7 / 10ms vs 29 / 24 / 28 / 25 / 27ms for the three replaces,
outputs byte-equal on every set.

Percentile estimate: the reference spends roughly 0.13-0.18s of CPU beyond
startup per hidden test on grader-like hardware; this entry's in-process
work is about 5-15ms per 1.1-2.0 MB log on a slower local VM, roughly an
order of magnitude under the reference work, with startup (netted by the
null control) dominating what remains. Against a field whose median is the
three-replace shape, estimated around the 90-97th percentile; equally
indexOf-driven entries would be separated by the card pass and startup
noise. This is an estimate, not a measured placing.

## Build / verification

Built locally in `~/workspace/makefun/entries/x-log-redactor/`: `main.mjs`
(stdlib only, header recording why each choice won), `main.ts` one-line
import shim, `README.md` (make.fun badges, run instructions, benchmark and
verification notes), `LICENSE` (MIT), and this `SESSION.md`. Test fixtures
use obviously fake tokens only.

Verified: public examples ex1-brief / ex2-edges / ex3-blank-lines /
p1-practice byte-exact end to end through MAKEFUN_INPUT_DIR /
MAKEFUN_OUTPUT_DIR via `node main.ts`; 143,000 randomized fuzz cases
(fragment soup, tricky-alphabet char soup, structured lines, random bytes
including >= 0x80) byte-identical to a reference implementation of the
brief's three regexes in exact order, covering token/email/card order
interactions (key inside email local part, email followed by card, card
digits inside email), \b boundaries (digits glued to letter/underscore,
five groups, second-group start, 15/17 digits), second @, TLD stopping at
digit/dot, short/uppercase/dash keys, and non-ASCII next to matches.
