// Fastest Log Secret Redactor: Mask PII & Keys (make.fun, Node 22, stdlib only).
//
// Reads the single /input/<id>.in (MAKEFUN_INPUT_DIR / MAKEFUN_OUTPUT_DIR
// override the directories for local grading) and writes /output/<id>.out:
// the input with, in exact order, API tokens /(sk|pk|mfk)_[A-Za-z0-9_-]{12,}/
// replaced by [KEY], emails /[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/
// by [EMAIL], and cards /\b(?:\d{4}[- ]?){3}\d{4}\b/ by [CARD], every other
// byte untouched.
//
// The file is handled as a latin1 string (one char per byte). Every character
// the three patterns name is ASCII, and UTF-8 continuation/lead bytes are
// never ASCII, so byte-wise matching on latin1 is exactly the brief's
// text-wise matching on the valid-UTF-8 input, non-ASCII bytes pass through
// unchanged, and the string stays one-byte (no UTF-8 decode/encode cost).
//
// Why not the brief's three replace calls? Measured on the 1.8 MB practice
// log, the email replace alone is ~90% of the work: its pattern starts with a
// character class, so the regex engine tries (and backtracks) at nearly every
// word character. Instead:
//   - Keys: jump between '_' with indexOf, check the 2-3 prefix chars, scan
//     the [A-Za-z0-9_-] run; a match needs a run of 12+.
//   - Emails: jump between '@' with indexOf. For each '@', the local part is
//     the maximal local-charset run ending there (the regex's leftmost match
//     for that '@' starts at that run's start), and the domain is the maximal
//     [A-Za-z0-9.-] run after it; the regex's greedy domain with backtracking
//     picks the rightmost dot that has at least one domain char before it and
//     at least two letters after it, the TLD being the maximal letter run.
//     Key ranges act as barriers, exactly as the [KEY] text written by the
//     sequential first pass would: a local run is clamped past a key ending
//     before the '@' (a key inside an email's local part is redacted first,
//     leaving no email), and a domain run is truncated at a key starting
//     inside it. Scan-back/scan-forward ranges for successive '@' are
//     disjoint, so the pass is linear even on near-miss-heavy logs.
//   - Cards: one regex replace on the joined text, so \b sees the ']' of a
//     preceding [KEY]/[EMAIL] exactly as the sequential third pass would
//     (e.g. an email immediately followed by 16 digits). A hand scanner and
//     exec-candidate loops both measured slower than V8's regex here.
// Key and email ranges are disjoint and merged in one concatenation (a rope
// the card replace flattens once), so the text is copied about twice total.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs';

const LOCAL = new Uint8Array(256), DOMAIN = new Uint8Array(256),
      KEYRUN = new Uint8Array(256), LETTER = new Uint8Array(256);
for (let c = 0; c < 256; c++) {
  const alnum = (c >= 48 && c <= 57) || (c >= 65 && c <= 90) || (c >= 97 && c <= 122);
  LETTER[c] = (c >= 65 && c <= 90) || (c >= 97 && c <= 122) ? 1 : 0;
  LOCAL[c] = alnum || c === 46 || c === 95 || c === 37 || c === 43 || c === 45 ? 1 : 0; // . _ % + -
  DOMAIN[c] = alnum || c === 46 || c === 45 ? 1 : 0; // . -
  KEYRUN[c] = alnum || c === 95 || c === 45 ? 1 : 0; // _ -
}
const CARD_RE = /\b(?:\d{4}[- ]?){3}\d{4}\b/g;

function redact(s) {
  const n = s.length;
  // Pass 1 ranges: API keys, flat [start, end, start, end, ...].
  const keys = [];
  let pos = 0, lastEnd = 0;
  for (;;) {
    const i = s.indexOf('_', pos);
    if (i < 0) break;
    if (i < 2 || s.charCodeAt(i - 1) !== 107) { pos = i + 1; continue; } // 'k' before '_'
    const a = s.charCodeAt(i - 2);
    let start = -1;
    if (a === 115 || a === 112) start = i - 2; // sk_ / pk_
    else if (a === 102 && i >= 3 && s.charCodeAt(i - 3) === 109) start = i - 3; // mfk_
    if (start < 0 || start < lastEnd) { pos = i + 1; continue; }
    let r = i + 1;
    while (r < n && KEYRUN[s.charCodeAt(r)]) r++;
    if (r - i - 1 >= 12) { keys.push(start, r); lastEnd = r; pos = r; }
    else pos = i + 1;
  }
  // Pass 2 ranges: emails, key ranges as barriers.
  const emails = [];
  let ki = 0; // first key not yet known to end at/before the current '@'
  pos = 0;
  let resume = 0;
  for (;;) {
    const i = s.indexOf('@', pos);
    if (i < 0) break;
    while (ki < keys.length && keys[ki + 1] <= i) ki += 2;
    let ls = i;
    while (ls > resume && LOCAL[s.charCodeAt(ls - 1)]) ls--;
    if (ki >= 2 && keys[ki - 1] > ls) ls = keys[ki - 1];
    if (ls === i) { pos = i + 1; continue; }
    let dEnd = i + 1;
    while (dEnd < n && DOMAIN[s.charCodeAt(dEnd)]) dEnd++;
    if (ki < keys.length && keys[ki] < dEnd) dEnd = keys[ki];
    let end = -1;
    for (let p = dEnd - 1; p > i + 1; p--) {
      if (s.charCodeAt(p) !== 46) continue;
      if (p + 2 >= dEnd || !LETTER[s.charCodeAt(p + 1)] || !LETTER[s.charCodeAt(p + 2)]) continue;
      let t = p + 3;
      while (t < dEnd && LETTER[s.charCodeAt(t)]) t++;
      end = t;
      break;
    }
    if (end < 0) { pos = i + 1; continue; }
    emails.push(ls, end);
    resume = end;
    pos = end;
  }
  let out;
  if (!keys.length && !emails.length) {
    out = s;
  } else {
    out = '';
    let a = 0, b = 0, last = 0;
    while (a < keys.length || b < emails.length) {
      if (b >= emails.length || (a < keys.length && keys[a] < emails[b])) {
        out += s.slice(last, keys[a]) + '[KEY]';
        last = keys[a + 1];
        a += 2;
      } else {
        out += s.slice(last, emails[b]) + '[EMAIL]';
        last = emails[b + 1];
        b += 2;
      }
    }
    out += s.slice(last);
  }
  // Pass 3: cards, on the joined text so \b matches the sequential order.
  return out.replace(CARD_RE, '[CARD]');
}

const inDir = process.env.MAKEFUN_INPUT_DIR || '/input';
const outDir = process.env.MAKEFUN_OUTPUT_DIR || '/output';
const name = readdirSync(inDir).find((f) => f.endsWith('.in'));
const text = readFileSync(inDir + '/' + name).toString('latin1');
writeFileSync(outDir + '/' + name.slice(0, -3) + '.out', Buffer.from(redact(text), 'latin1'));
