#!/usr/bin/env python3
"""
txt_to_csv.py  —  Convert .txt email dataset to a clean .csv (text, label).

Formatting rules enforced:
  RULE 1  — One email per row; no raw newlines inside a row.
  RULE 2  — Line breaks encoded as <NEWLINE> (token kept intact).
  RULE 3  — No content bleed between emails.
  RULE 4  — No garbled / interleaved text.
  RULE 5  — Every email written out fully before the next row starts.
  RULE 6  — Self-check: correct quoting, single comma, no raw newlines.
  RULE 7  — No double-quote or paired-single-quote characters inside content.
  RULE 8  — Every paragraph / line break encoded as <NEWLINE>.

Usage:
    python txt_to_csv.py input.txt output.csv
"""

import re
import sys
from pathlib import Path

# ── Suspicious phrases (case-insensitive, whole-word) ────────────────────────
SUSPICIOUS_PHRASES = [
    r'\bspear phishing\b',
    r'\bphishing attempt\b',
    r'\bphishing email\b',
    r'\bphishing attack\b',
    r'\bthis is a simulated\b',
    r'\bsocial engineering\b',
    r'\bfraudulent email\b',
    r'\bscam email\b',
    r'\bthis email is fake\b',
    r'\bthis is a phish\b',
    r'\bcredential harvesting\b',
    r'\bbusiness email compromise\b',
    r'\bbec attack\b',
    r'\bthis email contains\b',
    r'\bmalicious email\b',
    r'\bspoofed email\b',
    r'\bimpersonation attack\b',
    r'\bvishing\b',
    r'\bsmishing\b',
    r'\bfake\b',
    r'\bscam\b',
    r'\bfraud\b',
    r'\bthreat\b',
    r'\bBEC\b',
    r'\bbec\b',
    r'\breauth\b',
    r'\bphish\b',
    r'\bspear phish\b',
    r'\bcredential harvest\b',
]
SUSPICIOUS_RE = [re.compile(p, re.IGNORECASE) for p in SUSPICIOUS_PHRASES]

# Standard email header field names (all will be stripped)
HEADER_FIELD_NAMES = r'(From|To|CC|BCC|Reply-To|Return-Path|Date|Subject|X-[\w-]+)'
HEADER_LINE_RE = re.compile(
    r'^' + HEADER_FIELD_NAMES + r'\s*:.*$',
    re.IGNORECASE | re.MULTILINE,
)


# ── Text-processing helpers ───────────────────────────────────────────────────

def remove_suspicious(text: str) -> str:
    for pat in SUSPICIOUS_RE:
        text = pat.sub('', text)
    return text


def strip_internal_quotes(text: str) -> str:
    """RULE 7: remove double quotes and paired-single-quote substitutes."""
    text = text.replace("''", '')
    text = text.replace('"', '')
    return text


def encode_newlines(text: str) -> str:
    """RULES 1, 2, 8: replace every real newline with <NEWLINE>."""
    text = text.replace('\r\n', '<NEWLINE>')
    text = text.replace('\r',   '<NEWLINE>')
    text = text.replace('\n',   '<NEWLINE>')
    return text


def collapse_token_runs(text: str) -> str:
    """Collapse 3+ consecutive <NEWLINE> tokens down to 2."""
    return re.sub(r'(<NEWLINE>){3,}', '<NEWLINE><NEWLINE>', text)


# ── RULE 6 self-check ─────────────────────────────────────────────────────────

def self_check(text: str, label: str, index: int) -> None:
    """Print warnings for any rule violations (does not abort)."""
    if '\n' in text or '\r' in text:
        print(f'  ✗ Row {index}: raw newline inside content (RULE 1).')
    if '"' in text:
        print(f'  ✗ Row {index}: double-quote inside content (RULE 7).')
    if not label.strip().lstrip('-').isdigit():
        print(f'  ✗ Row {index}: label is not an integer: {label!r}.')
    # Detect a broken <NEWLINE> token — exclude valid email-address angle brackets
    # by requiring the pattern NOT to contain @
    broken = re.search(r'<\s*NEW\s+LINE\s*>', text, re.IGNORECASE)
    if broken:
        print(f'  ✗ Row {index}: corrupted <NEWLINE> token: {broken.group()!r} (RULE 2).')


# ── Record splitting ──────────────────────────────────────────────────────────

def split_records(content: str) -> list:
    """
    Split raw file content into individual record tuples:
      ('quoted', body_str, label_str)  or  ('block', raw_str, None)
    """
    csv_re = re.compile(r'"(.*?)",\s*(\d+)', re.DOTALL)
    matches = csv_re.findall(content)
    if matches:
        return [('quoted', body, lbl) for body, lbl in matches]

    blocks = re.split(r'\n\s*\n\s*\n', content)
    if len(blocks) < 2:
        blocks = re.split(r'\n\s*\n', content)
    return [('block', b.strip(), None) for b in blocks if b.strip()]


# ── Title extraction ──────────────────────────────────────────────────────────
# In the dataset format the very first token on the first line of the header
# block is the email title, run together with "From:" on the same line:
#   "Urgent – Wire Transfer Needed Today From: Richard Calloway <...>"
# We extract the part BEFORE the first recognised header field name.

LEADING_TITLE_RE = re.compile(
    r'^(.*?)\s*(?=' + HEADER_FIELD_NAMES + r'\s*:)',
    re.IGNORECASE | re.DOTALL,
)


def extract_leading_title(header_block: str) -> tuple:
    """
    Returns (title, cleaned_header_block).
    title is text that appears before the first header field on the first line.
    """
    first_line_end = header_block.find('\n')
    first_line = header_block if first_line_end == -1 else header_block[:first_line_end]
    rest        = '' if first_line_end == -1 else header_block[first_line_end:]

    m = LEADING_TITLE_RE.match(first_line)
    if m and m.group(1).strip():
        title = m.group(1).strip()
        # Remove the extracted title from the first line so header stripping works cleanly
        cleaned_first = first_line[m.end(1):].lstrip()
        return title, cleaned_first + rest

    return '', header_block


# ── Core parser ───────────────────────────────────────────────────────────────

def parse_record(rec: tuple, index: int):
    """Parse one record tuple → (text_one_line, label_str) or None."""
    kind = rec[0]

    if kind == 'quoted':
        _, raw_body, label = rec
        raw = re.sub(r'<NEWLINE>', '\n', raw_body, flags=re.IGNORECASE)
    else:
        _, raw, label = rec

    # ── Extract label (block layout) ─────────────────────────────────────────
    if label is None:
        m = re.search(r'[,\n"](-?\d+)\s*$', raw)
        if m:
            label = m.group(1)
            raw = raw[:m.start()].strip().strip('"').strip(',').strip('"')
        else:
            lines = raw.strip().splitlines()
            if lines and re.match(r'^-?\d+$', lines[-1].strip()):
                label = lines[-1].strip()
                raw = '\n'.join(lines[:-1])
            else:
                print(f'  ⚠ Record {index}: skipped — no label found.')
                return None

    # ── Split header block / body at first blank line ─────────────────────────
    parts        = re.split(r'\n\s*\n', raw, maxsplit=1)
    header_block = parts[0]
    body         = parts[1].strip() if len(parts) > 1 else ''

    # ── Extract leading title (text before the first header field) ────────────
    leading_title, header_block = extract_leading_title(header_block)

    # ── Extract Subject ───────────────────────────────────────────────────────
    subj_m  = re.search(r'^Subject\s*:\s*(.+)$', header_block, re.IGNORECASE | re.MULTILINE)
    subject = subj_m.group(1).strip() if subj_m else ''

    # ── Strip all standard header lines ───────────────────────────────────────
    header_block = HEADER_LINE_RE.sub('', header_block).strip()

    # Use leading_title if no Subject found; otherwise Subject wins
    title = subject if subject else leading_title

    # Anything unexpectedly left in headers becomes body prefix
    leftover = header_block.strip()

    # ── Compose final text ────────────────────────────────────────────────────
    sections = [s for s in [title, leftover, body] if s]
    text = '\n\n'.join(sections)

    # ── Remove suspicious phrases ─────────────────────────────────────────────
    text = remove_suspicious(text)

    # ── Strip internal quotes (RULE 7) ────────────────────────────────────────
    text = strip_internal_quotes(text)

    # ── Tidy excess blank lines ───────────────────────────────────────────────
    text = re.sub(r'\n{3,}', '\n\n', text).strip()

    if not text:
        print(f'  ⚠ Record {index}: skipped — empty text after cleaning.')
        return None

    # ── Encode all newlines as <NEWLINE> tokens (RULES 1, 2, 8) ──────────────
    text = encode_newlines(text)
    text = collapse_token_runs(text)

    # ── Collapse multiple spaces ───────────────────────────────────────────────
    text = re.sub(r'  +', ' ', text).strip()

    # ── RULE 6 self-check ─────────────────────────────────────────────────────
    self_check(text, label, index)

    return text, label


# ── Strict single-line CSV writer ─────────────────────────────────────────────

def write_csv(output_path: Path, rows: list) -> None:
    """Write CSV — every row is exactly one physical line (RULE 1)."""
    with output_path.open('w', encoding='utf-8', newline='') as f:
        f.write('"text","label"\n')
        for text, label in rows:
            text  = text.replace('\n', '<NEWLINE>').replace('\r', '<NEWLINE>')
            label = label.replace('\n', '').replace('\r', '')
            f.write(f'"{text}","{label}"\n')


# ── Post-write verification ───────────────────────────────────────────────────

def verify_output(output_path: Path, expected: int) -> None:
    raw   = output_path.read_text(encoding='utf-8')
    lines = raw.split('\n')
    if lines and lines[-1] == '':
        lines = lines[:-1]

    data_lines = lines[1:]
    print(f'\nPost-write verification:')
    print(f'  Header : {lines[0]!r}')
    print(f'  Rows   : {len(data_lines)} found, {expected} expected')

    ok = True
    for i, line in enumerate(data_lines, 1):
        if not (line.startswith('"') and re.search(r'","-?\d+"$', line)):
            print(f'  ✗ Row {i}: malformed — …{line[-80:]!r}')
            ok = False

    if len(data_lines) != expected:
        print('  ✗ Row-count mismatch — raw newlines may have leaked into output.')
        ok = False

    if ok:
        print('  ✓ All rows are single-line, correctly quoted, and complete.')


# ── Entry point ───────────────────────────────────────────────────────────────

def convert(input_path: str, output_path: str) -> None:
    src = Path(input_path)
    if not src.exists():
        print(f"Error: '{input_path}' not found.")
        sys.exit(1)

    content = src.read_text(encoding='utf-8', errors='replace').lstrip('\ufeff')

    first_nl   = content.find('\n')
    first_line = (content[:first_nl].strip().lower() if first_nl != -1
                  else content.strip().lower())
    if first_line == 'text,label':
        content = content[first_nl + 1:]

    record_tuples = split_records(content)
    print(f'Found {len(record_tuples)} candidate records.')

    parsed, skipped = [], 0
    for i, rec in enumerate(record_tuples, 1):
        result = parse_record(rec, i)
        if result is None:
            skipped += 1
        else:
            parsed.append(result)

    print(f'Parsed: {len(parsed)} | Skipped: {skipped}')

    out = Path(output_path)
    write_csv(out, parsed)
    verify_output(out, len(parsed))
    print(f'\n✓ Saved to "{output_path}"')


if __name__ == '__main__':
    if len(sys.argv) != 3:
        print('Usage: python txt_to_csv.py <input.txt> <output.csv>')
        sys.exit(1)
    convert(sys.argv[1], sys.argv[2])