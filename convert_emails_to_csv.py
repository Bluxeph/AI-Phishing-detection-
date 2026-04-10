import os
import csv

# ── Configuration ──────────────────────────────────────────────────────────────
INPUT_FOLDER = "AI_Phishing_emails"   # folder containing your .txt email files
OUTPUT_FILE  = "ai_phishing.csv"
LABEL        = 2

# ── Helpers ────────────────────────────────────────────────────────────────────

def clean_text(text: str) -> str:
    """
    Prepares raw email text for CSV storage:
      - Strips leading/trailing whitespace
      - Replaces all line breaks (and combinations) with <NEWLINE>
      - Removes any internal double quotes to prevent CSV corruption
      - Collapses multiple consecutive <NEWLINE> tokens to <NEWLINE><NEWLINE> max
    """
    # Normalise Windows and Mac line endings to Unix
    text = text.replace("\r\n", "\n").replace("\r", "\n")

    # Replace every newline with the token
    text = text.replace("\n", "<NEWLINE>")

    # Collapse runs of more than 2 consecutive <NEWLINE> tokens
    import re
    text = re.sub(r"(<NEWLINE>){3,}", "<NEWLINE><NEWLINE>", text)

    # Remove internal double quotes (Rule 7)
    text = text.replace('"', "")

    # Remove any residual single-quote pairs from previous corruption
    text = text.replace("''", "")

    return text.strip()


def validate_row(text: str, filename: str) -> bool:
    """Basic sanity checks on a processed row."""
    if not text:
        print(f"  WARNING: {filename} produced empty text — skipping.")
        return False
    if len(text.split()) < 5:
        print(f"  WARNING: {filename} is suspiciously short ({len(text.split())} words) — skipping.")
        return False
    # Check for broken token variants
    import re
    broken = re.findall(r"<NEW\s+LINE|<NEWLINE[A-Z]", text)
    if broken:
        print(f"  WARNING: {filename} contains broken token(s): {broken} — included but check manually.")
    return True


# ── Main ───────────────────────────────────────────────────────────────────────

def main():
    if not os.path.isdir(INPUT_FOLDER):
        print(f"ERROR: Folder '{INPUT_FOLDER}' not found.")
        print(f"       Place this script in the same directory as the '{INPUT_FOLDER}' folder.")
        return

    # Collect all .txt files, sorted naturally
    files = sorted([
        f for f in os.listdir(INPUT_FOLDER)
        if f.lower().endswith(".txt")
    ])

    if not files:
        print(f"ERROR: No .txt files found in '{INPUT_FOLDER}'.")
        return

    print(f"Found {len(files)} .txt files in '{INPUT_FOLDER}'.")

    rows = []
    skipped = 0

    for filename in files:
        filepath = os.path.join(INPUT_FOLDER, filename)
        try:
            with open(filepath, "r", encoding="utf-8") as f:
                raw = f.read()
        except UnicodeDecodeError:
            # Fall back to latin-1 if UTF-8 fails
            with open(filepath, "r", encoding="latin-1") as f:
                raw = f.read()

        cleaned = clean_text(raw)

        if not validate_row(cleaned, filename):
            skipped += 1
            continue

        rows.append({"text": cleaned, "label": LABEL})

    # Write CSV
    with open(OUTPUT_FILE, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(
            f,
            fieldnames=["text", "label"],
            quoting=csv.QUOTE_ALL,      # wraps every field in double quotes
        )
        writer.writeheader()
        writer.writerows(rows)

    print(f"\nDone.")
    print(f"  Emails processed: {len(rows)}")
    print(f"  Emails skipped:   {skipped}")
    print(f"  Label assigned:   {LABEL} (AI-generated phishing)")
    print(f"  Output file:      {OUTPUT_FILE}")

    # Preview first row
    if rows:
        preview = rows[0]["text"]
        print(f"\nPreview of first row (first 120 chars):")
        print(f"  {preview[:120]}...")


if __name__ == "__main__":
    main()
