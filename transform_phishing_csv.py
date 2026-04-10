import csv
import sys
import re


def clean_text(text):
    # RULE 8 — encode all line breaks as <NEWLINE>
    text = text.replace('\r\n', '<NEWLINE>').replace('\r', '<NEWLINE>').replace('\n', '<NEWLINE>')

    # RULE 2 — fix corrupted NEWLINE tokens
    text = re.sub(r'<NEW\s+LINE>', '<NEWLINE>', text, flags=re.IGNORECASE)
    text = re.sub(r'<NEWLINE(?:LINEBREAK|[A-Z]+)>', '<NEWLINE>', text, flags=re.IGNORECASE)

    # RULE 7 — strip internal double quotes entirely
    text = text.replace('"', '')

    return text.strip()


def normalise_label(row):
    # Check all columns for the word "legitimate" — handles datasets where
    # the label column may use numeric values or phishing_type carries the category
    for value in row.values():
        if value.strip().lower() == 'legitimate':
            return 0

    # Also handle numeric label column explicitly
    label = row.get('label', '').strip().lower()
    if label in ('0', 'legitimate'):
        return 0

    return 1


def remove_subject_prefix(text):
    # Remove leading "Subject: " (case-insensitive) if present
    return re.sub(r'^subject:\s*', '', text, flags=re.IGNORECASE)


def transform_csv(input_file, output_file):
    count_0 = 0
    count_1 = 0

    with open(input_file, newline='', encoding='utf-8') as infile:
        reader = csv.DictReader(infile)

        # Debug: print column names found in the file
        fieldnames = reader.fieldnames
        print(f"Columns found in file: {fieldnames}")

        with open(output_file, 'w', newline='', encoding='utf-8') as outfile:
            outfile.write('text,label\n')

            for i, row in enumerate(reader, start=1):
                # Debug: print first 3 rows raw so we can see what values look like
                if i <= 3:
                    print(f"Row {i} raw: { {k: v for k, v in row.items()} }")

                raw_text = row.get('text', '').strip()

                # Remove "Subject: " prefix
                raw_text = remove_subject_prefix(raw_text)

                # Clean and encode
                text = clean_text(raw_text)
                label = normalise_label(row)

                if label == 0:
                    count_0 += 1
                else:
                    count_1 += 1

                # RULE 6 — self-check
                if '\n' in text or '\r' in text:
                    print(f"WARNING: Raw line break in row {i} after cleaning — skipping.")
                    continue

                outfile.write(f'"{text}",{label}\n')

    print(f"\n--- Label Summary ---")
    print(f"Label 0 (legitimate):  {count_0}")
    print(f"Label 1 (phishing):    {count_1}")
    print(f"Total:                 {count_0 + count_1}")
    print(f"\nDone. Output written to {output_file}")


if __name__ == "__main__":
    input_file = sys.argv[1] if len(sys.argv) > 1 else "input.csv"
    output_file = sys.argv[2] if len(sys.argv) > 2 else "output.csv"
    transform_csv(input_file, output_file)
