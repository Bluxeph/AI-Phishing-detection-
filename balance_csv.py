import csv
import sys
import random


def balance_csv(input_file, output_file, target=2000, seed=42):
    rows_0 = []
    rows_1 = []
    rows_2 = []
    seen = set()
    duplicates = 0

    with open(input_file, newline='', encoding='utf-8') as f:
        reader = csv.DictReader(f)
        for row in reader:
            text = row['text'].strip()

            # Deduplicate on text content
            if text in seen:
                duplicates += 1
                continue
            seen.add(text)

            label = row['label'].strip()
            if label == '0':
                rows_0.append(row)
            elif label == '1':
                rows_1.append(row)
            elif label == '2':
                rows_2.append(row)

    print(f"Duplicates removed: {duplicates}")
    print(f"After dedup — label-0: {len(rows_0)}, label-1: {len(rows_1)}, label-2: {len(rows_2)}")

    random.seed(seed)
    sample_0 = random.sample(rows_0, min(target, len(rows_0)))
    sample_1 = random.sample(rows_1, min(target, len(rows_1)))
    sample_2 = rows_2  # label 2 kept in full

    combined = sample_0 + sample_1 + sample_2
    random.shuffle(combined)

    with open(output_file, 'w', newline='', encoding='utf-8') as f:
        f.write('text,label\n')
        for row in combined:
            f.write(f'"{row["text"]}",{row["label"]}\n')

    print(f"\n--- Summary ---")
    print(f"Label 0: {len(sample_0)}")
    print(f"Label 1: {len(sample_1)}")
    print(f"Label 2: {len(sample_2)}")
    print(f"Total:   {len(combined)}")
    print(f"Output written to: {output_file}")


if __name__ == "__main__":
    if len(sys.argv) < 2:
        print("Usage: python balance_csv.py input.csv [output.csv] [target_per_label]")
        sys.exit(1)

    input_file = sys.argv[1]
    output_file = sys.argv[2] if len(sys.argv) > 2 else "balanced.csv"
    target = int(sys.argv[3]) if len(sys.argv) > 3 else 2000

    balance_csv(input_file, output_file, target)
