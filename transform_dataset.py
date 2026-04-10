import pandas as pd

# ── Configuration ──────────────────────────────────────────────────────────────
INPUT_FILE  = "Phishing_validation_emails.csv"   # change to your file name
OUTPUT_FILE = "testing_dataset.csv"

# ── Load ───────────────────────────────────────────────────────────────────────
df = pd.read_csv(INPUT_FILE, encoding="utf-8")

# ── Rename columns ─────────────────────────────────────────────────────────────
df = df.rename(columns={
    "Email Text": "text",
    "Email Type": "label",
})

# ── Transform labels ───────────────────────────────────────────────────────────
df["label"] = df["label"].map({
    "Safe Email":     0,
    "Phishing Email": 2,
})

# ── Validate ───────────────────────────────────────────────────────────────────
invalid = df["label"].isna().sum()
if invalid > 0:
    print(f"WARNING: {invalid} rows had unrecognised label values and will be dropped.")
    df = df.dropna(subset=["label"])

df["label"] = df["label"].astype(int)

# ── Save ───────────────────────────────────────────────────────────────────────
df.to_csv(OUTPUT_FILE, index=False)

print(f"Done.")
print(f"  Rows saved:  {len(df)}")
print(f"  Safe   (0):  {(df['label'] == 0).sum()}")
print(f"  Phishing (2):{(df['label'] == 2).sum()}")
print(f"  Output file: {OUTPUT_FILE}")
