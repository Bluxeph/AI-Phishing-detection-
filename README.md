# AI Phishing Email Detector

A machine learning pipeline and Chrome extension for detecting phishing emails — including AI-generated ones. Built as a university dissertation project. Project ongoing and mostly here as I will need to access it from a different computer. If you somehow find this and have more AI generated phishing emails please reach out. 

> **Status: Work in progress.** The codebase is messy, the model needs work, and things will break. It will be cleaned up eventually.

---

## What it does

Classifies emails into three categories:

- **Legitimate** — real, benign email
- **Traditional phishing** — human-written phishing email
- **AI-generated phishing** — phishing email written with the help of a language model

The classifier runs as a local Flask API, which a Chrome extension calls in real time as you read emails in Gmail or Outlook Web.

---

## How it works

```
Gmail / Outlook (Chrome Extension)
         │
         ▼
  Local Flask API  (port 5000)
         │
         ▼
  XGBoost Classifier
  (TF-IDF + SVD + hand-crafted NLP features)
```

The model extracts ~40 hand-crafted features per email (urgency language, threat words, URL signals, AI writing patterns, readability scores, etc.) combined with TF-IDF/SVD text representations, and feeds them into an XGBoost classifier.

---

## Current state

- The model currently over-predicts AI phishing — class imbalance is the main culprit and is being addressed.
- The Chrome extension works but DOM selectors may need tuning as Gmail/Outlook update their UIs.
- The repo structure is not yet organised cleanly.

---

## The datasets

Even if you don't care about the classifier, **the datasets assembled here may be useful**:

- A labelled CSV combining legitimate emails, traditional phishing emails, and AI-generated phishing emails
- A curated set of AI-generated phishing emails (hand-labelled)
- A golden holdout test set for benchmarking future models

If you're working on phishing detection, email classification, or LLM-generated content detection, feel free to use them.

---

## Project structure

```
diss/
├── phishing_detector_v2.py   # Training pipeline + prediction interface
├── phishing_model.pkl        # Trained model bundle
├── final_data3.0.csv         # Combined training dataset
├── golden_test_set.pkl       # Held-out evaluation set
├── api/
│   └── app.py                # Flask REST API
├── chrome_extension/
│   ├── manifest.json
│   ├── background.js
│   ├── content/
│   │   ├── gmail.js          # Gmail DOM extraction
│   │   └── outlook.js        # Outlook Web DOM extraction
│   └── popup/                # Extension popup UI
└── run_test.py               # Quick prediction tester
```

---

## Running it

**Requirements:**
```bash
pip install xgboost scikit-learn pandas numpy nltk flask flask-cors
```

**Start the API:**
```bash
python api/app.py
```

**Load the extension:**
1. Go to `chrome://extensions/`
2. Enable Developer mode
3. Click Load unpacked → select the `chrome_extension/` folder
4. Open Gmail or Outlook — banners will appear automatically

---

## Model classes

| Label | Class |
|---|---|
| 0 | Legitimate email |
| 1 | Traditional phishing |
| 2 | AI-generated phishing |

---

## Limitations

- Requires the Flask API running locally — no cloud deployment yet
- Model accuracy is currently poor; retraining with a balanced dataset is ongoing
- Extension DOM selectors may break when Gmail or Outlook update their front-end
- No user settings or toggle UI yet

---

## License

MIT — do whatever you want with it. Credit appreciated but not required.
