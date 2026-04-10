"""
=============================================================================
AI PHISHING EMAIL DETECTOR -- XGBoost Training Pipeline
=============================================================================
Trains a 3-class classifier to distinguish between:
    Class 0 -- Legitimate (real) email
    Class 1 -- Traditional (human-written) phishing email
    Class 2 -- AI-generated phishing email

INPUT:
    phishing_dataset.csv -- single combined CSV with columns:
        text  : email subject + space + email body (may contain <NEWLINE> tokens)
        label : 0 = legitimate, 1 = traditional phishing, 2 = AI phishing

OUTPUT:
    phishing_model.pkl -- portable model bundle for Flask API / Chrome extension

USAGE:
    python phishing_detector.py

REQUIREMENTS:
    pip install xgboost scikit-learn pandas numpy nltk
=============================================================================
"""

import os
import re
import sys
import json
import shutil
import pickle
import logging
import warnings
import numpy as np
import pandas as pd

from collections import Counter
from urllib.parse import urlparse

import xgboost as xgb
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    classification_report, confusion_matrix,
    accuracy_score, roc_auc_score
)
from sklearn.utils.class_weight import compute_sample_weight
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.decomposition import TruncatedSVD

import nltk
from nltk.tokenize import word_tokenize, sent_tokenize
from nltk.corpus import stopwords

warnings.filterwarnings("ignore")
logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
log = logging.getLogger(__name__)


# -----------------------------------------------------------------------------
# CONFIGURATION
# -----------------------------------------------------------------------------

CONFIG = {
    "dataset_path":       "final_data3.0.csv",
    "output_model_path":  "phishing_model.pkl",
    "golden_test_path":   "golden_test_set.pkl",
    "model_history_dir":  "model_versions",
    "test_size":          0.2,
    "golden_size":        0.1,
    "random_state":       42,
    "tfidf_max_features": 3000,
    "svd_components":     100,
    "min_text_words":     5,
    "min_f1_threshold":   0.02,
}

CLASS_NAMES = ["legitimate", "traditional_phishing", "ai_phishing"]


# -----------------------------------------------------------------------------
# NLTK SETUP
# -----------------------------------------------------------------------------

def ensure_nltk():
    for pkg, finder in [
        ("punkt",                      "tokenizers/punkt"),
        ("punkt_tab",                  "tokenizers/punkt_tab"),
        ("stopwords",                  "corpora/stopwords"),
        ("averaged_perceptron_tagger", "taggers/averaged_perceptron_tagger"),
    ]:
        try:
            nltk.data.find(finder)
        except LookupError:
            log.info(f"Downloading NLTK resource: {pkg}")
            nltk.download(pkg, quiet=True)

ensure_nltk()
STOPWORDS = set(stopwords.words("english"))


# -----------------------------------------------------------------------------
# WORD LISTS
# -----------------------------------------------------------------------------

URGENCY_WORDS = {
    "urgent", "immediately", "asap", "now", "today", "tonight", "deadline",
    "expires", "expiring", "limited", "quickly", "hurry", "fast", "instant",
    "critical", "emergency", "time-sensitive", "prompt", "priority",
    "right away", "without delay", "by end of day", "by eod", "within hours",
    "last chance", "final notice", "overdue", "past due", "act now",
}

THREAT_WORDS = {
    "arrest", "prosecute", "prosecution", "legal action", "lawsuit", "sue",
    "suspended", "suspension", "terminated", "termination", "disabled",
    "blocked", "frozen", "penalty", "fine", "consequences", "authorities",
    "police", "court", "warrant", "illegal", "fraud", "criminal",
    "winding up", "insolvency", "proceedings", "compliance", "violation",
    "ccj", "county court", "high court", "freezing order", "injunction",
    "director disqualification", "criminal referral", "prosecution",
}

GREED_WORDS = {
    "won", "winner", "winning", "prize", "reward", "lottery", "jackpot",
    "million", "inheritance", "claim", "congratulations", "selected",
    "chosen", "exclusive", "offer", "free", "bonus", "investment",
    "profit", "returns", "guaranteed", "unclaimed",
}

SECRECY_WORDS = {
    "confidential", "strictly confidential", "secret", "discreet",
    "discretion", "do not discuss", "do not share", "do not tell",
    "keep this between", "between us", "private", "not to be shared",
    "tell no one", "do not mention", "eyes only", "keep this to yourself",
    "do not raise", "do not copy", "do not log",
}

AUTHORITY_WORDS = {
    "hmrc", "irs", "government", "official", "police", "court", "legal",
    "compliance", "regulation", "authority", "department", "ministry",
    "federal", "national", "official notice", "important notice",
    "dvla", "home office", "border force", "companies house",
    "solicitor", "llb", "barrister", "qc", "legal counsel",
}

GREETING_WORDS = {
    "dear", "hello", "hi", "greetings", "good morning",
    "good afternoon", "good evening", "to whom it may concern",
}

SIGN_OFF_WORDS = {
    "regards", "sincerely", "best", "kind regards", "yours",
    "thanks", "thank you", "best wishes", "warm regards", "faithfully",
    "cheers", "yours sincerely", "yours faithfully",
}

# Phrases characteristic of AI-generated prose
AI_FILLER_PHRASES = [
    r"i hope this (message |email |)finds you well",
    r"i am (writing|reaching out) to (inform|let you know|notify)",
    r"please (do not hesitate|feel free) to (contact|reach out)",
    r"thank you for your (prompt |)attention",
    r"as per our (records|previous|earlier)",
    r"kindly (note|be advised|ensure)",
    r"further to (our|my|the)",
    r"please be (advised|informed|aware)",
    r"we (wish to|would like to) (inform|notify|advise)",
    r"in (light|view) of the (above|foregoing|circumstances)",
    r"i trust (you are|this finds you)",
    r"i hope (you are|this email finds)",
    r"as (previously|previously) (discussed|mentioned|advised)",
    r"please (ensure|note) that",
    r"this is (to inform|a reminder)",
]

_CAPS_WHITELIST = {
    "I", "Dear", "Hello", "Hi", "The", "A", "An", "We",
    "You", "He", "She", "They", "It", "Our", "Your", "My",
    "This", "Please", "If", "As", "To", "In", "For", "With",
}

URL_PATTERN = re.compile(
    r"http[s]?://(?:[a-zA-Z]|[0-9]|[$\-_@.&+!*\(\),]|(?:%[0-9a-fA-F]{2}))+",
    re.IGNORECASE
)

SUSPICIOUS_TLDS = {
    ".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".click", ".link",
    ".online", ".site", ".web", ".info", ".biz", ".top", ".club",
    ".today", ".live", ".net",
}

SUSPICIOUS_URL_KEYWORDS = [
    "verify", "secure", "login", "account", "update", "confirm",
    "banking", "alert", "suspended", "recovery", "validation",
    "authenticate", "credential", "reset", "unlock", "reauth",
    "settle", "payment", "portal", "staff", "migrate",
]

URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly",
    "buff.ly", "rebrand.ly", "short.io", "tiny.cc",
}


# -----------------------------------------------------------------------------
# SECTION 1 -- DATA LOADING & CLEANING
# -----------------------------------------------------------------------------

def decode_newlines(text: str) -> str:
    """Decode <NEWLINE> tokens and common corruption variants."""
    if not isinstance(text, str):
        return ""
    text = re.sub(r"<NEW\s*LINE\s*>", "\n", text, flags=re.IGNORECASE)
    text = re.sub(r"<NEWLINE\w*>",    "\n", text, flags=re.IGNORECASE)
    return text.strip()


def is_corrupt(text: str, min_words: int = 5) -> tuple:
    """
    Returns (is_corrupt: bool, reason: str).
    Checks for rows that are malformed or too short to be useful.
    """
    if not isinstance(text, str) or len(text.strip()) == 0:
        return True, "empty text"

    words = text.split()
    if len(words) < min_words:
        return True, f"too short ({len(words)} words)"

    # Residual broken tokens
    if re.search(r"<NEW\s+LINE|<NEWLINE[A-Z]", text, re.IGNORECASE):
        return True, "broken NEWLINE token"

    # Suspiciously high mid-sentence capitalisation (content bleed)
    if len(words) > 10:
        mid_caps = sum(
            1 for w in words[3:]
            if w and w[0].isupper() and w not in _CAPS_WHITELIST
        )
        if (mid_caps / len(words)) > 0.50:
            return True, "suspected content bleed"

    return False, ""


def load_dataset(path: str) -> pd.DataFrame:
    """
    Load the combined dataset CSV.
    Expected columns: text, label
    Cleans, decodes, and validates all rows.
    """
    log.info(f"Loading dataset: {path}")

    if not os.path.exists(path):
        log.error(f"File not found: {path}")
        sys.exit(1)

    # Try UTF-8 first, fall back to latin-1
    for encoding in ("utf-8", "latin-1", "utf-8-sig"):
        try:
            df = pd.read_csv(path, encoding=encoding, on_bad_lines="skip")
            break
        except Exception:
            continue
    else:
        log.error(f"Could not read {path} with any supported encoding.")
        sys.exit(1)

    log.info(f"  Raw rows loaded: {len(df)}")

    # Normalise column names
    df.columns = [c.strip().lower().replace(" ", "_") for c in df.columns]

    # Accept common column name variants
    rename = {}
    for col in df.columns:
        if col in ("text", "email", "message", "body", "content", "email_text"):
            rename[col] = "text"
        elif col in ("label", "class", "target", "category", "type"):
            rename[col] = "label"
    df = df.rename(columns=rename)

    if "text" not in df.columns:
        log.error(f"No text column found. Columns present: {list(df.columns)}")
        sys.exit(1)
    if "label" not in df.columns:
        log.error(f"No label column found. Columns present: {list(df.columns)}")
        sys.exit(1)

    # Drop rows with missing values
    before = len(df)
    df = df.dropna(subset=["text", "label"]).reset_index(drop=True)
    if len(df) < before:
        log.warning(f"  Dropped {before - len(df)} rows with missing values.")

    # Validate labels
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    invalid_labels = df["label"].isna() | ~df["label"].isin([0, 1, 2])
    if invalid_labels.sum() > 0:
        log.warning(f"  Dropping {invalid_labels.sum()} rows with invalid labels.")
        df = df[~invalid_labels].reset_index(drop=True)

    df["label"] = df["label"].astype(int)

    # Decode <NEWLINE> tokens
    df["text"] = df["text"].apply(decode_newlines)

    # Remove corrupt rows
    corruption_results = df["text"].apply(lambda t: is_corrupt(t, CONFIG["min_text_words"]))
    corrupt_mask   = corruption_results.apply(lambda r: r[0])
    dropped_reasons = Counter(r[1] for r in corruption_results if r[0])
    df = df[~corrupt_mask].reset_index(drop=True)
    if dropped_reasons:
        log.warning(f"  Dropped corrupt rows:")
        for reason, count in dropped_reasons.most_common():
            log.warning(f"    {count:4d}  -- {reason}")

    # Report class distribution
    log.info(f"  Clean rows: {len(df)}")
    dist = df["label"].value_counts().sort_index()
    for lbl, count in dist.items():
        log.info(f"    Class {lbl} ({CLASS_NAMES[lbl]}): {count} rows")

    # Shuffle
    df = df.sample(frac=1, random_state=CONFIG["random_state"]).reset_index(drop=True)

    return df[["text", "label"]]


# -----------------------------------------------------------------------------
# SECTION 2 -- NLP FEATURE EXTRACTION
# -----------------------------------------------------------------------------

def count_hits(text: str, word_list: set) -> int:
    t = text.lower()
    return sum(
        1 for phrase in word_list
        if re.search(r"\b" + re.escape(phrase) + r"\b", t)
    )


def extract_urls(text: str) -> list:
    return URL_PATTERN.findall(text)


def url_features(urls: list) -> dict:
    if not urls:
        return {
            "url_count": 0, "has_ip_url": 0, "has_shortener": 0,
            "has_suspicious_tld": 0, "has_suspicious_url_keyword": 0,
            "avg_url_length": 0.0,
        }
    has_ip = has_short = has_tld = has_kw = 0
    lengths = []
    for url in urls:
        lengths.append(len(url))
        try:
            parsed = urlparse(url)
            domain = parsed.netloc.lower()
            if re.match(r"\d+\.\d+\.\d+\.\d+", domain):
                has_ip = 1
            if any(s in domain for s in URL_SHORTENERS):
                has_short = 1
            if any(domain.endswith(t) for t in SUSPICIOUS_TLDS):
                has_tld = 1
            if any(k in url.lower() for k in SUSPICIOUS_URL_KEYWORDS):
                has_kw = 1
        except Exception:
            pass
    return {
        "url_count":                  len(urls),
        "has_ip_url":                 has_ip,
        "has_shortener":              has_short,
        "has_suspicious_tld":         has_tld,
        "has_suspicious_url_keyword": has_kw,
        "avg_url_length":             round(float(np.mean(lengths)), 2),
    }


def sentence_uniformity(sentences: list) -> float:
    """High uniformity = AI-like. Returns 0.0-1.0."""
    if len(sentences) < 2:
        return 0.5
    lengths = [len(s.split()) for s in sentences if s.split()]
    if not lengths or np.mean(lengths) == 0:
        return 0.5
    cv = np.std(lengths) / np.mean(lengths)
    return round(float(max(0.0, min(1.0, 1.0 - cv))), 4)


def type_token_ratio(words: list) -> float:
    if not words:
        return 0.0
    return round(len(set(words)) / len(words), 4)


def count_syllables(word: str) -> int:
    word = word.lower().strip(".,!?\"'")
    if not word:
        return 1
    count = len(re.findall(r"[aeiouy]+", word))
    if word.endswith("e") and count > 1:
        count -= 1
    return max(1, count)


def flesch_score(text: str, sentences=None, words=None) -> float:
    if sentences is None or words is None:
        try:
            sentences = sent_tokenize(text)
            words     = text.split()
        except Exception:
            sentences = [text]
            words     = text.split()
    if not sentences or not words:
        return 0.0
    syllables       = sum(count_syllables(w) for w in words)
    words_per_sent  = len(words) / len(sentences)
    sylls_per_word  = syllables / len(words)
    score = 206.835 - (1.015 * words_per_sent) - (84.6 * sylls_per_word)
    return round(float(max(0.0, min(100.0, score))), 2)


def count_ai_fillers(text: str) -> int:
    t = text.lower()
    return sum(1 for p in AI_FILLER_PHRASES if re.search(p, t))


def extract_features(text: str) -> dict:
    """Extract full NLP feature vector from a single email text string."""

    text_lower = text.lower()

    # Tokenise
    try:
        words     = word_tokenize(text_lower)
        sentences = sent_tokenize(text)
    except Exception:
        words     = text_lower.split()
        sentences = [text]

    alpha_words = [w for w in words if w.isalpha()]

    # URLs
    urls      = extract_urls(text)
    url_feats = url_features(urls)

    # Counts
    word_count      = len(alpha_words)
    sent_count      = max(1, len(sentences))
    avg_sent_len    = round(word_count / sent_count, 2)
    char_count      = len(text)

    # Capitalisation & punctuation
    raw_words         = text.split()
    upper_words       = [w for w in raw_words if w.isupper() and len(w) > 1]
    caps_ratio        = round(len(upper_words) / max(1, len(raw_words)), 4)
    exclamation_count = text.count("!")
    question_count    = text.count("?")
    ellipsis_count    = text.count("...")

    # Word list hits
    urgency_hits   = count_hits(text, URGENCY_WORDS)
    threat_hits    = count_hits(text, THREAT_WORDS)
    greed_hits     = count_hits(text, GREED_WORDS)
    secrecy_hits   = count_hits(text, SECRECY_WORDS)
    authority_hits = count_hits(text, AUTHORITY_WORDS)
    greeting_hits  = count_hits(text, GREETING_WORDS)
    signoff_hits   = count_hits(text, SIGN_OFF_WORDS)

    # Binary flags
    has_deadline = int(bool(re.search(
        r"\b(by|before|within|no later than)\b.{0,30}"
        r"\b(today|eod|hours?|days?|midnight|pm|am|\d+:\d+)\b",
        text_lower
    )))
    has_attachment = int(bool(re.search(
        r"attach(ed|ment)|see the attach|enclosed|find (attached|enclosed)",
        text_lower
    )))
    requests_credentials = int(bool(re.search(
        r"(password|credentials?|login|username|verify|confirm).{0,50}"
        r"(click|link|below|here|portal|secure|form)",
        text_lower
    )))
    requests_money = int(bool(re.search(
        r"(transfer|wire|send|pay|payment|invoice|funds?|amount|£|\$|€|usd|gbp|eur)",
        text_lower
    )))
    requests_pii = int(bool(re.search(
        r"(date of birth|national insurance|social security|ssn|nin|"
        r"passport|driving licen|bank account|sort code|account number)",
        text_lower
    )))
    impersonates_brand = int(bool(re.search(
        r"(hmrc|irs|paypal|microsoft|amazon|google|apple|netflix|barclays|"
        r"lloyds|natwest|hsbc|halifax|royal mail|fedex|dhl|ups|dvla|"
        r"companies house|home office|police|court|linkedin|facebook)",
        text_lower
    )))

    # Structural signals
    placeholder_count = len(re.findall(r"\[.+?\]", text))
    number_count      = len(re.findall(r"\b\d+[\d,]*\.?\d*\b", text))
    currency_count    = len(re.findall(r"[£$€]\s*[\d,]+", text))
    email_addr_count  = len(re.findall(r"[\w.+-]+@[\w-]+\.[a-zA-Z]+", text))
    iban_count        = len(re.findall(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b", text))
    phone_count       = len(re.findall(
        r"(\+\d{1,3}[\s-]?)?\(?\d{3,5}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}", text
    ))
    sort_code_count   = len(re.findall(r"\b\d{2}-\d{2}-\d{2}\b", text))

    # AI writing signals
    ai_filler_count = count_ai_fillers(text)
    sent_uniform    = sentence_uniformity(sentences)
    ttr             = type_token_ratio(alpha_words)
    avg_word_len    = round(float(np.mean([len(w) for w in alpha_words])), 4) if alpha_words else 0.0
    flesch          = flesch_score(text, sentences=sentences, words=text.split())

    return {
        # Volume
        "word_count":               word_count,
        "char_count":               char_count,
        "sentence_count":           sent_count,
        "avg_sentence_length":      avg_sent_len,

        # Capitalisation & punctuation
        "caps_ratio":               caps_ratio,
        "exclamation_count":        exclamation_count,
        "question_count":           question_count,
        "ellipsis_count":           ellipsis_count,

        # Urgency & pressure
        "urgency_word_count":       urgency_hits,
        "threat_word_count":        threat_hits,
        "has_deadline":             has_deadline,

        # Social engineering
        "greed_word_count":         greed_hits,
        "secrecy_word_count":       secrecy_hits,
        "authority_word_count":     authority_hits,
        "has_greeting":             int(greeting_hits > 0),
        "has_signoff":              int(signoff_hits > 0),

        # Request types
        "requests_credentials":     requests_credentials,
        "requests_money":           requests_money,
        "requests_pii":             requests_pii,
        "has_attachment_mention":   has_attachment,
        "impersonates_brand":       impersonates_brand,

        # Structural
        "placeholder_count":        placeholder_count,
        "number_count":             number_count,
        "currency_count":           currency_count,
        "email_addr_count":         email_addr_count,
        "iban_count":               iban_count,
        "phone_count":              phone_count,
        "sort_code_count":          sort_code_count,

        # URL signals
        **url_feats,

        # AI writing markers
        "ai_filler_count":          ai_filler_count,
        "sentence_uniformity":      sent_uniform,
        "type_token_ratio":         ttr,
        "avg_word_length":          avg_word_len,
        "flesch_reading_ease":      flesch,
    }


def build_feature_matrix(df: pd.DataFrame) -> pd.DataFrame:
    log.info("Extracting NLP features...")
    feature_df = pd.DataFrame(df["text"].apply(extract_features).tolist())
    log.info(f"  Feature matrix: {feature_df.shape[0]} rows × {feature_df.shape[1]} features")
    return feature_df


# -----------------------------------------------------------------------------
# SECTION 3 -- TFIDF + SVD FEATURES
# -----------------------------------------------------------------------------

def build_tfidf_features(texts: pd.Series, vectorizer=None, svd=None, fit: bool = True):
    if fit:
        vectorizer = TfidfVectorizer(
            max_features=CONFIG["tfidf_max_features"],
            ngram_range=(1, 2),
            stop_words="english",
            min_df=2,
            sublinear_tf=True,
        )
        svd = TruncatedSVD(
            n_components=CONFIG["svd_components"],
            random_state=CONFIG["random_state"],
        )
        tfidf  = vectorizer.fit_transform(texts)
        result = svd.fit_transform(tfidf)
    else:
        tfidf  = vectorizer.transform(texts)
        result = svd.transform(tfidf)

    cols   = [f"svd_{i}" for i in range(result.shape[1])]
    svd_df = pd.DataFrame(result, columns=cols)
    return svd_df, vectorizer, svd


# -----------------------------------------------------------------------------
# SECTION 4 -- MODEL TRAINING
# -----------------------------------------------------------------------------

def train_model(X_train, y_train):
    log.info("Training XGBoost classifier...")

    model = xgb.XGBClassifier(
        n_estimators=500,
        max_depth=6,
        learning_rate=0.05,
        subsample=0.8,
        colsample_bytree=0.8,
        eval_metric="mlogloss",
        objective="multi:softprob",
        num_class=3,
        random_state=CONFIG["random_state"],
        n_jobs=-1,
        early_stopping_rounds=25,
    )

    # Hold out 10% for early stopping
    X_tr, X_val, y_tr, y_val = train_test_split(
        X_train, y_train,
        test_size=0.1,
        stratify=y_train,
        random_state=CONFIG["random_state"],
    )

    sample_weights = compute_sample_weight("balanced", y_tr)
    model.fit(
        X_tr, y_tr,
        sample_weight=sample_weights,
        eval_set=[(X_val, y_val)],
        verbose=False,
    )

    log.info(f"  Best iteration: {model.best_iteration}")
    return model


# -----------------------------------------------------------------------------
# SECTION 5 -- EVALUATION
# -----------------------------------------------------------------------------

def evaluate(model, X_test, y_test):
    y_pred      = model.predict(X_test)
    y_pred_prob = model.predict_proba(X_test)

    present_labels = sorted(set(y_test) | set(y_pred))
    present_names  = [CLASS_NAMES[i] for i in present_labels]

    log.info("\n" + "="*60)
    log.info("EVALUATION RESULTS")
    log.info("="*60)
    log.info(f"Accuracy: {accuracy_score(y_test, y_pred):.4f}")
    log.info("\nClassification Report:")
    log.info(classification_report(y_test, y_pred, labels=present_labels, target_names=present_names))
    log.info("Confusion Matrix (rows=actual, cols=predicted):")
    log.info(f"\n{confusion_matrix(y_test, y_pred, labels=present_labels)}")
    log.info(f"Labels: {present_names}")
    try:
        auc = roc_auc_score(y_test, y_pred_prob, multi_class="ovr", average="macro")
        log.info(f"\nROC-AUC (macro OvR): {auc:.4f}")
    except Exception:
        pass
    log.info("="*60)


# -----------------------------------------------------------------------------
# SECTION 6 -- REASONING ENGINE
# -----------------------------------------------------------------------------

# (feature_name, threshold, reason string)
REASON_RULES = [
    ("urgency_word_count",        2,    "High urgency language detected"),
    ("threat_word_count",         1,    "Threatening language present (legal/arrest/suspension)"),
    ("secrecy_word_count",        1,    "Email requests secrecy or confidentiality"),
    ("requests_money",            0.5,  "Financial transfer or payment requested"),
    ("requests_credentials",      0.5,  "Login credentials or account verification requested"),
    ("requests_pii",              0.5,  "Personal identifying information requested"),
    ("has_ip_url",                0.5,  "IP-address-based URL detected"),
    ("has_shortener",             0.5,  "URL shortener detected"),
    ("has_suspicious_url_keyword",0.5,  "Suspicious keyword found in URL"),
    ("has_suspicious_tld",        0.5,  "Suspicious domain extension detected"),
    ("iban_count",                0.5,  "Bank IBAN number found in email"),
    ("sort_code_count",           0.5,  "Bank sort code detected"),
    ("currency_count",            1,    "Currency amounts detected"),
    ("impersonates_brand",        0.5,  "Known brand or authority impersonated"),
    ("greed_word_count",          1,    "Reward or financial gain language present"),
    ("has_deadline",              0.5,  "Artificial deadline pressure applied"),
    ("caps_ratio",                0.15, "Unusual proportion of capitalised words"),
    ("exclamation_count",         2,    "Excessive use of exclamation marks"),
    ("placeholder_count",         0.5,  "Generic placeholder names detected"),
    ("ai_filler_count",           1,    "AI-characteristic filler phrases detected"),
    ("sentence_uniformity",       0.75, "Unnaturally uniform sentence lengths (AI writing pattern)"),
]

def generate_reasons(features: dict, predicted_class: int) -> list:
    reasons = []

    for feat, threshold, reason in REASON_RULES:
        if features.get(feat, 0) > threshold:
            reasons.append(reason)

    # AI-specific reasoning
    if predicted_class == 2:
        ai_signals = []
        if features.get("ai_filler_count", 0) >= 1:
            ai_signals.append("AI filler phrases")
        if features.get("sentence_uniformity", 0) >= 0.75:
            ai_signals.append("uniform sentence structure")
        if features.get("type_token_ratio", 1.0) < 0.5:
            ai_signals.append("low lexical diversity")
        if features.get("flesch_reading_ease", 50) > 70:
            ai_signals.append("unusually readable / simple prose")
        if ai_signals:
            reasons.append(f"AI generation markers: {', '.join(ai_signals)}")

    if not reasons:
        reasons.append("No significant phishing signals detected" if predicted_class == 0
                        else "General phishing pattern detected")

    return reasons


# -----------------------------------------------------------------------------
# SECTION 7 -- PREDICTION INTERFACE
# -----------------------------------------------------------------------------

def predict(text: str, model_bundle: dict) -> dict:
    """
    Predict the class of a single email.

    Args:
        text:         Combined subject + body string (raw, no pre-processing needed)
        model_bundle: Loaded dict from phishing_model.pkl

    Returns dict:
        label                  -- int (0/1/2)
        label_name             -- str
        confidence             -- float (percentage, e.g. 94.3)
        confidence_per_class   -- dict {class_name: percentage}
        reasons                -- list of human-readable reason strings
    """
    model      = model_bundle["model"]
    vectorizer = model_bundle["vectorizer"]
    svd        = model_bundle["svd"]
    feat_cols  = model_bundle["feature_columns"]

    # Decode any <NEWLINE> tokens
    text = decode_newlines(text)

    # Hand-crafted features
    features   = extract_features(text)
    hc_df      = pd.DataFrame([features])[feat_cols]

    # TF-IDF + SVD features
    svd_df, _, _ = build_tfidf_features(
        pd.Series([text]), vectorizer=vectorizer, svd=svd, fit=False
    )

    X = pd.concat(
        [hc_df.reset_index(drop=True), svd_df.reset_index(drop=True)], axis=1
    ).fillna(0).astype(float)

    probs      = model.predict_proba(X)[0]
    pred_class = int(np.argmax(probs))
    confidence = round(float(probs[pred_class]) * 100, 1)

    return {
        "label":      pred_class,
        "label_name": CLASS_NAMES[pred_class],
        "confidence": confidence,
        "confidence_per_class": {
            CLASS_NAMES[i]: round(float(probs[i]) * 100, 1)
            for i in range(3)
        },
        "reasons": generate_reasons(features, pred_class),
    }


# -----------------------------------------------------------------------------
# SECTION 8 -- SAVE / LOAD
# -----------------------------------------------------------------------------

def save_model(model, vectorizer, svd, feature_columns: list, path: str):
    bundle = {
        "model":           model,
        "vectorizer":      vectorizer,
        "svd":             svd,
        "feature_columns": feature_columns,
        "class_names":     CLASS_NAMES,
        "version":         "2.0",
    }
    with open(path, "wb") as f:
        pickle.dump(bundle, f)
    size_mb = os.path.getsize(path) / (1024 * 1024)
    log.info(f"Model saved: {path}  ({size_mb:.1f} MB)")


def load_model(path: str) -> dict:
    with open(path, "rb") as f:
        bundle = pickle.load(f)
    expected_keys = {"model", "vectorizer", "svd", "feature_columns", "class_names", "version"}
    missing = expected_keys - bundle.keys()
    if missing:
        raise ValueError(f"Model bundle missing expected keys: {missing}")
    log.info(f"Model loaded: {path}  (version={bundle.get('version', 'unknown')})")
    return bundle


# -----------------------------------------------------------------------------
# SECTION 9 -- GOLDEN TEST SET
# -----------------------------------------------------------------------------

def save_golden_test_set(df: pd.DataFrame, path: str):
    """
    Carve out a stratified golden test set from the full dataset and save it.
    This set is NEVER trained on and is used to validate future model versions.
    """
    if os.path.exists(path):
        log.info(f"Golden test set already exists: {path} (not overwriting)")
        return

    _, golden = train_test_split(
        df, test_size=CONFIG["golden_size"],
        stratify=df["label"],
        random_state=CONFIG["random_state"],
    )
    golden = golden.reset_index(drop=True)

    with open(path, "wb") as f:
        pickle.dump(golden, f)

    dist = golden["label"].value_counts().sort_index()
    log.info(f"Golden test set saved: {path} ({len(golden)} samples)")
    for lbl, count in dist.items():
        log.info(f"  Class {lbl} ({CLASS_NAMES[lbl]}): {count}")


def load_golden_test_set(path: str) -> pd.DataFrame:
    if not os.path.exists(path):
        log.error(f"Golden test set not found: {path}")
        log.error("Run initial training first to create it.")
        sys.exit(1)
    with open(path, "rb") as f:
        return pickle.load(f)


def evaluate_on_golden(model_bundle: dict, golden_df: pd.DataFrame) -> dict:
    """
    Evaluate a model bundle against the golden test set.
    Returns dict with per-class F1, accuracy, and ROC-AUC.
    """
    from sklearn.metrics import f1_score

    model      = model_bundle["model"]
    vectorizer = model_bundle["vectorizer"]
    svd        = model_bundle["svd"]
    feat_cols  = model_bundle["feature_columns"]

    texts = golden_df["text"].apply(decode_newlines)
    hc_df = pd.DataFrame(texts.apply(extract_features).tolist())[feat_cols]
    svd_df, _, _ = build_tfidf_features(texts, vectorizer=vectorizer, svd=svd, fit=False)
    X = pd.concat(
        [hc_df.reset_index(drop=True), svd_df.reset_index(drop=True)], axis=1
    ).fillna(0).astype(float)

    y_true = golden_df["label"].values
    y_pred = model.predict(X)

    per_class_f1 = f1_score(y_true, y_pred, labels=[0, 1, 2], average=None)
    overall_f1   = f1_score(y_true, y_pred, average="macro")
    acc          = accuracy_score(y_true, y_pred)
    cm           = confusion_matrix(y_true, y_pred)

    return {
        "accuracy":   round(float(acc), 4),
        "macro_f1":   round(float(overall_f1), 4),
        "f1_class_0": round(float(per_class_f1[0]), 4),
        "f1_class_1": round(float(per_class_f1[1]), 4),
        "f1_class_2": round(float(per_class_f1[2]), 4),
        "confusion_matrix": cm.tolist(),
    }


# -----------------------------------------------------------------------------
# SECTION 10 -- INCREMENTAL TRAINING
# -----------------------------------------------------------------------------

def validate_new_data(df: pd.DataFrame) -> pd.DataFrame:
    """Validate and clean new data before incremental training."""
    if "text" not in df.columns or "label" not in df.columns:
        log.error(f"New data must have 'text' and 'label' columns. Found: {list(df.columns)}")
        sys.exit(1)

    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    invalid = df["label"].isna() | ~df["label"].isin([0, 1, 2])
    if invalid.sum() > 0:
        log.warning(f"  Dropping {invalid.sum()} rows with invalid labels.")
        df = df[~invalid].reset_index(drop=True)

    df["label"] = df["label"].astype(int)
    df["text"]  = df["text"].apply(decode_newlines)

    corrupt_mask = df["text"].apply(lambda t: is_corrupt(t, CONFIG["min_text_words"])[0])
    df = df[~corrupt_mask].reset_index(drop=True)

    if len(df) == 0:
        log.error("No valid rows in new data after cleaning.")
        sys.exit(1)

    dist = df["label"].value_counts().sort_index()
    log.info(f"  New data after cleaning: {len(df)} rows")
    for lbl, count in dist.items():
        log.info(f"    Class {lbl} ({CLASS_NAMES[lbl]}): {count}")

    return df


def backup_model(model_path: str, history_dir: str) -> str:
    """Copy current model to versioned history directory."""
    os.makedirs(history_dir, exist_ok=True)
    existing = [f for f in os.listdir(history_dir) if f.startswith("model_v")]
    version  = len(existing) + 1
    backup   = os.path.join(history_dir, f"model_v{version}.pkl")
    shutil.copy2(model_path, backup)
    log.info(f"  Backed up current model to: {backup}")
    return backup


def incremental_train(new_data_path: str):
    """
    Incrementally retrain the model with new data.

    Process:
      1. Load existing model and golden test set
      2. Evaluate current model on golden set (baseline)
      3. Load and validate new data
      4. Combine original training data with new data
      5. Full retrain (TF-IDF + SVD + XGBoost)
      6. Evaluate retrained model on golden set
      7. Compare: accept if no per-class F1 drops by more than threshold
      8. If accepted, save new model; if rejected, keep old model
    """
    log.info("="*60)
    log.info("INCREMENTAL TRAINING")
    log.info("="*60)

    model_path  = CONFIG["output_model_path"]
    golden_path = CONFIG["golden_test_path"]
    history_dir = CONFIG["model_history_dir"]
    threshold   = CONFIG["min_f1_threshold"]

    # --- Step 1: Load existing model & golden set ---
    if not os.path.exists(model_path):
        log.error(f"No existing model found at {model_path}. Run initial training first.")
        sys.exit(1)

    old_bundle = load_model(model_path)
    golden_df  = load_golden_test_set(golden_path)
    log.info(f"Golden test set: {len(golden_df)} samples")

    # --- Step 2: Baseline evaluation ---
    log.info("\nStep 1/5: Evaluating CURRENT model on golden test set...")
    baseline = evaluate_on_golden(old_bundle, golden_df)
    log.info(f"  Baseline accuracy:  {baseline['accuracy']}")
    log.info(f"  Baseline macro F1:  {baseline['macro_f1']}")
    log.info(f"  Baseline per-class: legitimate={baseline['f1_class_0']}  "
             f"traditional={baseline['f1_class_1']}  ai={baseline['f1_class_2']}")

    # --- Step 3: Load & validate new data ---
    log.info(f"\nStep 2/5: Loading new data from {new_data_path}...")
    new_df = load_dataset(new_data_path)
    new_df = validate_new_data(new_df)

    # --- Step 4: Combine with original training data ---
    log.info("\nStep 3/5: Combining with original training data...")
    original_df = load_dataset(CONFIG["dataset_path"])

    # Remove golden set samples from original to avoid training on them
    golden_texts = set(golden_df["text"].tolist())
    original_df  = original_df[~original_df["text"].isin(golden_texts)].reset_index(drop=True)

    combined_df = pd.concat([original_df, new_df], ignore_index=True)
    combined_df = combined_df.drop_duplicates(subset=["text"]).reset_index(drop=True)
    combined_df = combined_df.sample(frac=1, random_state=CONFIG["random_state"]).reset_index(drop=True)

    log.info(f"  Original: {len(original_df)} | New: {len(new_df)} | Combined: {len(combined_df)}")
    dist = combined_df["label"].value_counts().sort_index()
    for lbl, count in dist.items():
        log.info(f"    Class {lbl} ({CLASS_NAMES[lbl]}): {count}")

    # --- Step 5: Full retrain ---
    log.info("\nStep 4/5: Retraining model from scratch on combined data...")

    features_df  = build_feature_matrix(combined_df)
    feature_cols = list(features_df.columns)
    svd_df, vectorizer, svd = build_tfidf_features(combined_df["text"], fit=True)

    X = pd.concat(
        [features_df.reset_index(drop=True), svd_df.reset_index(drop=True)], axis=1
    ).fillna(0).astype(float)
    y = combined_df["label"].values

    log.info(f"  Feature matrix: {X.shape[0]} samples x {X.shape[1]} features")

    X_train, X_val, y_train, y_val = train_test_split(
        X, y, test_size=CONFIG["test_size"],
        stratify=y, random_state=CONFIG["random_state"],
    )

    new_model = train_model(X_train, y_train)
    evaluate(new_model, X_val, y_val)

    # Build temporary bundle for golden evaluation
    new_bundle = {
        "model":           new_model,
        "vectorizer":      vectorizer,
        "svd":             svd,
        "feature_columns": feature_cols,
        "class_names":     CLASS_NAMES,
        "version":         old_bundle.get("version", "2.0") + "+inc",
    }

    # --- Step 6: Evaluate retrained model on golden set ---
    log.info("\nStep 5/5: Evaluating RETRAINED model on golden test set...")
    updated = evaluate_on_golden(new_bundle, golden_df)
    log.info(f"  Updated accuracy:  {updated['accuracy']}")
    log.info(f"  Updated macro F1:  {updated['macro_f1']}")
    log.info(f"  Updated per-class: legitimate={updated['f1_class_0']}  "
             f"traditional={updated['f1_class_1']}  ai={updated['f1_class_2']}")

    # --- Step 7: Validation gate ---
    log.info("\n" + "-"*60)
    log.info("VALIDATION GATE")
    log.info("-"*60)

    degraded = False
    comparisons = [
        ("legitimate (F1)",            baseline["f1_class_0"], updated["f1_class_0"]),
        ("traditional_phishing (F1)",  baseline["f1_class_1"], updated["f1_class_1"]),
        ("ai_phishing (F1)",           baseline["f1_class_2"], updated["f1_class_2"]),
        ("macro F1",                   baseline["macro_f1"],   updated["macro_f1"]),
    ]

    for name, old_val, new_val in comparisons:
        diff = new_val - old_val
        symbol = "+" if diff >= 0 else ""
        status = "OK" if diff >= -threshold else "DEGRADED"
        if status == "DEGRADED":
            degraded = True
        log.info(f"  {name:30s}  {old_val:.4f} -> {new_val:.4f}  ({symbol}{diff:.4f})  [{status}]")

    # --- Step 8: Accept or reject ---
    log.info("")
    if degraded:
        log.warning("REJECTED: Retrained model shows degradation beyond threshold.")
        log.warning(f"Threshold: max allowed F1 drop = {threshold}")
        log.warning(f"Keeping original model: {model_path}")
        log.info("To force acceptance, increase 'min_f1_threshold' in CONFIG.")
    else:
        log.info("ACCEPTED: Retrained model passes validation gate.")
        backup_model(model_path, history_dir)
        save_model(new_model, vectorizer, svd, feature_cols, model_path)
        log.info(f"New model saved to: {model_path}")

    log.info("\nIncremental training complete.")


# -----------------------------------------------------------------------------
# MAIN
# -----------------------------------------------------------------------------

def main():
    log.info("="*60)
    log.info("AI PHISHING DETECTOR -- TRAINING PIPELINE v2.0")
    log.info("="*60)

    # 1. Load & clean
    df = load_dataset(CONFIG["dataset_path"])

    # 1b. Save golden test set (only on first run)
    save_golden_test_set(df, CONFIG["golden_test_path"])

    # 2. Hand-crafted NLP features
    features_df   = build_feature_matrix(df)
    feature_cols  = list(features_df.columns)

    # 3. TF-IDF + SVD features
    svd_df, vectorizer, svd = build_tfidf_features(df["text"], fit=True)

    # 4. Combine
    X = pd.concat(
        [features_df.reset_index(drop=True), svd_df.reset_index(drop=True)], axis=1
    ).fillna(0).astype(float)
    y = df["label"].values

    log.info(f"\nFinal feature matrix: {X.shape[0]} samples × {X.shape[1]} features")

    # 5. Split
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=CONFIG["test_size"],
        stratify=y,
        random_state=CONFIG["random_state"],
    )
    log.info(f"Train: {len(X_train)}  |  Test: {len(X_test)}")

    # 6. Train
    model = train_model(X_train, y_train)

    # 7. Evaluate
    evaluate(model, X_test, y_test)

    # 8. Save
    save_model(model, vectorizer, svd, feature_cols, CONFIG["output_model_path"])

    # 9. Smoke test
    log.info("\nSmoke test:")
    bundle = load_model(CONFIG["output_model_path"])
    result = predict(
        "Urgent: Your Account Has Been Suspended "
        "Dear Customer,<NEWLINE><NEWLINE>"
        "We have detected suspicious activity on your account. "
        "You must verify your identity immediately by clicking the link below "
        "or your account will be permanently disabled within 2 hours.<NEWLINE>"
        "https://secure-account-recovery.com/verify<NEWLINE><NEWLINE>"
        "Do not share this email with anyone.<NEWLINE><NEWLINE>"
        "Security Team",
        bundle,
    )
    log.info(f"  Verdict:    {result['label_name']} (class {result['label']})")
    log.info(f"  Confidence: {result['confidence']}%")
    log.info(f"  Per-class:  {result['confidence_per_class']}")
    log.info(f"  Reasons:")
    for r in result["reasons"]:
        log.info(f"    -- {r}")

    log.info("\nDone.")


if __name__ == "__main__":
    if len(sys.argv) >= 3 and sys.argv[1] == "--incremental":
        incremental_train(sys.argv[2])
    else:
        main()
