"""
Flask API for the Phishing Email Detector Chrome Extension.
Wraps phishing_detector_v2.py and exposes a /predict endpoint.

Run with:
    python api/app.py

Requires:
    pip install flask flask-cors
    (plus xgboost, scikit-learn, pandas, numpy, nltk — already installed)
"""

import os
import sys
import logging

from flask import Flask, request, jsonify
from flask_cors import CORS

# Add parent dir so we can import phishing_detector_v2
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
import phishing_detector_v2 as detector

logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
log = logging.getLogger(__name__)

app = Flask(__name__)
CORS(app, origins=["*"])  # Allow Chrome extension requests

# ---------------------------------------------------------------------------
# Load model once at startup
# ---------------------------------------------------------------------------
MODEL_PATH = os.path.join(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
    "phishing_model.pkl"
)

model_bundle = None

def load():
    global model_bundle
    log.info(f"Loading model from: {MODEL_PATH}")
    model_bundle = detector.load_model(MODEL_PATH)
    log.info("Model ready.")

# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/health", methods=["GET"])
def health():
    return jsonify({"status": "ok", "model_loaded": model_bundle is not None})


@app.route("/predict", methods=["POST"])
def predict():
    if model_bundle is None:
        return jsonify({"error": "Model not loaded"}), 503

    data = request.get_json(silent=True)
    if not data or "text" not in data:
        return jsonify({"error": "Missing 'text' field in JSON body"}), 400

    text = data["text"].strip()
    if not text:
        return jsonify({"error": "Empty text provided"}), 400

    print("\n" + "=" * 60)
    print("SCANNED EMAIL TEXT")
    print("=" * 60)
    print(text)
    print("=" * 60 + "\n", flush=True)

    try:
        result = detector.predict(text, model_bundle)
        return jsonify(result)
    except Exception as e:
        log.exception("Prediction error")
        return jsonify({"error": str(e)}), 500


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    load()
    log.info("Starting Phishing Detector API on http://localhost:5000")
    app.run(host="127.0.0.1", port=5000, debug=False)
