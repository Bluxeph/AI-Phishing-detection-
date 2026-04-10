from phishing_detector_v2 import load_model, load_dataset, build_feature_matrix, build_tfidf_features, evaluate
import pandas as pd

bundle = load_model("phishing_model.pkl")
df     = load_dataset("ai_phishing_synthetic.csv")

hc_df          = build_feature_matrix(df)
svd_df, _, _   = build_tfidf_features(df["text"], vectorizer=bundle["vectorizer"], svd=bundle["svd"], fit=False)

X = pd.concat(
    [hc_df.reset_index(drop=True), svd_df.reset_index(drop=True)], axis=1
).fillna(0).astype(float)

evaluate(bundle["model"], X, df["label"].values)
