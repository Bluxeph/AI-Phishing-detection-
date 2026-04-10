from phishing_detector_v2 import load_model, load_golden_test_set, evaluate_on_golden
import json

bundle = load_model("phishing_model.pkl")
golden = load_golden_test_set("golden_test_set.pkl")

print("\n" + "="*60)
print("GOLDEN TEST SET EVALUATION")
print("="*60)

results = evaluate_on_golden(bundle, golden)

print(f"Accuracy:       {results['accuracy']:.4f}")
print(f"Macro F1:       {results['macro_f1']:.4f}")
print(f"F1 legitimate:  {results['f1_class_0']:.4f}")
print(f"F1 trad phish:  {results['f1_class_1']:.4f}")
print(f"F1 ai phish:    {results['f1_class_2']:.4f}")
print(f"\nConfusion Matrix (rows=actual, cols=predicted):")
print(f"Labels: legitimate | traditional_phishing | ai_phishing")
for row in results["confusion_matrix"]:
    print(f"  {row}")

print("="*60)