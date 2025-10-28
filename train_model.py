# train_model.py
import pandas as pd
import numpy as np
import json
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    classification_report,
    roc_auc_score,
    confusion_matrix,
    RocCurveDisplay,
    ConfusionMatrixDisplay
)
import matplotlib.pyplot as plt
import os

# === Ensure folders exist ===
os.makedirs("model_export", exist_ok=True)
os.makedirs("data", exist_ok=True)

# === 1. Load dataset ===
df = pd.read_csv("data/emails.csv")

# === 2. Rule-based feature ===
keywords = ["verify","urgent","account","bank","password","click","update","login"]
def rule_score(text):
    score = 0
    for w in keywords:
        if w in str(text).lower():
            score += 1
    return score

df["rule_score"] = df["body"].apply(rule_score)

# === 3. TF-IDF text features ===
vectorizer = TfidfVectorizer(stop_words="english", max_features=1000)
X_tfidf = vectorizer.fit_transform(df["body"])
X = np.hstack((X_tfidf.toarray(), df["rule_score"].values.reshape(-1,1)))
y = df["label"].map({"benign":0, "phishing":1}).values

# === 4. Train/test split ===
X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

# === 5. Train Logistic Regression ===
model = LogisticRegression(max_iter=1000)
model.fit(X_train, y_train)
y_pred = model.predict(X_test)
y_prob = model.predict_proba(X_test)[:,1]

# === 6. Evaluate ===
print(classification_report(y_test, y_pred))
print("ROC-AUC:", roc_auc_score(y_test, y_prob))
print("Confusion Matrix:\n", confusion_matrix(y_test, y_pred))

# === 7. Export model ===
export = {
    "coef": model.coef_.tolist(),
    "intercept": model.intercept_.tolist(),
    "vocab": vectorizer.vocabulary_,
    "keywords": keywords
}
with open("model_export/model.json", "w") as f:
    json.dump(export, f)
print("✅ Model saved to model_export/model.json")

# === 8. Visualization (optional for report) ===
RocCurveDisplay.from_estimator(model, X_test, y_test)
plt.title("ROC Curve")
plt.savefig("model_export/roc_curve.png")

ConfusionMatrixDisplay.from_estimator(model, X_test, y_test)
plt.title("Confusion Matrix")
plt.savefig("model_export/confusion_matrix.png")
