import os
import sys

import pandas as pd
import joblib

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import (
    accuracy_score,
    classification_report,
    confusion_matrix
)


# ==========================================
# IMPORT FEATURE EXTRACTION
# ==========================================

CURRENT_DIR = os.path.dirname(
    os.path.abspath(__file__)
)

sys.path.append(CURRENT_DIR)

from feature_extraction import extract_features


# ==========================================
# FILE PATHS
# ==========================================

DATASET_PATH = os.path.join(
    CURRENT_DIR,
    "Malicious URL v3.csv"
)

MODEL_PATH = os.path.join(
    CURRENT_DIR,
    "model.pkl"
)


# ==========================================
# LOAD DATASET
# ==========================================

print("\n================================")
print("TRUST GUARD ML TRAINING")
print("================================")

print("\nLoading real malicious URL dataset...")

df = pd.read_csv(
    DATASET_PATH
)

print(
    "Original dataset shape:",
    df.shape
)


# ==========================================
# SELECT REQUIRED COLUMNS
# ==========================================

df = df[
    ["url", "type"]
].copy()


# ==========================================
# REMOVE MISSING VALUES
# ==========================================

df = df.dropna(
    subset=[
        "url",
        "type"
    ]
)


# ==========================================
# REMOVE DUPLICATE URLs
# ==========================================

df = df.drop_duplicates(
    subset=["url"]
)

print(
    "Dataset after cleaning:",
    df.shape
)


# ==========================================
# DISPLAY LABEL DISTRIBUTION
# ==========================================

print("\nOriginal URL categories:")

print(
    df["type"].value_counts()
)


# ==========================================
# CONVERT LABELS
# ==========================================

def convert_label(url_type):

    url_type = str(
        url_type
    ).lower().strip()

    if url_type == "benign":

        return 0

    return 1


df["label"] = df["type"].apply(
    convert_label
)


# ==========================================
# DISPLAY BINARY LABEL DISTRIBUTION
# ==========================================

print("\nBinary classification:")

print(
    "0 = Benign"
)

print(
    "1 = Malicious"
)

print(
    df["label"].value_counts()
)


# ==========================================
# FEATURE EXTRACTION
# ==========================================

print("\n================================")
print("EXTRACTING URL FEATURES")
print("================================")

X = []

total_urls = len(
    df
)

for index, url in enumerate(
    df["url"]
):

    X.append(
        extract_features(
            str(url)
        )
    )

    # Progress message
    if (index + 1) % 5000 == 0:

        print(
            f"Processed {index + 1}/{total_urls} URLs"
        )


y = df["label"]


print(
    "\nFeature extraction completed."
)

print(
    "Number of samples:",
    len(X)
)

print(
    "Number of features:",
    len(X[0])
)


# ==========================================
# TRAIN TEST SPLIT
# ==========================================

print("\n================================")
print("TRAIN / TEST SPLIT")
print("================================")

X_train, X_test, y_train, y_test = train_test_split(

    X,
    y,

    test_size=0.25,

    random_state=42,

    stratify=y
)


print(
    "Training samples:",
    len(X_train)
)

print(
    "Testing samples:",
    len(X_test)
)


# ==========================================
# RANDOM FOREST
# ==========================================

print("\n================================")
print("TRAINING RANDOM FOREST")
print("================================")

model = RandomForestClassifier(

    n_estimators=150,

    random_state=42,

    class_weight="balanced",

    n_jobs=-1
)


model.fit(
    X_train,
    y_train
)


print(
    "Training completed."
)


# ==========================================
# PREDICTION
# ==========================================

print("\nGenerating predictions...")

predictions = model.predict(
    X_test
)


# ==========================================
# ACCURACY
# ==========================================

accuracy = accuracy_score(
    y_test,
    predictions
)


# ==========================================
# MODEL REPORT
# ==========================================

print("\n================================")
print("MODEL PERFORMANCE")
print("================================")

print(
    f"Accuracy: {accuracy * 100:.2f}%"
)


print("\nClassification Report:\n")

print(
    classification_report(

        y_test,

        predictions,

        target_names=[
            "Benign",
            "Malicious"
        ],

        zero_division=0
    )
)


# ==========================================
# CONFUSION MATRIX
# ==========================================

print("Confusion Matrix:\n")

print(
    confusion_matrix(
        y_test,
        predictions
    )
)


# ==========================================
# SAVE MODEL
# ==========================================

print("\n================================")
print("SAVING MODEL")
print("================================")

joblib.dump(
    model,
    MODEL_PATH
)


print(
    "Model saved successfully."
)

print(
    "Location:",
    MODEL_PATH
)


print("\n================================")
print("TRAINING COMPLETE")
print("================================")