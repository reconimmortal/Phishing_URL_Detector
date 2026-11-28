"""Train and save the Random Forest URL classifier."""

import argparse
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from detector import (
    FEATURE_NAMES,
    MODEL_PATH,
    PHISHING_LABEL,
    SAFE_LABEL,
    extract_url_features,
)

DATASET_PATH = Path(__file__).resolve().parent / "data" / "dataset.csv"
RANDOM_STATE = 42
TEST_SIZE = 0.2

_LABELS = {
    "phishing": PHISHING_LABEL,
    "phish": PHISHING_LABEL,
    "malicious": PHISHING_LABEL,
    "1": PHISHING_LABEL,
    "true": PHISHING_LABEL,
    "phishing url": PHISHING_LABEL,
    "legitimate": SAFE_LABEL,
    "benign": SAFE_LABEL,
    "safe": SAFE_LABEL,
    "0": SAFE_LABEL,
    "false": SAFE_LABEL,
    "safe url": SAFE_LABEL,
}


def load_dataset(path: Path) -> pd.DataFrame:
    if not path.is_file():
        raise FileNotFoundError(
            f"Dataset not found: {path}\n"
            "Download a labelled phishing/legitimate URL dataset (for example, "
            "from PhishTank or Kaggle), create the data folder, and save it as "
            "data/dataset.csv with columns named 'url' and 'label'."
        )

    dataset = pd.read_csv(path)
    if not {"url", "label"}.issubset(dataset.columns):
        raise ValueError("The dataset must contain columns named 'url' and 'label'.")
    dataset = dataset.loc[:, ["url", "label"]]
    if dataset.isna().any().any():
        raise ValueError("Dataset rows must have both a URL and a label.")
    dataset["url"] = dataset["url"].astype(str).str.strip()
    if (dataset["url"] == "").any():
        raise ValueError("Dataset URLs cannot be empty.")
    dataset = dataset.copy()
    raw_labels = dataset["label"].astype(str).str.strip().str.lower()
    normalized_labels = raw_labels.map(_LABELS)
    if normalized_labels.isna().any():
        labels = sorted(set(raw_labels[normalized_labels.isna()]))
        raise ValueError(
            "Unrecognized dataset label(s): "
            + ", ".join(labels)
            + ". Use phishing/legitimate labels or their documented equivalents."
        )
    dataset["label"] = normalized_labels
    if dataset.empty:
        raise ValueError("The dataset contains no usable URL rows.")
    return dataset.reset_index(drop=True)


def split_dataset(
    dataset: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    counts = dataset["label"].value_counts()
    if set(counts.index) != {PHISHING_LABEL, SAFE_LABEL} or (counts < 2).any():
        raise ValueError(
            "The dataset needs both phishing and legitimate URLs, with at least "
            "two examples of each label, to create a stratified train/test split."
        )
    try:
        train_data, test_data = train_test_split(
            dataset,
            test_size=TEST_SIZE,
            random_state=RANDOM_STATE,
            stratify=dataset["label"],
        )
    except ValueError as error:
        raise ValueError(
            "The dataset is too small for the 80/20 stratified split. "
            "Add more labelled examples."
        ) from error
    return train_data, test_data


def feature_frame(urls: pd.Series) -> pd.DataFrame:
    rows = [extract_url_features(url) for url in urls]
    return pd.DataFrame(rows, columns=FEATURE_NAMES)


def print_metrics(actual: pd.Series, predicted: list[str]) -> None:
    print(f"Accuracy:  {accuracy_score(actual, predicted):.4f}")
    print(
        "Precision: "
        f"{precision_score(actual, predicted, pos_label=PHISHING_LABEL, zero_division=0):.4f}"
    )
    print(
        "Recall:    "
        f"{recall_score(actual, predicted, pos_label=PHISHING_LABEL, zero_division=0):.4f}"
    )
    print(
        "F1 score:  "
        f"{f1_score(actual, predicted, pos_label=PHISHING_LABEL, zero_division=0):.4f}"
    )
    matrix = confusion_matrix(
        actual,
        predicted,
        labels=[SAFE_LABEL, PHISHING_LABEL],
    )
    print("Confusion matrix (rows=actual, columns=predicted; safe, phishing):")
    print(matrix)


def main() -> int:
    parser = argparse.ArgumentParser(description="Train the URL Random Forest model.")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    args = parser.parse_args()

    try:
        dataset = load_dataset(args.dataset)
        train_data, test_data = split_dataset(dataset)
    except (FileNotFoundError, ValueError) as error:
        print(error)
        return 1

    model = RandomForestClassifier(
        n_estimators=200,
        class_weight="balanced",
        random_state=RANDOM_STATE,
    )
    model.fit(feature_frame(train_data["url"]), train_data["label"])
    predictions = model.predict(feature_frame(test_data["url"]))

    print(f"Training rows: {len(train_data)}; test rows: {len(test_data)}")
    print("Random Forest holdout metrics:")
    print_metrics(test_data["label"], list(predictions))

    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {"model": model, "feature_names": FEATURE_NAMES},
        MODEL_PATH,
    )
    print(f"Saved model to: {MODEL_PATH}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
