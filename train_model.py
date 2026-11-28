"""Train, evaluate, and save a metadata-checked Random Forest model."""

import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import warnings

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
from sklearn.model_selection import StratifiedGroupKFold

from detector.features import FEATURE_NAMES, parse_url, registered_domain
from detector.ml import MODEL_PATH

DATASET_PATH = Path(__file__).resolve().parent / "data" / "dataset.csv"
RANDOM_STATE = 42
TEST_FOLDS = 5

_LABELS = {
    "phishing": "PHISHING",
    "phish": "PHISHING",
    "malicious": "PHISHING",
    "1": "PHISHING",
    "true": "PHISHING",
    "phishing url": "PHISHING",
    "legitimate": "SAFE",
    "benign": "SAFE",
    "safe": "SAFE",
    "0": "SAFE",
    "false": "SAFE",
    "safe url": "SAFE",
}


def _normalized_key(url: str) -> str:
    parsed = parse_url(url)
    port = parsed.parts.port
    default_port = 443 if parsed.parts.scheme.lower() == "https" else 80
    netloc = parsed.host if port in {None, default_port} else f"{parsed.host}:{port}"
    if parsed.parts.username is not None:
        netloc = f"{parsed.parts.username}@{netloc}"
    path = parsed.parts.path or "/"
    return f"{parsed.parts.scheme.lower()}://{netloc}{path}?{parsed.parts.query}"


def load_dataset(path: Path) -> pd.DataFrame:
    if not path.is_file():
        raise FileNotFoundError(
            f"Dataset not found: {path}\n"
            "Download a recent labelled phishing/legitimate URL dataset and place "
            "it at data/dataset.csv with columns named 'url' and 'label'."
        )
    dataset = pd.read_csv(path)
    if not {"url", "label"}.issubset(dataset.columns):
        raise ValueError("Dataset must have columns named 'url' and 'label'.")
    dataset = dataset.loc[:, ["url", "label"]].copy()
    if dataset.isna().any().any():
        raise ValueError("Every dataset row must have a URL and label.")
    dataset["url"] = dataset["url"].astype(str).str.strip()
    if (dataset["url"] == "").any():
        raise ValueError("Dataset URLs cannot be empty.")
    labels = dataset["label"].astype(str).str.strip().str.lower().map(_LABELS)
    if labels.isna().any():
        raise ValueError("Unknown labels found; use phishing and legitimate labels.")
    dataset["label"] = labels
    dataset["normalized_url"] = dataset["url"].map(_normalized_key)

    conflict_counts = dataset.groupby("normalized_url")["label"].nunique()
    conflicts = conflict_counts[conflict_counts > 1]
    if not conflicts.empty:
        raise ValueError(
            f"{len(conflicts)} normalized URL(s) have conflicting labels; "
            "resolve them before training."
        )
    dataset = dataset.drop_duplicates("normalized_url").reset_index(drop=True)
    if dataset["label"].nunique() != 2:
        raise ValueError("Dataset must contain both phishing and legitimate examples.")
    return dataset


def feature_frame(urls: pd.Series) -> pd.DataFrame:
    return pd.DataFrame(
        [parse_url(url).features for url in urls],
        columns=FEATURE_NAMES,
    )


def audit_feature_leakage(dataset: pd.DataFrame) -> list[str]:
    """Flag single features that perfectly separate labels in this dataset."""
    features = feature_frame(dataset["url"])
    potential_proxies = []
    for name in FEATURE_NAMES:
        label_counts = pd.DataFrame(
            {"feature": features[name], "label": dataset["label"]}
        ).groupby("feature")["label"].nunique()
        if len(label_counts) > 1 and (label_counts == 1).all():
            potential_proxies.append(name)
    if potential_proxies:
        warnings.warn(
            "Potential dataset-specific label proxies need review: "
            + ", ".join(potential_proxies),
            UserWarning,
            stacklevel=2,
        )
    return potential_proxies


def _domain_group(value: object) -> str:
    if not isinstance(value, str):
        raise ValueError("Dataset URLs must be strings.")
    return registered_domain(parse_url(value).host)


def split_dataset(
    dataset: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame]:
    prepared = dataset.copy()
    prepared["group"] = prepared["url"].map(_domain_group)
    group_counts = prepared.groupby("label")["group"].nunique()
    if (group_counts < TEST_FOLDS).any():
        raise ValueError(
            "A stratified five-fold domain-group split needs at least five distinct "
            "registered domains in each label class."
        )
    splitter = StratifiedGroupKFold(
        n_splits=TEST_FOLDS,
        shuffle=True,
        random_state=RANDOM_STATE,
    )
    try:
        train_indices, test_indices = next(
            splitter.split(
                prepared[["url"]],
                prepared["label"],
                groups=prepared["group"],
            )
        )
    except ValueError as error:
        raise ValueError(f"Could not create a stratified grouped split: {error}") from error
    train_data = prepared.iloc[train_indices].drop(columns="group")
    test_data = prepared.iloc[test_indices].drop(columns="group")
    if set(train_data["label"]) != {"SAFE", "PHISHING"} or set(test_data["label"]) != {
        "SAFE",
        "PHISHING",
    }:
        raise ValueError(
            "Grouped test split lacks one label class. Provide more diverse domains."
        )
    return train_data, test_data


def calculate_metrics(actual: pd.Series, predicted: list[str]) -> dict:
    matrix = confusion_matrix(actual, predicted, labels=["SAFE", "PHISHING"])
    tn, fp, _, _ = (int(value) for value in matrix.ravel())
    return {
        "accuracy": float(accuracy_score(actual, predicted)),
        "precision": float(
            precision_score(actual, predicted, pos_label="PHISHING", zero_division=0)
        ),
        "recall": float(
            recall_score(actual, predicted, pos_label="PHISHING", zero_division=0)
        ),
        "f1": float(f1_score(actual, predicted, pos_label="PHISHING", zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if fp + tn else 0.0,
        "confusion_matrix": matrix.tolist(),
        "matrix_order": ["SAFE", "PHISHING"],
    }


def print_metrics(actual: pd.Series, predicted: list[str]) -> dict:
    metrics = calculate_metrics(actual, predicted)
    print(f"Recall (phishing priority): {metrics['recall']:.4f}")
    print(f"Precision:                  {metrics['precision']:.4f}")
    print(f"F1 score:                   {metrics['f1']:.4f}")
    print(f"False-positive rate:        {metrics['false_positive_rate']:.4f}")
    print(f"Accuracy:                   {metrics['accuracy']:.4f}")
    print("Confusion matrix (rows=actual, columns=predicted; SAFE, PHISHING):")
    print(metrics["confusion_matrix"])
    return metrics


def main() -> int:
    parser = argparse.ArgumentParser(description="Train the URL Random Forest model.")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    args = parser.parse_args()
    try:
        dataset = load_dataset(args.dataset)
        potential_proxies = audit_feature_leakage(dataset)
        train_data, test_data = split_dataset(dataset)
    except (FileNotFoundError, ValueError) as error:
        print(error)
        return 1

    model = RandomForestClassifier(
        n_estimators=300,
        class_weight="balanced",
        random_state=RANDOM_STATE,
        n_jobs=-1,
    )
    model.fit(feature_frame(train_data["url"]), train_data["label"])
    predictions = list(model.predict(feature_frame(test_data["url"])))

    print(f"Dataset: {args.dataset.name}")
    print(f"Deduplicated rows: {len(dataset)}")
    print(f"Train rows: {len(train_data)}; grouped test rows: {len(test_data)}")
    if potential_proxies:
        print("Review potential label-proxy features:", ", ".join(potential_proxies))
    else:
        print("Leakage audit: no single feature perfectly separates labels.")
    print("Random Forest holdout metrics:")
    metrics = print_metrics(test_data["label"], predictions)

    metadata = {
        "training_date": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "dataset_name": args.dataset.name,
        "dataset_sha256": hashlib.sha256(args.dataset.read_bytes()).hexdigest(),
        "rows_after_deduplication": int(len(dataset)),
        "validation_status": "holdout_evaluated",
        "validated": True,
        "metrics": metrics,
        "feature_names": list(FEATURE_NAMES),
        "potential_label_proxy_features": potential_proxies,
        "split_method": "StratifiedGroupKFold by registered domain",
    }
    MODEL_PATH.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump(
        {
            "model": model,
            "feature_names": FEATURE_NAMES,
            "metadata": metadata,
        },
        MODEL_PATH,
    )
    print(f"Saved metadata-validated model to {MODEL_PATH}")
    print(json.dumps(metadata, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
