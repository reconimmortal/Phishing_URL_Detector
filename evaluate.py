"""Compare heuristic and validated-model performance on a grouped holdout."""

import argparse
from pathlib import Path

from detector.features import parse_url
from detector.ml import MODEL_PATH, analyze_ml
from detector import scan_url
from train_model import (
    DATASET_PATH,
    audit_feature_leakage,
    load_dataset,
    print_metrics,
    split_dataset,
)


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate URL detector layers.")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    args = parser.parse_args()
    try:
        dataset = load_dataset(args.dataset)
        potential_proxies = audit_feature_leakage(dataset)
        _, test_data = split_dataset(dataset)
    except (FileNotFoundError, ValueError) as error:
        print(error)
        return 1

    print(f"Dataset: {args.dataset.name}; grouped test rows: {len(test_data)}")
    if potential_proxies:
        print("Review potential label-proxy features:", ", ".join(potential_proxies))
    else:
        print("Leakage audit: no single feature perfectly separates labels.")

    rule_predictions = []
    for url in test_data["url"]:
        verdict = scan_url(url, use_ml=False, intelligence=False)
        rule_predictions.append("SAFE" if verdict.label == "SAFE" else "PHISHING")
    print("\nRule-based metrics:")
    print_metrics(test_data["label"], rule_predictions)

    if not MODEL_PATH.is_file():
        print(
            "\nML metrics unavailable: no trained model was found. "
            "Run 'python train_model.py' with a real labelled dataset first."
        )
        return 0

    predictions: list[str] = []
    for url in test_data["url"]:
        result = analyze_ml(parse_url(url))
        if result.status != "ok":
            print(
                "\nML metrics unavailable: the model failed metadata validation "
                "or inference."
            )
            return 1
        predictions.append(result.data["prediction"])
    print("\nRandom Forest metrics:")
    print_metrics(test_data["label"], predictions)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
