"""Compare rule-based and saved-model URL detection on a labelled test split."""

import argparse
from pathlib import Path

from detector import MODEL_PATH, analyze_url
from train_model import load_dataset, print_metrics, split_dataset

DATASET_PATH = Path(__file__).resolve().parent / "data" / "dataset.csv"


def main() -> int:
    parser = argparse.ArgumentParser(description="Evaluate URL detector metrics.")
    parser.add_argument("--dataset", type=Path, default=DATASET_PATH)
    args = parser.parse_args()

    try:
        dataset = load_dataset(args.dataset)
        _, test_data = split_dataset(dataset)
    except (FileNotFoundError, ValueError) as error:
        print(error)
        return 1

    urls = list(test_data["url"])
    actual = test_data["label"]
    rule_predictions = [analyze_url(url, use_ml=False).label for url in urls]

    print(f"Test rows: {len(test_data)}")
    print("Rule-based metrics:")
    print_metrics(actual, rule_predictions)

    if not MODEL_PATH.is_file():
        print(
            "\nML metrics unavailable: no trained model was found. "
            "Run 'python train_model.py' first, then run this evaluation again."
        )
        return 0

    try:
        ml_predictions = [analyze_url(url).label for url in urls]
    except (ValueError, OSError, ImportError) as error:
        print(f"\nCould not evaluate the saved ML model: {error}")
        return 1

    print("\nRandom Forest metrics:")
    print_metrics(actual, ml_predictions)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
