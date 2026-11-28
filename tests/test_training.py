import pandas as pd
import pytest

from detector.features import FEATURE_NAMES
from detector.ml import analyze_ml
from train_model import audit_feature_leakage, load_dataset, split_dataset


def labelled_csv(path, rows) -> None:
    pd.DataFrame(rows, columns=["url", "label"]).to_csv(path, index=False)


def test_dataset_deduplicates_normalized_urls(tmp_path) -> None:
    dataset_path = tmp_path / "dataset.csv"
    labelled_csv(
        dataset_path,
        [
            ("https://one.phish.test/a#fragment", "phishing"),
            ("https://one.phish.test/a", "phishing"),
            ("https://one.safe.test/a", "legitimate"),
        ],
    )

    dataset = load_dataset(dataset_path)

    assert len(dataset) == 2


def test_dataset_rejects_conflicting_duplicate_labels(tmp_path) -> None:
    dataset_path = tmp_path / "dataset.csv"
    labelled_csv(
        dataset_path,
        [
            ("https://one.example.test/a", "phishing"),
            ("https://one.example.test/a#copy", "legitimate"),
        ],
    )

    with pytest.raises(ValueError, match="conflicting labels"):
        load_dataset(dataset_path)


def test_grouped_split_keeps_registered_domains_separate() -> None:
    rows = []
    for label, prefix in (("PHISHING", "phish"), ("SAFE", "legit")):
        for index in range(5):
            rows.append(
                {
                    "url": f"https://{prefix}{index}.example{index}.test/path",
                    "label": label,
                }
            )
    dataset = pd.DataFrame(rows)

    train_data, test_data = split_dataset(dataset)
    train_domains = {
        url.split("/")[2].split(".", 1)[1] for url in train_data["url"]
    }
    test_domains = {
        url.split("/")[2].split(".", 1)[1] for url in test_data["url"]
    }

    assert not train_domains.intersection(test_domains)
    assert set(test_data["label"]) == {"SAFE", "PHISHING"}


def test_feature_proxy_audit_reports_perfect_label_separation() -> None:
    dataset = pd.DataFrame(
        [
            {"url": f"http://phish{index}.example.test", "label": "PHISHING"}
            for index in range(2)
        ]
        + [
            {"url": f"https://safe{index}.example.test", "label": "SAFE"}
            for index in range(2)
        ]
    )

    assert "uses_https" in audit_feature_leakage(dataset)


def test_ml_refuses_model_with_mismatched_metadata(tmp_path) -> None:
    import joblib

    model_path = tmp_path / "invalid.joblib"
    joblib.dump(
        {
            "model": object(),
            "feature_names": ("url_length",),
            "metadata": {
                "validated": True,
                "validation_status": "holdout_evaluated",
                "feature_names": FEATURE_NAMES,
                "metrics": {},
            },
        },
        model_path,
    )

    from detector.features import parse_url

    result = analyze_ml(parse_url("https://example.test"), model_path=model_path)

    assert result.status == "error"
    assert "feature metadata" in result.data["error"]
