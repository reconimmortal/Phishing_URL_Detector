# Phishing URL Detector

A Python URL-risk detector with a Tkinter desktop interface, explainable
rule-based checks, optional Random Forest classification, scan history, and
dataset evaluation. The rules are heuristics, not a guarantee that a URL is
safe or malicious.

## Features

- Parses a URL with Python's `urllib.parse` and checks host/path keywords
  separately from query strings and fragments.
- Checks URL length, HTTP, host user information (`@`), IP hosts, hyphens,
  subdomain depth, known URL shorteners, punycode, suspicious TLDs, and
  suspicious keywords.
- Returns a label, risk score, and reasons. The original
  `detect_phishing(url)` function remains available and returns a label string.
- Uses the trained Random Forest model automatically when it is present;
  otherwise, it uses the rule-based detector.
- The Tkinter GUI explains results, records scans to `history.csv`, opens scan
  history with the system's default application, and exports a CSV report.
- `train_model.py` trains and saves a model; `evaluate.py` reports metrics
  against a labelled test split.

## Requirements

- Python 3.10 or later
- Tkinter (often included with Python; on some Linux distributions install
  `python3-tk` separately)
- Packages in `requirements.txt`

Install the Python packages:

```text
python -m pip install -r requirements.txt
```

## Run the application

```text
python gui.py
```

To use the command-line detector:

```text
python app.py
```

The GUI initially uses rules. After a successful training run, it automatically
uses `model/phishing_url_detector.joblib` when that model file is available.

## Dataset setup

No dataset or pretrained model is included. Obtain a labelled dataset from a
reputable source such as PhishTank or a Kaggle dataset, and ensure it contains
both phishing and legitimate examples. Save it as `data/dataset.csv` with a
header row containing these columns:

```csv
url,label
```

The detector accepts common labels including `phishing`,
`legitimate`, `benign`, `safe`, and `malicious` (or `1`/`0`). The dataset and
trained model are ignored by Git; do not commit a large dataset or generated
model.

## Train and evaluate

Train a Random Forest model from the dataset:

```text
python train_model.py
```

The script uses a stratified 80/20 train/test split, prints holdout accuracy,
precision, recall, F1, and a confusion matrix, then saves the trained model.
Both classes need at least two rows for the split.

Evaluate the rule-based detector and, when trained, the Random Forest model on
the same held-out split:

```text
python evaluate.py
```

If `data/dataset.csv` is missing, the script prints instructions to obtain and
place a real labelled dataset. Evaluation does not create data or substitute
sample metrics. The metrics depend on the dataset and are not a claim about
real-world detection performance.

| Metric | Rule-based | Random Forest |
| --- | --- | --- |
| Accuracy | — | — |
| Precision | — | — |
| Recall | — | — |
| F1 score | — | — |

Fill in this table only with results produced by `evaluate.py` on your selected
labelled dataset.

## Tests

```text
python -m pytest
```

## Project files

- `detector.py` — URL features, rule analysis, and optional model inference.
- `gui.py` — Tkinter GUI, CSV history, and report export.
- `app.py` — command-line interface using the compatibility function.
- `train_model.py` — dataset loading, model training, and holdout metrics.
- `evaluate.py` — rule-based and trained-model comparison.
- `tests/` — focused detector tests.
- `data/dataset.csv` — user-provided labelled dataset (not included).
- `model/phishing_url_detector.joblib` — generated model (not included).
