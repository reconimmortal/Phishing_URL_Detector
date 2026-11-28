"""Print detector diagnostics for known URL examples."""

import detector
from detector import analyze_url, defang_url, detect_phishing


URLS = (
    "http://192.168.45.20/bank/login.php",
    "http://www.google.com@malicious-site.example.com/login",
    "http://paypal-secure-login-verify.example.com/account/update",
    "http://xn--pypal-4ve.example.com/verify",
    "http://bit.ly/3xYzAbc",
    "https://login.verify.account.update.secure-bank.example.org/confirm",
    "https://www.google.com",
    "https://github.com/login",
    "https://www.wikipedia.org",
)


def main() -> None:
    print(f"Detector module: {detector.__file__}")
    print(f"Configured ML model: {detector.MODEL_PATH}")
    print(f"ML model exists: {detector.MODEL_PATH.is_file()}")
    print()
    for url in URLS:
        result = analyze_url(url)
        print(f"URL: {defang_url(url)}")
        print(f"Final label: {result.label}")
        print(f"Score: {result.score}")
        print("Triggered reasons:")
        for reason in result.reasons:
            print(f"  - {reason}")
        if not result.reasons:
            print("  - (none)")
        print(f"Produced by: {result.method}")
        print(f"detect_phishing(): {detect_phishing(url)}")
        print()


if __name__ == "__main__":
    main()
