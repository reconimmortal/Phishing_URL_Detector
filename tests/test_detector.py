from detector import PHISHING_LABEL, SAFE_LABEL, analyze_url, detect_phishing


def test_legitimate_url_is_safe() -> None:
    result = analyze_url("https://www.wikipedia.org/about", use_ml=False)

    assert result.label == SAFE_LABEL
    assert detect_phishing("https://www.wikipedia.org/about") == SAFE_LABEL


def test_phishing_like_url_has_explanatory_reasons() -> None:
    result = analyze_url(
        "http://secure-update-account.example.com/verify",
        use_ml=False,
    )

    assert result.label == PHISHING_LABEL
    assert result.score >= 4
    assert any("keyword" in reason.lower() for reason in result.reasons)


def test_ip_host_is_parsed_and_flagged() -> None:
    result = analyze_url("http://192.0.2.10/login", use_ml=False)

    assert result.label == PHISHING_LABEL
    assert any("IP address" in reason for reason in result.reasons)


def test_shortener_is_reported_as_a_risk_indicator() -> None:
    result = analyze_url("https://bit.ly/abc123", use_ml=False)

    assert any("URL-shortening service" in reason for reason in result.reasons)


def test_punycode_and_suspicious_tld_are_reported() -> None:
    result = analyze_url("https://xn--bad-abc.xyz", use_ml=False)

    assert result.label == PHISHING_LABEL
    assert any("punycode" in reason for reason in result.reasons)
    assert any("TLD" in reason for reason in result.reasons)


def test_at_symbol_in_query_is_not_mistaken_for_host_user_info() -> None:
    result = analyze_url("https://example.com/search?q=user@example.com", use_ml=False)

    assert not any("'@'" in reason for reason in result.reasons)


def test_keywords_in_query_do_not_trigger_keyword_rules() -> None:
    result = analyze_url("https://example.com/search?q=bank+account", use_ml=False)

    assert not any("Suspicious keyword" in reason for reason in result.reasons)
