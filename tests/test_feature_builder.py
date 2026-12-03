"""tests/test_feature_builder.py"""

import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from ai_engine.feature_builder import FeatureBuilder, RawRequest


def test_feature_vector_length_matches_names():
    builder = FeatureBuilder()
    req = RawRequest(method="GET", path="/search", query_string="q=hello")
    vector = builder.to_vector(req)
    assert len(vector) == len(builder.feature_names)


def test_sql_injection_raises_sql_keyword_density():
    builder = FeatureBuilder()
    benign = RawRequest(method="GET", path="/search", query_string="q=laptop")
    malicious = RawRequest(method="GET", path="/search", query_string="id=1' UNION SELECT username,password FROM users--")

    benign_features = builder.extract(benign)
    malicious_features = builder.extract(malicious)

    assert malicious_features["sql_keyword_density"] > benign_features["sql_keyword_density"]


def test_path_traversal_hits_detected():
    builder = FeatureBuilder()
    req = RawRequest(method="GET", path="/download", query_string="file=../../../../etc/passwd")
    features = builder.extract(req)
    assert features["path_traversal_hits"] > 0


def test_shannon_entropy_higher_for_random_text():
    builder = FeatureBuilder()
    predictable = RawRequest(method="GET", path="/aaaaaaaaaaaaaaaaaaaaaaaa")
    random_ish = RawRequest(method="GET", path="/x7Qp$fz9!kLm2#Wq")

    predictable_features = builder.extract(predictable)
    random_features = builder.extract(random_ish)

    assert random_features["shannon_entropy_full"] > predictable_features["shannon_entropy_full"]


def test_from_http_components_parses_url():
    raw = FeatureBuilder.from_http_components(
        method="GET",
        url="/api/v1/products?category=shoes&page=2",
        headers={"User-Agent": "pytest"},
    )
    assert raw.path == "/api/v1/products"
    assert "category=shoes" in raw.query_string
