import pytest

from threatlens.auth import AUTH_FEATURES, build_windows, make_synthetic_auth, parse_auth_lines
from threatlens.data import make_synthetic
from threatlens.detector import DetectionEngine
from threatlens.ml import split_data
from threatlens.training import fit_auth, fit_network


@pytest.fixture(scope="session")
def engine():
    df = make_synthetic(n_benign=4000, n_attack_each=300, seed=1)
    train, _ = split_data(df)
    lines, attackers = make_synthetic_auth(days=4, seed=1)
    w = build_windows(parse_auth_lines(lines, year=2026))
    normal = w[~w["src_ip"].isin(attackers)]
    return DetectionEngine({**fit_network(train), **fit_auth(normal)})
