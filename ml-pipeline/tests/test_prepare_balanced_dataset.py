import tempfile
from pathlib import Path

from prepare_balanced_dataset import build_dataset, load_jsonl


def test_load_jsonl():
    sample_data = [
        '{"method": "GET", "uri": "/home"}',
        '{"method": "POST", "uri": "/login"}',
        "",
    ]
    
    with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False) as f:
        f.write('\n'.join(sample_data))
        temp_path = f.name
    
    try:
        rows = load_jsonl(temp_path, "attack")
        assert len(rows) == 2
        assert rows[0]["human_label"] == "true_positive"
        assert rows[1]["human_label"] == "true_positive"
    finally:
        Path(temp_path).unlink()


def test_load_jsonl_benign():
    with tempfile.NamedTemporaryFile(mode='w', suffix='.jsonl', delete=False) as f:
        f.write('{"method": "GET", "uri": "/"}')
        temp_path = f.name
    
    try:
        rows = load_jsonl(temp_path, "benign")
        assert rows[0]["human_label"] == "false_positive"
    finally:
        Path(temp_path).unlink()


def test_build_dataset_balances_classes():
    benign = [{"uri": f"/b{i}", "label": "benign"} for i in range(20)]
    attack = [
        {"uri": f"/a{i}", "label": "attack", "attack_family": "sqli", "headers": None}
        for i in range(8)
    ]

    df = build_dataset(benign, attack, n=10)

    assert df["label"].value_counts().to_dict() == {"benign": 10, "attack": 8}
    assert df["uri"].is_unique
    assert df["headers"].map(lambda h: h == {}).all()
    assert {"method", "body", "human_label"} <= set(df.columns)
