import hashlib
import json
from pathlib import Path

schema_path = Path(__file__).parent / "feature_schema.json"


def generate_hash(schema: dict) -> str:
    without_hash = {k: v for k, v in schema.items() if k != "integrity_hash"}
    canonical = json.dumps(without_hash, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def main() -> None:
    data = json.loads(schema_path.read_text(encoding="utf-8"))
    digest = generate_hash(data)
    data["integrity_hash"] = digest
    schema_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    print(f"SHA-256 written to integrity_hash: {digest}")


if __name__ == "__main__":
    main()
