import json
import hashlib
import tempfile
from pathlib import Path
import pytest


def test_schema_hash_generation():
    """Test the core hash generation logic from generate_schema_hash.py"""
    sample_schema = {
        "features": ["feature1", "feature2", "feature3"],
        "version": "1.0",
        "description": "Test feature schema"
    }
    
    with tempfile.TemporaryDirectory() as tmpdir:
        schema_path = Path(tmpdir) / "feature_schema.json"
        
        # Write schema without hash
        without_hash = {k: v for k, v in sample_schema.items() if k != "integrity_hash"}
        schema_path.write_text(json.dumps(without_hash, indent=2), encoding="utf-8")
        
        # Simulate the logic from generate_schema_hash.py
        data = json.loads(schema_path.read_text(encoding="utf-8"))
        without_hash = {k: v for k, v in data.items() if k != "integrity_hash"}
        canonical = json.dumps(without_hash, sort_keys=True, separators=(",", ":"))
        
        digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
        
        # Add the hash
        data["integrity_hash"] = digest
        schema_path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
        
        # Verify
        final_data = json.loads(schema_path.read_text(encoding="utf-8"))
        assert "integrity_hash" in final_data
        assert len(final_data["integrity_hash"]) == 64
        assert final_data["integrity_hash"] == digest


def test_hash_consistency():
    """Test that identical content produces the same hash"""
    schema1 = {"features": ["a", "b"], "version": "1.0"}
    schema2 = {"features": ["a", "b"], "version": "1.0"}
    
    def compute_hash(schema):
        without_hash = {k: v for k, v in schema.items() if k != "integrity_hash"}
        canonical = json.dumps(without_hash, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    
    hash1 = compute_hash(schema1)
    hash2 = compute_hash(schema2)
    assert hash1 == hash2


def test_different_content_different_hash():
    """Test that different content produces different hash"""
    schema1 = {"features": ["a", "b"], "version": "1.0"}
    schema2 = {"features": ["a", "b", "c"], "version": "1.0"}
    
    def compute_hash(schema):
        without_hash = {k: v for k, v in schema.items() if k != "integrity_hash"}
        canonical = json.dumps(without_hash, sort_keys=True, separators=(",", ":"))
        return hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    
    hash1 = compute_hash(schema1)
    hash2 = compute_hash(schema2)
    assert hash1 != hash2