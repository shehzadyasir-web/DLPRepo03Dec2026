from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_react_dist_index_shipped():
    idx = ROOT / "dlp" / "web" / "dist" / "index.html"
    assert idx.is_file(), "run: cd console && npm run build"
    assert "root" in idx.read_text()