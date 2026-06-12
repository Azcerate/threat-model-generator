import pathlib, yaml, pytest
from threatmodel.model import generate
from threatmodel.render import to_markdown

EX = pathlib.Path(__file__).resolve().parents[1] / "examples" / "system.yaml"


def load():
    return yaml.safe_load(EX.read_text())


def test_generates_findings():
    f = generate(load(), include_ai=False)
    assert len(f) > 0
    assert all(x.severity in {"High", "Medium", "Low"} for x in f)


def test_ai_flag_adds_atlas():
    base = generate(load(), include_ai=False)
    ai = generate(load(), include_ai=True)
    assert len(ai) > len(base)
    assert any("ATLAS" in fr for x in ai for fr in x.frameworks)


def test_ids_unique():
    f = generate(load(), include_ai=True)
    assert len({x.id for x in f}) == len(f)


def test_invalid_type_rejected():
    with pytest.raises(ValueError):
        generate({"elements": [{"name": "x", "type": "bogus"}]})


def test_markdown_renders():
    md = to_markdown(load(), generate(load(), include_ai=True))
    assert "# Threat Model" in md and "MITRE" in md
