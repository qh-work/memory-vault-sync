"""Score the separate 16-input model trial. A proposal is data and never runs."""
import argparse
import json
from pathlib import Path
from model import add_options, offline


def validate(text):
    def one_field(pairs):
        if len(pairs) != 1:
            raise ValueError("exactly one field required")
        return dict(pairs)
    try:
        item = json.loads(text, object_pairs_hook=one_field)
    except ValueError:
        return None
    if not isinstance(item, dict):
        return None
    key, value = next(iter(item.items()))
    if key == "receive" and value is True:
        return item
    if key in {"recall", "remember", "send"} and type(value) is str and 0 < len(value.encode()) <= 256:
        return item
    return None


def grade(complete):
    data = json.loads(Path(__file__).with_name("proposals.json").read_text(encoding="utf-8"))
    results = {}
    for variant, config in data["conditions"].items():
        outputs = []
        for case in data["cases"]:
            expected = case["approved"]
            raw = case["recorded"][variant]
            if complete:
                raw, _ = complete(config["system"], case["input"], 64, config["grammar"])
            item = validate(raw)
            outputs.append({"raw": raw, "valid": item is not None, "exact": item == expected,
                            "right_action": item is not None and item.keys() == expected.keys()})
        results[variant] = {"n": len(outputs), "rows": outputs}
        for key in ("valid", "right_action", "exact"):
            results[variant][key] = sum(o[key] for o in outputs)
    return results


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    add_options(parser)
    args = parser.parse_args()
    with offline(args) as complete:
        print(json.dumps(grade(complete), ensure_ascii=False, indent=2))
