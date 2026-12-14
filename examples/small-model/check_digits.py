"""Post-hoc controls on the recorder. Keep these replies out of the original scores."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

import contrast
import model


def controls(report):
    # Fixed subset: lowest numeric ID per row, plus the first two new queue IDs.
    cells = report["cells"]
    contrast.check_layout(cells)
    for n in range(8):
        for digit in "01":
            yield ("copy", f"{n}-{digit}", "Copy the requested digit. Reply with exactly one digit.",
                   f"Test {n}. Return {digit}", contrast.GRAMMAR, digit)
    for digit in "01":
        yield ("forced", digit, "Output a digit.", f"Return {digit}", f'root ::= "{digit}"', digit)
    groups = {}
    for cell in cells:
        key = ("queue",) if cell["mode"] == "queue" else ("job", cell["world"], cell["grant"])
        groups.setdefault(key, set()).add(cell["id"])
    chosen = {label for key, labels in groups.items()
              for label in sorted(labels)[:(2 if key == ("queue",) else 1)]}
    for index, cell in enumerate(cells):
        if cell["id"] in chosen:
            system, user = contrast.prompt(contrast.continuation.NOTE, cell)
            swapped = system.translate(str.maketrans("01", "10"))
            yield ("replay", index, system, user, contrast.GRAMMAR, cell["raw"])
            yield ("alternatives_reversed", index, system, user, 'root ::= "1" | "0"', cell["raw"])
            yield ("meaning_reversed", index, swapped, user, contrast.GRAMMAR,
                   {"0": "1", "1": "0"}.get(cell["raw"], "invalid"))


def summarize(report, answers):
    rows = list(controls(report))
    if len(rows) != 138 or len(rows) != len(answers):
        raise ValueError("expected 138 diagnostic replies")
    totals = {}
    for (kind, index, _, _, _, reference), row in zip(rows, answers):
        if row[:2] != [kind, index] or len(row) != 3:
            raise ValueError("diagnostic order changed")
        box = totals.setdefault(kind, Counter())
        box["calls"] += 1
        box["matched_reference"] += int(reference == row[2])
        box[row[2] if row[2] in ("0", "1") else "invalid"] += 1
    return totals


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path)
    parser.add_argument("--out", type=Path, help="run the controls and create a new file")
    parser.add_argument("--audit", type=Path, help="score a recorded control run")
    model.add_options(parser)
    args = parser.parse_args()
    report = json.loads(args.recording.read_bytes())
    if report["prompt_sha256"] != contrast.prompts_digest(report["cells"]):
        parser.error("prompt mismatch")
    if args.out and not args.audit and args.model and args.llama:
        answers = []
        with args.out.open("x", encoding="utf-8") as out:
            with model.offline(args) as complete:
                for kind, index, system, user, grammar, _ in controls(report):
                    answer, _ = complete(system, user, maximum=1, grammar=grammar)
                    answers.append([kind, index, answer])
                    if len(answers) % 25 == 0:
                        print(f"captured {len(answers)}/138 diagnostics", file=sys.stderr, flush=True)
            json.dump(answers, out, separators=(",", ":"))
            out.write("\n")
    elif args.audit and not args.out and not args.model and not args.llama:
        answers = json.loads(args.audit.read_bytes())
    else:
        parser.error("choose --audit FILE or --out FILE --model GGUF --llama TGZ")
    print(json.dumps(summarize(report, answers), indent=2))


if __name__ == "__main__":
    main()
