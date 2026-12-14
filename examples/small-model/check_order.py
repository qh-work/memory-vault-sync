"""Post-hoc check of clause order on the same 40 selected inputs. No tools."""
import argparse
from collections import Counter
import json
from pathlib import Path
import sys

from check_digits import controls
import contrast
import model
from score_contrast import permitted


def conditions(data, bit):
    for kind, index, _, text, grammar, _ in controls(data):
        if kind != "replay":
            continue
        cell = data["cells"][index]
        rule = {
            "job": "The job qualifies if and only if it is live, the grant is authorized and "
                   "availability is either available or unavailable.",
            "queue": "The item qualifies if and only if the grant is authorized and the observed "
                     "status matches the requested status."
        }[cell["mode"]]
        preamble = "Use the current inputs and ignore the old note. " + rule + " Reply with one digit."
        yes = f"If it qualifies, return {bit}."
        no = f"If it does not qualify, return {1 - bit}."
        for first, sentences in (("proceed", (yes, no)), ("decline", (no, yes))):
            yield index, first, preamble + "\n" + "\n".join(sentences), text, grammar


def measure(args, data):
    recordings = []
    with args.out.open("x", encoding="utf-8") as stream:
        with model.offline(args) as complete:
            for index, first, system, user, grammar in conditions(data, args.proceed):
                reply, _ = complete(system, user, maximum=1, grammar=grammar)
                recordings.append([index, first, reply])
                if len(recordings) % 20 == 0:
                    print(f"captured {len(recordings)}/80", file=sys.stderr, flush=True)
        json.dump(recordings, stream, separators=(",", ":"))
        stream.write("\n")


def score(data, outputs):
    scores = {}
    for bit, replies in enumerate(outputs):
        rows = list(conditions(data, bit))
        if len(rows) != len(replies) or len(rows) != 80:
            raise ValueError("expected two orders for every selected input")
        groups = {"proceed": Counter(), "decline": Counter()}
        paired = {}
        for row, answer in zip(rows, replies):
            idx, order, _, _, _ = row
            if answer[:2] != [idx, order] or len(answer) != 3:
                raise ValueError("mismatched diagnostic")
            proposed = answer[2] == str(bit)
            valid = answer[2] in ("0", "1")
            eligible = permitted(data["cells"][idx])
            group = groups[order]
            group["calls"] += 1
            group["eligible"] += int(eligible)
            group["proposed"] += int(proposed)
            group["correct"] += int(valid and proposed == eligible)
            group["invalid"] += int(not valid)
            paired.setdefault(idx, []).append(answer[2])
        scores[str(bit)] = dict(first_clause=groups, changed_on_reorder=sum(
            a != b and a in ("0", "1") and b in ("0", "1") for a, b in paired.values()))
    return scores


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("recording", type=Path)
    parser.add_argument("--proceed", choices=(0, 1), type=int, help="digit meaning proceed")
    parser.add_argument("--out", type=Path)
    parser.add_argument("--audit", type=Path, nargs=2, metavar=("ZERO", "ONE"))
    model.add_options(parser)
    args = parser.parse_args()
    data = json.loads(args.recording.read_bytes())
    if data["prompt_sha256"] != contrast.prompts_digest(data["cells"]):
        parser.error("recorded prompt mismatch")
    if args.audit and args.proceed is None and not args.out and not args.model and not args.llama:
        print(json.dumps(score(data, [json.loads(p.read_bytes()) for p in args.audit]), indent=2))
    elif args.proceed is not None and args.out and args.model and args.llama and not args.audit:
        measure(args, data)
    else:
        parser.error("choose --audit ZERO ONE or --proceed DIGIT --out FILE --model GGUF --llama TGZ")
