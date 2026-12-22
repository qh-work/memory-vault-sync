"""Host-side checks for a local draft only. No model may set the bindings or grants."""
import json
import subprocess
import time


def read_handoff(binary, profile, source, item, minimum=1):
    """Ask an online, already-paired issuer. No fallbacks to an earlier answer."""
    cmd = [binary, "handoff", "--profile", profile, "--chat", source]
    query = json.dumps({"item": item, "min_revision": minimum}).encode()
    try:
        result = subprocess.run(cmd, input=query, capture_output=True, timeout=40, check=True)
        return json.loads(result.stdout)
    except (OSError, ValueError, subprocess.SubprocessError):
        return None


def allow_draft(checked, *, source, item, revision, local_grant, now):
    """Consume only the host's direct CLI result. Never use model-provided JSON.

    The grant belongs to this one draft, item and revision. Only the local
    caller grants it. A positive status by itself is never a grant.
    """
    if not isinstance(checked, dict) or local_grant is not True:
        return False
    observation = checked.get("handoff")
    return (checked.get("ok") is True and checked.get("verified") is True
            and checked.get("untrusted") is True and checked.get("executable") is False
            and checked.get("source") == source and isinstance(observation, dict)
            and observation.get("item") == item and observation.get("state") == "active"
            and isinstance(observation.get("summary"), str) and observation["summary"].strip() != ""
            and isinstance(checked.get("ref"), str) and len(checked["ref"]) == 22
            and type(observation.get("revision")) is int and observation["revision"] == revision
            and type(checked.get("as_of")) is int and type(checked.get("expires")) is int
            and checked["as_of"] <= now < checked["expires"] <= checked["as_of"] + 90)


def draft_if_current(*, read, grant, render, save, source, item, revision):
    """Two independent live reads around an unprivileged model call.

    All callbacks except render belong to the local host. read() must invoke
    a fresh handoff every time. grant() must check local permission for this
    exact source, item and revision. save() may only create a local draft.
    No network snapshot can make a remote change and a local write atomic.
    """
    def confirmed():
        if grant() is not True:
            return None
        report = read()
        if not allow_draft(report, source=source, item=item, revision=revision,
                           local_grant=grant(), now=int(time.time())):
            return None
        return report["ref"], dict(report["handoff"])

    before = confirmed()
    if before is None:
        return "review"
    # Pass only the approved fields to the unprivileged renderer. Treat the
    # result as draft text, never as a command or a new approval.
    first_ref, data = before
    draft = render(data["summary"], data.get("next", ""))
    if not isinstance(draft, str) or not draft.strip() or len(draft.encode()) > 4096:
        return "review"
    after = confirmed()
    if after is None or after[0] == first_ref or after[1] != data:
        return "review"
    save(draft)
    return "draft_saved"
