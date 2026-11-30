import json

from tinygpt.data import clean, documents


def test_clean_keeps_link_text_and_drops_citations():
    text = (
        "[Lazarus Group](https://attack.mitre.org/groups/G0032) used <code>cmd.exe</code> "
        "to run commands.(Citation: Some Report 2020)   Then  it left."
    )
    assert clean(text) == "Lazarus Group used cmd.exe to run commands. Then it left."


def test_only_current_objects_of_the_chosen_types_are_kept():
    bundle = {
        "objects": [
            {
                "type": "attack-pattern",
                "description": "Adversaries may dump credentials from memory.",
            },
            {
                "type": "attack-pattern",
                "description": "Old technique text here, long enough.",
                "revoked": True,
            },
            {
                "type": "malware",
                "description": "A backdoor that beacons over HTTPS to its server.",
                "x_mitre_deprecated": True,
            },
            {"type": "relationship", "description": "uses: this relationship text is long enough"},
            {"type": "tool", "description": "Too short."},
            {"type": "tool", "description": "PsExec runs processes on remote Windows systems."},
        ]
    }
    docs = documents(json.dumps(bundle).encode())
    assert docs == [
        "Adversaries may dump credentials from memory.",
        "PsExec runs processes on remote Windows systems.",
    ]
