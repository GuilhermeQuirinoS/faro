"""R9.1 — Contract tests for ALL registered detectors.

For every detector in the registry, verify it satisfies the Detector contract.
If a future detector is added and this test breaks, the detector is incomplete.
"""

from pathlib import Path

from faro.forensics.detectors.registry import list_detectors, get_detector


def test_every_detector_has_required_attributes():
    for name in list_detectors():
        det = get_detector(name)
        assert det.name, f"{name}: missing name"
        assert isinstance(det.name, str), f"{name}: name not a string"
        assert det.playbook_name, f"{name}: missing playbook_name"
        assert isinstance(det.required_fields, set), f"{name}: required_fields not a set"
        assert len(det.required_fields) > 0, f"{name}: required_fields is empty"


def test_every_detector_has_playbook_file():
    for name in list_detectors():
        det = get_detector(name)
        playbook_path = Path(f"src/faro/agent/playbooks/{det.playbook_name}.md")
        assert playbook_path.exists(), (
            f"{name}: playbook file not found at {playbook_path}"
        )


def test_applicable_with_own_required_fields():
    for name in list_detectors():
        det = get_detector(name)
        assert det.applicable(det.required_fields) is True, (
            f"{name}: not applicable to its own required_fields"
        )


def test_not_applicable_with_empty_schema():
    for name in list_detectors():
        det = get_detector(name)
        assert det.applicable(set()) is False, (
            f"{name}: should not be applicable to empty schema"
        )


def test_methods_exist_and_callable():
    for name in list_detectors():
        det = get_detector(name)
        assert callable(det.features), f"{name}: features not callable"
        assert callable(det.score), f"{name}: score not callable"
        assert callable(det.cluster), f"{name}: cluster not callable"
        assert callable(det.blast_radius), f"{name}: blast_radius not callable"
        assert callable(det.build_packs), f"{name}: build_packs not callable"
        assert callable(det.validate), f"{name}: validate not callable"
