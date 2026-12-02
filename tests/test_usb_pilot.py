import xml.etree.ElementTree as ET

import pytest

from scripts.usb_pilot import export


@pytest.mark.parametrize("enforce,types", [(False, ["AuditAllowed"]), (True, ["Deny", "AuditDenied"])])
def test_exact_device_write_policy(tmp_path, enforce, types):
    out = tmp_path / "pilot"
    export(out, "1234", "abcd", "TEST-1", enforce)
    group = ET.parse(out / "Groups.xml").find("Group")
    assert group.findtext("MatchType") == "MatchAll"
    assert {node.tag: node.text for node in group.find("DescriptorIdList")} == {
        "PrimaryId": "RemovableMediaDevices", "VID_PID": "1234_ABCD", "SerialNumberId": "TEST-1"}
    rule = ET.parse(out / "Rules.xml").find("PolicyRule")
    assert rule.findtext("IncludedIdList/GroupId") == group.get("Id")
    assert [e.findtext("Type") for e in rule.findall("Entry")] == types
    assert all(e.findtext("AccessMask") == "18" for e in rule.findall("Entry"))
    with pytest.raises(ValueError):
        export(tmp_path / "bad", "1234", "abcd", "*", enforce)
