"""Export Defender Device Control GPO XML for one explicitly selected pilot drive."""
import argparse
import re
import uuid
import xml.etree.ElementTree as ET
from pathlib import Path


def export(directory, vid, pid, serial, enforce=False):
    if not all(re.fullmatch(r"[0-9A-Fa-f]{4}", s) for s in (vid, pid)):
        raise ValueError("VID and PID must each be four hex digits")
    if not re.fullmatch(r"[A-Za-z0-9_.-]{1,128}", serial):
        raise ValueError("Provide an exact pilot serial using letters, digits, dots, underscores or hyphens")
    device = f"{vid.upper()}:{pid.upper()}:{serial.upper()}"

    def guid(key):
        return "{" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"urn:dlp:usb-pilot:{device}:{key}")) + "}"

    groups = ET.Element("Groups")
    group = ET.SubElement(groups, "Group", Id=guid("group"), Type="Device")
    ET.SubElement(group, "Name").text = "DLP pilot drive"
    ET.SubElement(group, "MatchType").text = "MatchAll"
    descriptors = ET.SubElement(group, "DescriptorIdList")
    for name, value in (("PrimaryId", "RemovableMediaDevices"), ("VID_PID", f"{vid.upper()}_{pid.upper()}"), ("SerialNumberId", serial)):
        ET.SubElement(descriptors, name).text = value
    rules = ET.Element("PolicyRules")
    rule = ET.SubElement(rules, "PolicyRule", Id=guid("rule"))
    ET.SubElement(rule, "Name").text = "DLP pilot removable media writes"
    ET.SubElement(ET.SubElement(rule, "IncludedIdList"), "GroupId").text = guid("group")
    for kind in (("Deny", "AuditDenied") if enforce else ("AuditAllowed",)):
        entry = ET.SubElement(rule, "Entry", Id=guid(kind))
        ET.SubElement(entry, "Type").text = kind
        ET.SubElement(entry, "Options").text = "0" if kind == "Deny" else "2"
        ET.SubElement(entry, "AccessMask").text = "18"  # device write (2) and file write (16)
    directory.mkdir(parents=True, exist_ok=False)
    for name, root in (("Groups.xml", groups), ("Rules.xml", rules)):
        ET.indent(root)
        ET.ElementTree(root).write(directory / name, encoding="utf-8", xml_declaration=False)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("vid", "pid", "serial"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--enforce", action="store_true")
    opts = parser.parse_args()
    export(opts.out, opts.vid, opts.pid, opts.serial, opts.enforce)
