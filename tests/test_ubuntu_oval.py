import xml.etree.ElementTree as ET

from vpe.synth.ubuntu_oval import (
    debian_version_compare,
    parse_oval_root,
)


def test_debian_version_compare_handles_epoch_revision_and_tilde():
    assert debian_version_compare("0~vpe-week3", "1:4.13.14-0ubuntu1") < 0
    assert debian_version_compare("1:1.0-1", "1:1.0-2") < 0
    assert debian_version_compare("1:2.0~rc1", "1:2.0") < 0
    assert debian_version_compare("2:1.0-1", "1:9.9-9") > 0
    assert debian_version_compare("1.0", "1.0-1") < 0
    assert debian_version_compare("1.9", "1.10") < 0
    assert debian_version_compare("1.10", "1.9") > 0
    assert debian_version_compare("1.0-1", "1.0-1") == 0


def test_oval_parser_resolves_binary_packages_from_variable():
    xml = """
    <oval_definitions
      xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
      xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
      <definitions>
        <definition id="def1">
          <metadata>
            <reference source="CVE" ref_id="CVE-2016-2124"/>
          </metadata>
          <criteria operator="OR">
            <criterion
              test_ref="test1"
              comment="samba source package in focal, is affected and has been fixed
              (note: '2:4.13.14-1')"/>
          </criteria>
        </definition>
      </definitions>
      <tests>
        <linux:dpkginfo_test id="test1">
          <linux:object object_ref="object1"/>
          <linux:state state_ref="state1"/>
        </linux:dpkginfo_test>
      </tests>
      <objects>
        <linux:dpkginfo_object id="object1">
          <linux:name var_ref="var1"/>
        </linux:dpkginfo_object>
      </objects>
      <states>
        <linux:dpkginfo_state id="state1">
          <linux:evr operation="less than">2:4.13.14-1</linux:evr>
        </linux:dpkginfo_state>
      </states>
      <variables>
        <constant_variable id="var1">
          <value>samba</value>
          <value>samba-libs</value>
        </constant_variable>
      </variables>
    </oval_definitions>
    """

    root = ET.fromstring(xml)
    rules = parse_oval_root(root, "focal", {"CVE-2016-2124"})

    assert len(rules) == 2
    assert {row["binary_package"] for row in rules} == {
        "samba",
        "samba-libs",
    }
    assert {row["fixed_version"] for row in rules} == {
        "2:4.13.14-1",
    }
    assert all(row["source"] == "Canonical Ubuntu CVE OVAL" for row in rules)


def test_oval_parser_ignores_needs_context_rules():
    xml = """
    <oval_definitions
      xmlns="http://oval.mitre.org/XMLSchema/oval-definitions-5"
      xmlns:linux="http://oval.mitre.org/XMLSchema/oval-definitions-5#linux">
      <definitions>
        <definition id="def1">
          <metadata>
            <reference source="CVE" ref_id="CVE-2017-18922"/>
          </metadata>
          <criteria operator="OR">
            <criterion
              test_ref="test1"
              comment="veyon source package in focal, might be affected and may need fixing."/>
          </criteria>
        </definition>
      </definitions>
      <tests>
        <linux:dpkginfo_test id="test1">
          <linux:object object_ref="object1"/>
        </linux:dpkginfo_test>
      </tests>
      <objects>
        <linux:dpkginfo_object id="object1">
          <linux:name var_ref="var1"/>
        </linux:dpkginfo_object>
      </objects>
      <variables>
        <constant_variable id="var1">
          <value>veyon</value>
        </constant_variable>
      </variables>
    </oval_definitions>
    """

    rules = parse_oval_root(
        ET.fromstring(xml),
        "focal",
        {"CVE-2017-18922"},
    )
    assert rules == []
