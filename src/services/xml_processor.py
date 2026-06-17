"""
XML processing service.
Handles XML parsing for user data imports.
"""
from lxml import etree
import xml.etree.ElementTree as ET
import xml.dom.minidom


def parse_user_xml(xml_data):
    """
    Parse user data from XML.
    VULNERABLE TO XXE
    """
    # VULNERABILITY: XXE - external entities enabled
    parser = etree.XMLParser(resolve_entities=True, no_network=False)
    root = etree.fromstring(xml_data, parser)
    
    users = []
    for user_elem in root.findall("user"):
        user = {
            "username": user_elem.findtext("username", ""),
            "email": user_elem.findtext("email", ""),
            "role": user_elem.findtext("role", "user")
        }
        users.append(user)
    return users


def parse_config_xml(xml_string):
    """
    Parse configuration from XML.
    VULNERABLE TO XXE
    """
    # VULNERABILITY: XXE via xml.dom.minidom
    dom = xml.dom.minidom.parseString(xml_string)
    config = {}
    for node in dom.getElementsByTagName("setting"):
        name = node.getAttribute("name")
        value = node.getAttribute("value")
        config[name] = value
    return config


def process_xml_import(xml_content):
    """
    Process XML import.
    VULNERABLE TO XXE
    """
    # VULNERABILITY: XXE - etree.fromstring without disabling entities
    root = etree.fromstring(xml_content)
    return {"status": "imported", "root_tag": root.tag}


def validate_and_parse(xml_data):
    """
    Validate and parse XML.
    VULNERABLE TO XXE
    """
    # VULNERABILITY: XXE - DTD and entities resolved
    parser = etree.XMLParser(dtd_validation=True, resolve_entities=True)
    doc = etree.parse(etree.BytesIO(xml_data), parser)
    return doc.getroot()


def load_external_dtd(xml_data):
    """
    Load XML with external DTD.
    VULNERABLE TO XXE
    """
    # VULNERABILITY: Explicitly allows external DTD loading
    parser = etree.XMLParser(
        resolve_entities=True,
        load_dtd=True,
        no_network=False
    )
    return etree.fromstring(xml_data, parser)
