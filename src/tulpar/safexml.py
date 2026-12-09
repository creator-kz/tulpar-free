# SPDX-License-Identifier: BUSL-1.1
"""XML from outside — answers of an S3 endpoint, an OVF descriptor: never a DTD.

A look at the raw bytes is not enough to refuse a DTD: a long prolog (comments before ``<!DOCTYPE``), UTF-16 or
a declared single-byte encoding (EBCDIC: ``encoding="cp037"``) hides it. So the document is first read by expat
itself — with the same encoding detection as ElementTree — and refused at the first DOCTYPE, entity or notation
declaration, before any entity can be expanded; only then ElementTree builds the tree (the stdlib parser, expat
≥ 2.4, also limits entity expansion, and ElementTree never loads external entities)."""
from __future__ import annotations

import xml.etree.ElementTree as ET  # noqa: S405 # nosec B405 - every document passes refuse_dtd() first
from xml.parsers import expat  # noqa: S410 # nosec B410 - used only to refuse DTDs, no tree is built


class DTDForbidden(ET.ParseError):
    """The document declares a DTD, an entity or a notation."""


def _refuse(*_args: object) -> None:
    raise DTDForbidden("DTD, сущности и нотации XML не допускаются")


def refuse_dtd(data: bytes) -> None:
    """Raise DTDForbidden for a document with any declaration of a DTD (ET.ParseError when it is not XML)."""
    p = expat.ParserCreate()
    p.StartDoctypeDeclHandler = _refuse
    p.EntityDeclHandler = _refuse
    p.UnparsedEntityDeclHandler = _refuse
    p.NotationDeclHandler = _refuse
    p.ExternalEntityRefHandler = _refuse
    try:
        p.Parse(data, True)
    except expat.ExpatError as exc:
        raise ET.ParseError(str(exc)) from None


def fromstring(data: bytes) -> ET.Element:
    """The root element of a document without a DTD."""
    refuse_dtd(data)
    return ET.fromstring(data)  # noqa: S314 # nosec B314 - no DTD, see refuse_dtd()
