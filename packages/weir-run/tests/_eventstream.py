"""A reader for the AWS event stream framing, written from the format's
published description and kept apart from the mock's writer, so a frame the
mock writes wrongly is refused here rather than read the same wrong way.

A message is: total length (4 bytes, big endian), headers length (4), the
CRC-32 of those 8 bytes (4), the headers, the payload, then the CRC-32 of
everything before it (4). A header is its name's length (1), the name, a
value type (1) and the value; only type 7 (a string: length 2, bytes) is
read, the one Bedrock sends.
"""

from __future__ import annotations

import struct
import zlib

STRING_TYPE = 7


class FrameError(ValueError):
    pass


def decode(data: bytes) -> list[tuple[dict[str, str], bytes]]:
    """Each message of data as its headers and its payload."""
    out: list[tuple[dict[str, str], bytes]] = []
    pos = 0
    while pos < len(data):
        if len(data) - pos < 16:
            raise FrameError("a message is cut short")
        total, header_length, prelude_crc = struct.unpack(">III", data[pos : pos + 12])
        if zlib.crc32(data[pos : pos + 8]) != prelude_crc:
            raise FrameError("the prelude checksum is wrong")
        message = data[pos : pos + total]
        if len(message) != total or total < 16 + header_length:
            raise FrameError("the total length is wrong")
        if zlib.crc32(message[:-4]) != struct.unpack(">I", message[-4:])[0]:
            raise FrameError("the message checksum is wrong")
        headers: dict[str, str] = {}
        at, end = 12, 12 + header_length
        while at < end:
            name_length = message[at]
            name = message[at + 1 : at + 1 + name_length].decode("ascii")
            at += 1 + name_length
            if message[at] != STRING_TYPE:
                raise FrameError(f"header {name} is not a string")
            (value_length,) = struct.unpack(">H", message[at + 1 : at + 3])
            headers[name] = message[at + 3 : at + 3 + value_length].decode("utf-8")
            at += 3 + value_length
        if at != end:
            raise FrameError("the headers do not fill their length")
        out.append((headers, message[end:-4]))
        pos += total
    return out
