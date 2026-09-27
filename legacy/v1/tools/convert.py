from io import BytesIO
import ntpath
import re
import time
from datetime import datetime

from .anomaly import LNKAnomaly, InvalidLNKSignatureError, InvalidTimestampError

_SIGNATURE = b'\x4C\x00\x00\x00'
_GUID = b'\x01\x14\x02\x00\x00\x00\x00\x00\xC0\x00\x00\x00\x00\x00\x00\x46'


def windows_time_to_unix(windows_timestamp):
    """Convert a Windows timestamp in 100-nanosecond ticks since 1601-01-01 to Unix time."""
    epoch_delta = 11644473600
    unix_seconds = windows_timestamp / 1e7 - epoch_delta

    try:
        dt = datetime.fromtimestamp(unix_seconds)
        return dt.strftime("%Y-%m-%d %H:%M:%S")
    except (OSError, OverflowError) as e:
        raise InvalidTimestampError(
            timestamp_value=windows_timestamp,
            field="windows_timestamp",
            position=0
        ) from e

def unix_time_to_windows(unix_time):
    if isinstance(unix_time, datetime):
        unix_time = time.mktime(unix_time.timetuple())

    epoch_delta = 11644473600
    return int((unix_time + epoch_delta) * 1e7)

def format_guid(byte_data):
    if len(byte_data) != 16:
        raise InvalidFormatError(f"Invalid Data: {byte_data}")

    byte_order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15]
    ordered_bytes = [byte_data[i] for i in byte_order]

    return "%02X%02X%02X%02X-%02X%02X-%02X%02X-%02X%02X-%02X%02X%02X%02X%02X%02X" % tuple(ordered_bytes)


def parse_guid(guid_string):
    guid_chunks = [
        guid_string[1:3], guid_string[3:5], guid_string[5:7], guid_string[7:9],
        guid_string[10:12], guid_string[12:14], guid_string[15:17], guid_string[17:19],
        guid_string[20:22], guid_string[22:24], guid_string[25:27], guid_string[27:29],
        guid_string[29:31], guid_string[31:33], guid_string[33:35], guid_string[35:37]
    ]

    byte_order = [3, 2, 1, 0, 5, 4, 7, 6, 8, 9, 10, 11, 12, 13, 14, 15]
    ordered_chunks = [guid_chunks[i] for i in byte_order]

    return bytes(int(chunk, 16) for chunk in ordered_chunks)


def validate_lnk_signature(file_obj):
    """Validate the LNK signature and class identifier."""
    file_obj.seek(0)
    signature = file_obj.read(4)
    
    if signature != _SIGNATURE:
        raise InvalidLNKSignatureError(
            field="Header.Signature",
            position=0
        ) 
    
    file_guid = file_obj.read(16)
    if file_guid != _GUID:
        raise LNKAnomaly(
            message=f"Invalid LNK GUID (expected {_GUID.hex()}, got {file_guid.hex()})",
            field="Header.GUID",
            position=4
        ) 
    
    file_obj.seek(0)
    return



def iterate_path_components(file_path):
    head, tail = ntpath.split(file_path)

    if tail: 
        yield from iterate_path_components(head)

    yield file_path


def is_drive_path(path_str):
    if not isinstance(path_str, str):
        return False

    drive_pattern = re.compile(r'^[a-zA-Z]:\\?$')
    return bool(drive_pattern.match(path_str))

def ExtractDateTimeOffsetFromBytes(byte_array):
    if len(byte_array) == 4:
        timestamp = int.from_bytes(byte_array, byteorder='little')
        return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=timestamp // 10)
    return None
