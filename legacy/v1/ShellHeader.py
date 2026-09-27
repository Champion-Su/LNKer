from io import BytesIO
from datetime import datetime

from tools.convert import windows_time_to_unix
from tools.fetch import fetch_uint, fetch_ushort, fetch_qword
from tools.anomaly import InvalidTimestampError

class LinkFlagsWrapper:
    def __init__(self, link_flags, link_flags_mapping):
        for mask, name in link_flags_mapping.items():
            setattr(self, name, bool(link_flags & mask))

class FileAttributesWrapper:
    def __init__(self, file_attributes, file_attributes_mapping):
        for mask, name in file_attributes_mapping.items():
            setattr(self, name, bool(file_attributes & mask))

class ShellLinkHeader:
    """Parses the ShellLinkHeader structure of an LNK file"""

    SIZE = 0x4C  # 76 bytes

    # Flag masks - Link flags
    LINK_FLAGS = {
        0x00000001: 'HAS_LINK_TARGET_ID_LIST',
        0x00000002: 'HAS_LINK_INFO',
        0x00000004: 'HAS_NAME',
        0x00000008: 'HAS_RELATIVE_PATH',
        0x00000010: 'HAS_WORKING_DIR',
        0x00000020: 'HAS_ARGUMENTS',
        0x00000040: 'HAS_ICON_LOCATION',
        0x00000080: 'IS_UNICODE',
        0x00000100: 'FORCE_NO_LINK_INFO',
        0x00000200: 'HAS_EXP_STRING',
        0x00000400: 'RUN_IN_SEPARATE_PROCESS',
        0x00001000: 'HAS_DARWIN_ID',
        0x00002000: 'RUN_AS_USER',
        0x00004000: 'HAS_EXP_SZ_AND_MAC_AND_DAR',
        0x00008000: 'NO_PIDL_ALLOWED',
        0x00010000: 'RUN_WITH_SHIM_LAYER',
        0x00020000: 'FORCE_UNCNAME'
    }

    # File attribute masks
    FILE_ATTRIBUTES = {
        0x00000001: 'FILE_ATTRIBUTE_READONLY',
        0x00000002: 'FILE_ATTRIBUTE_HIDDEN',
        0x00000004: 'FILE_ATTRIBUTE_SYSTEM',
        0x00000010: 'FILE_ATTRIBUTE_DIRECTORY',
        0x00000020: 'FILE_ATTRIBUTE_ARCHIVE',
        0x00000040: 'FILE_ATTRIBUTE_DEVICE',
        0x00000080: 'FILE_ATTRIBUTE_NORMAL',
        0x00000100: 'FILE_ATTRIBUTE_TEMPORARY',
        0x00000200: 'FILE_ATTRIBUTE_SPARSE_FILE',
        0x00000400: 'FILE_ATTRIBUTE_REPARSE_POINT',
        0x00000800: 'FILE_ATTRIBUTE_COMPRESSED',
        0x00001000: 'FILE_ATTRIBUTE_OFFLINE',
        0x00002000: 'FILE_ATTRIBUTE_NOT_CONTENT_INDEXED',
        0x00004000: 'FILE_ATTRIBUTE_ENCRYPTED'
    }

    def __init__(self, bytes_data, lnk_path):
        """Initialize ShellLinkHeader from byte data"""
        if len(bytes_data) < self.SIZE:
            raise LengthFieldTamperingError(
                declared_length=self.SIZE,
                actual_length=len(bytes_data),
                field="ShellHeader size",
                position=0
            )

        self.buffer = BytesIO(bytes_data)
        self.lnk_path = lnk_path
        self._parse_header()
        self._parse_flags()

    def _parse_header(self):
        """Parse each field of the ShellLinkHeader"""
        # 1. Link CLSID (16 bytes)
        self.clsid = self.buffer.read(20)

        # 2. Link flags (4 bytes)
        self.link_flags = fetch_uint(self.buffer)

        # 3. File attributes (4 bytes)
        self.file_attributes = fetch_uint(self.buffer)


        # 4. Creation time (8 bytes) - FILETIME structure
        try:
            self.creation_time = windows_time_to_unix(fetch_qword(self.buffer))
        except InvalidTimestampError as e:
            self.creation_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open("anomaly.txt", "a", encoding="utf-8") as f:
                e.position = self.buffer.tell()
                f.write(f'{self.lnk_path} (Anomaly: {str(e)})')

        # 5. Access time (8 bytes) - FILETIME structure
        try:
            self.access_time = windows_time_to_unix(fetch_qword(self.buffer))
        except InvalidTimestampError as e:
            self.access_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            with open("anomaly.txt", "a", encoding="utf-8") as f:
                e.position = self.buffer.tell()
                f.write(f'{self.lnk_path} (Anomaly: {str(e)})')
        # 6. Modified time (8 bytes) - FILETIME structure
        try:
            self.modified_time = windows_time_to_unix(fetch_qword(self.buffer))
        except InvalidTimestampError as e:
            self.modified_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            e.position = self.buffer.tell()
            with open("anomaly.txt", "a", encoding="utf-8") as f:
                f.write(f'{self.lnk_path} (Anomaly: {str(e)})')
        # 7. File size (4 bytes)
        self.file_size = fetch_uint(self.buffer)

        # 8. Icon index (4 bytes)
        self.icon_index = fetch_uint(self.buffer)

        # 9. Window style (4 bytes)
        self.show_command = fetch_uint(self.buffer)

        # 10. Hotkey (2 bytes)
        self.hotkey = fetch_ushort(self.buffer)

        # 11. Reserved 1 (2 bytes)
        self.reserved1 = fetch_ushort(self.buffer)

        # 12. Reserved 2 (4 bytes)
        self.reserved2 = fetch_uint(self.buffer)

        # 13. Reserved 3 (4 bytes)
        self.reserved3 = fetch_uint(self.buffer)

        # 14. Reserved 4 (4 bytes)
        self.reserved4 = fetch_uint(self.buffer)

    def _parse_flags(self):
        """Parse flags and convert to corresponding name list"""
        # Parse link flags
        self.link_flags_list = LinkFlagsWrapper(self.link_flags, self.LINK_FLAGS)
        # Parse file attributes
        self.file_attributes_list = FileAttributesWrapper(self.file_attributes, self.FILE_ATTRIBUTES)
        self.link_flags_str = ', '.join([name for name in self.LINK_FLAGS.values() if getattr(self.link_flags_list, name)]) or 'None'
        self.file_attributes_str = ', '.join([name for name in self.FILE_ATTRIBUTES.values() if getattr(self.file_attributes_list, name)]) or 'None'

    def __str__(self):
        """Return string representation of header information"""

        return (
            f"ShellLinkHeader:\n"
            f"  CLSID: {self.clsid.hex()}\n"
            f"  Link Flags: {self.link_flags_str}\n"
            f"  File Attributes: {self.file_attributes_str}\n"
            f"  Creation Time: {self.creation_time}\n"
            f"  Access Time: {self.access_time}\n"
            f"  Modified Time: {self.modified_time}\n"
            f"  File Size: {self.file_size} bytes\n"
            f"  Icon Index: {self.icon_index}\n"
            f"  Show Command: {self.show_command}\n"
            f"  Hotkey: 0x{self.hotkey:04X}"
        )