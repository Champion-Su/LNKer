from uu import Error
import uuid
from datetime import datetime, timedelta
from tools.fetch import sanitize_cp1252_bytes
class TrackerDataBaseBlock:
    def __init__(self, raw_bytes=None):
        self.Version = None
        self.MachineId = None
        self.VolumeDroid = None
        self.FileDroid = None
        self.VolumeDroidBirth = None
        self.FileDroidBirth = None
        self.MacAddress = None
        self.CreationTime = None
        self.Version = int.from_bytes(raw_bytes[0:4], byteorder='little')
        try:
            machine = sanitize_cp1252_bytes(raw_bytes[8:24])
            self.MachineId = machine.decode(f'cp1252').split('\x00')[0]
        except Error:
            self.MachineId = raw_bytes[8:24].decode(errors='ignore').split('\x00')[0]
        try:
            # Parse VolumeDroid (requires bytes 24-40)
            if len(raw_bytes) >= 40:
                self.FileDroid = uuid.UUID(bytes_le=raw_bytes[24:40])
            else:
                self.FileDroid = None
            if len(raw_bytes) >= 56:
                self.VolumeDroid = uuid.UUID(bytes_le=raw_bytes[40:56])
            else:
                self.VolumeDroid = None
            # Parse VolumeDroidBirth (requires bytes 56-72)
            if len(raw_bytes) >= 72:
                self.FileDroidBirth = uuid.UUID(bytes_le=raw_bytes[56:72])
            else:
                self.FileDroidBirth = None
            # Parse FileDroidBirth (requires bytes 72-88)
            if len(raw_bytes) >= 88:
                self.VolumeDroidBirth = uuid.UUID(bytes_le=raw_bytes[72:88])
            else:
                self.VolumeDroidBirth = None
        except Exception as e:
            # Log exception without interrupting parsing
            print(f"Exception occurred while parsing TrackerDataBlock: {str(e)}")
    def get_date_time_offset_from_guid(self, guid):
        # Define ticks for Gregorian calendar start time
        GREGORIAN_TICKS = 499163040000000000  # Ticks for 1582-10-15 00:00:00
        bytes_guid = list(guid.bytes_le)
        version_byte = 7
        bytes_guid[version_byte] &= 0x0f
        bytes_guid[version_byte] |= 0x01 >> 4
        timestamp_bytes = bytes_guid[:8]
        timestamp_bytes.reverse()  # Handle byte order
        timestamp = int.from_bytes(timestamp_bytes, byteorder='big')
        # Time needs adjustment
        ticks = timestamp + GREGORIAN_TICKS
        return datetime(1, 1, 1) + timedelta(microseconds=ticks // 10)
    def get_info(self):
        info = {}
        # Convert UUID type fields to strings
        info["Machine ID"] = str(self.MachineId)  # UUID to string
        info["Mac Address"] = self.MacAddress
        info["Creation"] = self.CreationTime
        info["Volume Droid"] = str(self.VolumeDroid)  # UUID to string
        info["Volume Droid Birth"] = str(self.VolumeDroidBirth)  # UUID to string
        info["File Droid"] = str(self.FileDroid)  # UUID to string
        info["File Droid birth"] = str(self.FileDroidBirth)  # UUID to string
        return info
    def __str__(self):
        return (
            "========================================Tracker database block\n"
            f" Machine ID: {self.MachineId}\n"
            f" Mac Address: {self.MacAddress}\n"
            f" Creation: {self.CreationTime}\n"
            f" Volume Droid: {self.VolumeDroid}\n"
            f" Volume Droid Birth: {self.VolumeDroidBirth}\n"
            f" File Droid: {self.FileDroid}\n"
            f" File Droid birth: {self.FileDroidBirth}\n"
        )