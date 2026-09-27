import uuid
from io import BytesIO
from tools.guid import GetFolderNameFromGuid
from tools.convert import format_guid
class ExtraDataBase:
    def __str__(self):
        return ""

class KnownFolderDataBlock(ExtraDataBase):
    def __init__(self, raw_bytes):
        kf_bytes = raw_bytes[0:16]
        self.KnownFolderId = format_guid(kf_bytes)
        self.KnownFolderName = GetFolderNameFromGuid(self.KnownFolderId)
        self.Offset = int.from_bytes(raw_bytes[16:20], byteorder='little')

    def get_info(self):
        return (
            f"Known folder GUID: {self.KnownFolderId} ({self.KnownFolderName})\n"
            f"Offset: {self.Offset} \n"
        )

    def __str__(self):
        return (
            "==========================================Known folder data block\n"
            f"Known folder GUID: {self.KnownFolderId} ({self.KnownFolderName})\n"
        )