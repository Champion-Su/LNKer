from tools.fetch import fetch_uint
from io import BytesIO

class SpecialFolderDataBlock:
    def __init__(self, raw_bytes):
        raw_bytes = BytesIO(raw_bytes)
        self.SpecialFolderId = fetch_uint(raw_bytes)
        self.Offset = fetch_uint(raw_bytes)
    def get_info(self):
        return (
            f"SpecialFolderID: {self.SpecialFolderId} \n"
            f"Offset: {self.Offset} \n"
        )

    def __str__(self):
        return (
            "========================================Special folder data block\n"
            f"SpecialFolderID: {self.SpecialFolderId} \n"
        )