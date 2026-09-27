from io import BytesIO
from tools.fetch import fetch_uint

class ConsoleFeDataBlock:
    def __init__(self, raw_bytes):
        buffer = BytesIO(raw_bytes)
        self._signature = 0xA0000004
        self.CodePage = fetch_uint(buffer)

    def get_info(self):
        info = {}
        info["CodePage"] = self.CodePage
        return info
        
    def __str__(self):
        return (
            "========================================Console FE data block\n"
            f"_signature: {self._signature}\n"
            f"CodePage: {self.CodePage}\n"
        )