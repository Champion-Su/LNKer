
class ShimDataBlock:
    def __init__(self, raw_bytes):
        try:
            self.LayerName = raw_bytes.decode('utf-16-le').split('\x00')[0]
        except UnicodeDecodeError:
            self.LayerName = ""
    def get_info(self):
        info = {}
        info["LayerName"] = self.LayerName
        return info
    def __str__(self):
        return (
            "Shimcache data block\n"
            f"LayerName: {self.LayerName}"
        )