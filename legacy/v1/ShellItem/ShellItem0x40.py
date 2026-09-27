import codecs
from tools.fetch import sanitize_cp1252_bytes
class ShellBag:
    def __init__(self):
        self.ExtensionBlocks = []
        self.FriendlyName = ""
        self.Value = ""

    def __str__(self):
        return ""

class IExtensionBlock:
    pass

class ShellItem0X40(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        self._desc = ""
        self.ExtensionBlocks = []

        shell_item_id = raw_bytes[2]
        if shell_item_id == 0x47:
            self.FriendlyName = "Entire Network"
        elif shell_item_id == 0x46:
            self.FriendlyName = "Microsoft Windows Network"
        elif shell_item_id == 0x41:
            self.FriendlyName = "Domain/Workgroup name"
        elif shell_item_id == 0x42:
            self.FriendlyName = "Server UNC path"
        elif shell_item_id == 0x43:
            self.FriendlyName = "Share UNC path"
        else:
            self.FriendlyName = "Network location"

        try:
            encoding = codecs.lookup(f'cp{codepage}')
            raw_bytes = sanitize_cp1252_bytes(raw_bytes)
            temp = encoding.decode(raw_bytes[5:])[0].split('\x00')
            self._desc = temp[1] if len(temp) > 1 else ""
            self.Value = temp[0]
        except LookupError:
            print(f"Unsupported codepage {codepage}")


    def __str__(self):
        result = super().__str__()
        return result