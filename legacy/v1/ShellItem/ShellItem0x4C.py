class ShellBag:
    def __init__(self):
        self.ExtensionBlocks = []
        self.FriendlyName = ""
        self.Value = ""

    def __str__(self):
        return ""

class IExtensionBlock:
    pass

class ShellItem0X4C(ShellBag):
    def __init__(self, raw_bytes):
        super().__init__()
        self.ExtensionBlocks = []
        self.FriendlyName = "Sharepoint directory"
        index = 0x1c
        length = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
        name = raw_bytes[index:index + length * 2].decode('utf-16-le').strip('\x00')
        index += length * 2
        index += 2
        length = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
        name2 = raw_bytes[index:index + length * 2].decode('utf-16-le').strip('\x00')
        if len(name2) == 0:
            name2 = "URL not specified"
        self.Value = f"{name} ({name2})"