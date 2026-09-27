import codecs

class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ExtensionBlocks = []

class IExtensionBlock:
    pass

class ShellItem0XC3(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        self.FriendlyName = "Network location"
        self.ExtensionBlocks = []
        index = 0
        size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
        classtype_indicator = raw_bytes[index] & 0x70
        index += 1
        unknown1 = raw_bytes[index]
        index += 1
        flags = raw_bytes[index]
        index += 1
        length = 0
        while index + length < len(raw_bytes) and raw_bytes[index + length] != 0x00:
            length += 1
        temp_bytes = raw_bytes[index:index + length]
        index += length
        try:
            encoding = codecs.lookup(f'cp{codepage}')
            location = encoding.decode(temp_bytes)[0]
        except LookupError:
            print(f"Unsupported codepage {codepage}")
            location = ""
        while index < len(raw_bytes) and raw_bytes[index] == 0x00:
            index += 1
        self.Value = location