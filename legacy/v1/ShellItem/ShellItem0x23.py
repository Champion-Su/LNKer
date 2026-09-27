import codecs
from typing import List

class IExtensionBlock:
    pass

class Utils:
    @staticmethod
    def GetExtensionBlockFromBytes(signature, raw_bytes):
        return None

class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ExtensionBlocks = []

    def __str__(self):
        return f"FriendlyName: {self.FriendlyName}, Value: {self.Value}"

class ShellItem0X23(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        self.FriendlyName = "Drive letter"
        self.ExtensionBlocks = []

        try:
            encoding = codecs.lookup(f'cp{codepage}')
            drive_letter = encoding.decode(raw_bytes[3:5])[0]
            self.Value = drive_letter
        except LookupError:
            print(f"Unsupported codepage: {codepage}")


        if len(raw_bytes) > 0x30:
            index = 0x19
            import struct
            signature1 = struct.unpack('<I', raw_bytes[index + 4:index + 8])[0]
            block1 = Utils.GetExtensionBlockFromBytes(signature1, raw_bytes[index:])
            self.ExtensionBlocks.append(block1)

    def __str__(self):
        result = super().__str__()
        return result