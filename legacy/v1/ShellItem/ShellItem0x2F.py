import codecs

class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ShortName = ""
        self.LastModificationTime = None
        self.LastAccessTime = None
        self.ExtensionBlocks = []

class IExtensionBlock:
    pass

class ShellItem0X2F(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        self.friendly_name = "Drive letter"
        self.extension_blocks = []
        try:
            encoder = codecs.lookup("utf-8")
            # drive_letter = raw_bytes[3:5].decode(encoding)
            drive_letter = encoder.decode(raw_bytes[3:5])[0]
            self.Value = drive_letter
        except LookupError:
            print(f"Unsupported code page: {codepage}")
            self.Value = ""

        if len(raw_bytes) > 0x30:
            index = 0x19
            signature1 = int.from_bytes(raw_bytes[index + 4:index + 8], byteorder='little')
            block1 = None
            if block1 is not None:
                self.extension_blocks.append(block1)
