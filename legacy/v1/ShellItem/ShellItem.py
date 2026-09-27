from tools.fetch import sanitize_utf8_bytes
class ShellBag:
    def __init__(self):
        self.Size = ""
        self.Type = ""
        self.Value = ""

class ShellItem(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        index = 0
        self.Size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
        self.Type = raw_bytes[index:index + 1]
        index += 1
        Value = raw_bytes[index:index + self.Size]
        Value = sanitize_utf8_bytes(Value)
        # self.Value = Value.replace(b'\x00', b'')
        self.Value = Value.decode('utf-8')

    def __str__(self):
        return self.Value