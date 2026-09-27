import codecs
from datetime import datetime, timedelta, timezone
from typing import Optional

class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ExtensionBlocks = []
        self.FileTime1 = None
        self.Uri = ""
        self.UserName = ""

class IExtensionBlock:
    pass

class ShellItem0X61(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        self.FriendlyName = "URI"
        self.ExtensionBlocks = []
        index = 2
        index += 1
        flags = raw_bytes[index]
        index += 1
        data_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        self.UserName = ""

        if data_size > 0:
            index += 2
            index += 4
            index += 4
            file_time = int.from_bytes(raw_bytes[index:index + 8], byteorder='little')
            self.FileTime1 = datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=file_time // 10)
            index += 8
            index += 4
            index += 12
            index += 4
            str_size = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
            index += 4
            try:
                encoding = codecs.lookup(f'cp{codepage}')
                str_content = encoding.decode(raw_bytes[index:index + str_size])[0]
                self.Value = str_content.replace('\x00', '')
            except LookupError:
                print(f"Unsupported codepage {codepage}")
            index += str_size
            str_size = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
            index += 4
            if str_size > 0:
                try:
                    encoding = codecs.lookup(f'cp{codepage}')
                    str_content = encoding.decode(raw_bytes[index:index + str_size])[0]
                    self.UserName = str_content.replace('\x00', '')
                except LookupError:
                    print(f"Unsupported codepage {codepage}")
                index += str_size
            str_size = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
            index += 4
            if str_size > 0:
                index += str_size
            len1 = 0
            while index + len1 < len(raw_bytes) and raw_bytes[index + len1] != 0x00:
                len1 += 1
            try:
                encoding = codecs.lookup(f'cp{codepage}')
                self.Uri = encoding.decode(raw_bytes[index:index + len1])[0]
            except LookupError:
                print(f"Unsupported codepage {codepage}")
            index += len1 + 1
        else:
            self.Value = raw_bytes[8:].decode('utf-16-le').split('\x00')[0]

        if len(raw_bytes) == index:
            return
        data_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
