from datetime import datetime
from typing import Optional

class ShellBag:
    def __init__(self):
        self.ExtensionBlocks = []
        self.FriendlyName = ""
        self.LastAccessTime = None
        self.LastAccessTimeString = ""
        self.Value = ""

class IExtensionBlock:
    pass

class ShellItem0X79(ShellBag):
    def __init__(self, raw_bytes):
        super().__init__()
        self.ExtensionBlocks = []
        self.FriendlyName = "Zip file contents"

        raw_date = raw_bytes[0x24:0x24 + 40]
        raw_date_string = raw_date.decode('utf-16-le').split('\x00')[0]
        self.LastAccessTimeString = raw_date_string

        try:
            self.LastAccessTime = datetime.strptime(raw_date_string, '%Y-%m-%d %H:%M:%S')
        except ValueError:
            raw_date = raw_bytes[0x18:0x18 + 40]
            raw_date_string = raw_date.decode('utf-16-le').split('\x00')[0]
            self.LastAccessTimeString = raw_date_string
            try:
                self.LastAccessTime = datetime.strptime(raw_date_string, '%Y-%m-%d %H:%M:%S')
            except ValueError:
                self.LastAccessTime = None

        index = 84
        if raw_bytes[0x14] == 0x10:
            index = 60

        try:
            name_size1 = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            index += 4
            name_size2 = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            index += 4
            self.Value = "!!!Unable to determine value!!!"

            if name_size1 > 0:
                folder_name1 = raw_bytes[index:index + name_size1 * 2].decode('utf-16-le')
                index += name_size1 * 2
                self.Value = folder_name1
                index += 2

            if name_size2 > 0:
                folder_name2 = raw_bytes[index:index + name_size2 * 2].decode('utf-16-le')
                index += name_size2 * 2
                index += 2

        except Exception:
            index = 60
            name_size1 = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            index += 4
            name_size2 = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            index += 4

            if name_size1 > 0:
                folder_name1 = raw_bytes[index:index + name_size1 * 2].decode('utf-16-le')
                index += name_size1 * 2
                self.Value = folder_name1
                index += 2

            if name_size2 > 0:
                folder_name2 = raw_bytes[index:index + name_size2 * 2].decode('utf-16-le')
                index += name_size2 * 2
                index += 2