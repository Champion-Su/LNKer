import codecs
from datetime import datetime, timedelta
from typing import List

from tools.fetch import sanitize_utf16_bytes

class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ShortName = ""
        self.LastModificationTime = None
        self.LastAccessTime = None
        self.ExtensionBlocks = []
        self.FileSize = 0

class IExtensionBlock:
    def __init__(self):
        self.Signature = 0

class ShellBagZipContents:
    def __init__(self, raw_bytes):
        self.FriendlyName = ""
        self.LastAccessTime = None
        self.Value = ""

class Beef0004(IExtensionBlock):
    def __init__(self):
        super().__init__()
        self.LongName = ""

class Utils:
    @staticmethod
    def ExtractDateTimeOffsetFromBytes(byte_array):
        if len(byte_array) == 4:
            timestamp = int.from_bytes(byte_array, byteorder='little')
            return datetime(1601, 1, 1) + timedelta(microseconds=timestamp // 10)
        return None

    @staticmethod
    def GetExtensionBlockFromBytes(signature, bytes_data):
        block = IExtensionBlock()
        block.Signature = signature
        return block

class ShellItem0X32(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        self.FriendlyName = "File"
        self.ExtensionBlocks = []
        self.ShortName = ""

        index = 2

        if len(raw_bytes) > 0x28 and (raw_bytes[0x28] == 0x2F or (raw_bytes[0x24] == 0x4E and raw_bytes[0x26] == 0x2F and raw_bytes[0x28] == 0x41)):
            if raw_bytes[0x28] == 0x2F or raw_bytes[0x26] == 0x2F or raw_bytes[0x1A] == 0x2F or raw_bytes[0x1C] == 0x2F:
                try:
                    zip_obj = ShellBagZipContents(raw_bytes)
                    self.FriendlyName = zip_obj.FriendlyName
                    self.LastAccessTime = zip_obj.LastAccessTime
                    self.Value = zip_obj.Value
                    if "Unable to determine value" not in self.Value:
                        return
                except Exception:
                    pass

        index += 2

        file_size = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        self.FileSize = file_size
        index += 4

        last_modified_utc_raw = raw_bytes[index:index + 4]
        self.LastModificationTime = Utils.ExtractDateTimeOffsetFromBytes(last_modified_utc_raw)
        index += 4
        index += 2

        len_value = 0
        beef_pos_str = ''.join([f'{byte:02X}' for byte in raw_bytes]).find('0400EFBE')
        if beef_pos_str == 0:
            try:
                encoding = codecs.lookup(f'cp{codepage}')
                hack_name = encoding.decode(raw_bytes[index:])[0]
                segs = [seg for seg in hack_name.split('\x00') if seg]
                self.ShortName = '|'.join(segs)
                self.Value = self.ShortName
                return
            except LookupError:
                print(f"Unsupported codepage {codepage}")


        if beef_pos_str != -1:
            beef_pos = beef_pos_str // 2 - 4
            str_len = beef_pos - index
            if raw_bytes[2] == 0x36:
                len_value = str_len
            else:
                while index + len_value < len(raw_bytes) and raw_bytes[index + len_value] != 0x00:
                    len_value += 1
        else:
            while index + len_value < len(raw_bytes) and raw_bytes[index + len_value] != 0x00:
                len_value += 1

        temp_bytes = raw_bytes[index:index + len_value]

        if raw_bytes[2] == 0x36:
            temp_bytes = sanitize_utf16_bytes(temp_bytes)
            short_name = temp_bytes.decode('utf-16-le')
        else:
            try:
                encoding = codecs.lookup(f'cp{codepage}')
                short_name = encoding.decode(temp_bytes)[0]
            except LookupError:
                print(f"Unsupported codepage {codepage}")
                short_name = ""

        self.ShortName = short_name
        self.Value = short_name

        index = beef_pos if beef_pos_str != -1 else len(raw_bytes)

        chunks = []
        while index < len(raw_bytes):
            if index + 2 > len(raw_bytes):
                break
            subshellitemdatasize = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            if subshellitemdatasize <= 0:
                break
            if subshellitemdatasize == 1:
                index += 2
            else:
                chunks.append(raw_bytes[index:index + subshellitemdatasize])
                index += subshellitemdatasize

        for chunk in chunks:
            if len(chunk) < 2:
                continue
            extsize = int.from_bytes(chunk[:2], byteorder='little')
            if len(chunk) < 8:
                continue
            signature = int.from_bytes(chunk[4:8], byteorder='little')
            block = Utils.GetExtensionBlockFromBytes(signature, chunk)
            self.ExtensionBlocks.append(block)

            if isinstance(block, Beef0004):
                self.Value = block.LongName