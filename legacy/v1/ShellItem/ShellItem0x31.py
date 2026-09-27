import codecs
from datetime import datetime, timedelta
from typing import List

class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ShortName = ""
        self.LastModificationTime = None
        self.LastAccessTime = None
        self.ExtensionBlocks = []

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
        self.LocalisedName = ""

class Beef0005(IExtensionBlock):
    def __init__(self):
        super().__init__()
        self.InternalBags = []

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

class ShellItem0X31(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        self.FriendlyName = "Directory"
        self.ExtensionBlocks = []
        if raw_bytes[2] == 0x35:
            print()
        index = 2
        if len(raw_bytes) > 0x29 and (
            (raw_bytes[0x27] == 0x00 and raw_bytes[0x28] == 0x2F and raw_bytes[0x29] == 0x00) or
            (raw_bytes[0x24] == 0x4E and raw_bytes[0x26] == 0x2F and raw_bytes[0x28] == 0x41)
        ):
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
        index += 4

        self.LastModificationTime = Utils.ExtractDateTimeOffsetFromBytes(raw_bytes[index:index + 4]) # Timestamp conversion needs correction; it currently raises an error.
        index += 4
        index += 2

        len_value = 0
        # beef_pos_str = ''.join([f'{byte:02X}' for byte in raw_bytes]).find('0400EFBE')
        target = raw_bytes.fromhex('0400EFBE')
        try:
            beef_pos_str = raw_bytes.index(target)
        except ValueError:
            beef_pos_str = 0
        beef_pos = beef_pos_str
        str_len = beef_pos - index
        if str_len < 0:
            len_value = 2
            while index + len_value < len(raw_bytes) and raw_bytes[index + len_value] != 0x00:
                len_value += 2
        elif raw_bytes[2] in [0x35, 0x36]:
            len_value = str_len
        else:
            while index + len_value < len(raw_bytes) and raw_bytes[index + len_value] != 0x00:
                len_value += 1

        temp_bytes = raw_bytes[index:index + len_value]
        index += len_value

        short_name = ""
        if raw_bytes[2] in [0x35, 0x36]:
            short_name = temp_bytes.decode('utf-16-le').strip('\x00')
        else:
            try:
                encoding = codecs.lookup(f'cp{codepage}')
                null_index = temp_bytes.find(b'\x00')
                if null_index != -1:
                    short_name = encoding.decode(temp_bytes[:null_index])[0]
                else:
                    short_name = encoding.decode(temp_bytes)[0]
            except LookupError:
                print(f"Unsupported codepage {codepage}")

        self.ShortName = short_name
        self.Value = short_name

        if len(raw_bytes) == index:
            return

        while index < len(raw_bytes) and raw_bytes[index] == 0x00:
            index += 1
            if len(raw_bytes) == index:
                return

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

            if hex(block.Signature).upper().startswith('0XBEEF00'):
                self.ExtensionBlocks.append(block)

            if isinstance(block, Beef0004):
                if block.LongName:
                    self.Value = block.LongName
                else:
                    self.Value = block.LocalisedName

            if isinstance(block, Beef0005):
                pass
