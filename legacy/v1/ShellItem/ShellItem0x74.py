import codecs
from datetime import datetime, timedelta, timezone
from typing import List
from tools.convert import format_guid
from tools.guid import GetFolderNameFromGuid
class ShellBag:
    def __init__(self):
        self.FriendlyName = ""
        self.Value = ""
        self.ExtensionBlocks = []
        self.LastAccessTime = None
        self.LastModificationTime = None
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
            return datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=timestamp // 10)
        return None

    @staticmethod
    def GetExtensionBlockFromBytes(signature, bytes_data):
        block = IExtensionBlock()
        block.Signature = signature
        return block

class ShellItem0X74(ShellBag):
    def __init__(self, raw_bytes, codepage=1252):
        super().__init__()
        self.FriendlyName = "Users Files Folder"
        self.ExtensionBlocks = []
        index = 2
        index += 2

        size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        try:
            encoding = codecs.lookup(f'cp{codepage}')
            sig74 = encoding.decode(raw_bytes[index:index + 4])[0]
        except LookupError:
            print(f"Unsupported codepage {codepage}")
            sig74 = ""

        if sig74 == "CF\x00\x00":
            if raw_bytes[0x28] == 0x2F or (raw_bytes[0x24] == 0x4E and raw_bytes[0x26] == 0x2F and raw_bytes[0x28] == 0x41):
                zip_obj = ShellBagZipContents(raw_bytes)
                self.FriendlyName = zip_obj.FriendlyName
                self.LastAccessTime = zip_obj.LastAccessTime
                self.Value = zip_obj.Value
                return

        if sig74 != "CFSF":
            raise Exception(f"Invalid signature! Should be CFSF but was {sig74}")

        index += 4

        sub_shell_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        sub_classtype = raw_bytes[index]
        index += 1

        index += 1

        file_size = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        self.FileSize = file_size
        index += 4

        temp_bytes = raw_bytes[index:index + 4]
        index += 4

        self.LastModificationTime = Utils.ExtractDateTimeOffsetFromBytes(temp_bytes)

        index += 2

        length = 0
        while index + length < len(raw_bytes) and raw_bytes[index + length] != 0x00:
            length += 1

        temp_bytes = raw_bytes[index:index + length]
        index += length

        try:
            encoding = codecs.lookup(f'cp{codepage}')
            primary_name = encoding.decode(temp_bytes)[0]
        except LookupError:
            print(f"Unsupported codepage {codepage}")
            primary_name = ""

        while index < len(raw_bytes) and raw_bytes[index] == 0x00:
            index += 1

        delegate_guid_raw = raw_bytes[index:index + 16]
        delegate_guid = format_guid(delegate_guid_raw)

        # if delegate_guid != "5e591a74-df96-48d3-8d67-1733bcee28ba":
        #     raise Exception(f"Delegate guid not expected value of 5e591a74-df96-48d3-8d67-1733bcee28ba. Actual value: {delegate_guid}")

        index += 16

        item_identifier_guid_raw = raw_bytes[index:index + 16]
        item_identifier_guid = format_guid(item_identifier_guid_raw)
        item_name = GetFolderNameFromGuid(item_identifier_guid)
        index += 16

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