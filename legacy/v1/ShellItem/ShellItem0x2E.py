import struct
from datetime import datetime, timedelta, timezone
import re
from typing import Optional, List
from tools.convert import ExtractDateTimeOffsetFromBytes,format_guid
class ShellBag:
    def __init__(self):
        self.ExtensionBlocks = []
        self.FriendlyName = ""
        self.Value = ""
        self.LastAccessTime = None
        self.PropertyStore = None
        self.Category = ""
        self.DevicePath = ""

    def __str__(self):
        return ""

class IExtensionBlock:
    def __init__(self):
        self.Signature = 0

class PropertyStore:
    def __init__(self, prop_bytes):
        self.Sheets = []
        pass

    def __str__(self):
        result = []
        for sheet in self.Sheets:
            for key, value in sheet.PropertyNames.items():
                result.append(f"{key}: {value}")
        return '\n'.join(result)

class Beef0026:
    def __init__(self, raw_bytes):
        self.raw_bytes = raw_bytes

    def __str__(self):
        return ""

class Utils:

    # @staticmethod
    # def ExtractGuidFromShellItem(raw_bytes):
    #     return '-'.join([
    #         raw_bytes[:4].hex(),
    #         raw_bytes[4:6].hex(),
    #         raw_bytes[6:8].hex(),
    #         raw_bytes[8:10].hex(),
    #         raw_bytes[10:].hex()
    #     ])

    @staticmethod
    def GetFolderNameFromGuid(guid):
        return guid

    @staticmethod
    def GetExtensionBlockFromBytes(signature, bytes_data):
        block = IExtensionBlock()
        block.Signature = signature
        return block

class GuidMapping:
    @staticmethod
    def GetDescriptionFromGuid(guid):
        return guid

class ShellItem0X2E(ShellBag):
    def __init__(self, raw_bytes):
        super().__init__()
        index = 0

        if raw_bytes[3] == 0x80 or len(raw_bytes) == 0x16:
            self.ProcessGuid(raw_bytes)
        else:
            post_sig = struct.unpack('<Q', raw_bytes[-8:])[0]
            if post_sig in [0x0000ee306bfe9555, 0xee306bfe9555c589]:
                self.FriendlyName = "User profile"
                la = ExtractDateTimeOffsetFromBytes(raw_bytes[-14:-10])
                self.LastAccessTime = la
                index = 10
                temp_string = raw_bytes[index:].decode('utf-16-le').split('\x00')[0]
                if not temp_string:
                    temp_string = "(None)"
                self.Value = temp_string
                return

            test_sig2 = struct.unpack('<i', raw_bytes[5:9])[0]
            if test_sig2 >= 0x15032601:
                self.FriendlyName = "Control panel category"
                if len(raw_bytes) < 0x48:
                    guidb1 = raw_bytes[4:20]
                    g1 = format_guid(guidb1)
                    gf1 = GuidMapping.GetDescriptionFromGuid(g1)
                    index = 20
                    b26 = Beef0026(raw_bytes[index:])
                    self.Value = str(b26)
                    self.DevicePath = gf1
                    self.Category = gf1
                    return

                index = 0x12
                val1 = raw_bytes[index:index + 0x48 * 2].decode('utf-16-le').strip('\x00')
                index = 0x116
                val2 = raw_bytes[index:len(raw_bytes) - 0x22].decode('utf-16-le').strip('\x00')
                guidb = raw_bytes[len(raw_bytes) - 0x22:len(raw_bytes) - 0x22 + 16]
                g = Utils.format_guid(guidb)
                gf = GuidMapping.GetDescriptionFromGuid(g)
                index = len(raw_bytes) - 0x22 + 16
                guidb = raw_bytes[index:index + 16]
                g2 = Utils.format_guid(guidb)
                g2f = GuidMapping.GetDescriptionFromGuid(g2)
                self.Value = val2
                self.DevicePath = val1
                self.Category = g2f
                return

            self.ProcessPropertyViewDefault(raw_bytes)

    def ProcessPropertyViewDefault(self, raw_bytes):
        self.FriendlyName = "Users property view"
        index = 10

        if len(raw_bytes) < index + 2:
            raise Exception(f"Encountered an error attempting to calculate PropertySheetList size - the source array is too small - is this file corrupt?")

        shell_property_sheet_list_size = struct.unpack('<h', raw_bytes[index:index + 2])[0]

        if shell_property_sheet_list_size <= 0 or shell_property_sheet_list_size > len(raw_bytes) - (index + 2):
            return
            # raise Exception(f"Encountered an invalid property sheetlist size ({shell_property_sheet_list_size}) - is this file corrupt?")

        index += 2

        if len(raw_bytes) < index + 2:
            raise Exception(f"Encountered an error attempting to calculate identifier size - the source array is too small - is this file corrupt?")

        identifiersize = struct.unpack('<h', raw_bytes[index:index + 2])[0]

        if identifiersize <= 0 or identifiersize > len(raw_bytes) - (index + 2):
            raise Exception(f"Encountered an invalid identifier size ({identifiersize}) - is this file corrupt?")

        index += 2
        identifier_data = raw_bytes[index:index + identifiersize]
        index += identifiersize

        if shell_property_sheet_list_size > 0:
            prop_bytes = raw_bytes[index:index + shell_property_sheet_list_size]
            prop_store = PropertyStore(prop_bytes)
            self.PropertyStore = prop_store

            p = [sheet for sheet in prop_store.Sheets if '32' in sheet.PropertyNames]
            if p:
                ext_offsets = []
                prop_bytes_hex = '-'.join([f'{byte:02x}' for byte in prop_bytes])
                regex = r'([0-9A-F]{2})-00-EF-BE'
                matches = re.finditer(regex, prop_bytes_hex, re.IGNORECASE)
                for match in matches:
                    ext_offsets.append(match.start())

                for ext_offset in ext_offsets:
                    binary_offset = ext_offset // 3 - 4
                    ex_size = struct.unpack('<h', prop_bytes[binary_offset:binary_offset + 2])[0]
                    ex_bytes = prop_bytes[binary_offset:binary_offset + ex_size]
                    signature1 = struct.unpack('<I', ex_bytes[4:8])[0]
                    block1 = Utils.GetExtensionBlockFromBytes(signature1, ex_bytes)
                    self.ExtensionBlocks.append(block1)

        index += shell_property_sheet_list_size
        index += 2

        rawguid = format_guid(raw_bytes[index:index + 16])
        index += 16
        rawguid = format_guid(raw_bytes[index:index + 16])
        index += 16

        name = GuidMapping.GetDescriptionFromGuid(rawguid)
        self.Value = name

        ext_block_size = struct.unpack('<h', raw_bytes[index:index + 2])[0]
        while ext_block_size > 0:
            ext_bytes = raw_bytes[index:index + ext_block_size]
            index += ext_block_size
            signature1 = struct.unpack('<I', ext_bytes[4:8])[0]
            block1 = Utils.GetExtensionBlockFromBytes(signature1, ext_bytes)
            self.ExtensionBlocks.append(block1)
            if index + 2 > len(raw_bytes):
                break
            ext_block_size = struct.unpack('<h', raw_bytes[index:index + 2])[0]

        terminator = struct.unpack('<h', raw_bytes[index:index + 2])[0]
        if terminator > 0:
            raise Exception(f"Expected terminator of 0, but got {terminator}")

    def ProcessGuid(self, raw_bytes):
        self.FriendlyName = "Root folder: GUID"
        index = 2
        index += 2
        rawguid1 = raw_bytes[index:index + 16]
        rawguid = format_guid(rawguid1)
        foldername = Utils.GetFolderNameFromGuid(rawguid)
        index += 16

        if index >= len(raw_bytes):
            self.Value = foldername
            return

        size = struct.unpack('<h', raw_bytes[index:index + 2])[0]
        if size <= 0: # ERROR
            index += 2

        if size > len(raw_bytes):
            self.Value = foldername
            return

        if index < len(raw_bytes):
            signature = struct.unpack('<I', raw_bytes[index + 4:index + 8])[0]
            block = Utils.GetExtensionBlockFromBytes(signature, raw_bytes[index:])
            self.ExtensionBlocks.append(block)
            index += size

        self.Value = foldername

    def __str__(self):
        result = []
        if self.PropertyStore and self.PropertyStore.Sheets:
            result.append("Property Sheets")
            result.append(str(self.PropertyStore))
        if self.LastAccessTime:
            result.append(f"Accessed On: {self.LastAccessTime.strftime('%Y-%m-%d %H:%M:%S')}")
            result.append("")
        result.append(super().__str__())
        return '\n'.join(result)