import re
import codecs
import enum
from struct import pack, unpack
from datetime import datetime, timedelta, timezone
from typing import List
from tools.convert import format_guid
from tools.guid import GetFolderNameFromGuid
from tools.fetch import sanitize_cp1252_bytes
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

class ShellItem0X00(ShellBag):
    def __init__(self, raw_bytes, lnk_path,codepage=1252):
        super().__init__()
        guids = []
        self.ShortName = ""
        self.FriendlyName = "Variable"
        self.ExtensionBlocks = []

        special_data_sig = int.from_bytes(raw_bytes[4:8], byteorder='little')

        if special_data_sig == 0xc001b000:
            self.ProcessUrlContainer(raw_bytes)
            return
        elif special_data_sig == 0x49534647:
            self.ProcessGameFolderShellItem(raw_bytes)
            return
        elif special_data_sig == 0xffffff38:
            return

        index = 0
        shell_item_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
        index += 1  # move past signature
        index += 1  # move past unknown

        data_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        data_sig = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4

        identifier_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        if data_sig in [0x00030005, 0x00000005]:
            self.ProcessFtpSubItem(raw_bytes, codepage)
        elif data_sig == 0x23febbee:
            self.ProcessPropertyViewGuid(raw_bytes)
            return
        elif data_sig == 0x10312005:
            self.ProcessMtpType2(raw_bytes)
            return
        elif data_sig == 0x00:
            self.ProcessZipFileContents(raw_bytes,lnk_path)

            return
        elif data_sig == 0x7192006:
            self.ProcessMtpType1(raw_bytes)
            return
        else:
            if len(raw_bytes) <= 0x60:
                self.FriendlyName = "Server name"
                self.Value = raw_bytes[6:].decode('utf-16-le').replace('\x00', '')
            else:
                self.ProcessPropertyViewDefault(raw_bytes, codepage)

    def ProcessUrlContainer(self, raw_bytes):
        self.FriendlyName = "Variable: HTTP URI"
        index = 0x14
        size = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        url = raw_bytes[index:index + size].decode('utf-16-le')
        index += size
        self.Value = url.replace('\x00', '').replace('+', ' ')
        index += 16
        size = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        url = raw_bytes[index:index + size].decode('utf-16-le')
        self.FullUrl = url.replace('\x00', '')

    def ProcessFtpSubItem(self, raw_bytes, codepage=1252):
        self.FriendlyName = "Variable: FTP URI"
        index = 0x16
        ft1 = datetime.fromtimestamp(int.from_bytes(raw_bytes[index:index + 8], byteorder='little') / 10000000 - 11644473600)
        index += 8
        file_time1 = ft1.replace(tzinfo=timezone.utc)
        if file_time1.year > 1601:
            self.FtpFolderTime = file_time1
        index += 8
        len1 = 0
        while raw_bytes[index + len1] != 0x00:
            len1 += 1
        s1 = raw_bytes[index:index + len1].decode(f'cp1252')
        self.ShortName = s1
        index += len1
        while raw_bytes[index] == 0:
            index += 1
        len1 = 0
        while raw_bytes[index + len1:index + len1 + 2] != b'\x00\x00':
            len1 += 1
        s1 = raw_bytes[index:index + len1 + 2].decode('utf-16-le')
        index += len1 + 2
        self.Value = s1

    def ProcessMtpType2(self, raw_bytes):
        self.FriendlyName = "Variable: MTP type 2"
        index = 4
        data_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
        index += 4  # signature
        index += 4  # unknown
        index += 2  # unknown
        index += 2  # unknown
        index += 4  # unknown
        index += 12  # unknown empty
        index += 4  # unknown size
        storage_string_name_len = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        storage_id_string_len = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        file_system_name_len = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        num_guids = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4  # unknown
        storage_name = raw_bytes[index:index + storage_string_name_len * 2 - 2].decode('utf-16-le')
        index += storage_string_name_len * 2
        self._storageIdName = raw_bytes[index:index + storage_id_string_len * 2 - 2].decode('utf-16-le')
        index += storage_id_string_len * 2
        self._fileSystemName = raw_bytes[index:index + file_system_name_len * 2 - 2].decode('utf-16-le')
        index += file_system_name_len * 2
        self._guids = []
        for i in range(num_guids):
            raw_guid = raw_bytes[index:index + 78]
            index += 78
            guid = raw_guid.decode('utf-16-le').replace('\x00', '')
            self._guids.append(guid)
        index += 4  # unknown
        class_id_raw = raw_bytes[index:index + 16]
        clas_id_guid = format_guid(class_id_raw)
        self._classId = GetFolderNameFromGuid(clas_id_guid)
        index += 16
        num_props = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        self.Value = storage_name

    def ProcessMtpType1(self, raw_bytes):
        self.FriendlyName = "Variable: MTP type 1"
        index = 0x1a
        modified = datetime.fromtimestamp(int.from_bytes(raw_bytes[index:index + 8], byteorder='little') / 10000000 - 11644473600)
        self.LastModificationTime = modified.replace(tzinfo=timezone.utc)
        index += 8
        created = datetime.fromtimestamp(int.from_bytes(raw_bytes[index:index + 8], byteorder='little') / 10000000 - 11644473600)
        self.CreatedOnTime = created.replace(tzinfo=timezone.utc)
        index += 8
        raw_guid = raw_bytes[index:index + 16]
        guid_string = format_guid(raw_guid)
        self._mtpType1GuidName = GetFolderNameFromGuid(guid_string)
        index = 0x3e
        storage_string_name_len = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        storage_id_string_len = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        file_system_name_len = int.from_bytes(raw_bytes[index:index + 4], byteorder='little')
        index += 4
        storage_name = raw_bytes[index:index + storage_string_name_len * 2 - 2].decode('utf-16-le')
        index += storage_string_name_len * 2
        self._storageIdName = raw_bytes[index:index + storage_id_string_len * 2 - 2].decode('utf-16-le')
        index += storage_id_string_len * 2
        self._fileSystemName = raw_bytes[index:index + file_system_name_len * 2 - 2].decode('utf-16-le')
        index += file_system_name_len * 2
        if len(storage_name) > 0:
            if storage_name == self._storageIdName:
                self.Value = storage_name
            else:
                self.Value = f'{storage_name} ({self._storageIdName})'

    def ProcessPropertyViewDefault(self, raw_bytes, codepage=1252):
        self.FriendlyName = "Variable: Users property view"
        index = 10

        shell_property_sheet_list_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        identifier_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        if identifier_size > len(raw_bytes):
            index = 0xc
            strs = sanitize_cp1252_bytes(raw_bytes[index:])
            strs = strs.decode(f'cp1252').split('\x00')
            p2 = ','.join(strs[1:])
            self.Value = f'{strs[0]} ({p2})'
            return

        identifier_data = raw_bytes[index:index + identifier_size]
        index += identifier_size

        if shell_property_sheet_list_size > 0:
            prop_bytes = raw_bytes[index:index + shell_property_sheet_list_size]
            prop_store = PropertyStore(prop_bytes)
            self.PropertyStore = prop_store

            p = [sheet for sheet in prop_store.sheets if '32' in sheet.property_names]
            if p:
                ext_offsets = []
                try:
                    regex_obj = re.compile('([0-9A-F]{2})-00-EF-BE', re.IGNORECASE)
                    matches = regex_obj.finditer(''.join('{:02X}-'.format(x) for x in prop_bytes)[:-1])
                    for match in matches:
                        ext_offsets.append(match.start())

                    for ext_offset in ext_offsets:
                        binary_offset = ext_offset // 3 - 4
                        ex_size = int.from_bytes(prop_bytes[binary_offset:binary_offset + 2], byteorder='little')
                        ex_bytes = prop_bytes[binary_offset:binary_offset + ex_size]
                        signature1 = int.from_bytes(ex_bytes[4:8], byteorder='little')
                        block1 = Utils.GetExtensionBlockFromBytes(signature1, ex_bytes)
                        self.ExtensionBlocks.append(block1)
                except re.error as ex:
                    raise ex
        else:
            if raw_bytes[0x28] == 0x2f or (raw_bytes[0x24] == 0x4e and raw_bytes[0x26] == 0x2f and raw_bytes[0x28] == 0x41):
                zip = ShellBagZipContents(raw_bytes)
                self.FriendlyName = zip.FriendlyName
                self.LastAccessTime = zip.LastAccessTime
                self.Value = zip.Value
                return

            if raw_bytes[4] == 0x41 and raw_bytes[5] == 0x75 and raw_bytes[6] == 0x67 and raw_bytes[7] == 0x4D:
                cdb = ShellBagCDBurn(raw_bytes, codepage)
                self.Value = cdb.Value
                self.FriendlyName = cdb.FriendlyName
                self.CreatedOnTime = cdb.CreatedOnTime
                self.LastModificationTime = cdb.LastModificationTime
                self.LastAccessTime = cdb.LastAccessTime
                return

            self.Value = "Unrecognizable"

        index += shell_property_sheet_list_size
        index += 2 

        if shell_property_sheet_list_size > 0 and index < len(raw_bytes):
            ext_block_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            while ext_block_size > 0:
                ext_bytes = raw_bytes[index:index + ext_block_size]
                index += ext_block_size
                signature1 = int.from_bytes(ext_bytes[4:8], byteorder='little')
                block1 = Utils.GetExtensionBlockFromBytes(signature1, ext_bytes)
                self.ExtensionBlocks.append(block1)
                if index >= len(raw_bytes):
                    break
                ext_block_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')

        value_string = next((sheet.property_names['10'] for sheet in getattr(self, 'PropertyStore', {'sheets': []}).sheets if '10' in sheet.property_names), None)
        if value_string is None:
            names_list = [name for sheet in getattr(self, 'PropertyStore', {'Sheets': []}).Sheets for name in sheet.PropertyNames.values()]
            value_string = '::'.join(names_list)

        if not value_string:
            value_string = "No Property sheet value found"

        self.Value = value_string

    def ProcessPropertyViewGuid(self, raw_bytes):
        index = 4
        data_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2
        index += 4

        property_store_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        print("propertyStoreSize size > 0!")

        identifier_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
        index += 2

        if identifier_size > 0:
            raw00_guid = raw_bytes[index:index + 16]
            preguid = format_guid(raw00_guid)
            temp_string = GetFolderNameFromGuid(preguid)
            self.Value = temp_string
            index += 16

        index += 2

        if index >= len(raw_bytes):
            return

        ext_block_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')

        while ext_block_size > 0:
            ext_bytes = raw_bytes[index:index + ext_block_size]
            index += ext_block_size
            signature1 = int.from_bytes(ext_bytes[4:8], byteorder='little')
            block1 = Utils.GetExtensionBlockFromBytes(signature1, ext_bytes)
            self.ExtensionBlocks.append(block1)

            if index >= len(raw_bytes):
                break
            ext_block_size = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')

    def ProcessGameFolderShellItem(self, raw_bytes):
        self.FriendlyName = "Variable: Game folder" 

    def ProcessZipFileContents(self, raw_bytes,lnk_path):
        self.FriendlyName = "Variable: Zip file contents"
        if raw_bytes[0x28] == 0x2f or (raw_bytes[0x24] == 0x4e and raw_bytes[0x26] == 0x2f and raw_bytes[0x28] == 0x41) or (raw_bytes[0x1c] == 0x2f) or (raw_bytes[0x18] == 0x4e and raw_bytes[0x1a] == 0x2f and raw_bytes[0x1c] == 0x41):
            zip_obj = ShellBagZipContents(raw_bytes)
            self.FriendlyName = zip_obj.FriendlyName
            self.LastAccessTime = zip_obj.LastAccessTime
            self.Value = zip_obj.Value
        else:
            try:
                self.Value = raw_bytes[0x16:].decode('utf-16-le')
            except UnicodeDecodeError:
                self.Value = "Unable to decode!"
                with open('anomaly.txt', 'a', encoding='utf-8') as f:
                    f.write(f'{lnk_path} (Anomaly: EncodingTamperingError(Invalid encoding format, tampering detected))\n')


class ShellBagZipContents(ShellBag):
    def __init__(self, raw_bytes):
        super().__init__()
        self.ExtensionBlocks = []
        self.FriendlyName = "Zip file contents"

        rawdate = raw_bytes[0x24:0x24 + 40]
        rawdatestring = rawdate.decode('utf-16-le').split('\x00')[0]
        self.LastAccessTimeString = rawdatestring
        self.LastAccessTime = None

        try:
            self.LastAccessTime = datetime.fromisoformat(rawdatestring)
        except ValueError:
            rawdate = raw_bytes[0x18:0x18 + 40]
            rawdatestring = rawdate.decode('utf-16-le').split('\x00')[0]
            self.LastAccessTimeString = rawdatestring
            try:
                self.LastAccessTime = datetime.fromisoformat(rawdatestring)
            except ValueError:
                pass

        index = 84
        if raw_bytes[0x14] == 0x10:
            index = 60

        try:
            name_size1 = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            index += 4
            name_size2 = int.from_bytes(raw_bytes[index:index + 2], byteorder='little')
            index += 4

            self.Value = "Unrecognizable"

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

    def __str__(self):
        sb = []
        if self.LastAccessTimeString != "N/A":
            sb.append(f"Last access internal value: {self.LastAccessTimeString}")
            sb.append('')
        sb.append(super().__str__())
        return '\n'.join(sb)


class PropertyStore:
    def __init__(self, raw_bytes: bytes = None):
        self.sheets = []
        if raw_bytes:
            self._parse_raw_bytes(raw_bytes)

    def _parse_raw_bytes(self, raw_bytes: bytes):
        shell_property_index = 0
        sheet_lists = {}
        sheet_list_slot = 0

        while shell_property_index < len(raw_bytes):
            serialized_size = int.from_bytes(raw_bytes[shell_property_index:shell_property_index+4], byteorder='little')

            if serialized_size == 0 or serialized_size > len(raw_bytes):
                break

            sheet_list_bytes = raw_bytes[shell_property_index:shell_property_index + serialized_size]
            sheet_lists[sheet_list_slot] = sheet_list_bytes

            shell_property_index += serialized_size
            sheet_list_slot += 1

        for sheet_bytes in sheet_lists.values():
            sheet = PropertySheet(sheet_bytes)
            self.sheets.append(sheet)

    def __str__(self):
        sb = []
        for idx, sheet in enumerate(self.sheets):
            sb.append(f"Sheet #{idx} => {sheet}")


class PropertySheetTypeEnum(enum.Enum):
    Named = 0
    Numeric = 1


def extract_guid_from_shell_item(raw_bytes: bytes) -> str:
    if len(raw_bytes) != 16:
        raise ValueError("Invalid GUID bytes (must be 16 bytes)")
    data1 = unpack("<I", raw_bytes[0:4])[0]
    data2 = unpack("<H", raw_bytes[4:6])[0]
    data3 = unpack("<H", raw_bytes[6:8])[0]
    data4 = raw_bytes[8:16].hex().upper()
    return f"{data1:08x}-{data2:04x}-{data3:04x}-{data4[:4]}-{data4[4:]}"


class PropertySheet:
    def __init__(self, contents: bytes):
        self.property_names = dict() 
        self.size = 0
        self.version = ""
        self.guid = ""
        self.property_sheet_type = PropertySheetTypeEnum.Named

        sheet_index = 0

        self.size = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
        sheet_index += 4

        serialized_version = contents[sheet_index:sheet_index+4].hex("-").upper()
        sheet_index += 4
        # if serialized_version != "31-53-50-53":
        #     raise Exception(f"Version mismatch! {serialized_version} != 31-53-50-53")
        self.version = serialized_version

        raw_guid = contents[sheet_index:sheet_index+16]
        self.guid = extract_guid_from_shell_item(raw_guid)
        sheet_index += 16

        if self.guid == "d5cdd505-2e9c-101b-9397-08002b2cf9ae":
            self.property_sheet_type = PropertySheetTypeEnum.Named
            self._parse_named_properties(contents, sheet_index)
        else:
            self.property_sheet_type = PropertySheetTypeEnum.Numeric
            self._parse_numeric_properties(contents, sheet_index)

    def _parse_named_properties(self, contents: bytes, start_index: int):
        sheet_index = start_index
        property_values = dict()
        property_slot_number = 0

        while sheet_index < len(contents):
            value_size = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
            if value_size == 0:
                break
            sheet_list_bytes = contents[sheet_index:sheet_index+value_size]
            property_values[property_slot_number] = sheet_list_bytes
            property_slot_number += 1
            sheet_index += value_size

        for prop_value in property_values.values():
            prop_index = 0
            value_size = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            name_size = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            prop_index += 1 

            property_name = prop_value[prop_index:prop_index+name_size-2].decode("utf-16le")
            prop_index += name_size

            named_type = unpack("<H", prop_value[prop_index:prop_index+2])[0]
            prop_index += 2
            prop_index += 2

            value_str = self._parse_value_by_type(named_type, prop_value, prop_index)
            self.property_names[property_name] = value_str

        terminator = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
        if terminator != 0:
            raise Exception(f"Expected terminator 0, got {terminator}")

    def _parse_numeric_properties(self, contents: bytes, start_index: int):
        sheet_index = start_index
        property_values = dict()
        property_slot_number = 0

        while sheet_index < len(contents):
            sheet_size = int.from_bytes(contents[sheet_index:sheet_index+4], byteorder="little")
            if sheet_size == 0 or sheet_size >= len(contents):
                break
            sheet_list_bytes = contents[sheet_index:sheet_index+sheet_size]
            property_values[property_slot_number] = sheet_list_bytes
            property_slot_number += 1
            sheet_index += sheet_size

        for prop_value in property_values.values():
            prop_index = 0
            value_size = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            property_id = int.from_bytes(prop_value[prop_index:prop_index+4], byteorder="little")
            prop_index += 4
            prop_index += 1
            if prop_index + 2 <= len(prop_value):
                numeric_type = unpack("<H", prop_value[prop_index:prop_index+2])[0]
                prop_index += 2
            else:
            # Read the property type.
                numeric_type = 0
            prop_index += 2
            prop_index += 2

            value_str = self._parse_value_by_type(numeric_type, prop_value, prop_index)
            self.property_names[str(property_id)] = value_str

    def _parse_value_by_type(self, value_type: int, data: bytes, start_index: int) -> str:
        index = start_index
        try:
            if value_type == 0x000b:  # VT_BOOL
                bool_int = int.from_bytes(data[index:index+4], byteorder="little")
                return str(bool(bool_int))
            elif value_type == 0x0003:  # VT_I4
                return str(int.from_bytes(data[index:index+4], byteorder="little"))
            elif value_type == 0x001f:  # VT_LPWSTR
                uni_length = int.from_bytes(data[index:index+4], byteorder="little")
                index += 4
                if uni_length <= 0:
                    return ""
                unicode_str = data[index:index+(uni_length*2)-2].decode("utf-16le")
                return unicode_str
            elif value_type == 0x0040:  # VT_FILETIME
                filetime = int.from_bytes(data[index:index+8], byteorder="little")
                dt = datetime.datetime(1601, 1, 1) + datetime.timedelta(microseconds=filetime // 10)
                return dt.strftime("%Y-%m-%d %H:%M:%S")
            else:
                return f"Unknown type: 0x{value_type:X}"
        except Exception as e:
            return f"Parse error: {str(e)}"
