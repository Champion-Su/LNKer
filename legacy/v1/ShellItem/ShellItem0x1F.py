import struct
from io import BytesIO
from tools.fetch import fetch_ushort,fetch_byte
from tools.convert import format_guid, parse_guid
from tools.guid import GetFolderNameFromGuid

ROOT_MY_COMPUTER = 'MY_COMPUTER'
ROOT_MY_DOCUMENTS = 'MY_DOCUMENTS'
ROOT_NETWORK_SHARE = 'NETWORK_SHARE'
ROOT_NETWORK_SERVER = 'NETWORK_SERVER'
ROOT_NETWORK_PLACES = 'NETWORK_PLACES'
ROOT_NETWORK_DOMAIN = 'NETWORK_DOMAIN'
ROOT_INTERNET = 'INTERNET'
RECYCLE_BIN = 'RECYCLE_BIN'
ROOT_CONTROL_PANEL = 'CONTROL_PANEL'
ROOT_USER = 'USERPROFILE'
ROOT_UWP_APPS = 'APPS'


_ROOT_LOCATIONS = {
    '20D04FE0-3AEA-1069-A2D8-08002B30309D': ROOT_MY_COMPUTER,
    '450D8FBA-AD25-11D0-98A8-0800361B1103': ROOT_MY_DOCUMENTS,
    '54a754c0-4bf1-11d1-83ee-00a0c90dc849': ROOT_NETWORK_SHARE,
    'c0542a90-4bf0-11d1-83ee-00a0c90dc849': ROOT_NETWORK_SERVER,
    '208D2C60-3AEA-1069-A2D7-08002B30309D': ROOT_NETWORK_PLACES,
    '46e06680-4bf0-11d1-83ee-00a0c90dc849': ROOT_NETWORK_DOMAIN,
    '871C5380-42A0-1069-A2EA-08002B30309D': ROOT_INTERNET,
    '645FF040-5081-101B-9F08-00AA002F954E': RECYCLE_BIN,
    '21EC2020-3AEA-1069-A2DD-08002B30309D': ROOT_CONTROL_PANEL,
    '59031A47-3F72-44A7-89C5-5595FE6B30EE': ROOT_USER,
    '4234D49B-0245-4DF3-B780-3893943456E1': ROOT_UWP_APPS,
}
_ROOT_LOCATION_GUIDS = dict((v, k) for k, v in _ROOT_LOCATIONS.items())

_ROOT_INDEX = {
    0x00: 'INTERNET_EXPLORER1',
    0x42: 'LIBRARIES',
    0x44: 'USERS',
    0x48: 'MY_DOCUMENTS',
    0x50: 'MY_COMPUTER',
    0x58: 'MY_NETWORK_PLACES',
    0x60: 'RECYCLE_BIN',
    0x68: 'INTERNET_EXPLORER2',
    0x70: 'UNKNOWN',
    0x80: 'MY_GAMES',
}

class ShellItem0X1F:

    def __init__(self, raw_bytes,lnk_path): 

        self.buffer = BytesIO(raw_bytes)
        if raw_bytes is not None:
            item_length = fetch_ushort(self.buffer)
            root_type = fetch_byte(self.buffer)
            index = fetch_byte(self.buffer)
            self.guid = format_guid(self.buffer.read(16)) 
            # self.Value = _ROOT_LOCATIONS.get(self.guid, f"UNKNOWN {self.guid}") 
            self.Value = GetFolderNameFromGuid(self.guid)
            self.mask = root_type & 0x70
            if(item_length > 0x16):
                extsize = fetch_ushort(self.buffer)
                if(self.buffer.tell()+extsize > item_length):
                    with open('anomaly.txt', 'a', encoding='utf-8') as f:
                        f.write(f'{lnk_path} (Anomaly: LengthFieldTampering in ShellItem Size)\n')
                    return
                while extsize > 0:
                    signature_bytes = self.buffer.read(4)
                    self.signature = struct.unpack('<I', signature_bytes)[0] if len(signature_bytes) == 4 else 0
                    self.raw_bytes_part = self.buffer.read(extsize)     

    def _parse(self):
        root_data = self.buffer.read(18)
        self.root_entry = RootEntry(root_data)

        self.backup_date_time = self._parse_filetime()
        self.modified_date_from_backup = self._parse_filetime()
        self.created_date_from_backup = self._parse_filetime()
        self.backup_unknown_date_time = self._parse_filetime()

        self.buffer.read(12)

        name_len = fetch_ushort(self.buffer)
        name = self.buffer.read(name_len * 2).decode('utf-16-le')

        self.buffer.read(4)

        guid_bytes = self.buffer.read(16)
        guid = format_guid(guid_bytes)

    def _parse_filetime(self):
        filetime_bytes = self.buffer.read(8)
        if len(filetime_bytes) == 8:
            filetime = struct.unpack('<Q', filetime_bytes)[0]
            try:
                return (datetime(1601, 1, 1) + timedelta(microseconds=filetime // 10)).replace(tzinfo=timezone.utc)
            except OverflowError:
                return None
        return None