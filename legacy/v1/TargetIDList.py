from io import BytesIO
import struct
from tools.fetch import fetch_ushort
from tools.anomaly import LengthFieldTamperingError
from ShellItem.ShellItem0x1F import ShellItem0X1F
from ShellItem.ShellItem0x2F import ShellItem0X2F
from ShellItem.ShellItem0x2E import ShellItem0X2E
from ShellItem.ShellItem0x23 import ShellItem0X23
from ShellItem.ShellItem0x31 import ShellItem0X31
from ShellItem.ShellItem0x32 import ShellItem0X32
from ShellItem.ShellItem0x00 import ShellItem0X00, ShellBagZipContents
from ShellItem.ShellItem0x01 import ShellItem0X01
from ShellItem.ShellItem0x71 import ShellItem0X71
from ShellItem.ShellItem0x61 import ShellItem0X61
from ShellItem.ShellItem0xC3 import ShellItem0XC3
from ShellItem.ShellItem0x74 import ShellItem0X74
from ShellItem.ShellItem0x79 import ShellItem0X79
from ShellItem.ShellItem0x40 import ShellItem0X40
from ShellItem.ShellItem0x4C import ShellItem0X4C
from ShellItem.ShellItem import ShellItem
MY_COMPUTER_ROOT = "MY_COMPUTER"
NETWORK_PLACES_ROOT = "NETWORK_PLACES"
codepage = 1252


class LinkTargetIDList:
    def __init__(self, byte_stream, exc_flag,lnk_path):
        self.item_list = []
        self.LengthFieldTampering = False
        if byte_stream:
            buffer = BytesIO(byte_stream)
            raw_components = self._read_ITEM(buffer,exc_flag)
            self._interpret_ITEM(raw_components,lnk_path)
        if self.LengthFieldTampering:
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'{lnk_path} (Anomaly: LengthFieldTampering in ShellItem Size)\n')


    def _read_ITEM(self, buffer,exc_flag):  
        raw = []
        start_pos = buffer.tell()
        item_length = fetch_ushort(buffer)
        if(exc_flag):
            while(True):
                buffer.seek(start_pos)
                if start_pos + item_length > len(buffer.getvalue()) or item_length == 0 :
                    full_data = buffer.read()
                    raw.append(full_data)
                    self.LengthFieldTampering = True
                    return raw
                full_data = buffer.read(item_length)
                raw.append(full_data)
                start_pos = buffer.tell()
                item_length = fetch_ushort(buffer)
        while item_length is not None and item_length > 0:
            buffer.seek(start_pos)
            full_data = buffer.read(item_length)
            raw.append(full_data)
            start_pos = buffer.tell()
            item_length = fetch_ushort(buffer)
        return raw

    def _interpret_ITEM(self, raw_components,lnk_path):
        for(shellitem) in raw_components:
            if len(shellitem) < 3:
                continue
            if len(shellitem) >= 0x28:
                sig1 = struct.unpack('<q', shellitem[0x8:0x8+8])[0]
                sig2 = struct.unpack('<q', shellitem[0x18:0x18+8])[0]
                if sig1 == 0 and sig2 == 0:
                    if (shellitem[0x28] == 0x2F or
                        shellitem[0x26] == 0x2F or
                        shellitem[0x1A] == 0x2F or
                        shellitem[0x1C] == 0x2F):
                        zz = ShellBagZipContents(shellitem)
                        self.item_list.append(zz)
                        continue
            shell_item_id = shellitem[2]
            if shell_item_id == 0x1F:
                    f = ShellItem0X1F(shellitem,lnk_path)
                    self.item_list.append(f)
            elif shell_item_id in [0x22, 0x23]:
                two3 = ShellItem0X23(shellitem, codepage)
                self.item_list.append(two3)
            elif shell_item_id in [0x2A, 0x2F]:
                ff = ShellItem0X2F(shellitem, codepage)
                self.item_list.append(ff)
            elif shell_item_id == 0x2E:
                ee = ShellItem0X2E(shellitem)
                self.item_list.append(ee)
            elif shell_item_id in [0xB1, 0x31, 0x3A, 0x35, 0x39]:
                d = ShellItem0X31(shellitem, codepage)
                self.item_list.append(d)
            elif shell_item_id in [0x32, 0x36]:
                d2 = ShellItem0X32(shellitem, codepage)
                self.item_list.append(d2)
            elif shell_item_id == 0x00:
                v0 = ShellItem0X00(shellitem, lnk_path, codepage)
                self.item_list.append(v0)
            elif shell_item_id == 0x01:
                one = ShellItem0X01(shellitem)
                self.item_list.append(one)
            elif shell_item_id == 0x71:
                sevenone = ShellItem0X71(shellitem)
                self.item_list.append(sevenone)
            elif shell_item_id == 0x61:
                sixone = ShellItem0X61(shellitem, codepage)
                self.item_list.append(sixone)
            elif shell_item_id == 0xC3:
                c3 = ShellItem0XC3(shellitem, codepage)
                self.item_list.append(c3)
            elif shell_item_id in [0x74, 0x77]:
                sev = ShellItem0X74(shellitem, codepage)
                self.item_list.append(sev)
            elif shell_item_id in [0xAE, 0xAA, 0x79]:
                ae = ShellItem0X79(shellitem)
                self.item_list.append(ae)
            elif shell_item_id in [0x41, 0x42, 0x43, 0x46, 0x47]:
                forty = ShellItem0X40(shellitem, codepage)
                self.item_list.append(forty)
            elif shell_item_id == 0x4C:
                fc = ShellItem0X4C(shellitem)
                self.item_list.append(fc)
            else:
                other = ShellItem(shellitem)
                self.item_list.append(other)
                with open('anomaly.txt', 'a', encoding='utf-8') as f:
                    f.write(f'{lnk_path} (Anomaly: ShellItemManipulationError( Invalid ShellItem type 0x{shell_item_id:02X}, potential structure manipulation detected))\n')



    def __str__(self):
        result_str = ''
        for item in self.item_list:
            result_str += f'\\{item.Value}'
        return result_str.strip()
