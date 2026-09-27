from io import BytesIO
from struct import unpack
from tools.fetch import fetch_ushort
from TargetIDList import LinkTargetIDList
class VistaAndAboveIDListDataBlock:
    def __init__(self, raw_bytes, codepage=1252):
        self.Signature = "VistaAndAboveIdListDataBlock"
        index = 0

        bytes = BytesIO(raw_bytes)
        self.shell_item_id_list = LinkTargetIDList(bytes.read(),False) 

    def get_info(self):
        info = {}
        result_str = ''
        for item in self.shell_item_id_list.item_list:
            result_str += f'\\{item.Value}'  
        info["shell_item_id_list"] = result_str.strip()
        return info

    def __str__(self):
        return (
            "==========================================Vista and above ID List data block\n"
            f"{self.shell_item_id_list} \n"
        )
