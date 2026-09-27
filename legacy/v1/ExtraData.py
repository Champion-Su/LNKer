# Contains historical pylnk3 correspondence; see ../../THIRD_PARTY_NOTICES.md.
# Not imported by the current lnker package.
from tools.fetch import fetch_uint,fetch_byte,fetch_ushort
from io import BytesIO, IOBase
import os
from Extrablock.EnvironmentVariableDataBlock import EnvironmentVariableDataBlock
from Extrablock.IconEnvironmentDataBlock import IconEnvironmentDataBlock
from Extrablock.PropertyStoreDataBlock import PropertyStoreDataBlock
from Extrablock.ConsoleDataBlock import ConsoleDataBlock
from Extrablock.ConsoleFEDataBlock import ConsoleFeDataBlock
from Extrablock.DarwinDataBlock import DarwinDataBlock
from Extrablock.KnownFolderDataBlock import KnownFolderDataBlock
from Extrablock.ShimDataBlock import ShimDataBlock
from Extrablock.SpecialFolderDataBlock import SpecialFolderDataBlock
from Extrablock.VistaAndAboveIDListDataBlock import VistaAndAboveIDListDataBlock
from Extrablock.TrackerDataBlock import TrackerDataBaseBlock
EXTRA_DATA_TYPES = {
    0xA0000002: 'ConsoleDataBlock',  # size 0x000000CC
    0xA0000004: 'ConsoleFEDataBlock',  # size 0x0000000C
    0xA0000006: 'DarwinDataBlock',  # size 0x00000314
    0xA0000001: 'EnvironmentVariableDataBlock',  # size 0x00000314
    0xA0000007: 'IconEnvironmentDataBlock',  # size 0x00000314
    0xA000000B: 'KnownFolderDataBlock',  # size 0x0000001C
    0xA0000009: 'PropertyStoreDataBlock',  # size >= 0x0000000C
    0xA0000008: 'ShimDataBlock',  # size >= 0x00000088
    0xA0000005: 'SpecialFolderDataBlock',  # size 0x00000010
    0xA0000003: 'TrackerDataBaseBlock',  # size 0x00000060
    0xA000000C: 'VistaAndAboveIDListDataBlock',  # size 0x00000173
}

EXTRA_DATA_TYPES_CLASSES = {
    'ConsoleDataBlock':ConsoleDataBlock,
    'ConsoleFEDataBlock':ConsoleFeDataBlock,
    'DarwinDataBlock':DarwinDataBlock,
    'EnvironmentVariableDataBlock': EnvironmentVariableDataBlock,
    'IconEnvironmentDataBlock': IconEnvironmentDataBlock,
    'KnownFolderDataBlock':KnownFolderDataBlock,
    'PropertyStoreDataBlock': PropertyStoreDataBlock,
    'ShimDataBlock':ShimDataBlock,
    'SpecialFolderDataBlock':SpecialFolderDataBlock,
    'TrackerDataBaseBlock':TrackerDataBaseBlock,
    'VistaAndAboveIDListDataBlock':VistaAndAboveIDListDataBlock,
}


class ExtraData_Unparsed(object):
    def __init__(self, bytes=None, signature=None):
        self._signature = signature
        if bytes:
            self._size = len(bytes)
            self.data = bytes
        else:
            self.data = "None"
    def __str__(self):
        max_display_length = 100  
        if len(self.data) > max_display_length:
            displayed_data = f"{self.data[:max_display_length]}..."
        else:
            displayed_data = self.data
        s = 'ExtraDataBlock\n signature %s\n data: %s' % (hex(self._signature), displayed_data)
        return s

class ExtraData(object): 
    def __init__(self, lnk=None): 
        self.blocks = [] 
        if lnk is not None: 
            self._parse_blocks(lnk) 

    def _parse_blocks(self, lnk): 
        global global_lnk_path
        try: 
            # Get current position for error reporting 
            current_pos = lnk.tell() 
            
            # Read block size and signature 
            size_bytes = lnk.read(4) 
            if len(size_bytes) < 4: 
                # End of file reached 
                return 
            size = int.from_bytes(size_bytes, byteorder='little', signed=False) 
            
            signature_bytes = lnk.read(4) 
            if len(signature_bytes) < 4: 
                # Incomplete signature 
                with open('anomaly.txt', 'a', encoding='utf-8') as f: 
                    f.write(f'{global_lnk_path} (Anomaly: IncompleteBlockSignatureError(Incomplete extension block signature at position 0x{current_pos:X})\n') 
                return 
            signature = int.from_bytes(signature_bytes, byteorder='little', signed=False) 
            
            if size < 8: 
                # Invalid block size 
                with open('anomaly.txt', 'a', encoding='utf-8') as f: 
                    f.write(f'{global_lnk_path} (Anomaly: InvalidBlockSizeError(Invalid extension block size 0x{size:X} at position 0x{current_pos:X})\n') 
                return 
            
            # Read block data 
            data_size = size - 8 
            bytes_data = lnk.read(data_size) 
            if len(bytes_data) < data_size: 
                # Incomplete block data 
                with open('anomaly.txt', 'a', encoding='utf-8') as f: 
                    f.write(f'{global_lnk_path} (Anomaly: IncompleteBlockDataError(Incomplete extension block data at position 0x{current_pos:X})\n') 
                return 
            
            block_type = EXTRA_DATA_TYPES.get(signature) 
            if block_type is None: 
                # Unrecognized block type 
                with open('anomaly.txt', 'a', encoding='utf-8') as f: 
                    f.write(f'{global_lnk_path} (Anomaly: UnrecognizedBlockTypeError(Unrecognized extension block type 0x{signature:X} at position 0x{current_pos:X})\n') 
                block = ExtraData_Unparsed(bytes=bytes_data, signature=signature) 
            else: 
                # Recognized block type 
                block_class = EXTRA_DATA_TYPES_CLASSES.get(block_type) 
                if block_class is None: 
                    # Handler class not found 
                    with open('anomaly.txt', 'a', encoding='utf-8') as f: 
                        f.write(f'{global_lnk_path} (Anomaly: MissingBlockHandlerError(Missing handler for extension block type 0x{signature:X})\n') 
                    block = ExtraData_Unparsed(bytes=bytes_data, signature=signature) 
                else: 
                    try: 
                        block = block_class(bytes_data) 
                    except Exception as e: 
                        # Error creating block instance 
                        with open('anomaly.txt', 'a', encoding='utf-8') as f: 
                            f.write(f'{global_lnk_path} (Anomaly: BlockParsingError(Error parsing extension block type 0x{signature:X}: {str(e)})\n') 
                        block = ExtraData_Unparsed(bytes=bytes_data, signature=signature) 
            
            self.blocks.append(block) 
            
            # Continue parsing next block 
            self._parse_blocks(lnk)  
        except Exception as e: 
            # General parsing error 
            global_lnk_path = getattr(self, 'global_lnk_path', 'unknown') 
            with open('anomaly.txt', 'a', encoding='utf-8') as f: 
                f.write(f'{global_lnk_path} (Anomaly: ExtraDataParsingError(Error parsing extension blocks: {str(e)})\n') 
            return
    
    def get_info(self):
        extra_data_dict = {}
        for block in self.blocks:
            if isinstance(block, ConsoleDataBlock):
                extra_data_dict['console_data'] = block.get_info()
            elif isinstance(block, EnvironmentVariableDataBlock):
                extra_data_dict['environment_variable_data'] = block.get_info()
            elif isinstance(block, IconEnvironmentDataBlock):
                extra_data_dict['icon_environment_data'] = block.get_info()
            elif isinstance(block, PropertyStoreDataBlock):
                extra_data_dict['property_store_data'] = block.get_info()
            elif isinstance(block, ConsoleFeDataBlock):
                extra_data_dict['console_fe_data'] = block.get_info()
            elif isinstance(block, DarwinDataBlock):
                extra_data_dict['darwin_data'] = block.get_info()
            elif isinstance(block, KnownFolderDataBlock):
                extra_data_dict['known_folder_data'] = block.get_info()
            elif isinstance(block, ShimDataBlock):
                extra_data_dict['shim_data'] = block.get_info()
            elif isinstance(block, SpecialFolderDataBlock):
                extra_data_dict['special_folder_data'] = block.get_info()
            elif isinstance(block, TrackerDataBaseBlock):
                extra_data_dict['tracker_data_base'] = block.get_info()
            elif isinstance(block, VistaAndAboveIDListDataBlock):
                extra_data_dict['vista_and_above_id_list_data'] = block.get_info()
            else:
                extra_data_dict.setdefault('unknown_blocks', []).append(str(block))
        return extra_data_dict
        
    def __str__(self): 
        s = '' 
        for block in self.blocks: 
            s +=  str(block)
        return s
