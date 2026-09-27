import os
from io import BytesIO
from tools.fetch import fetch_ushort,fetch_fixed_str,sanitize_utf8_bytes
from TargetIDList import LinkTargetIDList
from ShellHeader import ShellLinkHeader
from LinkInfo import LinkInfo
from ExtraData import ExtraData
from tools.convert import validate_lnk_signature
from tools.csv import generate_csv_report
from tools.lnkjson import generate_json_report
from tools.anomaly import LengthFieldTamperingError
DEFAULT_ENCODING = 'cp1251'

def read_lnk_files(lnk_path):
    try:
        with open(lnk_path, 'rb') as file:
            content = file.read()
            print(f"\nFile: {lnk_path}")
            print(f"File size: {len(content)} bytes")
            print(f"First 30 bytes: {content[:30].hex()}")

    except Exception as e:
        print(f"Error reading file {lnk_path}: {str(e)}")

    return content


global_lnk_path = None  # Shared path for the legacy parser.

def process_lnk_file(lnk_path, json_output, csv_output, print_flag):
    global global_lnk_path 
    global_lnk_path = lnk_path
    output_data = {}
    lnk_data = read_lnk_files(lnk_path)
    Header = ShellLinkHeader(lnk_data,lnk_path)
    buffer = BytesIO(lnk_data)
    validate_lnk_signature(buffer)
    output_data['header'] = {
        'path': os.path.dirname(lnk_path),
        'filename': os.path.basename(lnk_path),
        'CreationTime': Header.creation_time,
        'ModifiedTime': Header.modified_time,
        'AccessTime': Header.access_time,
        'LinkFlags': Header.link_flags_str,
        'FileAttributes': Header.file_attributes_str,
        'TargetFile Size': Header.file_size,
        'Show Command': Header.show_command,
    }
    buffer.read(76)


    # LINKTargetIDList
    if Header.link_flags_list.HAS_LINK_TARGET_ID_LIST:
        idlist_size = fetch_ushort(buffer)
        if idlist_size > len(lnk_data) - 80:
            actual_length = len(lnk_data) - 80
            declared_length = idlist_size
            field = "idlist_size"
            position = buffer.tell()

            shell_item_id_list = LinkTargetIDList(buffer.read(idlist_size), True,lnk_path)
            output_data['shell_item_id_list'] = str(shell_item_id_list)
            store(output_data, print_flag, json_output, csv_output)
            raise LengthFieldTamperingError(
                declared_length=declared_length,
                actual_length=actual_length,
                field=field,
                position=position
            )
        shell_item_id_list = LinkTargetIDList(buffer.read(idlist_size),False,lnk_path) 
        output_data['shell_item_id_list'] = str(shell_item_id_list) if shell_item_id_list else output_data['shell_item_id_list'] == ''


    if Header.link_flags_list.HAS_LINK_INFO and not Header.link_flags_list.FORCE_NO_LINK_INFO:
        link_info = LinkInfo(buffer)
        buffer.seek(link_info.start + link_info.size)
        output_data['link_info'] = str(link_info) if link_info else output_data['link_info'] == ''

    # String Data
    fields = ['description', 'relative_path', 'work_dir', 'arguments', 'icon']
    for field in fields:
        output_data[field] = ''

    if Header.link_flags_list.HAS_NAME:
        description = fetch_fixed_str(buffer, Header.link_flags_list.IS_UNICODE)
        if isinstance(description, bytes):
            description = sanitize_utf8_bytes(description)
            description = description.decode('utf-8')
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'{lnk_path} (Anomaly: EncodingTamperingError(Invalid encoding format, Description tampering detected)) [Field: Description, Position: {buffer.tell()}]\n')
        if description is not None:
            output_data['description'] = description
    if Header.link_flags_list.HAS_RELATIVE_PATH:
        relative_path = fetch_fixed_str(buffer, Header.link_flags_list.IS_UNICODE)
        if isinstance(relative_path, bytes):
            relative_path = sanitize_utf8_bytes(relative_path)
            relative_path = relative_path.decode('utf-8')
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'{lnk_path} (Anomaly: EncodingTamperingError(Invalid encoding format, Relative Path tampering detected)) [Field: Relative Path, Position: {buffer.tell()}]\n')
        if relative_path is not None:
            output_data['relative_path'] = relative_path
    if Header.link_flags_list.HAS_WORKING_DIR:
        work_dir = fetch_fixed_str(buffer, Header.link_flags_list.IS_UNICODE)
        if isinstance(work_dir, bytes):
            work_dir = sanitize_utf8_bytes(work_dir)
            work_dir = work_dir.decode('utf-8')
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'{lnk_path} (Anomaly: EncodingTamperingError(Invalid encoding format, Working Directory tampering detected)) [Field: Working Directory, Position: {buffer.tell()}]\n')
        if work_dir is not None:
            output_data['work_dir'] = work_dir
    if Header.link_flags_list.HAS_ARGUMENTS:
        arguments = fetch_fixed_str(buffer, Header.link_flags_list.IS_UNICODE)
        if isinstance(arguments, bytes):
            arguments = sanitize_utf8_bytes(arguments)
            arguments = arguments.decode('utf-8')
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'{lnk_path} (Anomaly: EncodingTamperingError(Invalid encoding format, Arguments tampering detected)) [Field: Arguments, Position: {buffer.tell()}]\n')
        if arguments is not None:
            output_data['arguments'] = arguments

    if Header.link_flags_list.HAS_ICON_LOCATION:
        icon = fetch_fixed_str(buffer, Header.link_flags_list.IS_UNICODE)
        if isinstance(icon, bytes):
            icon = sanitize_utf8_bytes(icon)
            icon = icon.decode('utf-8')
            with open('anomaly.txt', 'a', encoding='utf-8') as f:
                f.write(f'{lnk_path} (Anomaly: EncodingTamperingError(Invalid encoding format, Icon Location tampering detected)) [Field: Icon Location, Position: {buffer.tell()}]\n')
        if icon is not None:
            output_data['icon'] = icon

    # ExtraBlock
    Extra_data = ExtraData(buffer)
    # Initialize extra_data dictionary to store various block information
    if(buffer.tell() < len(lnk_data)):
        extra_length = len(lnk_data) - buffer.tell()
        terminator_pos = buffer.tell()
        with open('anomaly.txt', 'a', encoding='utf-8') as f:
            f.write(f'{lnk_path} (Anomaly: PayloadsBeyondTerminatorError(Extra payloads detected beyond terminator: {extra_length} bytes (terminator at 0x{terminator_pos:X})\n')
    
    output_data['extra_data'] =  Extra_data.get_info()
    store(output_data,print_flag,json_output,csv_output)


def store(output_data,print_flag,json_output,csv_output):
    if print_flag:
        # Execute print logic
        print("Parsing results:")
        for key, value in output_data.items():
            if value:
                print(f"{key.capitalize()}: {value}")
    if json_output:
        # Use user-specified path or default path
        json_path = generate_json_report(output_data, json_output)
        print(f'JSON output saved to: {json_path}')
    if csv_output:
        # Use user-specified path or default path
        csv_path = generate_csv_report(output_data, csv_output)
        print(f'CSV output saved to: {csv_path}')


