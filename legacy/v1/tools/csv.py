import csv
import os


def generate_csv_report(output_data, file_name, output_dir='output'):
    os.makedirs(output_dir, exist_ok=True)
    
    fieldnames = [
        'Path', 'Filename', 'CreationTime', 'ModifiedTime', 'AccessTime','LinkFlags','FileAttributes','TargetFile Size',  'Show Command',
        'ShellTarget Path','LinkInfo Path','Description','Relative Path','Work Directory','Arguments','Icon Path',
        'ConsoleDataBlock','EnvironmentVariableDataBlock','IconEnvironmentDataBlock','PropertyStoreDataBlock','ConsoleFeDataBlock',
        'DarwinDataBlock','KnownFolderDataBlock','ShimDataBlock','SpecialFolderDataBlock','TrackerDataBaseBlock',
        'VistaAndAboveIDListDataBlock',
    ]
    csv_path = os.path.join(output_dir, f'{file_name}.csv')
    
    file_exists = os.path.isfile(csv_path)
    
    with open(csv_path, 'a', newline='', encoding='utf-8') as csvfile:
        writer = csv.DictWriter(
            csvfile,
            fieldnames=fieldnames,
            escapechar='\\', 
            quoting=csv.QUOTE_MINIMAL  
        )
        if not file_exists:
            writer.writeheader()
        
        row = { 
            'Path': output_data['header'].get('path', None), 
            'Filename': output_data['header'].get('filename', None), 
            'CreationTime': output_data['header'].get('CreationTime', None), 
            'ModifiedTime': output_data['header'].get('ModifiedTime', None), 
            'AccessTime': output_data['header'].get('AccessTime', None), 
            'LinkFlags': output_data['header'].get('LinkFlags', None), 
            'FileAttributes': output_data['header'].get('FileAttributes', None), 
            'TargetFile Size': output_data['header'].get('TargetFile Size', None), 
            'Show Command': output_data['header'].get('Show Command', None), 

            'ShellTarget Path': output_data.get('shell_item_id_list', None), 
            'LinkInfo Path': output_data.get('link_info', None), 

            'Description': output_data.get('description', None), 

            'Relative Path': output_data.get('relative_path', None), 
            'Work Directory': output_data.get('work_dir', None), 
            'Arguments': output_data.get('arguments', None), 
            'Icon Path': output_data.get('icon', None), 

            'ConsoleDataBlock': output_data.get('extra_data', {}).get('console_data', None),
            'EnvironmentVariableDataBlock': output_data.get('extra_data', {}).get('environment_variable_data', None),
            'IconEnvironmentDataBlock': output_data.get('extra_data', {}).get('environment_variable_data', None),
            'PropertyStoreDataBlock': '\n'.join([f"{prop['prefix']} {prop['suffix']} ==> {prop['value']}" for prop in output_data.get('extra_data', {}).get('property_store_data', {}).get('properties', [])]) if output_data.get('extra_data', {}).get('property_store_data') else 'No Properties',
            'ConsoleFeDataBlock': output_data.get('extra_data', {}).get('console_fe_data', None),
            'DarwinDataBlock': output_data.get('extra_data', {}).get('darwin_data', None),
            'KnownFolderDataBlock': output_data.get('extra_data', {}).get('known_folder_data', None),
            'ShimDataBlock': output_data.get('extra_data', {}).get('shim_data', None),
            'SpecialFolderDataBlock': output_data.get('extra_data', {}).get('special_folder_data', None),
            'TrackerDataBaseBlock': output_data.get('extra_data', {}).get('tracker_data_base', None),
            'VistaAndAboveIDListDataBlock': output_data.get('extra_data', {}).get('vista_and_above_id_list_data', None),
        } 
        writer.writerow(row)
    
    return csv_path