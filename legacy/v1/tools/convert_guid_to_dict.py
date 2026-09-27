import os

shell_guid_path = 'shell_guid.txt'
folder_cpl_guid_path = 'folder&cpl_guid.txt'
output_path = 'guid_dict.txt'

def read_guid_file(file_path):
    guid_dict = {}
    if os.path.exists(file_path):
        with open(file_path, 'r', encoding='utf-8') as f:
            for line in f:
                line = line.strip()
                if line:
                    parts = line.split(' ', 1)
                    if len(parts) == 2:
                        guid, description = parts
                        guid_dict[guid] = description
    return guid_dict

def main():
    shell_guid_dict = read_guid_file(shell_guid_path)
    folder_cpl_guid_dict = read_guid_file(folder_cpl_guid_path)
    
    combined_dict = {
        **shell_guid_dict,
        **folder_cpl_guid_dict
    }
    
    with open(output_path, 'w', encoding='utf-8') as f:
        f.write('{')
        items = []
        for key, value in combined_dict.items():
            items.append(f'"{key}": "{value}"')
        f.write(',\n'.join(items))
        f.write('}')

if __name__ == '__main__':
    main()