import os
import json


def generate_json_report(output_data, output_dir='output/json'):
    os.makedirs(output_dir, exist_ok=True)
    
    filename = output_data.get('header', {}).get('filename', 'unknown_file')
    
    json_filepath = os.path.join(output_dir, f'{filename}.json')
    
    with open(json_filepath, 'w', encoding='utf-8') as f:
        json.dump(output_data, f, indent=4, ensure_ascii=False)
    
    return json_filepath