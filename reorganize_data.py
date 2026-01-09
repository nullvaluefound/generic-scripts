"""
Reorganize MITRE ATT&CK Data by Control Description

This script transforms the MITRE ATT&CK data structure so that control descriptions
serve as unique keys, with associated control IDs and technique IDs aggregated as values.
"""

import json
import re
from collections import defaultdict


def extract_subtechnique_from_name(name):
    """
    Extract sub-technique ID from name like 'Detect Archiving via Utility (T1560.001)'.
    
    Args:
        name: String that may contain a sub-technique ID in parentheses
        
    Returns:
        Sub-technique ID (e.g., 'T1560.001') if found, None otherwise
    """
    if not name:
        return None
    # Look for pattern like (T1560.001) in the name - capture the ID inside parentheses
    match = re.search(r'\((T\d{4}\.\d{3})\)', name)
    if match:
        return match.group(1)  # Returns T1560.001 (without parentheses)
    return None


def fix_technique_ids(technique_ids, name=None):
    """
    Fix technique IDs by replacing base technique IDs with sub-technique IDs when available.
    
    Args:
        technique_ids: List of technique IDs (may include base techniques like T1560)
        name: Optional name that may contain sub-technique ID (e.g., detection_name or mitigation_name)
        
    Returns:
        List of technique IDs with sub-technique IDs replacing base technique IDs where applicable
    """
    if not technique_ids:
        return technique_ids
    
    # Try to extract sub-technique ID from name
    subtechnique_id = extract_subtechnique_from_name(name) if name else None
    
    if subtechnique_id:
        # Get base technique ID from sub-technique (e.g., T1560 from T1560.001)
        base_id = subtechnique_id.split('.')[0]
        
        # Replace base technique ID with sub-technique ID
        fixed_ids = []
        for tech_id in technique_ids:
            if tech_id == base_id:
                fixed_ids.append(subtechnique_id)
            else:
                fixed_ids.append(tech_id)
        return fixed_ids
    
    return technique_ids


def reorganize_mitigations(mitigations_list):
    """
    Reorganize mitigations by description.
    
    Args:
        mitigations_list: List of mitigation objects
        
    Returns:
        Dictionary with descriptions as keys and aggregated control_ids/technique_ids as values
    """
    reorganized = {}
    
    for mitigation in mitigations_list:
        description = mitigation.get('description', '').strip()
        mitigation_id = mitigation.get('mitigation_id', '')
        mitigation_name = mitigation.get('mitigation_name', '')
        technique_ids = mitigation.get('technique_ids', [])
        
        if not description:
            continue
        
        # Fix technique IDs to use sub-technique IDs when available
        technique_ids = fix_technique_ids(technique_ids, mitigation_name)
        
        # Use description as unique key
        if description not in reorganized:
            reorganized[description] = {
                'control_ids': [],
                'technique_ids': []
            }
        
        # Add control_id if not already present
        if mitigation_id and mitigation_id not in reorganized[description]['control_ids']:
            reorganized[description]['control_ids'].append(mitigation_id)
        
        # Add technique_ids if not already present
        for tech_id in technique_ids:
            if tech_id and tech_id not in reorganized[description]['technique_ids']:
                reorganized[description]['technique_ids'].append(tech_id)
    
    # Sort arrays for consistency
    for description in reorganized:
        reorganized[description]['control_ids'].sort()
        reorganized[description]['technique_ids'].sort()
    
    return reorganized


def reorganize_detections(detections_list):
    """
    Reorganize detections by analytic description.
    
    Args:
        detections_list: List of detection objects
        
    Returns:
        Dictionary with analytic descriptions as keys and aggregated control_ids/technique_ids as values
    """
    reorganized = {}
    
    for detection in detections_list:
        analytic_description = detection.get('analytic_description', '').strip()
        analytic_id = detection.get('analytic_id', '')
        detection_name = detection.get('detection_name', '')
        technique_ids = detection.get('technique_ids', [])
        
        if not analytic_description:
            continue
        
        # Fix technique IDs to use sub-technique IDs when available
        technique_ids = fix_technique_ids(technique_ids, detection_name)
        
        # Use analytic_description as unique key
        if analytic_description not in reorganized:
            reorganized[analytic_description] = {
                'control_ids': [],
                'technique_ids': []
            }
        
        # Add control_id (analytic_id) if not already present
        if analytic_id and analytic_id not in reorganized[analytic_description]['control_ids']:
            reorganized[analytic_description]['control_ids'].append(analytic_id)
        
        # Add technique_ids if not already present
        for tech_id in technique_ids:
            if tech_id and tech_id not in reorganized[analytic_description]['technique_ids']:
                reorganized[analytic_description]['technique_ids'].append(tech_id)
    
    # Sort arrays for consistency
    for description in reorganized:
        reorganized[description]['control_ids'].sort()
        reorganized[description]['technique_ids'].sort()
    
    return reorganized


def print_statistics(reorganized_data):
    """Print summary statistics about the reorganized data."""
    mitigations = reorganized_data.get('mitigations', {})
    detections = reorganized_data.get('detections', {})
    
    # Count unique descriptions
    unique_mitigation_descriptions = len(mitigations)
    unique_detection_descriptions = len(detections)
    
    # Count total control IDs
    total_mitigation_control_ids = set()
    total_detection_control_ids = set()
    
    for desc_data in mitigations.values():
        total_mitigation_control_ids.update(desc_data.get('control_ids', []))
    
    for desc_data in detections.values():
        total_detection_control_ids.update(desc_data.get('control_ids', []))
    
    # Count total technique IDs
    total_mitigation_technique_ids = set()
    total_detection_technique_ids = set()
    
    for desc_data in mitigations.values():
        total_mitigation_technique_ids.update(desc_data.get('technique_ids', []))
    
    for desc_data in detections.values():
        total_detection_technique_ids.update(desc_data.get('technique_ids', []))
    
    print("=" * 80)
    print("Reorganization Statistics")
    print("=" * 80)
    print(f"\nMitigations:")
    print(f"  Unique descriptions: {unique_mitigation_descriptions}")
    print(f"  Unique control IDs: {len(total_mitigation_control_ids)}")
    print(f"  Unique technique IDs: {len(total_mitigation_technique_ids)}")
    
    print(f"\nDetections:")
    print(f"  Unique descriptions: {unique_detection_descriptions}")
    print(f"  Unique control IDs: {len(total_detection_control_ids)}")
    print(f"  Unique technique IDs: {len(total_detection_technique_ids)}")
    print("=" * 80)


def main():
    """Main function to reorganize the data."""
    input_file = 'mitre_attack_data.json'  # Use original file - sub-technique fix is now built-in
    output_file = 'mitre_attack_data_reorganized.json'
    
    print(f"Reading data from {input_file}...")
    
    try:
        with open(input_file, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except FileNotFoundError:
        print(f"Error: {input_file} not found!")
        return
    except json.JSONDecodeError as e:
        print(f"Error: Invalid JSON in {input_file}: {e}")
        return
    
    print(f"Processing {len(data.get('mitigations', []))} mitigations...")
    print(f"Processing {len(data.get('detections', []))} detections...")
    
    # Reorganize the data
    reorganized_data = {
        'mitigations': reorganize_mitigations(data.get('mitigations', [])),
        'detections': reorganize_detections(data.get('detections', []))
    }
    
    # Print statistics
    print_statistics(reorganized_data)
    
    # Save to output file
    print(f"\nSaving reorganized data to {output_file}...")
    with open(output_file, 'w', encoding='utf-8') as f:
        json.dump(reorganized_data, f, indent=2, ensure_ascii=False)
    
    print(f"Successfully saved reorganized data to {output_file}!")


if __name__ == "__main__":
    main()

