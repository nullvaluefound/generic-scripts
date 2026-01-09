"""
Coverage Mapping CSV Generator

This script generates a CSV file mapping threat actor techniques to MITRE controls,
identifying coverage status and responsible teams (CrowdStrike or Obsidian).
"""

import json
import csv
from collections import defaultdict


def normalize_technique_id(tech_id):
    """Normalize technique ID to uppercase format (t1078 -> T1078)."""
    if not tech_id:
        return None
    return tech_id.upper().strip()


def load_threat_actor_techniques(threat_actor_file):
    """Load threat actor techniques from threat_actor_file.json file."""
    with open(threat_actor_file, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    techniques = {}
    for item in data:
        tech_id = normalize_technique_id(item.get('technique_id', ''))
        if tech_id:
            techniques[tech_id] = {
                'technique_id': tech_id,
                'technique_name': item.get('technique_name', ''),
                'tactic_id': item.get('tactic_id', ''),
                'tactic_name': item.get('tactic_name', '')
            }
    
    return techniques


def load_crowdstrike_controls(cs_file):
    """Load CrowdStrike controls and create lookup by technique ID."""
    with open(cs_file, 'r', encoding='utf-8') as f:
        data = json.load(f)
    
    cs_lookup = {}
    for item in data:
        ttp = item.get('ttp', '').strip()
        if ttp:
            tech_id = normalize_technique_id(ttp)
            if tech_id:
                responsible_team = 'CrowdStrike'
                cs_lookup[tech_id] = {
                    'name': item.get('name', ''),
                    'description': item.get('scenario', '') or item.get('description', ''),
                    'responsible_team': responsible_team
                }
    
    return cs_lookup


def load_obsidian_controls(obsidian_file):
    """Load Obsidian controls and create lookup by MITRE ID."""
    obsidian_lookup = {}
    
    with open(obsidian_file, 'r', encoding='utf-8') as f:
        lines = f.readlines()
        if len(lines) < 2:
            return obsidian_lookup
        
        for line in lines[1:]:
            values = [v.strip() for v in line.strip().split(',')]
            if len(values) >= 8:
                name = values[1]
                description = values[2]
                mitre_id_str = values[6]
                actual_mitre_id = values[7] if len(values) > 7 else ''
                
                mitre_id = normalize_technique_id(actual_mitre_id)
                responsible_team = mitre_id_str if mitre_id_str in ['Microsoft', 'Google', 'PingID', 'Okta'] else 'Obsidian'
                
                if mitre_id:
                    obsidian_lookup[mitre_id] = {
                        'name': name,
                        'description': description,
                        'responsible_team': responsible_team
                    }
    
    return obsidian_lookup


def load_mitre_controls(mitre_file):
    """Load MITRE controls from reorganized data."""
    with open(mitre_file, 'r', encoding='utf-8') as f:
        data = json.load(f)
    return data


def find_controls_for_technique(tech_id, mitre_data):
    """Find all controls that cover a given technique."""
    controls = []
    
    mitigations = mitre_data.get('mitigations', {})
    for description, control_data in mitigations.items():
        technique_ids = control_data.get('technique_ids', [])
        if tech_id in technique_ids:
            control_ids = control_data.get('control_ids', [])
            for control_id in control_ids:
                controls.append({
                    'control_type': 'mitigation',
                    'control_id': control_id,
                    'control_description': description,
                    'technique_ids': technique_ids
                })
    
    detections = mitre_data.get('detections', {})
    for description, control_data in detections.items():
        technique_ids = control_data.get('technique_ids', [])
        if tech_id in technique_ids:
            control_ids = control_data.get('control_ids', [])
            for control_id in control_ids:
                controls.append({
                    'control_type': 'detection',
                    'control_id': control_id,
                    'control_description': description,
                    'technique_ids': technique_ids
                })
    
    return controls


def get_base_technique_id(tech_id):
    """Get base technique ID from sub-technique (T1053.005 -> T1053)."""
    if '.' in tech_id:
        return tech_id.split('.')[0]
    return tech_id


def generate_coverage_csv(output_file, techniques, mitre_data, cs_lookup, obsidian_lookup):
    """Generate the coverage mapping CSV file using reorganized MITRE data.
    
    Args:
        output_file: Path to output CSV file
        techniques: Dictionary of threat actor techniques
        mitre_data: MITRE reorganized data (description-keyed)
        cs_lookup: CrowdStrike controls lookup
        obsidian_lookup: Obsidian controls lookup
    """
    
    controls_list = []
    threat_actor_tech_ids = set(techniques.keys())
    
    # Process mitigations from reorganized data
    mitigations = mitre_data.get('mitigations', {})
    for description, control_data in mitigations.items():
        control_ids = control_data.get('control_ids', [])
        technique_ids = [normalize_technique_id(tid) for tid in control_data.get('technique_ids', []) if tid]
        
        if not description or not control_ids:
            continue
        
        # Check if this control covers any threat actor techniques
        relevant_tech_ids = [tid for tid in technique_ids if tid in threat_actor_tech_ids]
        if not relevant_tech_ids:
            continue
        
        # Add entry for each control_id (same description may have multiple IDs)
        for control_id in control_ids:
            controls_list.append({
                'control_type': 'mitigation',
                'control_description': description,
                'control_id': control_id,
                'technique_ids': set(technique_ids)
            })
    
    # Process detections from reorganized data
    detections = mitre_data.get('detections', {})
    for description, control_data in detections.items():
        control_ids = control_data.get('control_ids', [])
        technique_ids = [normalize_technique_id(tid) for tid in control_data.get('technique_ids', []) if tid]
        
        if not description or not control_ids:
            continue
        
        # Check if this control covers any threat actor techniques
        relevant_tech_ids = [tid for tid in technique_ids if tid in threat_actor_tech_ids]
        if not relevant_tech_ids:
            continue
        
        # Add entry for each control_id
        for control_id in control_ids:
            controls_list.append({
                'control_type': 'detection',
                'control_description': description,
                'control_id': control_id,
                'technique_ids': set(technique_ids)
            })
    
    # Generate rows for each control
    rows = []
    for control_info in controls_list:
        technique_ids_list = sorted(list(control_info['technique_ids']))
        technique_ids_str = ', '.join(technique_ids_list)
        
        # Determine coverage based on CS/Obsidian lookup
        coverage = 'No'
        responsible_team = ''
        
        for tech_id in technique_ids_list:
            base_tech_id = get_base_technique_id(tech_id)
            
            if tech_id in cs_lookup or base_tech_id in cs_lookup:
                coverage = 'Yes'
                if tech_id in cs_lookup:
                    responsible_team = cs_lookup[tech_id].get('responsible_team', 'CrowdStrike')
                else:
                    responsible_team = cs_lookup[base_tech_id].get('responsible_team', 'CrowdStrike')
                break
            elif tech_id in obsidian_lookup or base_tech_id in obsidian_lookup:
                coverage = 'Yes'
                if tech_id in obsidian_lookup:
                    responsible_team = obsidian_lookup[tech_id].get('responsible_team', 'Obsidian')
                else:
                    responsible_team = obsidian_lookup[base_tech_id].get('responsible_team', 'Obsidian')
                break
        
        rows.append({
            'Coverage': coverage,
            'Status': '',
            'Responsible Team/Individual': responsible_team,
            'Control Description': control_info['control_description'],
            'Control Type': control_info['control_type'],
            'Control ID': control_info['control_id'],
            'Technique IDs': technique_ids_str  
        })
    
    # Sort rows by control type, then control ID
    rows.sort(key=lambda x: (x['Control Type'], x['Control ID']))
    
    # Write to CSV
    fieldnames = ['Coverage', 'Status', 'Responsible Team/Individual', 
                  'Control Description', 'Control Type', 'Control ID', 'Technique IDs']
    
    with open(output_file, 'w', newline='', encoding='utf-8-sig') as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    
    return len(rows)


def main():
    """Main function to generate coverage mapping CSV."""
    
    # File paths
    threat_actor_file = '<threat_actor_file_name>.json'
    cs_file = '<cs_detections_file_name>'
    obsidian_file = '<obsidian_controls_file_name>'
    mitre_file = 'mitre_attack_data_reorganized.json'
    output_file = 'coverage_mapping.csv'
    
    print("Loading input files...")
    
    # Load threat actor techniques
    print(f"  Loading {threat_actor_file}...")
    techniques = load_threat_actor_techniques(threat_actor_file)
    print(f"    Found {len(techniques)} techniques")
    
    # Load CrowdStrike controls
    print(f"  Loading {cs_file}...")
    cs_lookup = load_crowdstrike_controls(cs_file)
    print(f"    Found {len(cs_lookup)} CrowdStrike controls")
    
    # Load Obsidian controls
    print(f"  Loading {obsidian_file}...")
    obsidian_lookup = load_obsidian_controls(obsidian_file)
    print(f"    Found {len(obsidian_lookup)} Obsidian controls")
    
    # Load MITRE reorganized data
    print(f"  Loading {mitre_file}...")
    mitre_data = load_mitre_controls(mitre_file)
    mitigations_count = len(mitre_data.get('mitigations', {}))
    detections_count = len(mitre_data.get('detections', {}))
    print(f"    Found {mitigations_count} mitigations and {detections_count} detections")
    
    print("\nGenerating coverage mapping...")
    row_count = generate_coverage_csv(
        output_file, 
        techniques, 
        mitre_data, 
        cs_lookup, 
        obsidian_lookup
    )
    
    print(f"\nSuccessfully generated {output_file} with {row_count} rows!")
    print(f"\nCoverage summary:")
    print(f"  Techniques processed: {len(techniques)}")
    print(f"  Techniques with controls: {sum(1 for t in techniques if find_controls_for_technique(t, mitre_data))}")


if __name__ == "__main__":
    main()
