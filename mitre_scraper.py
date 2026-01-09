"""
MITRE ATT&CK Enterprise Framework Scraper

This script scrapes the MITRE ATT&CK Enterprise framework to extract:
- All tactics and their associated techniques
- Mitigations with descriptions (deduplicated by description)
- Detection strategies with analytic descriptions (deduplicated by description)

Each unique description serves as a key, with associated technique IDs aggregated.
"""

import json
import time
import csv
import traceback
import re
from collections import defaultdict
from selenium import webdriver
from selenium.webdriver.common.by import By
from selenium.webdriver.support.ui import WebDriverWait
from selenium.webdriver.support import expected_conditions as EC
from selenium.common.exceptions import TimeoutException, NoSuchElementException
from bs4 import BeautifulSoup
import pandas as pd


class MITREScraper:
    def __init__(self, headless=True, delay=2):
        """
        Initialize the scraper.
        
        Args:
            headless: Run browser in headless mode
            delay: Delay between requests in seconds
        """
        self.delay = delay
        self.base_url = "https://attack.mitre.org"
        self.tactics_url = f"{self.base_url}/tactics/enterprise/"
        
        # Setup Chrome options
        chrome_options = webdriver.ChromeOptions()
        if headless:
            chrome_options.add_argument("--headless")
        chrome_options.add_argument("--no-sandbox")
        chrome_options.add_argument("--disable-dev-shm-usage")
        chrome_options.add_argument("--disable-blink-features=AutomationControlled")
        chrome_options.add_argument("user-agent=Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36")
        
        self.driver = webdriver.Chrome(options=chrome_options)
        self.wait = WebDriverWait(self.driver, 10)
        
        # Data storage with deduplication
        # Key: description text, Value: dict with metadata and technique_ids list
        self.mitigations_dict = {}  # description -> {mitigation_id, mitigation_name, description, technique_ids}
        self.detections_dict = {}   # analytic_description -> {detection_id, detection_name, analytic_id, analytic_description, technique_ids}
        
        # Progress tracking
        self.processed_techniques = set()
        self.total_techniques = 0
        
        # Debug file for detection extraction
        self.debug_file = open('detection_debug.log', 'w', encoding='utf-8')
        self.debug_file.write("=" * 80 + "\n")
        self.debug_file.write("MITRE ATT&CK Detection Extraction Debug Log\n")
        self.debug_file.write("=" * 80 + "\n\n")
        
    def log(self, message):
        """Print progress message with timestamp."""
        print(f"[{time.strftime('%H:%M:%S')}] {message}")
        
    def safe_get(self, url, max_retries=3):
        """Safely navigate to a URL with retry logic."""
        for attempt in range(max_retries):
            try:
                self.driver.get(url)
                time.sleep(self.delay)
                return True
            except Exception as e:
                if attempt < max_retries - 1:
                    self.log(f"Retry {attempt + 1}/{max_retries} for {url}")
                    time.sleep(self.delay * 2)
                else:
                    self.log(f"Failed to load {url} after {max_retries} attempts: {e}")
                    return False
        return False
        
    def extract_tactics(self):
        """Extract all tactic links from the enterprise tactics page."""
        self.log("Extracting tactics from enterprise page...")
        
        if not self.safe_get(self.tactics_url):
            return []
            
        try:
            # Wait for the tactics table to load
            self.wait.until(EC.presence_of_element_located((By.TAG_NAME, "table")))
            
            # Find all tactic links in the table
            tactic_links = self.driver.find_elements(By.XPATH, "//table//tr/td[2]/a")
            
            tactics = []
            for link in tactic_links:
                tactic_name = link.text.strip()
                tactic_url = link.get_attribute('href')
                tactic_id = tactic_url.split('/')[-2] if '/' in tactic_url else ''
                
                if tactic_url and tactic_name:
                    tactics.append({
                        'id': tactic_id,
                        'name': tactic_name,
                        'url': tactic_url
                    })
            
            self.log(f"Found {len(tactics)} tactics")
            return tactics
            
        except Exception as e:
            self.log(f"Error extracting tactics: {e}")
            return []
    
    def extract_techniques_from_tactic(self, tactic_url):
        """Extract all technique links from a tactic page."""
        if not self.safe_get(tactic_url):
            return []
            
        try:
            # Wait for the techniques table to load
            self.wait.until(EC.presence_of_element_located((By.TAG_NAME, "table")))
            
            # Find all technique links in the table
            technique_links = self.driver.find_elements(By.XPATH, "//table//tr/td[2]/a")
            
            techniques = []
            base_techniques_seen = set()
            
            for link in technique_links:
                technique_name = link.text.strip()
                technique_url = link.get_attribute('href')
                if not technique_url:
                    continue
                
                # Parse technique ID from URL
                # URL format: /techniques/T1560/ or /techniques/T1560/001/
                url_parts = [p for p in technique_url.split('/') if p]
                if 'techniques' in url_parts:
                    tech_idx = url_parts.index('techniques')
                    if tech_idx + 1 < len(url_parts):
                        technique_id = url_parts[tech_idx + 1]
                        
                        # Check if this is a sub-technique (has numeric part after base ID)
                        if tech_idx + 2 < len(url_parts) and url_parts[tech_idx + 2].isdigit():
                            # This is a sub-technique: T1560/001 -> T1560.001
                            sub_id = url_parts[tech_idx + 2]
                            technique_id = f"{technique_id}.{sub_id}"
                        else:
                            # This is a base technique
                            base_techniques_seen.add(technique_id)
                        
                        if technique_id.startswith('T') and technique_name:
                            techniques.append({
                                'id': technique_id,
                                'name': technique_name,
                                'url': technique_url
                            })
            
            # IMPORTANT: Ensure we also add base techniques even if they only appear as parents of sub-techniques
            # Some tactic pages might only show sub-techniques, but we need to process base techniques too
            for tech in techniques[:]:  # Iterate over a copy
                tech_id = tech['id']
                if '.' in tech_id:  # This is a sub-technique
                    base_id = tech_id.split('.')[0]
                    if base_id not in base_techniques_seen:
                        # Add the base technique if we haven't seen it
                        base_url = tech['url'].rsplit('/', 2)[0] + '/'  # Remove sub-technique part
                        base_name = tech['name'].split('(')[0].strip() if '(' in tech['name'] else tech['name']
                        techniques.append({
                            'id': base_id,
                            'name': base_name,
                            'url': base_url
                        })
                        base_techniques_seen.add(base_id)
            
            return techniques
            
        except Exception as e:
            self.log(f"Error extracting techniques from {tactic_url}: {e}")
            return []
    
    def extract_mitigations(self, technique_id):
        """Extract mitigations from a technique page."""
        try:
            # Find the Mitigations section - be more specific to avoid matching other sections
            # Look for h2 with exact text "Mitigations" (not just containing it)
            mitigations_section = self.driver.find_elements(
                By.XPATH, 
                "//h2[normalize-space(text())='Mitigations']"
            )
            
            if not mitigations_section:
                return []
            
            # Get the table after the Mitigations heading
            mitigations_table = None
            try:
                # Try to find table directly after h2
                mitigations_table = self.driver.find_element(
                    By.XPATH, 
                    "//h2[normalize-space(text())='Mitigations']/following-sibling::table[1]"
                )
            except NoSuchElementException:
                # Try alternative: find table in the same parent container
                try:
                    h2_element = mitigations_section[0]
                    # Find the parent div/section
                    parent = h2_element.find_element(By.XPATH, "./following-sibling::div[1]")
                    mitigations_table = parent.find_element(By.TAG_NAME, "table")
                except:
                    try:
                        # Another alternative: find table in parent's following siblings
                        h2_element = mitigations_section[0]
                        parent = h2_element.find_element(By.XPATH, "./..")
                        # Look for table that comes after the h2
                        all_tables = parent.find_elements(By.TAG_NAME, "table")
                        h2_y = h2_element.location['y']
                        for table in all_tables:
                            if table.location['y'] > h2_y:
                                mitigations_table = table
                                break
                    except:
                        pass
            
            if not mitigations_table:
                return []
            
            # Parse table with BeautifulSoup
            table_html = mitigations_table.get_attribute('outerHTML')
            soup = BeautifulSoup(table_html, 'html.parser')
            
            mitigations = []
            rows = soup.find_all('tr')
            
            # Skip header row
            for row in rows[1:]:
                cells = row.find_all(['td', 'th'])
                if len(cells) >= 3:
                    mitigation_id = cells[0].get_text(strip=True)
                    mitigation_name = cells[1].get_text(strip=True)
                    description = cells[2].get_text(strip=True)
                    
                    # CRITICAL: Only process if ID starts with 'M' (actual mitigation)
                    # This filters out Software (S####), Groups (G####), Campaigns (C####), etc.
                    if mitigation_id.startswith('M') and description:
                        mitigations.append({
                            'mitigation_id': mitigation_id,
                            'mitigation_name': mitigation_name,
                            'description': description
                        })
            
            return mitigations
            
        except Exception as e:
            self.log(f"Error extracting mitigations for {technique_id}: {e}")
            return []
    
    def extract_detections(self, technique_id):
        """Extract detection strategies from a technique page."""
        self.debug_file.write(f"\n{'='*80}\n")
        self.debug_file.write(f"Extracting detections for technique: {technique_id}\n")
        self.debug_file.write(f"{'='*80}\n")
        
        try:
            # Find the Detection Strategy section - try multiple possible headings
            detection_section = None
            
            # Try exact match first
            detection_section = self.driver.find_elements(
                By.XPATH, 
                "//h2[normalize-space(text())='Detection Strategy']"
            )
            self.debug_file.write(f"Tried exact match 'Detection Strategy': Found {len(detection_section)} elements\n")
            
            # If not found, try "Detection" (some pages might use just "Detection")
            if not detection_section:
                detection_section = self.driver.find_elements(
                    By.XPATH,
                    "//h2[normalize-space(text())='Detection']"
                )
                self.debug_file.write(f"Tried exact match 'Detection': Found {len(detection_section)} elements\n")
            
            # If still not found, try containing "Detection Strategy"
            if not detection_section:
                detection_section = self.driver.find_elements(
                    By.XPATH,
                    "//h2[contains(text(), 'Detection Strategy')]"
                )
                self.debug_file.write(f"Tried contains 'Detection Strategy': Found {len(detection_section)} elements\n")
            
            if not detection_section:
                self.debug_file.write("ERROR: No Detection Strategy section found\n")
                # Log all h2 headings on the page for debugging
                all_h2s = self.driver.find_elements(By.TAG_NAME, "h2")
                self.debug_file.write(f"Found {len(all_h2s)} h2 elements on page:\n")
                for h2 in all_h2s:
                    try:
                        h2_text = h2.text.strip()
                        self.debug_file.write(f"  - '{h2_text}'\n")
                    except:
                        self.debug_file.write(f"  - (could not read text)\n")
                self.debug_file.flush()
                return []
            
            self.debug_file.write(f"SUCCESS: Found Detection Strategy section\n")
            
            # Get the table after the Detection Strategy heading
            detection_table = None
            table_found_method = None
            try:
                # Try exact match first
                detection_table = self.driver.find_element(
                    By.XPATH,
                    "//h2[normalize-space(text())='Detection Strategy']/following-sibling::table[1]"
                )
                table_found_method = "following-sibling (exact match)"
            except NoSuchElementException:
                try:
                    # Try with "Detection" heading
                    detection_table = self.driver.find_element(
                        By.XPATH,
                        "//h2[normalize-space(text())='Detection']/following-sibling::table[1]"
                    )
                    table_found_method = "following-sibling (Detection only)"
                except NoSuchElementException:
                    # Try alternative: find table in the same parent container
                    try:
                        h2_element = detection_section[0]
                        parent = h2_element.find_element(By.XPATH, "./following-sibling::div[1]")
                        detection_table = parent.find_element(By.TAG_NAME, "table")
                        table_found_method = "following-sibling div"
                    except:
                        try:
                            # Another alternative: find table in parent's following siblings
                            h2_element = detection_section[0]
                            parent = h2_element.find_element(By.XPATH, "./..")
                            all_tables = parent.find_elements(By.TAG_NAME, "table")
                            h2_y = h2_element.location['y']
                            for table in all_tables:
                                if table.location['y'] > h2_y:
                                    detection_table = table
                                    table_found_method = "position-based search"
                                    break
                        except Exception as e:
                            self.debug_file.write(f"ERROR finding table: {e}\n")
            
            if not detection_table:
                self.debug_file.write("ERROR: Detection table not found\n")
                # Log all tables on the page
                all_tables = self.driver.find_elements(By.TAG_NAME, "table")
                self.debug_file.write(f"Found {len(all_tables)} tables on page\n")
                for i, table in enumerate(all_tables):
                    try:
                        table_html = table.get_attribute('outerHTML')[:200]  # First 200 chars
                        self.debug_file.write(f"  Table {i+1}: {table_html}...\n")
                    except:
                        self.debug_file.write(f"  Table {i+1}: (could not read)\n")
                self.debug_file.flush()
                return []
            
            self.debug_file.write(f"SUCCESS: Found detection table using method: {table_found_method}\n")
            
            # Parse table with BeautifulSoup
            table_html = detection_table.get_attribute('outerHTML')
            soup = BeautifulSoup(table_html, 'html.parser')
            
            detections = []
            rows = soup.find_all('tr')
            
            self.debug_file.write(f"Found {len(rows)} rows in table\n")
            
            if len(rows) < 2:  # Need at least header + 1 data row
                self.debug_file.write(f"ERROR: Not enough rows ({len(rows)}). Need at least 2 (header + data)\n")
                self.debug_file.flush()
                return []
            
            # Check header to understand table structure
            header_row = rows[0]
            header_cells = header_row.find_all(['th', 'td'])
            header_text = [cell.get_text(strip=True) for cell in header_cells]
            
            self.debug_file.write(f"Table headers ({len(header_cells)} columns): {header_text}\n")
            
            # Track current detection ID and name (for rowspan scenarios)
            current_detection_id = None
            current_detection_name = None
            
            # Process data rows
            self.debug_file.write(f"\nProcessing {len(rows)-1} data rows:\n")
            for row_idx, row in enumerate(rows[1:], start=1):
                cells = row.find_all(['td', 'th'])
                
                if len(cells) == 0:
                    self.debug_file.write(f"  Row {row_idx}: Empty row, skipping\n")
                    continue
                
                # Log all cell contents for this row
                cell_texts = [cell.get_text(strip=True) for cell in cells]
                self.debug_file.write(f"  Row {row_idx} ({len(cells)} cells): {cell_texts}\n")
                
                # Check if this row has a detection ID (first column)
                first_cell_text = cells[0].get_text(strip=True)
                if first_cell_text.startswith('DET'):
                    current_detection_id = first_cell_text
                    current_detection_name = cells[1].get_text(strip=True) if len(cells) > 1 else ""
                    self.debug_file.write(f"    -> Detection ID found: {current_detection_id}, Name: {current_detection_name}\n")
                
                # Extract analytic information
                # Table structure can vary, but typically:
                # - Column 0: Detection ID (may be empty for sub-rows)
                # - Column 1: Detection Name (may be empty for sub-rows)
                # - Column 2: Analytic ID
                # - Column 3: Analytic Description
                
                analytic_id = None
                analytic_description = None
                
                # Look for analytic ID (starts with 'AN') in any cell
                for i, cell in enumerate(cells):
                    cell_text = cell.get_text(strip=True)
                    # Check if this looks like an analytic ID
                    if cell_text.startswith('AN') and len(cell_text) >= 6:  # AN#### format
                        analytic_id = cell_text
                        # Analytic description should be in the next cell
                        if i + 1 < len(cells):
                            analytic_description = cells[i + 1].get_text(strip=True)
                        else:
                            self.debug_file.write(f"    WARNING: Found analytic ID {analytic_id} but no description in next cell\n")
                        break
                
                # If we found an analytic ID and description, add it
                if analytic_id and analytic_description:
                    detection_entry = {
                        'detection_id': current_detection_id or "",
                        'detection_name': current_detection_name or "",
                        'analytic_id': analytic_id,
                        'analytic_description': analytic_description
                    }
                    detections.append(detection_entry)
                    self.debug_file.write(f"    -> EXTRACTED: {detection_entry}\n")
                elif analytic_id:
                    self.debug_file.write(f"    WARNING: Found analytic ID {analytic_id} but no description\n")
                else:
                    self.debug_file.write(f"    -> No analytic ID found in this row\n")
            
            self.debug_file.write(f"\nTotal detections extracted: {len(detections)}\n")
            self.debug_file.flush()
            return detections
            
        except Exception as e:
            error_msg = f"Error extracting detections for {technique_id}: {e}"
            self.log(error_msg)
            self.debug_file.write(f"EXCEPTION: {error_msg}\n")
            self.debug_file.write(traceback.format_exc() + "\n")
            self.debug_file.flush()
            return []
    
    def extract_technique_id_from_page(self):
        """Extract the actual technique ID from the page (including sub-techniques like T1560.001)."""
        try:
            # Try to find the technique ID in the page title or heading
            # The technique ID is usually in the format T#### or T####.###
            # Look for it in h1 or page title
            h1_elements = self.driver.find_elements(By.TAG_NAME, "h1")
            for h1 in h1_elements:
                h1_text = h1.text.strip()
                # Look for pattern like "T1560.001" or "T1560" in the heading
                match = re.search(r'(T\d{4}(?:\.\d{3})?)', h1_text)
                if match:
                    return match.group(1)
            
            # Try page title
            page_title = self.driver.title
            match = re.search(r'(T\d{4}(?:\.\d{3})?)', page_title)
            if match:
                return match.group(1)
            
            # Try URL as fallback (but this might only give base technique)
            current_url = self.driver.current_url
            # URL format: /techniques/T1560/001/ or /techniques/T1560/
            url_match = re.search(r'/techniques/(T\d{4})(?:/(\d{3}))?', current_url)
            if url_match:
                base_id = url_match.group(1)
                sub_id = url_match.group(2)
                if sub_id:
                    return f"{base_id}.{sub_id}"
                return base_id
            
            return None
        except Exception as e:
            self.log(f"Error extracting technique ID from page: {e}")
            return None
    
    def extract_subtechniques_from_base_page(self, base_technique_url):
        """Extract sub-technique links from a base technique page."""
        subtechniques = []
        try:
            # Look for sub-technique links in the page
            # Sub-techniques are usually in a sidebar or navigation
            # Try to find links that match the pattern /techniques/T####/###/
            subtechnique_links = self.driver.find_elements(
                By.XPATH, 
                "//a[contains(@href, '/techniques/') and contains(@href, '/')]"
            )
            
            base_id = base_technique_url.split('/')[-2] if '/' in base_technique_url else ''
            
            for link in subtechnique_links:
                href = link.get_attribute('href')
                if not href:
                    continue
                
                # Check if this is a sub-technique URL: /techniques/T1560/001/
                sub_match = re.search(rf'/techniques/{re.escape(base_id)}/(\d{{3}})/?$', href)
                if sub_match:
                    sub_id = sub_match.group(1)
                    subtechnique_id = f"{base_id}.{sub_id}"
                    subtechnique_name = link.text.strip()
                    
                    if subtechnique_id not in [st['id'] for st in subtechniques]:
                        subtechniques.append({
                            'id': subtechnique_id,
                            'name': subtechnique_name,
                            'url': href
                        })
            
            return subtechniques
        except Exception as e:
            self.log(f"Error extracting sub-techniques from base page: {e}")
            return []
    
    def process_technique(self, technique):
        """Process a single technique and extract its mitigations and detections."""
        technique_id = technique['id']  # This is the base ID from URL
        technique_url = technique['url']
        
        self.log(f"Processing technique {technique_id}: {technique['name']}")
        
        if not self.safe_get(technique_url):
            return
        
        # Wait for page to load
        try:
            self.wait.until(EC.presence_of_element_located((By.TAG_NAME, "body")))
        except TimeoutException:
            self.log(f"Timeout waiting for {technique_id} page to load")
            return
        
        # Extract the actual technique ID from the page (may include sub-technique)
        # IMPORTANT: Use the technique ID from the URL/technique object, not from page extraction
        # This ensures we use the correct ID (base or sub-technique) based on which page we're visiting
        page_technique_id = self.extract_technique_id_from_page()
        
        # Determine the correct technique ID to use
        # If we're visiting a base technique URL, use base ID even if page shows sub-techniques
        current_url = self.driver.current_url
        url_match = re.search(r'/techniques/(T\d{4})(?:/(\d{3}))?', current_url)
        
        if url_match:
            base_id = url_match.group(1)
            sub_id = url_match.group(2)
            if sub_id:
                # We're on a sub-technique page
                technique_id = f"{base_id}.{sub_id}"
            else:
                # We're on a base technique page - use base ID
                technique_id = base_id
        elif page_technique_id:
            # Fallback to page extraction
            technique_id = page_technique_id
        else:
            # Last resort: use the ID from technique object
            pass  # technique_id already set from technique['id']
        
        self.log(f"  Using technique ID: {technique_id} (from URL: {current_url})")
        
        # Check if we've already processed this technique (using actual ID)
        if technique_id in self.processed_techniques:
            self.log(f"  Already processed {technique_id}, skipping")
            return
        
        # Extract mitigations
        mitigations = self.extract_mitigations(technique_id)
        if mitigations:
            self.log(f"  Found {len(mitigations)} mitigations for {technique_id}")
        for mitigation in mitigations:
            description = mitigation['description']
            
            # Use description as unique key
            if description not in self.mitigations_dict:
                self.mitigations_dict[description] = {
                    'mitigation_id': mitigation['mitigation_id'],
                    'mitigation_name': mitigation['mitigation_name'],
                    'description': description,
                    'technique_ids': []
                }
            
            # Add technique ID if not already present
            if technique_id not in self.mitigations_dict[description]['technique_ids']:
                self.mitigations_dict[description]['technique_ids'].append(technique_id)
        
        # Extract detections
        detections = self.extract_detections(technique_id)
        if detections:
            self.log(f"  Found {len(detections)} detections for {technique_id}")
        for detection in detections:
            analytic_description = detection['analytic_description']
            
            # Use analytic_description as unique key (as per user requirement)
            # If same description appears with different analytic_ids, we'll keep the first one's metadata
            if analytic_description not in self.detections_dict:
                self.detections_dict[analytic_description] = {
                    'detection_id': detection['detection_id'],
                    'detection_name': detection['detection_name'],
                    'analytic_id': detection['analytic_id'],
                    'analytic_description': analytic_description,
                    'technique_ids': []
                }
            
            # Add technique ID if not already present
            if technique_id not in self.detections_dict[analytic_description]['technique_ids']:
                self.detections_dict[analytic_description]['technique_ids'].append(technique_id)
        
        self.processed_techniques.add(technique_id)
    
    def scrape_all(self):
        """Main scraping function that orchestrates the entire process."""
        self.log("Starting MITRE ATT&CK scraping process...")
        
        # Step 1: Extract all tactics
        tactics = self.extract_tactics()
        if not tactics:
            self.log("No tactics found. Exiting.")
            return
        
        # Step 2: Extract all techniques from all tactics
        all_techniques = []
        for tactic in tactics:
            self.log(f"Extracting techniques from tactic: {tactic['name']}")
            techniques = self.extract_techniques_from_tactic(tactic['url'])
            all_techniques.extend(techniques)
            self.log(f"Found {len(techniques)} techniques in {tactic['name']}")
        
        self.total_techniques = len(all_techniques)
        self.log(f"Total techniques to process: {self.total_techniques}")
        
        # Step 3: Process each technique
        for i, technique in enumerate(all_techniques, 1):
            self.log(f"Progress: {i}/{self.total_techniques}")
            self.process_technique(technique)
            
            # Save checkpoint every 50 techniques
            if i % 50 == 0:
                self.save_checkpoint(f"checkpoint_{i}.json")
        
        self.log("Scraping completed!")
    
    def save_checkpoint(self, filename):
        """Save current progress to a checkpoint file."""
        data = self.get_output_data()
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        self.log(f"Checkpoint saved to {filename}")
    
    def get_output_data(self):
        """Convert internal dictionaries to output format."""
        return {
            'mitigations': list(self.mitigations_dict.values()),
            'detections': list(self.detections_dict.values())
        }
    
    def save_json(self, filename='mitre_attack_data.json'):
        """Save data to JSON file."""
        data = self.get_output_data()
        with open(filename, 'w', encoding='utf-8') as f:
            json.dump(data, f, indent=2, ensure_ascii=False)
        self.log(f"Data saved to {filename}")
        self.log(f"Total mitigations: {len(data['mitigations'])}")
        self.log(f"Total detections: {len(data['detections'])}")
    
    def save_csv(self, base_filename='mitre_attack_data'):
        """Save data to CSV files."""
        # Save mitigations
        if self.mitigations_dict:
            mitigations_data = []
            for item in self.mitigations_dict.values():
                mitigations_data.append({
                    'Mitigation ID': item['mitigation_id'],
                    'Mitigation Name': item['mitigation_name'],
                    'Description': item['description'],
                    'Technique IDs': ', '.join(item['technique_ids'])
                })
            
            df_mitigations = pd.DataFrame(mitigations_data)
            mitigations_file = f"{base_filename}_mitigations.csv"
            df_mitigations.to_csv(mitigations_file, index=False, encoding='utf-8-sig')
            self.log(f"Mitigations saved to {mitigations_file}")
        
        # Save detections
        if self.detections_dict:
            detections_data = []
            for item in self.detections_dict.values():
                detections_data.append({
                    'Detection ID': item['detection_id'],
                    'Detection Name': item['detection_name'],
                    'Analytic ID': item['analytic_id'],
                    'Analytic Description': item['analytic_description'],
                    'Technique IDs': ', '.join(item['technique_ids'])
                })
            
            df_detections = pd.DataFrame(detections_data)
            detections_file = f"{base_filename}_detections.csv"
            df_detections.to_csv(detections_file, index=False, encoding='utf-8-sig')
            self.log(f"Detections saved to {detections_file}")
    
    def close(self):
        """Close the browser and cleanup."""
        if hasattr(self, 'debug_file') and self.debug_file:
            self.debug_file.write("\n" + "=" * 80 + "\n")
            self.debug_file.write("Scraping session ended\n")
            self.debug_file.close()
        self.driver.quit()
        self.log("Browser closed")


def main():
    """Main entry point."""
    scraper = MITREScraper(headless=False, delay=2)  # Set headless=True to run without browser window
    
    try:
        scraper.scrape_all()
        scraper.save_json('mitre_attack_data.json')
        scraper.save_csv('mitre_attack_data')
        scraper.log("All data saved successfully!")
    except KeyboardInterrupt:
        scraper.log("Scraping interrupted by user. Saving current progress...")
        scraper.save_checkpoint('checkpoint_interrupted.json')
        scraper.save_json('mitre_attack_data_partial.json')
        scraper.save_csv('mitre_attack_data_partial')
    except Exception as e:
        scraper.log(f"Error during scraping: {e}")
        scraper.save_checkpoint('checkpoint_error.json')
        raise
    finally:
        scraper.close()


if __name__ == "__main__":
    main()

