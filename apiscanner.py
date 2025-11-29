import sys
import zipfile
import re
import requests
import concurrent.futures
import threading
import os

from androguard.core.apk import APK
from androguard.misc import AnalyzeAPK

from typing import List, Dict, Any

# --- DEPENDENCY CHECK ---
# Attempt to import Androguard components

from androguard.core.analysis import analysis
HAS_ANDROGUARD = True


# --- CONFIGURATION ---

# The path to the target APK file. Update this path to a real APK to run the program.
APK_PATH = ""
# Timeout for HTTP requests
HTTP_TIMEOUT = 5  # seconds
# Max concurrent HTTP checks to avoid overwhelming a server
MAX_CONCURRENT_CHECKS = 10

# Common paths where OpenAPI/Swagger documentation might be found.
SWAGGER_PATHS = [
    # --- Standard File Names (JSON/YAML) ---
    "/swagger.json",
    "/swagger.yaml",
    "/openapi.json",
    "/openapi.yaml",
    "/doc.json",
    "/doc.yaml",
    "/api-docs.json",
    "/api-docs.yaml",

    # --- Standard Versioned Paths (Spring, etc.) ---
    "/v1/api-docs",
    "/v2/api-docs",
    "/v3/api-docs",
    "/api/v1/api-docs",
    "/api/v2/api-docs",
    "/api/v3/api-docs",

    # --- Nested/Prefixed Paths (Common Framework Defaults) ---
    "/api/swagger.json",
    "/api/swagger.yaml",
    "/api/openapi.json",
    "/api/openapi.yaml",
    "/docs/swagger.json",
    "/docs/swagger.yaml",
    "/doc/swagger.json",
    "/doc/openapi.json",
    "/apidocs/swagger.json",

    # --- HTML UI Paths (Often contain link to the spec file) ---
    "/swagger-ui.html",


]

# Regex for identifying potential URLs.
URL_REGEX = re.compile(r'(https?://[^\s]*?api[^\s]*)')
BASE_URL_REGEX = re.compile(r'(https?://[^/]+)/?')

# 1. Regex for URLs where 'api' is found in the domain name (host part)
# Matches: https://api.example.com, https://example-api.io
API_IN_DOMAIN_REGEX = re.compile(r'(https?://[^/\s]*?api[^/\s]*?)/')

# 2. Regex for URLs where 'api' is found in the path (after the host)
# Matches: https://example.com/v1/api/users, http://localhost:8080/api/dev
API_IN_PATH_REGEX = re.compile(r'(https?://[^/\s]+/[^\s]*?api/)')

# --- CORE FUNCTIONS ---

def extract_all_strings_from_apk(path: str) -> List[str]:
    """
    Handles high-level string extraction from the APK (ZIP) file.

    If Androguard is installed, it uses the library to extract strings directly
    from the DEX files. Otherwise, it uses simulated data.
    """
    unique_strings: Dict[str, bool] = {}
    dex_strings_extracted = False

    # --- 1. REALISTIC DEX/ARSC STRING EXTRACTION USING ANDROGUARD ---
    if HAS_ANDROGUARD:
        try:
            # Use AnalyzeAPK, which is the recommended way to get the three core objects:
            # a: APK, d: DalvikVMFormat list (for all DEX files), dx: Analysis object
            a, d, dx = AnalyzeAPK(path)
            
            # The Analysis object (dx) provides the reliable get_strings() method.
            dex_strings = dx.get_strings()
            
            # 4. Use the recommended Analysis.get_strings() method
            # This method gathers strings from all DEX files analyzed by dx.
            dex_strings = dx.get_strings()
            
            for dex_string in dex_strings:
                unique_strings[dex_string.get_value()] = True
            
            print(f"Successfully extracted {len(dex_strings)} strings from DEX file(s) using Androguard.")
            dex_strings_extracted = True
            
        except Exception as e:
            print(f"Warning: Androguard failed to process DEX files. Ensure the APK is valid and all dependencies are met. Error: {e}")

    if not dex_strings_extracted:

        print(f"Error: Androguard not available or failed to extract DEX strings")
        sys.exit(1)
    # --------------------------------------------------------

    # --- 2. ZIP ITERATION (For plaintext configuration/asset files) ---
    try:
        with zipfile.ZipFile(path, 'r') as zf:
            for file_info in zf.infolist():
                file_name = file_info.filename

                # Check common configuration/asset files
                if file_name.endswith(('.json', '.xml')) or file_name.startswith('assets/'):
                    # Skip the main resource file as it's binary
                    if file_name.endswith("resources.arsc"):
                        continue

                    try:
                        with zf.open(file_name) as f:
                            # Read in binary mode and decode to handle potential encoding issues
                            data = f.read().decode('utf-8', errors='ignore')

                            # Use a simple split/dedup for plaintext files
                            lines = data.split('\n')
                            for line in lines:
                                trimmed = line.strip()
                                if trimmed:
                                    unique_strings[trimmed] = True
                    except Exception as e:
                        print(f"Warning: failed to process file {file_name}: {e}")

    except FileNotFoundError:
        if not unique_strings:
            raise FileNotFoundError(f"Failed to open APK as ZIP: {path}. Check path and permissions.")
        print(f"Warning: Failed to open APK as ZIP. Continuing with DEX data.")
    except zipfile.BadZipFile as e:
        if not unique_strings:
            raise ValueError(f"Failed to open APK: {e}. File is not a valid ZIP/APK.")
        print(f"Warning: Bad ZIP file. Continuing with DEX data.")
    
    # Convert map keys to list, filtering short strings
    result = [s for s in unique_strings.keys() if len(s) > 10]
    return result

def find_base_urls(all_strings: List[str]) -> Dict[str, bool]:
    """Extracts and normalizes base URLs from the list of strings."""
    base_urls: Dict[str, bool] = {}

    for s in all_strings:
        matches = URL_REGEX.findall(s)
        
        for full_url in matches:
            print(f"Found potential API URL: {full_url}")
            # Normalize to the base path (scheme + host)
            if API_IN_DOMAIN_REGEX.match(full_url):
                base_match = BASE_URL_REGEX.match(full_url)
                if base_match:
                    base_url = base_match.group(1)
                    base_urls[base_url] = True
            elif API_IN_PATH_REGEX.match(full_url):
                api_match = API_IN_PATH_REGEX.match(full_url)
                if api_match:
                    api_url = base_match.group(1)
                    base_urls[api_url] = True
                base_match = BASE_URL_REGEX.match(full_url)
                if base_match:
                    base_url = base_match.group(1)
                    base_urls[base_url] = True


    return base_urls

def check_single_doc_url(target_url: str) -> Dict[str, Any]:
    """Checks a single URL for documentation existence."""
    result = {
        'url': target_url, 
        'status_code': 0, 
        'exists': False, 
        'error': None
    }
    
    try:
        # Use standard headers for security/audit tools
        headers = {'User-Agent': 'APK-Doc-Scanner/1.0 (Security Audit)'}
        
        response = requests.get(target_url, timeout=HTTP_TIMEOUT, headers=headers)
        result['status_code'] = response.status_code

        # Check for successful documentation response
        if 200 <= response.status_code < 300:
            # Check content-type to confirm it's likely documentation (JSON/YAML/HTML)
            content_type = response.headers.get('Content-Type', '').lower()
            if any(ext in content_type for ext in ('json', 'yaml', 'html', 'text')):
                result['exists'] = True
    
    except requests.exceptions.Timeout:
        result['error'] = "Timeout"
    except requests.exceptions.ConnectionError:
        result['error'] = "Connection Error"
    except requests.RequestException as e:
        result['error'] = str(e)

    return result

def check_documentation_existence(base_urls: Dict[str, bool]) -> List[Dict[str, Any]]:
    """Iterates over base URLs and checks for common swagger/openapi paths concurrently."""
    results: List[Dict[str, Any]] = []
    
    # List of all potential documentation URLs to check
    urls_to_check = []
    for base_url in base_urls.keys():
        for path in SWAGGER_PATHS:
            target_url = base_url.rstrip('/') + path
            urls_to_check.append(target_url)
    print(urls_to_check)
    print(f"Checking {len(urls_to_check)} potential documentation endpoints...")
   

    # Use ThreadPoolExecutor for concurrent execution
    with concurrent.futures.ThreadPoolExecutor(max_workers=MAX_CONCURRENT_CHECKS) as executor:
        # Submit all check jobs
        future_to_url = {executor.submit(check_single_doc_url, url): url for url in urls_to_check}
        
        # Collect results as they complete
        for future in concurrent.futures.as_completed(future_to_url):
            try:
                result = future.result()
                results.append(result)
            except Exception as exc:
                url = future_to_url[future]
                results.append({'url': url, 'status_code': 0, 'exists': False, 'error': f"Exception during check: {exc}"})
    
    return results

def main():
    """Main execution function."""
    print("--- APK API Documentation Scanner ---")
    print(f"Analyzing APK file: {APK_PATH}")
    if not HAS_ANDROGUARD:
        print("\n--- WARNING: Androguard not found. ---")
        print("For full functionality, install it: 'pip install androguard'")
        print("------------------------------------------------------------------\n")


    try:
        # 1. Extract strings from the APK
        extracted_strings = extract_all_strings_from_apk(APK_PATH)
    except Exception as e:
        print(f"Error during APK analysis: {e}")
        return

    print(f"Total unique strings extracted: {len(extracted_strings)}")

    # 2. Identify potential API base URLs
    base_urls = find_base_urls(extracted_strings)
    print(f"Found {len(base_urls)} unique base URLs (potential API endpoints).")

    # 3. Check for documentation at the base URLs
    results = check_documentation_existence(base_urls)

    # 4. Print results
    print("\n--- Scan Results ---")
    found_docs = False
    for res in results:
        if res['exists']:
            print(f"✅ FOUND DOCUMENTATION: {res['url']} (Status: {res['status_code']})")
            found_docs = True
        else:
            status = res['status_code']
            error = res['error']
            if status != 404 and status != 0 and error:
                print(f"⚠️  Checked: {res['url']} (Status: {status}, Error: {error})")
            else:
                print(f"❌ Checked: {res['url']} (Status: {status if status != 0 else 'No Response'})")

    if not found_docs:
        print("\nNo API documentation endpoints found/verified.")

if __name__ == "__main__":
    # IMPORTANT: You need to install the 'requests' library: pip install requests
    # If using Androguard, you also need: pip install androguard
    # Set the APK_PATH variable above to a real file path before running.
    main()