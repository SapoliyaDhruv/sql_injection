from flask import Flask, request, jsonify, send_file
import requests
from bs4 import BeautifulSoup
import time
import json
import logging
from urllib.parse import urljoin, urlparse
import io

# Configure logging
logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
logger = logging.getLogger(__name__)

app = Flask(__name__, static_folder='static', static_url_path='/static')

# Configuration
class Config:
    REQUEST_TIMEOUT = 5
    REQUEST_DELAY = 0.1
    MAX_FORMS_PER_PAGE = 20

# SQL Payloads - Simplified for speed
PAYLOADS = [
    "' OR '1'='1",
    "' OR 1=1--",
    "'--",
    "'#",
    "admin'--",
    "' OR ''='",
]

SQL_ERRORS = [
    "you have an error in your sql syntax",
    "warning: mysql",
    "sql syntax",
    "syntax error",
]

HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36",
    "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
}

# Helper functions
def is_valid_url(url):
    try:
        result = urlparse(url)
        return all([result.scheme in ['http', 'https'], result.netloc])
    except:
        return False

def is_valid_json(json_str):
    try:
        json.loads(json_str)
        return True
    except:
        return False

# Scanning functions
def scan_forms(url):
    results = []
    
    if not is_valid_url(url):
        return [{"type": "error", "msg": "❌ Invalid URL format"}]
    
    try:
        res = requests.get(url, headers=HEADERS, timeout=Config.REQUEST_TIMEOUT)
        res.raise_for_status()
        soup = BeautifulSoup(res.text, "html.parser")
        forms = soup.find_all("form")
        
        if not forms:
            return [{"type": "info", "msg": "❌ No forms found on this page"}]
        
        forms = forms[:Config.MAX_FORMS_PER_PAGE]
        base_url = url.rstrip('/')
        
        for form_idx, form in enumerate(forms):
            form_action = form.attrs.get("action", "")
            form_method = form.attrs.get("method", "get").lower()
            form_inputs = form.find_all("input")
            
            if not form_inputs:
                results.append({
                    "type": "info",
                    "msg": f"ℹ️  Form {form_idx + 1}: No input fields found"
                })
                continue
            
            base_data = {}
            for inp in form_inputs:
                name = inp.attrs.get("name")
                if name:
                    base_data[name] = "test123"
            
            target_url = urljoin(base_url, form_action) if form_action else base_url
            
            logger.info(f"Scanning form {form_idx + 1}: {target_url} [{form_method.upper()}]")
            
            # Get baseline
            try:
                if form_method == "post":
                    baseline_res = requests.post(target_url, data=base_data, headers=HEADERS, timeout=Config.REQUEST_TIMEOUT)
                else:
                    baseline_res = requests.get(target_url, params=base_data, headers=HEADERS, timeout=Config.REQUEST_TIMEOUT)
                baseline_length = len(baseline_res.text)
            except:
                results.append({"type": "error", "msg": f"⚠️  Form {form_idx + 1}: Could not get baseline response"})
                continue
            
            # Test payloads
            for field_name in base_data.keys():
                field_vulnerable = False
                
                for payload in PAYLOADS:
                    test_data = base_data.copy()
                    test_data[field_name] = payload
                    
                    try:
                        if form_method == "post":
                            test_res = requests.post(target_url, data=test_data, headers=HEADERS, timeout=Config.REQUEST_TIMEOUT)
                        else:
                            test_res = requests.get(target_url, params=test_data, headers=HEADERS, timeout=Config.REQUEST_TIMEOUT)
                        
                        response_text = test_res.text.lower()
                        
                        # Check for SQL errors
                        if any(err in response_text for err in SQL_ERRORS):
                            results.append({
                                "type": "high",
                                "msg": f"🔴 [Form {form_idx + 1}] SQL error in '{field_name}'"
                            })
                            field_vulnerable = True
                            break
                        
                        # Check response difference
                        if abs(len(test_res.text) - baseline_length) > 50:
                            results.append({
                                "type": "medium",
                                "msg": f"🟡 [Form {form_idx + 1}] Response anomaly in '{field_name}'"
                            })
                            field_vulnerable = True
                            break
                        
                        time.sleep(Config.REQUEST_DELAY)
                    
                    except Exception as e:
                        logger.debug(f"Error testing field: {e}")
                        continue
                
                if not field_vulnerable:
                    results.append({
                        "type": "safe",
                        "msg": f"✅ [Form {form_idx + 1}] Field '{field_name}' appears safe"
                    })
        
        return results if results else [{"type": "info", "msg": "ℹ️  Scan completed"}]
    
    except requests.exceptions.Timeout:
        return [{"type": "error", "msg": "❌ Request timeout - target server is slow"}]
    except Exception as e:
        return [{"type": "error", "msg": f"❌ Error: {str(e)[:100]}"}]


def scan_api(url, method, json_data):
    results = []
    
    if not is_valid_url(url):
        return [{"type": "error", "msg": "❌ Invalid API URL"}]
    
    if not isinstance(json_data, dict):
        return [{"type": "error", "msg": "❌ JSON data must be an object"}]
    
    api_headers = {
        "Content-Type": "application/json",
        "User-Agent": HEADERS["User-Agent"],
    }
    
    logger.info(f"Scanning API: {url} [{method.upper()}]")
    
    try:
        baseline_res = requests.request(
            method, url, json=json_data, headers=api_headers, 
            timeout=Config.REQUEST_TIMEOUT
        )
        baseline_length = len(baseline_res.text)
    except:
        return [{"type": "error", "msg": "❌ Could not reach API endpoint"}]
    
    for param_name in json_data.keys():
        param_vulnerable = False
        
        for payload in PAYLOADS:
            test_data = json_data.copy()
            test_data[param_name] = payload
            
            try:
                test_res = requests.request(
                    method, url, json=test_data, headers=api_headers,
                    timeout=Config.REQUEST_TIMEOUT
                )
                
                response_text = test_res.text.lower()
                
                if any(err in response_text for err in SQL_ERRORS):
                    results.append({
                        "type": "high",
                        "msg": f"🔴 [API] SQL error in '{param_name}'"
                    })
                    param_vulnerable = True
                    break
                
                if abs(len(test_res.text) - baseline_length) > 50:
                    results.append({
                        "type": "medium",
                        "msg": f"🟡 [API] Response anomaly in '{param_name}'"
                    })
                    param_vulnerable = True
                    break
                
                time.sleep(Config.REQUEST_DELAY)
            
            except Exception as e:
                logger.debug(f"Error testing API: {e}")
                continue
        
        if not param_vulnerable:
            results.append({
                "type": "safe",
                "msg": f"✅ [API] Parameter '{param_name}' appears safe"
            })
    
    return results if results else [{"type": "info", "msg": "ℹ️  API scan completed"}]


# Flask Routes
@app.route('/')
def index():
    """Serve the main HTML page"""
    try:
        with open('index.html', 'r', encoding='utf-8') as f:
            return f.read()
    except FileNotFoundError:
        return '''
        <html>
        <body style="font-family: Arial; padding: 20px; background: #f5f5f5;">
            <h1>❌ Error: index.html not found</h1>
            <p>Make sure index.html is in the same directory as app.py</p>
            <p><strong>Expected file structure:</strong></p>
            <pre>
sql-scanner/
├── app.py
├── index.html
└── static/
    └── styles.css
            </pre>
        </body>
        </html>
        ''', 404


@app.route('/api/scan', methods=['POST'])
def api_scan():
    """API endpoint for scanning"""
    try:
        # Get form data
        mode = request.form.get('mode', '').strip()
        results = []
        
        start_time = time.time()
        
        if mode == 'form':
            url = request.form.get('url', '').strip()
            if not url:
                results = [{"type": "error", "msg": "❌ URL is required"}]
            else:
                results = scan_forms(url)
        
        elif mode == 'api':
            api_url = request.form.get('api_url', '').strip()
            api_method = request.form.get('api_method', 'POST').strip().upper()
            api_body = request.form.get('api_body', '').strip()
            
            if not api_url:
                results = [{"type": "error", "msg": "❌ API URL is required"}]
            elif not api_body:
                results = [{"type": "error", "msg": "❌ JSON body is required"}]
            elif not is_valid_json(api_body):
                results = [{"type": "error", "msg": "❌ Invalid JSON format"}]
            else:
                json_data = json.loads(api_body)
                results = scan_api(api_url, api_method, json_data)
        
        else:
            results = [{"type": "error", "msg": "❌ Invalid mode selected"}]
        
        # Add execution time
        execution_time = time.time() - start_time
        results.append({
            "type": "info",
            "msg": f"⏱️  Scan completed in {execution_time:.2f} seconds"
        })
        
        logger.info(f"Scan completed in {execution_time:.2f} seconds")
        
        # Return JSON response
        return jsonify({
            "status": "success",
            "results": results,
            "execution_time": round(execution_time, 2)
        })
    
    except Exception as e:
        logger.error(f"Error in scan: {e}")
        return jsonify({
            "status": "error",
            "error": str(e),
            "results": [{"type": "error", "msg": f"❌ Error: {str(e)}"}]
        }), 500


@app.route('/health')
def health():
    """Health check endpoint"""
    return jsonify({"status": "ok", "message": "Server is running"}), 200


@app.errorhandler(404)
def not_found(error):
    """Handle 404 errors"""
    return jsonify({"error": "Not found"}), 404


@app.errorhandler(500)
def server_error(error):
    """Handle 500 errors"""
    logger.error(f"Server error: {error}")
    return jsonify({"error": "Internal server error"}), 500


if __name__ == '__main__':
    print("""
    ╔════════════════════════════════════════════╗
    ║   🔒 SQL Injection Scanner v1.0           ║
    ║   Educational Cybersecurity Tool          ║
    ║                                            ║
    ║   Starting server...                       ║
    ║   Open: http://localhost:5000              ║
    ║                                            ║
    ║   Press CTRL+C to stop                     ║
    ╚════════════════════════════════════════════╝
    """)
    
    # Check for required files
    import os
    if not os.path.exists('index.html'):
        print("⚠️  WARNING: index.html not found!")
        print("   Make sure index.html is in the same directory as app.py")
    
    # Start server
    app.run(debug=False, host='0.0.0.0', port=5000)