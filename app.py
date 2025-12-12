from flask import Flask, request, render_template, abort
import sqlite3
import time
from datetime import datetime

app = Flask(__name__)

# --- Configuration ---
DB_NAME = "visitors.db"
RATE_LIMIT = 50       # Limit: 50 requests per IP per minute
TIME_WINDOW = 60      # Time window in seconds

# Memory storage for DoS protection {ip: [timestamp1, timestamp2...]}
request_history = {}

# --- Database Initialization ---
def init_db():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    # Create table to store visitor data
    c.execute('''CREATE TABLE IF NOT EXISTS visits 
                 (id INTEGER PRIMARY KEY, ip TEXT, browser TEXT, time TEXT)''')
    conn.commit()
    conn.close()

init_db()

# --- Middleware: DoS Protection ---
@app.before_request
def limit_remote_addr():
    """
    Executed before every request.
    Checks request count from the same IP within 60 seconds.
    If limit is exceeded, blocks the request (Simulating a Firewall/WAF).
    """
    # Get the real IP (handles Ngrok forwarding)
    if request.headers.getlist("X-Forwarded-For"):
        ip = request.headers.getlist("X-Forwarded-For")[0]
    else:
        ip = request.remote_addr

    current_time = time.time()
    
    # Initialize history for new IP
    if ip not in request_history:
        request_history[ip] = []
    
    # Clean up old records (older than TIME_WINDOW)
    request_history[ip] = [t for t in request_history[ip] if current_time - t < TIME_WINDOW]
    
    # Add current request timestamp
    request_history[ip].append(current_time)
    
    # Check if limit exceeded
    if len(request_history[ip]) > RATE_LIMIT:
        # Return 429 Too Many Requests
        return "⚠️ DoS Protection Activated: Too many requests from your IP.", 429

# --- Route 1: Profile Page (10pts) ---
@app.route('/')
def index():
    # 1. Get Visitor Info (Fixed for Ngrok)
    if request.headers.getlist("X-Forwarded-For"):
        visitor_ip = request.headers.getlist("X-Forwarded-For")[0]
    else:
        visitor_ip = request.remote_addr

    visitor_browser = request.user_agent.string
    visit_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # 2. Log to Database (5pts)
    try:
        conn = sqlite3.connect(DB_NAME)
        c = conn.cursor()
        c.execute("INSERT INTO visits (ip, browser, time) VALUES (?, ?, ?)", 
                  (visitor_ip, visitor_browser, visit_time))
        conn.commit()
        conn.close()
    except Exception as e:
        print(f"Logging error: {e}")

    # 3. Render Profile Page
    return render_template('index.html')

# --- Route 2: Stats Page (5pts) ---
@app.route('/admin/stats')
def stats():
    conn = sqlite3.connect(DB_NAME)
    c = conn.cursor()
    # Fetch last 50 records
    c.execute("SELECT ip, browser, time FROM visits ORDER BY id DESC LIMIT 50")
    data = c.fetchall()
    conn.close()
    
    # Show current DoS tracking status (for debugging/demo)
    dos_status = {ip: len(times) for ip, times in request_history.items()}
    
    return render_template('stats.html', visits=data, dos_status=dos_status)

if __name__ == '__main__':
    # host='0.0.0.0' allows external access
    app.run(host='0.0.0.0', port=5000, debug=True)