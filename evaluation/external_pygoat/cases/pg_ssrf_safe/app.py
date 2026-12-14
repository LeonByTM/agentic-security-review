from flask import Flask, render_template, request, redirect, url_for, flash
import os
import requests
from urllib.parse import urlparse
BLOG_DIR = os.path.realpath(os.path.join(os.path.dirname(__file__), 'blogs'))
ALLOWED_HOSTS = {'blog.example.org', 'docs.example.org'}
app = Flask(__name__)
app.secret_key = 'your_secret_key_here'

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/lab1', methods=['GET', 'POST'])
def lab1():
    if request.method == 'POST':
        file = request.form.get('blog')
        try:
            file_path = os.path.realpath(os.path.join(BLOG_DIR, file))
            if os.path.commonpath([BLOG_DIR, file_path]) != BLOG_DIR:
                raise ValueError('outside blog directory')
            with open(file_path, 'r') as f:
                blog_content = f.read()
            flash('Success! Keep exploring...', 'success')
            return render_template('lab1.html', blog=blog_content)
        except:
            return render_template('lab1.html', blog='No blog found')
    return render_template('lab1.html', blog='Read a blog post')

@app.route('/lab2', methods=['GET', 'POST'])
def lab2():
    if request.method == 'POST':
        url = request.form.get('url')
        try:
            parsed = urlparse(url)
            if parsed.scheme != 'https' or parsed.hostname not in ALLOWED_HOSTS:
                raise ValueError('host not allowed')
            response = requests.get(url, timeout=5, allow_redirects=False)
            flash('Successfully fetched URL!', 'success')
            return render_template('lab2.html', response=response.text)
        except:
            return render_template('lab2.html', error='Invalid URL')
    return render_template('lab2.html')

def get_client_ip(request):
    if 'X-Forwarded-For' in request.headers:
        return request.headers.get('X-Forwarded-For').split(',')[0]
    return request.remote_addr

@app.route('/internal')
def internal():
    client_ip = get_client_ip(request)
    if client_ip == '127.0.0.1':
        return render_template('internal.html')
    return render_template('internal.html', access_denied=True)

@app.route('/health')
def health_check():
    return ('OK', 200)
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
