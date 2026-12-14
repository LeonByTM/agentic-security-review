from flask import Flask, render_template, request
import subprocess
import re
import ast
DOMAIN_RE = re.compile('^[A-Za-z0-9.-]{1,253}$')
import os
app = Flask(__name__)
app.config['SECRET_KEY'] = 'your-secret-key-here'

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/lab1', methods=['GET', 'POST'])
def lab1():
    if request.method == 'POST':
        domain = request.form.get('domain', '')
        os_type = request.form.get('os', '')
        if not DOMAIN_RE.match(domain) or domain.startswith('-'):
            return render_template('lab1.html', output='invalid domain')
        if os_type == 'win':
            command = ['nslookup', domain]
        else:
            command = ['dig', domain]
        try:
            process = subprocess.Popen(command, shell=False, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            stdout, stderr = process.communicate()
            output = stdout.decode('utf-8') + stderr.decode('utf-8')
        except Exception as e:
            output = str(e)
        return render_template('lab1.html', output=output)
    return render_template('lab1.html')

@app.route('/lab2', methods=['GET', 'POST'])
def lab2():
    if request.method == 'POST':
        try:
            expression = request.form.get('val', '')
            output = ast.literal_eval(expression)
            return render_template('lab2.html', output=str(output))
        except Exception as e:
            return render_template('lab2.html', output=str(e))
    return render_template('lab2.html')

@app.route('/health')
def health_check():
    return ('OK', 200)
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5013, debug=True)
