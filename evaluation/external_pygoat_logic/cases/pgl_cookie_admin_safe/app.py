from flask import Flask, render_template, request, make_response, redirect, url_for, session
from dataclasses import dataclass
import os
app = Flask(__name__)
app.secret_key = os.urandom(24)

@dataclass
class User:
    username: str
    password: str
    is_admin: bool = False
users = {'jack': User('jack', 'jacktheripper', False), 'admin': User('admin', 'admin_pass', True)}

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/lab')
def lab():
    return render_template('lab.html')

@app.route('/lab/login', methods=['GET', 'POST'])
def lab_login():
    if session.get('user') in users and users[session['user']].is_admin:
        return render_template('result.html', username='admin', message='Welcome Admin! Secret key: ADMIN_KEY_123')
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
    if username in users and users[username].password == password:
        user = users[username]
        response = make_response(render_template('result.html', username=username, message='Welcome back!' if not user.is_admin else 'Welcome Admin! Secret key: ADMIN_KEY_123'))
        session['user'] = username
        return response
    return render_template('result.html', message='Invalid credentials')

@app.route('/health')
def health_check():
    return ('OK', 200)
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=8080, debug=True)
