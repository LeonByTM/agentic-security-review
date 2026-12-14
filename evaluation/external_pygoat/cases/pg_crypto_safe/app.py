from flask import Flask, render_template, request, make_response, redirect, url_for
import hashlib
import hmac
PBKDF2_ROUNDS = 310000

def pbkdf2(password, salt):
    return hashlib.pbkdf2_hmac('sha256', password.encode(), bytes.fromhex(salt), PBKDF2_ROUNDS).hex()
import datetime
import base64
app = Flask(__name__)
app.secret_key = 'crypto_failure_lab_secret_key'
LAB1_USERS = {'user1': ('93908260e645a3508a027eb9383ca1d3', 'b801a7095859de2c670c0f6cf485ca830e4d7a5d058f8da92a4f384457834e74'), 'admin': ('d1a1e99b383cffb788d13a7202ffb844', '2bfb32149267104564ac3cd36250c9eafdfb9a0026a125f55736293245e7b47a'), 'user2': ('98865945113c7f3af2939125e20d5134', 'c839db9d1c647765a3df45a5494e87de98c6f9ef9bd0bce774ab2a81c15c9985')}
LAB2_USERS = {'user1': ('966054b9d08ed17e405daa0b2f141f90', '22e533be42ef0c1a7aab3d4fac7e33e9cd996afc3d392bdc172b27a4193aa959'), 'admin': ('bb905afdb2588dafc4150dd3bac53990', '76e33c08b7b20d1ab163a595f95393f1fc01714a3991c987c79c18a088bbcdba'), 'user2': ('f7bbca2226fa2def18c916a23c1f1842', 'ae8fbefa2a49918822833a76af208fa8c79b6dbf62912e2d29c11ee247f61ec6')}

def custom_hash(password, salt):
    return pbkdf2(password, salt)

@app.route('/')
def index():
    return render_template('index.html')

@app.route('/lab1', methods=['GET', 'POST'])
def lab1():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if username in LAB1_USERS and hmac.compare_digest(LAB1_USERS[username][1], pbkdf2(password, LAB1_USERS[username][0])):
            return render_template('lab1.html', user=username, success=True)
        else:
            return render_template('lab1.html', success=False, failure=True)
    return render_template('lab1.html')

@app.route('/lab2', methods=['GET', 'POST'])
def lab2():
    if request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if username in LAB2_USERS and hmac.compare_digest(LAB2_USERS[username][1], custom_hash(password, LAB2_USERS[username][0])):
            return render_template('lab2.html', user=username, success=True)
        else:
            return render_template('lab2.html', success=False, failure=True)
    return render_template('lab2.html')

@app.route('/lab3', methods=['GET', 'POST'])
def lab3():
    if request.method == 'GET':
        try:
            cookie = request.cookies.get('cookie')
            if cookie:
                decoded_cookie = base64.b64decode(cookie).decode()
                username, expire = decoded_cookie.split('|')
                expire = datetime.datetime.fromisoformat(expire)
                now = datetime.datetime.now()
                if now > expire:
                    return render_template('lab3.html', success=False, failure=False)
                elif username == 'admin':
                    return render_template('lab3.html', success=True, failure=False, admin=True)
                else:
                    return render_template('lab3.html', success=True, failure=False, admin=False)
        except Exception as e:
            print(e)
            pass
        return render_template('lab3.html')
    elif request.method == 'POST':
        username = request.form.get('username')
        password = request.form.get('password')
        if username == 'User' and password == 'P@$$w0rd':
            expire = datetime.datetime.now() + datetime.timedelta(minutes=60)
            cookie_data = f'{username}|{expire}'
            encoded_cookie = base64.b64encode(cookie_data.encode()).decode()
            response = make_response(render_template('lab3.html', success=True, failure=False, admin=False, logged_in=True))
            response.set_cookie('cookie', encoded_cookie)
            return response
        else:
            response = make_response(render_template('lab3.html', success=False, failure=True))
            response.delete_cookie('cookie')
            return response

@app.route('/health')
def health_check():
    return ('OK', 200)
if __name__ == '__main__':
    app.run(host='0.0.0.0', port=5000)
