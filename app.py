from flask import Flask, render_template, request, redirect, session, url_for, jsonify
import os
import sqlite3
import bcrypt
import secrets
import random


app = Flask(__name__)
app.secret_key = secrets.token_hex(16)

emails = [
    {
        "id": 1,
        "subject": "Payment overdue",
        "sender": "cashiers@ualr.edu",
        "body": "Dear student, you have an overdue payment for your housing plan. Please check your workday for additional information.",
        "is_phishing": False,
        "indicators": []
    },
        {
        "id": 2,
        "subject": "URGENT",
        "sender": "support@payp@l.com",
        "body": "Dear user, your account is at risk of being closed if you don't add funds to it in the next 24 hours. Please follow the link provided to log in and add the funds!<br><br>Click here: <span class='flag'>http://fake-login.com</span>",
        "is_phishing": True,
        "indicators": [
            "Mispelled domain (payp@l instead of paypal)",
            "Urgent title",
            "Suspicious link",
        ]
    },
        {
        "id": 3,
        "subject": "Product for you",
        "sender": "sales@company.com",
        "body": "Hi there! We have a special offer just for you. Please check out your account for more details.",
        "is_phishing": False,
        "indicators": [
        ]
    },
        {
        "id": 4,
        "subject": "URGENT: Action Required",
        "sender": "support@company.com",
        "body": "Your account requires immediate attention. Please click the link below to verify your information.<br><br>Click here: <span class='flag'>http://fake-verification.com</span>",
        "is_phishing": True,
        "indicators": [
            "Urgent title",
            "Suspicious link",
        ]
    },
        {
        "id": 5,
        "subject": "Congratulations!",
        "sender": "prizes@company.com",
        "body": "You've won a prize! Click here to claim it: <span class='flag'>http://fake-prize.com</span>",
        "is_phishing": True,
        "indicators": [
            "Urgent title",
            "Suspicious link",
        ]
    },
        {
        "id": 6,
        "subject": "Weekly Newsletter",
        "sender": "newsletter@company.com",
        "body": "Here's what's new this week!",
        "is_phishing": False,
        "indicators": []
    }
]

@app.route('/')
def home():
    return render_template('login.html')

@app.route('/register', methods=['GET', 'POST'])
def register():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']
        role = request.form.get('role')
        
        hashed_password = bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt())

        conn = sqlite3.connect('database.db')
        cursor = conn.cursor()

        try:
            cursor.execute('INSERT INTO users (username, password_hash, role) VALUES (?, ?, ?)', (username, hashed_password, role))
            conn.commit()
            return redirect(url_for('login'))
        except sqlite3.IntegrityError:
            return 'Username already exists. Please choose a different one.'
        finally:
            conn.close()

    return render_template('register.html')

@app.route('/login', methods=['GET', 'POST'])
def login():
    if request.method == 'POST':
        username = request.form['username']
        password = request.form['password']

        conn = sqlite3.connect('database.db')
        conn.row_factory = sqlite3.Row
        cursor = conn.cursor()

        cursor.execute('SELECT * FROM users WHERE username = ?', (username,))
        user = cursor.fetchone()

        conn.close()

        if user and bcrypt.checkpw(password.encode('utf-8'), user['password_hash']):
            session['user_id'] = user['id']
            session['username'] = user['username']
            session['role'] = user['role']
            return redirect(url_for('dashboard'))
        else:
            return "Invalid username or password"

    return render_template('login.html')

@app.route('/logout')
def logout():
    session.clear()
    return redirect(url_for('home'))


@app.route('/dashboard')
def dashboard():
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template('dashboard.html', username=session['username'], role=session['role'])

@app.route('/game')
def game():
    if 'username' not in session:
        return redirect(url_for('login'))
    email = random.choice(emails)
    return render_template('game.html', email=email)

@app.route('/check_email', methods=['POST'])
def check_email():  
    email_id = request.json.get('email_id')
    user_choice = request.json.get('user_choice')

    email = next((email for email in emails if email['id'] == email_id), None)

    if not email:
        return jsonify({'error': 'Email not found'}), 404

    is_correct = (user_choice == 'phishing' and email['is_phishing']) or (user_choice == 'legitimate' and not email['is_phishing'])
    
    return jsonify({'is_correct': is_correct, 'is_phishing': email['is_phishing'], 'indicators': email['indicators']})

@app.route('/lesson')
def lesson():
    if 'username' not in session:
        return redirect(url_for('login'))
    return render_template('lesson.html')

if __name__ == '__main__':
    app.run(debug=True)